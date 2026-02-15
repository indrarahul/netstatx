"""
NetStatX - Live Network Connection Monitor
A Flask-based dashboard showing real-time network connections on macOS.
"""

import ipaddress
import json
import socket
import subprocess
import threading
import time
import re
import urllib.request
from collections import deque

import psutil
from flask import Flask, jsonify

# ==========================================================================
# Backend: Data Collection
# ==========================================================================

_lock = threading.Lock()

_connections: list[dict] = []
_summary: dict = {}
_timestamp: float = 0.0

_prev_per_process_io: dict[int, dict] = {}
_prev_system_io: dict | None = None

_running = False
_thread: threading.Thread | None = None

# Feature 1: Rate history for sparkline (last 60 samples)
_rate_history: deque = deque(maxlen=60)

# Feature 5: Connection lifespan tracking
_prev_connection_keys: set = set()
_gone_connections: list[dict] = []

# Feature 4: Geo-IP cache
_geo_cache: dict[str, dict] = {}

# Feature 2: Common port → service name mapping
_PORT_SERVICES: dict[int, str] = {
    7: "Echo", 20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 43: "WHOIS", 53: "DNS", 67: "DHCP", 68: "DHCP",
    69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC",
    119: "NNTP", 123: "NTP", 135: "MSRPC", 137: "NetBIOS", 138: "NetBIOS",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 162: "SNMP-Trap",
    179: "BGP", 194: "IRC", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 515: "LPD", 543: "Klogin", 544: "Kshell",
    548: "AFP", 554: "RTSP", 587: "SMTP", 631: "IPP", 636: "LDAPS",
    873: "Rsync", 902: "VMware", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1434: "MSSQL",
    1521: "Oracle", 1723: "PPTP", 2049: "NFS", 2082: "cPanel",
    2083: "cPanel-SSL", 3306: "MySQL", 3389: "RDP", 3478: "STUN",
    5060: "SIP", 5061: "SIPS", 5222: "XMPP", 5228: "GCM",
    5432: "PostgreSQL", 5900: "VNC", 5938: "TeamViewer",
    6379: "Redis", 6443: "K8s-API", 6881: "BitTorrent",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Alt",
    9090: "Prometheus", 9200: "Elasticsearch", 9418: "Git",
    11211: "Memcached", 27017: "MongoDB", 27018: "MongoDB",
}


def _resolve_port(port_str: str, protocol: str = "tcp") -> str:
    if not port_str or port_str == "*":
        return ""
    try:
        port_num = int(port_str)
    except ValueError:
        return ""
    if port_num in _PORT_SERVICES:
        return _PORT_SERVICES[port_num]
    try:
        return socket.getservbyport(port_num, protocol.lower()).upper()
    except (OSError, OverflowError):
        return ""


def _is_public_ip(addr: str) -> bool:
    if not addr or addr == "*":
        return False
    try:
        ip = ipaddress.ip_address(addr)
        return ip.is_global
    except ValueError:
        return False


def _batch_geo_lookup(ips: list[str]) -> None:
    global _geo_cache
    uncached = [ip for ip in ips if ip not in _geo_cache and _is_public_ip(ip)]
    if not uncached:
        return
    # ip-api.com batch: max 100 per request
    for i in range(0, len(uncached), 100):
        batch = uncached[i:i + 100]
        payload = json.dumps(batch).encode("utf-8")
        req = urllib.request.Request(
            "http://ip-api.com/batch",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                results = json.loads(resp.read().decode("utf-8"))
            for entry in results:
                if entry.get("status") == "success":
                    ip = entry.get("query", "")
                    _geo_cache[ip] = {
                        "country": entry.get("country", ""),
                        "country_code": entry.get("countryCode", ""),
                    }
                elif "query" in entry:
                    _geo_cache[entry["query"]] = {"country": "", "country_code": ""}
        except Exception:
            # On failure, mark all as unknown to avoid re-fetching
            for ip in batch:
                if ip not in _geo_cache:
                    _geo_cache[ip] = {"country": "", "country_code": ""}


def _run_lsof() -> str:
    try:
        result = subprocess.run(
            ["lsof", "-i", "-n", "-P"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


def _split_addr_port(s: str) -> tuple[str, str]:
    s = s.strip()
    if not s:
        return ("", "")
    m = re.match(r"^\[(.+)\]:(\S+)$", s)
    if m:
        return (m.group(1), m.group(2))
    idx = s.rfind(":")
    if idx == -1:
        return (s, "")
    return (s[:idx], s[idx + 1 :])


def _parse_lsof(raw: str) -> list[dict]:
    connections = []
    lines = raw.strip().splitlines()

    for line in lines:
        if line.startswith("COMMAND"):
            continue
        parts = line.split()
        if len(parts) < 9:
            continue

        command = parts[0]
        try:
            pid = int(parts[1])
        except (ValueError, IndexError):
            continue
        user = parts[2]
        fd = parts[3]
        node = parts[7]
        name = " ".join(parts[8:])
        protocol = node if node in ("TCP", "UDP") else "TCP"

        local_addr, local_port = "", ""
        remote_addr, remote_port = "", ""
        state = ""

        state_match = re.search(r"\((\w[\w-]*)\)\s*$", name)
        if state_match:
            state = state_match.group(1)
            name_clean = name[: state_match.start()].strip()
        else:
            name_clean = name.strip()

        if "->" in name_clean:
            local_part, remote_part = name_clean.split("->", 1)
            local_addr, local_port = _split_addr_port(local_part)
            remote_addr, remote_port = _split_addr_port(remote_part)
        else:
            local_addr, local_port = _split_addr_port(name_clean)

        # Feature 2: Resolve port service names
        local_service = _resolve_port(local_port, protocol)
        remote_service = _resolve_port(remote_port, protocol)

        connections.append(
            {
                "pid": pid,
                "process": command,
                "user": user,
                "fd": fd,
                "protocol": protocol,
                "local_addr": local_addr,
                "local_port": local_port,
                "remote_addr": remote_addr,
                "remote_port": remote_port,
                "local_service": local_service,
                "remote_service": remote_service,
                "state": state,
                "bytes_in": 0,
                "bytes_out": 0,
                "rate_in": 0.0,
                "rate_out": 0.0,
            }
        )

    return connections


def _get_process_io(pid: int) -> dict | None:
    try:
        proc = psutil.Process(pid)
        if hasattr(proc, "io_counters"):
            try:
                io = proc.io_counters()
                return {
                    "bytes_in": getattr(io, "read_bytes", 0),
                    "bytes_out": getattr(io, "write_bytes", 0),
                }
            except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError):
                pass
        return None
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None


def _get_system_io() -> dict:
    counters = psutil.net_io_counters()
    return {
        "bytes_recv": counters.bytes_recv,
        "bytes_sent": counters.bytes_sent,
        "ts": time.monotonic(),
    }


def _enrich_with_psutil(connections: list[dict]) -> list[dict]:
    cache: dict[int, dict | None] = {}
    for conn in connections:
        pid = conn["pid"]
        if pid not in cache:
            try:
                proc = psutil.Process(pid)
                info = {
                    "full_name": proc.name(),
                    "cmdline": " ".join(proc.cmdline() or []),
                }
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                info = None
            cache[pid] = info
        info = cache[pid]
        if info:
            conn["full_name"] = info["full_name"]
            conn["cmdline"] = info["cmdline"]
        else:
            conn["full_name"] = conn["process"]
            conn["cmdline"] = ""
    return connections


def _try_nettop() -> dict[int, dict] | None:
    """Use nettop -J for clean CSV: processname.PID,bytes_in,bytes_out"""
    try:
        result = subprocess.run(
            ["nettop", "-P", "-L", "1", "-J", "bytes_in,bytes_out"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if result.returncode != 0:
            return None
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None

    data: dict[int, dict] = {}
    for line in result.stdout.strip().splitlines():
        # Skip header line: ",bytes_in,bytes_out,"
        if line.startswith(",") or "bytes_in" in line:
            continue
        parts = line.split(",")
        if len(parts) < 3:
            continue
        proc_field = parts[0].strip()
        # Extract PID from last ".digits" in "processname.PID"
        pid_match = re.search(r"\.(\d+)$", proc_field)
        if not pid_match:
            continue
        try:
            pid = int(pid_match.group(1))
            bytes_in = int(parts[1].strip())
            bytes_out = int(parts[2].strip())
        except ValueError:
            continue
        if pid in data:
            data[pid]["bytes_in"] += bytes_in
            data[pid]["bytes_out"] += bytes_out
        else:
            data[pid] = {"bytes_in": bytes_in, "bytes_out": bytes_out}

    return data if data else None


def _compute_rates(
    connections: list[dict], nettop_data: dict[int, dict] | None
) -> list[dict]:
    global _prev_per_process_io
    now = time.monotonic()
    current_io: dict[int, dict] = {}

    if nettop_data:
        current_io = nettop_data
    else:
        for conn in connections:
            pid = conn["pid"]
            if pid not in current_io:
                io = _get_process_io(pid)
                if io:
                    current_io[pid] = io

    for conn in connections:
        pid = conn["pid"]
        cur = current_io.get(pid)
        prev = _prev_per_process_io.get(pid)
        if cur:
            conn["bytes_in"] = cur["bytes_in"]
            conn["bytes_out"] = cur["bytes_out"]
        if cur and prev:
            elapsed = now - prev.get("ts", now)
            if elapsed > 0:
                conn["rate_in"] = round(
                    max(0, cur["bytes_in"] - prev["bytes_in"]) / elapsed, 1
                )
                conn["rate_out"] = round(
                    max(0, cur["bytes_out"] - prev["bytes_out"]) / elapsed, 1
                )

    _prev_per_process_io = {
        pid: {**vals, "ts": now} for pid, vals in current_io.items()
    }
    return connections


def _compute_system_rates() -> dict:
    global _prev_system_io
    current = _get_system_io()
    rx_rate = 0.0
    tx_rate = 0.0
    if _prev_system_io is not None:
        elapsed = current["ts"] - _prev_system_io["ts"]
        if elapsed > 0:
            rx_rate = max(
                0.0,
                round(
                    (current["bytes_recv"] - _prev_system_io["bytes_recv"]) / elapsed, 1
                ),
            )
            tx_rate = max(
                0.0,
                round(
                    (current["bytes_sent"] - _prev_system_io["bytes_sent"]) / elapsed, 1
                ),
            )
    _prev_system_io = current
    return {
        "total_rx": current["bytes_recv"],
        "total_tx": current["bytes_sent"],
        "rx_rate": rx_rate,
        "tx_rate": tx_rate,
    }


def _connection_key(c: dict) -> str:
    return f"{c['pid']}|{c['protocol']}|{c['local_addr']}:{c['local_port']}|{c['remote_addr']}:{c['remote_port']}"


def _sample() -> None:
    global _connections, _summary, _timestamp, _prev_connection_keys, _gone_connections
    raw = _run_lsof()
    connections = _parse_lsof(raw)
    connections = _enrich_with_psutil(connections)
    nettop_data = _try_nettop()
    connections = _compute_rates(connections, nettop_data)
    system_io = _compute_system_rates()

    # Feature 1: Append to rate history
    _rate_history.append({
        "rx_rate": system_io["rx_rate"],
        "tx_rate": system_io["tx_rate"],
        "ts": time.time(),
    })

    # Feature 5: New/Gone detection
    current_keys = set()
    key_to_conn: dict[str, dict] = {}
    for c in connections:
        k = _connection_key(c)
        current_keys.add(k)
        key_to_conn[k] = c

    new_keys = current_keys - _prev_connection_keys
    gone_keys = _prev_connection_keys - current_keys

    for c in connections:
        k = _connection_key(c)
        c["is_new"] = k in new_keys

    # Build gone list (limited info since connections are gone)
    gone_list = []
    for k in gone_keys:
        parts = k.split("|")
        if len(parts) >= 4:
            gone_list.append({
                "pid": parts[0],
                "protocol": parts[1],
                "local": parts[2],
                "remote": parts[3],
            })

    _prev_connection_keys = current_keys

    # Feature 4: Geo-IP lookup for remote addresses
    public_ips = list({
        c["remote_addr"] for c in connections
        if _is_public_ip(c["remote_addr"])
    })
    if public_ips:
        try:
            _batch_geo_lookup(public_ips)
        except Exception:
            pass

    for c in connections:
        ra = c["remote_addr"]
        if ra and ra != "*" and not _is_public_ip(ra):
            c["remote_country"] = "Local"
            c["remote_country_code"] = "LOCAL"
        elif ra in _geo_cache:
            c["remote_country"] = _geo_cache[ra].get("country", "")
            c["remote_country_code"] = _geo_cache[ra].get("country_code", "")
        else:
            c["remote_country"] = ""
            c["remote_country_code"] = ""

    unique_pids = {c["pid"] for c in connections}
    summary = {
        "total_connections": len(connections),
        "active_processes": len(unique_pids),
        "total_rx": system_io["total_rx"],
        "total_tx": system_io["total_tx"],
        "rx_rate": system_io["rx_rate"],
        "tx_rate": system_io["tx_rate"],
    }
    with _lock:
        _connections = connections
        _summary = summary
        _timestamp = time.time()
        _gone_connections = gone_list


def _background_loop() -> None:
    global _running
    while _running:
        try:
            _sample()
        except Exception:
            pass
        time.sleep(1)


def start_background_thread() -> None:
    global _running, _thread
    with _lock:
        if _running:
            return
        _running = True
    _thread = threading.Thread(target=_background_loop, daemon=True)
    _thread.start()


def get_connections_data() -> dict:
    with _lock:
        return {
            "connections": list(_connections),
            "summary": dict(_summary),
            "timestamp": _timestamp,
            "gone": list(_gone_connections),
        }


def get_history_data() -> list[dict]:
    with _lock:
        return list(_rate_history)


# ==========================================================================
# Frontend: HTML Template
# ==========================================================================

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NetStatX - Network Connection Monitor</title>
<style>
  :root {
    --bg-primary: #0f172a;
    --bg-secondary: rgba(30, 41, 59, 0.8);
    --border-color: rgba(148, 163, 184, 0.1);
    --border-hover: rgba(148, 163, 184, 0.25);
    --text-primary: #f1f5f9;
    --text-secondary: #94a3b8;
    --text-muted: #64748b;
    --accent: #38bdf8;
    --accent-dim: rgba(56, 189, 248, 0.15);
    --state-established: #4ade80;
    --state-listen: #60a5fa;
    --state-close-wait: #fb923c;
    --state-time-wait: #9ca3af;
    --row-even: rgba(30, 41, 59, 0.3);
    --row-hover: rgba(56, 189, 248, 0.07);
    --card-blur: 12px;
    --transition-speed: 0.2s;
    --font-sans: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    --font-mono: 'SF Mono', SFMono-Regular, ui-monospace, 'Cascadia Code', Menlo, Consolas, monospace;
    --rx-color: #38bdf8;
    --tx-color: #a78bfa;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; }
  body {
    font-family: var(--font-sans);
    background: var(--bg-primary);
    color: var(--text-primary);
    line-height: 1.5;
    overflow-x: hidden;
  }
  ::-webkit-scrollbar { width: 6px; height: 6px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: var(--text-muted); border-radius: 3px; }
  ::-webkit-scrollbar-thumb:hover { background: var(--text-secondary); }
  .app {
    display: flex; flex-direction: column; min-height: 100vh;
    padding: 0 24px 24px; max-width: 1600px; margin: 0 auto;
  }
  header {
    display: flex; align-items: center; justify-content: space-between;
    padding: 20px 0; flex-shrink: 0;
  }
  .logo-group { display: flex; align-items: center; gap: 12px; }
  .logo-group h1 { font-size: 1.4rem; font-weight: 700; letter-spacing: -0.02em; }
  .logo-group h1 span { color: var(--accent); }
  .status-indicator { display: flex; align-items: center; gap: 8px; font-size: 0.8rem; color: var(--text-secondary); }
  .status-dot {
    width: 8px; height: 8px; border-radius: 50%;
    background: var(--state-established);
    box-shadow: 0 0 6px var(--state-established);
    animation: pulse-dot 2s ease-in-out infinite;
  }
  .status-dot.error { background: #f87171; box-shadow: 0 0 6px #f87171; animation: none; }
  @keyframes pulse-dot {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.5; transform: scale(0.85); }
  }
  .last-updated { font-size: 0.75rem; color: var(--text-muted); }
  .summary-row {
    display: grid; grid-template-columns: repeat(4, 1fr);
    gap: 16px; margin-bottom: 20px; flex-shrink: 0;
  }
  .card {
    background: var(--bg-secondary); border: 1px solid var(--border-color);
    border-radius: 12px; padding: 20px;
    backdrop-filter: blur(var(--card-blur)); -webkit-backdrop-filter: blur(var(--card-blur));
    transition: border-color var(--transition-speed) ease, transform var(--transition-speed) ease;
  }
  .card:hover { border-color: var(--border-hover); transform: translateY(-1px); }
  .card-label {
    font-size: 0.78rem; color: var(--text-muted);
    text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 6px;
  }
  .card-value { font-size: 1.6rem; font-weight: 700; line-height: 1.2; }
  .card-sub { font-size: 0.75rem; color: var(--text-secondary); margin-top: 4px; font-family: var(--font-mono); }

  /* Feature 1: Sparkline chart */
  .chart-container {
    background: var(--bg-secondary); border: 1px solid var(--border-color);
    border-radius: 12px; padding: 16px 20px 12px;
    margin-bottom: 20px; position: relative;
    backdrop-filter: blur(var(--card-blur)); -webkit-backdrop-filter: blur(var(--card-blur));
  }
  .chart-header {
    display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 8px;
  }
  .chart-title { font-size: 0.78rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .chart-legend { display: flex; gap: 16px; }
  .chart-legend-item { display: flex; align-items: center; gap: 6px; font-size: 0.75rem; color: var(--text-secondary); }
  .chart-legend-dot { width: 8px; height: 8px; border-radius: 50%; }
  .chart-legend-dot.rx { background: var(--rx-color); }
  .chart-legend-dot.tx { background: var(--tx-color); }
  .chart-peak { font-family: var(--font-mono); font-size: 0.72rem; color: var(--text-muted); }
  .chart-svg { width: 100%; height: 80px; display: block; }

  .filter-bar { display: flex; gap: 12px; margin-bottom: 16px; flex-shrink: 0; flex-wrap: wrap; align-items: center; }
  .filter-bar input, .filter-bar select {
    background: var(--bg-secondary); border: 1px solid var(--border-color);
    border-radius: 8px; padding: 10px 14px; color: var(--text-primary);
    font-size: 0.85rem; font-family: var(--font-sans); outline: none;
    transition: border-color var(--transition-speed) ease;
    backdrop-filter: blur(var(--card-blur)); -webkit-backdrop-filter: blur(var(--card-blur));
  }
  .filter-bar input:focus, .filter-bar select:focus { border-color: var(--accent); }
  .filter-bar input { flex: 1; min-width: 220px; }
  .filter-bar select {
    min-width: 150px; cursor: pointer; -webkit-appearance: none; appearance: none;
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%2394a3b8' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M6 9l6 6 6-6'/%3E%3C/svg%3E");
    background-repeat: no-repeat; background-position: right 12px center; padding-right: 32px;
  }
  .filter-bar select option { background: #1e293b; color: var(--text-primary); }

  /* Feature 3 & 6: Toggle and export buttons */
  .btn-toggle, .btn-export {
    background: var(--bg-secondary); border: 1px solid var(--border-color);
    border-radius: 8px; padding: 10px 16px; color: var(--text-secondary);
    font-size: 0.82rem; font-family: var(--font-sans); cursor: pointer;
    transition: all var(--transition-speed) ease; white-space: nowrap;
  }
  .btn-toggle:hover, .btn-export:hover { border-color: var(--accent); color: var(--text-primary); }
  .btn-toggle.active { background: var(--accent-dim); border-color: var(--accent); color: var(--accent); }

  .table-wrapper {
    flex: 1; min-height: 0; background: var(--bg-secondary);
    border: 1px solid var(--border-color); border-radius: 12px;
    backdrop-filter: blur(var(--card-blur)); -webkit-backdrop-filter: blur(var(--card-blur));
    display: flex; flex-direction: column; overflow: hidden;
  }
  .table-scroll { flex: 1; overflow: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
  thead {
    position: sticky; top: 0; z-index: 2;
    background: rgba(15, 23, 42, 0.95); backdrop-filter: blur(8px);
  }
  thead th {
    padding: 12px 14px; text-align: left; font-weight: 600;
    color: var(--text-secondary); font-size: 0.75rem;
    text-transform: uppercase; letter-spacing: 0.05em;
    cursor: pointer; user-select: none; white-space: nowrap;
    border-bottom: 1px solid var(--border-color);
    transition: color var(--transition-speed) ease;
  }
  thead th:hover { color: var(--accent); }
  thead th.sorted { color: var(--accent); }
  thead th .sort-arrow {
    display: inline-block; margin-left: 4px; font-size: 0.65rem;
    opacity: 0; transition: opacity var(--transition-speed) ease;
  }
  thead th.sorted .sort-arrow { opacity: 1; }
  tbody tr {
    border-bottom: 1px solid rgba(148, 163, 184, 0.05);
    transition: background var(--transition-speed) ease; cursor: pointer;
  }
  tbody tr:nth-child(even) { background: var(--row-even); }
  tbody tr:hover { background: var(--row-hover); }
  tbody td { padding: 10px 14px; white-space: nowrap; vertical-align: top; }
  .col-process { min-width: 130px; font-weight: 500; }
  .col-pid { min-width: 60px; font-family: var(--font-mono); font-size: 0.78rem; color: var(--text-secondary); }
  .col-proto { min-width: 55px; }
  .col-local, .col-remote { min-width: 180px; font-family: var(--font-mono); font-size: 0.78rem; }
  .col-state { min-width: 100px; }
  .col-rx, .col-tx, .col-rxs, .col-txs {
    min-width: 80px; font-family: var(--font-mono); font-size: 0.78rem; text-align: right;
  }
  .state-badge {
    display: inline-block; padding: 2px 8px; border-radius: 4px;
    font-size: 0.72rem; font-weight: 600; letter-spacing: 0.03em;
  }
  .state-ESTABLISHED { color: var(--state-established); background: rgba(74, 222, 128, 0.1); }
  .state-LISTEN { color: var(--state-listen); background: rgba(96, 165, 250, 0.1); }
  .state-CLOSE_WAIT { color: var(--state-close-wait); background: rgba(251, 146, 60, 0.1); }
  .state-TIME_WAIT { color: var(--state-time-wait); background: rgba(156, 163, 175, 0.1); }
  .row-details { overflow: hidden; max-height: 0; transition: max-height 0.3s ease; }
  .row-details.open { max-height: 120px; }
  .row-details-inner {
    padding: 8px 14px 14px; display: flex; gap: 32px;
    font-size: 0.78rem; color: var(--text-secondary);
  }
  .row-details-inner .detail-item { display: flex; gap: 6px; }
  .row-details-inner .detail-label {
    color: var(--text-muted); font-weight: 600;
    text-transform: uppercase; font-size: 0.7rem; letter-spacing: 0.04em;
  }
  .row-details-inner .detail-value {
    font-family: var(--font-mono); font-size: 0.78rem;
    word-break: break-all; white-space: normal;
  }
  .proto-badge {
    display: inline-block; padding: 1px 6px; border-radius: 3px;
    font-size: 0.7rem; font-weight: 600; letter-spacing: 0.04em;
  }
  .proto-TCP { color: var(--accent); background: var(--accent-dim); }
  .proto-UDP { color: #c084fc; background: rgba(192, 132, 252, 0.12); }
  .empty-state {
    display: flex; align-items: center; justify-content: center;
    padding: 60px 20px; color: var(--text-muted); font-size: 0.9rem;
  }

  /* Feature 2: Port service label */
  .service-label { color: var(--text-muted); font-size: 0.72rem; margin-left: 4px; font-family: var(--font-sans); }

  /* Feature 4: Geo flag */
  .geo-flag { margin-right: 4px; font-size: 0.9rem; }

  /* Feature 5: New/gone badges */
  @keyframes flash-new {
    0% { background: rgba(74, 222, 128, 0.25); }
    100% { background: transparent; }
  }
  tr.row-new { animation: flash-new 2s ease-out; }
  .badge-new {
    display: inline-block; padding: 1px 6px; border-radius: 4px;
    font-size: 0.65rem; font-weight: 700; letter-spacing: 0.04em;
    color: var(--state-established); background: rgba(74, 222, 128, 0.15);
    margin-left: 6px; vertical-align: middle;
  }
  .toast-container {
    position: fixed; bottom: 24px; right: 24px; z-index: 1000;
    display: flex; flex-direction: column; gap: 8px;
  }
  .toast {
    background: rgba(30, 41, 59, 0.95); border: 1px solid var(--border-color);
    border-radius: 8px; padding: 10px 16px; color: var(--text-secondary);
    font-size: 0.82rem; backdrop-filter: blur(8px);
    animation: toast-in 0.3s ease-out;
    transition: opacity 0.3s ease;
  }
  @keyframes toast-in {
    from { opacity: 0; transform: translateY(10px); }
    to { opacity: 1; transform: translateY(0); }
  }

  /* Feature 3: Process group rows */
  .group-header {
    background: rgba(56, 189, 248, 0.05) !important; cursor: pointer !important;
  }
  .group-header:hover { background: rgba(56, 189, 248, 0.1) !important; }
  .group-header td { font-weight: 600; padding: 12px 14px; }
  .group-toggle { display: inline-block; margin-right: 8px; font-size: 0.7rem; transition: transform 0.2s; }
  .group-toggle.open { transform: rotate(90deg); }
  .group-count {
    display: inline-block; padding: 1px 8px; border-radius: 10px;
    font-size: 0.7rem; font-weight: 600; color: var(--accent);
    background: var(--accent-dim); margin-left: 8px;
  }

  @media (max-width: 900px) {
    .summary-row { grid-template-columns: repeat(2, 1fr); }
    .app { padding: 0 12px 12px; }
  }
  @media (max-width: 500px) {
    .summary-row { grid-template-columns: 1fr; }
    .filter-bar { flex-direction: column; }
    .filter-bar input, .filter-bar select { min-width: 0; width: 100%; }
  }
</style>
</head>
<body>
<div class="app">
  <header>
    <div class="logo-group">
      <h1>Net<span>StatX</span></h1>
      <div class="status-indicator">
        <div class="status-dot" id="statusDot"></div>
        <span id="statusText">Connected</span>
      </div>
    </div>
    <span class="last-updated" id="lastUpdated">Waiting for data...</span>
  </header>
  <div class="summary-row">
    <div class="card">
      <div class="card-label">Total Connections</div>
      <div class="card-value" id="totalConns">0</div>
    </div>
    <div class="card">
      <div class="card-label">Active Processes</div>
      <div class="card-value" id="activeProcs">0</div>
    </div>
    <div class="card">
      <div class="card-label">Total Traffic</div>
      <div class="card-value" id="totalTraffic">-</div>
      <div class="card-sub" id="totalTrafficSub"></div>
    </div>
    <div class="card">
      <div class="card-label">Current Rate</div>
      <div class="card-value" id="currentRate">-</div>
      <div class="card-sub" id="currentRateSub"></div>
    </div>
  </div>

  <!-- Feature 1: Sparkline chart -->
  <div class="chart-container">
    <div class="chart-header">
      <span class="chart-title">Bandwidth (60s)</span>
      <div class="chart-legend">
        <div class="chart-legend-item"><div class="chart-legend-dot rx"></div>RX</div>
        <div class="chart-legend-item"><div class="chart-legend-dot tx"></div>TX</div>
        <span class="chart-peak" id="chartPeak"></span>
      </div>
    </div>
    <svg class="chart-svg" id="chartSvg" preserveAspectRatio="none"></svg>
  </div>

  <div class="filter-bar">
    <input type="text" id="searchInput" placeholder="Filter by process, port, or address..." autocomplete="off" spellcheck="false" />
    <select id="protoFilter">
      <option value="">All Protocols</option>
      <option value="TCP">TCP</option>
      <option value="UDP">UDP</option>
    </select>
    <select id="stateFilter">
      <option value="">All States</option>
      <option value="ESTABLISHED">ESTABLISHED</option>
      <option value="LISTEN">LISTEN</option>
      <option value="CLOSE_WAIT">CLOSE_WAIT</option>
      <option value="TIME_WAIT">TIME_WAIT</option>
      <option value="SYN_SENT">SYN_SENT</option>
      <option value="SYN_RECV">SYN_RECV</option>
      <option value="FIN_WAIT1">FIN_WAIT1</option>
      <option value="FIN_WAIT2">FIN_WAIT2</option>
      <option value="LAST_ACK">LAST_ACK</option>
      <option value="CLOSING">CLOSING</option>
    </select>
    <button class="btn-toggle" id="groupToggle">Group by Process</button>
    <button class="btn-export" id="exportBtn">&#11123; Export CSV</button>
  </div>
  <div class="table-wrapper">
    <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th class="col-process" data-key="name">Process <span class="sort-arrow"></span></th>
            <th class="col-pid" data-key="pid">PID <span class="sort-arrow"></span></th>
            <th class="col-proto" data-key="proto">Proto <span class="sort-arrow"></span></th>
            <th class="col-local" data-key="local">Local Address <span class="sort-arrow"></span></th>
            <th class="col-remote" data-key="remote">Remote Address <span class="sort-arrow"></span></th>
            <th class="col-state" data-key="state">State <span class="sort-arrow"></span></th>
            <th class="col-rx" data-key="rx">RX <span class="sort-arrow"></span></th>
            <th class="col-tx" data-key="tx">TX <span class="sort-arrow"></span></th>
            <th class="col-rxs" data-key="rx_rate">RX/s <span class="sort-arrow"></span></th>
            <th class="col-txs" data-key="tx_rate">TX/s <span class="sort-arrow"></span></th>
          </tr>
        </thead>
        <tbody id="connBody"></tbody>
      </table>
      <div class="empty-state" id="emptyState" style="display:none;">No connections found</div>
    </div>
  </div>
</div>
<div class="toast-container" id="toastContainer"></div>
<script>
(function () {
  "use strict";
  var connections = [];
  var sortKey = "name";
  var sortAsc = true;
  var expandedRows = new Set();
  var groupMode = false;
  var expandedGroups = new Set();
  var historyData = [];
  var newBadgeTimers = {};
  var dom = {
    body: document.getElementById("connBody"),
    empty: document.getElementById("emptyState"),
    totalConns: document.getElementById("totalConns"),
    activeProcs: document.getElementById("activeProcs"),
    totalTraffic: document.getElementById("totalTraffic"),
    totalTrafficSub: document.getElementById("totalTrafficSub"),
    currentRate: document.getElementById("currentRate"),
    currentRateSub: document.getElementById("currentRateSub"),
    lastUpdated: document.getElementById("lastUpdated"),
    statusDot: document.getElementById("statusDot"),
    statusText: document.getElementById("statusText"),
    searchInput: document.getElementById("searchInput"),
    protoFilter: document.getElementById("protoFilter"),
    stateFilter: document.getElementById("stateFilter"),
    chartSvg: document.getElementById("chartSvg"),
    chartPeak: document.getElementById("chartPeak"),
    groupToggle: document.getElementById("groupToggle"),
    exportBtn: document.getElementById("exportBtn"),
    toastContainer: document.getElementById("toastContainer"),
  };

  function formatBytes(b) {
    if (b == null || isNaN(b)) return "-";
    if (b === 0) return "0 B";
    var u = ["B","KB","MB","GB","TB"];
    var i = Math.min(Math.floor(Math.log(b)/Math.log(1024)), u.length-1);
    var v = b / Math.pow(1024, i);
    return (i === 0 ? v : v.toFixed(1)) + " " + u[i];
  }
  function formatRate(b) {
    if (b == null || isNaN(b)) return "-";
    if (b === 0) return "0 B/s";
    var u = ["B/s","KB/s","MB/s","GB/s"];
    var i = Math.min(Math.floor(Math.log(b)/Math.log(1024)), u.length-1);
    var v = b / Math.pow(1024, i);
    return (i === 0 ? v : v.toFixed(1)) + " " + u[i];
  }
  function esc(s) { var d = document.createElement("div"); d.textContent = s; return d.innerHTML; }

  // Feature 4: Country code to flag emoji
  function countryToFlag(code) {
    if (!code || code === "LOCAL") return "";
    var chars = code.toUpperCase().split("");
    return chars.map(function(c) { return String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 65); }).join("");
  }

  function compareVal(a, b, k) {
    var va = a[k], vb = b[k];
    if (va == null) va = "";
    if (vb == null) vb = "";
    if (typeof va === "number" && typeof vb === "number") return va - vb;
    return String(va).localeCompare(String(vb), undefined, {numeric:true, sensitivity:"base"});
  }
  function sortData(d) {
    var s = d.slice();
    s.sort(function(a,b){ var c = compareVal(a,b,sortKey); return sortAsc ? c : -c; });
    return s;
  }
  function filterData(d) {
    var search = dom.searchInput.value.toLowerCase().trim();
    var proto = dom.protoFilter.value;
    var state = dom.stateFilter.value;
    return d.filter(function(c) {
      if (proto && (c.proto||"").toUpperCase() !== proto) return false;
      if (state && (c.state||"").toUpperCase() !== state) return false;
      if (search) {
        var h = [c.name, String(c.pid), c.proto, c.local, c.remote, c.state, c.local_service||"", c.remote_service||""].join(" ").toLowerCase();
        if (h.indexOf(search) === -1) return false;
      }
      return true;
    });
  }
  function rowId(c) { return [c.pid, c.proto, c.local, c.remote, c.fd].join("|"); }

  // Feature 2: Format address with service label
  function formatAddr(addr, service) {
    var h = esc(addr || "-");
    if (service) {
      h += ' <span class="service-label">' + esc(service) + '</span>';
    }
    return h;
  }

  // Feature 4: Format remote address with geo flag
  function formatRemote(addr, service, countryCode) {
    var flag = "";
    if (countryCode === "LOCAL") {
      flag = '<span class="geo-flag" title="Private/Local">\u{1F3E0}</span>';
    } else if (countryCode) {
      var emoji = countryToFlag(countryCode);
      if (emoji) flag = '<span class="geo-flag" title="' + esc(countryCode) + '">' + emoji + '</span>';
    }
    var h = flag + esc(addr || "-");
    if (service) {
      h += ' <span class="service-label">' + esc(service) + '</span>';
    }
    return h;
  }

  // Feature 1: Render sparkline chart
  function renderChart() {
    var svg = dom.chartSvg;
    var w = svg.clientWidth || svg.getBoundingClientRect().width || 600;
    var h = 80;
    svg.setAttribute("viewBox", "0 0 " + w + " " + h);

    if (historyData.length < 2) {
      svg.innerHTML = '<text x="' + (w/2) + '" y="' + (h/2) + '" text-anchor="middle" fill="#64748b" font-size="12">Collecting data...</text>';
      dom.chartPeak.textContent = "";
      return;
    }

    var maxVal = 1;
    historyData.forEach(function(d) {
      if (d.rx_rate > maxVal) maxVal = d.rx_rate;
      if (d.tx_rate > maxVal) maxVal = d.tx_rate;
    });
    maxVal *= 1.1; // 10% headroom

    var points = historyData.length;
    var stepX = w / (60 - 1); // Always scale to 60 slots
    var offsetX = (60 - points) * stepX;

    function buildPath(key) {
      var d = "M";
      historyData.forEach(function(pt, i) {
        var x = offsetX + i * stepX;
        var y = h - (pt[key] / maxVal) * (h - 4) - 2;
        d += (i === 0 ? "" : " L") + x.toFixed(1) + " " + y.toFixed(1);
      });
      return d;
    }
    function buildArea(key) {
      var d = buildPath(key);
      var lastX = offsetX + (points - 1) * stepX;
      var firstX = offsetX;
      d += " L" + lastX.toFixed(1) + " " + h + " L" + firstX.toFixed(1) + " " + h + " Z";
      return d;
    }

    var rxLine = buildPath("rx_rate");
    var txLine = buildPath("tx_rate");
    var rxArea = buildArea("rx_rate");
    var txArea = buildArea("tx_rate");

    svg.innerHTML =
      '<defs>' +
        '<linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">' +
          '<stop offset="0%" stop-color="#38bdf8" stop-opacity="0.3"/>' +
          '<stop offset="100%" stop-color="#38bdf8" stop-opacity="0.02"/>' +
        '</linearGradient>' +
        '<linearGradient id="txGrad" x1="0" y1="0" x2="0" y2="1">' +
          '<stop offset="0%" stop-color="#a78bfa" stop-opacity="0.3"/>' +
          '<stop offset="100%" stop-color="#a78bfa" stop-opacity="0.02"/>' +
        '</linearGradient>' +
      '</defs>' +
      '<path d="' + rxArea + '" fill="url(#rxGrad)"/>' +
      '<path d="' + txArea + '" fill="url(#txGrad)"/>' +
      '<path d="' + rxLine + '" fill="none" stroke="#38bdf8" stroke-width="1.5" stroke-linejoin="round"/>' +
      '<path d="' + txLine + '" fill="none" stroke="#a78bfa" stroke-width="1.5" stroke-linejoin="round"/>';

    dom.chartPeak.textContent = "Peak: " + formatRate(maxVal / 1.1);
  }

  // Feature 5: Show toast notification
  function showToast(msg) {
    var el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    dom.toastContainer.appendChild(el);
    setTimeout(function() {
      el.style.opacity = "0";
      setTimeout(function() { el.remove(); }, 300);
    }, 3000);
  }

  // Feature 3: Render grouped view
  function renderGrouped(filtered) {
    var groups = {};
    var groupOrder = [];
    filtered.forEach(function(c) {
      var name = c.name || "-";
      if (!groups[name]) { groups[name] = []; groupOrder.push(name); }
      groups[name].push(c);
    });

    // Sort group order by sortKey (aggregate)
    groupOrder.sort(function(a, b) {
      var ga = groups[a], gb = groups[b];
      var va, vb;
      if (sortKey === "name") { va = a; vb = b; }
      else if (sortKey === "rx") { va = ga.reduce(function(s,c){return s+c.rx;},0); vb = gb.reduce(function(s,c){return s+c.rx;},0); }
      else if (sortKey === "tx") { va = ga.reduce(function(s,c){return s+c.tx;},0); vb = gb.reduce(function(s,c){return s+c.tx;},0); }
      else if (sortKey === "rx_rate") { va = ga.reduce(function(s,c){return s+c.rx_rate;},0); vb = gb.reduce(function(s,c){return s+c.rx_rate;},0); }
      else if (sortKey === "tx_rate") { va = ga.reduce(function(s,c){return s+c.tx_rate;},0); vb = gb.reduce(function(s,c){return s+c.tx_rate;},0); }
      else { va = a; vb = b; }
      if (typeof va === "number" && typeof vb === "number") {
        return sortAsc ? va - vb : vb - va;
      }
      var c = String(va).localeCompare(String(vb), undefined, {numeric:true, sensitivity:"base"});
      return sortAsc ? c : -c;
    });

    var frag = document.createDocumentFragment();
    groupOrder.forEach(function(name) {
      var items = groups[name];
      var isExp = expandedGroups.has(name);
      var totalRx = 0, totalTx = 0, totalRxRate = 0, totalTxRate = 0;
      items.forEach(function(c) {
        totalRx += c.rx; totalTx += c.tx;
        totalRxRate += c.rx_rate; totalTxRate += c.tx_rate;
      });

      var tr = document.createElement("tr");
      tr.className = "group-header";
      tr.innerHTML =
        '<td class="col-process" colspan="6">' +
          '<span class="group-toggle' + (isExp ? ' open' : '') + '">\u25B6</span>' +
          esc(name) +
          '<span class="group-count">' + items.length + ' conn' + (items.length !== 1 ? 's' : '') + '</span>' +
        '</td>' +
        '<td class="col-rx">' + formatBytes(totalRx) + '</td>' +
        '<td class="col-tx">' + formatBytes(totalTx) + '</td>' +
        '<td class="col-rxs">' + formatRate(totalRxRate) + '</td>' +
        '<td class="col-txs">' + formatRate(totalTxRate) + '</td>';
      tr.addEventListener("click", function() {
        if (expandedGroups.has(name)) expandedGroups.delete(name); else expandedGroups.add(name);
        render();
      });
      frag.appendChild(tr);

      if (isExp) {
        var sorted = sortData(items);
        sorted.forEach(function(c) {
          var id = rowId(c);
          var su = (c.state||"").toUpperCase().replace(/\s+/g,"_");
          var pu = (c.proto||"").toUpperCase();
          var ctr = document.createElement("tr");
          ctr.dataset.rid = id;
          if (c.is_new) ctr.className = "row-new";
          ctr.innerHTML =
            '<td class="col-process" style="padding-left:36px;">' + esc(c.name||"-") +
              (c.is_new ? ' <span class="badge-new">NEW</span>' : '') + '</td>' +
            '<td class="col-pid">' + esc(String(c.pid!=null?c.pid:"-")) + '</td>' +
            '<td class="col-proto"><span class="proto-badge proto-' + esc(pu) + '">' + esc(pu||"-") + '</span></td>' +
            '<td class="col-local">' + formatAddr(c.local, c.local_service) + '</td>' +
            '<td class="col-remote">' + formatRemote(c.remote, c.remote_service, c.remote_country_code) + '</td>' +
            '<td class="col-state"><span class="state-badge state-' + esc(su) + '">' + esc(su||"-") + '</span></td>' +
            '<td class="col-rx">' + formatBytes(c.rx) + '</td>' +
            '<td class="col-tx">' + formatBytes(c.tx) + '</td>' +
            '<td class="col-rxs">' + formatRate(c.rx_rate) + '</td>' +
            '<td class="col-txs">' + formatRate(c.tx_rate) + '</td>';
          ctr.addEventListener("click", function(e) { e.stopPropagation(); toggleRow(id); });
          frag.appendChild(ctr);

          // Detail row
          var isDetExp = expandedRows.has(id);
          var trD = document.createElement("tr");
          trD.dataset.ridDetail = id;
          var tdD = document.createElement("td");
          tdD.colSpan = 10; tdD.style.padding = "0";
          var div = document.createElement("div");
          div.className = "row-details" + (isDetExp ? " open" : "");
          div.innerHTML =
            '<div class="row-details-inner">' +
              '<div class="detail-item"><span class="detail-label">FD</span> <span class="detail-value">' + esc(String(c.fd!=null?c.fd:"-")) + '</span></div>' +
              '<div class="detail-item"><span class="detail-label">User</span> <span class="detail-value">' + esc(c.user||"-") + '</span></div>' +
              '<div class="detail-item"><span class="detail-label">Command</span> <span class="detail-value">' + esc(c.cmdline||c.name||"-") + '</span></div>' +
            '</div>';
          tdD.appendChild(div); trD.appendChild(tdD); trD.style.cursor="default";
          frag.appendChild(trD);
        });
      }
    });
    return frag;
  }

  function render() {
    var filtered = filterData(connections);
    var sorted = sortData(filtered);
    dom.totalConns.textContent = connections.length;
    var procSet = new Set();
    connections.forEach(function(c){ if(c.name) procSet.add(c.name); });
    dom.activeProcs.textContent = procSet.size;

    if (sorted.length === 0) {
      dom.body.innerHTML = "";
      dom.empty.style.display = "flex";
    } else {
      dom.empty.style.display = "none";

      if (groupMode) {
        var frag = renderGrouped(filtered);
        dom.body.innerHTML = "";
        dom.body.appendChild(frag);
      } else {
        var frag = document.createDocumentFragment();
        sorted.forEach(function(c) {
          var id = rowId(c);
          var isExp = expandedRows.has(id);
          var su = (c.state||"").toUpperCase().replace(/\s+/g,"_");
          var pu = (c.proto||"").toUpperCase();
          var tr = document.createElement("tr");
          tr.dataset.rid = id;
          if (c.is_new) tr.className = "row-new";
          tr.innerHTML =
            '<td class="col-process">'+esc(c.name||"-")+
              (c.is_new ? ' <span class="badge-new">NEW</span>' : '') + '</td>'+
            '<td class="col-pid">'+esc(String(c.pid!=null?c.pid:"-"))+'</td>'+
            '<td class="col-proto"><span class="proto-badge proto-'+esc(pu)+'">'+esc(pu||"-")+'</span></td>'+
            '<td class="col-local">' + formatAddr(c.local, c.local_service) + '</td>'+
            '<td class="col-remote">' + formatRemote(c.remote, c.remote_service, c.remote_country_code) + '</td>'+
            '<td class="col-state"><span class="state-badge state-'+esc(su)+'">'+esc(su||"-")+'</span></td>'+
            '<td class="col-rx">'+formatBytes(c.rx)+'</td>'+
            '<td class="col-tx">'+formatBytes(c.tx)+'</td>'+
            '<td class="col-rxs">'+formatRate(c.rx_rate)+'</td>'+
            '<td class="col-txs">'+formatRate(c.tx_rate)+'</td>';
          tr.addEventListener("click", function(){ toggleRow(id); });
          frag.appendChild(tr);
          var trD = document.createElement("tr");
          trD.dataset.ridDetail = id;
          var tdD = document.createElement("td");
          tdD.colSpan = 10; tdD.style.padding = "0";
          var div = document.createElement("div");
          div.className = "row-details" + (isExp ? " open" : "");
          div.innerHTML =
            '<div class="row-details-inner">'+
              '<div class="detail-item"><span class="detail-label">FD</span> <span class="detail-value">'+esc(String(c.fd!=null?c.fd:"-"))+'</span></div>'+
              '<div class="detail-item"><span class="detail-label">User</span> <span class="detail-value">'+esc(c.user||"-")+'</span></div>'+
              '<div class="detail-item"><span class="detail-label">Command</span> <span class="detail-value">'+esc(c.cmdline||c.name||"-")+'</span></div>'+
            '</div>';
          tdD.appendChild(div); trD.appendChild(tdD); trD.style.cursor="default";
          frag.appendChild(trD);
        });
        dom.body.innerHTML = "";
        dom.body.appendChild(frag);
      }
    }
    document.querySelectorAll("thead th").forEach(function(th) {
      var k = th.dataset.key, arr = th.querySelector(".sort-arrow");
      if (k === sortKey) { th.classList.add("sorted"); arr.textContent = sortAsc ? "\u25B2" : "\u25BC"; }
      else { th.classList.remove("sorted"); arr.textContent = ""; }
    });

    renderChart();
  }

  function toggleRow(id) {
    if (expandedRows.has(id)) expandedRows.delete(id); else expandedRows.add(id);
    document.querySelectorAll("tr[data-rid-detail='"+CSS.escape(id)+"'] .row-details").forEach(function(el){
      el.classList.toggle("open");
    });
  }

  document.querySelectorAll("thead th").forEach(function(th) {
    th.addEventListener("click", function() {
      var k = th.dataset.key; if (!k) return;
      if (sortKey === k) sortAsc = !sortAsc; else { sortKey = k; sortAsc = true; }
      render();
    });
  });
  dom.searchInput.addEventListener("input", render);
  dom.protoFilter.addEventListener("change", render);
  dom.stateFilter.addEventListener("change", render);

  // Feature 3: Group toggle
  dom.groupToggle.addEventListener("click", function() {
    groupMode = !groupMode;
    dom.groupToggle.classList.toggle("active", groupMode);
    render();
  });

  // Feature 6: Export CSV
  dom.exportBtn.addEventListener("click", function() {
    var filtered = filterData(connections);
    var sorted = sortData(filtered);
    var headers = ["Process","PID","Protocol","Local Address","Remote Address","State","RX","TX","RX/s","TX/s"];
    var rows = [headers.join(",")];
    sorted.forEach(function(c) {
      rows.push([
        '"' + (c.name||"").replace(/"/g,'""') + '"',
        c.pid,
        c.proto,
        '"' + (c.local||"").replace(/"/g,'""') + '"',
        '"' + (c.remote||"").replace(/"/g,'""') + '"',
        c.state,
        c.rx,
        c.tx,
        c.rx_rate,
        c.tx_rate
      ].join(","));
    });
    var csv = rows.join("\n");
    var blob = new Blob([csv], {type: "text/csv;charset=utf-8;"});
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    var now = new Date();
    var pad = function(n) { return n < 10 ? "0"+n : n; };
    var fname = "netstatx-" + now.getFullYear() + "-" + pad(now.getMonth()+1) + "-" + pad(now.getDate()) +
      "-" + pad(now.getHours()) + pad(now.getMinutes()) + pad(now.getSeconds()) + ".csv";
    a.href = url; a.download = fname;
    document.body.appendChild(a); a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  });

  var fetchErrors = 0;
  function fetchData() {
    fetch("/api/connections").then(function(r) {
      if (!r.ok) throw new Error("HTTP "+r.status);
      return r.json();
    }).then(function(data) {
      fetchErrors = 0;
      var summary = data.summary || {};
      var conns = data.connections || [];
      var gone = data.gone || [];

      connections = conns.map(function(c) {
        var la = c.local_addr || "";
        var lp = c.local_port || "";
        var ra = c.remote_addr || "";
        var rp = c.remote_port || "";
        return {
          name: c.process || c.full_name || "-",
          pid: c.pid,
          proto: c.protocol || "TCP",
          local: la + (lp ? ":" + lp : ""),
          remote: ra + (rp ? ":" + rp : ""),
          state: c.state || "",
          rx: c.bytes_in || 0,
          tx: c.bytes_out || 0,
          rx_rate: c.rate_in || 0,
          tx_rate: c.rate_out || 0,
          fd: c.fd || "-",
          user: c.user || "-",
          cmdline: c.cmdline || "",
          is_new: c.is_new || false,
          local_service: c.local_service || "",
          remote_service: c.remote_service || "",
          remote_country: c.remote_country || "",
          remote_country_code: c.remote_country_code || ""
        };
      });

      // Feature 5: Toast for gone connections
      if (gone.length > 0) {
        showToast(gone.length + " connection" + (gone.length !== 1 ? "s" : "") + " closed");
      }

      dom.totalTraffic.innerHTML = formatBytes((summary.total_rx||0) + (summary.total_tx||0));
      dom.totalTrafficSub.textContent = "RX " + formatBytes(summary.total_rx||0) + "  /  TX " + formatBytes(summary.total_tx||0);
      dom.currentRate.innerHTML = formatRate((summary.rx_rate||0) + (summary.tx_rate||0));
      dom.currentRateSub.textContent = "RX " + formatRate(summary.rx_rate||0) + "  /  TX " + formatRate(summary.tx_rate||0);
      dom.statusDot.classList.remove("error");
      dom.statusText.textContent = "Connected";
      dom.lastUpdated.textContent = "Updated " + new Date().toLocaleTimeString();
      render();
    }).catch(function() {
      fetchErrors++;
      if (fetchErrors >= 2) {
        dom.statusDot.classList.add("error");
        dom.statusText.textContent = "Disconnected";
        dom.lastUpdated.textContent = "Connection lost - retrying...";
      }
    });
  }

  // Feature 1: Fetch history data for sparkline
  function fetchHistory() {
    fetch("/api/history").then(function(r) {
      if (!r.ok) throw new Error("HTTP "+r.status);
      return r.json();
    }).then(function(data) {
      historyData = data || [];
      renderChart();
    }).catch(function() {});
  }

  fetchData();
  fetchHistory();
  setInterval(fetchData, 1500);
  setInterval(fetchHistory, 1500);
})();
</script>
</body>
</html>"""


# ==========================================================================
# Flask App
# ==========================================================================

app = Flask(__name__)


@app.route("/")
def index():
    return HTML_TEMPLATE


@app.route("/api/connections")
def api_connections():
    data = get_connections_data()
    return jsonify(data)


@app.route("/api/history")
def api_history():
    data = get_history_data()
    return jsonify(data)


if __name__ == "__main__":
    start_background_thread()
    print("NetStatX running at http://localhost:8899")
    app.run(host="0.0.0.0", port=8899, debug=False)
