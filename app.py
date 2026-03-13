"""
NetStatX - Live Network Connection Monitor
A Flask-based dashboard showing real-time network connections on macOS and Linux.
"""

import argparse
import concurrent.futures
import ipaddress
import json
import logging
import platform
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from collections import deque

import psutil
from flask import Flask, jsonify, render_template, request, Response

# ==========================================================================
# Platform detection
# ==========================================================================

_PLATFORM = platform.system()

# ==========================================================================
# Configuration (set by CLI args)
# ==========================================================================

_AUTH_TOKEN: str | None = None
_DNS_ENABLED: bool = True
_poll_interval: float = 1.0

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

# Rate history for sparkline (last 60 samples)
_rate_history: deque = deque(maxlen=60)

# Connection lifespan tracking
_prev_connection_keys: set = set()
_gone_connections: list[dict] = []

# Geo-IP cache
_geo_cache: dict[str, dict] = {}

# User's own location (looked up once at startup)
_user_location: dict = {"lat": 0, "lon": 0}

# DNS reverse lookup
_dns_cache: dict[str, str | None] = {}
_dns_pending: set = set()
_dns_lock = threading.Lock()
_dns_executor = concurrent.futures.ThreadPoolExecutor(max_workers=4)

# SSE subscribers
_sse_subscribers: list[queue.Queue] = []
_sse_lock = threading.Lock()

logger = logging.getLogger("netstatx")

# Common port -> service name mapping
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


# ==========================================================================
# DNS Reverse Lookup
# ==========================================================================

def _resolve_hostname(ip: str) -> None:
    """Resolve an IP to a hostname and store in cache."""
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        hostname = None
    with _dns_lock:
        _dns_cache[ip] = hostname
        _dns_pending.discard(ip)


def _schedule_dns_lookup(ip: str) -> None:
    """Submit a DNS lookup if not cached or already pending."""
    with _dns_lock:
        if ip in _dns_cache or ip in _dns_pending:
            return
        _dns_pending.add(ip)
    _dns_executor.submit(_resolve_hostname, ip)


# ==========================================================================
# Geo-IP Lookup
# ==========================================================================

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
                        "lat": entry.get("lat", 0),
                        "lon": entry.get("lon", 0),
                    }
                elif "query" in entry:
                    _geo_cache[entry["query"]] = {"country": "", "country_code": "", "lat": 0, "lon": 0}
        except Exception:
            for ip in batch:
                if ip not in _geo_cache:
                    _geo_cache[ip] = {"country": "", "country_code": "", "lat": 0, "lon": 0}


def _lookup_user_location() -> None:
    """Look up the user's own public IP location once at startup."""
    global _user_location
    try:
        req = urllib.request.Request("http://ip-api.com/json/", method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("status") == "success":
            _user_location = {
                "lat": data.get("lat", 0),
                "lon": data.get("lon", 0),
            }
    except Exception:
        pass


# ==========================================================================
# Network Data Collection: lsof (macOS/Linux fallback)
# ==========================================================================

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


# ==========================================================================
# Network Data Collection: ss (Linux)
# ==========================================================================

_SS_STATE_MAP = {
    "ESTAB": "ESTABLISHED",
    "TIME-WAIT": "TIME_WAIT",
    "CLOSE-WAIT": "CLOSE_WAIT",
    "FIN-WAIT-1": "FIN_WAIT1",
    "FIN-WAIT-2": "FIN_WAIT2",
    "SYN-SENT": "SYN_SENT",
    "SYN-RECV": "SYN_RECV",
    "LAST-ACK": "LAST_ACK",
    "LISTEN": "LISTEN",
    "CLOSING": "CLOSING",
    "UNCONN": "",
}


def _run_ss() -> str:
    try:
        result = subprocess.run(
            ["ss", "-tnup"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


def _parse_ss(raw: str) -> list[dict]:
    """Parse `ss -tnup` output into the same dict schema as _parse_lsof."""
    connections = []
    lines = raw.strip().splitlines()

    for line in lines:
        # Skip header
        if line.startswith("Netid") or line.startswith("State"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue

        # ss -tnup output: Netid State Recv-Q Send-Q Local Remote Process
        # or:              State Recv-Q Send-Q Local Remote Process (when -t or -u used)
        if parts[0] in ("tcp", "udp"):
            protocol = parts[0].upper()
            state_raw = parts[1]
            local_raw = parts[3]
            remote_raw = parts[4]
            process_info = " ".join(parts[5:]) if len(parts) > 5 else ""
        else:
            # When using -t/-u, Netid column is omitted
            # Format: State Recv-Q Send-Q Local:Port Peer:Port Process
            state_raw = parts[0]
            local_raw = parts[3]
            remote_raw = parts[4]
            process_info = " ".join(parts[5:]) if len(parts) > 5 else ""
            # Determine protocol from process_info or default to TCP
            protocol = "UDP" if "udp" in process_info.lower() else "TCP"

        state = _SS_STATE_MAP.get(state_raw, state_raw.upper().replace("-", "_"))

        local_addr, local_port = _split_addr_port(local_raw)
        remote_addr, remote_port = _split_addr_port(remote_raw)

        # Extract PID and process name from users:(("name",pid=123,fd=4))
        pid = 0
        command = ""
        user = ""
        fd = ""
        pid_match = re.search(r'pid=(\d+)', process_info)
        if pid_match:
            pid = int(pid_match.group(1))
        name_match = re.search(r'\("([^"]+)"', process_info)
        if name_match:
            command = name_match.group(1)
        fd_match = re.search(r'fd=(\d+)', process_info)
        if fd_match:
            fd = fd_match.group(1)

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


# ==========================================================================
# Process enrichment
# ==========================================================================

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


# ==========================================================================
# nettop (macOS only)
# ==========================================================================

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


# ==========================================================================
# Rate computation
# ==========================================================================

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


# ==========================================================================
# SSE helpers
# ==========================================================================

def _sse_subscribe() -> queue.Queue:
    q: queue.Queue = queue.Queue(maxsize=10)
    with _sse_lock:
        _sse_subscribers.append(q)
    return q


def _sse_unsubscribe(q: queue.Queue) -> None:
    with _sse_lock:
        try:
            _sse_subscribers.remove(q)
        except ValueError:
            pass


def _sse_broadcast(data: dict) -> None:
    payload = json.dumps(data)
    with _sse_lock:
        stale = []
        for q in _sse_subscribers:
            try:
                q.put_nowait(payload)
            except queue.Full:
                stale.append(q)
        for q in stale:
            try:
                _sse_subscribers.remove(q)
            except ValueError:
                pass


# ==========================================================================
# Sampling loop
# ==========================================================================

def _sample() -> None:
    global _connections, _summary, _timestamp, _prev_connection_keys, _gone_connections

    # Platform-specific connection gathering
    if _PLATFORM == "Linux":
        raw_ss = _run_ss()
        if raw_ss.strip():
            connections = _parse_ss(raw_ss)
        else:
            raw = _run_lsof()
            connections = _parse_lsof(raw)
    else:
        raw = _run_lsof()
        connections = _parse_lsof(raw)

    connections = _enrich_with_psutil(connections)

    # nettop only on macOS
    nettop_data = _try_nettop() if _PLATFORM == "Darwin" else None
    connections = _compute_rates(connections, nettop_data)
    system_io = _compute_system_rates()

    # Append to rate history
    _rate_history.append({
        "rx_rate": system_io["rx_rate"],
        "tx_rate": system_io["tx_rate"],
        "ts": time.time(),
    })

    # New/Gone detection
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

    # Geo-IP lookup for remote addresses
    public_ips = list({
        c["remote_addr"] for c in connections
        if _is_public_ip(c["remote_addr"])
    })
    if public_ips:
        try:
            _batch_geo_lookup(public_ips)
        except Exception:
            pass

    # DNS reverse lookup for public remote IPs
    if _DNS_ENABLED:
        for ip in public_ips:
            _schedule_dns_lookup(ip)

    for c in connections:
        ra = c["remote_addr"]
        if ra and ra != "*" and not _is_public_ip(ra):
            c["remote_country"] = "Local"
            c["remote_country_code"] = "LOCAL"
            c["remote_lat"] = 0
            c["remote_lon"] = 0
        elif ra in _geo_cache:
            c["remote_country"] = _geo_cache[ra].get("country", "")
            c["remote_country_code"] = _geo_cache[ra].get("country_code", "")
            c["remote_lat"] = _geo_cache[ra].get("lat", 0)
            c["remote_lon"] = _geo_cache[ra].get("lon", 0)
        else:
            c["remote_country"] = ""
            c["remote_country_code"] = ""
            c["remote_lat"] = 0
            c["remote_lon"] = 0

        # Annotate with DNS hostname
        if _DNS_ENABLED and _is_public_ip(ra):
            with _dns_lock:
                c["remote_hostname"] = _dns_cache.get(ra) or ""
        else:
            c["remote_hostname"] = ""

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

    # Broadcast to SSE subscribers
    _sse_broadcast({
        "connections": connections,
        "summary": summary,
        "timestamp": _timestamp,
        "gone": gone_list,
        "history": list(_rate_history),
        "user_location": _user_location,
    })


def _background_loop() -> None:
    global _running
    while _running:
        try:
            _sample()
        except Exception:
            logging.exception("Error in sampling loop")
        time.sleep(_poll_interval)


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
            "user_location": _user_location,
        }


def get_history_data() -> list[dict]:
    with _lock:
        return list(_rate_history)


# ==========================================================================
# Auth
# ==========================================================================

def _check_auth(req) -> bool:
    """Return True if request is authorized."""
    if not _AUTH_TOKEN:
        return True
    # Check Authorization header
    auth_header = req.headers.get("Authorization", "")
    if auth_header == f"Bearer {_AUTH_TOKEN}":
        return True
    # Check query param (for SSE which can't set headers)
    if req.args.get("token") == _AUTH_TOKEN:
        return True
    return False


# ==========================================================================
# Flask App
# ==========================================================================

app = Flask(__name__)


@app.before_request
def _auth_middleware():
    if not _check_auth(request):
        return jsonify({"error": "Unauthorized"}), 401


@app.route("/")
def index():
    return render_template("index.html", auth_token=_AUTH_TOKEN or "")


@app.route("/api/connections")
def api_connections():
    data = get_connections_data()
    return jsonify(data)


@app.route("/api/history")
def api_history():
    data = get_history_data()
    return jsonify(data)


@app.route("/api/stream")
def api_stream():
    q = _sse_subscribe()

    def generate():
        try:
            while True:
                try:
                    payload = q.get(timeout=30)
                    yield f"data: {payload}\n\n"
                except queue.Empty:
                    # Send heartbeat comment to keep connection alive
                    yield ": heartbeat\n\n"
        except GeneratorExit:
            pass
        finally:
            _sse_unsubscribe(q)

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache",
                             "X-Accel-Buffering": "no"})


# ==========================================================================
# CLI
# ==========================================================================

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="NetStatX - Live Network Connection Monitor"
    )
    parser.add_argument(
        "--host", default="127.0.0.1",
        help="Bind address (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port", type=int, default=8899,
        help="Port to listen on (default: 8899)"
    )
    parser.add_argument(
        "--interval", type=float, default=1.0,
        help="Polling interval in seconds (default: 1.0)"
    )
    parser.add_argument(
        "--auth-token", default=None,
        help="Require this token for API access"
    )
    parser.add_argument(
        "--no-dns", action="store_true",
        help="Disable reverse DNS lookups"
    )
    parser.add_argument(
        "--debug", action="store_true",
        help="Enable Flask debug mode"
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()

    _AUTH_TOKEN = args.auth_token
    _DNS_ENABLED = not args.no_dns
    _poll_interval = args.interval

    if args.host == "0.0.0.0":
        print(
            "WARNING: Binding to 0.0.0.0 exposes NetStatX to the network. "
            "Use --auth-token for protection.",
            file=sys.stderr,
        )

    if _PLATFORM not in ("Darwin", "Linux"):
        print(
            f"WARNING: Platform '{_PLATFORM}' is not officially supported. "
            "macOS and Linux are recommended.",
            file=sys.stderr,
        )

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    _lookup_user_location()
    logger.info("User location: lat=%.2f lon=%.2f", _user_location["lat"], _user_location["lon"])

    start_background_thread()
    url = f"http://{args.host}:{args.port}"
    if args.host == "127.0.0.1":
        url = f"http://localhost:{args.port}"
    print(f"NetStatX running at {url}")
    print("Tip: For production use, consider running behind gunicorn:")
    print(f"  gunicorn -w 1 --threads 4 -b {args.host}:{args.port} app:app")
    app.run(
        host=args.host,
        port=args.port,
        debug=args.debug,
        threaded=True,
    )
