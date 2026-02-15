# NetStatX

**A real-time network connection monitor for macOS.** Single-file Python dashboard that gives you full visibility into every active connection, process-level bandwidth, geo-IP origins, and traffic trends — all from your browser.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![macOS](https://img.shields.io/badge/macOS-supported-999999?logo=apple&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

---

## Screenshots

**Process Grouping View** — Connections collapsed by process with aggregate bandwidth, sparkline chart, and toast notifications.

![Process Grouping](screenshots/shot1.png)

**Connection Table** — Full table view with geo-IP flags, port service labels, and real-time bandwidth per connection.

![Connection Table](screenshots/shot2.png)

**Detail View** — Expanded connections showing NEW badges, country flags, HTTPS labels, and closed-connection toasts.

![Detail View](screenshots/shot3.png)

---

## Features

### Live Connection Table
Real-time view of every network connection on your system. Sortable by any column, filterable by process name, address, port, protocol, or state. Click any row to expand and see the full command line, file descriptor, and user.

### Bandwidth Sparkline Chart
Animated SVG area chart showing system-wide RX and TX rates over the last 60 seconds. Pure inline SVG — no charting library required.

### Port Service Resolution
Human-readable service names next to port numbers. Recognizes 60+ common services (`443` → `HTTPS`, `22` → `SSH`, `5432` → `PostgreSQL`) with fallback to the system's service database.

### Process Grouping
Toggle to collapse the table by process name. Each group shows connection count, aggregate RX/TX totals, and combined throughput. Expand any group to drill into individual connections.

### Geo-IP Country Flags
Country flag emojis next to remote IP addresses. Public IPs are resolved via the free [ip-api.com](http://ip-api.com) batch API (no API key needed). Private/local addresses show a house icon. Results are cached for the session lifetime.

### Connection Lifespan Tracking
New connections flash green with a `NEW` badge. When connections close, a toast notification appears showing how many were dropped. Gives you an at-a-glance sense of connection churn.

### CSV Export
One-click download of the current filtered and sorted view as a timestamped CSV file.

---

## Quick Start

```bash
# Clone the repository
git clone https://github.com/yourusername/netstatx.git
cd netstatx

# Install dependencies
pip install -r requirements.txt

# Run
python app.py
```

Open **http://localhost:8899** in your browser.

> **Note:** Some features (per-process I/O via `nettop`, full `lsof` output) may require running with elevated privileges:
> ```bash
> sudo python app.py
> ```

---

## Requirements

| Dependency | Version | Purpose |
|------------|---------|---------|
| Python | 3.10+ | Runtime |
| Flask | 3.x | Web server and API |
| psutil | 5.9+ | Process and system I/O metrics |

All other functionality (SVG charts, geo-IP, port resolution, CSV export) uses Python's standard library and inline JavaScript — **zero frontend dependencies**.

---

## Architecture

NetStatX is a **single-file application** (`app.py`, ~1400 lines). This is intentional — it makes deployment trivial and the codebase easy to audit.

```
app.py
├── Backend
│   ├── Data collection (lsof + psutil + nettop)
│   ├── Rate computation (per-process and system-wide)
│   ├── Port service resolution
│   ├── Geo-IP batch lookup with caching
│   ├── Connection lifespan tracking (new/gone detection)
│   ├── Rate history buffer (60s rolling deque)
│   └── Flask API endpoints
│       ├── GET /              → Dashboard HTML
│       ├── GET /api/connections → Current connections + summary + gone list
│       └── GET /api/history    → Last 60 rate samples for sparkline
└── Frontend (embedded HTML/CSS/JS)
    ├── Summary cards (connections, processes, traffic, rate)
    ├── SVG sparkline chart with gradient fills
    ├── Sortable, filterable connection table
    ├── Process grouping with aggregate stats
    ├── Geo flags, port labels, new/gone badges
    └── CSV export
```

### How Data Flows

1. A **background thread** samples every 1 second:
   - `lsof -i -n -P` captures all network connections
   - `psutil` enriches with process names and command lines
   - `nettop` (macOS) provides per-process byte counters
   - `psutil.net_io_counters()` provides system-wide totals
2. The frontend **polls** `/api/connections` and `/api/history` every 1.5 seconds
3. All rendering happens client-side — the server only serves JSON

---

## API Reference

### `GET /api/connections`

Returns all active connections with metadata.

```json
{
  "connections": [
    {
      "pid": 1234,
      "process": "curl",
      "protocol": "TCP",
      "local_addr": "192.168.1.5",
      "local_port": "52341",
      "remote_addr": "142.250.80.46",
      "remote_port": "443",
      "local_service": "",
      "remote_service": "HTTPS",
      "state": "ESTABLISHED",
      "bytes_in": 54210,
      "bytes_out": 1230,
      "rate_in": 1024.5,
      "rate_out": 256.0,
      "is_new": false,
      "remote_country": "United States",
      "remote_country_code": "US"
    }
  ],
  "summary": {
    "total_connections": 47,
    "active_processes": 12,
    "total_rx": 1048576,
    "total_tx": 524288,
    "rx_rate": 4096.0,
    "tx_rate": 2048.0
  },
  "gone": [],
  "timestamp": 1708012345.678
}
```

### `GET /api/history`

Returns the last 60 rate samples (one per second) for the sparkline chart.

```json
[
  { "rx_rate": 1024.0, "tx_rate": 512.0, "ts": 1708012345.0 },
  { "rx_rate": 2048.0, "tx_rate": 768.0, "ts": 1708012346.0 }
]
```

---

## Configuration

NetStatX runs with sensible defaults. To customize, edit the constants at the bottom of `app.py`:

| Setting | Default | Description |
|---------|---------|-------------|
| Host | `0.0.0.0` | Bind address |
| Port | `8899` | HTTP port |
| Poll interval (backend) | `1s` | Sampling frequency |
| Poll interval (frontend) | `1.5s` | Dashboard refresh rate |
| History buffer | `60` samples | Sparkline time window |

---

## Platform Support

| Platform | Status | Notes |
|----------|--------|-------|
| macOS | Fully supported | Uses `lsof` and `nettop` for best results |
| Linux | Partial | `lsof` works; `nettop` unavailable (falls back to psutil) |
| Windows | Not supported | Requires `lsof` |

---

## License

[MIT](LICENSE)
