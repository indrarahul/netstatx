# How NetStatX Works — A Technical Deep Dive

This document walks through how NetStatX is built, layer by layer. If you want to understand the code, extend it, or build something similar — this is for you.

---

## Table of Contents

1. [The Big Picture](#the-big-picture)
2. [Layer 1: Discovering Connections with lsof](#layer-1-discovering-connections-with-lsof)
3. [Layer 2: Measuring Bandwidth](#layer-2-measuring-bandwidth)
4. [Layer 3: The Background Sampling Loop](#layer-3-the-background-sampling-loop)
5. [Layer 4: Thread Safety](#layer-4-thread-safety)
6. [Layer 5: The Flask API](#layer-5-the-flask-api)
7. [Layer 6: The Frontend Architecture](#layer-6-the-frontend-architecture)
8. [Feature Deep Dives](#feature-deep-dives)
   - [Sparkline Chart (Pure SVG)](#sparkline-chart-pure-svg)
   - [Port Service Resolution](#port-service-resolution)
   - [Process Grouping](#process-grouping)
   - [Geo-IP Lookup](#geo-ip-lookup)
   - [Connection Lifespan Tracking](#connection-lifespan-tracking)
   - [CSV Export](#csv-export)
9. [Design Decisions](#design-decisions)

---

## The Big Picture

NetStatX has two halves running concurrently:

```
┌─────────────────────────────┐      ┌──────────────────────────────┐
│         BACKEND             │      │         FRONTEND             │
│                             │      │                              │
│  Background thread (1s)     │      │  Browser JS (polls 1.5s)     │
│    ├── lsof -i -n -P        │      │    ├── fetch /api/connections│
│    ├── psutil enrichment    │ JSON │    ├── fetch /api/history    │
│    ├── nettop bandwidth     │◄────►│    ├── render table/chart    │
│    ├── geo-IP lookup        │      │    └── handle interactions   │
│    └── store in globals     │      │                              │
│                             │      │  All rendering is client-    │
│  Flask serves:              │      │  side. Server sends JSON.    │
│    GET /                    │      │                              │
│    GET /api/connections     │      │                              │
│    GET /api/history         │      │                              │
└─────────────────────────────┘      └──────────────────────────────┘
```

The backend **samples** the system every second and stores the result in global variables. The frontend **polls** those results via HTTP and renders everything in the browser. They're decoupled — the backend doesn't know or care about the frontend's render cycle.

---

## Layer 1: Discovering Connections with lsof

The foundation of the app is `lsof` (List Open Files). On Unix, network connections are file descriptors, so `lsof -i` lists them all.

### The command

```bash
lsof -i -n -P
```

- `-i` — Show only network files (TCP/UDP sockets)
- `-n` — Don't resolve hostnames (faster, shows raw IPs)
- `-P` — Don't resolve port names (show `443` not `https`)

### Raw output looks like this

```
COMMAND   PID   USER   FD   TYPE   DEVICE SIZE/OFF NODE NAME
Google  16826   z3r0   53u  IPv4  0x1234    0t0    TCP  192.168.1.35:55881->142.250.80.46:443 (ESTABLISHED)
Python  18793   z3r0   6u   IPv4  0x5678    0t0    TCP  127.0.0.1:8899 (LISTEN)
```

### Parsing strategy

Each line is split by whitespace. The key fields:

| Index | Field | Example |
|-------|-------|---------|
| 0 | Command name | `Google` |
| 1 | PID | `16826` |
| 2 | User | `z3r0` |
| 3 | File descriptor | `53u` |
| 7 | Protocol (NODE) | `TCP` |
| 8+ | Name (address + state) | `192.168.1.35:55881->142.250.80.46:443 (ESTABLISHED)` |

The `NAME` field needs extra parsing:
1. Check for a state suffix like `(ESTABLISHED)` using regex
2. Split on `->` to separate local and remote addresses
3. Split each address on the last `:` to get IP and port

The tricky part is the address split. IPv6 addresses contain colons, so we can't just split on `:`. The `_split_addr_port()` function handles this:

```python
def _split_addr_port(s):
    # IPv6 in brackets: [::1]:443
    m = re.match(r"^\[(.+)\]:(\S+)$", s)
    if m:
        return (m.group(1), m.group(2))
    # IPv4: split on last colon
    idx = s.rfind(":")
    return (s[:idx], s[idx + 1:])
```

---

## Layer 2: Measuring Bandwidth

Knowing *what* is connected is only half the story. We also want to know *how much data* each process is moving. There are two strategies, tried in order.

### Strategy A: nettop (macOS-specific, preferred)

```bash
nettop -P -L 1 -J bytes_in,bytes_out
```

This outputs CSV with per-process cumulative byte counters:

```
processname.PID,bytes_in,bytes_out
Google.16826,54210,1230
Python.18793,0,0
```

The PID is extracted from the process field using regex: `\.(\d+)$`

### Strategy B: psutil (cross-platform fallback)

If nettop isn't available, we fall back to `psutil.Process(pid).io_counters()` which gives read/write bytes per process.

### Computing rates

Raw byte counters are cumulative. To get **rates** (bytes/sec), we need two samples:

```
rate = (current_bytes - previous_bytes) / elapsed_seconds
```

This is why `_prev_per_process_io` exists — it stores the previous sample's counters with a timestamp. On each new sample, we compute the delta.

For **system-wide** rates, the same principle applies using `psutil.net_io_counters()`:

```python
counters = psutil.net_io_counters()
# counters.bytes_recv, counters.bytes_sent — cumulative since boot
```

---

## Layer 3: The Background Sampling Loop

The `_sample()` function does all the work in one pass:

```
_sample()
  ├── _run_lsof()              → raw text
  ├── _parse_lsof()            → list of connection dicts
  ├── _enrich_with_psutil()    → add process names, command lines
  ├── _try_nettop()            → per-process byte counters
  ├── _compute_rates()         → calculate bytes/sec per process
  ├── _compute_system_rates()  → calculate system-wide bytes/sec
  ├── append to _rate_history  → for sparkline chart
  ├── new/gone detection       → compare with previous sample
  ├── _batch_geo_lookup()      → resolve public IPs to countries
  └── store results under lock → _connections, _summary, _timestamp
```

This runs in a daemon thread that loops forever:

```python
def _background_loop():
    while _running:
        _sample()
        time.sleep(1)
```

The thread is started once at app boot via `start_background_thread()`. It's a daemon thread, so it dies automatically when the main process exits.

---

## Layer 4: Thread Safety

The background thread writes data. The Flask request handlers read data. Without synchronization, you get torn reads (partially updated data).

The solution is a simple `threading.Lock`:

```python
_lock = threading.Lock()

# Writer (background thread)
with _lock:
    _connections = connections
    _summary = summary
    _timestamp = time.time()

# Reader (Flask handler)
with _lock:
    return {
        "connections": list(_connections),  # shallow copy
        "summary": dict(_summary),
        "timestamp": _timestamp,
    }
```

The readers take **shallow copies** so they release the lock quickly. The lock is held for microseconds — no performance impact.

---

## Layer 5: The Flask API

Three routes, all simple:

```python
@app.route("/")
def index():
    return HTML_TEMPLATE  # The entire frontend is one big string

@app.route("/api/connections")
def api_connections():
    return jsonify(get_connections_data())

@app.route("/api/history")
def api_history():
    return jsonify(get_history_data())
```

`/api/connections` returns the current snapshot: all connections, summary stats, and the list of recently closed connections.

`/api/history` returns the last 60 `{rx_rate, tx_rate, ts}` samples for the sparkline chart.

The HTML template is a raw string (`r"""..."""`) embedded directly in the Python file. This keeps the app as a single file — no templates directory, no static files, no build step.

---

## Layer 6: The Frontend Architecture

The entire frontend lives inside a single `<script>` tag in the HTML template. It's vanilla JavaScript — no frameworks, no build tools.

### State

```javascript
var connections = [];      // Current connection list (mapped from API)
var sortKey = "name";      // Current sort column
var sortAsc = true;        // Sort direction
var expandedRows = new Set();   // Which detail rows are open
var groupMode = false;     // Process grouping toggle
var expandedGroups = new Set(); // Which groups are expanded
var historyData = [];      // Last 60 rate samples for chart
```

### Data flow

```
fetchData() → API response → map to frontend fields → connections[] → render()
                                                                         ├── filterData()
                                                                         ├── sortData()
                                                                         ├── build DOM (createElement)
                                                                         └── renderChart()
```

### Why createElement instead of innerHTML for the table?

The table uses `document.createDocumentFragment()` with individual `createElement` calls. This is:
1. **Faster** — single DOM reflow instead of parsing HTML strings
2. **Safer** — event listeners are attached directly, no delegation needed
3. **Memory-friendly** — the fragment is built off-DOM, then appended in one shot

### Polling

```javascript
setInterval(fetchData, 1500);    // Connections + summary
setInterval(fetchHistory, 1500); // Rate history for chart
```

The 1.5s interval is a balance between responsiveness and overhead. The backend samples every 1s, so polling faster than 1s would just get duplicate data.

---

## Feature Deep Dives

### Sparkline Chart (Pure SVG)

No D3. No Chart.js. Just an `<svg>` element and computed `<path>` data.

**How it works:**

1. The `historyData` array has up to 60 points, each with `rx_rate` and `tx_rate`
2. Find the max value across all points (for Y-axis scaling)
3. Map each point to an (x, y) coordinate:
   ```
   x = offsetX + index * stepX
   y = height - (value / maxValue) * height
   ```
4. Build an SVG path string: `M x0 y0 L x1 y1 L x2 y2 ...`
5. For the filled area, close the path along the bottom: `... L lastX height L firstX height Z`

**The gradient fills** use SVG `<linearGradient>` definitions:

```xml
<linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.3"/>
  <stop offset="100%" stop-color="#38bdf8" stop-opacity="0.02"/>
</linearGradient>
```

This creates the effect of color fading from the line down to the baseline.

**Responsive width:** The SVG reads its own `clientWidth` on each render and sets the `viewBox` accordingly. No hardcoded widths.

---

### Port Service Resolution

**Backend** — `_resolve_port()` has two tiers:

1. **Hardcoded dict** of ~60 common ports. This is instant and covers 95% of what you'll see:
   ```python
   _PORT_SERVICES = {443: "HTTPS", 80: "HTTP", 22: "SSH", 53: "DNS", ...}
   ```

2. **Fallback** to `socket.getservbyport()` which queries the OS's `/etc/services` database for anything not in the dict.

The service name is attached to each connection dict as `local_service` and `remote_service`.

**Frontend** — The `formatAddr()` function appends a gray `<span class="service-label">` after the address:

```javascript
function formatAddr(addr, service) {
    var h = esc(addr || "-");
    if (service) h += ' <span class="service-label">' + esc(service) + '</span>';
    return h;
}
```

---

### Process Grouping

This is a **frontend-only** feature. The backend sends the same flat list — the JS groups it.

When the toggle is active, `renderGrouped()` runs instead of the normal render:

1. **Group** the filtered connections by `name`:
   ```javascript
   filtered.forEach(function(c) {
       if (!groups[name]) groups[name] = [];
       groups[name].push(c);
   });
   ```

2. **Aggregate** stats per group: total RX/TX, total rates, connection count

3. **Sort** groups using the current sort key (applied to aggregates for numeric columns)

4. **Render** group header rows with expand/collapse toggles. When a group is expanded, its individual connections are rendered indented underneath.

The `expandedGroups` Set tracks which groups are open. Clicking a group header toggles its membership in the set and re-renders.

---

### Geo-IP Lookup

**The challenge:** IP-to-country databases are large (multi-MB). We don't want to bundle one.

**The solution:** Use the free [ip-api.com](http://ip-api.com/batch) batch API.

1. On each sample, collect all unique public remote IPs
2. Filter out already-cached IPs
3. POST the uncached IPs as a JSON array to `http://ip-api.com/batch` (up to 100 per request)
4. Cache the results in `_geo_cache` — IPs don't change countries

**Classifying IPs:**

```python
def _is_public_ip(addr):
    ip = ipaddress.ip_address(addr)
    return ip.is_global  # Not private, not loopback, not link-local
```

Private IPs get `remote_country_code = "LOCAL"`. The frontend shows a house emoji for these.

**Frontend flag rendering** converts a 2-letter country code to a flag emoji:

```javascript
function countryToFlag(code) {
    return code.split("").map(function(c) {
        return String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 65);
    }).join("");
}
// "US" → 🇺🇸, "DE" → 🇩🇪
```

This works because Unicode regional indicator symbols are sequential: `🇦` is `U+1F1E6`, `🇧` is `U+1F1E7`, etc. Two regional indicators together form a flag.

---

### Connection Lifespan Tracking

**Backend** — Each connection gets a unique key:

```python
def _connection_key(c):
    return f"{c['pid']}|{c['protocol']}|{c['local_addr']}:{c['local_port']}|{c['remote_addr']}:{c['remote_port']}"
```

On each sample:
1. Build the current set of keys
2. `new_keys = current - previous` — connections that appeared
3. `gone_keys = previous - current` — connections that disappeared
4. Tag new connections with `is_new: True`
5. Build a `gone` list with basic info about closed connections
6. Update `_prev_connection_keys` for next sample

**Frontend:**
- New connections get a CSS class `row-new` which triggers a green flash animation:
  ```css
  @keyframes flash-new {
      0% { background: rgba(74, 222, 128, 0.25); }
      100% { background: transparent; }
  }
  tr.row-new { animation: flash-new 2s ease-out; }
  ```
- A green "NEW" pill badge appears next to the process name
- When connections close, a toast notification slides in from the bottom-right:
  ```javascript
  if (gone.length > 0) {
      showToast(gone.length + " connections closed");
  }
  ```

---

### CSV Export

Entirely frontend. No server round-trip.

1. Take the current filtered + sorted connections array
2. Build CSV string with headers and rows:
   ```javascript
   var headers = ["Process","PID","Protocol","Local Address",...];
   sorted.forEach(function(c) { rows.push([...].join(",")); });
   ```
3. Create a `Blob` with CSV content
4. Generate a temporary object URL via `URL.createObjectURL(blob)`
5. Create a hidden `<a>` element with `download` attribute and click it programmatically
6. Clean up: remove the element, revoke the URL

The filename includes a timestamp: `netstatx-2025-02-15-130601.csv`

---

## Design Decisions

### Why a single file?

- **Zero deployment friction.** Copy one file, install two packages, run. No project structure to understand.
- **Easy to audit.** Everything is visible in one scroll. No hidden logic in templates or static files.
- **Self-contained.** The HTML/CSS/JS is embedded as a Python string. No build step, no asset pipeline.

### Why polling instead of WebSockets?

- Polling is simpler to implement and debug
- 1.5s refresh is fast enough for a monitoring dashboard
- No WebSocket library dependency needed
- Works behind any reverse proxy without configuration

### Why vanilla JS instead of React/Vue?

- The frontend is ~400 lines. A framework would be heavier than the app itself.
- No build step means the HTML template is just a string in Python
- DOM manipulation with `createDocumentFragment` is fast enough for tables with hundreds of rows

### Why lsof instead of psutil.net_connections()?

- `lsof` provides richer data: file descriptors, user, and the exact process command name
- `psutil.net_connections()` requires root on macOS for PID information
- `lsof` output is consistent and well-documented across macOS versions

### Why nettop for bandwidth?

- macOS doesn't expose per-process network I/O counters via psutil
- `nettop` is a built-in macOS tool that provides exactly this data
- Falls back gracefully to psutil's `io_counters` on other platforms
