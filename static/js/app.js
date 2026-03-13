(function () {
  "use strict";
  var connections = [];
  var userLocation = {lat: 0, lon: 0};
  var sortKey = "name";
  var sortAsc = true;
  var expandedRows = new Set();
  var groupMode = false;
  var expandedGroups = new Set();
  var historyData = [];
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
    mapSvg: document.getElementById("mapSvg"),
    mapCount: document.getElementById("mapCount"),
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

  // Country code to flag emoji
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
    s.sort(function(a,b){ var r = compareVal(a,b,sortKey); return sortAsc ? r : -r; });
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

  // Format address with service label
  function formatAddr(addr, service) {
    var h = esc(addr || "-");
    if (service) {
      h += ' <span class="service-label">' + esc(service) + '</span>';
    }
    return h;
  }

  // Format remote address with geo flag and hostname
  function formatRemote(addr, service, countryCode, hostname) {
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
    if (hostname) {
      h += '<span class="hostname-label">' + esc(hostname) + '</span>';
    }
    return h;
  }

  // Render sparkline chart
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

  // Show toast notification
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

  // Render grouped view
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
      else if (sortKey === "rx") { va = ga.reduce(function(s,x){return s+x.rx;},0); vb = gb.reduce(function(s,x){return s+x.rx;},0); }
      else if (sortKey === "tx") { va = ga.reduce(function(s,x){return s+x.tx;},0); vb = gb.reduce(function(s,x){return s+x.tx;},0); }
      else if (sortKey === "rx_rate") { va = ga.reduce(function(s,x){return s+x.rx_rate;},0); vb = gb.reduce(function(s,x){return s+x.rx_rate;},0); }
      else if (sortKey === "tx_rate") { va = ga.reduce(function(s,x){return s+x.tx_rate;},0); vb = gb.reduce(function(s,x){return s+x.tx_rate;},0); }
      else { va = a; vb = b; }
      if (typeof va === "number" && typeof vb === "number") {
        return sortAsc ? va - vb : vb - va;
      }
      var cmp = String(va).localeCompare(String(vb), undefined, {numeric:true, sensitivity:"base"});
      return sortAsc ? cmp : -cmp;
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
            '<td class="col-remote">' + formatRemote(c.remote, c.remote_service, c.remote_country_code, c.remote_hostname) + '</td>' +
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

  // -- World Map --
  function projectLon(lon, w) { return (lon + 180) / 360 * w; }
  function projectLat(lat, h) { return (90 - lat) / 180 * h; }

  function getUniqueEndpoints(conns) {
    var map = {};
    conns.forEach(function(c) {
      if (!c.remote_lat && !c.remote_lon) return;
      var key = (Math.round(c.remote_lat * 10) / 10) + "," + (Math.round(c.remote_lon * 10) / 10);
      if (!map[key]) {
        map[key] = {lat: c.remote_lat, lon: c.remote_lon, count: 0};
      }
      map[key].count++;
    });
    var result = [];
    for (var k in map) { result.push(map[k]); }
    return result;
  }

  function buildArc(x1, y1, x2, y2) {
    var mx = (x1 + x2) / 2;
    var my = (y1 + y2) / 2;
    var dist = Math.sqrt((x2 - x1) * (x2 - x1) + (y2 - y1) * (y2 - y1));
    var lift = Math.min(dist * 0.3, 80);
    return "M" + x1.toFixed(1) + " " + y1.toFixed(1) +
           " Q" + mx.toFixed(1) + " " + (my - lift).toFixed(1) +
           " " + x2.toFixed(1) + " " + y2.toFixed(1);
  }

  function renderMap() {
    var svg = dom.mapSvg;
    if (!svg) return;
    var w = 800, h = 400;
    svg.setAttribute("viewBox", "0 0 " + w + " " + h);

    var endpoints = getUniqueEndpoints(connections);

    if (dom.mapCount) {
      dom.mapCount.textContent = endpoints.length + " endpoint" + (endpoints.length !== 1 ? "s" : "");
    }

    var ux = projectLon(userLocation.lon, w);
    var uy = projectLat(userLocation.lat, h);

    var html = '';
    // Dark background
    html += '<rect width="' + w + '" height="' + h + '" fill="#0c1425" rx="8"/>';
    // Grid lines
    for (var glon = -180; glon <= 180; glon += 60) {
      var gx = projectLon(glon, w);
      html += '<line x1="' + gx + '" y1="0" x2="' + gx + '" y2="' + h + '" stroke="#1a2744" stroke-width="0.5"/>';
    }
    for (var glat = -60; glat <= 60; glat += 30) {
      var gy = projectLat(glat, h);
      html += '<line x1="0" y1="' + gy + '" x2="' + w + '" y2="' + gy + '" stroke="#1a2744" stroke-width="0.5"/>';
    }
    // Coastline
    if (typeof WORLD_PATH !== "undefined") {
      html += '<path d="' + WORLD_PATH + '" fill="#1e3a5f" fill-opacity="0.4" stroke="#2d5a8a" stroke-width="0.5" stroke-opacity="0.6"/>';
    }
    // Arc lines
    endpoints.forEach(function(ep) {
      var ex = projectLon(ep.lon, w);
      var ey = projectLat(ep.lat, h);
      html += '<path d="' + buildArc(ux, uy, ex, ey) + '" fill="none" stroke="#22d3ee" stroke-width="1" stroke-opacity="0.5"/>';
    });
    // Endpoint dots
    endpoints.forEach(function(ep) {
      var ex = projectLon(ep.lon, w);
      var ey = projectLat(ep.lat, h);
      var r = Math.max(2, Math.min(6, Math.log2(ep.count + 1) * 2));
      html += '<circle cx="' + ex.toFixed(1) + '" cy="' + ey.toFixed(1) + '" r="' + r.toFixed(1) + '" fill="#22d3ee" fill-opacity="0.8"/>';
      if (ep.count > 1) {
        html += '<text x="' + (ex + r + 2).toFixed(1) + '" y="' + (ey + 3).toFixed(1) + '" fill="#94a3b8" font-size="9" font-family="sans-serif">' + ep.count + '</text>';
      }
    });
    // User dot (green with ring)
    if (userLocation.lat !== 0 || userLocation.lon !== 0) {
      html += '<circle cx="' + ux.toFixed(1) + '" cy="' + uy.toFixed(1) + '" r="6" fill="none" stroke="#4ade80" stroke-width="1.5" stroke-opacity="0.5"/>';
      html += '<circle cx="' + ux.toFixed(1) + '" cy="' + uy.toFixed(1) + '" r="3" fill="#4ade80"/>';
    }

    svg.innerHTML = html;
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
            '<td class="col-remote">' + formatRemote(c.remote, c.remote_service, c.remote_country_code, c.remote_hostname) + '</td>'+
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
    renderMap();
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

  // Group toggle
  dom.groupToggle.addEventListener("click", function() {
    groupMode = !groupMode;
    dom.groupToggle.classList.toggle("active", groupMode);
    render();
  });

  // Export CSV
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

  // -- Data handling (shared by SSE and polling) --

  function mapConnection(c) {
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
      remote_country_code: c.remote_country_code || "",
      remote_hostname: c.remote_hostname || "",
      remote_lat: c.remote_lat || 0,
      remote_lon: c.remote_lon || 0
    };
  }

  function handleConnectionsData(data) {
    var summary = data.summary || {};
    var conns = data.connections || [];
    var gone = data.gone || [];

    connections = conns.map(mapConnection);

    if (data.user_location) {
      userLocation = data.user_location;
    }

    // Toast for gone connections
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

    if (data.history) {
      historyData = data.history;
    }

    render();
  }

  // -- SSE with polling fallback --

  var sseErrors = 0;
  var evtSource = null;
  var pollingTimer = null;
  var historyTimer = null;

  function startSSE() {
    var config = window.NETSTATX_CONFIG || {};
    var url = "/api/stream";
    if (config.authToken) {
      url += "?token=" + encodeURIComponent(config.authToken);
    }
    evtSource = new EventSource(url);

    evtSource.onmessage = function(event) {
      sseErrors = 0;
      try {
        var data = JSON.parse(event.data);
        handleConnectionsData(data);
      } catch (e) {
        // ignore parse errors
      }
    };

    evtSource.onerror = function() {
      sseErrors++;
      if (sseErrors >= 3) {
        evtSource.close();
        evtSource = null;
        console.log("SSE failed after 3 errors, falling back to polling");
        startPolling();
      }
    };
  }

  function startPolling() {
    var fetchErrors = 0;

    function fetchData() {
      var config = window.NETSTATX_CONFIG || {};
      var headers = {};
      if (config.authToken) {
        headers["Authorization"] = "Bearer " + config.authToken;
      }
      fetch("/api/connections", { headers: headers }).then(function(r) {
        if (!r.ok) throw new Error("HTTP "+r.status);
        return r.json();
      }).then(function(data) {
        fetchErrors = 0;
        handleConnectionsData(data);
      }).catch(function() {
        fetchErrors++;
        if (fetchErrors >= 2) {
          dom.statusDot.classList.add("error");
          dom.statusText.textContent = "Disconnected";
          dom.lastUpdated.textContent = "Connection lost - retrying...";
        }
      });
    }

    function fetchHistory() {
      var config = window.NETSTATX_CONFIG || {};
      var headers = {};
      if (config.authToken) {
        headers["Authorization"] = "Bearer " + config.authToken;
      }
      fetch("/api/history", { headers: headers }).then(function(r) {
        if (!r.ok) throw new Error("HTTP "+r.status);
        return r.json();
      }).then(function(data) {
        historyData = data || [];
        renderChart();
      }).catch(function() {});
    }

    fetchData();
    fetchHistory();
    pollingTimer = setInterval(fetchData, 1500);
    historyTimer = setInterval(fetchHistory, 1500);
  }

  // Try SSE first, fall back to polling
  if (typeof EventSource !== "undefined") {
    startSSE();
  } else {
    startPolling();
  }
})();
