// dashboard.js — Smart Honeypot Live Threat Intelligence Dashboard

const els = {
  pulseDot: document.getElementById('pulseDot'),
  logBody: document.getElementById('logBody'),
  feedTag: document.getElementById('feedTag'),
  statTotal: document.getElementById('statTotal'),
  statIps: document.getElementById('statIps'),
  statCritical: document.getElementById('statCritical'),
  statServices: document.getElementById('statServices'),
  mapCount: document.getElementById('mapCount'),
  toggleDemoBtn: document.getElementById('toggleDemoBtn'),
  seedBtn: document.getElementById('seedBtn'),
  clearBtn: document.getElementById('clearBtn'),
  exportBtn: document.getElementById('exportBtn'),
  exportMenu: document.getElementById('exportMenu'),
  demoStatusChip: document.getElementById('demoStatusChip'),
  demoStatusLabel: document.getElementById('demoStatusLabel'),
};

let charts = {};
let map, markerLayer;
let demoRunning = false;

// ---------------- Helpers ----------------
// Attackers control these values, so escape them before putting them into HTML.
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g,
    c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function fmtTime(iso) {
  try {
    const d = new Date(iso);
    return d.toISOString().substr(11, 8);
  } catch { return iso; }
}

function levelBadge(level) {
  const lvl = (level || 'low').toLowerCase();
  return `<span class="badge badge-${lvl}">${lvl.toUpperCase()}</span>`;
}

function credString(u, p) {
  if (!u) return '<span style="color:#6b7684">—</span>';
  return `${esc(u)} / ${esc(p)}`;
}

function prependLogRow(row, isNew = false) {
  const tr = document.createElement('tr');
  tr.className = `log-row-${(row.threat_level || 'low').toLowerCase()} ${isNew ? 'log-row-new' : ''}`;
  tr.innerHTML = `
    <td>${esc(fmtTime(row.timestamp))}</td>
    <td>${esc(row.src_ip)}</td>
    <td>${esc((row.service || '').toUpperCase())}</td>
    <td>${credString(row.username, row.password)}</td>
    <td>${esc(row.country || 'Unknown')}</td>
    <td>${levelBadge(row.threat_level)}</td>
  `;
  els.logBody.prepend(tr);
  while (els.logBody.rows.length > 60) {
    els.logBody.deleteRow(els.logBody.rows.length - 1);
  }
}

// ---------------- Initial data load ----------------
async function loadLogs() {
  const res = await fetch('/api/logs?limit=60');
  const rows = await res.json();
  els.logBody.innerHTML = '';
  rows.forEach(r => prependLogRow(r, false));
}

async function loadStats() {
  const res = await fetch('/api/stats');
  const stats = await res.json();
  renderStats(stats);
  renderCharts(stats);
  return stats;
}

async function loadMap() {
  const res = await fetch('/api/map');
  const points = await res.json();
  renderMap(points);
}

function renderStats(stats) {
  els.statTotal.textContent = stats.total_attacks;
  els.statIps.textContent = stats.unique_ips;
  els.statServices.textContent = stats.by_service.length;
  const critical = (stats.threat_levels.find(l => l.threat_level === 'critical') || { c: 0 }).c;
  els.statCritical.textContent = critical;
}

function renderCharts(stats) {
  const textMuted = '#6b7684';
  const gridColor = 'rgba(255,255,255,0.05)';

  // Service breakdown
  const svcCtx = document.getElementById('serviceChart');
  const svcLabels = stats.by_service.map(s => s.service.toUpperCase());
  const svcData = stats.by_service.map(s => s.c);
  if (charts.service) charts.service.destroy();
  charts.service = new Chart(svcCtx, {
    type: 'bar',
    data: {
      labels: svcLabels,
      datasets: [{
        data: svcData,
        backgroundColor: ['#22d3ee', '#34d399', '#fbbf24', '#f87171', '#a78bfa'],
        borderRadius: 4,
      }]
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: textMuted, font: { family: 'IBM Plex Mono', size: 10 } }, grid: { display: false } },
        y: { ticks: { color: textMuted }, grid: { color: gridColor } }
      }
    }
  });

  // Threat levels
  const threatCtx = document.getElementById('threatChart');
  const levelOrder = ['low', 'medium', 'high', 'critical'];
  const levelColors = { low: '#34d399', medium: '#fbbf24', high: '#fb923c', critical: '#f87171' };
  const levelMap = {};
  stats.threat_levels.forEach(l => levelMap[l.threat_level] = l.c);
  if (charts.threat) charts.threat.destroy();
  charts.threat = new Chart(threatCtx, {
    type: 'doughnut',
    data: {
      labels: levelOrder.map(l => l.toUpperCase()),
      datasets: [{
        data: levelOrder.map(l => levelMap[l] || 0),
        backgroundColor: levelOrder.map(l => levelColors[l]),
        borderWidth: 0,
      }]
    },
    options: {
      plugins: { legend: { position: 'bottom', labels: { color: textMuted, font: { size: 11 } } } },
      cutout: '65%',
    }
  });

  // Timeline
  const tlCtx = document.getElementById('timelineChart');
  const tlLabels = stats.timeline.map(t => t.minute.substr(11));
  const tlData = stats.timeline.map(t => t.c);
  if (charts.timeline) charts.timeline.destroy();
  charts.timeline = new Chart(tlCtx, {
    type: 'line',
    data: {
      labels: tlLabels,
      datasets: [{
        data: tlData,
        borderColor: '#22d3ee',
        backgroundColor: 'rgba(34,211,238,0.12)',
        fill: true,
        tension: 0.35,
        pointRadius: 0,
        borderWidth: 2,
      }]
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: textMuted, font: { family: 'IBM Plex Mono', size: 10 } }, grid: { display: false } },
        y: { ticks: { color: textMuted }, grid: { color: gridColor }, beginAtZero: true }
      }
    }
  });

  // Top IPs table
  const ipsBody = document.querySelector('#topIpsTable tbody');
  ipsBody.innerHTML = stats.top_ips.map(r => `
    <tr><td>${esc(r.src_ip)}</td><td>${esc(r.c)}</td><td>${esc(r.max_score)}</td><td>${esc(r.country || 'Unknown')}</td></tr>
  `).join('');

  // Top credentials table
  const credBody = document.querySelector('#topCredsTable tbody');
  credBody.innerHTML = stats.top_credentials.map(r => `
    <tr><td>${esc(r.username)}</td><td>${esc(r.password)}</td><td>${esc(r.c)}</td></tr>
  `).join('');
}

function renderMap(points) {
  if (!map) {
    map = L.map('map', { zoomControl: false, attributionControl: false }).setView([20, 10], 2);
    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
      subdomains: 'abcd', maxZoom: 19,
    }).addTo(map);
    markerLayer = L.layerGroup().addTo(map);
  }
  markerLayer.clearLayers();
  points.forEach(p => {
    if (p.lat == null || p.lon == null) return;
    const color = p.max_score >= 80 ? '#f87171' : p.max_score >= 55 ? '#fb923c' : p.max_score >= 30 ? '#fbbf24' : '#34d399';
    const radius = Math.min(6 + Math.log(p.c + 1) * 3, 22);
    L.circleMarker([p.lat, p.lon], {
      radius, color, fillColor: color, fillOpacity: 0.35, weight: 1.5,
    }).bindPopup(`<b>${esc(p.src_ip)}</b><br>${esc(p.city)}, ${esc(p.country || 'Unknown')}<br>${p.c} attempts · score ${p.max_score}`)
      .addTo(markerLayer);
  });
  els.mapCount.textContent = `${points.length} location${points.length === 1 ? '' : 's'}`;
}

// ---------------- Live stream ----------------
function connectStream() {
  const evtSource = new EventSource('/api/stream');
  evtSource.onmessage = (e) => {
    const row = JSON.parse(e.data);
    prependLogRow(row, true);
    flashPulse(row.threat_level);
    // lightweight incremental refresh (avoid hammering the server)
    debounceRefresh();
  };
  evtSource.onerror = () => {
    els.feedTag.textContent = 'reconnecting…';
    setTimeout(connectStream, 3000);
  };
  els.feedTag.textContent = 'listening…';
}

let refreshTimer = null;
function debounceRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => { loadStats(); loadMap(); }, 1500);
}

function flashPulse(level) {
  if (level === 'critical' || level === 'high') {
    els.pulseDot.classList.add('alert');
    setTimeout(() => els.pulseDot.classList.remove('alert'), 1200);
  }
}

// ---------------- Controls ----------------
async function refreshDemoStatus() {
  const res = await fetch('/api/demo/status');
  const data = await res.json();
  demoRunning = data.running;
  els.demoStatusChip.classList.toggle('on', demoRunning);
  els.demoStatusLabel.textContent = demoRunning ? 'DEMO: ON' : 'DEMO: OFF';
  els.toggleDemoBtn.textContent = demoRunning ? '■ Stop Demo Feed' : '▶ Start Demo Feed';
}

els.toggleDemoBtn.addEventListener('click', async () => {
  const endpoint = demoRunning ? '/api/demo/stop' : '/api/demo/start';
  await fetch(endpoint, { method: 'POST' });
  await refreshDemoStatus();
});

els.seedBtn.addEventListener('click', async () => {
  els.seedBtn.disabled = true;
  els.seedBtn.textContent = 'Seeding…';
  await fetch('/api/demo/seed', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ n: 150 }),
  });
  await loadLogs();
  await loadStats();
  await loadMap();
  els.seedBtn.disabled = false;
  els.seedBtn.textContent = '⚡ Seed Sample Data';
});

els.clearBtn.addEventListener('click', async () => {
  if (!confirm('Clear all captured attack data? This cannot be undone.')) return;
  await fetch('/api/clear', { method: 'POST' });
  els.logBody.innerHTML = '';
  await loadStats();
  await loadMap();
});

els.exportBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  els.exportMenu.classList.toggle('show');
});
document.addEventListener('click', () => els.exportMenu.classList.remove('show'));

// ---------------- Boot ----------------
async function boot() {
  await loadLogs();
  await loadStats();
  await loadMap();
  await refreshDemoStatus();
  connectStream();
  setInterval(() => { loadStats(); loadMap(); }, 20000);
}

boot();
