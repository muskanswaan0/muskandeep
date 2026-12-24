# Smart Honeypot & Live Threat Intelligence Dashboard

A defensive-security project that deploys realistic **fake vulnerable services**
(SSH, FTP, Telnet, HTTP admin panel), captures every attack attempt against
them, enriches the data with **GeoIP location + a heuristic threat score**,
and visualizes everything on a **live, dark-console SOC-style dashboard** —
with CSV/PDF export for reporting or academic submission.

---

## 1. What's inside

```
smart-honeypot-dashboard/
├── app.py                    # Flask app: dashboard + REST/SSE API
├── run_honeypot.py           # Standalone honeypot-only runner
├── requirements.txt
├── honeypot/
│   ├── database.py           # SQLite storage + aggregation queries
│   ├── services.py           # Fake SSH/FTP/Telnet/HTTP servers (real honeypot)
│   ├── threat_intel.py       # GeoIP lookup + heuristic threat scoring
│   ├── demo_generator.py     # Simulated attack traffic generator (safe demo mode)
│   └── report_generator.py   # CSV + PDF report builder
├── templates/dashboard.html
├── static/css/style.css
├── static/js/dashboard.js
└── data/honeypot.db          # created automatically on first run
```

## 2. How it works

**The honeypot (`honeypot/services.py`)** opens fake TCP listeners that impersonate
real services:
- **SSH** (via `paramiko`) — presents a real SSH handshake, logs every
  username/password an attacker tries, always denies auth.
- **FTP** — responds like `vsFTPd`, captures `USER`/`PASS` commands.
- **Telnet** — shows a fake Ubuntu login prompt, captures credentials.
- **HTTP** — serves a fake "Router Admin Login" page, captures POSTed
  credentials, user-agent, and request path (catches scanners probing
  `/wp-login.php`, `/.env`, etc.).

No real login is ever granted — these services only *listen and log*.

**Threat intelligence (`honeypot/threat_intel.py`)**:
- GeoIP: free lookup via `ip-api.com` (no key needed), cached per IP.
- Threat scoring (0–100): weighted by service targeted, whether the
  credentials match common attack wordlists, how many times that IP has
  hit the honeypot before, and whether the payload contains
  command-injection/scanning signatures (`wget`, `curl | sh`, `UNION SELECT`, etc.).
- Levels: **low / medium / high / critical**.

**Demo generator (`honeypot/demo_generator.py`)**: since exposing real ports
to the internet takes time to attract traffic, this generates realistic
simulated attacks (spoofed geography, common credential lists) so your
dashboard is never empty — perfect for a live demo or viva. Every simulated
row is tagged `is_demo=1` in the database so it's always distinguishable
from real captures.

**Dashboard**: live-updating (Server-Sent Events) attack feed, world map of
attacker origins (Leaflet + OpenStreetMap, no key needed), charts for
service breakdown / threat-level distribution / attack volume over time,
and top-attacker / top-credential tables.

## 3. Setup

```bash
cd smart-honeypot-dashboard
python3 -m venv venv
source venv/bin/activate        # venv\Scripts\activate on Windows
pip install -r requirements.txt
```

## 4. Running it

**Option A — Safe demo mode (recommended for presentations/grading):**
No real ports opened, no internet exposure needed.
```bash
python app.py --demo --seed 150
```
Open **http://localhost:5000** — you'll see live simulated attacks streaming
in immediately, plus 150 pre-seeded historical events.

**Option B — Real honeypot + dashboard together:**
```bash
python app.py --with-honeypot
```
This opens real listeners on unprivileged ports:
`SSH→2222, FTP→2121, Telnet→2323, HTTP→8080`.
Test it yourself from another terminal:
```bash
nc localhost 2323          # telnet honeypot
curl http://localhost:8080/login -d "username=admin&password=admin"
```
You'll see the attempt appear on the dashboard instantly.

**Option C — Both together (real + demo filler):**
```bash
python app.py --with-honeypot --demo
```

**To honeypot the real standard ports (22/21/23/80)** — needs root, or better,
port-forward with iptables so the app itself doesn't need root:
```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
sudo iptables -t nat -A PREROUTING -p tcp --dport 21 -j REDIRECT --to-port 2121
sudo iptables -t nat -A PREROUTING -p tcp --dport 23 -j REDIRECT --to-port 2323
sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080
```
⚠️ Only do this on a machine you own/control, ideally an isolated VPS —
never your personal or work network.

## 5. Dashboard controls

| Control | Effect |
|---|---|
| ▶ Start/Stop Demo Feed | Toggles the simulated attack generator live |
| ⚡ Seed Sample Data | Instantly inserts 150 historical demo events |
| ⬇ Export → CSV | Downloads the full raw attack log |
| ⬇ Export → PDF | Downloads a formatted threat intelligence report (summary stats, top IPs, top credentials, threat-level breakdown, country breakdown, recent log appendix) — ready to attach to your project submission |
| Clear DB | Wipes all captured data (irreversible) |

## 6. Why these design choices (useful for your viva/report)

- **Low-interaction honeypot design**: services respond just enough to be
  believable to automated scanners/credential-stuffing bots, but never
  execute or grant anything — this is the standard, safe approach (compare
  to high-interaction honeypots like Cowrie's full shell emulation, which
  carry more operational risk).
- **Heuristic threat scoring** rather than a black-box ML model — every
  score is explainable, which matters for a security tool and for your
  viva: you can point to exactly which factors raised a given score.
- **SQLite** keeps the project dependency-light and portable for a student
  deployment; the schema is a straightforward drop-in for Postgres/MySQL
  if you extend this later.
- **Server-Sent Events** rather than WebSockets for live updates — simpler
  to reason about and sufficient for a one-directional live feed.

## 7. Extending this project (ideas for bonus marks)

- Swap `ip-api.com` for a local MaxMind GeoLite2 database for offline geo lookups.
- Add an AbuseIPDB integration (`ABUSEIPDB_KEY` env var is already read by
  `threat_intel.py` — you'd extend `score_event`/`enrich_event` to call it).
- Add email/Slack alerting when a `critical` threat is captured.
- Containerize with Docker Compose (honeypot + dashboard + nginx reverse proxy).
- Add a second high-interaction SSH honeypot (e.g. integrate Cowrie) and
  compare attacker behavior between the two.

## 8. Safety notes

This project is for **authorized defensive security research and education
only**. Only deploy the real honeypot listeners on infrastructure you own
or are explicitly authorized to monitor. Never point this at systems you
don't control, and be mindful of your hosting provider's abuse policies
when exposing "vulnerable-looking" services to the internet.
