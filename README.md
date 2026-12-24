# ShieldX Security Toolkit

A security dashboard with five tools. Front end: HTML, CSS, vanilla JavaScript and the Web Crypto API. Back end (only for the Port Scanner): a small Node.js server with **no npm packages**.

## Tools
1. **Password Strength Checker** - entropy (L x log2 N), common-password, sequence, repeat and keyboard-walk detection, crack-time estimate.
2. **URL Safety Checker** - rule-based phishing detection (HTTP, IP host, `@` trick, punycode, risky TLDs, shorteners, keywords, brand impersonation) with a risk score.
3. **File Hash Generator** - choose a file; the hash of the text/data inside the file is made with SHA-1/256/384/512. The *rotating hash* = HASH(file bytes + "|" + timestamp) changes every 60 s (10 s demo mode). Also has drag and drop and a "verify hash" box.
4. **Password Generator** - CSPRNG (`crypto.getRandomValues`), rejection sampling, Fisher-Yates shuffle.
5. **Port Scanner** - TCP connect scan of common ports or a custom range. Shows open / closed / filtered, the service name, a risk level and advice for every open port.

## How to run (needs Node.js 18 or newer, from https://nodejs.org)
1. Open this folder in VS Code (File > Open Folder > `ShieldX`).
2. Open the terminal (Ctrl + `) and run:

       node server.js

3. Open **http://localhost:3000** in your browser.

(Windows shortcut: double-click `start.bat`. Mac/Linux: `./start.sh`.)

Password, URL, Hash and Generator tools also work if you just double-click `index.html`, but the **Port Scanner needs the server**, because a web page cannot open raw TCP connections.

## Demo of the Port Scanner (for your teacher)
Open a **second terminal** and run:

    node tests/demo-ports.js

It opens some fake services (5000, 8000, 8081, 9000, 6379 Redis, 3306 MySQL). Now scan `localhost` with "Common ports" in ShieldX. You will see them as open, with the dangerous ones (Redis, MySQL) marked HIGH risk. Press Ctrl+C in the second terminal to close them, scan again, and they are gone.
Port 3000 will also show as open: that is the ShieldX server itself.

## Safety rules built into the scanner
- The server listens on 127.0.0.1 only (not reachable from other computers).
- It scans only **localhost and private addresses** (127.x, 10.x, 172.16-31.x, 192.168.x). Public internet addresses are refused with an explanation.
- Only pages served by this server can call the scan API (other websites are blocked).
- Max 1000 ports per scan. Only scan systems you own or have permission to test.

## Run the tests
    node tests/test.js          (logic: passwords, URLs, hashes, ports)
    node tests/server-test.js   (starts the server on port 3917 and tests the scanner API and its safety rules)
    npm test                    (both)

## Structure
    index.html          page layout (dashboard + all tools)
    css/style.css       styling
    js/logic.js         password, URL, hash and generator logic (no DOM, testable)
    js/ports.js         port/service/risk table and address rules (shared by browser and server)
    js/app.js           UI wiring
    server.js           Node.js server: serves the site + /api/scan (net.Socket)
    tests/              test.js, server-test.js, demo-ports.js
    start.bat/start.sh  one-click start

## Limitations
The URL checker is rule-based, not a live blacklist (production systems add Google Safe Browsing / VirusTotal). The scanner is a TCP connect scan (no UDP, no OS detection). MD5 is not included (not supported by Web Crypto).
