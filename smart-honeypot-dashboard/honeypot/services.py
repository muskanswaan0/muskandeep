"""
services.py
Low-interaction honeypot service emulators.

Each fake service:
  - Listens on a TCP port
  - Behaves *just* convincingly enough to make an attacker/scanner interact with it
  - Logs every connection attempt, credential pair, and payload
  - Never actually grants access or executes anything the attacker sends

Default ports are unprivileged (2222/2121/2323/8080) so this runs without root.
To honeypot the *real* standard ports (22/21/23/80), either run with sudo,
or (recommended) use iptables/firewall port-forwarding, e.g.:
    sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
"""

import socket
import threading
import time
from datetime import datetime, timezone

try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False

from honeypot.database import insert_attack, get_conn
from honeypot.threat_intel import enrich_event

LOG_CALLBACK = None  # optional function(record) called on every capture, for live push


def set_log_callback(fn):
    global LOG_CALLBACK
    LOG_CALLBACK = fn


def _prior_attempts(ip: str) -> int:
    with get_conn() as conn:
        row = conn.execute("SELECT attempt_count FROM ip_reputation WHERE src_ip = ?", (ip,)).fetchone()
        return row["attempt_count"] if row else 0


def _capture(service, src_ip, src_port, dst_port, username=None, password=None,
             payload=None, user_agent=None):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "service": service,
        "username": username,
        "password": password,
        "payload": payload,
        "user_agent": user_agent,
    }
    enriched = enrich_event(event, prior_attempts=_prior_attempts(src_ip))
    insert_attack(enriched)
    if LOG_CALLBACK:
        try:
            LOG_CALLBACK(enriched)
        except Exception:
            pass
    print(f"[{service.upper()}] {src_ip}:{src_port} -> user={username!r} pass={password!r} "
          f"score={enriched['threat_score']} ({enriched['threat_level']})")
    return enriched


# ---------------------------------------------------------------------------
# Telnet honeypot
# ---------------------------------------------------------------------------
def handle_telnet(conn, addr):
    src_ip, src_port = addr
    try:
        conn.sendall(b"\r\nUbuntu 20.04 LTS\r\n\r\nlogin: ")
        username = conn.recv(1024).decode(errors="ignore").strip()
        conn.sendall(b"Password: ")
        password = conn.recv(1024).decode(errors="ignore").strip()
        _capture("telnet", src_ip, src_port, 23, username=username, password=password)
        conn.sendall(b"\r\nLogin incorrect\r\n")
        time.sleep(0.5)
    except Exception:
        pass
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# FTP honeypot
# ---------------------------------------------------------------------------
def handle_ftp(conn, addr):
    src_ip, src_port = addr
    username = None
    try:
        conn.sendall(b"220 (vsFTPd 3.0.3)\r\n")
        buf = b""
        conn.settimeout(15)
        while True:
            data = conn.recv(1024)
            if not data:
                break
            buf += data
            line = data.decode(errors="ignore").strip()
            if line.upper().startswith("USER"):
                username = line[5:].strip()
                conn.sendall(b"331 Please specify the password.\r\n")
            elif line.upper().startswith("PASS"):
                password = line[5:].strip()
                _capture("ftp", src_ip, src_port, 21, username=username, password=password, payload=buf.decode(errors="ignore"))
                conn.sendall(b"530 Login incorrect.\r\n")
                break
            elif line.upper().startswith("QUIT"):
                conn.sendall(b"221 Goodbye.\r\n")
                break
            else:
                conn.sendall(b"502 Command not implemented.\r\n")
    except Exception:
        pass
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# HTTP honeypot (fake admin login page)
# ---------------------------------------------------------------------------
FAKE_LOGIN_PAGE = b"""HTTP/1.1 200 OK
Content-Type: text/html
Connection: close

<html><head><title>Router Admin Login</title></head>
<body style="font-family:sans-serif;text-align:center;margin-top:80px;">
<h2>Admin Console</h2>
<form method="POST" action="/login">
Username: <input name="username"><br><br>
Password: <input name="password" type="password"><br><br>
<input type="submit" value="Login">
</form></body></html>
"""


def handle_http(conn, addr):
    src_ip, src_port = addr
    try:
        conn.settimeout(10)
        request = b""
        conn.setblocking(True)
        while True:
            chunk = conn.recv(4096)
            request += chunk
            if not chunk or b"\r\n\r\n" in request:
                break

        text = request.decode(errors="ignore")
        first_line = text.split("\r\n")[0] if text else ""
        headers_and_body = text.split("\r\n\r\n", 1)
        body = headers_and_body[1] if len(headers_and_body) > 1 else ""

        user_agent = None
        for line in text.split("\r\n"):
            if line.lower().startswith("user-agent:"):
                user_agent = line.split(":", 1)[1].strip()
                break

        username = password = None
        if "POST /login" in first_line and body:
            params = dict(p.split("=", 1) for p in body.split("&") if "=" in p)
            username = params.get("username")
            password = params.get("password")

        _capture("http", src_ip, src_port, 80, username=username, password=password,
                  payload=first_line, user_agent=user_agent)

        conn.sendall(FAKE_LOGIN_PAGE)
    except Exception:
        pass
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# SSH honeypot (via paramiko) — logs every auth attempt, always denies
# ---------------------------------------------------------------------------
if PARAMIKO_AVAILABLE:
    HOST_KEY = paramiko.RSAKey.generate(2048)

    class _SSHServerInterface(paramiko.ServerInterface):
        def __init__(self, addr):
            self.addr = addr

        def check_auth_password(self, username, password):
            _capture("ssh", self.addr[0], self.addr[1], 22, username=username, password=password)
            return paramiko.AUTH_FAILED

        def check_auth_publickey(self, username, key):
            _capture("ssh", self.addr[0], self.addr[1], 22, username=username, password="<pubkey-auth>")
            return paramiko.AUTH_FAILED

        def get_allowed_auths(self, username):
            return "password,publickey"

        def check_channel_request(self, kind, chanid):
            return paramiko.OPEN_SUCCEEDED

    def handle_ssh(conn, addr):
        try:
            transport = paramiko.Transport(conn)
            transport.add_server_key(HOST_KEY)
            server = _SSHServerInterface(addr)
            transport.start_server(server=server)
            chan = transport.accept(5)
            if chan:
                chan.close()
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass
else:
    def handle_ssh(conn, addr):
        # Fallback banner-grab honeypot if paramiko isn't installed
        src_ip, src_port = addr
        try:
            conn.sendall(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n")
            data = conn.recv(1024)
            _capture("ssh", src_ip, src_port, 22, payload=data.decode(errors="ignore"))
        except Exception:
            pass
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Generic listener runner
# ---------------------------------------------------------------------------
def _run_listener(port, handler, name):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", port))
    except PermissionError:
        print(f"[!] Permission denied binding port {port} for {name}. "
              f"Use sudo or choose an unprivileged port >1024.")
        return
    except OSError as e:
        print(f"[!] Could not bind port {port} for {name}: {e}")
        return

    sock.listen(50)
    print(f"[+] {name} honeypot listening on port {port}")
    while True:
        try:
            conn, addr = sock.accept()
            t = threading.Thread(target=handler, args=(conn, addr), daemon=True)
            t.start()
        except Exception:
            continue


DEFAULT_PORTS = {
    "ssh": 2222,
    "ftp": 2121,
    "telnet": 2323,
    "http": 8080,
}

HANDLERS = {
    "ssh": handle_ssh,
    "ftp": handle_ftp,
    "telnet": handle_telnet,
    "http": handle_http,
}


def start_all(ports: dict = None):
    """Start every honeypot service in its own background thread."""
    ports = ports or DEFAULT_PORTS
    threads = []
    for name, port in ports.items():
        handler = HANDLERS.get(name)
        if not handler:
            continue
        t = threading.Thread(target=_run_listener, args=(port, handler, name), daemon=True)
        t.start()
        threads.append(t)
    return threads
