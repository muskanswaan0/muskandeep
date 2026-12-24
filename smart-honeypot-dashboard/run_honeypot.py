"""
run_honeypot.py
Standalone entry point to run ONLY the real honeypot listeners (no web dashboard).
Useful if you want the honeypot running on an internet-facing box and the
dashboard running elsewhere reading the same database (e.g. via shared disk
or by syncing data/honeypot.db).

Usage:
    python run_honeypot.py
    python run_honeypot.py --ssh 22 --ftp 21 --telnet 23 --http 80   # needs sudo
"""

import argparse
import time

from honeypot.database import init_db
from honeypot import services


def main():
    parser = argparse.ArgumentParser(description="Run Smart Honeypot service emulators")
    parser.add_argument("--ssh", type=int, default=2222)
    parser.add_argument("--ftp", type=int, default=2121)
    parser.add_argument("--telnet", type=int, default=2323)
    parser.add_argument("--http", type=int, default=8080)
    args = parser.parse_args()

    init_db()

    ports = {"ssh": args.ssh, "ftp": args.ftp, "telnet": args.telnet, "http": args.http}
    services.start_all(ports)

    print("[+] Honeypot running. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[+] Shutting down.")


if __name__ == "__main__":
    main()
