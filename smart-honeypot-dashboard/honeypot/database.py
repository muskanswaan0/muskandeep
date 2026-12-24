"""
database.py
Handles all SQLite database operations for the Smart Honeypot project.
Stores every captured attack attempt with enrichment data (geo + threat score).
"""

import sqlite3
import os
import threading
from contextlib import contextmanager
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "honeypot.db")

_lock = threading.Lock()


@contextmanager
def get_conn():
    """Thread-safe context-managed SQLite connection."""
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    """Create tables if they don't already exist."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS attacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                src_port INTEGER,
                dst_port INTEGER,
                service TEXT NOT NULL,
                username TEXT,
                password TEXT,
                payload TEXT,
                user_agent TEXT,
                country TEXT,
                city TEXT,
                lat REAL,
                lon REAL,
                isp TEXT,
                threat_score INTEGER DEFAULT 0,
                threat_level TEXT DEFAULT 'low',
                is_demo INTEGER DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_attacks_ip ON attacks (src_ip)
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_attacks_timestamp ON attacks (timestamp)
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS ip_reputation (
                src_ip TEXT PRIMARY KEY,
                attempt_count INTEGER DEFAULT 1,
                first_seen TEXT,
                last_seen TEXT,
                max_threat_score INTEGER DEFAULT 0
            )
        """)


def insert_attack(record: dict):
    """Insert a single captured attack event into the database."""
    with _lock:
        with get_conn() as conn:
            conn.execute("""
                INSERT INTO attacks
                (timestamp, src_ip, src_port, dst_port, service, username, password,
                 payload, user_agent, country, city, lat, lon, isp, threat_score, threat_level, is_demo)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                record.get("timestamp", datetime.utcnow().isoformat()),
                record.get("src_ip", "0.0.0.0"),
                record.get("src_port"),
                record.get("dst_port"),
                record.get("service", "unknown"),
                record.get("username"),
                record.get("password"),
                record.get("payload"),
                record.get("user_agent"),
                record.get("country"),
                record.get("city"),
                record.get("lat"),
                record.get("lon"),
                record.get("isp"),
                record.get("threat_score", 0),
                record.get("threat_level", "low"),
                1 if record.get("is_demo") else 0,
            ))

            # upsert ip_reputation
            row = conn.execute(
                "SELECT * FROM ip_reputation WHERE src_ip = ?", (record.get("src_ip"),)
            ).fetchone()
            now = record.get("timestamp", datetime.utcnow().isoformat())
            if row:
                conn.execute("""
                    UPDATE ip_reputation
                    SET attempt_count = attempt_count + 1,
                        last_seen = ?,
                        max_threat_score = MAX(max_threat_score, ?)
                    WHERE src_ip = ?
                """, (now, record.get("threat_score", 0), record.get("src_ip")))
            else:
                conn.execute("""
                    INSERT INTO ip_reputation (src_ip, attempt_count, first_seen, last_seen, max_threat_score)
                    VALUES (?, 1, ?, ?, ?)
                """, (record.get("src_ip"), now, now, record.get("threat_score", 0)))


def get_recent_attacks(limit=100):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM attacks ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def get_all_attacks():
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM attacks ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


def get_stats():
    """Aggregate statistics for dashboard summary cards & charts."""
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) c FROM attacks").fetchone()["c"]
        unique_ips = conn.execute("SELECT COUNT(DISTINCT src_ip) c FROM attacks").fetchone()["c"]

        by_service = conn.execute("""
            SELECT service, COUNT(*) c FROM attacks GROUP BY service ORDER BY c DESC
        """).fetchall()

        top_ips = conn.execute("""
            SELECT src_ip, COUNT(*) c, MAX(threat_score) max_score, country
            FROM attacks GROUP BY src_ip ORDER BY c DESC LIMIT 10
        """).fetchall()

        top_credentials = conn.execute("""
            SELECT username, password, COUNT(*) c FROM attacks
            WHERE username IS NOT NULL AND username != ''
            GROUP BY username, password ORDER BY c DESC LIMIT 10
        """).fetchall()

        by_country = conn.execute("""
            SELECT country, COUNT(*) c FROM attacks
            WHERE country IS NOT NULL AND country != ''
            GROUP BY country ORDER BY c DESC LIMIT 10
        """).fetchall()

        threat_levels = conn.execute("""
            SELECT threat_level, COUNT(*) c FROM attacks GROUP BY threat_level
        """).fetchall()

        timeline = conn.execute("""
            SELECT substr(timestamp, 1, 16) AS minute, COUNT(*) c
            FROM attacks GROUP BY minute ORDER BY minute DESC LIMIT 30
        """).fetchall()

        return {
            "total_attacks": total,
            "unique_ips": unique_ips,
            "by_service": [dict(r) for r in by_service],
            "top_ips": [dict(r) for r in top_ips],
            "top_credentials": [dict(r) for r in top_credentials],
            "by_country": [dict(r) for r in by_country],
            "threat_levels": [dict(r) for r in threat_levels],
            "timeline": [dict(r) for r in reversed(timeline)],
        }


def get_map_points():
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT src_ip, lat, lon, country, city, COUNT(*) c, MAX(threat_score) max_score
            FROM attacks
            WHERE lat IS NOT NULL AND lon IS NOT NULL
            GROUP BY src_ip
        """).fetchall()
        return [dict(r) for r in rows]


def clear_all():
    with get_conn() as conn:
        conn.execute("DELETE FROM attacks")
        conn.execute("DELETE FROM ip_reputation")
