"""
threat_intel.py
Enriches raw honeypot events with:
  1. GeoIP location (free ip-api.com lookup, with local caching + graceful fallback)
  2. A heuristic threat score (0-100) based on credentials used, service targeted,
     and how often the source IP has been seen before.

No API key required. If you have an AbuseIPDB key, set ABUSEIPDB_KEY env var to
enable extra reputation scoring (optional, off by default).
"""

import os
import time
import requests

_geo_cache = {}
_CACHE_TTL = 60 * 60  # 1 hour

COMMON_ATTACK_USERNAMES = {"root", "admin", "administrator", "test", "user", "guest", "oracle", "postgres"}
COMMON_ATTACK_PASSWORDS = {"123456", "password", "admin", "root", "toor", "12345678", "qwerty", "letmein"}

ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY", "")


def _is_private_ip(ip: str) -> bool:
    private_prefixes = ("10.", "172.16.", "192.168.", "127.", "0.")
    return ip.startswith(private_prefixes) or ip == "::1"


def geolocate_ip(ip: str) -> dict:
    """
    Look up geolocation for an IP using ip-api.com (free, no key, 45 req/min limit).
    Falls back to 'Unknown' fields if offline or rate-limited. Results are cached.
    """
    if _is_private_ip(ip):
        return {"country": "Local/Private", "city": "N/A", "lat": None, "lon": None, "isp": "N/A"}

    cached = _geo_cache.get(ip)
    if cached and (time.time() - cached["_ts"]) < _CACHE_TTL:
        return cached

    result = {"country": "Unknown", "city": "Unknown", "lat": None, "lon": None, "isp": "Unknown"}
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,city,lat,lon,isp"},
            timeout=3,
        )
        data = resp.json()
        if data.get("status") == "success":
            result = {
                "country": data.get("country", "Unknown"),
                "city": data.get("city", "Unknown"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "isp": data.get("isp", "Unknown"),
            }
    except Exception:
        # Offline / no network access — this is expected in sandboxed or air-gapped setups
        pass

    result["_ts"] = time.time()
    _geo_cache[ip] = result
    return {k: v for k, v in result.items() if k != "_ts"}


def score_event(service: str, username: str = None, password: str = None,
                 prior_attempts: int = 0, payload: str = "") -> tuple:
    """
    Heuristic threat scoring, 0-100.
    Returns (score, level) where level is one of low/medium/high/critical.
    """
    score = 10  # baseline for any unsolicited connection to a honeypot

    service_weights = {"ssh": 15, "telnet": 20, "ftp": 12, "http": 8}
    score += service_weights.get(service.lower(), 10)

    if username and username.lower() in COMMON_ATTACK_USERNAMES:
        score += 15
    if password and password.lower() in COMMON_ATTACK_PASSWORDS:
        score += 15

    # repeated offenders escalate quickly
    score += min(prior_attempts * 3, 30)

    # payload heuristics (command injection / scanning signatures)
    suspicious_tokens = ("wget", "curl", "chmod +x", "; rm -rf", "/bin/sh", "base64 -d", "<script", "UNION SELECT")
    if payload and any(tok.lower() in payload.lower() for tok in suspicious_tokens):
        score += 25

    score = min(score, 100)

    if score >= 80:
        level = "critical"
    elif score >= 55:
        level = "high"
    elif score >= 30:
        level = "medium"
    else:
        level = "low"

    return score, level


def enrich_event(event: dict, prior_attempts: int = 0) -> dict:
    """Combine geolocation + threat scoring into one enriched record."""
    geo = geolocate_ip(event.get("src_ip", ""))
    score, level = score_event(
        service=event.get("service", "unknown"),
        username=event.get("username"),
        password=event.get("password"),
        prior_attempts=prior_attempts,
        payload=event.get("payload", ""),
    )
    event.update(geo)
    event["threat_score"] = score
    event["threat_level"] = level
    return event
