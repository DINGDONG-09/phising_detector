# feeds.py
# Cached OpenPhish lookups with normalization and debug helpers.

import time
import requests
from urllib.parse import urlsplit, urlunsplit
from threading import Lock

OPENPHISH_URL = "https://openphish.com/feed.txt"
CACHE_TTL = 10 * 60   # seconds (5–15 min recommended)
REQUEST_TIMEOUT = 15  # seconds

_cache = {
    "ts": 0.0,
    "urls": set(),    # normalized URLs
    "raw_count": 0,
    "err": None,
}
_lock = Lock()

def _normalize(u: str) -> str:
    """Lowercase, strip default ports, drop trailing slash (except root)."""
    u = (u or "").strip()
    parts = urlsplit(u)
    scheme = (parts.scheme or "").lower()
    netloc = (parts.netloc or "").lower()

    if netloc.endswith(":80") and scheme == "http":
        netloc = netloc[:-3]
    if netloc.endswith(":443") and scheme == "https":
        netloc = netloc[:-4]

    path = parts.path or ""
    if path and path != "/" and path.endswith("/"):
        path = path[:-1]

    return urlunsplit((scheme, netloc, path, parts.query or "", parts.fragment or ""))

def _refresh_if_needed():
    now = time.time()
    with _lock:
        if _cache["urls"] and now - _cache["ts"] < CACHE_TTL:
            return
        try:
            resp = requests.get(OPENPHISH_URL, timeout=REQUEST_TIMEOUT)
            resp.raise_for_status()
            lines = [ln.strip() for ln in resp.text.splitlines() if ln and not ln.startswith("#")]
            normed = {_normalize(ln) for ln in lines}
            _cache["urls"] = normed
            _cache["raw_count"] = len(lines)
            _cache["ts"] = now
            _cache["err"] = None
        except Exception as e:
            _cache["err"] = f"{type(e).__name__}: {e}"

def is_in_openphish(url: str) -> bool:
    _refresh_if_needed()
    n = _normalize(url)
    with _lock:
        return n in _cache["urls"]

def cache_info() -> dict:
    with _lock:
        age = int(time.time() - _cache["ts"]) if _cache["ts"] else None
        return {
            "items": len(_cache["urls"]),
            "raw_count": _cache["raw_count"],
            "age_seconds": age,
            "ttl_seconds": CACHE_TTL,
            "last_error": _cache["err"],
        }

# Debug helpers
def sample(n: int = 5):
    _refresh_if_needed()
    with _lock:
        return list(_cache["urls"])[:max(0, n)]
