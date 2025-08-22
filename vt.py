# vt.py
# -----------------------------------------------------------
# VirusTotal URL reputation lookup (VT v3) dengan cache sederhana.
# - Tidak mem-fetch konten URL target (hanya kirim string ke VT)
# - Coba GET /urls/{id} (base64url tanpa padding)
# - Jika belum ada analisis, POST /urls lalu poll /analyses/{id} sebentar
# -----------------------------------------------------------

import base64
import time
from typing import Dict, Any, Optional
import os
import requests
from dotenv import load_dotenv

load_dotenv()
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
VT_BASE = "https://www.virustotal.com/api/v3"
TIMEOUT = 12
CACHE_TTL = 10 * 60  # 10 menit

_headers = {"x-apikey": VT_API_KEY} if VT_API_KEY else {}
_cache: Dict[str, Dict[str, Any]] = {"ts": 0.0, "data": {}}  # { url_norm: {...} }

def _now() -> float:
    return time.time()

def _b64url_no_pad(s: str) -> str:
    b = base64.urlsafe_b64encode(s.encode("utf-8")).decode("ascii")
    return b.rstrip("=")

def _norm(u: str) -> str:
    # normalisasi ringan: trim spasi
    return (u or "").strip()

def _cache_get(u: str) -> Optional[Dict[str, Any]]:
    e = _cache["data"].get(u)
    if not e:
        return None
    if _now() - e["ts"] > CACHE_TTL:
        return None
    return e

def _cache_set(u: str, payload: Dict[str, Any]) -> None:
    payload["ts"] = _now()
    _cache["data"][u] = payload

def _parse_stats(stats: Dict[str, Any]) -> Dict[str, int]:
    # stats keys: harmless, malicious, suspicious, undetected, timeout
    return {
        "harmless": int(stats.get("harmless", 0)),
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "timeout": int(stats.get("timeout", 0)),
    }

def _decide(stats: Dict[str, int]) -> str:
    # kebijakan sederhana: jika ada malicious>0 -> "malicious"
    # jika suspicious>0 -> "suspicious"
    # selain itu -> "harmless"
    if stats["malicious"] > 0:
        return "malicious"
    if stats["suspicious"] > 0:
        return "suspicious"
    return "harmless"

def _get_url_report(u: str) -> Optional[Dict[str, Any]]:
    if not VT_API_KEY:
        return None
    url_id = _b64url_no_pad(u)
    r = requests.get(f"{VT_BASE}/urls/{url_id}", headers=_headers, timeout=TIMEOUT)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    data = r.json().get("data", {})
    attrs = data.get("attributes", {})
    stats = _parse_stats(attrs.get("last_analysis_stats", {}))
    verdict = _decide(stats)
    return {"verdict": verdict, "stats": stats, "source": "VirusTotal:get"}

def _submit_and_poll(u: str, max_wait: float = 6.0) -> Optional[Dict[str, Any]]:
    if not VT_API_KEY:
        return None
    # submit
    r = requests.post(f"{VT_BASE}/urls", headers=_headers, data={"url": u}, timeout=TIMEOUT)
    r.raise_for_status()
    analysis_id = r.json().get("data", {}).get("id")
    if not analysis_id:
        return None
    # poll sedikit
    deadline = _now() + max_wait
    while _now() < deadline:
        rr = requests.get(f"{VT_BASE}/analyses/{analysis_id}", headers=_headers, timeout=TIMEOUT)
        if rr.status_code == 200:
            st = rr.json().get("data", {}).get("attributes", {}).get("status")
            if st == "completed":
                stats = _parse_stats(rr.json().get("data", {}).get("attributes", {}).get("stats", {}))
                verdict = _decide(stats)
                return {"verdict": verdict, "stats": stats, "source": "VirusTotal:analyses"}
        time.sleep(1.0)
    return None

def check(u: str) -> Optional[Dict[str, Any]]:
    """
    Kembalikan dict { verdict: 'malicious'|'suspicious'|'harmless', stats:{...}, source:'...' }
    atau None jika tidak bisa cek (no API key / error).
    """
    try:
        norm = _norm(u)
        if not norm:
            return None

        ce = _cache_get(norm)
        if ce:
            return ce

        # coba GET report dulu
        rep = _get_url_report(norm)
        if rep is None:
            # belum ada analisis, submit + poll cepat
            rep = _submit_and_poll(norm)

        if rep:
            _cache_set(norm, rep)
        return rep
    except Exception:
        return None

def cache_info() -> Dict[str, Any]:
    return {
        "cached_urls": len(_cache["data"]),
        "ttl_seconds": CACHE_TTL,
        "has_key": bool(VT_API_KEY),
    }
