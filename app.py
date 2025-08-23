
import os
from time import time
from collections import defaultdict
from pathlib import Path

from flask import Flask, request, jsonify
from flask_cors import CORS
import numpy as np
from joblib import load

import vt           
import feeds         
from features import url_to_features


THRESHOLD = float(os.getenv("THRESHOLD", "0.80"))
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "*")       


VT_HARMLESS_IS_LEGIT = os.getenv("VT_HARMLESS_IS_LEGIT", "true").lower() in ("1", "true", "yes")


RATE_WINDOW = int(os.getenv("RATE_WINDOW", "60"))   
RATE_LIMIT  = int(os.getenv("RATE_LIMIT",  "30"))   


app = Flask(__name__)
CORS(app, resources={
    r"/api/*": {
        "origins": [o.strip() for o in CORS_ORIGINS.split(",")] if CORS_ORIGINS != "*" else "*"
    }
})


MODEL_PATH = Path(__file__).parent / "model" / "url_model.joblib"
try:
    MODEL = load(MODEL_PATH)
    MODEL_LOAD_ERROR = None
except Exception as e:
    MODEL = None
    MODEL_LOAD_ERROR = f"{type(e).__name__}: {e}"


_bucket = defaultdict(list)

def _client_ip() -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "unknown"

@app.before_request
def _ratelimit():
    if not request.path.startswith("/api/"):
        return
    ip = _client_ip()
    now = time()
    recent = [t for t in _bucket[ip] if now - t < RATE_WINDOW]
    _bucket[ip] = recent
    if len(recent) >= RATE_LIMIT:
        return jsonify({"error": "rate_limited"}), 429
    _bucket[ip].append(now)


@app.post("/api/check")
def api_check():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "Missing url"}), 400

   
    vt_result = vt.check(url)
    if vt_result:
        verdict = vt_result.get("verdict")
        stats   = vt_result.get("stats", {})
        if verdict in ("malicious", "suspicious"):
            
            return jsonify({
                "url": url,
                "prediction": "phishing",
                "probability": 1.0 if verdict == "malicious" else 0.9,
                "source": f"VirusTotal:{verdict}",
                "vt_stats": stats,
                "openphish_cache": feeds.cache_info(),
            }), 200
        if verdict == "harmless" and VT_HARMLESS_IS_LEGIT:
            
            return jsonify({
                "url": url,
                "prediction": "legitimate",
                "probability": 0.0,
                "source": "VirusTotal:harmless",
                "vt_stats": stats,
                "openphish_cache": feeds.cache_info(),
            }), 200
        

   
    try:
        if feeds.is_in_openphish(url):
            return jsonify({
                "url": url,
                "prediction": "phishing",
                "probability": 1.0,
                "source": "OpenPhish",
                "openphish_cache": feeds.cache_info(),
            }), 200
    except Exception:
       
        pass

   
    if MODEL is None:
        return jsonify({"error": "Model not available on server", "details": MODEL_LOAD_ERROR}), 500

    feats = np.array([url_to_features(url)])
    prob = float(MODEL.predict_proba(feats)[0, 1]) 
    pred = "phishing" if prob >= THRESHOLD else "legitimate"

    return jsonify({
        "url": url,
        "prediction": pred,
        "probability": round(prob, 4),
        "source": "model",
        "openphish_cache": feeds.cache_info(),
    }), 200


@app.get("/api/health")
def health():
    """Minimal, safe health info (no secrets)."""
    vt_info = vt.cache_info()
    vt_slim = {
        "cached_urls": vt_info.get("cached_urls", 0),
        "ttl_seconds": vt_info.get("ttl_seconds", 0),
       
    }
    op = feeds.cache_info()
    op_slim = {
        "items": op.get("items", 0),
        "age_seconds": op.get("age_seconds"),
        "ttl_seconds": op.get("ttl_seconds", 0),
        "last_error": op.get("last_error"),
    }
    return jsonify({
        "status": "ok",
        "model_loaded": MODEL is not None,
        "model_error": MODEL_LOAD_ERROR,
        "vt": vt_slim,
        "openphish": op_slim,
        "rate_limit": {"window": RATE_WINDOW, "limit": RATE_LIMIT},
        "vt_harmless_is_legit": VT_HARMLESS_IS_LEGIT,
        "threshold": THRESHOLD,
    }), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=True)
