# app.py
from flask import Flask, request, jsonify
from flask_cors import CORS
from joblib import load
import numpy as np
from pathlib import Path

import vt            # VirusTotal helper
import feeds         # OpenPhish helper
from features import url_to_features  # kamu sudah punya

THRESHOLD = 0.80  # konservatif untuk kurangi false positive

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})  # batasi origin saat production

# Load model (absolute path agar stabil)
MODEL_PATH = Path(__file__).parent / "model" / "url_model.joblib"
try:
    MODEL = load(MODEL_PATH)
    MODEL_LOAD_ERROR = None
except Exception as e:
    MODEL = None
    MODEL_LOAD_ERROR = f"Model load failed: {type(e).__name__}: {e}"

@app.post("/api/check")
def api_check():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "Missing url"}), 400

    # 1) VirusTotal dulu
    vt_result = vt.check(url)  # None jika no-key/timeout/error
    if vt_result:
        verdict = vt_result.get("verdict")  # 'malicious' | 'suspicious' | 'harmless'
        stats = vt_result.get("stats", {})
        if verdict in ("malicious", "suspicious"):
            return jsonify({
                "url": url, "prediction": "phishing",
                "probability": 1.0 if verdict == "malicious" else 0.9,
                "source": f"VirusTotal:{verdict}",
                "vt_stats": stats,
                "vt_cache": vt.cache_info(),
                "cache": feeds.cache_info(),
            }), 200
        # harmless != whitelist → lanjut ke OpenPhish & Model

    # 2) OpenPhish
    try:
        if feeds.is_in_openphish(url):
            return jsonify({
                "url": url, "prediction": "phishing", "probability": 1.0,
                "source": "OpenPhish",
                "vt_cache": vt.cache_info(),
                "cache": feeds.cache_info(),
            }), 200
    except Exception:
        pass

    # 3) Model fallback
    if MODEL is None:
        return jsonify({"error": "Model not available on server",
                        "details": MODEL_LOAD_ERROR}), 500

    feats = np.array([url_to_features(url)])
    prob = float(MODEL.predict_proba(feats)[0, 1])  # proba class=1 (phishing)
    pred = "phishing" if prob >= THRESHOLD else "legitimate"

    return jsonify({
        "url": url, "prediction": pred, "probability": round(prob, 4),
        "source": "model",
        "vt_cache": vt.cache_info(),
        "cache": feeds.cache_info(),
    }), 200

@app.get("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "model_loaded": MODEL is not None,
        "model_error": MODEL_LOAD_ERROR,
        "openphish_cache": feeds.cache_info(),
        "vt": vt.cache_info(),
    }), 200

if __name__ == "__main__":
    # dev server; production pakai: gunicorn app:app
    app.run(host="0.0.0.0", port=5000, debug=True)
