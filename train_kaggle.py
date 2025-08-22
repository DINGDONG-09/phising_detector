# train_kaggle.py (compatible Python 3.8/3.9)
# ------------------------------------------------------------
# Load dataset Kaggle "malicious-urls-dataset" (CSV/XLSX),
# bersihkan, mapping label -> biner (phishing=1, lainnya=0),
# latih model (feats atau tfidf), simpan ke model/url_model.joblib
#
# Cara pakai:
#   python train_kaggle.py
#   python train_kaggle.py --pipeline tfidf
#   python train_kaggle.py --path "D:\Dicky\phising_detector\malicious_phish.xlsx"
# ------------------------------------------------------------

import argparse
import os
from typing import Optional
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import dump
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score

# ====== Lokasi default file ======
ROOT = Path(__file__).parent
DATA_DIR = ROOT / "data"
DEFAULT_CSV = DATA_DIR / "malicious_phish.csv"
DEFAULT_XLSX = ROOT / "malicious_phish.xlsx"  # sesuai screenshot kamu
MODEL_PATH = ROOT / "model" / "url_model.joblib"
# =================================


def find_dataset(user_path: Optional[str] = None) -> Path:
    """Prioritas: arg --path > data/malicious_phish.csv > malicious_phish.xlsx (root)."""
    if user_path:
        p = Path(user_path)
        if not p.exists():
            raise FileNotFoundError(f"File tidak ditemukan: {p}")
        return p
    if DEFAULT_CSV.exists():
        return DEFAULT_CSV
    if DEFAULT_XLSX.exists():
        return DEFAULT_XLSX
    raise FileNotFoundError(
        f"Tidak menemukan dataset. Taruh file CSV di {DEFAULT_CSV} "
        f"atau Excel di {DEFAULT_XLSX}, atau gunakan --path."
    )


def load_dataframe(path: Path) -> pd.DataFrame:
    """Load CSV/XLSX ke DataFrame, dan cek kolom utama."""
    print(f"📦 Memuat dataset: {path}")
    if path.suffix.lower() in (".xlsx", ".xls"):
        df = pd.read_excel(path)
    else:
        df = pd.read_csv(path)

    if "url" not in df.columns:
        raise ValueError("Kolom 'url' tidak ada di dataset.")

    # cari kolom label yang umum
    label_col = None
    for c in ("label", "labels", "target", "type", "class"):
        if c in df.columns:
            label_col = c
            break
    if label_col is None:
        raise ValueError("Kolom label tidak ditemukan (cari: label/type/target/class).")

    df = df[["url", label_col]].rename(columns={label_col: "label"})
    # bersih
    df = df.dropna(subset=["url", "label"])
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)
    print(f"✅ Rows setelah bersih: {len(df)}")
    return df


def map_to_binary(df: pd.DataFrame):
    """
    Mapping label jadi biner:
      phishing -> 1
      selain itu (benign/defacement/malware/…) -> 0
    """
    y = (df["label"].astype(str).str.lower() == "phishing").astype(int)
    X = df["url"].astype(str)
    print("🔎 Distribusi label biner (1=phishing, 0=lainnya):")
    print(y.value_counts().sort_index())
    return X, y


# ========= Pipeline A: fitur-handcrafted (ringan, cepat) =========
def train_pipeline_feats(X_urls: pd.Series, y: pd.Series):
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.linear_model import LogisticRegression
    from features import url_to_features  # pakai fitur dari app kamu

    X = np.vstack([url_to_features(u) for u in X_urls.tolist()])
    Xtr, Xte, ytr, yte = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=500, class_weight="balanced")),
    ])
    pipe.fit(Xtr, ytr)

    yprob = pipe.predict_proba(Xte)[:, 1]
    ypred = (yprob >= 0.5).astype(int)
    print("\n== Evaluasi: Handcrafted Features ==")
    print(classification_report(yte, ypred, digits=4))
    try:
        print("ROC AUC:", roc_auc_score(yte, yprob))
    except Exception:
        pass
    return pipe


# ========= Pipeline B: TF-IDF char n-gram (lebih akurat, lebih berat) =========
def train_pipeline_tfidf(X_urls: pd.Series, y: pd.Series):
    from sklearn.pipeline import Pipeline
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression

    Xtr, Xte, ytr, yte = train_test_split(
        X_urls, y, test_size=0.20, random_state=42, stratify=y
    )

    pipe = Pipeline([
        ("tfidf", TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5),
            min_df=2,
            max_features=300000  # turunkan kalau RAM kecil
        )),
        ("clf", LogisticRegression(max_iter=600, class_weight="balanced")),
    ])
    pipe.fit(Xtr, ytr)

    yprob = pipe.predict_proba(Xte)[:, 1]
    ypred = (yprob >= 0.5).astype(int)
    print("\n== Evaluasi: TF-IDF Char n-gram ==")
    print(classification_report(yte, ypred, digits=4))
    try:
        print("ROC AUC:", roc_auc_score(yte, yprob))
    except Exception:
        pass
    return pipe


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pipeline", choices=["feats", "tfidf"], default="feats",
                        help="feats=ringan, tfidf=lebih akurat (lebih berat).")
    parser.add_argument("--path", type=str, default=None,
                        help="Path file dataset (CSV/XLSX). Jika kosong, dicari otomatis.")
    args = parser.parse_args()

    ds_path = find_dataset(args.path)
    df = load_dataframe(ds_path)
    X_urls, y = map_to_binary(df)

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    if args.pipeline == "tfidf":
        model = train_pipeline_tfidf(X_urls, y)
    else:
        model = train_pipeline_feats(X_urls, y)

    dump(model, MODEL_PATH)
    print(f"\n💾 Model disimpan ke: {MODEL_PATH.resolve()}")
    print("Selesai. Jalankan Flask API dan cek /api/health (model_loaded: true).")


if __name__ == "__main__":
    main()
