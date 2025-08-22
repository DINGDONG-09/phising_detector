# train.py
import os
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from joblib import dump
from features import url_to_features

DATA_PATH = "data/urls.csv"
MODEL_PATH = "model/url_model.joblib"

def main():
    if not os.path.exists(DATA_PATH):
        raise FileNotFoundError(f"Missing {DATA_PATH}. Create it with columns url,label")
    df = pd.read_csv(DATA_PATH)
    df = df.dropna(subset=["url", "label"]).reset_index(drop=True)

    X = np.vstack([url_to_features(u) for u in df["url"].astype(str).tolist()])
    y = df["label"].astype(int).values

    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)

    pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=300, class_weight="balanced"))
    ])
    pipe.fit(Xtr, ytr)

    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    dump(pipe, MODEL_PATH)
    print(f"✅ Saved model -> {MODEL_PATH}")

if __name__ == "__main__":
    main()
