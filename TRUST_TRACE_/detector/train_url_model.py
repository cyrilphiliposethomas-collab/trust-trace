import json
import os
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from config import Config
from detector.url_features import FEATURE_COLUMNS, extract_url_features


def _resolve_columns(df):
    url_candidates = ["url", "URL", "Url", "domain", "link"]
    label_candidates = ["label", "Label", "class", "Class", "status", "is_phishing", "target"]

    url_col = next((c for c in url_candidates if c in df.columns), None)
    label_col = next((c for c in label_candidates if c in df.columns), None)

    if not url_col or not label_col:
        raise ValueError(
            f"Could not find URL or label columns in CSV. Available columns: {list(df.columns)}"
        )
    return url_col, label_col


def _normalize_label(series):
    if pd.api.types.is_numeric_dtype(series):
        unique_vals = sorted(series.dropna().unique().tolist())
        if set(unique_vals) == {0, 1}:
            return series.astype(int)
        if set(unique_vals) == {-1, 1}:
            return (series == 1).astype(int)

    cleaned = series.astype(str).str.strip().str.lower()
    malicious_tokens = {"1", "phishing", "phish", "malicious", "bad", "scam", "true", "yes"}
    legit_tokens = {"0", "legitimate", "legit", "benign", "good", "safe", "false", "no"}

    mapped = cleaned.map(
        lambda v: 1 if v in malicious_tokens else (0 if v in legit_tokens else None)
    )
    if mapped.isna().any():
        bad_vals = cleaned[mapped.isna()].unique().tolist()[:10]
        raise ValueError(f"Unrecognized label values found: {bad_vals}")
    return mapped.astype(int)


def train_and_evaluate(dataset_path=None, test_size=0.2, random_state=42):
    primary_csv = os.path.join(Config.BASE_DIR, "datasets", "phishing_urls.csv")
    fallback_csv = os.path.join(Config.BASE_DIR, "datasets", "sample_urls.csv")
    csv_path = dataset_path or (primary_csv if os.path.exists(primary_csv) else fallback_csv)

    if not os.path.exists(csv_path):
        raise FileNotFoundError(
            f"Dataset not found at '{primary_csv}'. Place your labeled CSV file there before training."
        )

    print(f"Loading dataset from: {csv_path}")
    df = pd.read_csv(csv_path)
    url_col, label_col = _resolve_columns(df)

    df = df[[url_col, label_col]].dropna().drop_duplicates(subset=[url_col]).copy()
    df["y"] = _normalize_label(df[label_col])

    feature_rows = [extract_url_features(u) for u in df[url_col]]
    X = pd.DataFrame(feature_rows)[FEATURE_COLUMNS]
    y = df["y"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_split=2,
        min_samples_leaf=1,
        class_weight="balanced",
        n_jobs=-1,
        random_state=random_state,
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    metrics = {
        "dataset_source": os.path.basename(csv_path),
        "samples_used": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
    }

    models_dir = os.path.join(Config.BASE_DIR, "models")
    os.makedirs(models_dir, exist_ok=True)

    model_path = os.path.join(models_dir, "rf_url_model.pkl")
    meta_path = os.path.join(models_dir, "rf_url_metadata.json")

    joblib.dump(model, model_path)

    importances = dict(
        sorted(
            zip(FEATURE_COLUMNS, [round(float(w), 5) for w in model.feature_importances_]),
            key=lambda item: item[1],
            reverse=True,
        )
    )
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "features": FEATURE_COLUMNS,
                "metrics": metrics,
                "top_feature_importances": importances,
            },
            f,
            indent=2,
        )

    print("=== TRUST TRACE - Random Forest URL Model Evaluation ===")
    print(f"Total unique URLs trained on : {metrics['samples_used']}")
    print(f"Accuracy                     : {metrics['accuracy']}")
    print(f"Precision                    : {metrics['precision']}")
    print(f"Recall                       : {metrics['recall']}")
    print(f"F1-Score                     : {metrics['f1_score']}")
    print(f"Confusion Matrix [TN,FP/FN,TP]: {metrics['confusion_matrix']}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"], zero_division=0))
    print(f"Saved model to: {model_path}")
    print(f"Saved metadata to: {meta_path}")


if __name__ == "__main__":
    train_and_evaluate()
