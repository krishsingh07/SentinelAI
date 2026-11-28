from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Mapping
import warnings

import joblib
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

logger = logging.getLogger(__name__)

def _resolve_model_path() -> Path:
    primary = Path(__file__).resolve().parents[2] / "models" / "sentinelai_model.pkl"
    if primary.exists():
        return primary
    fallback = Path(__file__).resolve().parents[2] / "sentinelai_model.pkl"
    if fallback.exists():
        return fallback
    return primary


SENTINEL_MODEL_PATH = _resolve_model_path()
SENTINEL_DATASET_PATH = Path(__file__).resolve().parents[2] / "dataset" / "sentinelai_dataset_clean.csv"
EXPECTED_FEATURES = [
    "cache-control",
    "clear-site-data",
    "content-security-policy",
    "content-security-policy-report-only",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "expect-ct",
    "permissions-policy",
    "public-key-pins",
    "referrer-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-dns-prefetch-control",
    "x-frame-options",
    "x-permitted-cross-domain-policies",
    "x-xss-protection",
]

_cached_artifact: dict[str, Any] | None = None


def get_sentinel_model_status() -> dict[str, Any]:
    artifact = load_sentinel_model()
    dataset = pd.read_csv(
        SENTINEL_DATASET_PATH,
        usecols=["domain", *artifact["features"], "risk_level"],
    )
    model = artifact["model"]
    return {
        "status": "ready",
        "modelName": "SentinelAI Header Advisory Model",
        "algorithm": type(model).__name__,
        "artifact": SENTINEL_MODEL_PATH.name,
        "datasetFilename": SENTINEL_DATASET_PATH.name,
        "datasetSize": len(dataset),
        "featureCount": len(artifact["features"]),
        "featureNames": artifact["features"],
        "labels": [str(label) for label in model.classes_],
    }


def load_sentinel_model() -> dict[str, Any]:
    """
    Load the pre-trained Scikit-learn Decision Tree model artifact saved at
    backend/python/models/sentinelai_model.pkl.
    The artifact dictionary contains:
      - 'model': Trained DecisionTreeClassifier
      - 'features': List of 17 HTTP header feature column names
    """
    global _cached_artifact
    if _cached_artifact is not None:
        return _cached_artifact

    model_path = _resolve_model_path()
    if not model_path.exists():
        raise FileNotFoundError(
            f"SentinelAI model file not found at expected location: {model_path}"
        )

    try:
        with warnings.catch_warnings():
            # Suppress version disparity warnings (e.g., trained on 1.6.1, loaded on 1.9.1)
            warnings.simplefilter("ignore", category=UserWarning)
            artifact = joblib.load(model_path)
    except Exception as exc:
        logger.error("Failed to load sentinelai_model.pkl: %s", exc)
        raise RuntimeError(f"Failed to load SentinelAI model artifact: {exc}") from exc

    if not isinstance(artifact, dict) or "model" not in artifact or "features" not in artifact:
        raise ValueError("Invalid model artifact format. Expected a dict with 'model' and 'features' keys.")
    if not isinstance(artifact["model"], DecisionTreeClassifier):
        raise ValueError("Invalid model artifact: 'model' must be a scikit-learn DecisionTreeClassifier.")
    if artifact["features"] != EXPECTED_FEATURES:
        raise ValueError("Invalid model artifact: the 17 HTTP header features do not match the expected schema.")

    _cached_artifact = artifact
    logger.info("Successfully loaded SentinelAI Decision Tree model with %d features.", len(artifact["features"]))
    return _cached_artifact


def extract_header_features(
    headers: Mapping[str, Any],
    feature_cols: list[str],
) -> dict[str, int]:
    """
    Converts HTTP response headers into a binary feature map for each column in feature_cols:
    1 if present and not 'Missing' (or empty/none), 0 if missing.
    """
    # Normalize incoming header keys to lower-case stripped strings
    normalized_headers: dict[str, Any] = {}
    for key, value in headers.items():
        k = str(key).lower().strip()
        if isinstance(value, (list, tuple)):
            normalized_headers[k] = ", ".join(str(item) for item in value)
        else:
            normalized_headers[k] = value

    feature_vector: dict[str, int] = {}
    for col in feature_cols:
        val = normalized_headers.get(col)
        if val is None:
            feature_vector[col] = 0
        else:
            str_val = str(val).strip()
            if not str_val or str_val.lower() == "missing":
                feature_vector[col] = 0
            else:
                feature_vector[col] = 1

    return feature_vector


def predict_risk_from_headers(headers: Mapping[str, Any]) -> dict[str, Any]:
    """
    Takes a scanned website's HTTP response headers, extracts the 17 features,
    and returns advisory_risk_level ('Low Risk', 'Medium Risk', 'High Risk')
    along with class probabilities and posture breakdown.
    """
    artifact = load_sentinel_model()
    model = artifact["model"]
    feature_cols: list[str] = artifact["features"]

    feature_vector = extract_header_features(headers, feature_cols)

    # Build 1-row DataFrame with exact feature columns
    df_features = pd.DataFrame([[feature_vector[col] for col in feature_cols]], columns=feature_cols)

    prediction = str(model.predict(df_features)[0])
    raw_probabilities = model.predict_proba(df_features)[0]

    classes = getattr(model, "classes_", ["High Risk", "Low Risk", "Medium Risk"])
    class_probabilities: dict[str, float] = {
        str(cls): round(float(prob), 4)
        for cls, prob in zip(classes, raw_probabilities)
    }

    present_count = sum(feature_vector.values())
    missing_count = len(feature_cols) - present_count

    return {
        "advisory_risk_level": prediction,
        "class_probabilities": class_probabilities,
        "features": feature_vector,
        "feature_columns": feature_cols,
        "features_present_count": present_count,
        "features_missing_count": missing_count,
        "model_name": "DecisionTreeClassifier (sentinelai_model.pkl)",
        "is_advisory": True,
        "note": (
            "Machine learning advisory risk assessment based on 17 HTTP response header posture indicators. "
            "Kept distinct and isolated from verified deterministic scanner findings."
        ),
    }
