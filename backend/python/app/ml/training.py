from __future__ import annotations

import logging
import pickle
from pathlib import Path
from typing import Any, Mapping

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier


FEATURE_COLUMNS = [
    "https_enabled",
    "csp_enabled",
    "hsts_enabled",
    "x_frame_options_enabled",
    "x_content_type_options_enabled",
    "secure_cookie_enabled",
    "httponly_cookie_enabled",
    "samesite_cookie_enabled",
]
LABELS = ["Low Risk", "Medium Risk", "High Risk"]
LABEL_MAPPING = {label: index for index, label in enumerate(LABELS)}
MODEL_NAME = "SentinelRisk Classifier"
ALGORITHM = "DecisionTreeClassifier"
DATASET_SOURCE = "Synthetic, manually labelled educational examples"
DATASET_DESCRIPTION = (
    "Small synthetic teaching dataset. Labels follow the documented security-control coverage rubric; "
    "they are not measured vulnerability outcomes or production training data."
)
_backend_root = Path(__file__).resolve().parents[2]
DATASET_PATH = _backend_root / "dataset" / "security_dataset.csv"
MODEL_PATH = _backend_root / "trained_models" / "risk_tree.joblib"
_logger = logging.getLogger(__name__)


class ModelLoadError(RuntimeError):
    """The saved model exists but is incompatible or cannot be loaded."""


def _read_dataset() -> tuple[pd.DataFrame, pd.Series]:
    dataset = pd.read_csv(DATASET_PATH)
    required = [*FEATURE_COLUMNS, "risk_label"]
    if dataset.empty or any(column not in dataset.columns for column in required):
        raise ValueError("The educational dataset is empty or missing required columns.")

    raw_features = dataset[FEATURE_COLUMNS].to_numpy(dtype=np.float64)
    if not np.isfinite(raw_features).all() or not np.isin(raw_features, [0, 1]).all():
        raise ValueError("Security feature columns must contain only 0 or 1 values.")
    if dataset[FEATURE_COLUMNS].isna().any().any() or dataset["risk_label"].isna().any():
        raise ValueError("The educational dataset must not contain missing features or labels.")
    if dataset.duplicated(subset=FEATURE_COLUMNS).any():
        raise ValueError("The educational dataset contains duplicate feature rows.")

    features = pd.DataFrame(raw_features.astype(np.int8), columns=FEATURE_COLUMNS)
    labels = dataset["risk_label"].astype(str)
    if set(labels.unique()) != set(LABELS):
        raise ValueError("The dataset must contain all three documented risk labels.")
    if labels.value_counts().min() < 2 or int(np.ceil(len(labels) * 0.2)) < len(LABELS):
        raise ValueError("The dataset needs at least two examples per risk class for a stratified split.")
    return features, labels


def train_model() -> dict[str, Any]:
    features, labels = _read_dataset()
    x_train, x_test, y_train, y_test = train_test_split(
        features,
        labels,
        test_size=0.2,
        random_state=42,
        stratify=labels,
    )
    evaluation_model = DecisionTreeClassifier(max_depth=4, random_state=42)
    evaluation_model.fit(x_train, y_train)
    predictions = evaluation_model.predict(x_test)
    matrix = confusion_matrix(y_test, predictions, labels=LABELS)
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, predictions)), 4),
        "precision": round(float(precision_score(y_test, predictions, labels=LABELS, average="macro", zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, predictions, labels=LABELS, average="macro", zero_division=0)), 4),
        "f1Score": round(float(f1_score(y_test, predictions, labels=LABELS, average="macro", zero_division=0)), 4),
        "confusionMatrix": matrix.tolist(),
    }

    model = DecisionTreeClassifier(max_depth=4, random_state=42)
    model.fit(features, labels)
    feature_importance = {
        name: round(float(value), 6)
        for name, value in zip(FEATURE_COLUMNS, model.feature_importances_)
    }
    training_metadata = {
        **metrics,
        "modelName": MODEL_NAME,
        "algorithm": ALGORITHM,
        "datasetSize": len(features),
        "datasetSource": DATASET_SOURCE,
        "trainingSamples": len(x_train),
        "testingSamples": len(x_test),
        "labels": LABELS,
        "featureImportance": feature_importance,
    }
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": model,
            "features": FEATURE_COLUMNS,
            "labels": LABELS,
            "label_mapping": LABEL_MAPPING,
            "training_metadata": training_metadata,
        },
        MODEL_PATH,
        compress=3,
    )
    return {
        **training_metadata,
        "status": "trained",
        "datasetDescription": DATASET_DESCRIPTION,
    }


def load_model_artifact() -> dict[str, Any]:
    if not MODEL_PATH.exists():
        raise FileNotFoundError("Train the educational model before requesting a prediction.")

    try:
        saved = joblib.load(MODEL_PATH)
    except (OSError, EOFError, ValueError, ImportError, AttributeError, TypeError, pickle.UnpicklingError) as exc:
        _logger.warning("Saved ML model could not be loaded; retraining is required.")
        raise ModelLoadError("The saved model could not be loaded. Retrain the model to replace it.") from exc

    if (
        not isinstance(saved, dict)
        or not isinstance(saved.get("model"), DecisionTreeClassifier)
        or saved.get("features") != FEATURE_COLUMNS
        or saved.get("labels") != LABELS
        or saved.get("label_mapping") != LABEL_MAPPING
        or not isinstance(saved.get("training_metadata"), dict)
    ):
        _logger.warning("Saved ML model has incompatible metadata; retraining is required.")
        raise ModelLoadError("The saved model is incompatible with the current feature schema. Retrain the model.")
    return saved


def predict_risk(features: Mapping[str, bool | None]) -> dict[str, str]:
    missing_features = [name for name in FEATURE_COLUMNS if name not in features or features[name] is None]
    if missing_features:
        missing_labels = ", ".join(name.replace("_", " ") for name in missing_features)
        raise ValueError(f"Prediction unavailable; these features were not observed: {missing_labels}.")
    invalid_features = [name for name in FEATURE_COLUMNS if not isinstance(features[name], bool)]
    if invalid_features:
        invalid_labels = ", ".join(name.replace("_", " ") for name in invalid_features)
        raise ValueError(f"Prediction features must be true or false: {invalid_labels}.")

    saved = load_model_artifact()
    row = pd.DataFrame(
        [[int(features[column]) for column in saved["features"]]],
        columns=saved["features"],
    )
    prediction = str(saved["model"].predict(row)[0])
    return {
        "predictedRisk": prediction,
        "note": (
            "Advisory educational prediction based on observed security configuration only. "
            "It is not a confirmed vulnerability and does not change scanner findings or severity."
        ),
    }


def extract_scan_features(checks: list[dict[str, Any]]) -> tuple[dict[str, bool | None], list[str]]:
    observations: dict[str, bool | None] = {name: None for name in FEATURE_COLUMNS}
    for check in checks:
        check_observations = check.get("feature_observations")
        if not isinstance(check_observations, dict):
            continue
        for name in FEATURE_COLUMNS:
            value = check_observations.get(name)
            if isinstance(value, bool) or value is None:
                if name in check_observations:
                    observations[name] = value

    unavailable = [name for name, value in observations.items() if value is None]
    return observations, unavailable
