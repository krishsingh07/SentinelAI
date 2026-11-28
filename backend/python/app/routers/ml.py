from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.ml.sentinel_model import get_sentinel_model_status
from app.ml.training import (
    ALGORITHM,
    DATASET_DESCRIPTION,
    DATASET_SOURCE,
    FEATURE_COLUMNS,
    LABELS,
    MODEL_NAME,
    ModelLoadError,
    load_model_artifact,
    predict_risk,
    train_model,
)
from app.models import MLPrediction, MLTrainingHistory, User
from app.schemas import RiskFeatures
from app.security import get_current_user, require_roles


router = APIRouter(prefix="/api/ml", tags=["educational machine learning"])


@router.get("/header-model/status")
def header_model_status(
    _: User = Depends(get_current_user),
) -> dict[str, Any]:
    try:
        return get_sentinel_model_status()
    except (OSError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Header model or reference dataset is unavailable: {exc}",
        ) from exc


def _training_response(record: MLTrainingHistory | None) -> dict[str, Any]:
    try:
        artifact = load_model_artifact()
    except FileNotFoundError:
        artifact = None
        model_status = "model_file_missing" if record else "not_trained"
    except ModelLoadError:
        artifact = None
        model_status = "model_load_error"
    else:
        model_status = "trained"

    metrics = artifact["training_metadata"] if artifact else {}
    if record is None:
        return {
            "trained": artifact is not None,
            "status": model_status,
            "modelName": MODEL_NAME,
            "algorithm": ALGORITHM,
            "featureNames": FEATURE_COLUMNS,
            "labels": LABELS,
            "datasetSize": metrics.get("datasetSize"),
            "datasetSource": metrics.get("datasetSource", DATASET_SOURCE),
            "datasetDescription": DATASET_DESCRIPTION,
            "trainingSamples": metrics.get("trainingSamples"),
            "testingSamples": metrics.get("testingSamples"),
            "accuracy": metrics.get("accuracy"),
            "precision": metrics.get("precision"),
            "recall": metrics.get("recall"),
            "f1Score": metrics.get("f1Score"),
            "confusionMatrix": metrics.get("confusionMatrix"),
            "featureImportance": metrics.get("featureImportance"),
            "message": "No database training-history record is available yet.",
        }

    return {
        "trained": artifact is not None,
        "status": model_status,
        "modelName": MODEL_NAME,
        "algorithm": ALGORITHM,
        "featureNames": FEATURE_COLUMNS,
        "datasetSize": record.dataset_size,
        "datasetSource": record.dataset_source or DATASET_SOURCE,
        "datasetDescription": DATASET_DESCRIPTION,
        "trainingSamples": record.training_samples,
        "testingSamples": record.testing_samples,
        "accuracy": record.accuracy,
        "precision": record.precision,
        "recall": record.recall,
        "f1Score": record.f1_score,
        "confusionMatrix": record.confusion_matrix,
        "featureImportance": record.feature_importance,
        "trainedAt": record.trained_at.isoformat(),
        "isDemo": record.is_demo,
        "message": "The saved model could not be loaded. Retrain it before making predictions."
        if artifact is None
        else None,
    }


@router.get("/status")
def model_status(
    include_demo: bool = Query(default=True),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    statement = select(MLTrainingHistory).order_by(MLTrainingHistory.trained_at.desc())
    if not include_demo:
        statement = statement.where(MLTrainingHistory.is_demo.is_(False))
    return _training_response(db.scalar(statement))


@router.post("/train")
def retrain_model(
    _: User = Depends(require_roles("admin", "security_analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        result = train_model()
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Model training failed: {exc}") from exc

    record = MLTrainingHistory(
        training_samples=result["trainingSamples"],
        testing_samples=result["testingSamples"],
        accuracy=result["accuracy"],
        confusion_matrix=result["confusionMatrix"],
        model_name=result["modelName"],
        algorithm=result["algorithm"],
        precision=result["precision"],
        recall=result["recall"],
        f1_score=result["f1Score"],
        dataset_size=result["datasetSize"],
        dataset_source=result["datasetSource"],
        feature_importance=result["featureImportance"],
        trained_at=datetime.now(timezone.utc),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return _training_response(record)


@router.get("/history")
def training_history(
    include_demo: bool = Query(default=True),
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    statement = select(MLTrainingHistory).order_by(MLTrainingHistory.trained_at.desc()).limit(50)
    if not include_demo:
        statement = statement.where(MLTrainingHistory.is_demo.is_(False))
    return [
        {
            "id": item.id,
            "modelName": MODEL_NAME,
            "algorithm": ALGORITHM,
            "trainingSamples": item.training_samples,
            "testingSamples": item.testing_samples,
            "datasetSize": item.dataset_size,
            "datasetSource": item.dataset_source,
            "accuracy": item.accuracy,
            "precision": item.precision,
            "recall": item.recall,
            "f1Score": item.f1_score,
            "confusionMatrix": item.confusion_matrix,
            "featureImportance": item.feature_importance,
            "trainedAt": item.trained_at.isoformat(),
            "isDemo": item.is_demo,
        }
        for item in db.scalars(statement)
    ]


@router.post("/predict")
def predict(
    features: RiskFeatures,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    feature_values = features.model_dump(exclude_none=True)
    try:
        result = predict_risk(feature_values)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ModelLoadError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    prediction = MLPrediction(
        user_id=user.id,
        features=feature_values,
        predicted_risk=result["predictedRisk"],
        note=result["note"],
    )
    db.add(prediction)
    db.commit()
    db.refresh(prediction)
    result["predictionId"] = prediction.id
    result["createdAt"] = prediction.created_at.isoformat()
    result["source"] = "manual"
    return result


@router.get("/predictions")
def list_predictions(
    include_demo: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    statement = (
        select(MLPrediction)
        .where(MLPrediction.user_id == user.id)
        .order_by(MLPrediction.created_at.desc())
        .limit(50)
    )
    if not include_demo:
        statement = statement.where(MLPrediction.is_demo.is_(False))
    predictions = db.scalars(statement)
    return [
        {
            "id": item.id,
            "features": item.features,
            "predictedRisk": item.predicted_risk,
            "note": item.note,
            "createdAt": item.created_at.isoformat(),
            "source": item.features.get("_source", "manual"),
            "sourceScanId": item.features.get("_source_scan_id"),
            "targetName": item.features.get("_target_name"),
            "isDemo": item.is_demo,
        }
        for item in predictions
    ]
