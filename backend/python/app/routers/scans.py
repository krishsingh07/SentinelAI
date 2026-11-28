from datetime import datetime, timezone
import logging
from threading import Lock
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.ml.sentinel_model import predict_risk_from_headers
from app.ml.training import ModelLoadError, extract_scan_features, predict_risk
from app.models import MLPrediction, Scan, Target, User, Vulnerability
from app.scanner.passive import ScanCheck, run_passive_scan
from app.schemas import FindingRead, ScanRead, ScanStart
from app.security import get_current_user, require_roles


router = APIRouter(prefix="/api/scans", tags=["security scans"])
logger = logging.getLogger(__name__)
LIVE_SCAN_COOLDOWN_SECONDS = 10.0
_scan_attempts: dict[tuple[str, str], float] = {}
_scan_attempts_lock = Lock()


def _visible_target(db: Session, target_id: str, user: User) -> Target:
    target = db.get(Target, target_id)
    if target is None or (user.role != "admin" and target.owner_id != user.id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    return target


def _reserve_live_scan_slot(user_id: str, target_id: str) -> None:
    now = time.monotonic()
    key = (user_id, target_id)
    with _scan_attempts_lock:
        expired = [
            attempt_key
            for attempt_key, attempted_at in _scan_attempts.items()
            if now - attempted_at >= LIVE_SCAN_COOLDOWN_SECONDS
        ]
        for attempt_key in expired:
            del _scan_attempts[attempt_key]

        previous_attempt = _scan_attempts.get(key)
        if previous_attempt is not None:
            retry_after = LIVE_SCAN_COOLDOWN_SECONDS - (now - previous_attempt)
            if retry_after > 0:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Wait {max(1, int(retry_after + 0.999))} seconds before scanning this target again.",
                )
        _scan_attempts[key] = now


def _simulated_demo_observations(db: Session, target: Target) -> tuple[list[ScanCheck], int | None, int]:
    sample_scan = db.scalar(
        select(Scan)
        .where(Scan.target_id == target.id, Scan.is_demo.is_(True))
        .order_by(Scan.started_at.desc())
    )
    if sample_scan:
        return [ScanCheck(**check) for check in sample_scan.checks], sample_scan.http_status, 0

    return [
        ScanCheck(
            check_id="DEMO-001",
            name="Simulated demo check path",
            category="Demo",
            status="PASS",
            severity="informational",
            description="The demo scanner ran without contacting the target.",
            evidence="SIMULATED DEMO DATA: no network request was made.",
            remediation="Select an authorized non-demo target to observe real response headers.",
        )
    ], None, 0


@router.post("/start", response_model=ScanRead, status_code=status.HTTP_201_CREATED)
def start_scan(
    payload: ScanStart,
    user: User = Depends(require_roles("admin", "security_analyst")),
    db: Session = Depends(get_db),
) -> Scan:
    target = _visible_target(db, payload.target_id, user)
    if getattr(target, "is_archived", False):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Archived targets cannot be scanned. Restore the target to active status before scanning.",
        )
    started_at = datetime.now(timezone.utc)
    is_demo = target.is_demo
    raw_headers: dict[str, Any] = {}
    if is_demo:
        checks, http_status, duration_ms = _simulated_demo_observations(db, target)
        final_url = target.url
    else:
        if target.authorization_status != "authorized" or not target.authorization_reference:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Assessment requires an administrator-recorded authorization reference and approved scope.",
            )
        _reserve_live_scan_slot(user.id, target.id)
        try:
            scan_outcome = run_passive_scan(target.url)
            checks, http_status, final_url, duration_ms = scan_outcome
            raw_headers = getattr(scan_outcome, "headers", {}) or {}
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except (OSError, TimeoutError) as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Safe target request failed: {exc}") from exc

    advisory_risk_prediction = predict_risk_from_headers(raw_headers) if not is_demo else None
    completed_at = datetime.now(timezone.utc)
    scan = Scan(
        target_id=target.id,
        initiated_by=user.id,
        started_at=started_at,
        completed_at=completed_at,
        duration_ms=duration_ms,
        final_url=final_url,
        http_status=http_status,
        checks=[check.__dict__ for check in checks],
        label="simulated_demo" if is_demo else "observed",
        is_demo=is_demo,
    )
    db.add(scan)
    db.flush()

    risk_prediction_status = "not_generated"
    risk_prediction = None
    prediction: MLPrediction | None = None
    if not is_demo:
        scan_observations, unavailable_features = extract_scan_features(scan.checks)
        if unavailable_features:
            risk_prediction_status = "insufficient_observations"
        else:
            try:
                prediction_result = predict_risk(scan_observations)
            except FileNotFoundError:
                risk_prediction_status = "model_not_trained"
            except ModelLoadError:
                logger.warning("ML advisory was skipped because the saved risk model is unavailable.")
                risk_prediction_status = "model_unavailable"
            except ValueError:
                logger.warning("ML advisory was skipped because scanner observations did not match the model features.")
                risk_prediction_status = "invalid_observations"
            else:
                prediction_features = {
                    **scan_observations,
                    "_source": "scanner",
                    "_source_scan_id": scan.id,
                    "_target_name": target.name,
                }
                prediction = MLPrediction(
                    user_id=user.id,
                    features=prediction_features,
                    predicted_risk=prediction_result["predictedRisk"],
                    note=prediction_result["note"],
                )
                db.add(prediction)
                db.flush()
                risk_prediction = {
                    **prediction_result,
                    "predictionId": prediction.id,
                }
                risk_prediction_status = "predicted"

    for check in checks:
        if check.status not in {"FAIL", "WARNING"}:
            continue
        db.add(
            Vulnerability(
                target_id=target.id,
                scan_id=scan.id,
                test_case_id=check.check_id,
                name=check.name,
                category=check.category,
                severity=check.severity,
                description=check.description,
                evidence=check.evidence,
                remediation=check.remediation,
                status="open",
                detected_at=completed_at,
                is_demo=is_demo,
            )
        )

    target.last_assessment_at = completed_at
    if advisory_risk_prediction is not None:
        if prediction is None:
            prediction = MLPrediction(
                user_id=user.id,
                features=advisory_risk_prediction["features"],
                predicted_risk=advisory_risk_prediction["advisory_risk_level"],
                note=advisory_risk_prediction["note"],
            )
            db.add(prediction)
            db.flush()
        advisory_risk_prediction["predictionId"] = prediction.id
        prediction.features = {
            **prediction.features,
            "_source": "scanner",
            "_source_scan_id": scan.id,
            "_target_name": target.name,
            "_header_advisory": advisory_risk_prediction,
        }

    db.commit()
    db.refresh(scan)

    scan.risk_prediction_status = risk_prediction_status
    scan.risk_prediction = risk_prediction
    scan.advisory_risk_prediction = advisory_risk_prediction
    return scan


def _attach_advisory_prediction(db: Session, scan: Scan) -> Scan:
    record = db.scalar(
        select(MLPrediction).where(
            MLPrediction.features["_source_scan_id"].as_string() == scan.id,
        )
    )
    if record is not None:
        advisory = record.features.get("_header_advisory")
        if isinstance(advisory, dict):
            scan.advisory_risk_prediction = advisory
    return scan


@router.get("", response_model=list[ScanRead])
def list_scans(
    include_demo: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Scan]:
    statement = select(Scan).join(Target, Scan.target_id == Target.id).order_by(Scan.started_at.desc())
    if user.role != "admin":
        statement = statement.where(Target.owner_id == user.id)
    if not include_demo:
        statement = statement.where(Scan.is_demo.is_(False))
    return [_attach_advisory_prediction(db, scan) for scan in db.scalars(statement)]


@router.get("/{scan_id}", response_model=ScanRead)
def get_scan(
    scan_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    _visible_target(db, scan.target_id, user)
    return _attach_advisory_prediction(db, scan)


@router.get("/{scan_id}/findings", response_model=list[FindingRead])
def get_scan_findings(
    scan_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Vulnerability]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    _visible_target(db, scan.target_id, user)
    return list(db.scalars(select(Vulnerability).where(Vulnerability.scan_id == scan_id)))
