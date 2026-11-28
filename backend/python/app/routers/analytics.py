from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import MLPrediction, Scan, Target, TestResult, User, Vulnerability
from app.security import get_current_user


router = APIRouter(prefix="/api/analytics", tags=["analytics"])


def _visible_counts(db: Session, user: User, include_demo: bool) -> tuple[list[Scan], list[Vulnerability], list[TestResult]]:
    scan_query = select(Scan).join(Target, Scan.target_id == Target.id)
    finding_query = select(Vulnerability).join(Target, Vulnerability.target_id == Target.id)
    result_query = select(TestResult)
    if user.role != "admin":
        scan_query = scan_query.where(Target.owner_id == user.id)
        finding_query = finding_query.where(Target.owner_id == user.id)
        target_ids = select(Target.id).where(Target.owner_id == user.id)
        result_query = result_query.where(
            (TestResult.target_id.in_(target_ids)) | (TestResult.target_id.is_(None))
        )
    if not include_demo:
        scan_query = scan_query.where(Scan.is_demo.is_(False))
        finding_query = finding_query.where(Vulnerability.is_demo.is_(False))
        result_query = result_query.where(TestResult.is_demo.is_(False))
    return (
        list(db.scalars(scan_query)),
        list(db.scalars(finding_query)),
        list(db.scalars(result_query)),
    )


@router.get("/overview")
def overview(
    include_demo: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    scans, findings, test_results = _visible_counts(db, user, include_demo)
    target_statement = select(func.count(Target.id))
    if user.role != "admin":
        target_statement = target_statement.where(Target.owner_id == user.id)
    if not include_demo:
        target_statement = target_statement.where(Target.is_demo.is_(False))
    target_count = db.scalar(target_statement) or 0

    severity_counts = {
        severity: sum(1 for finding in findings if finding.severity == severity)
        for severity in ("critical", "high", "medium", "low", "informational")
    }
    latest_retests: dict[str, TestResult] = {}
    for item in sorted(test_results, key=lambda result: result.executed_at):
        if item.vulnerability_id and item.status in {"reproduced", "not_reproduced"}:
            latest_retests[item.vulnerability_id] = item
    retested = list(latest_retests.values())
    reviewed = [item for item in findings if item.status in {"confirmed", "false_positive", "resolved"}]
    reproduced_count = sum(item.status == "reproduced" for item in retested)
    false_positive_count = sum(item.status == "false_positive" for item in reviewed)

    def rate(numerator: int, denominator: int) -> float | None:
        return round(numerator * 100 / denominator, 1) if denominator else None

    recent_scans = sorted(scans, key=lambda scan: scan.started_at, reverse=True)[:10]
    recent_scan_ids = {scan.id for scan in recent_scans}
    recent_target_ids = {scan.target_id for scan in recent_scans}
    targets_by_id = {
        target.id: target
        for target in db.scalars(select(Target).where(Target.id.in_(recent_target_ids)))
    } if recent_target_ids else {}
    recent_severity_counts = {
        scan_id: {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for scan_id in recent_scan_ids
    }
    for finding in findings:
        if finding.scan_id in recent_scan_ids and finding.severity in recent_severity_counts[finding.scan_id]:
            recent_severity_counts[finding.scan_id][finding.severity] += 1

    successful_role_tests = sum(item.status == "passed" for item in test_results)
    role_tests = sum(item.status in {"passed", "failed"} for item in test_results)
    scanner_findings = len(findings)
    proposed_with_retest = len({item.vulnerability_id for item in test_results if item.vulnerability_id})
    prediction_statement = select(MLPrediction).where(MLPrediction.user_id == user.id)
    if not include_demo:
        prediction_statement = prediction_statement.where(MLPrediction.is_demo.is_(False))
    latest_prediction = db.scalar(
        prediction_statement.order_by(MLPrediction.created_at.desc()).limit(1)
    )
    prediction_count_statement = (
        select(MLPrediction.predicted_risk, func.count())
        .where(MLPrediction.user_id == user.id)
        .group_by(MLPrediction.predicted_risk)
    )
    if not include_demo:
        prediction_count_statement = prediction_count_statement.where(MLPrediction.is_demo.is_(False))
    prediction_counts = dict(db.execute(prediction_count_statement).all())

    def prediction_summary(item: MLPrediction | None) -> dict[str, object] | None:
        if item is None:
            return None
        return {
            "id": item.id,
            "predictedRisk": item.predicted_risk,
            "createdAt": item.created_at.isoformat(),
            "source": item.features.get("_source", "manual"),
            "sourceScanId": item.features.get("_source_scan_id"),
            "targetName": item.features.get("_target_name"),
            "classProbabilities": item.features.get("_class_probabilities"),
            "note": item.note,
            "isDemo": item.is_demo,
        }

    return {
        "targetCount": target_count,
        "totalScans": len(scans),
        "totalVulnerabilities": len(findings),
        "severity": severity_counts,
        "findingsRetested": len(retested),
        "reproducedFindings": reproduced_count,
        "reproducibilityRate": rate(reproduced_count, len(retested)),
        "findingsReviewed": len(reviewed),
        "confirmedFalsePositives": false_positive_count,
        "falsePositiveRate": rate(false_positive_count, len(reviewed)),
        "testRuns": len(test_results),
        "testSuccessRate": rate(successful_role_tests, role_tests),
        "baseline": {"label": "Automated scanner only", "scannerFindings": scanner_findings},
        "proposed": {
            "label": "Scanner plus recorded retests and review",
            "scannerFindings": scanner_findings,
            "findingsWithRetest": proposed_with_retest,
            "recordedRetests": len(retested),
            "reviewedFindings": len(reviewed),
        },
        "comparisonNote": "Both views use the same stored scans and findings. Counts describe recorded activity; they do not prove improved detection or effectiveness.",
        "latestRiskPrediction": prediction_summary(latest_prediction),
        "riskPredictionDistribution": {
            label: prediction_counts.get(label, 0)
            for label in ("Low Risk", "Medium Risk", "High Risk")
        },
        "recentScans": [
            {
                "id": scan.id,
                "targetId": scan.target_id,
                "targetName": targets_by_id[scan.target_id].name if scan.target_id in targets_by_id else None,
                "targetUrl": targets_by_id[scan.target_id].url if scan.target_id in targets_by_id else None,
                "startedAt": scan.started_at.isoformat(),
                "httpStatus": scan.http_status,
                "findingCount": sum(item.get("status") in {"FAIL", "WARNING"} for item in scan.checks),
                "criticalCount": recent_severity_counts[scan.id]["critical"],
                "highCount": recent_severity_counts[scan.id]["high"],
                "mediumCount": recent_severity_counts[scan.id]["medium"],
                "lowCount": recent_severity_counts[scan.id]["low"],
                "label": scan.label,
                "isDemo": scan.is_demo,
            }
            for scan in recent_scans
        ],
    }
