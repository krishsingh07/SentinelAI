from datetime import datetime, timedelta, timezone
import os
import uuid

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.ml.training import predict_risk, train_model
from app.models import (
    AIAnalysis,
    DemoReportHistory,
    MLTrainingHistory,
    MLPrediction,
    Scan,
    Target,
    TestResult,
    User,
    Vulnerability,
)


_TARGETS = (
    ("demo-portal", "DEMO • Student Services Portal", "http://127.0.0.1:8001/demo/portal", "Local portal configuration exercise."),
    ("demo-api", "DEMO • Campus API", "http://127.0.0.1:8001/demo/api", "Simulated API gateway and response-header examples."),
    ("demo-library", "DEMO • Digital Library", "http://127.0.0.1:8001/demo/library", "Educational cookie and framing-control scenario."),
    ("demo-lab", "DEMO • Security Lab", "http://127.0.0.1:8001/demo/lab", "Local-only lab target for explicitly authorized live checks."),
    ("demo-alumni", "DEMO • Alumni Services", "http://127.0.0.1:8001/demo/alumni", "Simulated application with a clean historical sample scan."),
)

_LOCAL_LAB_URL = "http://127.0.0.1:5173/"
_LOCAL_LAB_SCOPE = f"Only the exact local monitoring URL {_LOCAL_LAB_URL}; passive HTTP HEAD checks only."
_LOCAL_LAB_REFERENCE = "ACADEMIC-LOCAL-LAB-OWNER-APPROVAL"
_SEEDED_FINDING_STATUSES = {
    "CSP-001": "confirmed",
    "XCTO-001": "confirmed",
    "HSTS-001": "confirmed",
    "COOKIE-001": "confirmed",
    "INFO-001": "false_positive",
    "XFO-001": "open",
}

_SAMPLES = (
    {
        "target": "demo-portal",
        "scan": "scan-portal",
        "days": 28,
        "http": 200,
        "warning": True,
        "findings": [
            ("CSP-001", "Missing Content-Security-Policy", "HTTP Headers", "high",
             "The simulated response does not include a Content-Security-Policy header.",
             "SIMULATED DEMO EVIDENCE: Content-Security-Policy response header is missing.",
             "Define and test a restrictive Content-Security-Policy suitable for the application."),
            ("XCTO-001", "Missing X-Content-Type-Options", "HTTP Headers", "low",
             "The simulated response omits MIME-sniffing protection.",
             "SIMULATED DEMO EVIDENCE: X-Content-Type-Options response header is missing.",
             "Set X-Content-Type-Options: nosniff."),
        ],
    },
    {
        "target": "demo-api",
        "scan": "scan-api",
        "days": 17,
        "http": 200,
        "warning": True,
        "findings": [
            ("HSTS-001", "Missing Strict-Transport-Security", "HTTP Headers", "medium",
             "The simulated HTTPS response omits the HSTS policy.",
             "SIMULATED DEMO EVIDENCE: Strict-Transport-Security response header is missing.",
             "After verifying HTTPS coverage, configure an appropriate Strict-Transport-Security max-age."),
            ("INFO-001", "Server information disclosure", "Information Exposure", "low",
             "The simulated response exposes a server product header.",
             "SIMULATED DEMO EVIDENCE: Server: ExampleServer/1.2 (synthetic header value).",
             "Remove unnecessary product and version details from response headers."),
        ],
    },
    {
        "target": "demo-library",
        "scan": "scan-library",
        "days": 9,
        "http": 200,
        "warning": True,
        "findings": [
            ("COOKIE-001", "Insecure cookie configuration", "Cookies", "medium",
             "A simulated session cookie is missing recommended security attributes.",
             "SIMULATED DEMO EVIDENCE: Sample session cookie flags omit Secure and SameSite; cookie value was not recorded.",
             "Set Secure, HttpOnly, and a SameSite value appropriate to the application flow."),
            ("XFO-001", "Missing X-Frame-Options", "HTTP Headers", "medium",
             "The simulated response has no framing protection header or CSP frame-ancestors directive.",
             "SIMULATED DEMO EVIDENCE: X-Frame-Options and CSP frame-ancestors are absent.",
             "Set X-Frame-Options: DENY or SAMEORIGIN, or configure CSP frame-ancestors."),
        ],
    },
    {
        "target": "demo-alumni",
        "scan": "scan-alumni",
        "days": 3,
        "http": 200,
        "warning": False,
        "findings": [],
    },
)


def _when(days_ago: int, hour: int = 12) -> datetime:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).replace(
        hour=hour, minute=0, second=0, microsecond=0
    )


def _demo_owner(db: Session) -> User:
    email = os.getenv("DEMO_ACCOUNT_EMAIL", "").strip().lower()
    user = db.scalar(select(User).where(func.lower(User.email) == email)) if email else None
    if user is None:
        raise RuntimeError(
            "Demo data requires an existing DEMO_ACCOUNT_EMAIL account; enable and configure the local demo account first."
        )
    return user


def _demo_counts(db: Session) -> dict[str, int]:
    return {
        "targets": db.scalar(select(func.count(Target.id)).where(Target.is_demo.is_(True))) or 0,
        "scans": db.scalar(select(func.count(Scan.id)).where(Scan.is_demo.is_(True))) or 0,
        "findings": db.scalar(select(func.count(Vulnerability.id)).where(Vulnerability.is_demo.is_(True))) or 0,
        "testResults": db.scalar(select(func.count(TestResult.id)).where(TestResult.is_demo.is_(True))) or 0,
        "reports": db.scalar(select(func.count(DemoReportHistory.id)).where(DemoReportHistory.is_demo.is_(True))) or 0,
    }


def demo_counts(db: Session) -> dict[str, int]:
    return _demo_counts(db)


def _ensure_local_lab_target(db: Session, owner: User) -> Target:
    target = db.scalar(
        select(Target).where(
            Target.owner_id == owner.id,
            Target.url == _LOCAL_LAB_URL,
            Target.is_demo.is_(False),
        )
    )
    now = datetime.now(timezone.utc)
    if target is None:
        target = Target(
            id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"sentinelai-local-monitor:{owner.id}")),
            owner_id=owner.id,
            name="World Monitor Local Lab",
            url=_LOCAL_LAB_URL,
            environment="development",
            description="Owner-authorized local monitoring web application for passive academic evaluation.",
            scope_definition=_LOCAL_LAB_SCOPE,
            authorization_status="authorized",
            authorization_reference=_LOCAL_LAB_REFERENCE,
            authorized_by=owner.id,
            authorization_date=now,
            tags=["local-lab", "owner-authorized"],
            risk_score=100,
            is_demo=False,
        )
    else:
        target.name = "World Monitor Local Lab"
        target.environment = "development"
        target.description = "Owner-authorized local monitoring web application for passive academic evaluation."
        target.scope_definition = _LOCAL_LAB_SCOPE
        target.authorization_status = "authorized"
        target.authorization_reference = _LOCAL_LAB_REFERENCE
        target.authorized_by = owner.id
        target.authorization_date = now
        target.tags = list(dict.fromkeys([*(target.tags or []), "local-lab", "owner-authorized"]))
        target.is_demo = False
    target.updated_at = now
    db.add(target)
    return target


def _update_seeded_finding_statuses(db: Session) -> None:
    demo_targets = db.scalars(select(Target).where(Target.is_demo.is_(True)))
    for t in demo_targets:
        t.authorization_status = "authorized"
        if not t.authorization_reference:
            t.authorization_reference = "SIMULATED-DEMO-AUTH"
    findings = db.scalars(
        select(Vulnerability).where(
            Vulnerability.is_demo.is_(True),
            Vulnerability.test_case_id.in_(_SEEDED_FINDING_STATUSES),
        )
    )
    for finding in findings:
        finding.status = _SEEDED_FINDING_STATUSES[finding.test_case_id]


def seed_demo_data() -> dict[str, int]:
    with SessionLocal() as db:
        owner = _demo_owner(db)
        _ensure_local_lab_target(db, owner)
        _update_seeded_finding_statuses(db)
        if db.scalar(select(DemoReportHistory.id).where(DemoReportHistory.is_demo.is_(True)).limit(1)):
            db.commit()
            return _demo_counts(db)

        targets: dict[str, Target] = {}
        for key, name, url, description in _TARGETS:
            target = Target(
                id=str(uuid.uuid4()),
                owner_id=owner.id,
                name=name,
                url=url,
                environment="development",
                description=f"{description} Simulated demo record; no request is made during seeding.",
                scope_definition="Demo data only. No live scan is authorized by this sample record.",
                authorization_status="authorized",
                authorization_reference="SIMULATED-DEMO-AUTH",
                tags=["demo", "simulated", "local-lab"],
                created_at=_when(35 - len(targets)),
                updated_at=_when(35 - len(targets)),
                risk_score=68,
                is_demo=True,
            )
            db.add(target)
            targets[key] = target

        db.flush()
        finding_by_key: dict[str, Vulnerability] = {}
        for sample in _SAMPLES:
            target = targets[sample["target"]]
            started_at = _when(sample["days"], 10)
            checks = [
                {
                    "check_id": case_id,
                    "name": name,
                    "category": category,
                    "status": "WARNING" if severity == "low" else "FAIL",
                    "severity": severity,
                    "description": description,
                    "evidence": evidence,
                    "remediation": remediation,
                }
                for case_id, name, category, severity, description, evidence, remediation in sample["findings"]
            ]
            if not checks:
                checks = [
                    {
                        "check_id": "HTTPS-001",
                        "name": "HTTPS availability",
                        "category": "Transport",
                        "status": "PASS",
                        "severity": "informational",
                        "description": "Simulated clean example. No live request was made.",
                        "evidence": "SIMULATED DEMO DATA: example HTTPS configuration.",
                        "remediation": "No action suggested by this sample.",
                    }
                ]
            scan = Scan(
                id=str(uuid.uuid4()),
                target_id=target.id,
                initiated_by=owner.id,
                status="completed",
                started_at=started_at,
                completed_at=started_at + timedelta(seconds=2),
                duration_ms=184 if sample["warning"] else 93,
                final_url=target.url,
                http_status=sample["http"],
                checks=checks,
                label="simulated_demo",
                is_demo=True,
            )
            db.add(scan)
            target.last_assessment_at = scan.completed_at

            for case_id, name, category, severity, description, evidence, remediation in sample["findings"]:
                finding = Vulnerability(
                    id=str(uuid.uuid4()),
                    target_id=target.id,
                    scan_id=scan.id,
                    test_case_id=case_id,
                    name=name,
                    category=category,
                    severity=severity,
                    description=description,
                    evidence=evidence,
                    remediation=remediation,
                    status=_SEEDED_FINDING_STATUSES.get(case_id, "open"),
                    detected_at=scan.completed_at,
                    is_demo=True,
                )
                db.add(finding)
                finding_by_key[case_id] = finding
            db.add(
                DemoReportHistory(
                    id=str(uuid.uuid4()),
                    target_id=target.id,
                    report_type="DEMO",
                    generated_at=scan.completed_at + timedelta(minutes=4),
                    summary=f"Illustrative report history for {target.name}; simulated records only.",
                    is_demo=True,
                )
            )

        db.flush()
        sample_results = (
            ("CSP-001", "reproduced", "SIMULATED DEMO RETEST: missing CSP observation repeated in the sample fixture.", "demo-portal"),
            ("HSTS-001", "not_reproduced", "SIMULATED DEMO RETEST: sample fixture represents the header as present on recheck.", "demo-api"),
            ("COOKIE-001", "needs_review", "SIMULATED DEMO RETEST: cookie flags require a human review of the real application flow.", "demo-library"),
            ("HTTPS-001", "passed", "SIMULATED DEMO EXECUTION: policy example allows HTTPS.", "demo-portal"),
            ("XCTO-001", "reproduced", "SIMULATED DEMO RETEST: missing header remains in the sample fixture.", "demo-portal"),
            ("XFO-001", "reproduced", "SIMULATED DEMO RETEST: framing header remains missing in the sample fixture.", "demo-library"),
            ("RBAC-ADMIN", "passed", "SIMULATED DEMO EXECUTION: administrative policy permits the admin role only.", "demo-lab"),
            ("RBAC-ANALYST", "passed", "SIMULATED DEMO EXECUTION: analysis policy permits analysts and admins.", "demo-lab"),
            ("RBAC-VIEWER", "passed", "SIMULATED DEMO EXECUTION: viewer policy is limited to viewer role.", "demo-lab"),
            ("RBAC-ANON", "passed", "SIMULATED DEMO EXECUTION: unauthenticated access was blocked in the example.", "demo-lab"),
        )
        for case_id, result_status, evidence, target_key in sample_results:
            finding = finding_by_key.get(case_id)
            db.add(
                TestResult(
                    id=str(uuid.uuid4()),
                    test_case_id=case_id,
                    target_id=targets[target_key].id,
                    vulnerability_id=finding.id if finding else None,
                    executed_by=owner.id,
                    status=result_status,
                    actual_result=evidence,
                    evidence=evidence,
                    executed_at=(finding.detected_at if finding else _when(1)) + timedelta(days=1),
                    is_demo=True,
                )
            )

        training = train_model()
        db.add(
            MLTrainingHistory(
                training_samples=training["trainingSamples"],
                testing_samples=training["testingSamples"],
                accuracy=training["accuracy"],
                confusion_matrix=training["confusionMatrix"],
                model_name=training["modelName"],
                algorithm=training["algorithm"],
                precision=training["precision"],
                recall=training["recall"],
                f1_score=training["f1Score"],
                dataset_size=training["datasetSize"],
                dataset_source=training["datasetSource"],
                feature_importance=training["featureImportance"],
                trained_at=datetime.now(timezone.utc),
                is_demo=True,
            )
        )
        prediction_features = {
            "https_enabled": True,
            "csp_enabled": True,
            "hsts_enabled": True,
            "x_frame_options_enabled": True,
            "x_content_type_options_enabled": True,
            "secure_cookie_enabled": False,
            "httponly_cookie_enabled": True,
            "samesite_cookie_enabled": False,
        }
        prediction = predict_risk(prediction_features)
        db.add(
            MLPrediction(
                id=str(uuid.uuid4()),
                user_id=owner.id,
                features=prediction_features,
                predicted_risk=prediction["predictedRisk"],
                note=f"{prediction['note']} Simulated sample input; not a target assessment.",
                created_at=datetime.now(timezone.utc),
                is_demo=True,
            )
        )
        db.commit()
        return _demo_counts(db)


def reset_demo_data() -> tuple[dict[str, int], int]:
    with SessionLocal() as db:
        demo_findings = list(db.scalars(select(Vulnerability).where(Vulnerability.is_demo.is_(True))))
        demo_finding_ids = {item.id for item in demo_findings}
        findings_with_real_history = set(
            db.scalars(
                select(TestResult.vulnerability_id)
                .where(
                    TestResult.is_demo.is_(False),
                    TestResult.vulnerability_id.in_(demo_finding_ids),
                )
            )
        )
        findings_with_real_history.update(
            db.scalars(
                select(AIAnalysis.vulnerability_id)
                .where(AIAnalysis.vulnerability_id.in_(demo_finding_ids))
            )
        )
        protected_demo_findings = [
            item for item in demo_findings if item.id in findings_with_real_history
        ]
        protected_demo_scan_ids = {item.scan_id for item in protected_demo_findings}
        protected_demo_scan_ids.update(
            db.scalars(
                select(Vulnerability.scan_id)
                .where(
                    Vulnerability.is_demo.is_(False),
                    Vulnerability.scan_id.in_(
                        select(Scan.id).where(Scan.is_demo.is_(True))
                    ),
                )
            )
        )
        demo_target_ids = list(db.scalars(select(Target.id).where(Target.is_demo.is_(True))))

        db.execute(delete(DemoReportHistory).where(DemoReportHistory.is_demo.is_(True)))
        db.execute(delete(TestResult).where(TestResult.is_demo.is_(True)))
        db.execute(delete(MLPrediction).where(MLPrediction.is_demo.is_(True)))
        db.execute(delete(MLTrainingHistory).where(MLTrainingHistory.is_demo.is_(True)))
        if findings_with_real_history:
            db.execute(
                delete(Vulnerability).where(
                    Vulnerability.is_demo.is_(True),
                    Vulnerability.id.not_in(findings_with_real_history),
                )
            )
        else:
            db.execute(delete(Vulnerability).where(Vulnerability.is_demo.is_(True)))
        if protected_demo_scan_ids:
            db.execute(
                delete(Scan).where(
                    Scan.is_demo.is_(True),
                    Scan.id.not_in(protected_demo_scan_ids),
                )
            )
        else:
            db.execute(delete(Scan).where(Scan.is_demo.is_(True)))

        preserved_targets = 0
        for target_id in demo_target_ids:
            has_real_assessment_data = db.scalar(
                select(Scan.id)
                .where(Scan.target_id == target_id, Scan.is_demo.is_(False))
                .limit(1)
            ) or db.scalar(
                select(Vulnerability.id)
                .where(Vulnerability.target_id == target_id, Vulnerability.is_demo.is_(False))
                .limit(1)
            ) or db.scalar(
                select(TestResult.id)
                .where(TestResult.target_id == target_id, TestResult.is_demo.is_(False))
                .limit(1)
            ) or db.scalar(
                select(Vulnerability.id)
                .where(
                    Vulnerability.target_id == target_id,
                    Vulnerability.is_demo.is_(True),
                    Vulnerability.id.in_(findings_with_real_history),
                )
                .limit(1)
            )
            if has_real_assessment_data:
                preserved_targets += 1
                continue
            db.execute(delete(Target).where(Target.id == target_id, Target.is_demo.is_(True)))

        db.commit()

    return seed_demo_data(), preserved_targets
