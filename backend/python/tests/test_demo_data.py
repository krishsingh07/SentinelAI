import uuid

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app import demo_data
from app.database import Base
from app.models import Scan, Target, TestCase as DemoTestCase, TestResult as DemoTestResult, User, Vulnerability
from app.routers.ai import _find_context_records
from app.security import hash_password


def test_demo_seed_is_idempotent_and_reset_preserves_real_activity(monkeypatch, tmp_path):
    database_path = tmp_path / "demo-test.db"
    test_engine = create_engine(f"sqlite+pysqlite:///{database_path}")
    Base.metadata.create_all(test_engine)
    test_session = sessionmaker(bind=test_engine, expire_on_commit=False)
    monkeypatch.setattr(demo_data, "SessionLocal", test_session)
    monkeypatch.setenv("DEMO_ACCOUNT_EMAIL", "demo@example.test")
    monkeypatch.setattr(
        demo_data,
        "train_model",
        lambda: {
            "trainingSamples": 24,
            "testingSamples": 6,
            "accuracy": 0.75,
            "precision": 0.75,
            "recall": 0.75,
            "f1Score": 0.75,
            "confusionMatrix": [[3, 0, 0], [1, 2, 0], [0, 0, 2]],
            "modelName": "SentinelRisk Classifier",
            "algorithm": "DecisionTreeClassifier",
            "datasetSize": 30,
            "datasetSource": "Synthetic, manually labelled educational examples",
            "featureImportance": {"https_enabled": 1.0},
        },
    )
    monkeypatch.setattr(demo_data, "predict_risk", lambda _: {
        "predictedRisk": "Medium Risk",
        "note": "Advisory test prediction.",
    })

    with test_session.begin() as db:
        owner = User(
            id=str(uuid.uuid4()),
            name="Demo Analyst",
            email="demo@example.test",
            password_hash=hash_password("test-password-for-demo"),
            role="security_analyst",
            organization="Test",
        )
        db.add(owner)
        db.add_all(
            [
                DemoTestCase(
                    id=case_id,
                    name=case_id,
                    objective="Demo seed test case.",
                    steps=["Inspect the example record."],
                    expected_result="Demo sample is displayed.",
                )
                for case_id in (
                    "CSP-001", "XCTO-001", "HSTS-001", "INFO-001", "COOKIE-001", "XFO-001",
                    "HTTPS-001", "RBAC-ADMIN", "RBAC-ANALYST", "RBAC-VIEWER", "RBAC-ANON",
                )
            ]
        )

    first = demo_data.seed_demo_data()
    assert first == {"targets": 5, "scans": 4, "findings": 6, "testResults": 10, "reports": 4}
    assert demo_data.seed_demo_data() == first
    with test_session() as db:
        owner = db.scalar(select(User).where(User.email == "demo@example.test"))
        assert owner is not None
        demo_context, summary = _find_context_records(db, owner, "Explain all security findings", {})
        assert demo_context["findings"]
        assert all(item["isDemo"] for item in demo_context["findings"])
        assert any("Simulated demo finding" in item for item in summary)
        actual_context, _ = _find_context_records(
            db, owner, "Explain all security findings", {}, include_demo=False
        )
        assert actual_context["findings"] == []

    with test_session.begin() as db:
        owner = db.scalar(select(User).where(User.email == "demo@example.test"))
        target = db.scalar(select(Target).where(Target.is_demo.is_(True)))
        finding = db.scalar(select(Vulnerability).where(Vulnerability.is_demo.is_(True)))
        assert owner is not None
        assert target is not None
        assert finding is not None
        live_scan_id = str(uuid.uuid4())
        live_result_id = str(uuid.uuid4())
        db.add(
            Scan(
                id=live_scan_id,
                target_id=target.id,
                initiated_by=owner.id,
                status="completed",
                final_url="http://127.0.0.1:8080/",
                checks=[],
                label="observed",
                is_demo=False,
            )
        )
        db.add(
            DemoTestResult(
                id=live_result_id,
                test_case_id=finding.test_case_id,
                target_id=finding.target_id,
                vulnerability_id=finding.id,
                executed_by=owner.id,
                status="not_reproduced",
                actual_result="Actual retest record must survive demo reset.",
                evidence="User-created non-demo test history.",
                is_demo=False,
            )
        )
        protected_finding_id = finding.id
        protected_scan_id = finding.scan_id

    reset_counts, preserved_targets = demo_data.reset_demo_data()
    assert preserved_targets == 1
    assert reset_counts == {"targets": 6, "scans": 5, "findings": 7, "testResults": 10, "reports": 4}

    with test_session() as db:
        assert db.get(Scan, live_scan_id) is not None
        assert db.get(DemoTestResult, live_result_id) is not None
        assert db.get(Vulnerability, protected_finding_id) is not None
        assert db.get(Scan, protected_scan_id) is not None

    test_engine.dispose()
