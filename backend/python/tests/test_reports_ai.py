import csv
from datetime import timedelta
from io import StringIO

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Scan, Target, User, Vulnerability


def create_finding(client, analyst_token: str, test_db: Session) -> str:
    headers = {"Authorization": f"Bearer {analyst_token}"}
    target_response = client.post(
        "/api/targets",
        headers=headers,
        json={
            "name": "Report Lab",
            "url": "http://127.0.0.1:8080/",
            "environment": "development",
            "scopeDefinition": "Only the local test service.",
        },
    )
    assert target_response.status_code == 201
    target_id = target_response.json()["id"]
    user = test_db.scalar(select(User).where(User.email == "analyst@example.com"))
    assert user is not None

    scan = Scan(
        target_id=target_id,
        initiated_by=user.id,
        final_url="http://127.0.0.1:8080/",
        http_status=200,
        checks=[],
    )
    test_db.add(scan)
    test_db.flush()
    finding = Vulnerability(
        target_id=target_id,
        scan_id=scan.id,
        test_case_id="CSP-001",
        name="Content-Security-Policy",
        category="Security Headers",
        severity="high",
        description="A content security policy was not observed.",
        evidence="Observed response did not include Content-Security-Policy.",
        remediation="Configure an appropriate Content-Security-Policy.",
    )
    test_db.add(finding)
    test_db.commit()
    return finding.id


def test_report_summary_and_exports_use_only_target_findings(client, analyst_token, test_db):
    headers = {"Authorization": f"Bearer {analyst_token}"}
    finding_id = create_finding(client, analyst_token, test_db)
    finding = test_db.get(Vulnerability, finding_id)
    assert finding is not None

    summary = client.get(f"/api/reports/{finding.target_id}/summary", headers=headers)
    assert summary.status_code == 200
    data = summary.json()
    assert data["severityCounts"]["high"] == 1
    assert data["findings"][0]["id"] == finding_id
    assert data["reproducibility"]["rate"] is None
    assert data["falsePositives"]["rate"] is None
    assert data["baseline"]["findingCount"] == 1
    assert data["proposed"]["findingCount"] == 1

    csv_response = client.get(f"/api/reports/{finding.target_id}/findings.csv", headers=headers)
    assert csv_response.status_code == 200
    rows = list(csv.reader(StringIO(csv_response.text)))
    assert len(rows) == 2
    assert rows[1][0] == finding_id
    assert rows[1][4] == "high"

    pdf_response = client.get(f"/api/reports/{finding.target_id}/pdf", headers=headers)
    assert pdf_response.status_code == 200
    assert pdf_response.headers["content-type"] == "application/pdf"
    assert pdf_response.content.startswith(b"%PDF")

    json_response = client.get(f"/api/reports/{finding.target_id}/test-suite.json", headers=headers)
    assert json_response.status_code == 200
    assert isinstance(json_response.json(), list)

    suite_csv_response = client.get(f"/api/reports/{finding.target_id}/test-suite.csv", headers=headers)
    assert suite_csv_response.status_code == 200
    suite_rows = list(csv.reader(StringIO(suite_csv_response.text)))
    assert len(suite_rows) >= 1
    assert "Test Case ID" in suite_rows[0]


def test_analytics_recent_scans_include_target_and_severity_chart_details(client, analyst_token, test_db):
    headers = {"Authorization": f"Bearer {analyst_token}"}
    finding_id = create_finding(client, analyst_token, test_db)
    finding = test_db.get(Vulnerability, finding_id)
    assert finding is not None
    scan_record = test_db.get(Scan, finding.scan_id)
    assert scan_record is not None
    scan_record.checks = [{"status": "FAIL"} for _ in range(4)]
    test_db.add_all(
        [
            Vulnerability(
                target_id=finding.target_id,
                scan_id=finding.scan_id,
                test_case_id="CSP-001",
                name=f"{severity.title()} example",
                category="Security Headers",
                severity=severity,
                description="Chart aggregation test finding.",
                evidence="Test-only record.",
                remediation="Test remediation.",
            )
            for severity in ("critical", "medium", "low")
        ]
    )
    empty_scan = Scan(
        target_id=finding.target_id,
        initiated_by=scan_record.initiated_by,
        final_url=scan_record.final_url,
        http_status=200,
        checks=[],
        started_at=scan_record.started_at - timedelta(seconds=1),
    )
    test_db.add(empty_scan)
    test_db.commit()

    response = client.get("/api/analytics/overview", headers=headers)

    assert response.status_code == 200
    scan = next(item for item in response.json()["recentScans"] if item["id"] == finding.scan_id)
    assert scan["targetName"] == "Report Lab"
    assert scan["targetUrl"] == "http://127.0.0.1:8080/"
    assert scan["findingCount"] == 4
    assert scan["criticalCount"] == 1
    assert scan["highCount"] == 1
    assert scan["mediumCount"] == scan["lowCount"] == 1
    zero_scan = next(item for item in response.json()["recentScans"] if item["id"] == empty_scan.id)
    assert zero_scan["findingCount"] == 0
    assert zero_scan["criticalCount"] == zero_scan["highCount"] == zero_scan["mediumCount"] == zero_scan["lowCount"] == 0


def test_ai_returns_clear_unavailable_response_without_provider_key(
    client,
    analyst_token,
    test_db,
    monkeypatch,
):
    monkeypatch.delenv("AI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    finding_id = create_finding(client, analyst_token, test_db)
    response = client.post(
        "/api/ai/analyze",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"vulnerabilityId": finding_id},
    )

    assert response.status_code == 503
    assert "OPENAI_API_KEY" in response.json()["detail"]
    assert "repository-root .env" in response.json()["detail"]
    assert "restart the FastAPI backend" in response.json()["detail"]
