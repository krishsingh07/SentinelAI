from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from app.ml.training import train_model
from app.models import MLPrediction, Scan, Target, User, Vulnerability
from app.scanner.passive import analyze_headers
from app.security import hash_password


def create_account_token(client, email: str, role: str) -> str:
    response = client.post(
        "/api/auth/register",
        json={"name": f"Test {role}", "email": email, "password": "correct-horse-battery-staple"},
    )
    assert response.status_code == 201
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": "correct-horse-battery-staple"},
    )
    assert response.status_code == 200
    return response.json()["token"]


def test_scan_requires_auth_and_recorded_permission(client, analyst_token, test_db):
    response = client.get("/api/scans")
    assert response.status_code == 401

    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "Local Lab",
            "url": "http://127.0.0.1:8080",
            "environment": "development",
            "scopeDefinition": "Only this exact local URL.",
        },
    )
    target_id = created.json()["id"]
    denied = client.post(
        "/api/scans/start",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"targetId": target_id},
    )
    assert denied.status_code == 403


def test_live_scan_is_rate_limited_per_user_and_target(client, analyst_token, test_db, monkeypatch):
    from sqlalchemy import select

    from app.routers import scans

    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "Rate Limited Lab",
            "url": "http://127.0.0.1:8080/",
            "scopeDefinition": "Only this exact local lab URL.",
        },
    )
    target = test_db.get(Target, created.json()["id"])
    analyst = test_db.scalar(select(User).where(User.email == "analyst@example.com"))
    assert target is not None and analyst is not None
    target.authorization_status = "authorized"
    target.authorization_reference = "LAB-AUTH-001"
    test_db.commit()

    calls = 0

    def observed_scan(url: str):
        nonlocal calls
        calls += 1
        return [], 200, url, 1

    monkeypatch.setattr(scans, "run_passive_scan", observed_scan)
    headers = {"Authorization": f"Bearer {analyst_token}"}
    first = client.post("/api/scans/start", headers=headers, json={"targetId": target.id})
    second = client.post("/api/scans/start", headers=headers, json={"targetId": target.id})

    assert first.status_code == 201
    assert second.status_code == 429
    assert calls == 1


def test_demo_target_runs_simulated_sample_without_network(
    client,
    analyst_token,
    test_db,
    monkeypatch,
):
    from sqlalchemy import select

    analyst = test_db.scalar(select(User).where(User.email == "analyst@example.com"))
    assert analyst is not None
    target = Target(
        owner_id=analyst.id,
        name="DEMO • Test Fixture",
        url="http://127.0.0.1:8001/demo/test",
        scope_definition="Simulated data only.",
        authorization_status="pending",
        is_demo=True,
    )
    test_db.add(target)
    test_db.flush()
    test_db.add(
        Scan(
            target_id=target.id,
            initiated_by=analyst.id,
            final_url=target.url,
            http_status=200,
            checks=[
                {
                    "check_id": "CSP-001",
                    "name": "Missing Content-Security-Policy",
                    "category": "HTTP Headers",
                    "status": "FAIL",
                    "severity": "high",
                    "description": "Simulated missing CSP.",
                    "evidence": "SIMULATED DEMO DATA: CSP header is missing.",
                    "remediation": "Configure a suitable CSP.",
                }
            ],
            label="simulated_demo",
            is_demo=True,
        )
    )
    test_db.commit()

    def reject_live_request(_url: str):
        raise AssertionError("A demo scan must not make a network request.")

    monkeypatch.setattr("app.routers.scans.run_passive_scan", reject_live_request)
    response = client.post(
        "/api/scans/start",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"targetId": target.id},
    )

    assert response.status_code == 201
    scan = response.json()
    assert scan["isDemo"] is True
    assert scan["label"] == "simulated_demo"
    assert scan["riskPredictionStatus"] == "not_generated"
    assert scan["durationMs"] == 0
    assert scan["checks"][0]["evidence"].startswith("SIMULATED DEMO DATA:")
    finding = test_db.scalar(select(Vulnerability).where(Vulnerability.scan_id == scan["id"]))
    assert finding is not None and finding.is_demo is True


def test_demo_target_without_sample_uses_non_network_marker(
    client,
    analyst_token,
    test_db,
    monkeypatch,
):
    from sqlalchemy import select

    analyst = test_db.scalar(select(User).where(User.email == "analyst@example.com"))
    assert analyst is not None
    target = Target(
        owner_id=analyst.id,
        name="DEMO • Empty Fixture",
        url="http://127.0.0.1:8001/demo/empty",
        scope_definition="Simulated data only.",
        authorization_status="pending",
        is_demo=True,
    )
    test_db.add(target)
    test_db.commit()

    def reject_live_request(_url: str):
        raise AssertionError("A demo scan must not make a network request.")

    monkeypatch.setattr("app.routers.scans.run_passive_scan", reject_live_request)
    response = client.post(
        "/api/scans/start",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"targetId": target.id},
    )

    assert response.status_code == 201
    scan = response.json()
    assert scan["isDemo"] is True
    assert scan["httpStatus"] is None
    assert scan["checks"][0]["check_id"] == "DEMO-001"
    assert scan["checks"][0]["evidence"] == "SIMULATED DEMO DATA: no network request was made."


def test_authorized_local_scan_persists_observations_and_findings(client, analyst_token, test_db):
    class LabHandler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            self.send_header("Server", "LocalLab/1.0")
            self.end_headers()

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target_response = client.post(
            "/api/targets",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={
                "name": "Local Lab",
                "url": f"http://127.0.0.1:{server.server_port}/",
                "environment": "development",
                "scopeDefinition": "Only the root URL of this local test server.",
            },
        )
        assert target_response.status_code == 201
        target_id = target_response.json()["id"]

        admin = User(
            name="Lab Administrator",
            email="lab-admin@example.com",
            password_hash=hash_password("correct-horse-battery-staple"),
            role="admin",
            organization="Test",
        )
        test_db.add(admin)
        test_db.commit()
        admin_login = client.post(
            "/api/auth/login",
            json={"email": "lab-admin@example.com", "password": "correct-horse-battery-staple"},
        )
        admin_token = admin_login.json()["token"]
        authorization = client.post(
            f"/api/targets/{target_id}/authorize",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "scopeDefinition": "Only the root URL of this local test server.",
                "authorizationReference": "COLLEGE-LAB-APPROVAL",
            },
        )
        assert authorization.status_code == 200

        scan_response = client.post(
            "/api/scans/start",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={"targetId": target_id},
        )
        assert scan_response.status_code == 201
        scan = scan_response.json()
        assert scan["label"] == "observed"
        assert scan["httpStatus"] == 200
        assert len(scan["checks"]) >= 10
        assert scan["riskPredictionStatus"] == "insufficient_observations"
        assert scan["riskPrediction"] is None
        assert "secret" not in str(scan["checks"])

        findings = client.get("/api/scans/" + scan["id"] + "/findings", headers={"Authorization": f"Bearer {analyst_token}"})
        assert findings.status_code == 200
        assert any(item["name"] == "Content-Security-Policy" for item in findings.json())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_authorized_scan_saves_separate_advisory_prediction(
    client,
    analyst_token,
    test_db,
    monkeypatch,
    tmp_path,
):
    from sqlalchemy import select

    from app.routers import scans

    monkeypatch.setattr(scans, "LIVE_SCAN_COOLDOWN_SECONDS", 0)
    monkeypatch.setattr("app.ml.training.MODEL_PATH", tmp_path / "risk_tree.joblib")
    trained = train_model()
    assert trained["datasetSize"] == 30

    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "HTTPS ML Lab",
            "url": "https://localhost/",
            "environment": "development",
            "scopeDefinition": "Only the local test target.",
        },
    )
    assert created.status_code == 201
    target = test_db.get(Target, created.json()["id"])
    user = test_db.scalar(select(User).where(User.email == "analyst@example.com"))
    assert target is not None and user is not None
    target.authorization_status = "authorized"
    target.authorization_reference = "TEST-LOCAL-AUTHORIZATION"
    target.authorized_by = user.id
    test_db.commit()

    def observed_scan(url: str):
        headers = {
            "strict-transport-security": "max-age=31536000",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
        }
        cookies = ["session=redacted; Path=/; Secure; HttpOnly; SameSite=Lax"]
        checks = analyze_headers(url, 200, headers, cookies)
        return checks, 200, url, 1

    monkeypatch.setattr(scans, "run_passive_scan", observed_scan)
    response = client.post(
        "/api/scans/start",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"targetId": target.id},
    )

    assert response.status_code == 201
    scan = response.json()
    assert scan["riskPredictionStatus"] == "predicted"
    assert scan["riskPrediction"]["predictedRisk"] in {"Low Risk", "Medium Risk", "High Risk"}
    csp_check = next(item for item in scan["checks"] if item["check_id"] == "CSP-001")
    assert csp_check["status"] == "FAIL" and csp_check["severity"] == "high"

    prediction = test_db.scalar(select(MLPrediction).where(MLPrediction.user_id == user.id))
    assert prediction is not None
    assert prediction.features["_source"] == "scanner"
    assert prediction.features["_source_scan_id"] == scan["id"]
    assert prediction.features["csp_enabled"] is False
    finding = test_db.scalar(select(Vulnerability).where(Vulnerability.scan_id == scan["id"]))
    assert finding is not None and finding.severity == "high"
    dashboard = client.get("/api/analytics/overview", headers={"Authorization": f"Bearer {analyst_token}"})
    assert dashboard.status_code == 200
    latest = dashboard.json()["latestRiskPrediction"]
    assert latest["source"] == "scanner"
    assert latest["sourceScanId"] == scan["id"]
    assert sum(dashboard.json()["riskPredictionDistribution"].values()) == 1
    historical = client.get(
        f"/api/scans/{scan['id']}",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert historical.status_code == 200
    assert historical.json()["advisoryRiskPrediction"]["is_advisory"] is True

    monkeypatch.setattr("app.ml.training.MODEL_PATH", tmp_path / "missing_model.joblib")
    without_model = client.post(
        "/api/scans/start",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"targetId": target.id},
    )
    assert without_model.status_code == 201
    assert without_model.json()["riskPredictionStatus"] == "model_not_trained"
    assert without_model.json()["riskPrediction"] is None
