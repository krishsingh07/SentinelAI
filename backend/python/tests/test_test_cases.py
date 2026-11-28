from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from sqlalchemy import select

from app.models import Scan, Target, TestResult as ResultRecord, User
from app.security import hash_password


def create_admin_token(client, test_db):
    admin = test_db.scalar(select(User).where(User.email == "test-admin@example.com"))
    if admin is None:
        admin = User(
            name="Test Administrator",
            email="test-admin@example.com",
            password_hash=hash_password("correct-horse-battery-staple"),
            role="admin",
            organization="Test",
        )
        test_db.add(admin)
        test_db.commit()
    response = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "correct-horse-battery-staple"},
    )
    assert response.status_code == 200
    return response.json()["token"]


def create_authorized_target(client, analyst_token, test_db, url):
    response = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "Authorized Test Lab",
            "url": url,
            "environment": "development",
            "scopeDefinition": "Only the local test server.",
        },
    )
    assert response.status_code == 201
    target_id = response.json()["id"]

    admin_token = create_admin_token(client, test_db)
    authorized = client.post(
        f"/api/targets/{target_id}/authorize",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "scopeDefinition": "Only the local test server.",
            "authorizationReference": "TEST-LAB-APPROVAL",
        },
    )
    assert authorized.status_code == 200
    return authorized.json()


def start_lab_server():
    class LabHandler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            if self.path == "/configured":
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header(
                    "Set-Cookie",
                    "session=do-not-store-this-value; Path=/; Secure; HttpOnly; SameSite=Lax",
                )
            self.end_headers()

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def test_authorized_custom_target_execution_persists_real_result_and_history(
    client,
    analyst_token,
    test_db,
):
    server, thread = start_lab_server()
    try:
        target = create_authorized_target(
            client,
            analyst_token,
            test_db,
            f"http://127.0.0.1:{server.server_port}/configured",
        )
        headers = {"Authorization": f"Bearer {analyst_token}"}

        targets = client.get("/api/targets", headers=headers)
        assert targets.status_code == 200
        assert any(item["id"] == target["id"] and item["name"] == target["name"] for item in targets.json())

        executed = client.post(
            "/api/test-cases/CSP-001/execute",
            headers=headers,
            json={"targetId": target["id"]},
        )
        assert executed.status_code == 201
        result = executed.json()
        assert result["status"] == "passed"
        assert result["targetId"] == target["id"]
        assert result["isDemo"] is False
        assert "Content-Security-Policy: default-src 'self'" in result["evidence"]
        assert "do-not-store-this-value" not in result["evidence"]
        assert test_db.get(ResultRecord, result["id"]) is not None

        missing_header_target = create_authorized_target(
            client,
            analyst_token,
            test_db,
            f"http://127.0.0.1:{server.server_port}/missing",
        )
        failed_execution = client.post(
            "/api/test-cases/CSP-001/execute",
            headers=headers,
            json={"targetId": missing_header_target["id"]},
        )
        assert failed_execution.status_code == 201
        assert failed_execution.json()["status"] == "failed"
        assert "Content-Security-Policy response header is missing" in failed_execution.json()["evidence"]

        history = client.get(
            f"/api/test-cases/CSP-001/history",
            params={"target_id": target["id"]},
            headers=headers,
        )
        assert history.status_code == 200
        assert [item["id"] for item in history.json()] == [result["id"]]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_test_case_rejects_unapproved_custom_target_without_recording_execution(
    client,
    analyst_token,
    test_db,
):
    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "Pending Test Lab",
            "url": "http://127.0.0.1:9/",
            "environment": "development",
            "scopeDefinition": "Only this local test URL.",
        },
    )
    assert created.status_code == 201

    response = client.post(
        "/api/test-cases/CSP-001/execute",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"targetId": created.json()["id"]},
    )

    assert response.status_code == 403
    assert test_db.scalar(select(ResultRecord.id)) is None


def test_demo_test_case_uses_fixture_without_network_and_marks_result_demo(
    client,
    analyst_token,
    test_db,
    monkeypatch,
):
    from sqlalchemy import select

    from app.routers import test_cases

    analyst = test_db.scalar(select(User).where(User.email == "analyst@example.com"))
    assert analyst is not None
    target = Target(
        owner_id=analyst.id,
        name="DEMO • Test Fixture",
        url="http://127.0.0.1:8001/demo/test",
        scope_definition="Simulated fixture only.",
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
                    "name": "Content-Security-Policy",
                    "category": "HTTP Headers",
                    "status": "FAIL",
                    "severity": "high",
                    "description": "The simulated fixture omits CSP.",
                    "evidence": "SIMULATED DEMO DATA: Content-Security-Policy response header is missing.",
                    "remediation": "Configure a suitable Content-Security-Policy.",
                }
            ],
            label="simulated_demo",
            is_demo=True,
        )
    )
    test_db.commit()

    def reject_live_request(_url):
        raise AssertionError("A demo test execution must not make a network request.")

    monkeypatch.setattr(test_cases, "run_passive_scan", reject_live_request)
    response = client.post(
        "/api/test-cases/CSP-001/execute",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"targetId": target.id},
    )

    assert response.status_code == 201
    result = response.json()
    assert result["status"] == "failed"
    assert result["isDemo"] is True
    assert result["targetId"] == target.id
    assert "SIMULATED DEMO DATA:" in result["evidence"]

    legacy_result = ResultRecord(
        test_case_id="CSP-001",
        target_id=target.id,
        status="reproduced",
        actual_result="Legacy simulated result.",
        evidence="SIMULATED DEMO DATA: legacy fixture evidence.",
        is_demo=True,
    )
    test_db.add(legacy_result)
    test_db.commit()
    history = client.get(
        "/api/test-cases/CSP-001/history",
        params={"target_id": target.id},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert history.status_code == 200
    legacy_record = next(item for item in history.json() if item["id"] == legacy_result.id)
    assert legacy_record["status"] == "failed"


def test_unreachable_local_target_execution_error_is_persisted(
    client,
    analyst_token,
    test_db,
):
    server, thread = start_lab_server()
    port = server.server_port
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)

    target = create_authorized_target(
        client,
        analyst_token,
        test_db,
        f"http://127.0.0.1:{port}/",
    )
    response = client.post(
        "/api/test-cases/CSP-001/execute",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"targetId": target["id"]},
    )

    assert response.status_code == 201
    result = response.json()
    assert result["status"] == "error"
    assert result["targetId"] == target["id"]
    assert "could not execute" in result["actualResult"]
    assert result["evidence"] == "No response evidence was collected."
    assert test_db.get(ResultRecord, result["id"]) is not None


def test_invalid_saved_target_is_recorded_as_error_without_network_request(
    client,
    analyst_token,
    test_db,
):
    analyst = test_db.scalar(select(User).where(User.email == "analyst@example.com"))
    assert analyst is not None
    target = Target(
        owner_id=analyst.id,
        name="Invalid Stored Lab",
        url="http://127.0.0.1:9/?token=must-not-be-sent",
        scope_definition="Legacy invalid URL fixture.",
        authorization_status="authorized",
        authorization_reference="TEST-LAB-APPROVAL",
    )
    test_db.add(target)
    test_db.commit()
    response = client.post(
        "/api/test-cases/CSP-001/execute",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"targetId": target.id},
    )

    assert response.status_code == 201
    result = response.json()
    assert result["status"] == "error"
    assert "query parameters" in result["actualResult"]
    assert "must-not-be-sent" not in result["actualResult"]
    assert result["targetId"] == target.id
    assert test_db.get(ResultRecord, result["id"]) is not None
