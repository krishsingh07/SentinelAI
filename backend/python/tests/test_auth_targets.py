from sqlalchemy.orm import Session

from app.models import User
from app.security import hash_password


def test_registration_login_and_token_revocation(client, analyst_token):
    token = analyst_token
    headers = {"Authorization": f"Bearer {token}"}

    assert client.get("/api/auth/me", headers=headers).status_code == 200
    logout_response = client.post("/api/auth/logout", headers=headers)
    assert logout_response.status_code == 200
    assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_invalid_password_is_rejected(client, analyst_token):
    response = client.post(
        "/api/auth/login",
        json={"email": "analyst@example.com", "password": "wrong-password"},
    )
    assert response.status_code == 401


def test_analyst_creates_pending_target_with_explicit_scope(client, analyst_token):
    response = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "Local Lab",
            "url": "http://127.0.0.1:8080",
            "environment": "development",
            "scopeDefinition": "Only the local lab root path.",
        },
    )

    assert response.status_code == 201
    target = response.json()
    assert target["authorizationStatus"] == "pending"
    assert target["scopeDefinition"] == "Only the local lab root path."
    assert target["authorizationReference"] is None
    listed = client.get("/api/targets", headers={"Authorization": f"Bearer {analyst_token}"})
    assert listed.status_code == 200
    assert any(item["id"] == target["id"] for item in listed.json())


def test_target_api_rejects_invalid_and_non_http_urls(client, analyst_token):
    headers = {"Authorization": f"Bearer {analyst_token}"}
    for url in (
        "not a URL",
        "ftp://example.com/",
        "https://example.com/?token=secret",
        "https://example.com/#fragment",
    ):
        response = client.post(
            "/api/targets",
            headers=headers,
            json={
                "name": "Invalid URL",
                "url": url,
                "scopeDefinition": "Only this exact approved URL.",
            },
        )
        assert response.status_code == 422


def test_changing_authorized_target_scope_resets_authorization(client, analyst_token, test_db: Session):
    admin = User(
        name="Test Admin",
        email="admin@example.com",
        password_hash=hash_password("correct-horse-battery-staple"),
        role="admin",
        organization="Test",
    )
    test_db.add(admin)
    test_db.commit()

    admin_login = client.post(
        "/api/auth/login",
        json={"email": "admin@example.com", "password": "correct-horse-battery-staple"},
    )
    admin_token = admin_login.json()["token"]

    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "Local Lab",
            "url": "http://127.0.0.1:8080",
            "environment": "development",
            "scopeDefinition": "Only the local lab root path.",
        },
    )
    target_id = created.json()["id"]
    authorized = client.post(
        f"/api/targets/{target_id}/authorize",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "scopeDefinition": "Only the local lab root path.",
            "authorizationReference": "LAB-AUTH-001",
        },
    )
    assert authorized.status_code == 200
    assert authorized.json()["authorizationStatus"] == "authorized"

    changed = client.put(
        f"/api/targets/{target_id}",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"scopeDefinition": "Only /health on the local lab."},
    )
    assert changed.status_code == 200
    assert changed.json()["authorizationStatus"] == "pending"
    assert changed.json()["authorizationReference"] is None


def test_anonymous_rbac_case_records_expected_block(client):
    response = client.post("/api/test-cases/RBAC-ANON/execute", json={})
    assert response.status_code == 201
    result = response.json()
    assert result["status"] == "passed"
    assert result["executedBy"] is None


def test_viewer_cannot_create_target(client, test_db: Session):
    viewer = User(
        name="Test Viewer",
        email="viewer@example.com",
        password_hash=hash_password("correct-horse-battery-staple"),
        role="viewer",
        organization="Test",
    )
    test_db.add(viewer)
    test_db.commit()
    login = client.post(
        "/api/auth/login",
        json={"email": "viewer@example.com", "password": "correct-horse-battery-staple"},
    )
    token = login.json()["token"]
    response = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "name": "Forbidden target",
            "url": "http://127.0.0.1:8080",
            "scopeDefinition": "Local development host only.",
        },
    )
    assert response.status_code == 403
