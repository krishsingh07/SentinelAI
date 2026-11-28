from sqlalchemy.orm import Session
from app.models import Scan, Target, User, Vulnerability
from app.security import hash_password


def _create_admin_token(client, test_db: Session) -> str:
    admin = User(
        name="Security Administrator",
        email="admin-sec@example.com",
        password_hash=hash_password("admin-secure-password-1234"),
        role="admin",
        organization="Sentinel SOC",
    )
    test_db.add(admin)
    test_db.commit()

    login = client.post(
        "/api/auth/login",
        json={"email": "admin-sec@example.com", "password": "admin-secure-password-1234"},
    )
    assert login.status_code == 200
    return login.json()["token"]


def _create_viewer_token(client, test_db: Session) -> str:
    viewer = User(
        name="Auditor Viewer",
        email="viewer-auditor@example.com",
        password_hash=hash_password("viewer-secure-password-1234"),
        role="viewer",
        organization="Audit Firm",
    )
    test_db.add(viewer)
    test_db.commit()

    login = client.post(
        "/api/auth/login",
        json={"email": "viewer-auditor@example.com", "password": "viewer-secure-password-1234"},
    )
    assert login.status_code == 200
    return login.json()["token"]


def test_admin_archive_via_delete_and_separate_lists(client, analyst_token, test_db: Session):
    admin_token = _create_admin_token(client, test_db)

    # 1. Analyst creates target
    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "Target Alpha",
            "url": "http://127.0.0.1:8081",
            "environment": "development",
            "scopeDefinition": "Root path only",
        },
    )
    assert created.status_code == 201
    target_id = created.json()["id"]

    # 2. Check that active list contains target
    active_targets = client.get("/api/targets", headers={"Authorization": f"Bearer {admin_token}"}).json()
    assert any(t["id"] == target_id for t in active_targets)

    # 3. Check that archived list does not contain target
    archived_targets = client.get("/api/targets?archived=true", headers={"Authorization": f"Bearer {admin_token}"}).json()
    assert not any(t["id"] == target_id for t in archived_targets)

    # 4. Admin archives target via DELETE /api/targets/{id}
    del_res = client.delete(f"/api/targets/{target_id}", headers={"Authorization": f"Bearer {admin_token}"})
    assert del_res.status_code == 200
    assert "archived successfully" in del_res.json()["message"].lower()

    # 5. Verify target record is NOT permanently deleted in database
    target_in_db = test_db.get(Target, target_id)
    assert target_in_db is not None
    assert target_in_db.is_archived is True
    assert target_in_db.archived_at is not None

    # 6. Verify target disappeared from normal active list
    active_after = client.get("/api/targets", headers={"Authorization": f"Bearer {admin_token}"}).json()
    assert not any(t["id"] == target_id for t in active_after)

    # 7. Verify target appears in archived list
    archived_after = client.get("/api/targets?archived=true", headers={"Authorization": f"Bearer {admin_token}"}).json()
    archived_item = next(t for t in archived_after if t["id"] == target_id)
    assert archived_item["isArchived"] is True
    assert archived_item["name"] == "Target Alpha"
    assert archived_item["environment"] == "development"
    assert archived_item["archivedAt"] is not None

    # 8. Dedicated /api/targets/archived also returns it
    dedicated_archived = client.get("/api/targets/archived", headers={"Authorization": f"Bearer {admin_token}"}).json()
    assert any(t["id"] == target_id for t in dedicated_archived)


def test_scanning_archived_target_is_blocked(client, analyst_token, test_db: Session):
    admin_token = _create_admin_token(client, test_db)

    # Create & authorize target
    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "Scan Target",
            "url": "http://127.0.0.1:8082",
            "environment": "development",
            "scopeDefinition": "Root path only",
        },
    ).json()
    target_id = created["id"]

    auth_res = client.post(
        f"/api/targets/{target_id}/authorize",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"scopeDefinition": "Root path only", "authorizationReference": "REF-SCAN-001"},
    )
    assert auth_res.status_code == 200

    # Archive the target
    arch_res = client.post(f"/api/targets/{target_id}/archive", headers={"Authorization": f"Bearer {admin_token}"})
    assert arch_res.status_code == 200

    # Attempt to start scan against archived target
    scan_attempt = client.post(
        "/api/scans/start",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"targetId": target_id},
    )
    assert scan_attempt.status_code == 400
    assert "archived targets cannot be scanned" in scan_attempt.json()["detail"].lower()


def test_restore_target_preserves_id_and_historical_records(client, analyst_token, test_db: Session):
    admin_token = _create_admin_token(client, test_db)

    # Create & authorize target
    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "Historical App",
            "url": "http://127.0.0.1:8083",
            "environment": "staging",
            "scopeDefinition": "Staging assessment scope",
        },
    ).json()
    target_id = created["id"]

    client.post(
        f"/api/targets/{target_id}/authorize",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"scopeDefinition": "Staging assessment scope", "authorizationReference": "AUTH-STAGING-001"},
    )

    # Add historical scan and finding linked to target_id
    scan = Scan(
        id="scan-hist-001",
        target_id=target_id,
        initiated_by=created["ownerId"],
        status="completed",
        final_url="http://127.0.0.1:8083",
        is_demo=False,
    )
    finding = Vulnerability(
        id="vuln-hist-001",
        target_id=target_id,
        scan_id=scan.id,
        name="Historical Weakness",
        category="Headers",
        severity="medium",
        description="Recorded weakness",
        evidence="Simulated header omission",
        remediation="Fix header",
        status="open",
        is_demo=False,
    )
    test_db.add(scan)
    test_db.add(finding)
    test_db.commit()

    # Archive the target
    client.post(f"/api/targets/{target_id}/archive", headers={"Authorization": f"Bearer {admin_token}"})

    # Restore the target
    restore_res = client.post(f"/api/targets/{target_id}/restore", headers={"Authorization": f"Bearer {admin_token}"})
    assert restore_res.status_code == 200
    restored = restore_res.json()
    assert restored["id"] == target_id
    assert restored["isArchived"] is False
    assert restored["authorizationStatus"] == "authorized"

    # Historical scans and findings remain linked and accessible
    findings_res = client.get("/api/findings", headers={"Authorization": f"Bearer {admin_token}"})
    assert any(f["id"] == "vuln-hist-001" and f["targetId"] == target_id for f in findings_res.json())

    scans_res = client.get("/api/scans", headers={"Authorization": f"Bearer {admin_token}"})
    assert any(s["id"] == "scan-hist-001" and s["targetId"] == target_id for s in scans_res.json())


def test_rbac_analyst_and_viewer_cannot_archive_or_restore(client, analyst_token, test_db: Session):
    admin_token = _create_admin_token(client, test_db)
    viewer_token = _create_viewer_token(client, test_db)

    # Admin creates target
    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "name": "RBAC Protected Target",
            "url": "http://127.0.0.1:8084",
            "environment": "production",
            "scopeDefinition": "Production monitoring",
        },
    ).json()
    target_id = created["id"]

    # 1. Analyst cannot delete / archive
    assert client.delete(f"/api/targets/{target_id}", headers={"Authorization": f"Bearer {analyst_token}"}).status_code == 403
    assert client.post(f"/api/targets/{target_id}/archive", headers={"Authorization": f"Bearer {analyst_token}"}).status_code == 403
    assert client.post(f"/api/targets/{target_id}/restore", headers={"Authorization": f"Bearer {analyst_token}"}).status_code == 403

    # 2. Viewer cannot delete / archive
    assert client.delete(f"/api/targets/{target_id}", headers={"Authorization": f"Bearer {viewer_token}"}).status_code == 403
    assert client.post(f"/api/targets/{target_id}/archive", headers={"Authorization": f"Bearer {viewer_token}"}).status_code == 403
    assert client.post(f"/api/targets/{target_id}/restore", headers={"Authorization": f"Bearer {viewer_token}"}).status_code == 403


def test_idempotent_archive_and_restore(client, analyst_token, test_db: Session):
    admin_token = _create_admin_token(client, test_db)

    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "Idempotent Target",
            "url": "http://127.0.0.1:8085",
            "environment": "development",
            "scopeDefinition": "Test scope",
        },
    ).json()
    target_id = created["id"]

    # Archive twice
    res1 = client.post(f"/api/targets/{target_id}/archive", headers={"Authorization": f"Bearer {admin_token}"})
    assert res1.status_code == 200
    res2 = client.post(f"/api/targets/{target_id}/archive", headers={"Authorization": f"Bearer {admin_token}"})
    assert res2.status_code == 200

    # Restore twice
    res3 = client.post(f"/api/targets/{target_id}/restore", headers={"Authorization": f"Bearer {admin_token}"})
    assert res3.status_code == 200
    res4 = client.post(f"/api/targets/{target_id}/restore", headers={"Authorization": f"Bearer {admin_token}"})
    assert res4.status_code == 200
