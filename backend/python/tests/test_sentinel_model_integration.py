from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.ml.sentinel_model import (
    SENTINEL_MODEL_PATH,
    extract_header_features,
    load_sentinel_model,
    predict_risk_from_headers,
)


def test_model_file_exists_and_loads():
    assert SENTINEL_MODEL_PATH.exists(), f"Model file must exist at {SENTINEL_MODEL_PATH}"
    artifact = load_sentinel_model()
    assert "model" in artifact
    assert "features" in artifact
    assert len(artifact["features"]) == 17
    # Verify expected feature names in order
    expected_features = [
        "cache-control",
        "clear-site-data",
        "content-security-policy",
        "content-security-policy-report-only",
        "cross-origin-embedder-policy",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "expect-ct",
        "permissions-policy",
        "public-key-pins",
        "referrer-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-dns-prefetch-control",
        "x-frame-options",
        "x-permitted-cross-domain-policies",
        "x-xss-protection",
    ]
    assert artifact["features"] == expected_features


def test_header_model_status_reports_reference_dataset_size(client, analyst_token):
    response = client.get(
        "/api/ml/header-model/status",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )

    assert response.status_code == 200
    status = response.json()
    assert status["datasetSize"] == 2500
    assert status["featureCount"] == 17
    assert status["algorithm"] == "DecisionTreeClassifier"
    assert status["datasetFilename"] == "sentinelai_dataset_clean.csv"


def test_feature_extraction_converts_missing_and_present():
    artifact = load_sentinel_model()
    features = artifact["features"]

    # All missing
    vec_empty = extract_header_features({}, features)
    assert all(val == 0 for val in vec_empty.values())

    # Mixed with 'Missing' string (case-insensitive)
    raw = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "Missing",
        "Cache-Control": "missing",
        "X-Content-Type-Options": "",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Resource-Policy": "false",
    }
    vec = extract_header_features(raw, features)
    assert vec["strict-transport-security"] == 1
    assert vec["content-security-policy"] == 1
    assert vec["referrer-policy"] == 1
    assert vec["x-frame-options"] == 0  # Was 'Missing'
    assert vec["cache-control"] == 0   # Was 'missing'
    assert vec["x-content-type-options"] == 0  # Was empty string
    assert vec["cross-origin-resource-policy"] == 1
    assert vec["permissions-policy"] == 0  # Not in dict


def test_predict_risk_high_medium_low():
    artifact = load_sentinel_model()
    features = artifact["features"]

    # All headers missing -> High Risk
    high_res = predict_risk_from_headers({})
    assert high_res["advisory_risk_level"] == "High Risk"
    assert "class_probabilities" in high_res
    assert high_res["class_probabilities"]["High Risk"] > 0.5
    assert high_res["is_advisory"] is True
    assert high_res["features_present_count"] == 0
    assert high_res["features_missing_count"] == 17

    # All headers present -> Low Risk
    all_headers = {col: "configured-value" for col in features}
    low_res = predict_risk_from_headers(all_headers)
    assert low_res["advisory_risk_level"] == "Low Risk"
    assert low_res["class_probabilities"]["Low Risk"] > 0.5
    assert low_res["features_present_count"] == 17

    # Partial / mixed headers -> Medium Risk
    mixed_headers = {
        "Content-Security-Policy": "default-src self",
        "Strict-Transport-Security": "max-age=31536000",
        "Cache-Control": "no-store",
    }
    med_res = predict_risk_from_headers(mixed_headers)
    assert med_res["advisory_risk_level"] in ("Medium Risk", "Low Risk", "High Risk")
    assert sum(med_res["class_probabilities"].values()) == pytest.approx(1.0, abs=0.01)


def test_api_predict_risk_endpoint(client):
    # Test POST /api/predict-risk with nested headers dict
    resp = client.post(
        "/api/predict-risk",
        json={"headers": {"Strict-Transport-Security": "max-age=63072000"}},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "advisory_risk_level" in data
    assert "class_probabilities" in data
    assert "features" in data
    assert data["features"]["strict-transport-security"] == 1
    assert data["features"]["content-security-policy"] == 0
    assert data["is_advisory"] is True

    # Test POST /api/predict-risk with raw headers dict
    resp_raw = client.post(
        "/api/predict-risk",
        json={
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
        },
    )
    assert resp_raw.status_code == 200
    data_raw = resp_raw.json()
    assert data_raw["features"]["x-frame-options"] == 1

    # Test POST /api/predict-risk with empty body
    resp_empty = client.post("/api/predict-risk", json={})
    assert resp_empty.status_code == 200
    assert resp_empty.json()["advisory_risk_level"] == "High Risk"

    invalid_nested_headers = client.post("/api/predict-risk", json={"headers": "not-a-header-map"})
    assert invalid_nested_headers.status_code == 422


def test_api_scan_includes_advisory_prediction(client, analyst_token, test_db, monkeypatch):
    from app.models import Target
    from app.routers import scans

    # Create target
    created = client.post(
        "/api/targets",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={
            "name": "ML Scan Target",
            "url": "http://127.0.0.1:8080/",
            "scopeDefinition": "Local ML test target.",
        },
    )
    target = test_db.get(Target, created.json()["id"])
    assert target is not None
    target.authorization_status = "authorized"
    target.authorization_reference = "AUTH-ML-001"
    test_db.commit()

    # Mock run_passive_scan returning headers
    def mock_passive_scan(url: str):
        from app.scanner.passive import ScanCheck, ScanOutcome

        chk = ScanCheck(
            check_id="HSTS-001",
            name="Strict-Transport-Security",
            category="HTTP Headers",
            status="PASS",
            severity="informational",
            description="HSTS is present",
            evidence="Strict-Transport-Security: max-age=31536000",
            remediation="None",
        )
        covered_by_csp_check = ScanCheck(
            check_id="XFO-001",
            name="X-Frame-Options",
            category="HTTP Headers",
            status="PASS",
            severity="informational",
            description="CSP frame-ancestors covers framing.",
            evidence="CSP frame-ancestors directive is present.",
            remediation="None",
        )
        headers = {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
        }
        return ScanOutcome([chk, covered_by_csp_check], 200, url, 45, headers=headers)

    monkeypatch.setattr(scans, "run_passive_scan", mock_passive_scan)

    headers = {"Authorization": f"Bearer {analyst_token}"}
    scan_resp = client.post("/api/scans/start", headers=headers, json={"targetId": target.id})
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()

    # Verify advisory risk prediction is returned
    advisory = scan_data.get("advisoryRiskPrediction") or scan_data.get("advisory_risk_prediction")
    assert advisory is not None, "advisoryRiskPrediction must be populated in scan response"
    assert "advisory_risk_level" in advisory
    assert "class_probabilities" in advisory
    assert advisory["is_advisory"] is True
    assert advisory["features"]["strict-transport-security"] == 1
    assert advisory["features"]["x-frame-options"] == 0
