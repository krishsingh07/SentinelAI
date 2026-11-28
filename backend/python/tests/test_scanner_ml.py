from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
from threading import Thread

import pytest

from app.routers.ml import _training_response
from app.ml.training import FEATURE_COLUMNS, extract_scan_features, predict_risk, train_model
from app.scanner.passive import analyze_headers, run_passive_scan, validate_scan_url


def test_header_analyzer_reports_missing_headers_without_cookie_values():
    checks = analyze_headers(
        "https://localhost/",
        200,
        {"server": "example/1.0", "set-cookie": "session=secret; Path=/"},
        ["session=secret; Path=/"],
    )
    by_id = {check.check_id: check for check in checks}

    assert by_id["CSP-001"].status == "FAIL"
    assert by_id["HSTS-001"].status == "FAIL"
    assert by_id["INFO-001"].status == "WARNING"
    assert "secret" not in by_id["COOKIE-001"].evidence
    assert by_id["COOKIE-001"].feature_observations == {
        "secure_cookie_enabled": False,
        "httponly_cookie_enabled": False,
        "samesite_cookie_enabled": False,
    }


def test_scanner_distinguishes_unobserved_features_from_absence():
    checks = analyze_headers("http://localhost/", 200, {}, [])
    by_id = {check.check_id: check for check in checks}

    assert by_id["HTTPS-001"].feature_observations["https_enabled"] is False
    assert by_id["HSTS-001"].feature_observations["hsts_enabled"] is None
    assert by_id["COOKIE-001"].feature_observations["secure_cookie_enabled"] is None
    features, unavailable = extract_scan_features([check.__dict__ for check in checks])
    assert features["csp_enabled"] is False
    assert set(unavailable) == {
        "hsts_enabled",
        "secure_cookie_enabled",
        "httponly_cookie_enabled",
        "samesite_cookie_enabled",
    }
    assert len(FEATURE_COLUMNS) == 8


def test_scanner_rejects_non_public_dns_and_query_strings(monkeypatch):
    monkeypatch.setattr(
        "app.scanner.passive.socket.getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("10.0.0.5", 0))],
    )
    try:
        validate_scan_url("https://example.test/")
    except ValueError as exc:
        assert "private" in str(exc)
    else:
        raise AssertionError("Private DNS result must be rejected.")

    try:
        validate_scan_url("https://localhost/?token=do-not-store")
    except ValueError as exc:
        assert "query" in str(exc)
    else:
        raise AssertionError("Target query parameters must be rejected.")


def test_scanner_rejects_non_http_scheme_before_network_resolution():
    with pytest.raises(ValueError, match="HTTP or HTTPS"):
        validate_scan_url("ftp://example.test/")


def test_unreachable_loopback_target_fails_without_following_or_fabricating_results():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        unused_port = listener.getsockname()[1]

    with pytest.raises(OSError):
        run_passive_scan(f"http://127.0.0.1:{unused_port}/")


def test_localhost_passive_scan_does_not_follow_redirects():
    class RedirectHandler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(302)
            self.send_header("Location", "https://localhost/redirected")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.end_headers()

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        checks, status, final_url, _ = run_passive_scan(f"http://127.0.0.1:{server.server_port}/")
        by_id = {check.check_id: check for check in checks}
        assert status == 302
        assert final_url.endswith("/")
        assert by_id["HTTPS-002"].status == "PASS"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_training_repeats_deterministically_and_saved_model_predicts():
    first = train_model()
    second = train_model()
    assert first["accuracy"] == second["accuracy"]
    assert first["confusionMatrix"] == second["confusionMatrix"]
    assert first["trainingSamples"] == 24
    assert first["testingSamples"] == 6
    assert first["datasetSize"] == 30
    assert first["datasetSource"] == "Synthetic, manually labelled educational examples"
    assert 0 <= first["precision"] <= 1
    assert 0 <= first["recall"] <= 1
    assert 0 <= first["f1Score"] <= 1
    assert sum(first["featureImportance"].values()) > 0
    prediction = predict_risk({
        "https_enabled": True,
        "csp_enabled": True,
        "hsts_enabled": True,
        "x_frame_options_enabled": True,
        "x_content_type_options_enabled": True,
        "secure_cookie_enabled": True,
        "httponly_cookie_enabled": True,
        "samesite_cookie_enabled": True,
    })
    assert prediction["predictedRisk"] in {"Low Risk", "Medium Risk", "High Risk"}
    assert "not a confirmed vulnerability" in prediction["note"]


def test_prediction_rejects_unobserved_features():
    train_model()
    try:
        predict_risk({"https_enabled": True, "csp_enabled": None})
    except ValueError as exc:
        assert "were not observed" in str(exc)
        assert "x content type options enabled" in str(exc)
    else:
        raise AssertionError("Unavailable features must not be silently treated as absent.")


def test_model_status_uses_current_display_name_for_legacy_artifact_metadata(monkeypatch):
    monkeypatch.setattr(
        "app.routers.ml.load_model_artifact",
        lambda: {"training_metadata": {"modelName": "Legacy model display name"}},
    )

    status = _training_response(None)

    assert status["modelName"] == "SentinelRisk Classifier"
    assert status["algorithm"] == "DecisionTreeClassifier"


def test_training_api_persists_metrics_and_rejects_missing_observations(client, analyst_token):
    headers = {"Authorization": f"Bearer {analyst_token}"}
    trained = client.post("/api/ml/train", headers=headers)
    assert trained.status_code == 200
    status = trained.json()
    assert status["trained"] is True
    assert status["modelName"] == "SentinelRisk Classifier"
    assert status["algorithm"] == "DecisionTreeClassifier"
    assert status["datasetSize"] == 30
    assert status["trainingSamples"] == 24
    assert status["testingSamples"] == 6
    assert status["precision"] is not None
    assert status["recall"] is not None
    assert status["f1Score"] is not None
    assert len(status["confusionMatrix"]) == 3
    assert len(status["featureImportance"]) == 8

    unavailable = client.post(
        "/api/ml/predict",
        headers=headers,
        json={"httpsEnabled": True, "cspEnabled": False},
    )
    assert unavailable.status_code == 422
    assert "were not observed" in unavailable.json()["detail"]
