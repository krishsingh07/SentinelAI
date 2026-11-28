from io import BytesIO

import httpx
import pytest
from reportlab.pdfgen import canvas
from sqlalchemy import select

from app.models import AIMessage, AIConfiguration, MLPrediction, Scan, User, Vulnerability
from app.security import hash_password


def _finding_for_user(client, token: str, db, email: str = "analyst@example.com") -> Vulnerability:
    headers = {"Authorization": f"Bearer {token}"}
    target_response = client.post(
        "/api/targets",
        headers=headers,
        json={
            "name": "Assistant Lab",
            "url": "http://127.0.0.1:8080/",
            "environment": "development",
            "scopeDefinition": "Only the local test service.",
        },
    )
    assert target_response.status_code == 201
    target_id = target_response.json()["id"]
    user = db.scalar(select(User).where(User.email == email))
    assert user is not None
    scan = Scan(
        target_id=target_id,
        initiated_by=user.id,
        final_url="http://127.0.0.1:8080/",
        http_status=200,
        checks=[
            {
                "check_id": "CSP-001",
                "name": "Content-Security-Policy",
                "status": "FAIL",
                "severity": "high",
                "evidence": "The controlled lab response did not contain the CSP header.",
            }
        ],
    )
    db.add(scan)
    db.flush()
    finding = Vulnerability(
        target_id=target_id,
        scan_id=scan.id,
        test_case_id="CSP-001",
        name="Content-Security-Policy",
        category="Security Headers",
        severity="high",
        description="A Content-Security-Policy header was not observed.",
        evidence="Observed response did not include Content-Security-Policy.",
        remediation="Set a tested policy appropriate for the application.",
    )
    db.add(finding)
    db.commit()
    return finding


def _token_for(client, email: str) -> str:
    response = client.post(
        "/api/auth/register",
        json={
            "name": "Second Analyst",
            "email": email,
            "password": "correct-horse-battery-staple",
        },
    )
    assert response.status_code == 201
    login = client.post(
        "/api/auth/login",
        json={"email": email, "password": "correct-horse-battery-staple"},
    )
    assert login.status_code == 200
    return login.json()["token"]


def test_chat_retrieves_finding_and_knowledge_and_keeps_followup_context(
    client,
    analyst_token,
    test_db,
    monkeypatch,
):
    finding = _finding_for_user(client, analyst_token, test_db)
    headers = {"Authorization": f"Bearer {analyst_token}"}
    knowledge = client.post(
        "/api/ai/knowledge",
        headers=headers,
        json={
            "title": "CSP setup notes",
            "topic": "Security headers",
            "content": "Content-Security-Policy controls allowed browser resource sources and should be tested in report-only mode before enforcement.",
            "sourceName": "Local course notes",
            "sourceUrl": "https://example.com/security/csp",
        },
    )
    assert knowledge.status_code == 201
    calls = []

    async def fake_completion(_settings, messages):
        calls.append(messages)
        return "## Finding summary\nThe lab scan observed a missing response header.\n\n`Observed` does not mean exploited."

    monkeypatch.setattr("app.routers.ai._request_completion", fake_completion)
    response = client.post(
        "/api/ai/chat",
        headers=headers,
        json={"message": "Explain why this finding matters and how I can verify a fix.", "findingId": finding.id},
    )
    assert response.status_code == 200
    first = response.json()
    assert first["conversation"]["id"]
    assert first["contextSummary"][0] == "Finding Content-Security-Policy (high, open)"
    assert "Scan " in first["contextSummary"][1]
    assert "CSP setup notes" in first["knowledgeSources"]
    assert "Observed response did not include Content-Security-Policy." in calls[0][0]["content"]
    assert "Content-Security-Policy controls allowed browser" in calls[0][0]["content"]

    followup = client.post(
        "/api/ai/chat",
        headers=headers,
        json={"message": "Can you clarify the verification step?", "conversationId": first["conversation"]["id"]},
    )
    assert followup.status_code == 200
    assert followup.json()["contextSummary"] == first["contextSummary"]
    assert any(item["role"] == "user" and "Explain why" in item["content"] for item in calls[1])
    assert "Observed response did not include Content-Security-Policy." in calls[1][0]["content"]

    history = client.get(
        f"/api/ai/conversations/{first['conversation']['id']}/messages",
        headers=headers,
    )
    assert history.status_code == 200
    assert len(history.json()) == 4
    assert len(test_db.scalars(select(AIMessage)).all()) == 4


def test_conversation_is_private_and_can_be_cleared(client, analyst_token, monkeypatch):
    async def fake_completion(_settings, _messages):
        return "General defensive security guidance."

    monkeypatch.setattr("app.routers.ai._request_completion", fake_completion)
    headers = {"Authorization": f"Bearer {analyst_token}"}
    created = client.post("/api/ai/chat", headers=headers, json={"message": "Explain HTTPS simply."})
    conversation_id = created.json()["conversation"]["id"]
    other_token = _token_for(client, "other-analyst@example.com")

    forbidden_history = client.get(
        f"/api/ai/conversations/{conversation_id}/messages",
        headers={"Authorization": f"Bearer {other_token}"},
    )
    assert forbidden_history.status_code == 404

    deleted = client.delete(
        f"/api/ai/conversations/{conversation_id}",
        headers=headers,
    )
    assert deleted.status_code == 204
    assert client.get(
        f"/api/ai/conversations/{conversation_id}/messages",
        headers=headers,
    ).status_code == 404


def test_ai_failure_does_not_save_a_partial_conversation(client, analyst_token, monkeypatch):
    from fastapi import HTTPException

    async def unavailable(_settings, _messages):
        raise HTTPException(status_code=503, detail="Provider unavailable.")

    monkeypatch.setattr("app.routers.ai._request_completion", unavailable)
    headers = {"Authorization": f"Bearer {analyst_token}"}
    response = client.post("/api/ai/chat", headers=headers, json={"message": "Explain TLS."})
    assert response.status_code == 503
    assert client.get("/api/ai/conversations", headers=headers).json() == []


def test_provider_connection_uses_backend_key_and_returns_real_response_shape(client, analyst_token, monkeypatch):
    seen_requests = []
    real_async_client = httpx.AsyncClient

    async def provider_response(request):
        seen_requests.append(request)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "The provider connection is working."}}]},
        )

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(provider_response)
        return real_async_client(*args, **kwargs)

    monkeypatch.setenv("AI_API_KEY", "backend-only-test-secret")
    monkeypatch.setattr("app.routers.ai.httpx.AsyncClient", mock_async_client)
    response = client.post(
        "/api/ai/test",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"message": "Return a short connection test."},
    )

    assert response.status_code == 200
    assert response.json()["answer"] == "The provider connection is working."
    assert seen_requests[0].url.path == "/v1/chat/completions"
    assert seen_requests[0].headers["Authorization"] == "Bearer backend-only-test-secret"
    assert "backend-only-test-secret" not in response.text


def test_gemini_key_selects_gemini_compatible_endpoint_and_model(client, analyst_token, monkeypatch):
    seen_requests = []
    real_async_client = httpx.AsyncClient

    async def provider_response(request):
        seen_requests.append(request)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "Gemini provider test succeeded."}}]},
        )

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(provider_response)
        return real_async_client(*args, **kwargs)

    monkeypatch.setenv("GEMINI_API_KEY", "gemini-backend-test-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "unused-openai-test-secret")
    monkeypatch.setattr("app.routers.ai.httpx.AsyncClient", mock_async_client)

    config = client.get("/api/ai/config", headers={"Authorization": f"Bearer {analyst_token}"})
    assert config.status_code == 200
    assert config.json()["provider"] == "gemini"
    assert config.json()["model"] == "gemini-3.1-flash-lite"
    assert config.json()["baseUrl"] == "https://generativelanguage.googleapis.com/v1beta/openai"
    assert config.json()["apiKeyConfigured"] is True

    response = client.post(
        "/api/ai/test",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"message": "Return a short provider connection test."},
    )

    assert response.status_code == 200
    assert response.json()["provider"] == "gemini"
    assert response.json()["model"] == "gemini-3.1-flash-lite"
    assert response.json()["answer"] == "Gemini provider test succeeded."
    assert seen_requests[0].url.path == "/v1beta/openai/chat/completions"
    assert seen_requests[0].headers["Authorization"] == "Bearer gemini-backend-test-secret"
    assert seen_requests[0].headers["Authorization"] != "Bearer unused-openai-test-secret"
    assert "gemini-backend-test-secret" not in response.text


def test_provider_errors_are_mapped_to_actionable_responses(client, analyst_token, monkeypatch):
    real_async_client = httpx.AsyncClient

    async def rate_limited(_request):
        return httpx.Response(429, json={"error": {"message": "provider's private message"}})

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(rate_limited)
        return real_async_client(*args, **kwargs)

    monkeypatch.setenv("AI_API_KEY", "backend-only-test-secret")
    monkeypatch.setattr("app.routers.ai.httpx.AsyncClient", mock_async_client)
    response = client.post(
        "/api/ai/test",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"message": "Check provider status."},
    )

    assert response.status_code == 429
    assert "rate limit" in response.json()["detail"].lower()
    assert "private message" not in response.text


@pytest.mark.parametrize(
    ("provider_status", "expected_detail"),
    [
        (401, "ai provider rejected the api key"),
        (403, "denied access to the configured model"),
    ],
)
def test_provider_auth_errors_explain_key_or_model_access(
    client,
    analyst_token,
    monkeypatch,
    provider_status,
    expected_detail,
):
    real_async_client = httpx.AsyncClient

    async def rejected(_request):
        return httpx.Response(provider_status, json={"error": {"message": "provider private details"}})

    def mock_async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(rejected)
        return real_async_client(*args, **kwargs)

    monkeypatch.setenv("AI_API_KEY", "backend-only-test-secret")
    monkeypatch.setattr("app.routers.ai.httpx.AsyncClient", mock_async_client)
    response = client.post(
        "/api/ai/test",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"message": "Check provider access."},
    )

    assert response.status_code == 503
    assert expected_detail in response.json()["detail"].lower()
    assert "provider private details" not in response.text


def test_knowledge_upload_and_management(client, analyst_token, test_db):
    headers = {"Authorization": f"Bearer {analyst_token}"}
    pdf_buffer = BytesIO()
    pdf = canvas.Canvas(pdf_buffer)
    pdf.drawString(72, 720, "TLS protects data in transit using encryption.")
    pdf.save()

    uploaded = client.post(
        "/api/ai/knowledge/upload",
        headers=headers,
        data={"topic": "TLS"},
        files={"file": ("tls-guide.pdf", pdf_buffer.getvalue(), "application/pdf")},
    )
    assert uploaded.status_code == 201
    document = uploaded.json()
    assert document["uploadedFilename"] == "tls-guide.pdf"
    assert "TLS protects data in transit" in document["content"]

    search = client.get("/api/ai/knowledge?q=TLS", headers=headers)
    assert search.status_code == 200
    assert any(entry["id"] == document["id"] for entry in search.json())

    updated = client.put(
        f"/api/ai/knowledge/{document['id']}",
        headers=headers,
        json={"title": "Updated TLS guide"},
    )
    assert updated.status_code == 200
    assert updated.json()["title"] == "Updated TLS guide"
    deleted = client.delete(f"/api/ai/knowledge/{document['id']}", headers=headers)
    assert deleted.status_code == 204

    rejected = client.post(
        "/api/ai/knowledge/upload",
        headers=headers,
        data={"topic": "Unsupported"},
        files={"file": ("unknown.exe", b"no executable content", "application/octet-stream")},
    )
    assert rejected.status_code == 415


def test_ai_configuration_is_admin_editable_and_never_returns_a_key(client, analyst_token, test_db, monkeypatch):
    monkeypatch.delenv("AI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    admin = User(
        name="Configuration Admin",
        email="config-admin@example.com",
        password_hash=hash_password("correct-horse-battery-staple"),
        role="admin",
        organization="Test",
    )
    test_db.add(admin)
    test_db.commit()
    login = client.post(
        "/api/auth/login",
        json={"email": admin.email, "password": "correct-horse-battery-staple"},
    )
    admin_headers = {"Authorization": f"Bearer {login.json()['token']}"}

    forbidden = client.patch(
        "/api/ai/config",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"model": "gpt-4.1", "baseUrl": "https://api.openai.com/v1"},
    )
    assert forbidden.status_code == 403

    updated = client.patch(
        "/api/ai/config",
        headers=admin_headers,
        json={"model": "gpt-4.1", "baseUrl": "https://api.openai.com/v1"},
    )
    assert updated.status_code == 200
    assert updated.json()["model"] == "gpt-4.1"
    assert updated.json()["apiKeyConfigured"] is False
    assert "test-key-not-sent-to-frontend" not in updated.text


def test_ml_prediction_is_persisted_for_ai_context(client, analyst_token, test_db, monkeypatch):
    from app.routers import ml

    monkeypatch.setattr(
        ml,
        "predict_risk",
        lambda _features: {
            "predictedRisk": "Medium Risk",
            "note": "Advisory educational prediction only.",
        },
    )
    headers = {"Authorization": f"Bearer {analyst_token}"}
    response = client.post(
        "/api/ml/predict",
        headers=headers,
        json={
            "httpsEnabled": True,
            "cspEnabled": False,
            "hstsEnabled": False,
            "xFrameOptionsEnabled": True,
            "xContentTypeOptionsEnabled": True,
            "secureCookieEnabled": True,
            "httponlyCookieEnabled": True,
            "samesiteCookieEnabled": True,
        },
    )
    assert response.status_code == 200
    prediction = response.json()
    assert prediction["predictedRisk"] == "Medium Risk"
    stored = test_db.get(MLPrediction, prediction["predictionId"])
    assert stored is not None
    assert stored.features["csp_enabled"] is False

    async def fake_completion(_settings, messages):
        assert prediction["predictionId"] in messages[0]["content"]
        return "The recorded model output is Medium Risk, which remains advisory."

    test_db.add(AIConfiguration(id="default", provider="openai_compatible", model="gpt-4.1", base_url="https://api.openai.com/v1"))
    test_db.commit()

    monkeypatch.setenv("AI_API_KEY", "test-key-not-sent-to-frontend")
    monkeypatch.setattr("app.routers.ai._request_completion", fake_completion)
    chat = client.post(
        "/api/ai/chat",
        headers=headers,
        json={
            "message": "Explain this ML prediction.",
            "mlPredictionId": prediction["predictionId"],
        },
    )
    assert chat.status_code == 200
    assert "ML prediction Medium Risk (advisory)" in chat.json()["contextSummary"]
