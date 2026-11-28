import os

os.environ.setdefault("JWT_SECRET", "test-secret-with-more-than-thirty-two-characters")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app.models import TestCase


@pytest.fixture
def test_db():
    test_engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestSession = sessionmaker(bind=test_engine, autoflush=False, expire_on_commit=False)
    Base.metadata.create_all(test_engine)
    with TestSession() as session:
        cases = [
            ("RBAC-ADMIN", "Admin role permissions"),
            ("RBAC-ANALYST", "Analyst role permissions"),
            ("RBAC-VIEWER", "Viewer role restrictions"),
            ("RBAC-ANON", "Unauthenticated access blocked"),
            ("CSP-001", "Content-Security-Policy"),
            ("HSTS-001", "Strict-Transport-Security"),
        ]
        session.add_all(
            [
                TestCase(
                    id=case_id,
                    name=name,
                    objective=f"Educational test for {name}.",
                    steps=["Run the test and inspect its recorded result."],
                    expected_result="The configured policy or scanner observation is recorded.",
                )
                for case_id, name in cases
            ]
        )
        session.commit()
        yield session
    Base.metadata.drop_all(test_engine)
    test_engine.dispose()


@pytest.fixture(autouse=True)
def isolate_ai_provider_environment(monkeypatch):
    for name in (
        "AI_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "AI_PROVIDER",
        "AI_MODEL",
        "AI_BASE_URL",
        "OPENAI_MODEL",
        "GEMINI_MODEL",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def client(test_db):
    def override_get_db():
        yield test_db

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def register_and_login(client: TestClient, email: str = "analyst@example.com") -> str:
    password = "correct-horse-battery-staple"
    response = client.post(
        "/api/auth/register",
        json={"name": "Test Analyst", "email": email, "password": password},
    )
    assert response.status_code == 201
    response = client.post("/api/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200
    return response.json()["token"]


@pytest.fixture
def analyst_token(client):
    return register_and_login(client)
