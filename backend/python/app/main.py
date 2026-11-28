from contextlib import asynccontextmanager
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import Body, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError

from app.database import SessionLocal, engine, run_db_migrations
from app.demo_data import seed_demo_data
from app.ml.sentinel_model import load_sentinel_model, predict_risk_from_headers
from app.models import User
from app.routers import ai, analytics, auth, demo, findings, knowledge, ml, reports, scans, targets, test_cases
from app.security import get_jwt_secret, hash_password


load_dotenv(Path(__file__).resolve().parents[3] / ".env", override=False)


def bootstrap_admin() -> None:
    email = os.getenv("DEFAULT_ADMIN_EMAIL", "").strip().lower()
    password = os.getenv("DEFAULT_ADMIN_PASSWORD", "")
    if not email and not password:
        return
    if not email or len(password) < 12:
        raise RuntimeError("Set both DEFAULT_ADMIN_EMAIL and a DEFAULT_ADMIN_PASSWORD of at least 12 characters.")

    with SessionLocal() as db:
        existing = db.scalar(select(User).where(User.email == email))
        if existing:
            existing.password_hash = hash_password(password)
            existing.role = "admin"
            existing.is_active = True
            db.commit()
            return
        db.add(
            User(
                name="SentinelAI Administrator",
                email=email,
                password_hash=hash_password(password),
                role="admin",
                organization="Security Audit Team",
            )
        )
        db.commit()


def bootstrap_demo_user() -> None:
    if os.getenv("DEMO_ACCOUNT_ENABLED", "").strip().lower() != "true":
        return

    email = os.getenv("DEMO_ACCOUNT_EMAIL", "").strip().lower()
    password = os.getenv("DEMO_ACCOUNT_PASSWORD", "")
    if not email or not password:
        raise RuntimeError(
            "Set both DEMO_ACCOUNT_EMAIL and DEMO_ACCOUNT_PASSWORD when DEMO_ACCOUNT_ENABLED=true."
        )

    with SessionLocal() as db:
        existing = db.scalar(select(User.id).where(func.lower(User.email) == email))
        if existing:
            return
        db.add(
            User(
                name="SentinelAI Demo Analyst",
                email=email,
                password_hash=hash_password(password),
                role="security_analyst",
                organization="SentinelAI Demo",
            )
        )
        db.commit()


@asynccontextmanager
async def lifespan(_: FastAPI):
    run_db_migrations()
    get_jwt_secret()
    bootstrap_admin()
    bootstrap_demo_user()
    if os.getenv("DEMO_DATA_ENABLED", "").strip().lower() == "true":
        seed_demo_data()
    load_sentinel_model()
    yield


app = FastAPI(
    title="SentinelAI Security Assessment API",
    description="FastAPI service with persistent SQLite/PostgreSQL-compatible models, authentication, and scoped target management.",
    version="0.2.0",
    lifespan=lifespan,
)

allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGIN",
        "http://localhost:5173,http://localhost:5174,http://127.0.0.1:5173,http://127.0.0.1:5174",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(auth.router)
app.include_router(demo.router)
app.include_router(targets.router)
app.include_router(scans.router)
app.include_router(findings.router)
app.include_router(test_cases.router)
app.include_router(analytics.router)
app.include_router(ai.router)
app.include_router(knowledge.router)
app.include_router(ml.router)
app.include_router(reports.router)


@app.post("/api/predict-risk")
def predict_risk_endpoint(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
    """
    ML Advisory Risk Prediction endpoint using the pre-trained Scikit-learn Decision Tree model (sentinelai_model.pkl).
    Converts 17 HTTP response header features to 1 (if present and not 'Missing') or 0 (if missing).
    Returns advisory_risk_level ('Low Risk', 'Medium Risk', 'High Risk') along with class probabilities.
    """
    raw_headers = payload.get("headers", payload)
    if not isinstance(raw_headers, dict):
        raise HTTPException(
            status_code=422,
            detail="Invalid request payload. Expected a dictionary of HTTP response headers or {'headers': {...}}.",
        )
    return predict_risk_from_headers(raw_headers)


@app.get("/api/health")
def health_check() -> dict[str, str]:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Database unavailable.") from exc
    return {"status": "healthy", "service": "SentinelAI FastAPI", "database": "connected"}


@app.get("/")
def root() -> dict[str, str]:
    return {"service": "SentinelAI Security Assessment API", "docs": "/docs"}
