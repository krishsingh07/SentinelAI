from datetime import datetime, timezone
import ipaddress
import os

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import RevokedToken, User
from app.schemas import AdminUserCreate, AuthResponse, MessageResponse, UserCreate, UserEnvelope, UserLogin, UserRead
from app.security import create_access_token, decode_access_token, get_current_user, hash_password, require_roles, verify_password


router = APIRouter(prefix="/api/auth", tags=["authentication"])


@router.post("/demo-session", response_model=AuthResponse)
def create_demo_session(request: Request, db: Session = Depends(get_db)) -> AuthResponse:
    if (
        os.getenv("DEMO_ACCOUNT_ENABLED", "").strip().lower() != "true"
        or os.getenv("DEMO_AUTO_LOGIN_ENABLED", "").strip().lower() != "true"
    ):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Automatic demo sessions are disabled.")

    client_host = request.client.host if request.client else ""
    try:
        is_loopback = ipaddress.ip_address(client_host).is_loopback
    except ValueError:
        is_loopback = False
    if not is_loopback:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Demo sessions are available only from localhost.")

    email = os.getenv("DEMO_ACCOUNT_EMAIL", "").strip().lower()
    user = db.scalar(select(User).where(func.lower(User.email) == email)) if email else None
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="The configured demo account is unavailable.")

    user.last_login = datetime.now(timezone.utc)
    token, _, _ = create_access_token(user)
    db.commit()
    return AuthResponse(token=token, user=UserRead.model_validate(user))


@router.post("/register", response_model=MessageResponse, status_code=status.HTTP_201_CREATED)
def register(payload: UserCreate, db: Session = Depends(get_db)) -> MessageResponse:
    email = str(payload.email).strip().lower()
    existing = db.scalar(select(User.id).where(func.lower(User.email) == email))
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists.")

    user = User(
        name=payload.name.strip(),
        email=email,
        password_hash=hash_password(payload.password),
        role="security_analyst",
        organization=payload.organization.strip() or "Security Audit Team",
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists.") from exc
    return MessageResponse(message="Account created. Sign in to continue.")


@router.get("/users", response_model=list[UserRead])
def list_users(
    _: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> list[User]:
    return list(db.scalars(select(User).order_by(User.created_at)))


@router.post("/users", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: AdminUserCreate,
    _: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> User:
    email = str(payload.email).strip().lower()
    if db.scalar(select(User.id).where(func.lower(User.email) == email)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists.")
    user = User(
        name=payload.name.strip(),
        email=email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        organization=payload.organization.strip() or "Security Audit Team",
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists.") from exc
    db.refresh(user)
    return UserRead.model_validate(user)


@router.post("/login", response_model=AuthResponse)
def login(payload: UserLogin, db: Session = Depends(get_db)) -> AuthResponse:
    email = str(payload.email).strip().lower()
    user = db.scalar(select(User).where(func.lower(User.email) == email))
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    user.last_login = datetime.now(timezone.utc)
    token, _, _ = create_access_token(user)
    db.commit()
    return AuthResponse(token=token, user=UserRead.model_validate(user))


@router.get("/me", response_model=UserEnvelope)
def get_me(user: User = Depends(get_current_user)) -> UserEnvelope:
    return UserEnvelope(user=UserRead.model_validate(user))


@router.post("/logout", response_model=MessageResponse)
def logout(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    authorization = request.headers.get("authorization", "")
    token = authorization.removeprefix("Bearer ").strip()
    claims = decode_access_token(token)
    token_id = str(claims["jti"])
    expires_at = datetime.fromtimestamp(float(claims["exp"]), timezone.utc)
    if db.get(RevokedToken, token_id) is None:
        db.add(RevokedToken(token_id=token_id, user_id=user.id, expires_at=expires_at))
        db.commit()
    return MessageResponse(message="Session ended.")
