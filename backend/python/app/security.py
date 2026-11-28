from datetime import datetime, timedelta, timezone
import os
import uuid

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import RevokedToken, User


_password_hasher = PasswordHasher()
_bearer = HTTPBearer(auto_error=False)
_jwt_algorithm = "HS256"


def get_jwt_secret() -> str:
    secret = os.getenv("JWT_SECRET", "")
    if len(secret) < 32 or secret.startswith("replace_with_"):
        raise RuntimeError("JWT_SECRET must be set to at least 32 characters.")
    return secret


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (InvalidHashError, VerifyMismatchError):
        return False


def create_access_token(user: User) -> tuple[str, str, datetime]:
    token_id = str(uuid.uuid4())
    expires_at = datetime.now(timezone.utc) + timedelta(hours=12)
    token = jwt.encode(
        {
            "sub": user.id,
            "role": user.role,
            "jti": token_id,
            "iat": datetime.now(timezone.utc),
            "exp": expires_at,
        },
        get_jwt_secret(),
        algorithm=_jwt_algorithm,
    )
    return token, token_id, expires_at


def decode_access_token(token: str) -> dict[str, object]:
    try:
        claims = jwt.decode(token, get_jwt_secret(), algorithms=[_jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if not isinstance(claims.get("sub"), str) or not isinstance(claims.get("jti"), str):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token claims.")
    return claims


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    claims = decode_access_token(credentials.credentials)
    token_id = str(claims["jti"])
    if db.scalar(select(RevokedToken.token_id).where(RevokedToken.token_id == token_id)):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Access token has been revoked.")

    user = db.get(User, str(claims["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account is unavailable.")
    return user


def has_role(user_role: str, *allowed_roles: str) -> bool:
    return user_role in allowed_roles


def require_roles(*roles: str):
    def role_dependency(user: User = Depends(get_current_user)) -> User:
        if not has_role(user.role, *roles):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions.")
        return user

    return role_dependency
