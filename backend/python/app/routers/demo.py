import os

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.demo_data import demo_counts, reset_demo_data, seed_demo_data
from app.models import User
from app.security import get_current_user


router = APIRouter(prefix="/api/demo", tags=["demo data"])


def _require_demo_enabled() -> None:
    if os.getenv("DEMO_DATA_ENABLED", "").strip().lower() != "true":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Demo data is disabled.")


def _require_demo_operator(user: User) -> None:
    demo_email = os.getenv("DEMO_ACCOUNT_EMAIL", "").strip().lower()
    if user.role != "admin" and user.email.lower() != demo_email:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only the configured demo account or an administrator can manage demo data.")


@router.get("/status")
def demo_status(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    _require_demo_enabled()
    demo_email = os.getenv("DEMO_ACCOUNT_EMAIL", "").strip().lower()
    return {
        "enabled": True,
        "canManage": user.role == "admin" or user.email.lower() == demo_email,
        **demo_counts(db),
    }


@router.post("/seed")
def seed_demo_records(user: User = Depends(get_current_user)) -> dict[str, object]:
    _require_demo_enabled()
    _require_demo_operator(user)
    return {"enabled": True, **seed_demo_data()}


@router.post("/reset")
def reset_demo_records(user: User = Depends(get_current_user)) -> dict[str, object]:
    _require_demo_enabled()
    _require_demo_operator(user)
    counts, preserved_targets = reset_demo_data()
    return {"enabled": True, "preservedTargetsWithRealActivity": preserved_targets, **counts}
