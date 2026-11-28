from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Target, User
from app.schemas import MessageResponse, TargetAuthorization, TargetCreate, TargetRead, TargetUpdate
from app.security import get_current_user, require_roles


router = APIRouter(prefix="/api/targets", tags=["targets"])


def _visible_target(db: Session, target_id: str, user: User) -> Target:
    target = db.get(Target, target_id)
    if target is None or (user.role != "admin" and target.owner_id != user.id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    return target


@router.get("", response_model=list[TargetRead])
def list_targets(
    include_demo: bool = Query(default=True),
    archived: bool = Query(default=False),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Target]:
    statement = select(Target).order_by(Target.created_at.desc())
    if user.role != "admin":
        statement = statement.where(Target.owner_id == user.id)
    if not include_demo:
        statement = statement.where(Target.is_demo.is_(False))
    if archived:
        statement = statement.where(Target.is_archived.is_(True))
    else:
        statement = statement.where(Target.is_archived.is_(False))
    return list(db.scalars(statement))


@router.get("/archived", response_model=list[TargetRead])
def list_archived_targets(
    include_demo: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Target]:
    return list_targets(include_demo=include_demo, archived=True, user=user, db=db)


@router.post("", response_model=TargetRead, status_code=status.HTTP_201_CREATED)
def create_target(
    payload: TargetCreate,
    user: User = Depends(require_roles("admin", "security_analyst")),
    db: Session = Depends(get_db),
) -> Target:
    target = Target(
        owner_id=user.id,
        name=payload.name,
        url=str(payload.url),
        environment=payload.environment,
        description=payload.description.strip(),
        scope_definition=payload.scope_definition,
        tags=[tag.strip() for tag in payload.tags if tag.strip()],
        authorization_status="pending",
        risk_score=100,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return target


@router.get("/{target_id}", response_model=TargetRead)
def get_target(
    target_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Target:
    return _visible_target(db, target_id, user)


@router.put("/{target_id}", response_model=TargetRead)
def update_target(
    target_id: str,
    payload: TargetUpdate,
    user: User = Depends(require_roles("admin", "security_analyst")),
    db: Session = Depends(get_db),
) -> Target:
    target = _visible_target(db, target_id, user)
    updates = payload.model_dump(exclude_unset=True, exclude_none=True)
    if "url" in updates and updates["url"] is not None:
        updates["url"] = str(updates["url"])
    authorization_scope_changed = any(
        field in updates and updates[field] is not None and updates[field] != getattr(target, field)
        for field in ("url", "scope_definition")
    )
    if "name" in updates and updates["name"] is not None:
        updates["name"] = updates["name"].strip()
    if "description" in updates and updates["description"] is not None:
        updates["description"] = updates["description"].strip()
    if "scope_definition" in updates and updates["scope_definition"] is not None:
        updates["scope_definition"] = updates["scope_definition"].strip()
    if "tags" in updates and updates["tags"] is not None:
        updates["tags"] = [tag.strip() for tag in updates["tags"] if tag.strip()]
    for field, value in updates.items():
        setattr(target, field, value)
    if authorization_scope_changed:
        target.authorization_status = "pending"
        target.authorization_reference = None
        target.authorized_by = None
        target.authorization_date = None
    target.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(target)
    return target


@router.post("/{target_id}/authorize", response_model=TargetRead)
def authorize_target(
    target_id: str,
    payload: TargetAuthorization,
    user: User = Depends(require_roles("admin", "security_analyst")),
    db: Session = Depends(get_db),
) -> Target:
    target = _visible_target(db, target_id, user)
    target.scope_definition = payload.scope_definition
    target.authorization_reference = payload.authorization_reference
    target.authorization_status = "authorized"
    target.authorized_by = user.id
    target.authorization_date = datetime.now(timezone.utc)
    target.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(target)
    return target


@router.post("/{target_id}/revoke", response_model=MessageResponse)
def revoke_target(
    target_id: str,
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> MessageResponse:
    target = _visible_target(db, target_id, user)
    target.authorization_status = "unauthorized"
    target.updated_at = datetime.now(timezone.utc)
    db.commit()
    return MessageResponse(message="Target authorization revoked.")


@router.post("/{target_id}/archive", response_model=TargetRead)
def archive_target(
    target_id: str,
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> Target:
    target = _visible_target(db, target_id, user)
    if not target.is_archived:
        target.previous_authorization_status = target.authorization_status
        target.is_archived = True
        target.archived_at = datetime.now(timezone.utc)
        target.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(target)
    return target


@router.post("/{target_id}/restore", response_model=TargetRead)
def restore_target(
    target_id: str,
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> Target:
    target = _visible_target(db, target_id, user)
    if target.is_archived:
        target.is_archived = False
        target.archived_at = None
        # Restore previous authorization status only if valid; otherwise require re-approval
        was_authorized = target.previous_authorization_status == "authorized"
        has_valid_ref = bool(target.authorization_reference and target.authorization_reference.strip())
        has_authorizer = bool(target.authorized_by)
        if was_authorized and has_valid_ref and has_authorizer:
            target.authorization_status = "authorized"
        else:
            target.authorization_status = "pending"
            target.authorization_reference = None
            target.authorized_by = None
            target.authorization_date = None
        target.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(target)
    return target


@router.delete("/{target_id}", response_model=MessageResponse)
def delete_target(
    target_id: str,
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> MessageResponse:
    target = _visible_target(db, target_id, user)
    if not target.is_archived:
        target.previous_authorization_status = target.authorization_status
        target.is_archived = True
        target.archived_at = datetime.now(timezone.utc)
        target.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(target)
    return MessageResponse(message="Target archived successfully.")
