from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Target, User, Vulnerability
from app.schemas import FindingRead, FindingUpdate
from app.security import get_current_user, require_roles


router = APIRouter(prefix="/api/findings", tags=["findings"])


@router.get("", response_model=list[FindingRead])
def list_findings(
    include_demo: bool = Query(default=True),
    severity: str | None = Query(default=None),
    category: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Vulnerability]:
    statement = select(Vulnerability).join(Target).order_by(Vulnerability.detected_at.desc())
    if user.role != "admin":
        statement = statement.where(Target.owner_id == user.id)
    if not include_demo:
        statement = statement.where(Vulnerability.is_demo.is_(False))
    if severity:
        statement = statement.where(Vulnerability.severity == severity)
    if category:
        statement = statement.where(Vulnerability.category == category)
    if finding_status:
        statement = statement.where(Vulnerability.status == finding_status)
    return list(db.scalars(statement))


@router.get("/{finding_id}", response_model=FindingRead)
def get_finding(
    finding_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Vulnerability:
    finding = db.get(Vulnerability, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    target = db.get(Target, finding.target_id)
    if target is None or (user.role != "admin" and target.owner_id != user.id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    return finding


@router.patch("/{finding_id}", response_model=FindingRead)
def update_finding(
    finding_id: str,
    payload: FindingUpdate,
    user: User = Depends(require_roles("admin", "security_analyst")),
    db: Session = Depends(get_db),
) -> Vulnerability:
    finding = db.get(Vulnerability, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    target = db.get(Target, finding.target_id)
    if target is None or (user.role != "admin" and target.owner_id != user.id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    finding.status = payload.status
    db.commit()
    db.refresh(finding)
    return finding
