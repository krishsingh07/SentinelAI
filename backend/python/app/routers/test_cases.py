from http.client import HTTPException as HTTPProtocolError
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import RevokedToken, Scan, Target, TestCase, TestResult, User, Vulnerability
from app.scanner.passive import run_passive_scan
from app.schemas import TestCaseRead, TestExecute, TestResultRead
from app.security import get_current_user, has_role


router = APIRouter(prefix="/api/test-cases", tags=["test cases"])

_ROLE_POLICIES = {
    "RBAC-ADMIN": {"allowed": ("admin",), "description": "Administrative actions are restricted to administrators."},
    "RBAC-ANALYST": {"allowed": ("admin", "security_analyst"), "description": "Analysis and assessment actions allow analysts and administrators."},
    "RBAC-VIEWER": {"allowed": ("viewer",), "description": "Viewer-only actions allow viewers."},
    "RBAC-ANON": {"allowed": set(), "description": "All protected API actions require an authenticated account."},
}

_optional_bearer = HTTPBearer(auto_error=False)
_PASSIVE_RESULT_STATUS = {
    "PASS": "passed",
    "FAIL": "failed",
    "WARNING": "failed",
    "NOT_APPLICABLE": "needs_review",
}


def _passive_result_status(check_status: str) -> str:
    return _PASSIVE_RESULT_STATUS.get(check_status, "needs_review")


def _simulated_check(db: Session, target: Target, case_id: str) -> dict[str, Any] | None:
    sample_scans = db.scalars(
        select(Scan)
        .where(Scan.target_id == target.id, Scan.is_demo.is_(True))
        .order_by(Scan.started_at.desc())
    )
    for sample_scan in sample_scans:
        check = next((item for item in sample_scan.checks if item.get("check_id") == case_id), None)
        if check is not None:
            return check
    return None


@router.get("", response_model=list[TestCaseRead])
def list_test_cases(
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[TestCase]:
    return list(db.scalars(select(TestCase).where(TestCase.active.is_(True)).order_by(TestCase.id)))


def _optional_user(
    credentials: HTTPAuthorizationCredentials | None,
    db: Session,
) -> User | None:
    if credentials is None:
        return None
    from app.security import decode_access_token
    claims = decode_access_token(credentials.credentials)
    if db.scalar(select(RevokedToken.token_id).where(RevokedToken.token_id == str(claims["jti"]))):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Access token has been revoked.")
    user = db.get(User, str(claims["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account is unavailable.")
    return user


@router.post("/{case_id}/execute", response_model=TestResultRead, status_code=status.HTTP_201_CREATED)
def execute_test_case(
    case_id: str,
    payload: TestExecute,
    credentials: HTTPAuthorizationCredentials | None = Depends(_optional_bearer),
    db: Session = Depends(get_db),
) -> TestResult:
    test_case = db.get(TestCase, case_id)
    if test_case is None or not test_case.active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Test case not found.")

    user = _optional_user(credentials, db)
    if user is None and case_id != "RBAC-ANON":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    target: Target | None = None
    finding_id: str | None = None
    if case_id in _ROLE_POLICIES:
        if case_id == "RBAC-ANON":
            actual = credentials is None
            result_status = "passed" if actual else "failed"
            actual_result = "Unauthenticated request was blocked by the required bearer-token policy." if actual else "Authenticated requests do not represent an anonymous access test."
            evidence = f"Bearer credentials present: {credentials is not None}; expected unauthenticated execution."
        else:
            allowed = set(_ROLE_POLICIES[case_id]["allowed"])
            expected_roles = allowed
            known_roles = {"admin", "security_analyst", "viewer"}
            actual_roles = {
                role
                for role in known_roles
                if has_role(role, *allowed)
            }
            result_status = "passed" if actual_roles == expected_roles else "failed"
            actual_result = f"Role policy allows {', '.join(sorted(actual_roles)) or 'no roles'}."
            evidence = f"Expected allowed roles: {', '.join(sorted(expected_roles)) or 'none'}; observed policy roles: {', '.join(sorted(actual_roles)) or 'none'}."
    else:
        assert user is not None
        if not payload.target_id:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="targetId is required for scanner test cases.")
        target = db.get(Target, payload.target_id)
        if target is None or (user.role != "admin" and target.owner_id != user.id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
        if getattr(target, "is_archived", False):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Archived targets cannot be tested. Restore the target to active status before running test cases.",
            )
        if not target.is_demo and user.role not in {"admin", "security_analyst"}:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Scanner test executions require analyst permissions.")
        if target.is_demo:
            check = _simulated_check(db, target, case_id)
            if check is None:
                result_status = "needs_review"
                actual_result = "No simulated observation is available for this test case."
                evidence = "SIMULATED DEMO DATA: no matching fixture was available; no network request was made."
            else:
                result_status = _passive_result_status(str(check.get("status", "")))
                actual_result = (
                    f"{check.get('name', test_case.name)}: {check.get('status', 'UNKNOWN')}. "
                    f"{check.get('description', '')}"
                )
                check_evidence = str(check.get("evidence", "No fixture evidence was recorded."))
                evidence = (
                    check_evidence
                    if check_evidence.startswith("SIMULATED DEMO DATA:")
                    else f"SIMULATED DEMO DATA: {check_evidence}"
                )
            finding = db.scalar(
                select(Vulnerability)
                .where(
                    Vulnerability.target_id == target.id,
                    Vulnerability.test_case_id == case_id,
                    Vulnerability.is_demo.is_(True),
                )
                .order_by(Vulnerability.detected_at.desc())
            )
            finding_id = finding.id if finding else None
        elif target.authorization_status != "authorized" or not target.authorization_reference:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Retesting requires current target authorization and an approved scope.",
            )
        else:
            try:
                checks, _, _, _ = run_passive_scan(target.url)
            except (ValueError, OSError, TimeoutError, HTTPProtocolError) as exc:
                result_status = "error"
                actual_result = f"Passive check could not execute: {exc}"
                evidence = "No response evidence was collected."
            else:
                check = next((item for item in checks if item.check_id == case_id), None)
                if check is None:
                    result_status = "needs_review"
                    actual_result = "No corresponding passive scanner observation was produced."
                    evidence = "No evidence was available for this test case."
                else:
                    result_status = _passive_result_status(check.status)
                    actual_result = f"{check.name}: {check.status}. {check.description}"
                    evidence = check.evidence
                finding = db.scalar(
                    select(Vulnerability)
                    .where(
                        Vulnerability.target_id == target.id,
                        Vulnerability.test_case_id == case_id,
                        Vulnerability.is_demo.is_(False),
                        Vulnerability.status.in_(("open", "needs_review")),
                    )
                    .order_by(Vulnerability.detected_at.desc())
                )
                finding_id = finding.id if finding else None

    test_result = TestResult(
        test_case_id=test_case.id,
        target_id=target.id if target else None,
        vulnerability_id=finding_id,
        executed_by=user.id if user else None,
        status=result_status,
        actual_result=actual_result,
        evidence=evidence,
        is_demo=bool(target and target.is_demo),
    )
    db.add(test_result)
    db.commit()
    db.refresh(test_result)
    return test_result


@router.get("/{case_id}/history", response_model=list[TestResultRead])
def get_test_history(
    case_id: str,
    target_id: str | None = None,
    include_demo: bool = True,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[TestResult]:
    if db.get(TestCase, case_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Test case not found.")
    statement = select(TestResult).where(TestResult.test_case_id == case_id).order_by(TestResult.executed_at.desc())
    if not include_demo:
        statement = statement.where(TestResult.is_demo.is_(False))
    if target_id:
        target = db.get(Target, target_id)
        if target is None or (user.role != "admin" and target.owner_id != user.id):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
        if getattr(target, "is_archived", False):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Archived targets cannot be tested. Restore the target to active status before running test cases.",
            )
        statement = statement.where(TestResult.target_id == target_id)
    elif user.role != "admin":
        visible_target_ids = select(Target.id).where(Target.owner_id == user.id)
        statement = statement.where(
            (TestResult.target_id.in_(visible_target_ids)) | (TestResult.target_id.is_(None))
        )
    return list(db.scalars(statement))
