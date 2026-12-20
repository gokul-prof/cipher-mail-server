"""Authentication, CSRF protection, RBAC dependencies, and boundary violation monitoring."""
import hmac
from dataclasses import dataclass
from datetime import timedelta

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Department, Organization, Permission, Role, SecurityAlert, User, UserSession, role_permissions
from app.security.hashing import sha256_hex
from app.services.audit_service import append_audit
from app.utils.time import utcnow

SESSION_COOKIE_NAME = "cipher_session"
CSRF_COOKIE_NAME = "cipher_csrf"
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass
class AuthContext:
    user: User
    session: UserSession
    role: Role
    permissions: set[str]
    organization: Organization
    department: Department


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "127.0.0.1"


def user_agent(request: Request) -> str:
    return (request.headers.get("user-agent") or "")[:255]


def record_access_violation(
    db: Session,
    *,
    organization_id: int,
    user_id: int | None,
    ip: str,
    resource: str,
    reason: str,
) -> None:
    """Log unauthorized access attempt and raise a SecurityAlert on repeated probes."""
    append_audit(
        db,
        "access.denied",
        actor_user_id=user_id,
        organization_id=organization_id,
        ip_address=ip,
        details={"resource": resource, "reason": reason},
    )
    window_start = utcnow() - timedelta(minutes=15)
    from app.models import AuditLog

    recent_denials = db.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.organization_id == organization_id,
            AuditLog.actor_user_id == user_id,
            AuditLog.event_type == "access.denied",
            AuditLog.created_at >= window_start,
        )
    )
    if (recent_denials or 0) >= 3 or "cross-org" in reason or "cross-department" in reason:
        db.add(
            SecurityAlert(
                organization_id=organization_id,
                user_id=user_id,
                alert_type="unauthorized_access_attempt",
                severity="high",
                message=f"Restricted access attempt on {resource}: {reason} (recent count: {recent_denials})",
                status="open",
            )
        )
    db.commit()


def get_auth_context(request: Request, db: Session = Depends(get_db)) -> AuthContext:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")

    token_hash = sha256_hex(raw_token)
    session = db.execute(
        select(UserSession).where(UserSession.token_hash == token_hash)
    ).scalar_one_or_none()

    now = utcnow()
    if not session or session.revoked_at is not None or session.expires_at <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session invalid or expired")

    if request.method in MUTATING_METHODS:
        header_csrf = request.headers.get("X-CSRF-Token") or ""
        if not header_csrf or not hmac.compare_digest(header_csrf, session.csrf_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token validation failed")

    user = db.get(User, session.user_id)
    if not user or user.status not in ("approved", "active"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is not active")

    if user.locked_until and user.locked_until > now:
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Account temporarily locked")

    org = db.get(Organization, user.organization_id)
    dept = db.get(Department, user.department_id)
    role = db.get(Role, user.role_id)
    if not org or org.status != "active" or not dept or not role:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Organization or role inactive")

    perms = set(
        db.scalars(
            select(Permission.code)
            .join(role_permissions, Permission.id == role_permissions.c.permission_id)
            .where(role_permissions.c.role_id == role.id)
        ).all()
    )

    return AuthContext(
        user=user,
        session=session,
        role=role,
        permissions=perms,
        organization=org,
        department=dept,
    )


def require_permission(perm_code: str):
    def _checker(
        request: Request,
        ctx: AuthContext = Depends(get_auth_context),
        db: Session = Depends(get_db),
    ) -> AuthContext:
        if perm_code not in ctx.permissions:
            record_access_violation(
                db,
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                ip=client_ip(request),
                resource=request.url.path,
                reason=f"missing permission '{perm_code}'",
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return ctx

    return _checker


def require_any_permission(*perm_codes: str):
    def _checker(
        request: Request,
        ctx: AuthContext = Depends(get_auth_context),
        db: Session = Depends(get_db),
    ) -> AuthContext:
        if not any(code in ctx.permissions for code in perm_codes):
            record_access_violation(
                db,
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                ip=client_ip(request),
                resource=request.url.path,
                reason=f"missing any permission of {list(perm_codes)}",
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return ctx

    return _checker
