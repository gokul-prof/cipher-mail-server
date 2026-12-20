"""Administrator dashboard, user approval, RBAC management, alerts, and audit log endpoints."""
import secrets

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AuditLog,
    Department,
    Email,
    HoneypotEvent,
    LoginAttempt,
    Organization,
    Role,
    SecurityAlert,
    User,
    VaultAccessLog,
)
from app.schemas.admin import AdminUserUpdateRequest, AlertResolveRequest, OrgCreateRequest
from app.security.dependencies import (
    AuthContext,
    client_ip,
    record_access_violation,
    require_any_permission,
    require_permission,
)
from app.security.passwords import hash_secret
from app.services.audit_service import append_audit, verify_chain
from app.services.seed_service import DEFAULT_DEPARTMENTS
from app.utils.time import utcnow

router = APIRouter(prefix="/api/admin", tags=["admin"])

_ROLE_RANK = {"employee": 1, "dept_admin": 2, "org_admin": 3, "super_admin": 4}


def _resolve_target_org_id(
    db: Session, ctx: AuthContext, requested_org_id: int | None, request: Request
) -> int:
    if requested_org_id is None or requested_org_id == ctx.organization.id:
        return ctx.organization.id
    if "org.manage" not in ctx.permissions:
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=client_ip(request),
            resource=request.url.path,
            reason=f"cross-org admin query org {requested_org_id}",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-organization admin access denied")
    org = db.get(Organization, requested_org_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    return org.id


def _dept_scope_user_ids(db: Session, ctx: AuthContext) -> set[int] | None:
    """Department Admins only see activity of users in their own department. Others: None (no extra filter)."""
    if ctx.role.name != "dept_admin":
        return None
    return set(db.scalars(select(User.id).where(User.department_id == ctx.department.id)).all())


def _enforce_target_user_scope(db: Session, ctx: AuthContext, target: User, request: Request) -> None:
    if target.organization_id != ctx.organization.id and "org.manage" not in ctx.permissions:
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=client_ip(request),
            resource=request.url.path,
            reason=f"cross-org user management target {target.id}",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-organization access denied")

    target_role = db.get(Role, target.role_id)
    if (
        target.id != ctx.user.id
        and ctx.role.name != "super_admin"
        and target_role is not None
        and _ROLE_RANK[target_role.name] >= _ROLE_RANK[ctx.role.name]
    ):
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=client_ip(request),
            resource=request.url.path,
            reason=f"privilege-escalation attempt: cannot manage {target_role.name} (target {target.id})",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot manage an account with an equal or higher role",
        )

    if ctx.role.name == "dept_admin" and target.department_id != ctx.department.id:
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=client_ip(request),
            resource=request.url.path,
            reason=f"cross-department user management target {target.id}",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Department Admin can only manage employees in their own department",
        )


@router.get("/metrics")
def admin_metrics(
    request: Request,
    organization_id: int | None = Query(default=None),
    ctx: AuthContext = Depends(require_any_permission("user.approve", "alert.view", "audit.view")),
    db: Session = Depends(get_db),
):
    org_id = _resolve_target_org_id(db, ctx, organization_id, request)
    org = db.get(Organization, org_id)

    user_filter = [User.organization_id == org_id]
    if ctx.role.name == "dept_admin":
        user_filter.append(User.department_id == ctx.department.id)

    total_employees = db.scalar(select(func.count()).select_from(User).where(*user_filter)) or 0
    pending_registrations = (
        db.scalar(select(func.count()).select_from(User).where(*user_filter, User.status == "pending")) or 0
    )
    approved_accounts = (
        db.scalar(
            select(func.count()).select_from(User).where(*user_filter, User.status.in_(("approved", "active")))
        )
        or 0
    )
    active_accounts = (
        db.scalar(select(func.count()).select_from(User).where(*user_filter, User.status == "active")) or 0
    )

    total_emails = (
        db.scalar(
            select(func.count()).select_from(Email).where(Email.organization_id == org_id, Email.status == "sent")
        )
        or 0
    )
    critical_emails = (
        db.scalar(
            select(func.count())
            .select_from(Email)
            .where(Email.organization_id == org_id, Email.status == "sent", Email.priority == "critical")
        )
        or 0
    )
    suspicious_logins = (
        db.scalar(
            select(func.count())
            .select_from(LoginAttempt)
            .where(LoginAttempt.organization_id == org_id, LoginAttempt.success.is_(False))
        )
        or 0
    )
    honeypot_alerts = (
        db.scalar(
            select(func.count()).select_from(HoneypotEvent).where(HoneypotEvent.organization_id == org_id)
        )
        or 0
    )
    open_alerts = (
        db.scalar(
            select(func.count())
            .select_from(SecurityAlert)
            .where(SecurityAlert.organization_id == org_id, SecurityAlert.status == "open")
        )
        or 0
    )

    intact, bad_id = verify_chain(db)

    return {
        "organization": {"id": org.id, "name": org.name, "code": org.code},
        "total_employees": total_employees,
        "pending_registrations": pending_registrations,
        "approved_accounts": approved_accounts,
        "active_accounts": active_accounts,
        "total_emails": total_emails,
        "critical_emails": critical_emails,
        "suspicious_login_attempts": suspicious_logins,
        "honeypot_alerts": honeypot_alerts,
        "open_alerts": open_alerts,
        "vault_status": "EMERGENCY LOCKED" if org.vault_locked else "ACTIVE",
        "vault_locked": org.vault_locked,
        "audit_integrity": "Integrity Verified" if intact else f"Integrity Failed (record {bad_id})",
    }


@router.get("/users")
def list_users(
    request: Request,
    organization_id: int | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    ctx: AuthContext = Depends(require_any_permission("user.approve", "user.manage")),
    db: Session = Depends(get_db),
):
    org_id = _resolve_target_org_id(db, ctx, organization_id, request)
    stmt = select(User).where(User.organization_id == org_id)
    if ctx.role.name == "dept_admin":
        stmt = stmt.where(User.department_id == ctx.department.id)
    if status_filter:
        stmt = stmt.where(User.status == status_filter)
    users = db.execute(stmt.order_by(User.id.desc())).scalars().all()

    dept_map = {
        d.id: d for d in db.execute(select(Department).where(Department.organization_id == org_id)).scalars().all()
    }
    role_map = {r.id: r.name for r in db.execute(select(Role)).scalars().all()}

    return {
        "departments": [{"id": d.id, "code": d.code, "name": d.name} for d in dept_map.values()],
        "users": [
            {
                "id": u.id,
                "employee_name": u.employee_name,
                "employee_id": u.employee_id,
                "designation": u.designation,
                "email": u.email,
                "status": u.status,
                "role": role_map.get(u.role_id, "employee"),
                "department_id": u.department_id,
                "department_code": dept_map[u.department_id].code if u.department_id in dept_map else "",
                "failed_attempts": u.failed_attempts,
                "locked_until": u.locked_until.isoformat() if u.locked_until else None,
                "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
                "created_at": u.created_at.isoformat(),
            }
            for u in users
        ],
    }


@router.post("/users/{user_id}/approve")
def approve_user(
    user_id: int,
    request: Request,
    ctx: AuthContext = Depends(require_permission("user.approve")),
    db: Session = Depends(get_db),
):
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    _enforce_target_user_scope(db, ctx, target, request)

    if target.status not in ("pending", "rejected"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"User is already {target.status}")

    target.status = "approved"
    target.approved_by = ctx.user.id
    target.approved_at = utcnow()
    append_audit(
        db,
        "admin.user_approved",
        actor_user_id=ctx.user.id,
        organization_id=target.organization_id,
        ip_address=client_ip(request),
        details={"target_user_id": target.id, "email": target.email},
    )
    db.commit()
    return {"id": target.id, "status": target.status}


@router.post("/users/{user_id}/reject")
def reject_user(
    user_id: int,
    request: Request,
    ctx: AuthContext = Depends(require_permission("user.approve")),
    db: Session = Depends(get_db),
):
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    _enforce_target_user_scope(db, ctx, target, request)

    target.status = "rejected"
    append_audit(
        db,
        "admin.user_rejected",
        actor_user_id=ctx.user.id,
        organization_id=target.organization_id,
        ip_address=client_ip(request),
        details={"target_user_id": target.id, "email": target.email},
    )
    db.commit()
    return {"id": target.id, "status": target.status}


@router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    payload: AdminUserUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("user.manage")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    _enforce_target_user_scope(db, ctx, target, request)

    changes = {}
    if payload.department_code is not None:
        if "user.assign_department" not in ctx.permissions:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Missing user.assign_department permission")
        dept = db.execute(
            select(Department).where(
                Department.organization_id == target.organization_id,
                Department.code == payload.department_code.upper(),
            )
        ).scalar_one_or_none()
        if not dept:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Department not found in organization")
        target.department_id = dept.id
        changes["department"] = dept.code

    if payload.role_name is not None:
        if "role.manage" not in ctx.permissions:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Missing role.manage permission")
        if _ROLE_RANK[payload.role_name] > _ROLE_RANK[ctx.role.name]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot assign a role higher than your own",
            )
        role = db.execute(select(Role).where(Role.name == payload.role_name)).scalar_one_or_none()
        if not role:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Role not found")
        target.role_id = role.id
        changes["role"] = role.name

    if payload.status is not None:
        if target.id == ctx.user.id and payload.status in ("suspended", "disabled", "rejected"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot disable your own admin account")
        target.status = payload.status
        if payload.status in ("active", "approved"):
            target.failed_attempts = 0
            target.locked_until = None
        changes["status"] = payload.status

    append_audit(
        db,
        "admin.user_updated",
        actor_user_id=ctx.user.id,
        organization_id=target.organization_id,
        ip_address=ip,
        details={"target_user_id": target.id, "changes": changes},
    )
    db.commit()
    return {"id": target.id, "changes": changes}


@router.get("/alerts")
def list_alerts(
    request: Request,
    organization_id: int | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("alert.view")),
    db: Session = Depends(get_db),
):
    org_id = _resolve_target_org_id(db, ctx, organization_id, request)
    scope = _dept_scope_user_ids(db, ctx)
    stmt = select(SecurityAlert).where(SecurityAlert.organization_id == org_id)
    if scope is not None:
        stmt = stmt.where(SecurityAlert.user_id.in_(scope))
    alerts = db.execute(stmt.order_by(SecurityAlert.id.desc()).limit(100)).scalars().all()
    return {
        "alerts": [
            {
                "id": a.id,
                "user_id": a.user_id,
                "alert_type": a.alert_type,
                "severity": a.severity,
                "message": a.message,
                "status": a.status,
                "created_at": a.created_at.isoformat(),
                "resolved_at": a.resolved_at.isoformat() if a.resolved_at else None,
            }
            for a in alerts
        ]
    }


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(
    alert_id: int,
    payload: AlertResolveRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("alert.view")),
    db: Session = Depends(get_db),
):
    alert = db.get(SecurityAlert, alert_id)
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    if alert.organization_id != ctx.organization.id and "org.manage" not in ctx.permissions:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-organization access denied")
    scope = _dept_scope_user_ids(db, ctx)
    if scope is not None and alert.user_id not in scope:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Alert belongs to another department")

    alert.status = payload.status
    alert.resolved_by = ctx.user.id
    alert.resolved_at = utcnow()
    append_audit(
        db,
        "admin.alert_resolved",
        actor_user_id=ctx.user.id,
        organization_id=alert.organization_id,
        ip_address=client_ip(request),
        details={"alert_id": alert.id, "status": payload.status},
    )
    db.commit()
    return {"id": alert.id, "status": alert.status}


@router.get("/audit-logs")
def list_audit_logs(
    request: Request,
    organization_id: int | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("audit.view")),
    db: Session = Depends(get_db),
):
    org_id = _resolve_target_org_id(db, ctx, organization_id, request)
    logs = db.execute(
        select(AuditLog)
        .where(AuditLog.organization_id == org_id)
        .order_by(AuditLog.id.desc())
        .limit(150)
    ).scalars().all()
    intact, bad_id = verify_chain(db)
    return {
        "integrity": "Integrity Verified" if intact else f"Integrity Failed (record {bad_id})",
        "logs": [
            {
                "id": l.id,
                "actor_user_id": l.actor_user_id,
                "event_type": l.event_type,
                "details": l.details,
                "ip_address": l.ip_address,
                "created_at": l.created_at.isoformat(),
                "record_hash": l.record_hash,
            }
            for l in logs
        ],
    }


@router.get("/audit-verify")
def verify_audit_endpoint(
    ctx: AuthContext = Depends(require_permission("audit.view")),
    db: Session = Depends(get_db),
):
    intact, bad_id = verify_chain(db)
    return {
        "intact": intact,
        "first_bad_record_id": bad_id,
        "status": "Integrity Verified" if intact else f"Integrity Failed (record {bad_id})",
    }


@router.get("/honeypot-events")
def list_honeypot_events(
    request: Request,
    organization_id: int | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("alert.view")),
    db: Session = Depends(get_db),
):
    org_id = _resolve_target_org_id(db, ctx, organization_id, request)
    scope = _dept_scope_user_ids(db, ctx)
    stmt = select(HoneypotEvent).where(HoneypotEvent.organization_id == org_id)
    if scope is not None:
        stmt = stmt.where(HoneypotEvent.user_id.in_(scope))
    events = db.execute(stmt.order_by(HoneypotEvent.id.desc()).limit(100)).scalars().all()
    return {
        "events": [
            {
                "id": e.id,
                "user_id": e.user_id,
                "decoy_reference": e.decoy_reference,
                "action": e.action,
                "ip_address": e.ip_address,
                "user_agent": e.user_agent,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ]
    }


@router.get("/login-attempts")
def list_login_attempts(
    request: Request,
    organization_id: int | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("alert.view")),
    db: Session = Depends(get_db),
):
    org_id = _resolve_target_org_id(db, ctx, organization_id, request)
    scope = _dept_scope_user_ids(db, ctx)
    stmt = select(LoginAttempt).where(LoginAttempt.organization_id == org_id)
    if scope is not None:
        stmt = stmt.where(LoginAttempt.user_id.in_(scope))
    attempts = db.execute(stmt.order_by(LoginAttempt.id.desc()).limit(100)).scalars().all()
    return {
        "attempts": [
            {
                "id": a.id,
                "email_attempted": a.email_attempted,
                "success": a.success,
                "failure_reason": a.failure_reason,
                "ip_address": a.ip_address,
                "user_agent": a.user_agent,
                "created_at": a.created_at.isoformat(),
            }
            for a in attempts
        ]
    }


@router.get("/vault-logs")
def list_vault_logs(
    request: Request,
    organization_id: int | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("alert.view")),
    db: Session = Depends(get_db),
):
    org_id = _resolve_target_org_id(db, ctx, organization_id, request)
    scope = _dept_scope_user_ids(db, ctx)
    stmt = select(VaultAccessLog).where(VaultAccessLog.organization_id == org_id)
    if scope is not None:
        stmt = stmt.where(VaultAccessLog.user_id.in_(scope))
    logs = db.execute(stmt.order_by(VaultAccessLog.id.desc()).limit(100)).scalars().all()
    return {
        "logs": [
            {
                "id": l.id,
                "user_id": l.user_id,
                "vault_item_id": l.vault_item_id,
                "action": l.action,
                "success": l.success,
                "ip_address": l.ip_address,
                "created_at": l.created_at.isoformat(),
            }
            for l in logs
        ]
    }


@router.get("/organizations")
def list_organizations(
    ctx: AuthContext = Depends(require_permission("org.manage")),
    db: Session = Depends(get_db),
):
    orgs = db.execute(select(Organization).order_by(Organization.id)).scalars().all()
    return {
        "organizations": [
            {
                "id": o.id,
                "name": o.name,
                "code": o.code,
                "status": o.status,
                "vault_locked": o.vault_locked,
                "created_at": o.created_at.isoformat(),
            }
            for o in orgs
        ]
    }


@router.post("/organizations", status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrgCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("org.manage")),
    db: Session = Depends(get_db),
):
    code = payload.code.strip().upper()
    name = payload.name.strip()
    if db.execute(select(Organization).where((Organization.code == code) | (Organization.name == name))).scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Organization name or code already exists")

    access_code = payload.access_code or secrets.token_urlsafe(9)
    org = Organization(name=name, code=code, access_code_hash=hash_secret(access_code))
    db.add(org)
    db.flush()
    for dept_name, dept_code in DEFAULT_DEPARTMENTS:
        db.add(Department(organization_id=org.id, name=dept_name, code=dept_code))
    append_audit(
        db,
        "admin.org_created",
        actor_user_id=ctx.user.id,
        organization_id=org.id,
        ip_address=client_ip(request),
        details={"org_code": code},
    )
    db.commit()
    return {
        "id": org.id,
        "name": org.name,
        "code": org.code,
        "access_code": access_code,
    }


@router.get("/roles")
def list_roles_and_permissions(
    ctx: AuthContext = Depends(require_permission("role.manage")),
    db: Session = Depends(get_db),
):
    from app.models import Permission, role_permissions

    all_perms = db.execute(select(Permission).order_by(Permission.code)).scalars().all()
    roles = db.execute(select(Role).order_by(Role.id)).scalars().all()
    out = []
    for r in roles:
        assigned = list(
            db.scalars(
                select(Permission.code)
                .join(role_permissions, Permission.id == role_permissions.c.permission_id)
                .where(role_permissions.c.role_id == r.id)
                .order_by(Permission.code)
            ).all()
        )
        out.append({"id": r.id, "name": r.name, "description": r.description, "permissions": assigned})
    return {
        "roles": out,
        "all_permissions": [{"code": p.code, "description": p.description} for p in all_perms],
    }


@router.put("/roles/{role_name}/permissions")
def update_role_permissions(
    role_name: str,
    payload: dict,
    request: Request,
    ctx: AuthContext = Depends(require_permission("org.manage")),
    db: Session = Depends(get_db),
):
    from sqlalchemy import delete
    from app.models import Permission, role_permissions

    role = db.execute(select(Role).where(Role.name == role_name)).scalar_one_or_none()
    if not role:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found")
    if role.name == "super_admin":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot restrict super_admin permissions")

    codes = payload.get("permissions")
    if not isinstance(codes, list):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="permissions list required")

    perms = db.execute(select(Permission).where(Permission.code.in_(codes))).scalars().all()
    if len(perms) != len(set(codes)):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unknown permission code included")

    db.execute(delete(role_permissions).where(role_permissions.c.role_id == role.id))
    if perms:
        db.execute(
            role_permissions.insert(),
            [{"role_id": role.id, "permission_id": p.id} for p in perms],
        )
    append_audit(
        db,
        "admin.role_permissions_updated",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=client_ip(request),
        details={"role": role.name, "permissions": sorted(set(codes))},
    )
    db.commit()
    return {"role": role.name, "permissions": sorted(set(codes))}
