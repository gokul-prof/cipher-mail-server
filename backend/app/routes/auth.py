
"""Authentication, public key registration, and intra-organization directory endpoints."""
import base64

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    Department,
    Email,
    HoneypotEvent,
    Organization,
    ReadTracking,
    Recipient,
    SecurityAlert,
    User,
    UserKey,
    VaultItem,
)
from app.schemas.auth import KeyUploadRequest, LoginRequest, RegisterRequest
from app.security.dependencies import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    AuthContext,
    client_ip,
    get_auth_context,
    record_access_violation,
    user_agent,
)
from app.security.hashing import sha256_hex
from app.services.audit_service import append_audit, verify_chain
from app.services.auth_service import authenticate_user, register_employee, revoke_session
from app.utils.time import utcnow

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _decode_raw_32_key(b64_value: str, label: str) -> bytes:
    try:
        raw = base64.b64decode(b64_value, validate=True)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid base64 for {label}",
        )

    if len(raw) != 32:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{label} must be a 32-byte raw public key (private keys must never be uploaded)",
        )

    return raw


def _user_profile_dict(ctx: AuthContext, db: Session) -> dict:
    active_keys = db.execute(
        select(UserKey).where(
            UserKey.user_id == ctx.user.id,
            UserKey.revoked_at.is_(None),
        )
    ).scalars().all()

    key_map = {k.key_type: k for k in active_keys}

    return {
        "id": ctx.user.id,
        "employee_name": ctx.user.employee_name,
        "employee_id": ctx.user.employee_id,
        "designation": ctx.user.designation,
        "email": ctx.user.email,
        "status": ctx.user.status,
        "role": ctx.role.name,
        "permissions": sorted(ctx.permissions),
        "organization": {
            "id": ctx.organization.id,
            "name": ctx.organization.name,
            "code": ctx.organization.code,
            "vault_locked": ctx.organization.vault_locked,
        },
        "department": {
            "id": ctx.department.id,
            "name": ctx.department.name,
            "code": ctx.department.code,
        },
        "has_vault_passphrase": ctx.user.vault_passphrase_hash is not None,
        "keys": {
            kt: {
                "id": k.id,
                "public_key": k.public_key,
                "fingerprint_sha256": k.fingerprint_sha256,
            }
            for kt, k in key_map.items()
        },
        "csrf_token": ctx.session.csrf_token,
    }


@router.get("/orgs")
def list_public_organizations(db: Session = Depends(get_db)):
    orgs = db.execute(
        select(Organization)
        .where(Organization.status == "active")
        .order_by(Organization.id)
    ).scalars().all()

    out = []

    for org in orgs:
        depts = db.execute(
            select(Department)
            .where(Department.organization_id == org.id)
            .order_by(Department.code)
        ).scalars().all()

        out.append({
            "code": org.code,
            "name": org.name,
            "departments": [
                {"code": d.code, "name": d.name}
                for d in depts
            ],
        })

    return {"organizations": out}


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    user = register_employee(
        db,
        employee_name=payload.employee_name,
        employee_id=payload.employee_id,
        organization_code=payload.organization_code,
        department_code=payload.department_code,
        designation=payload.designation,
        email=payload.email,
        password=payload.password,
        organization_access_code=payload.organization_access_code,
        ip=client_ip(request),
    )

    return {
        "id": user.id,
        "email": user.email,
        "employee_id": user.employee_id,
        "status": user.status,
        "message": "Registration submitted. An administrator must approve your account before login.",
    }


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    user, session, raw_token = authenticate_user(
        db,
        email=payload.email,
        password=payload.password,
        ip=client_ip(request),
        ua=user_agent(request),
    )

    # Secure cookies on HTTPS; compatible with local HTTP tests.
    is_https = request.url.scheme == "https"

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        secure=is_https,
        samesite="lax",
        path="/",
    )

    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=session.csrf_token,
        httponly=False,
        secure=is_https,
        samesite="lax",
        path="/",
    )

    return {
        "message": "Login successful",
        "user_id": user.id,
        "email": user.email,
        "csrf_token": session.csrf_token,
    }


@router.post("/logout")
def logout(
    response: Response,
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    revoke_session(db, ctx.session, ctx.user, client_ip(request))

    is_https = request.url.scheme == "https"

    response.delete_cookie(
        SESSION_COOKIE_NAME,
        path="/",
        secure=is_https,
        httponly=True,
        samesite="lax",
    )

    response.delete_cookie(
        CSRF_COOKIE_NAME,
        path="/",
        secure=is_https,
        httponly=False,
        samesite="lax",
    )

    return {"message": "Logged out"}


@router.get("/me")
def me(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    return _user_profile_dict(ctx, db)


@router.post("/keys")
def upload_public_keys(
    payload: KeyUploadRequest,
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    x_raw = _decode_raw_32_key(
        payload.x25519_public_key,
        "x25519_public_key",
    )
    e_raw = _decode_raw_32_key(
        payload.ed25519_public_key,
        "ed25519_public_key",
    )

    now = utcnow()

    existing = db.execute(
        select(UserKey).where(
            UserKey.user_id == ctx.user.id,
            UserKey.revoked_at.is_(None),
        )
    ).scalars().all()

    for key in existing:
        key.revoked_at = now

    x_fp = sha256_hex(x_raw)
    e_fp = sha256_hex(e_raw)

    x_key = UserKey(
        user_id=ctx.user.id,
        key_type="x25519",
        public_key=payload.x25519_public_key,
        fingerprint_sha256=x_fp,
    )

    e_key = UserKey(
        user_id=ctx.user.id,
        key_type="ed25519",
        public_key=payload.ed25519_public_key,
        fingerprint_sha256=e_fp,
    )

    db.add_all([x_key, e_key])
    db.flush()

    append_audit(
        db,
        "keys.registered",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=client_ip(request),
        details={
            "x25519_fp": x_fp,
            "ed25519_fp": e_fp,
        },
    )

    db.commit()

    return {
        "x25519": {
            "id": x_key.id,
            "public_key": x_key.public_key,
            "fingerprint_sha256": x_fp,
        },
        "ed25519": {
            "id": e_key.id,
            "public_key": e_key.public_key,
            "fingerprint_sha256": e_fp,
        },
    }


@router.get("/directory")
def organization_directory(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    users = db.execute(
        select(User)
        .where(
            User.organization_id == ctx.organization.id,
            User.status.in_(("approved", "active")),
        )
        .order_by(User.employee_name)
    ).scalars().all()

    dept_map = {
        d.id: d
        for d in db.execute(
            select(Department).where(
                Department.organization_id == ctx.organization.id
            )
        ).scalars().all()
    }

    user_ids = [u.id for u in users]

    keys = (
        db.execute(
            select(UserKey).where(
                UserKey.user_id.in_(user_ids),
                UserKey.revoked_at.is_(None),
            )
        ).scalars().all()
        if user_ids
        else []
    )

    keys_by_user: dict[int, dict[str, dict]] = {}

    for key in keys:
        keys_by_user.setdefault(key.user_id, {})[key.key_type] = {
            "id": key.id,
            "public_key": key.public_key,
            "fingerprint_sha256": key.fingerprint_sha256,
        }

    return {
        "employees": [
            {
                "id": u.id,
                "employee_name": u.employee_name,
                "employee_id": u.employee_id,
                "designation": u.designation,
                "email": u.email,
                "department_code": (
                    dept_map[u.department_id].code
                    if u.department_id in dept_map else ""
                ),
                "department_name": (
                    dept_map[u.department_id].name
                    if u.department_id in dept_map else ""
                ),
                "keys": keys_by_user.get(u.id, {}),
            }
            for u in users
        ]
    }


@router.get("/keys/{user_id}")
def get_user_public_keys(
    user_id: int,
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    target = db.get(User, user_id)

    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if target.organization_id != ctx.organization.id:
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=client_ip(request),
            resource=request.url.path,
            reason=f"cross-org key lookup for user {user_id}",
        )

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-organization access denied",
        )

    keys = db.execute(
        select(UserKey).where(
            UserKey.user_id == target.id,
            UserKey.revoked_at.is_(None),
        )
    ).scalars().all()

    return {
        "user_id": target.id,
        "email": target.email,
        "keys": {
            key.key_type: {
                "id": key.id,
                "public_key": key.public_key,
                "fingerprint_sha256": key.fingerprint_sha256,
            }
            for key in keys
        },
    }


@router.get("/overview")
def user_dashboard_overview(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Scoped summary metrics for the authenticated employee's Dashboard Overview."""

    inbox_rows = db.execute(
        select(Recipient.email_id, Email.priority)
        .join(Email, Recipient.email_id == Email.id)
        .where(
            Recipient.recipient_id == ctx.user.id,
            Recipient.folder == "inbox",
            Email.organization_id == ctx.organization.id,
            Email.status == "sent",
        )
    ).all()

    inbox_ids = [row[0] for row in inbox_rows]

    read_ids = set(
        db.scalars(
            select(ReadTracking.email_id).where(
                ReadTracking.recipient_id == ctx.user.id,
                ReadTracking.email_id.in_(inbox_ids),
            )
        ).all()
        if inbox_ids
        else []
    )

    unread_count = sum(
        1 for email_id in inbox_ids
        if email_id not in read_ids
    )

    critical_inbox = sum(
        1 for _email_id, priority in inbox_rows
        if priority == "critical"
    )

    sent_count = (
        db.scalar(
            select(func.count())
            .select_from(Email)
            .where(
                Email.sender_id == ctx.user.id,
                Email.organization_id == ctx.organization.id,
                Email.status == "sent",
                Email.sender_folder != "trash",
            )
        )
        or 0
    )

    draft_count = (
        db.scalar(
            select(func.count())
            .select_from(Email)
            .where(
                Email.sender_id == ctx.user.id,
                Email.organization_id == ctx.organization.id,
                Email.status == "draft",
                Email.sender_folder != "trash",
            )
        )
        or 0
    )

    vault_records = (
        db.scalar(
            select(func.count())
            .select_from(VaultItem)
            .where(
                VaultItem.organization_id == ctx.organization.id,
                VaultItem.department_id == ctx.department.id,
            )
        )
        or 0
    )

    data = {
        "emails": {
            "total": len(inbox_ids) + sent_count,
            "inbox": len(inbox_ids),
            "unread": unread_count,
            "sent": sent_count,
            "drafts": draft_count,
            "critical": critical_inbox,
            "encrypted_pct": 100,
        },
        "vault": {
            "records": vault_records,
            "locked": ctx.organization.vault_locked,
            "department_code": ctx.department.code,
        },
        "honeypot": {
            "traps_active": 3,
            "events": None,
        },
        "monitoring": {
            "open_alerts": None,
        },
        "audit": {
            "status": "Protected (Admin Audited)",
            "intact": None,
        },
    }

    if "alert.view" in ctx.permissions:
        data["monitoring"]["open_alerts"] = (
            db.scalar(
                select(func.count())
                .select_from(SecurityAlert)
                .where(
                    SecurityAlert.organization_id == ctx.organization.id,
                    SecurityAlert.status == "open",
                )
            )
            or 0
        )

        data["honeypot"]["events"] = (
            db.scalar(
                select(func.count())
                .select_from(HoneypotEvent)
                .where(
                    HoneypotEvent.organization_id == ctx.organization.id
                )
            )
            or 0
        )

    if "audit.view" in ctx.permissions:
        intact, bad_id = verify_chain(db)

        data["audit"]["intact"] = intact
        data["audit"]["status"] = (
            "Integrity Verified"
            if intact
            else f"Integrity Failed (#{bad_id})"
        )

    return data
