"""Shadow Vault (secondary passphrase, department isolation, encrypted storage) and Emergency Vault Lock."""
from datetime import timedelta
import secrets

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile, status
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import Organization, SecurityAlert, User, UserSession, VaultAccessLog, VaultItem
from app.schemas.vault import (
    VaultEmergencyLockRequest,
    VaultEmergencyUnlockRequest,
    VaultItemCreateRequest,
    VaultPassphraseSetupRequest,
    VaultUnlockRequest,
)
from app.security.dependencies import (
    AuthContext,
    client_ip,
    record_access_violation,
    require_permission,
)
from app.security.hashing import sha256_hex
from app.security.passwords import hash_secret, verify_secret
from app.services.audit_service import append_audit
from app.utils.time import utcnow

router = APIRouter(prefix="/api/vault", tags=["vault"])


def _ensure_vault_accessible(db: Session, ctx: AuthContext, ip: str, action: str, item_id: int | None = None) -> None:
    if ctx.organization.vault_locked:
        db.add(
            VaultAccessLog(
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                vault_item_id=item_id,
                action="denied_locked",
                success=False,
                ip_address=ip,
            )
        )
        append_audit(
            db,
            "vault.denied_locked",
            actor_user_id=ctx.user.id,
            organization_id=ctx.organization.id,
            ip_address=ip,
            details={"action": action, "item_id": item_id},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Shadow Vault is under Emergency Lock")

    now = utcnow()
    if not ctx.session.vault_unlocked_until or ctx.session.vault_unlocked_until <= now:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Shadow Vault is locked. Unlock with your secondary vault passphrase.",
        )


@router.get("/status")
def vault_status(ctx: AuthContext = Depends(require_permission("vault.access"))):
    now = utcnow()
    unlocked = bool(
        not ctx.organization.vault_locked
        and ctx.session.vault_unlocked_until
        and ctx.session.vault_unlocked_until > now
    )
    return {
        "has_passphrase": ctx.user.vault_passphrase_hash is not None,
        "unlocked": unlocked,
        "unlocked_until": ctx.session.vault_unlocked_until.isoformat() if unlocked else None,
        "emergency_locked": ctx.organization.vault_locked,
        "vault_locked_at": ctx.organization.vault_locked_at.isoformat() if ctx.organization.vault_locked_at else None,
        "department": {"id": ctx.department.id, "code": ctx.department.code, "name": ctx.department.name},
    }


@router.post("/setup-passphrase")
def setup_vault_passphrase(
    payload: VaultPassphraseSetupRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("vault.access")),
    db: Session = Depends(get_db),
):
    if verify_secret(ctx.user.password_hash, payload.passphrase):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Shadow Vault passphrase must differ from your login password",
        )
    ctx.user.vault_passphrase_hash = hash_secret(payload.passphrase)
    append_audit(
        db,
        "vault.passphrase_configured",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=client_ip(request),
        details={"department": ctx.department.code},
    )
    db.commit()
    return {"message": "Shadow Vault passphrase configured"}


@router.post("/unlock")
def unlock_vault(
    payload: VaultUnlockRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("vault.access")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    if ctx.organization.vault_locked:
        db.add(
            VaultAccessLog(
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                action="denied_locked",
                success=False,
                ip_address=ip,
            )
        )
        append_audit(
            db,
            "vault.denied_locked",
            actor_user_id=ctx.user.id,
            organization_id=ctx.organization.id,
            ip_address=ip,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Shadow Vault is under Emergency Lock")

    if not ctx.user.vault_passphrase_hash:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Configure a Shadow Vault passphrase first",
        )

    window = utcnow() - timedelta(minutes=15)
    recent_fails = db.scalar(
        select(func.count())
        .select_from(VaultAccessLog)
        .where(
            VaultAccessLog.organization_id == ctx.organization.id,
            VaultAccessLog.user_id == ctx.user.id,
            VaultAccessLog.action == "unlock_attempt",
            VaultAccessLog.success.is_(False),
            VaultAccessLog.created_at >= window,
        )
    ) or 0
    if recent_fails >= settings.max_failed_login_attempts:
        append_audit(
            db,
            "vault.unlock_throttled",
            actor_user_id=ctx.user.id,
            organization_id=ctx.organization.id,
            ip_address=ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed Shadow Vault attempts. Try again in 15 minutes.",
        )

    if not verify_secret(ctx.user.vault_passphrase_hash, payload.passphrase):
        db.add(
            VaultAccessLog(
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                action="unlock_attempt",
                success=False,
                ip_address=ip,
            )
        )
        if recent_fails + 1 >= 3 and not db.execute(
            select(SecurityAlert).where(
                SecurityAlert.organization_id == ctx.organization.id,
                SecurityAlert.user_id == ctx.user.id,
                SecurityAlert.alert_type == "vault_unauthorized_access",
                SecurityAlert.status == "open",
                SecurityAlert.created_at >= window,
            )
        ).first():
            db.add(
                SecurityAlert(
                    organization_id=ctx.organization.id,
                    user_id=ctx.user.id,
                    alert_type="vault_unauthorized_access",
                    severity="high",
                    message=f"Repeated failed Shadow Vault passphrase attempts by {ctx.user.email}",
                    status="open",
                )
            )
        append_audit(
            db,
            "vault.unlock_failed",
            actor_user_id=ctx.user.id,
            organization_id=ctx.organization.id,
            ip_address=ip,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Shadow Vault passphrase")

    until = utcnow() + timedelta(minutes=settings.vault_unlock_minutes)
    ctx.session.vault_unlocked_until = until
    db.add(
        VaultAccessLog(
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            action="unlock_attempt",
            success=True,
            ip_address=ip,
        )
    )
    append_audit(
        db,
        "vault.unlock",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=ip,
        details={"department": ctx.department.code},
    )
    db.commit()
    return {"unlocked": True, "unlocked_until": until.isoformat()}


@router.post("/lock-session")
def lock_vault_session(ctx: AuthContext = Depends(require_permission("vault.access")), db: Session = Depends(get_db)):
    ctx.session.vault_unlocked_until = None
    db.commit()
    return {"unlocked": False}


@router.get("/items")
def list_vault_items(
    request: Request,
    department_id: int | None = None,
    ctx: AuthContext = Depends(require_permission("vault.access")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    _ensure_vault_accessible(db, ctx, ip, "list")

    if department_id is not None and department_id != ctx.department.id:
        db.add(
            VaultAccessLog(
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                action="view",
                success=False,
                ip_address=ip,
            )
        )
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=ip,
            resource=request.url.path,
            reason=f"cross-department vault query dept {department_id} by dept {ctx.department.id}",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Department-specific vault isolation: cannot access another department's vault",
        )

    items = db.execute(
        select(VaultItem)
        .where(
            VaultItem.organization_id == ctx.organization.id,
            VaultItem.department_id == ctx.department.id,
        )
        .order_by(VaultItem.id.desc())
    ).scalars().all()

    db.add(
        VaultAccessLog(
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            action="view",
            success=True,
            ip_address=ip,
        )
    )
    db.commit()

    out = []
    for item in items:
        owner = db.get(User, item.owner_id)
        if item.ciphertext is not None:
            integrity = "Integrity Verified" if sha256_hex(item.ciphertext) == item.sha256 else "Integrity Failed"
        else:
            integrity = "Stored Blob"
        out.append(
            {
                "id": item.id,
                "item_type": item.item_type,
                "department_id": item.department_id,
                "owner_name": owner.employee_name if owner else "Unknown",
                "owner_email": owner.email if owner else "",
                "ciphertext": item.ciphertext,
                "nonce": item.nonce,
                "sha256": item.sha256,
                "has_blob": item.storage_name is not None,
                "integrity_status": integrity,
                "created_at": item.created_at.isoformat(),
            }
        )
    return {"items": out}


@router.post("/items", status_code=status.HTTP_201_CREATED)
def create_vault_item(
    payload: VaultItemCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("vault.access")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    _ensure_vault_accessible(db, ctx, ip, "upload")

    if sha256_hex(payload.ciphertext) != payload.sha256.lower():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Vault item SHA-256 mismatch")

    item = VaultItem(
        organization_id=ctx.organization.id,
        department_id=ctx.department.id,
        owner_id=ctx.user.id,
        item_type=payload.item_type,
        ciphertext=payload.ciphertext,
        nonce=payload.nonce,
        sha256=payload.sha256.lower(),
    )
    db.add(item)
    db.flush()
    db.add(
        VaultAccessLog(
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            vault_item_id=item.id,
            action="upload",
            success=True,
            ip_address=ip,
        )
    )
    append_audit(
        db,
        "vault.item_created",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=ip,
        details={"vault_item_id": item.id, "item_type": item.item_type, "department": ctx.department.code},
    )
    db.commit()
    return {"id": item.id, "sha256": item.sha256, "created_at": item.created_at.isoformat()}


@router.post("/items/attachment", status_code=status.HTTP_201_CREATED)
async def upload_vault_attachment(
    request: Request,
    file: UploadFile = File(...),
    metadata_ciphertext: str = Form(...),
    metadata_nonce: str = Form(...),
    blob_nonce: str = Form(...),
    expected_blob_sha256: str = Form(...),
    ctx: AuthContext = Depends(require_permission("vault.access")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    _ensure_vault_accessible(db, ctx, ip, "upload_attachment")

    blob = await file.read()
    if len(blob) == 0 or len(blob) > settings.max_attachment_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid vault attachment size")

    actual_hash = sha256_hex(blob)
    if actual_hash != expected_blob_sha256.lower():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Vault attachment SHA-256 mismatch")

    storage_name = f"vault_{secrets.token_hex(24)}.bin"
    (settings.attachments_dir / storage_name).write_bytes(blob)

    item = VaultItem(
        organization_id=ctx.organization.id,
        department_id=ctx.department.id,
        owner_id=ctx.user.id,
        item_type="attachment",
        ciphertext=metadata_ciphertext,
        nonce=f"{metadata_nonce}|{blob_nonce}",
        storage_name=storage_name,
        sha256=actual_hash,
    )
    db.add(item)
    db.flush()
    db.add(
        VaultAccessLog(
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            vault_item_id=item.id,
            action="upload",
            success=True,
            ip_address=ip,
        )
    )
    append_audit(
        db,
        "vault.attachment_uploaded",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=ip,
        details={"vault_item_id": item.id, "department": ctx.department.code, "sha256": actual_hash},
    )
    db.commit()
    return {"id": item.id, "sha256": item.sha256}


@router.get("/items/{item_id}/blob")
def download_vault_blob(
    item_id: int,
    request: Request,
    ctx: AuthContext = Depends(require_permission("vault.access")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    _ensure_vault_accessible(db, ctx, ip, "download", item_id=item_id)

    item = db.get(VaultItem, item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Vault item not found")
    if item.organization_id != ctx.organization.id or item.department_id != ctx.department.id:
        db.add(
            VaultAccessLog(
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                vault_item_id=item.id,
                action="download",
                success=False,
                ip_address=ip,
            )
        )
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=ip,
            resource=request.url.path,
            reason=f"cross-department or cross-org vault item {item_id}",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Vault access denied")

    if not item.storage_name:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No attachment blob on item")

    blob_path = (settings.attachments_dir / item.storage_name).resolve()
    if not blob_path.is_file() or blob_path.parent != settings.attachments_dir.resolve():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Blob missing")

    blob = blob_path.read_bytes()
    actual = sha256_hex(blob)
    if actual != item.sha256:
        db.add(
            SecurityAlert(
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                alert_type="vault_integrity_failed",
                severity="critical",
                message=f"Vault item {item.id} SHA-256 verification failed",
                status="open",
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Integrity Failed")

    db.add(
        VaultAccessLog(
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            vault_item_id=item.id,
            action="download",
            success=True,
            ip_address=ip,
        )
    )
    db.commit()
    return Response(
        content=blob,
        media_type="application/octet-stream",
        headers={"X-Vault-Sha256": item.sha256, "X-Integrity-Status": "Integrity Verified"},
    )


@router.post("/emergency-lock")
def trigger_emergency_lock(
    payload: VaultEmergencyLockRequest,
    request: Request,
    organization_id: int | None = None,
    ctx: AuthContext = Depends(require_permission("vault.lock")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    target_org_id = organization_id if (organization_id and "org.manage" in ctx.permissions) else ctx.organization.id
    org = db.get(Organization, target_org_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    now = utcnow()
    org.vault_locked = True
    org.vault_locked_at = now
    org.vault_locked_by = ctx.user.id

    # Immediately revoke active vault unlock windows for all users in the org
    org_user_ids = select(User.id).where(User.organization_id == org.id)
    db.execute(
        update(UserSession).where(UserSession.user_id.in_(org_user_ids)).values(vault_unlocked_until=None)
    )

    db.add(
        VaultAccessLog(
            organization_id=org.id,
            user_id=ctx.user.id,
            action="emergency_lock",
            success=True,
            ip_address=ip,
        )
    )
    db.add(
        SecurityAlert(
            organization_id=org.id,
            user_id=ctx.user.id,
            alert_type="emergency_vault_lock",
            severity="critical",
            message=f"Emergency Vault Lock activated by {ctx.user.email}: {payload.reason}",
            status="open",
        )
    )
    append_audit(
        db,
        "vault.emergency_lock",
        actor_user_id=ctx.user.id,
        organization_id=org.id,
        ip_address=ip,
        details={"reason": payload.reason},
    )
    db.commit()
    return {"vault_locked": True, "vault_locked_at": now.isoformat()}


@router.post("/emergency-unlock")
def recover_emergency_lock(
    payload: VaultEmergencyUnlockRequest,
    request: Request,
    organization_id: int | None = None,
    ctx: AuthContext = Depends(require_permission("vault.lock")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    if not verify_secret(ctx.user.password_hash, payload.admin_password):
        append_audit(
            db,
            "vault.emergency_unlock_denied",
            actor_user_id=ctx.user.id,
            organization_id=ctx.organization.id,
            ip_address=ip,
            details={"reason": "invalid_admin_password"},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Administrator password verification failed")

    target_org_id = organization_id if (organization_id and "org.manage" in ctx.permissions) else ctx.organization.id
    org = db.get(Organization, target_org_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    org.vault_locked = False
    org.vault_locked_at = None
    org.vault_locked_by = None

    db.add(
        VaultAccessLog(
            organization_id=org.id,
            user_id=ctx.user.id,
            action="emergency_unlock",
            success=True,
            ip_address=ip,
        )
    )
    append_audit(
        db,
        "vault.emergency_unlock",
        actor_user_id=ctx.user.id,
        organization_id=org.id,
        ip_address=ip,
        details={"reason": payload.reason},
    )
    db.commit()
    return {"vault_locked": False}
