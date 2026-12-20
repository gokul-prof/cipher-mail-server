"""Internal encrypted email workspace, attachment security, tracking, and burn-after-reading."""
import re
from pathlib import Path
import secrets

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import (
    Acknowledgement,
    Attachment,
    DeliveryTracking,
    Email,
    EmailSignature,
    ReadTracking,
    Recipient,
    SecurityAlert,
    User,
    UserKey,
)
from app.schemas.email import EmailCreateRequest, EmailFolderRequest, EmailUpdateRequest
from app.security.dependencies import (
    AuthContext,
    client_ip,
    get_auth_context,
    record_access_violation,
    require_permission,
)
from app.security.hashing import sha256_hex
from app.services.audit_service import append_audit
from app.services.policy_service import OVERRIDE_ROLES, get_sensitive_policy
from app.utils.time import utcnow

router = APIRouter(prefix="/api/emails", tags=["emails"])
att_router = APIRouter(prefix="/api/attachments", tags=["attachments"])

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def _sanitize_filename(raw_name: str) -> tuple[str, str]:
    base = Path(raw_name).name
    ext = Path(base).suffix.lower()
    if ext in settings.blocked_attachment_extensions or ext not in settings.allowed_attachment_extensions:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Attachment file type '{ext or 'none'}' is not permitted",
        )
    cleaned = _SAFE_NAME_RE.sub("_", base)[:200]
    if not cleaned or cleaned.startswith("."):
        cleaned = f"attachment{ext}"
    return cleaned, ext


def _validate_burn_expiry(burn_mode: str, burn_expires_at):
    if burn_mode == "expiry":
        if not burn_expires_at:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Expiry timestamp required")
        naive = burn_expires_at.replace(tzinfo=None)
        if naive <= utcnow():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Burn expiry must be in the future")
        return naive
    return None


def _sync_expiry(email: Email) -> bool:
    if email.burn_mode == "expiry" and email.burn_expires_at and not email.burn_revoked:
        if utcnow() >= email.burn_expires_at:
            email.burn_revoked = True
            return True
    return False


def _validate_and_apply_send_metadata(
    db: Session,
    ctx: AuthContext,
    email: Email,
    payload: EmailCreateRequest,
    ip: str,
) -> None:
    if sha256_hex(payload.ciphertext) != payload.ciphertext_sha256.lower():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Ciphertext SHA-256 mismatch")

    if payload.status == "sent" and payload.sensitive_detected:
        policy = get_sensitive_policy(db, ctx.organization.id)
        if policy == "block":
            if ctx.role.name not in OVERRIDE_ROLES:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Organization policy blocks sending sensitive information. Use the Shadow Vault or ask an administrator.",
                )
            if not payload.sensitive_acknowledged:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Authorized override requires policy acknowledgement")
        elif policy == "require_confidential":
            if not payload.is_confidential:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Organization policy: sensitive information must be sent as Confidential",
                )
        elif not payload.sensitive_acknowledged:  # warn
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Sensitive information requires policy acknowledgement")

    if payload.status == "sent":
        if not payload.recipients:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="At least one recipient is required")
        if not payload.signature or not payload.signer_key_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Ed25519 digital signature required")
        signer_key = db.get(UserKey, payload.signer_key_id)
        if (
            not signer_key
            or signer_key.user_id != ctx.user.id
            or signer_key.key_type != "ed25519"
            or signer_key.revoked_at is not None
        ):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Ed25519 signing key")

    # Verify all recipients belong to same org and are approved/active
    recipient_ids = [r.recipient_id for r in payload.recipients]
    if len(set(recipient_ids)) != len(recipient_ids):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Duplicate recipients not allowed")

    for r_env in payload.recipients:
        target = db.get(User, r_env.recipient_id)
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Recipient {r_env.recipient_id} not found")
        if target.organization_id != ctx.organization.id:
            record_access_violation(
                db,
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                ip=ip,
                resource="/api/emails",
                reason=f"cross-org email send attempt to user {target.id}",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Emails can only be sent to authorized employees within your organization",
            )
        if target.status not in ("approved", "active"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Recipient {target.email} is not active",
            )

    # Replace existing recipient rows if updating a draft
    existing_recips = db.execute(select(Recipient).where(Recipient.email_id == email.id)).scalars().all()
    for er in existing_recips:
        db.delete(er)
    existing_sig = db.execute(select(EmailSignature).where(EmailSignature.email_id == email.id)).scalar_one_or_none()
    if existing_sig:
        db.delete(existing_sig)
    db.flush()

    for r_env in payload.recipients:
        db.add(
            Recipient(
                email_id=email.id,
                recipient_id=r_env.recipient_id,
                wrapped_key=r_env.wrapped_key,
                ephemeral_public_key=r_env.ephemeral_public_key,
                wrap_nonce=r_env.wrap_nonce,
                folder="inbox",
            )
        )
        if payload.status == "sent":
            db.add(
                DeliveryTracking(
                    email_id=email.id,
                    recipient_id=r_env.recipient_id,
                    status="delivered",
                    updated_at=utcnow(),
                )
            )

    if payload.signature and payload.signer_key_id:
        signer_key = db.get(UserKey, payload.signer_key_id)
        if signer_key and signer_key.user_id == ctx.user.id and signer_key.key_type == "ed25519":
            db.add(
                EmailSignature(
                    email_id=email.id,
                    signer_key_id=signer_key.id,
                    signature=payload.signature,
                )
            )


@router.post("", status_code=status.HTTP_201_CREATED)
def create_or_send_email(
    payload: EmailCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("email.send")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    burn_exp = _validate_burn_expiry(payload.burn_mode, payload.burn_expires_at)
    now = utcnow()

    email = Email(
        organization_id=ctx.organization.id,
        sender_id=ctx.user.id,
        ciphertext=payload.ciphertext,
        nonce=payload.nonce,
        ciphertext_sha256=payload.ciphertext_sha256.lower(),
        sender_wrapped_key=payload.sender_wrapped_key,
        sender_ephemeral_public_key=payload.sender_ephemeral_public_key,
        sender_wrap_nonce=payload.sender_wrap_nonce,
        priority=payload.priority,
        is_confidential=payload.is_confidential,
        burn_mode=payload.burn_mode,
        burn_expires_at=burn_exp,
        status=payload.status,
        sender_folder="sent" if payload.status == "sent" else "drafts",
        created_at=now,
        sent_at=now if payload.status == "sent" else None,
    )
    db.add(email)
    db.flush()

    _validate_and_apply_send_metadata(db, ctx, email, payload, ip)
    append_audit(
        db,
        "email.send" if payload.status == "sent" else "email.draft_saved",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=ip,
        details={
            "email_id": email.id,
            "priority": email.priority,
            "is_confidential": email.is_confidential,
            "burn_mode": email.burn_mode,
            "recipient_count": len(payload.recipients),
            "sensitive_detected": payload.sensitive_detected,
            "sensitive_acknowledged": payload.sensitive_acknowledged,
        },
    )
    db.commit()
    return {"id": email.id, "status": email.status, "sent_at": email.sent_at}


@router.put("/{email_id}")
def update_draft_email(
    email_id: int,
    payload: EmailUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_permission("email.send")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    email = db.get(Email, email_id)
    if not email or email.organization_id != ctx.organization.id or email.sender_id != ctx.user.id:
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=ip,
            resource=request.url.path,
            reason="unauthorized draft update",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot edit this email")
    if email.status != "draft":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only drafts can be edited")

    burn_exp = _validate_burn_expiry(payload.burn_mode, payload.burn_expires_at)
    now = utcnow()
    email.ciphertext = payload.ciphertext
    email.nonce = payload.nonce
    email.ciphertext_sha256 = payload.ciphertext_sha256.lower()
    email.sender_wrapped_key = payload.sender_wrapped_key
    email.sender_ephemeral_public_key = payload.sender_ephemeral_public_key
    email.sender_wrap_nonce = payload.sender_wrap_nonce
    email.priority = payload.priority
    email.is_confidential = payload.is_confidential
    email.burn_mode = payload.burn_mode
    email.burn_expires_at = burn_exp
    email.status = payload.status
    email.sender_folder = "sent" if payload.status == "sent" else "drafts"
    email.sent_at = now if payload.status == "sent" else None

    _validate_and_apply_send_metadata(db, ctx, email, payload, ip)
    append_audit(
        db,
        "email.send" if payload.status == "sent" else "email.draft_saved",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=ip,
        details={"email_id": email.id, "from_draft": True, "sensitive_detected": payload.sensitive_detected,
                 "sensitive_acknowledged": payload.sensitive_acknowledged},
    )
    db.commit()
    return {"id": email.id, "status": email.status, "sent_at": email.sent_at}


@router.get("")
def list_emails(
    folder: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    confidential: bool | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("email.read")),
    db: Session = Depends(get_db),
):
    if folder and folder not in ("inbox", "sent", "drafts", "archived", "trash"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid folder")
    if priority and priority not in ("critical", "important", "normal"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid priority")

    # Fetch recipient rows and sender rows for this user within their organization
    recip_rows = db.execute(
        select(Recipient, Email)
        .join(Email, Recipient.email_id == Email.id)
        .where(
            Recipient.recipient_id == ctx.user.id,
            Email.organization_id == ctx.organization.id,
            Email.status == "sent",
        )
    ).all()

    sent_emails = db.execute(
        select(Email).where(
            Email.sender_id == ctx.user.id,
            Email.organization_id == ctx.organization.id,
        )
    ).scalars().all()

    items: list[dict] = []
    seen_pairs: set[tuple[str, int]] = set()
    dirty_expiry = False

    def _serialize(email: Email, role_view: str, box_folder: str, recip: Recipient | None) -> dict:
        nonlocal dirty_expiry
        if _sync_expiry(email):
            dirty_expiry = True

        sender = db.get(User, email.sender_id)
        sig = db.execute(select(EmailSignature).where(EmailSignature.email_id == email.id)).scalar_one_or_none()
        signer_key = db.get(UserKey, sig.signer_key_id) if sig else None
        read_rec = db.execute(
            select(ReadTracking).where(ReadTracking.email_id == email.id, ReadTracking.recipient_id == ctx.user.id)
        ).scalar_one_or_none()
        ack_rec = db.execute(
            select(Acknowledgement).where(
                Acknowledgement.email_id == email.id, Acknowledgement.recipient_id == ctx.user.id
            )
        ).scalar_one_or_none()
        att_count = len(db.execute(select(Attachment.id).where(Attachment.email_id == email.id)).all())

        is_burned_for_viewer = False
        burn_pending = False
        if role_view == "recipient":
            if email.burn_revoked or (recip and recip.burn_consumed_at is not None):
                is_burned_for_viewer = True
            elif email.burn_mode == "one_time":
                burn_pending = True

        intact = sha256_hex(email.ciphertext) == email.ciphertext_sha256

        redact_content = is_burned_for_viewer or burn_pending
        wrap_info = None
        if not redact_content:
            if recip:
                wrap_info = {
                    "wrapped_key": recip.wrapped_key,
                    "ephemeral_public_key": recip.ephemeral_public_key,
                    "wrap_nonce": recip.wrap_nonce,
                }
            elif email.sender_id == ctx.user.id and email.sender_wrapped_key:
                wrap_info = {
                    "wrapped_key": email.sender_wrapped_key,
                    "ephemeral_public_key": email.sender_ephemeral_public_key,
                    "wrap_nonce": email.sender_wrap_nonce,
                }

        return {
            "id": email.id,
            "view_role": role_view,
            "folder": box_folder,
            "status": email.status,
            "priority": email.priority,
            "is_confidential": email.is_confidential,
            "burn_mode": email.burn_mode,
            "burn_expires_at": email.burn_expires_at.isoformat() if email.burn_expires_at else None,
            "burn_revoked": email.burn_revoked,
            "is_burned": is_burned_for_viewer,
            "burn_pending": burn_pending,
            "ciphertext": None if redact_content else email.ciphertext,
            "nonce": None if redact_content else email.nonce,
            "ciphertext_sha256": email.ciphertext_sha256,
            "integrity_status": "Integrity Verified" if intact else "Integrity Failed",
            "key_wrap": wrap_info,
            "sender": {
                "id": sender.id if sender else email.sender_id,
                "employee_name": sender.employee_name if sender else "Unknown",
                "employee_id": sender.employee_id if sender else "",
                "email": sender.email if sender else "",
            },
            "signature": {
                "signature": sig.signature,
                "signer_public_key": signer_key.public_key if signer_key else None,
                "signer_fingerprint": signer_key.fingerprint_sha256 if signer_key else None,
            }
            if sig
            else None,
            "is_read": read_rec is not None,
            "is_acknowledged": ack_rec is not None,
            "attachment_count": att_count,
            "created_at": email.created_at.isoformat(),
            "sent_at": email.sent_at.isoformat() if email.sent_at else None,
        }

    for recip, email in recip_rows:
        if folder and recip.folder != folder:
            continue
        if not folder and recip.folder == "trash":
            continue
        if priority and email.priority != priority:
            continue
        if confidential is not None and email.is_confidential != confidential:
            continue
        seen_pairs.add(("recipient", email.id))
        items.append(_serialize(email, "recipient", recip.folder, recip))

    for email in sent_emails:
        if folder == "inbox":
            continue
        if folder and email.sender_folder != folder:
            continue
        if not folder and (email.sender_folder == "trash" or ("recipient", email.id) in seen_pairs):
            continue
        if priority and email.priority != priority:
            continue
        if confidential is not None and email.is_confidential != confidential:
            continue
        items.append(_serialize(email, "sender", email.sender_folder, None))

    if dirty_expiry:
        db.commit()

    items.sort(key=lambda x: x["sent_at"] or x["created_at"], reverse=True)
    return {"emails": items}


@router.get("/{email_id}")
def read_email_detail(
    email_id: int,
    request: Request,
    ctx: AuthContext = Depends(require_permission("email.read")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    email = db.get(Email, email_id)
    if not email:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Email not found")
    if email.organization_id != ctx.organization.id:
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=ip,
            resource=request.url.path,
            reason=f"cross-org email read {email_id}",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-organization access denied")

    if email.status != "sent" and email.sender_id != ctx.user.id:
        # Drafts are private to the sender (recipient rows exist for drafts but must never grant access)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Email not found")

    recip = db.execute(
        select(Recipient).where(Recipient.email_id == email.id, Recipient.recipient_id == ctx.user.id)
    ).scalar_one_or_none()
    is_sender = email.sender_id == ctx.user.id

    if not recip and not is_sender:
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=ip,
            resource=request.url.path,
            reason=f"unauthorized email read {email_id}",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to view this email")

    # Enforce burn-after-reading for recipients (or if explicitly reading as recipient when not sender)
    if _sync_expiry(email):
        append_audit(
            db,
            "email.burn_expired",
            actor_user_id=ctx.user.id,
            organization_id=ctx.organization.id,
            ip_address=ip,
            details={"email_id": email.id},
        )
        db.commit()

    if recip and not is_sender:
        if email.burn_revoked:
            append_audit(
                db,
                "email.burn_denied",
                actor_user_id=ctx.user.id,
                organization_id=ctx.organization.id,
                ip_address=ip,
                details={"email_id": email.id, "reason": "revoked_or_expired"},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Burn-after-reading: access has been revoked or expired",
            )
        if email.burn_mode == "one_time":
            if recip.burn_consumed_at is not None:
                append_audit(
                    db,
                    "email.burn_denied",
                    actor_user_id=ctx.user.id,
                    organization_id=ctx.organization.id,
                    ip_address=ip,
                    details={"email_id": email.id, "reason": "already_consumed"},
                )
                db.commit()
                raise HTTPException(
                    status_code=status.HTTP_410_GONE,
                    detail="Burn-after-reading: one-time view already consumed",
                )
            recip.burn_consumed_at = utcnow()
            append_audit(
                db,
                "email.burn_consumed",
                actor_user_id=ctx.user.id,
                organization_id=ctx.organization.id,
                ip_address=ip,
                details={"email_id": email.id},
            )

    intact = sha256_hex(email.ciphertext) == email.ciphertext_sha256
    if not intact:
        db.add(
            SecurityAlert(
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                alert_type="ciphertext_integrity_failed",
                severity="critical",
                message=f"SHA-256 verification failed for email ID {email.id}",
                status="open",
            )
        )

    if recip:
        rt = db.execute(
            select(ReadTracking).where(ReadTracking.email_id == email.id, ReadTracking.recipient_id == ctx.user.id)
        ).scalar_one_or_none()
        if rt:
            rt.read_count += 1
        else:
            db.add(ReadTracking(email_id=email.id, recipient_id=ctx.user.id, first_read_at=utcnow(), read_count=1))

    append_audit(
        db,
        "email.read",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=ip,
        details={"email_id": email.id, "integrity_verified": intact},
    )
    db.commit()

    sender = db.get(User, email.sender_id)
    sig = db.execute(select(EmailSignature).where(EmailSignature.email_id == email.id)).scalar_one_or_none()
    signer_key = db.get(UserKey, sig.signer_key_id) if sig else None
    attachments = db.execute(select(Attachment).where(Attachment.email_id == email.id)).scalars().all()

    wrap_info = None
    if recip:
        wrap_info = {
            "wrapped_key": recip.wrapped_key,
            "ephemeral_public_key": recip.ephemeral_public_key,
            "wrap_nonce": recip.wrap_nonce,
        }
    elif is_sender and email.sender_wrapped_key:
        wrap_info = {
            "wrapped_key": email.sender_wrapped_key,
            "ephemeral_public_key": email.sender_ephemeral_public_key,
            "wrap_nonce": email.sender_wrap_nonce,
        }

    # Build tracking status for recipients
    all_recips = db.execute(select(Recipient).where(Recipient.email_id == email.id)).scalars().all()
    tracking = []
    for r in all_recips:
        u = db.get(User, r.recipient_id)
        dt = db.execute(
            select(DeliveryTracking).where(DeliveryTracking.email_id == email.id, DeliveryTracking.recipient_id == r.recipient_id)
        ).scalar_one_or_none()
        rt = db.execute(
            select(ReadTracking).where(ReadTracking.email_id == email.id, ReadTracking.recipient_id == r.recipient_id)
        ).scalar_one_or_none()
        ack = db.execute(
            select(Acknowledgement).where(
                Acknowledgement.email_id == email.id, Acknowledgement.recipient_id == r.recipient_id
            )
        ).scalar_one_or_none()
        if is_sender or r.recipient_id == ctx.user.id:
            tracking.append(
                {
                    "recipient_id": r.recipient_id,
                    "employee_name": u.employee_name if u else "",
                    "email": u.email if u else "",
                    "delivery_status": dt.status if dt else "pending",
                    "read_at": rt.first_read_at.isoformat() if rt else None,
                    "read_count": rt.read_count if rt else 0,
                    "acknowledged_at": ack.acknowledged_at.isoformat() if ack else None,
                }
            )

    return {
        "id": email.id,
        "organization_id": email.organization_id,
        "status": email.status,
        "priority": email.priority,
        "is_confidential": email.is_confidential,
        "burn_mode": email.burn_mode,
        "burn_expires_at": email.burn_expires_at.isoformat() if email.burn_expires_at else None,
        "burn_revoked": email.burn_revoked,
        "burn_notice": (
            "Burn-after-reading revokes server-side access after viewing or expiration, "
            "but cannot prevent screenshots, copying, or previously captured information."
        ),
        "ciphertext": email.ciphertext,
        "nonce": email.nonce,
        "ciphertext_sha256": email.ciphertext_sha256,
        "integrity_status": "Integrity Verified" if intact else "Integrity Failed",
        "key_wrap": wrap_info,
        "sender": {
            "id": sender.id if sender else email.sender_id,
            "employee_name": sender.employee_name if sender else "Unknown",
            "employee_id": sender.employee_id if sender else "",
            "email": sender.email if sender else "",
        },
        "signature": {
            "signature": sig.signature,
            "signer_key_id": sig.signer_key_id,
            "signer_public_key": signer_key.public_key if signer_key else None,
            "signer_fingerprint": signer_key.fingerprint_sha256 if signer_key else None,
        }
        if sig
        else None,
        "attachments": [
            {
                "id": a.id,
                "safe_filename": a.safe_filename,
                "content_type": a.content_type,
                "size_bytes": a.size_bytes,
                "nonce": a.nonce,
                "sha256": a.sha256,
            }
            for a in attachments
        ],
        "tracking": tracking,
        "created_at": email.created_at.isoformat(),
        "sent_at": email.sent_at.isoformat() if email.sent_at else None,
    }


@router.post("/{email_id}/acknowledge")
def acknowledge_email(
    email_id: int,
    request: Request,
    ctx: AuthContext = Depends(require_permission("email.read")),
    db: Session = Depends(get_db),
):
    email = db.get(Email, email_id)
    if not email or email.organization_id != ctx.organization.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Email not found")

    recip = db.execute(
        select(Recipient).where(Recipient.email_id == email.id, Recipient.recipient_id == ctx.user.id)
    ).scalar_one_or_none()
    if not recip or email.status != "sent":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only recipients can acknowledge receipt")

    existing = db.execute(
        select(Acknowledgement).where(Acknowledgement.email_id == email.id, Acknowledgement.recipient_id == ctx.user.id)
    ).scalar_one_or_none()
    if not existing:
        existing = Acknowledgement(email_id=email.id, recipient_id=ctx.user.id, acknowledged_at=utcnow())
        db.add(existing)
        append_audit(
            db,
            "email.acknowledged",
            actor_user_id=ctx.user.id,
            organization_id=ctx.organization.id,
            ip_address=client_ip(request),
            details={"email_id": email.id},
        )
        db.commit()
    return {"email_id": email.id, "acknowledged_at": existing.acknowledged_at.isoformat()}


@router.post("/{email_id}/folder")
def move_email_folder(
    email_id: int,
    payload: EmailFolderRequest,
    ctx: AuthContext = Depends(require_permission("email.read")),
    db: Session = Depends(get_db),
):
    email = db.get(Email, email_id)
    if not email or email.organization_id != ctx.organization.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Email not found")

    recip = db.execute(
        select(Recipient).where(Recipient.email_id == email.id, Recipient.recipient_id == ctx.user.id)
    ).scalar_one_or_none()
    if recip and email.status == "sent" and payload.folder in ("inbox", "archived", "trash"):
        recip.folder = payload.folder
        db.commit()
        return {"email_id": email.id, "folder": recip.folder}

    if email.sender_id == ctx.user.id and payload.folder in ("sent", "drafts", "archived", "trash"):
        email.sender_folder = payload.folder
        db.commit()
        return {"email_id": email.id, "folder": email.sender_folder}

    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid folder move for user")


@router.post("/{email_id}/revoke-burn")
def revoke_burn_access(
    email_id: int,
    request: Request,
    ctx: AuthContext = Depends(require_permission("email.send")),
    db: Session = Depends(get_db),
):
    email = db.get(Email, email_id)
    if not email or email.organization_id != ctx.organization.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Email not found")
    if email.sender_id != ctx.user.id and "alert.view" not in ctx.permissions:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to revoke email")

    email.burn_revoked = True
    append_audit(
        db,
        "email.burn_revoked",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=client_ip(request),
        details={"email_id": email.id},
    )
    db.commit()
    return {"email_id": email.id, "burn_revoked": True}


@router.post("/{email_id}/attachments", status_code=status.HTTP_201_CREATED)
async def upload_encrypted_attachment(
    email_id: int,
    request: Request,
    file: UploadFile = File(...),
    safe_filename: str = Form(...),
    content_type: str = Form("application/octet-stream"),
    nonce: str = Form(...),
    expected_sha256: str = Form(...),
    ctx: AuthContext = Depends(require_permission("email.send")),
    db: Session = Depends(get_db),
):
    email = db.get(Email, email_id)
    if not email or email.organization_id != ctx.organization.id or email.sender_id != ctx.user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot attach files to this email")

    cleaned_name, _ext = _sanitize_filename(safe_filename)
    blob = await file.read()
    if len(blob) == 0 or len(blob) > settings.max_attachment_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Attachment must be between 1 byte and {settings.max_attachment_bytes} bytes",
        )

    actual_hash = sha256_hex(blob)
    if actual_hash != expected_sha256.lower():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Attachment SHA-256 mismatch")

    storage_name = f"{secrets.token_hex(24)}.bin"
    dest = settings.attachments_dir / storage_name
    dest.write_bytes(blob)

    att = Attachment(
        email_id=email.id,
        safe_filename=cleaned_name,
        content_type=content_type[:100],
        size_bytes=len(blob),
        nonce=nonce[:64],
        storage_name=storage_name,
        sha256=actual_hash,
    )
    db.add(att)
    db.flush()
    append_audit(
        db,
        "attachment.upload",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=client_ip(request),
        details={"email_id": email.id, "attachment_id": att.id, "filename": cleaned_name, "sha256": actual_hash},
    )
    db.commit()
    return {
        "id": att.id,
        "safe_filename": att.safe_filename,
        "size_bytes": att.size_bytes,
        "sha256": att.sha256,
        "nonce": att.nonce,
    }


@att_router.get("/{att_id}")
def download_encrypted_attachment(
    att_id: int,
    request: Request,
    ctx: AuthContext = Depends(require_permission("email.read")),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    att = db.get(Attachment, att_id)
    if not att:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attachment not found")

    email = db.get(Email, att.email_id)
    if not email or email.organization_id != ctx.organization.id:
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=ip,
            resource=request.url.path,
            reason=f"cross-org attachment access {att_id}",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-organization access denied")

    if email.status != "sent" and email.sender_id != ctx.user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attachment not found")

    recip = db.execute(
        select(Recipient).where(Recipient.email_id == email.id, Recipient.recipient_id == ctx.user.id)
    ).scalar_one_or_none()
    is_sender = email.sender_id == ctx.user.id
    if not recip and not is_sender:
        record_access_violation(
            db,
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            ip=ip,
            resource=request.url.path,
            reason=f"unauthorized attachment access {att_id}",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized to access attachment")

    if _sync_expiry(email):
        db.commit()
    if recip and not is_sender:
        if email.burn_revoked:
            raise HTTPException(status_code=status.HTTP_410_GONE, detail="Burn-after-reading: attachment access revoked")
        if (
            email.burn_mode == "one_time"
            and recip.burn_consumed_at is not None
            and (utcnow() - recip.burn_consumed_at).total_seconds() > 60
        ):
            raise HTTPException(status_code=status.HTTP_410_GONE, detail="Burn-after-reading: attachment window expired")

    blob_path = (settings.attachments_dir / att.storage_name).resolve()
    if not blob_path.is_file() or blob_path.parent != settings.attachments_dir.resolve():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attachment data missing")

    blob = blob_path.read_bytes()
    actual_hash = sha256_hex(blob)
    if actual_hash != att.sha256:
        db.add(
            SecurityAlert(
                organization_id=ctx.organization.id,
                user_id=ctx.user.id,
                alert_type="attachment_integrity_failed",
                severity="critical",
                message=f"SHA-256 verification failed for attachment ID {att.id} ({att.safe_filename})",
                status="open",
            )
        )
        append_audit(
            db,
            "attachment.integrity_failed",
            actor_user_id=ctx.user.id,
            organization_id=ctx.organization.id,
            ip_address=ip,
            details={"attachment_id": att.id, "expected": att.sha256, "actual": actual_hash},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Integrity Failed: attachment hash mismatch")

    append_audit(
        db,
        "attachment.access",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=ip,
        details={"attachment_id": att.id, "email_id": email.id, "integrity": "Integrity Verified"},
    )
    db.commit()

    return Response(
        content=blob,
        media_type="application/octet-stream",
        headers={
            "X-Attachment-Sha256": att.sha256,
            "X-Attachment-Nonce": att.nonce or "",
            "X-Attachment-Filename": att.safe_filename,
            "X-Attachment-Content-Type": att.content_type,
            "X-Integrity-Status": "Integrity Verified",
            "Content-Disposition": f'attachment; filename="{att.safe_filename}.enc"',
        },
    )
