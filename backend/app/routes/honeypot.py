"""Isolated Honeypot & Decoy Inbox routes. Never touches genuine Email or Vault tables."""
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import HoneypotEvent, SecurityAlert
from app.security.dependencies import AuthContext, client_ip, get_auth_context, user_agent
from app.services.audit_service import append_audit

router = APIRouter(prefix="/api/honeypot", tags=["honeypot"])

# Synthetic decoy lures completely isolated from genuine employee data.
_DECOY_MESSAGES = {
    "HONEY-EXEC-01": {
        "ref": "HONEY-EXEC-01",
        "from": "cfo-office-archive@decoy.internal",
        "subject": "Q4 Wire Authorization & Treasury Swift Override",
        "classification": "CONFIDENTIAL-DECOY",
        "received_at": "2026-11-18T09:14:00Z",
        "body": (
            "[SYNTHETIC DECOY RECORD]\n"
            "Treasury Batch #88412 - Authorization token: DECOY-TOKEN-0000-XXXX.\n"
            "Note: This decoy environment is monitored for unauthorized probing."
        ),
        "fake_attachment": "Q4_Wire_Schedule_Decoy.csv",
    },
    "HONEY-CRED-02": {
        "ref": "HONEY-CRED-02",
        "from": "legacy-ops@decoy.internal",
        "subject": "Legacy Root SSH & Service Key Export (Deprecated)",
        "classification": "RESTRICTED-DECOY",
        "received_at": "2026-11-22T17:42:00Z",
        "body": (
            "[SYNTHETIC DECOY RECORD]\n"
            "Host: 10.254.0.99 (retired honeypot node)\n"
            "KeyRef: DECOY-SSH-KEY-FINGERPRINT-INVALID"
        ),
        "fake_attachment": "legacy_keys_decoy.txt",
    },
    "HONEY-PAYROLL-03": {
        "ref": "HONEY-PAYROLL-03",
        "from": "payroll-export@decoy.internal",
        "subject": "Executive Bonus & Compensation Adjustment Matrix",
        "classification": "PRIVATE-DECOY",
        "received_at": "2026-12-01T11:05:00Z",
        "body": (
            "[SYNTHETIC DECOY RECORD]\n"
            "Synthetic payroll sample record for intrusion detection telemetry."
        ),
        "fake_attachment": None,
    },
}


def _record_honeypot_hit(db: Session, ctx: AuthContext, request: Request, decoy_ref: str, action: str) -> None:
    ip = client_ip(request)
    ua = user_agent(request)
    db.add(
        HoneypotEvent(
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            decoy_reference=decoy_ref,
            action=action,
            ip_address=ip,
            user_agent=ua,
        )
    )
    db.add(
        SecurityAlert(
            organization_id=ctx.organization.id,
            user_id=ctx.user.id,
            alert_type="honeypot_triggered",
            severity="critical",
            message=f"Honeypot trap '{decoy_ref}' ({action}) triggered by {ctx.user.email} from {ip}",
            status="open",
        )
    )
    append_audit(
        db,
        "honeypot.triggered",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=ip,
        details={"decoy_reference": decoy_ref, "action": action},
    )
    db.commit()


@router.get("/inbox")
def decoy_inbox(
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    _record_honeypot_hit(db, ctx, request, "DECOY-INBOX-ROOT", "list_decoy_inbox")
    return {
        "isolated": True,
        "notice": "Decoy environment isolated from genuine employee emails. Access has been logged and alerted.",
        "messages": [
            {
                "ref": m["ref"],
                "from": m["from"],
                "subject": m["subject"],
                "classification": m["classification"],
                "received_at": m["received_at"],
                "fake_attachment": m["fake_attachment"],
            }
            for m in _DECOY_MESSAGES.values()
        ],
    }


@router.get("/messages/{decoy_ref}")
def decoy_message_detail(
    decoy_ref: str,
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    item = _DECOY_MESSAGES.get(decoy_ref)
    if not item:
        _record_honeypot_hit(db, ctx, request, decoy_ref[:100], "probe_unknown_decoy")
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Decoy record not found")

    _record_honeypot_hit(db, ctx, request, decoy_ref, "read_decoy_message")
    return item


@router.get("/attachment/{decoy_ref}")
def decoy_attachment_download(
    decoy_ref: str,
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    from fastapi.responses import Response

    item = _DECOY_MESSAGES.get(decoy_ref)
    if not item or not item.get("fake_attachment"):
        _record_honeypot_hit(db, ctx, request, decoy_ref[:100], "probe_unknown_decoy_attachment")
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Decoy attachment not found")

    _record_honeypot_hit(db, ctx, request, decoy_ref, "download_decoy_attachment")
    synthetic_bytes = (
        f"# SYNTHETIC DECOY ATTACHMENT ({item['fake_attachment']})\n"
        f"# Isolated honeypot telemetry event logged.\n"
    ).encode("utf-8")
    return Response(
        content=synthetic_bytes,
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="{item["fake_attachment"]}"'},
    )
