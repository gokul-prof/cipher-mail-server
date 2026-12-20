"""Tamper-evident audit logging using a SHA-256 hash chain."""
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditLog
from app.security.hashing import sha256_hex
from app.utils.time import utcnow

GENESIS_HASH = "0" * 64


def _canonical(record: AuditLog) -> str:
    return json.dumps(
        {
            "id": record.id,
            "org": record.organization_id,
            "actor": record.actor_user_id,
            "event": record.event_type,
            "details": record.details,
            "ip": record.ip_address,
            "at": record.created_at.isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _compute(prev_hash: str, record: AuditLog) -> str:
    return sha256_hex(prev_hash + _canonical(record))


def append_audit(db: Session, event_type: str, *, actor_user_id: int | None = None,
                 organization_id: int | None = None, ip_address: str | None = None,
                 details: dict | None = None) -> AuditLog:
    last = db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).scalar_one_or_none()
    record = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        event_type=event_type,
        details=json.dumps(details or {}, sort_keys=True, separators=(",", ":")),
        ip_address=ip_address,
        created_at=utcnow(),
        prev_hash=last.record_hash if last else GENESIS_HASH,
        record_hash=f"pending-{utcnow().timestamp()}",
    )
    db.add(record)
    db.flush()  # assigns record.id, which is part of the hashed content
    record.record_hash = _compute(record.prev_hash, record)
    db.flush()
    return record


def verify_chain(db: Session) -> tuple[bool, int | None]:
    """Returns (is_intact, id_of_first_bad_record)."""
    prev = GENESIS_HASH
    for rec in db.execute(select(AuditLog).order_by(AuditLog.id)).scalars():
        if rec.prev_hash != prev or rec.record_hash != _compute(prev, rec):
            return False, rec.id
        prev = rec.record_hash
    return True, None
