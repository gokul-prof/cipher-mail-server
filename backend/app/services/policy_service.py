"""Organization security policy helpers (sensitive-information handling)."""
from sqlalchemy.orm import Session

from app.models import OrgPolicy

SENSITIVE_POLICIES = ("warn", "require_confidential", "block")
OVERRIDE_ROLES = {"dept_admin", "org_admin", "super_admin"}  # "authorized users" for the block policy

POLICY_DESCRIPTIONS = {
    "warn": "Warn and require acknowledgement before sending sensitive content.",
    "require_confidential": "Sensitive content may only be sent as Confidential (watermarked).",
    "block": "Sensitive content is blocked for employees; admins may override with acknowledgement.",
}


def get_sensitive_policy(db: Session, organization_id: int) -> str:
    row = db.get(OrgPolicy, organization_id)
    return row.sensitive_policy if row else "warn"
