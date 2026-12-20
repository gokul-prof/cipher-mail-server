"""Organization security policy endpoints."""
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import OrgPolicy
from app.security.dependencies import AuthContext, client_ip, get_auth_context, require_permission
from app.services.audit_service import append_audit
from app.services.policy_service import OVERRIDE_ROLES, POLICY_DESCRIPTIONS, get_sensitive_policy
from app.utils.time import utcnow

router = APIRouter(prefix="/api/policy", tags=["policy"])


class PolicyUpdate(BaseModel):
    sensitive_policy: Literal["warn", "require_confidential", "block"]


def _view(db: Session, ctx: AuthContext) -> dict:
    policy = get_sensitive_policy(db, ctx.organization.id)
    return {
        "sensitive_policy": policy,
        "description": POLICY_DESCRIPTIONS[policy],
        "can_override": ctx.role.name in OVERRIDE_ROLES,
    }


@router.get("")
def read_policy(ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    return _view(db, ctx)


@router.put("")
def update_policy(
    payload: PolicyUpdate,
    request: Request,
    ctx: AuthContext = Depends(require_permission("role.manage")),
    db: Session = Depends(get_db),
):
    row = db.get(OrgPolicy, ctx.organization.id)
    old = row.sensitive_policy if row else "warn"
    if row:
        row.sensitive_policy, row.updated_by, row.updated_at = payload.sensitive_policy, ctx.user.id, utcnow()
    else:
        db.add(OrgPolicy(organization_id=ctx.organization.id, sensitive_policy=payload.sensitive_policy,
                         updated_by=ctx.user.id))
    append_audit(
        db,
        "admin.policy_updated",
        actor_user_id=ctx.user.id,
        organization_id=ctx.organization.id,
        ip_address=client_ip(request),
        details={"sensitive_policy": {"from": old, "to": payload.sensitive_policy}},
    )
    db.commit()
    return _view(db, ctx)
