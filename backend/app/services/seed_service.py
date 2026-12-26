
"""Idempotent seed data: roles, permissions, and one demo organization."""

import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import (
    Department,
    Organization,
    Permission,
    Role,
    User,
    role_permissions,
)
from app.security.passwords import hash_secret
from app.services.audit_service import append_audit


ROLE_DEFS = {
    "super_admin": "Platform-wide administrator across all organizations",
    "org_admin": "Administrator of a single organization",
    "dept_admin": "Administrator of a single department",
    "employee": "Regular employee",
}

PERMISSION_DEFS = {
    "org.manage": "Manage organization settings",
    "user.approve": "Approve or reject registrations",
    "user.manage": "Manage employee accounts",
    "user.assign_department": "Assign employees to departments",
    "role.manage": "Manage roles and permissions",
    "email.send": "Send internal email",
    "email.read": "Read own email",
    "vault.access": "Access the Shadow Vault",
    "vault.lock": "Lock or unlock the vault (emergency lock)",
    "audit.view": "View audit logs",
    "alert.view": "View security alerts",
}

ROLE_PERMISSIONS = {
    "super_admin": list(PERMISSION_DEFS),
    "org_admin": [p for p in PERMISSION_DEFS if p != "org.manage"],
    "dept_admin": [
        "user.approve",
        "user.manage",
        "email.send",
        "email.read",
        "vault.access",
        "alert.view",
    ],
    "employee": [
        "email.send",
        "email.read",
        "vault.access",
    ],
}

DEFAULT_DEPARTMENTS = [
    ("Human Resources", "HR"),
    ("Information Technology", "IT"),
    ("Accounts", "ACC"),
    ("Administration", "ADMIN"),
]


def seed(db: Session) -> dict:
    """Create default roles, permissions, organization, departments and admin."""

    result = {
        "organization_created": False,
        "admin_created": False,
    }

    # Create permissions
    perms = {}

    for code, desc in PERMISSION_DEFS.items():
        permission = db.execute(
            select(Permission).where(Permission.code == code)
        ).scalar_one_or_none()

        if not permission:
            permission = Permission(
                code=code,
                description=desc,
            )
            db.add(permission)

        perms[code] = permission

    db.flush()

    # Create roles and assign permissions
    roles = {}

    for name, desc in ROLE_DEFS.items():
        role = db.execute(
            select(Role).where(Role.name == name)
        ).scalar_one_or_none()

        if not role:
            role = Role(
                name=name,
                description=desc,
            )
            db.add(role)
            db.flush()

            db.execute(
                role_permissions.insert(),
                [
                    {
                        "role_id": role.id,
                        "permission_id": perms[code].id,
                    }
                    for code in ROLE_PERMISSIONS[name]
                ],
            )

        roles[name] = role

    # Create organization if it does not exist
    org = db.execute(
        select(Organization).where(
            Organization.code == settings.seed_org_code
        )
    ).scalar_one_or_none()

    if not org:
        access_code = (
            settings.seed_org_access_code
            or secrets.token_urlsafe(9)
        )

        org = Organization(
            name=settings.seed_org_name,
            code=settings.seed_org_code,
            access_code_hash=hash_secret(access_code),
        )

        db.add(org)
        db.flush()

        for name, code in DEFAULT_DEPARTMENTS:
            db.add(
                Department(
                    organization_id=org.id,
                    name=name,
                    code=code,
                )
            )

        db.flush()

        append_audit(
            db,
            "system.seed",
            organization_id=org.id,
            details={"org": org.code},
        )

        result["organization_created"] = True

    # Create initial super admin if it does not exist
    admin_exists = db.execute(
        select(User).where(
            User.email == settings.seed_admin_email.lower()
        )
    ).scalar_one_or_none()

    if not admin_exists:
        admin_dept = db.execute(
            select(Department).where(
                Department.organization_id == org.id,
                Department.code == "ADMIN",
            )
        ).scalar_one_or_none()

        if admin_dept:
            admin_pw = (
                settings.seed_admin_password
                or secrets.token_urlsafe(12)
            )

            admin_user = User(
                organization_id=org.id,
                department_id=admin_dept.id,
                role_id=roles["super_admin"].id,
                employee_name="System Security Administrator",
                employee_id="ADMIN-001",
                designation="Chief Security Administrator",
                email=settings.seed_admin_email.lower(),
                password_hash=hash_secret(admin_pw),
                status="active",
            )

            db.add(admin_user)
            db.flush()

            append_audit(
                db,
                "system.seed_admin",
                actor_user_id=admin_user.id,
                organization_id=org.id,
                details={"email": admin_user.email},
            )

            result["admin_created"] = True

    db.commit()

    return result
