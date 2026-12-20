"""Authentication, registration validation, login monitoring, lockout, and session management."""
import re
import secrets
from datetime import timedelta

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AuditLog, Department, LoginAttempt, Organization, Role, SecurityAlert, User, UserSession
from app.security.hashing import sha256_hex
from app.security.passwords import hash_secret, verify_secret
from app.services.audit_service import append_audit
from app.utils.time import utcnow

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_EMP_ID_RE = re.compile(r"^[A-Za-z0-9_-]{2,50}$")


def validate_password_strength(password: str) -> None:
    if len(password) < 8 or len(password) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be between 8 and 128 characters",
        )
    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must include at least 3 of: uppercase, lowercase, digit, symbol",
        )


def register_employee(
    db: Session,
    *,
    employee_name: str,
    employee_id: str,
    organization_code: str,
    department_code: str,
    designation: str,
    email: str,
    password: str,
    organization_access_code: str,
    ip: str,
) -> User:
    clean_email = email.strip().lower()
    clean_emp_id = employee_id.strip()
    clean_name = employee_name.strip()
    clean_designation = designation.strip()

    if not _EMAIL_RE.match(clean_email):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid official email format")
    if not _EMP_ID_RE.match(clean_emp_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Employee ID must be 2-50 alphanumeric, underscore, or hyphen characters",
        )
    if len(clean_name) < 2 or len(clean_designation) < 2:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Name and designation are required")

    validate_password_strength(password)

    org = db.execute(
        select(Organization).where(Organization.code == organization_code.strip().upper())
    ).scalar_one_or_none()
    if not org or org.status != "active":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid organization")

    window_start = utcnow() - timedelta(minutes=15)
    recent_bad_codes = db.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(
            AuditLog.event_type == "auth.register_bad_access_code",
            AuditLog.ip_address == ip,
            AuditLog.created_at >= window_start,
        )
    ) or 0
    if recent_bad_codes >= settings.max_failed_login_attempts:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many invalid Organization Access Code attempts. Try again later.",
        )

    if not verify_secret(org.access_code_hash, organization_access_code):
        if recent_bad_codes + 1 >= settings.max_failed_login_attempts and not db.execute(
            select(SecurityAlert).where(
                SecurityAlert.organization_id == org.id,
                SecurityAlert.alert_type == "access_code_bruteforce",
                SecurityAlert.status == "open",
                SecurityAlert.created_at >= window_start,
            )
        ).first():
            db.add(
                SecurityAlert(
                    organization_id=org.id,
                    alert_type="access_code_bruteforce",
                    severity="high",
                    message=f"Repeated invalid Organization Access Code attempts during registration from IP {ip}",
                    status="open",
                )
            )
        append_audit(
            db,
            "auth.register_bad_access_code",
            organization_id=org.id,
            ip_address=ip,
            details={"email": clean_email, "employee_id": clean_emp_id},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Organization Access Code")

    dept = db.execute(
        select(Department).where(
            Department.organization_id == org.id,
            Department.code == department_code.strip().upper(),
        )
    ).scalar_one_or_none()
    if not dept:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid department for organization")

    if db.execute(select(User).where(User.email == clean_email)).scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Official email already registered")

    if db.execute(
        select(User).where(User.organization_id == org.id, User.employee_id == clean_emp_id)
    ).scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Employee ID already exists in organization")

    employee_role = db.execute(select(Role).where(Role.name == "employee")).scalar_one()

    user = User(
        organization_id=org.id,
        department_id=dept.id,
        role_id=employee_role.id,
        employee_name=clean_name,
        employee_id=clean_emp_id,
        designation=clean_designation,
        email=clean_email,
        password_hash=hash_secret(password),
        status="pending",
    )
    db.add(user)
    db.flush()

    append_audit(
        db,
        "user.register",
        actor_user_id=user.id,
        organization_id=org.id,
        ip_address=ip,
        details={"employee_id": clean_emp_id, "department": dept.code, "status": "pending"},
    )
    db.commit()
    db.refresh(user)
    return user


def _record_failed_login(
    db: Session,
    *,
    email_attempted: str,
    user: User | None,
    ip: str,
    ua: str,
    reason: str,
) -> None:
    now = utcnow()
    org_id = user.organization_id if user else None
    db.add(
        LoginAttempt(
            email_attempted=email_attempted,
            user_id=user.id if user else None,
            organization_id=org_id,
            success=False,
            failure_reason=reason,
            ip_address=ip,
            user_agent=ua,
            created_at=now,
        )
    )
    append_audit(
        db,
        "auth.login_failed",
        actor_user_id=user.id if user else None,
        organization_id=org_id,
        ip_address=ip,
        details={"email": email_attempted, "reason": reason},
    )

    # Check IP-level password spray across recent 15-minute window
    window_start = now - timedelta(minutes=15)
    ip_failures = db.scalar(
        select(func.count())
        .select_from(LoginAttempt)
        .where(
            LoginAttempt.ip_address == ip,
            LoginAttempt.success.is_(False),
            LoginAttempt.created_at >= window_start,
        )
    )
    if org_id and (ip_failures or 0) + 1 >= settings.max_failed_login_attempts:
        existing_spray = db.execute(
            select(SecurityAlert).where(
                SecurityAlert.organization_id == org_id,
                SecurityAlert.alert_type == "suspicious_login_burst",
                SecurityAlert.status == "open",
                SecurityAlert.created_at >= window_start,
            )
        ).scalar_one_or_none()
        if not existing_spray:
            db.add(
                SecurityAlert(
                    organization_id=org_id,
                    user_id=user.id if user else None,
                    alert_type="suspicious_login_burst",
                    severity="high",
                    message=f"Repeated failed login attempts detected from IP {ip} ({(ip_failures or 0) + 1} failures in 15m)",
                    status="open",
                )
            )
    db.commit()


def authenticate_user(
    db: Session,
    *,
    email: str,
    password: str,
    ip: str,
    ua: str,
) -> tuple[User, UserSession, str]:
    """Authenticate employee, monitor attempts, enforce lockouts, and create revocable session."""
    clean_email = email.strip().lower()
    now = utcnow()
    user = db.execute(select(User).where(User.email == clean_email)).scalar_one_or_none()

    if not user:
        _record_failed_login(db, email_attempted=clean_email, user=None, ip=ip, ua=ua, reason="unknown_email")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if user.locked_until and user.locked_until <= now:
        user.failed_attempts = 0  # lock expired: start a fresh attempt window
        user.locked_until = None

    if user.locked_until and user.locked_until > now:
        _record_failed_login(db, email_attempted=clean_email, user=user, ip=ip, ua=ua, reason="account_locked")
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to repeated failed login attempts",
        )

    if not verify_secret(user.password_hash, password):
        user.failed_attempts += 1
        if user.failed_attempts >= settings.max_failed_login_attempts:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            db.add(
                SecurityAlert(
                    organization_id=user.organization_id,
                    user_id=user.id,
                    alert_type="brute_force_lockout",
                    severity="high",
                    message=(
                        f"Account {user.email} automatically locked for {settings.lockout_minutes} minutes "
                        f"after {user.failed_attempts} failed login attempts from {ip}"
                    ),
                    status="open",
                )
            )
            append_audit(
                db,
                "auth.account_locked",
                actor_user_id=user.id,
                organization_id=user.organization_id,
                ip_address=ip,
                details={"failed_attempts": user.failed_attempts},
            )
        _record_failed_login(db, email_attempted=clean_email, user=user, ip=ip, ua=ua, reason="bad_password")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if user.status == "pending":
        _record_failed_login(db, email_attempted=clean_email, user=user, ip=ip, ua=ua, reason="pending_approval")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is pending administrator approval",
        )
    if user.status not in ("approved", "active"):
        _record_failed_login(db, email_attempted=clean_email, user=user, ip=ip, ua=ua, reason=f"status_{user.status}")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account is {user.status} and cannot sign in",
        )

    # Check for unexpected login patterns compared to prior successful logins
    prior_success = db.execute(
        select(LoginAttempt)
        .where(LoginAttempt.user_id == user.id, LoginAttempt.success.is_(True))
        .order_by(LoginAttempt.id.desc())
        .limit(5)
    ).scalars().all()
    if prior_success:
        known_ips = {a.ip_address for a in prior_success if a.ip_address}
        known_uas = {a.user_agent for a in prior_success if a.user_agent}
        anomalies = []
        if known_ips and ip not in known_ips:
            anomalies.append(f"new IP {ip}")
        if known_uas and ua and ua not in known_uas:
            anomalies.append("new browser/device signature")
        if user.failed_attempts >= 2:
            anomalies.append(f"preceded by {user.failed_attempts} failed attempts")
        if anomalies:
            db.add(
                SecurityAlert(
                    organization_id=user.organization_id,
                    user_id=user.id,
                    alert_type="unexpected_login_pattern",
                    severity="medium",
                    message=f"Unexpected login pattern for {user.email}: {', '.join(anomalies)}",
                    status="open",
                )
            )

    if user.status == "approved":
        user.status = "active"
    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    db.add(
        LoginAttempt(
            email_attempted=clean_email,
            user_id=user.id,
            organization_id=user.organization_id,
            success=True,
            failure_reason=None,
            ip_address=ip,
            user_agent=ua,
            created_at=now,
        )
    )

    raw_session_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    session = UserSession(
        user_id=user.id,
        token_hash=sha256_hex(raw_session_token),
        csrf_token=csrf_token,
        ip_address=ip,
        user_agent=ua,
        expires_at=now + timedelta(hours=settings.session_ttl_hours),
        created_at=now,
    )
    db.add(session)
    append_audit(
        db,
        "auth.login",
        actor_user_id=user.id,
        organization_id=user.organization_id,
        ip_address=ip,
        details={"email": user.email},
    )
    db.commit()
    db.refresh(session)
    return user, session, raw_session_token


def revoke_session(db: Session, session: UserSession, user: User, ip: str) -> None:
    session.revoked_at = utcnow()
    append_audit(
        db,
        "auth.logout",
        actor_user_id=user.id,
        organization_id=user.organization_id,
        ip_address=ip,
        details={"email": user.email},
    )
    db.commit()
