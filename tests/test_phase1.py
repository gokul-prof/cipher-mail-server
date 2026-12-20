import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError

from app.database import engine
from app.models import AuditLog, Department, Organization, Role, User
from app.security.passwords import hash_secret, verify_secret
from app.services.audit_service import append_audit, verify_chain

REQUIRED_TABLES = {
    "organizations", "departments", "users", "roles", "permissions", "user_keys", "emails", "recipients",
    "attachments", "email_signatures", "vault_items", "vault_access_logs", "honeypot_events", "login_attempts",
    "security_alerts", "audit_logs", "delivery_tracking", "read_tracking", "acknowledgements",
}


def test_all_required_tables_exist(client):
    assert REQUIRED_TABLES <= set(inspect(engine).get_table_names())


def test_foreign_keys_enforced(client):
    with engine.connect() as c:
        assert c.execute(text("PRAGMA foreign_keys")).scalar() == 1


def test_seed_data(client, db):
    assert {r.name for r in db.scalars(select(Role))} == {"super_admin", "org_admin", "dept_admin", "employee"}
    org = db.scalar(select(Organization))
    assert {d.code for d in db.scalars(select(Department).where(Department.organization_id == org.id))} == {"HR", "IT", "ACC", "ADMIN"}
    assert verify_secret(org.access_code_hash, "TEST-ACCESS-CODE")
    assert org.access_code_hash.startswith("$argon2id$")


def test_seed_is_idempotent(client, db):
    from app.services.seed_service import seed
    seed(db)
    assert len(db.scalars(select(Role)).all()) == 4
    assert len(db.scalars(select(Organization)).all()) == 1


def test_employee_id_unique_per_org_and_status_constraint(client, db):
    org = db.scalar(select(Organization)); dept = db.scalar(select(Department)); role = db.scalar(select(Role))
    def mk(email, status="pending"):
        return User(organization_id=org.id, department_id=dept.id, role_id=role.id, employee_name="A", employee_id="E1",
                    designation="X", email=email, password_hash=hash_secret("pw"), status=status)
    db.add(mk("a@demo.local")); db.commit()
    db.add(mk("b@demo.local")); 
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()
    db.add(User(organization_id=org.id, department_id=dept.id, role_id=role.id, employee_name="B", employee_id="E2",
                designation="X", email="c@demo.local", password_hash="x", status="hacked"))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_password_hash_is_argon2id():
    h = hash_secret("S3cret!")
    assert h.startswith("$argon2id$") and "S3cret!" not in h
    assert verify_secret(h, "S3cret!") and not verify_secret(h, "wrong")


def test_audit_chain_detects_tampering(client, db):
    for i in range(3):
        append_audit(db, "test.event", details={"n": i})
    db.commit()
    assert verify_chain(db) == (True, None)
    victim = db.scalars(select(AuditLog).where(AuditLog.event_type == "test.event").order_by(AuditLog.id)).all()[1]
    victim.details = '{"n":999}'
    db.commit()
    ok, bad_id = verify_chain(db)
    assert ok is False and bad_id == victim.id
    victim.details = '{"n":1}'  # restore so later tests see an intact chain
    db.commit()
    assert verify_chain(db)[0] is True


def test_health_endpoint_and_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body == {"status": "ok", "database": "connected"}  # public probe must leak nothing else
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"


def test_frontend_served_and_storage_not_exposed(client):
    assert client.get("/").status_code == 200
    assert client.get("/css/main.css").status_code == 200
    assert client.get("/storage/cipher_mail.db").status_code == 404
    assert client.get("/docs").status_code == 404  # docs disabled by default
