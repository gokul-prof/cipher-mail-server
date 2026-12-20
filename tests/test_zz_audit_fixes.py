"""Regression tests for issues found in the full spec audit. Runs last (alphabetical) because the
access-code throttle test intentionally exhausts the per-IP registration budget."""
import os

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.main import app
from app.models import SecurityAlert, User
from app.security.hashing import sha256_hex
from tests.test_phase3_to_6_mail_crypto import _b64, _create_approved_user, _csrf, _gen_identity, _wrap_cek

PW = "Password#123"


def _admin() -> TestClient:
    c = TestClient(app)
    assert c.post("/api/auth/login", json={"email": "admin@demo.local", "password": "TestAdmin#2026!"}).status_code == 200
    return c


def _draft_payload(recipient_id, recipient_x_pub, status="draft"):
    ct = _b64(os.urandom(48))
    return {
        "status": status,
        "ciphertext": ct,
        "nonce": _b64(os.urandom(12)),
        "ciphertext_sha256": sha256_hex(ct),
        "priority": "normal",
        "recipients": [{"recipient_id": recipient_id, **_wrap_cek(os.urandom(32), recipient_x_pub)}],
    }


def test_health_is_minimal_and_public(client):
    assert client.get("/api/health").json() == {"status": "ok", "database": "connected"}


def test_draft_is_private_to_sender():
    c_admin = _admin()
    c_a, _ = _create_approved_user(c_admin, "FIX-A1", "fix.a1@demo.local")
    c_b, b_id = _create_approved_user(c_admin, "FIX-B1", "fix.b1@demo.local")
    _bx, _, b_pub, _ = _gen_identity()
    r = c_a.post("/api/emails", json=_draft_payload(b_id, b_pub), headers=_csrf(c_a))
    assert r.status_code == 201
    eid = r.json()["id"]
    assert c_b.get(f"/api/emails/{eid}").status_code == 404  # recipient must NOT read a draft
    assert c_b.post(f"/api/emails/{eid}/acknowledge", headers=_csrf(c_b)).status_code == 403
    assert all(m["id"] != eid for m in c_b.get("/api/emails").json()["emails"]) if "emails" in c_b.get("/api/emails").json() else True
    assert c_a.get(f"/api/emails/{eid}").status_code == 200  # sender still can


def test_oversized_ciphertext_rejected():
    c_admin = _admin()
    c_a, a_id = _create_approved_user(c_admin, "FIX-A2", "fix.a2@demo.local")
    _bx, _, a_pub, _ = _gen_identity()
    payload = _draft_payload(a_id, a_pub)
    payload["ciphertext"] = "A" * 4_000_001
    assert c_a.post("/api/emails", json=payload, headers=_csrf(c_a)).status_code == 422


def test_admin_cannot_manage_equal_or_higher_roles():
    c_admin = _admin()
    c_da, da_id = _create_approved_user(c_admin, "FIX-DA1", "fix.da1@demo.local")
    _c_da2, da2_id = _create_approved_user(c_admin, "FIX-DA2", "fix.da2@demo.local")
    _c_oa, oa_id = _create_approved_user(c_admin, "FIX-OA1", "fix.oa1@demo.local")
    _c_emp, emp_id = _create_approved_user(c_admin, "FIX-EMP1", "fix.emp1@demo.local")
    for uid, role in ((da_id, "dept_admin"), (da2_id, "dept_admin"), (oa_id, "org_admin")):
        assert c_admin.patch(f"/api/admin/users/{uid}", json={"role_name": role}, headers=_csrf(c_admin)).status_code == 200

    # Dept admin (same department) must not suspend an org admin or a peer dept admin
    assert c_da.patch(f"/api/admin/users/{oa_id}", json={"status": "suspended"}, headers=_csrf(c_da)).status_code == 403
    assert c_da.patch(f"/api/admin/users/{da2_id}", json={"status": "suspended"}, headers=_csrf(c_da)).status_code == 403
    # ...but can still manage a regular employee in own department
    assert c_da.patch(f"/api/admin/users/{emp_id}", json={"status": "suspended"}, headers=_csrf(c_da)).status_code == 200


def test_dept_admin_only_sees_own_department_alerts(db):
    c_admin = _admin()
    c_da, da_id = _create_approved_user(c_admin, "FIX-DA3", "fix.da3@demo.local", dept="IT")
    assert c_admin.patch(f"/api/admin/users/{da_id}", json={"role_name": "dept_admin"}, headers=_csrf(c_admin)).status_code == 200
    _c_hr, hr_id = _create_approved_user(c_admin, "FIX-HR1", "fix.hr1@demo.local", dept="HR")
    _c_it, it_id = _create_approved_user(c_admin, "FIX-IT1", "fix.it1@demo.local", dept="IT")
    for email in ("fix.hr1@demo.local", "fix.it1@demo.local"):
        for _ in range(5):  # triggers brute_force_lockout alert for that user
            TestClient(app).post("/api/auth/login", json={"email": email, "password": "wrong-Pass-1"})

    alerts = c_da.get("/api/admin/alerts").json()["alerts"]
    user_ids = {a["user_id"] for a in alerts}
    assert it_id in user_ids
    assert hr_id not in user_ids  # other department's alerts hidden from a Department Admin
    hr_alert = db.scalars(select(SecurityAlert).where(SecurityAlert.user_id == hr_id)).first()
    assert c_da.post(f"/api/admin/alerts/{hr_alert.id}/resolve", json={"status": "resolved"}, headers=_csrf(c_da)).status_code == 403
    # Org-level admin still sees everything
    assert hr_id in {a["user_id"] for a in c_admin.get("/api/admin/alerts").json()["alerts"]}


def test_lockout_counter_resets_after_expiry(db):
    from datetime import timedelta
    from app.utils.time import utcnow
    c_admin = _admin()
    _c, uid = _create_approved_user(c_admin, "FIX-LK1", "fix.lk1@demo.local")
    u = db.get(User, uid)
    u.failed_attempts, u.locked_until = 5, utcnow() - timedelta(minutes=1)  # lock already expired
    db.commit()
    assert TestClient(app).post("/api/auth/login", json={"email": "fix.lk1@demo.local", "password": "bad"}).status_code == 401
    db.expire_all()
    u = db.get(User, uid)
    assert u.failed_attempts == 1 and u.locked_until is None  # fresh window, not instantly re-locked


def test_vault_passphrase_bruteforce_is_throttled():
    c_admin = _admin()
    c_u, _ = _create_approved_user(c_admin, "FIX-V1", "fix.v1@demo.local")
    assert c_u.post("/api/vault/setup-passphrase", json={"passphrase": "Vault#Phrase-2026"}, headers=_csrf(c_u)).status_code == 200
    for _ in range(5):
        assert c_u.post("/api/vault/unlock", json={"passphrase": "nope-nope-1"}, headers=_csrf(c_u)).status_code == 401
    # even the CORRECT passphrase is refused while throttled
    assert c_u.post("/api/vault/unlock", json={"passphrase": "Vault#Phrase-2026"}, headers=_csrf(c_u)).status_code == 429


def test_zz_access_code_bruteforce_is_throttled(db):
    body = {
        "employee_name": "Mallory", "employee_id": "MAL-1", "organization_code": "DEMO", "department_code": "IT",
        "designation": "Tester", "email": "mallory@demo.local", "password": PW, "organization_access_code": "GUESS-0000",
    }
    codes = [TestClient(app).post("/api/auth/register", json=body).status_code for _ in range(8)]
    assert codes[-1] == 429 and 403 in codes
    # even the correct code is refused while throttled
    good = dict(body, organization_access_code="TEST-ACCESS-CODE")
    assert TestClient(app).post("/api/auth/register", json=good).status_code == 429
    assert db.scalars(select(SecurityAlert).where(SecurityAlert.alert_type == "access_code_bruteforce")).first()

