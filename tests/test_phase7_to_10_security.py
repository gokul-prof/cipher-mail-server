from fastapi.testclient import TestClient
from sqlalchemy import select

from app.main import app
from app.models import AuditLog, Department, HoneypotEvent, SecurityAlert, VaultAccessLog
from app.security.hashing import sha256_hex
from app.services.audit_service import verify_chain


def _csrf(c: TestClient) -> dict:
    return {"X-CSRF-Token": c.cookies.get("cipher_csrf", "")}


def _setup_user(c_admin: TestClient, emp_id: str, email: str, dept: str) -> TestClient:
    c = TestClient(app)
    r = c.post(
        "/api/auth/register",
        json={
            "employee_name": f"Sec {emp_id}",
            "employee_id": emp_id,
            "organization_code": "DEMO",
            "department_code": dept,
            "designation": "Staff",
            "email": email,
            "password": "Password#123",
            "organization_access_code": "TEST-ACCESS-CODE",
        },
    )
    assert r.status_code == 201
    uid = r.json()["id"]
    assert c_admin.post(f"/api/admin/users/{uid}/approve", headers=_csrf(c_admin)).status_code == 200
    assert c.post("/api/auth/login", json={"email": email, "password": "Password#123"}).status_code == 200
    return c


def test_shadow_vault_department_isolation_and_emergency_lock(client, db):
    with TestClient(app) as c_admin:
        assert c_admin.post("/api/auth/login", json={"email": "admin@demo.local", "password": "TestAdmin#2026!"}).status_code == 200
        c_hr = _setup_user(c_admin, "VLT-HR1", "vault.hr@demo.local", "HR")
        c_acc = _setup_user(c_admin, "VLT-ACC1", "vault.acc@demo.local", "ACC")

        with c_hr, c_acc:
            # Vault passphrase cannot match login password
            same_pw = c_hr.post("/api/vault/setup-passphrase", json={"passphrase": "Password#123"}, headers=_csrf(c_hr))
            assert same_pw.status_code == 400

            assert c_hr.post("/api/vault/setup-passphrase", json={"passphrase": "VaultHR#Secret!"}, headers=_csrf(c_hr)).status_code == 200
            assert c_acc.post("/api/vault/setup-passphrase", json={"passphrase": "VaultACC#Secret!"}, headers=_csrf(c_acc)).status_code == 200

            # Wrong passphrase 3 times generates vault unauthorized alert
            for _ in range(3):
                assert c_hr.post("/api/vault/unlock", json={"passphrase": "wrong"}, headers=_csrf(c_hr)).status_code == 401
            assert db.scalar(select(SecurityAlert).where(SecurityAlert.alert_type == "vault_unauthorized_access")) is not None

            # Unlock HR and ACC vaults
            assert c_hr.post("/api/vault/unlock", json={"passphrase": "VaultHR#Secret!"}, headers=_csrf(c_hr)).status_code == 200
            assert c_acc.post("/api/vault/unlock", json={"passphrase": "VaultACC#Secret!"}, headers=_csrf(c_acc)).status_code == 200

            # Store encrypted item in HR vault
            ct = "ZW5jcnlwdGVkLXZhdWx0LWRhdGE="
            item = c_hr.post(
                "/api/vault/items",
                json={"item_type": "note", "ciphertext": ct, "nonce": "salt:iv123456", "sha256": sha256_hex(ct)},
                headers=_csrf(c_hr),
            )
            assert item.status_code == 201

            # ACC user only sees ACC vault items, never HR items, and cannot query HR department_id
            hr_dept = db.scalar(select(Department).where(Department.code == "HR"))
            assert c_acc.get(f"/api/vault/items?department_id={hr_dept.id}").status_code == 403
            acc_items = c_acc.get("/api/vault/items").json()["items"]
            assert all(i["department_id"] != hr_dept.id for i in acc_items)

            # Emergency Vault Lock immediately blocks vault access (423)
            lock_res = c_admin.post(
                "/api/vault/emergency-lock",
                json={"reason": "Intrusion test"},
                headers=_csrf(c_admin),
            )
            assert lock_res.status_code == 200 and lock_res.json()["vault_locked"] is True
            assert c_hr.get("/api/vault/items").status_code == 423
            assert c_hr.post("/api/vault/unlock", json={"passphrase": "VaultHR#Secret!"}, headers=_csrf(c_hr)).status_code == 423
            assert db.scalar(select(VaultAccessLog).where(VaultAccessLog.action == "denied_locked")) is not None

            # Recovery requires valid admin password
            bad_rec = c_admin.post(
                "/api/vault/emergency-unlock",
                json={"admin_password": "wrong", "reason": "Test"},
                headers=_csrf(c_admin),
            )
            assert bad_rec.status_code == 401
            good_rec = c_admin.post(
                "/api/vault/emergency-unlock",
                json={"admin_password": "TestAdmin#2026!", "reason": "Verified clean"},
                headers=_csrf(c_admin),
            )
            assert good_rec.status_code == 200 and good_rec.json()["vault_locked"] is False


def test_honeypot_entropy_admin_metrics_and_audit_integrity(client, db):
    with TestClient(app) as c_admin:
        assert c_admin.post("/api/auth/login", json={"email": "admin@demo.local", "password": "TestAdmin#2026!"}).status_code == 200
        c_probe = _setup_user(c_admin, "HNY-1", "probe@demo.local", "IT")

        with c_probe:
            inbox = c_probe.get("/api/honeypot/inbox")
            assert inbox.status_code == 200
            assert inbox.json()["isolated"] is True
            msg = c_probe.get("/api/honeypot/messages/HONEY-EXEC-01")
            assert msg.status_code == 200
            att_dl = c_probe.get("/api/honeypot/attachment/HONEY-EXEC-01")
            assert att_dl.status_code == 200 and "SYNTHETIC DECOY ATTACHMENT" in att_dl.text

            assert db.scalar(select(HoneypotEvent).where(HoneypotEvent.decoy_reference == "HONEY-EXEC-01")) is not None
            assert db.scalar(select(SecurityAlert).where(SecurityAlert.alert_type == "honeypot_triggered")) is not None

            # Regular employee cannot manage roles/permissions
            assert c_probe.get("/api/admin/roles").status_code == 403

            # Entropy analysis: random vs repetitive
            import base64, os
            high = c_probe.post(
                "/api/security/entropy",
                json={"encoding": "base64", "sample": base64.b64encode(os.urandom(256)).decode()},
                headers=_csrf(c_probe),
            ).json()
            low = c_probe.post(
                "/api/security/entropy",
                json={"encoding": "utf8", "sample": "A" * 256},
                headers=_csrf(c_probe),
            ).json()
            assert high["bits_per_byte"] > 7.0
            assert low["bits_per_byte"] == 0.0

        # Admin metrics, roles/permissions & audit chain verification
        roles_res = c_admin.get("/api/admin/roles")
        assert roles_res.status_code == 200
        assert {r["name"] for r in roles_res.json()["roles"]} == {"super_admin", "org_admin", "dept_admin", "employee"}
        metrics = c_admin.get("/api/admin/metrics").json()
        assert metrics["honeypot_alerts"] >= 3
        assert metrics["audit_integrity"] == "Integrity Verified"
        assert verify_chain(db) == (True, None)

        # Tamper detection on live audit log
        last_log = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).first()
        orig_details = last_log.details
        last_log.details = '{"tampered":true}'
        db.commit()
        verify_res = c_admin.get("/api/admin/audit-verify").json()
        assert verify_res["intact"] is False
        assert verify_res["first_bad_record_id"] == last_log.id

        # Restore so chain stays healthy
        last_log.details = orig_details
        db.commit()
        assert verify_chain(db)[0] is True
