import os
from fastapi.testclient import TestClient
from sqlalchemy import select
from tests.test_phase3_to_6_mail_crypto import _b64, _csrf, _gen_identity, _wrap_cek
from app.config import settings
from app.main import app
from app.models import SecurityAlert, VaultItem
from app.security.hashing import sha256_hex
from tests.test_phase3_to_6_mail_crypto import _b64, _csrf, _gen_identity, _wrap_cek


def _register_and_approve(c_admin: TestClient, emp_id: str, email: str, dept: str = "IT", org_code: str = "DEMO", access_code: str = "TEST-ACCESS-CODE") -> tuple[TestClient, int]:
    c = TestClient(app)
    r = c.post(
        "/api/auth/register",
        json={
            "employee_name": f"Cov {emp_id}",
            "employee_id": emp_id,
            "organization_code": org_code,
            "department_code": dept,
            "designation": "Analyst",
            "email": email,
            "password": "Password#123",
            "organization_access_code": access_code,
        },
    )
    assert r.status_code == 201
    uid = r.json()["id"]
    assert c_admin.post(f"/api/admin/users/{uid}/approve", headers=_csrf(c_admin)).status_code == 200
    assert c.post("/api/auth/login", json={"email": email, "password": "Password#123"}).status_code == 200
    return c, uid


def test_draft_folders_filtering_and_manual_burn_revoke(client, db):
    with TestClient(app) as c_admin:
        assert c_admin.post("/api/auth/login", json={"email": "admin@demo.local", "password": "TestAdmin#2026!"}).status_code == 200
        c_sender, _sid = _register_and_approve(c_admin, "COV-S1", "cov.sender@demo.local")
        c_recip, rid = _register_and_approve(c_admin, "COV-R1", "cov.recip@demo.local")

        with c_sender, c_recip:
            sx_priv, se_priv, sx_pub, se_pub = _gen_identity()
            rx_priv, re_priv, rx_pub, re_pub = _gen_identity()
            sk = c_sender.post("/api/auth/keys", json={"x25519_public_key": sx_pub, "ed25519_public_key": se_pub}, headers=_csrf(c_sender)).json()
            c_recip.post("/api/auth/keys", json={"x25519_public_key": rx_pub, "ed25519_public_key": re_pub}, headers=_csrf(c_recip))

            org_id = c_sender.get("/api/auth/me").json()["organization"]["id"]
            sender_id = c_sender.get("/api/auth/me").json()["id"]
            cek = os.urandom(32)
            nonce_b64 = _b64(os.urandom(12))
            ct = _b64(b"encrypted-draft-v1")
            c_sha = sha256_hex(ct)
            sw = _wrap_cek(cek, sx_pub)
            rw = _wrap_cek(cek, rx_pub)

            # Save draft
            draft = c_sender.post(
                "/api/emails",
                json={
                    "status": "draft",
                    "ciphertext": ct,
                    "nonce": nonce_b64,
                    "ciphertext_sha256": c_sha,
                    "sender_wrapped_key": sw["wrapped_key"],
                    "sender_ephemeral_public_key": sw["ephemeral_public_key"],
                    "sender_wrap_nonce": sw["wrap_nonce"],
                    "priority": "normal",
                    "is_confidential": False,
                    "burn_mode": "none",
                    "recipients": [],
                },
                headers=_csrf(c_sender),
            )
            assert draft.status_code == 201
            draft_id = draft.json()["id"]
            assert len([e for e in c_sender.get("/api/emails?folder=drafts").json()["emails"] if e["id"] == draft_id]) == 1

            # Update draft and send as critical + confidential + manual burn
            ct2 = _b64(b"encrypted-sent-v2")
            c_sha2 = sha256_hex(ct2)
            sig_msg = f"CIPHERMAIL-SIG-v1|{org_id}|{sender_id}|{c_sha2}|{nonce_b64}".encode("utf-8")
            sig_b64 = _b64(se_priv.sign(sig_msg))
            upd = c_sender.put(
                f"/api/emails/{draft_id}",
                json={
                    "status": "sent",
                    "ciphertext": ct2,
                    "nonce": nonce_b64,
                    "ciphertext_sha256": c_sha2,
                    "sender_wrapped_key": sw["wrapped_key"],
                    "sender_ephemeral_public_key": sw["ephemeral_public_key"],
                    "sender_wrap_nonce": sw["wrap_nonce"],
                    "priority": "critical",
                    "is_confidential": True,
                    "burn_mode": "none",
                    "recipients": [{"recipient_id": rid, **rw}],
                    "signature": sig_b64,
                    "signer_key_id": sk["ed25519"]["id"],
                },
                headers=_csrf(c_sender),
            )
            assert upd.status_code == 200 and upd.json()["status"] == "sent"

            # Filter by priority & confidential
            crit = c_recip.get("/api/emails?priority=critical&confidential=true").json()["emails"]
            assert any(e["id"] == draft_id for e in crit)

            # Move to archived and trash
            assert c_recip.post(f"/api/emails/{draft_id}/folder", json={"folder": "archived"}, headers=_csrf(c_recip)).status_code == 200
            assert any(e["id"] == draft_id for e in c_recip.get("/api/emails?folder=archived").json()["emails"])
            assert c_recip.post(f"/api/emails/{draft_id}/folder", json={"folder": "trash"}, headers=_csrf(c_recip)).status_code == 200
            assert any(e["id"] == draft_id for e in c_recip.get("/api/emails?folder=trash").json()["emails"])

            # Manual sender revoke-burn blocks recipient read
            assert c_sender.post(f"/api/emails/{draft_id}/revoke-burn", headers=_csrf(c_sender)).status_code == 200
            assert c_recip.get(f"/api/emails/{draft_id}").status_code == 410


def test_unexpected_login_pattern_vault_attachments_and_admin_ops(client, db):
    with TestClient(app) as c_admin:
        assert c_admin.post("/api/auth/login", json={"email": "admin@demo.local", "password": "TestAdmin#2026!"}).status_code == 200
        c_u, uid = _register_and_approve(c_admin, "COV-U1", "cov.user@demo.local", dept="ACC")

        with c_u:
            # Login again with a different User-Agent -> unexpected_login_pattern alert
            c_u2 = TestClient(app)
            r2 = c_u2.post(
                "/api/auth/login",
                json={"email": "cov.user@demo.local", "password": "Password#123"},
                headers={"User-Agent": "SuspiciousCustomClient/9.9"},
            )
            assert r2.status_code == 200
            anom = db.scalar(
                select(SecurityAlert).where(
                    SecurityAlert.user_id == uid,
                    SecurityAlert.alert_type == "unexpected_login_pattern",
                )
            )
            assert anom is not None

            # Shadow Vault encrypted attachment upload, download, and disk tamper detection
            assert c_u.post("/api/vault/setup-passphrase", json={"passphrase": "VaultCov#Pass!"}, headers=_csrf(c_u)).status_code == 200
            assert c_u.post("/api/vault/unlock", json={"passphrase": "VaultCov#Pass!"}, headers=_csrf(c_u)).status_code == 200

            blob = b"encrypted-vault-blob-bytes"
            up = c_u.post(
                "/api/vault/items/attachment",
                files={"file": ("vault.bin", blob, "application/octet-stream")},
                data={
                    "metadata_ciphertext": "bWV0YQ==",
                    "metadata_nonce": "salt:iv1",
                    "blob_nonce": "salt:iv2",
                    "expected_blob_sha256": sha256_hex(blob),
                },
                headers=_csrf(c_u),
            )
            assert up.status_code == 201
            vid = up.json()["id"]

            dl = c_u.get(f"/api/vault/items/{vid}/blob")
            assert dl.status_code == 200 and dl.content == blob

            # Tamper vault blob on disk -> 409 Integrity Failed
            v_item = db.get(VaultItem, vid)
            v_path = settings.attachments_dir / v_item.storage_name
            v_path.write_bytes(b"CORRUPTED")
            assert c_u.get(f"/api/vault/items/{vid}/blob").status_code == 409
            v_path.write_bytes(blob)

        # Admin operations: resolve alert, reassign department, view logs, update role permissions
        assert c_admin.post(f"/api/admin/alerts/{anom.id}/resolve", json={"status": "resolved"}, headers=_csrf(c_admin)).status_code == 200
        assert c_admin.patch(f"/api/admin/users/{uid}", json={"department_code": "IT", "status": "suspended"}, headers=_csrf(c_admin)).status_code == 200
        assert c_admin.get("/api/admin/audit-logs").status_code == 200
        assert c_admin.get("/api/admin/honeypot-events").status_code == 200
        assert c_admin.get("/api/admin/login-attempts").status_code == 200
        assert c_admin.get("/api/admin/vault-logs").status_code == 200

        # Restore dept_admin permissions cleanly after testing PUT /roles/{role}/permissions
        orig_perms = [r for r in c_admin.get("/api/admin/roles").json()["roles"] if r["name"] == "dept_admin"][0]["permissions"]
        upd_perm = c_admin.put(
            "/api/admin/roles/dept_admin/permissions",
            json={"permissions": orig_perms},
            headers=_csrf(c_admin),
        )
        assert upd_perm.status_code == 200
