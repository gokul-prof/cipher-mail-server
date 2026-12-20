import base64
from datetime import timedelta
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.main import app
from app.models import Attachment, Email
from app.security.hashing import sha256_hex
from app.utils.time import utcnow


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


def _csrf(c: TestClient) -> dict:
    return {"X-CSRF-Token": c.cookies.get("cipher_csrf", "")}


def _gen_identity():
    x_priv = X25519PrivateKey.generate()
    e_priv = Ed25519PrivateKey.generate()
    x_pub_b64 = _b64(x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    e_pub_b64 = _b64(e_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    return x_priv, e_priv, x_pub_b64, e_pub_b64


def _wrap_cek(cek: bytes, recipient_x25519_pub_b64: str) -> dict:
    eph = X25519PrivateKey.generate()
    eph_pub_raw = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    recip_pub = X25519PublicKey.from_public_bytes(_unb64(recipient_x25519_pub_b64))
    shared = eph.exchange(recip_pub)
    wrapping_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw,
        info=b"CipherMail-KeyWrap-v1",
    ).derive(shared)
    nonce = os.urandom(12)
    wrapped = AESGCM(wrapping_key).encrypt(nonce, cek, None)
    return {
        "wrapped_key": _b64(wrapped),
        "ephemeral_public_key": _b64(eph_pub_raw),
        "wrap_nonce": _b64(nonce),
    }


def _unwrap_cek(wrap_info: dict, x_priv: X25519PrivateKey) -> bytes:
    eph_pub_raw = _unb64(wrap_info["ephemeral_public_key"])
    shared = x_priv.exchange(X25519PublicKey.from_public_bytes(eph_pub_raw))
    wrapping_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw,
        info=b"CipherMail-KeyWrap-v1",
    ).derive(shared)
    return AESGCM(wrapping_key).decrypt(_unb64(wrap_info["wrap_nonce"]), _unb64(wrap_info["wrapped_key"]), None)


def _create_approved_user(c_admin: TestClient, emp_id: str, email: str, dept: str = "IT") -> tuple[TestClient, int]:
    c_u = TestClient(app)
    r = c_u.post(
        "/api/auth/register",
        json={
            "employee_name": f"User {emp_id}",
            "employee_id": emp_id,
            "organization_code": "DEMO",
            "department_code": dept,
            "designation": "Analyst",
            "email": email,
            "password": "Password#123",
            "organization_access_code": "TEST-ACCESS-CODE",
        },
    )
    assert r.status_code == 201
    uid = r.json()["id"]
    assert c_admin.post(f"/api/admin/users/{uid}/approve", headers=_csrf(c_admin)).status_code == 200
    assert c_u.post("/api/auth/login", json={"email": email, "password": "Password#123"}).status_code == 200
    return c_u, uid


def test_e2ee_signature_attachments_tracking_and_burn(client, db):
    with TestClient(app) as c_admin:
        assert c_admin.post("/api/auth/login", json={"email": "admin@demo.local", "password": "TestAdmin#2026!"}).status_code == 200
        c_alice, alice_id = _create_approved_user(c_admin, "E2EE-A1", "alice.e2ee@demo.local")
        c_bob, bob_id = _create_approved_user(c_admin, "E2EE-B1", "bob.e2ee@demo.local")
        c_eve, _eve_id = _create_approved_user(c_admin, "E2EE-E1", "eve.e2ee@demo.local")

        with c_alice, c_bob, c_eve:
            ax_priv, ae_priv, ax_pub, ae_pub = _gen_identity()
            bx_priv, _be_priv, bx_pub, be_pub = _gen_identity()

            ak = c_alice.post("/api/auth/keys", json={"x25519_public_key": ax_pub, "ed25519_public_key": ae_pub}, headers=_csrf(c_alice))
            assert ak.status_code == 200
            alice_ed_key_id = ak.json()["ed25519"]["id"]
            org_id = c_alice.get("/api/auth/me").json()["organization"]["id"]

            bk = c_bob.post("/api/auth/keys", json={"x25519_public_key": bx_pub, "ed25519_public_key": be_pub}, headers=_csrf(c_bob))
            assert bk.status_code == 200

            # Encrypt email locally using AES-256-GCM + X25519 + HKDF + Ed25519
            cek = os.urandom(32)
            nonce = os.urandom(12)
            plaintext_env = json.dumps({"subject": "TOP SECRET BRIEF", "body": "Zero plaintext on server"}).encode("utf-8")
            ciphertext_b64 = _b64(AESGCM(cek).encrypt(nonce, plaintext_env, None))
            nonce_b64 = _b64(nonce)
            c_sha = sha256_hex(ciphertext_b64)
            sig_input = f"CIPHERMAIL-SIG-v1|{org_id}|{alice_id}|{c_sha}|{nonce_b64}".encode("utf-8")
            sig_b64 = _b64(ae_priv.sign(sig_input))

            bob_wrap = _wrap_cek(cek, bx_pub)
            sender_wrap = _wrap_cek(cek, ax_pub)

            send_res = c_alice.post(
                "/api/emails",
                json={
                    "status": "sent",
                    "ciphertext": ciphertext_b64,
                    "nonce": nonce_b64,
                    "ciphertext_sha256": c_sha,
                    "sender_wrapped_key": sender_wrap["wrapped_key"],
                    "sender_ephemeral_public_key": sender_wrap["ephemeral_public_key"],
                    "sender_wrap_nonce": sender_wrap["wrap_nonce"],
                    "priority": "critical",
                    "is_confidential": True,
                    "burn_mode": "none",
                    "recipients": [{"recipient_id": bob_id, **bob_wrap}],
                    "signature": sig_b64,
                    "signer_key_id": alice_ed_key_id,
                },
                headers=_csrf(c_alice),
            )
            assert send_res.status_code == 201
            email_id = send_res.json()["id"]

            # Verify no plaintext stored in SQLite Email row
            row = db.get(Email, email_id)
            assert "TOP SECRET BRIEF" not in row.ciphertext
            assert "Zero plaintext" not in row.ciphertext

            # Upload encrypted attachment; reject dangerous .exe extension first
            bad_att = c_alice.post(
                f"/api/emails/{email_id}/attachments",
                files={"file": ("malware.exe", b"MZ", "application/octet-stream")},
                data={"safe_filename": "../../malware.exe", "content_type": "application/octet-stream", "nonce": _b64(os.urandom(12)), "expected_sha256": sha256_hex(b"MZ")},
                headers=_csrf(c_alice),
            )
            assert bad_att.status_code == 400

            att_plain = b"Confidential attachment bytes"
            att_iv = os.urandom(12)
            att_cipher = AESGCM(cek).encrypt(att_iv, att_plain, None)
            good_att = c_alice.post(
                f"/api/emails/{email_id}/attachments",
                files={"file": ("report.txt", att_cipher, "text/plain")},
                data={"safe_filename": "../report.txt", "content_type": "text/plain", "nonce": _b64(att_iv), "expected_sha256": sha256_hex(att_cipher)},
                headers=_csrf(c_alice),
            )
            assert good_att.status_code == 201
            att_id = good_att.json()["id"]
            assert good_att.json()["safe_filename"] == "report.txt"

            # Unauthorized Eve cannot read email or attachment
            assert c_eve.get(f"/api/emails/{email_id}").status_code == 403
            assert c_eve.get(f"/api/attachments/{att_id}").status_code == 403

            # Bob reads, verifies Ed25519 signature, SHA-256, decrypts email & attachment, and acknowledges
            bob_read = c_bob.get(f"/api/emails/{email_id}")
            assert bob_read.status_code == 200
            data = bob_read.json()
            assert data["integrity_status"] == "Integrity Verified"
            bob_cek = _unwrap_cek(data["key_wrap"], bx_priv)
            plain_out = json.loads(AESGCM(bob_cek).decrypt(_unb64(data["nonce"]), _unb64(data["ciphertext"]), None))
            assert plain_out["subject"] == "TOP SECRET BRIEF"

            # Verify Ed25519 signature succeeds and fails if tampered
            ed_pub = Ed25519PublicKey.from_public_bytes(_unb64(data["signature"]["signer_public_key"]))
            verify_msg = f"CIPHERMAIL-SIG-v1|{org_id}|{data['sender']['id']}|{data['ciphertext_sha256']}|{data['nonce']}".encode("utf-8")
            ed_pub.verify(_unb64(data["signature"]["signature"]), verify_msg)

            # Tamper check on Ed25519
            tampered_sig = bytearray(_unb64(data["signature"]["signature"]))
            tampered_sig[0] ^= 0xFF
            try:
                ed_pub.verify(bytes(tampered_sig), verify_msg)
                assert False, "Tampered signature should fail verification"
            except Exception:
                pass

            # Attachment integrity & decryption
            dl = c_bob.get(f"/api/attachments/{att_id}")
            assert dl.status_code == 200
            assert dl.headers["x-integrity-status"] == "Integrity Verified"
            dec_att = AESGCM(bob_cek).decrypt(_unb64(dl.headers["x-attachment-nonce"]), dl.content, None)
            assert dec_att == att_plain

            # Acknowledge receipt and verify sender tracking
            ack = c_bob.post(f"/api/emails/{email_id}/acknowledge", headers=_csrf(c_bob))
            assert ack.status_code == 200
            sender_view = c_alice.get(f"/api/emails/{email_id}").json()
            assert sender_view["tracking"][0]["delivery_status"] == "delivered"
            assert sender_view["tracking"][0]["read_count"] >= 1
            assert sender_view["tracking"][0]["acknowledged_at"] is not None

            # Burn-After-Reading: one-time viewing
            burn_res = c_alice.post(
                "/api/emails",
                json={
                    "status": "sent",
                    "ciphertext": ciphertext_b64,
                    "nonce": nonce_b64,
                    "ciphertext_sha256": c_sha,
                    "sender_wrapped_key": sender_wrap["wrapped_key"],
                    "sender_ephemeral_public_key": sender_wrap["ephemeral_public_key"],
                    "sender_wrap_nonce": sender_wrap["wrap_nonce"],
                    "priority": "normal",
                    "is_confidential": True,
                    "burn_mode": "one_time",
                    "recipients": [{"recipient_id": bob_id, **bob_wrap}],
                    "signature": sig_b64,
                    "signer_key_id": alice_ed_key_id,
                },
                headers=_csrf(c_alice),
            )
            burn_id = burn_res.json()["id"]
            inbox_burn = [e for e in c_bob.get("/api/emails?folder=inbox").json()["emails"] if e["id"] == burn_id][0]
            assert inbox_burn["burn_pending"] is True and inbox_burn["ciphertext"] is None
            assert c_bob.get(f"/api/emails/{burn_id}").status_code == 200
            assert c_bob.get(f"/api/emails/{burn_id}").status_code == 410  # revoked after 1st view

            # Burn-After-Reading: expiry mode
            exp_res = c_alice.post(
                "/api/emails",
                json={
                    "status": "sent",
                    "ciphertext": ciphertext_b64,
                    "nonce": nonce_b64,
                    "ciphertext_sha256": c_sha,
                    "priority": "normal",
                    "burn_mode": "expiry",
                    "burn_expires_at": (utcnow() + timedelta(minutes=10)).isoformat(),
                    "recipients": [{"recipient_id": bob_id, **bob_wrap}],
                    "signature": sig_b64,
                    "signer_key_id": alice_ed_key_id,
                },
                headers=_csrf(c_alice),
            )
            exp_id = exp_res.json()["id"]
            exp_row = db.get(Email, exp_id)
            exp_row.burn_expires_at = utcnow() - timedelta(seconds=1)
            db.commit()
            assert c_bob.get(f"/api/emails/{exp_id}").status_code == 410

            # Attachment on-disk tamper detection (409 Integrity Failed)
            att_row = db.get(Attachment, att_id)
            from app.config import settings
            blob_path = settings.attachments_dir / att_row.storage_name
            orig_bytes = blob_path.read_bytes()
            blob_path.write_bytes(b"TAMPERED" + orig_bytes[8:])
            assert c_bob.get(f"/api/attachments/{att_id}").status_code == 409
            blob_path.write_bytes(orig_bytes)
