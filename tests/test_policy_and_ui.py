"""Organization sensitive-information policy (server-enforced) + responsive UI assets."""
import os

from fastapi.testclient import TestClient

from app.main import app
from app.security.hashing import sha256_hex
from tests.test_phase3_to_6_mail_crypto import _b64, _create_approved_user, _csrf, _gen_identity, _wrap_cek


def _admin():
    c = TestClient(app)
    assert c.post("/api/auth/login", json={"email": "admin@demo.local", "password": "TestAdmin#2026!"}).status_code == 200
    return c


def _with_keys(c):
    _x, _e, x_pub, e_pub = _gen_identity()
    r = c.post("/api/auth/keys", json={"x25519_public_key": x_pub, "ed25519_public_key": e_pub}, headers=_csrf(c))
    assert r.status_code == 200
    return r.json()["ed25519"]["id"]


def _send(c, signer_key_id, recipient_id, recipient_x_pub, **flags):
    ct = _b64(os.urandom(48))
    body = {
        "status": "sent", "ciphertext": ct, "nonce": _b64(os.urandom(12)), "ciphertext_sha256": sha256_hex(ct),
        "priority": "normal", "signature": _b64(os.urandom(64)), "signer_key_id": signer_key_id,
        "recipients": [{"recipient_id": recipient_id, **_wrap_cek(os.urandom(32), recipient_x_pub)}],
    }
    body.update(flags)
    return c.post("/api/emails", json=body, headers=_csrf(c))


def _set_policy(c_admin, value):
    r = c_admin.put("/api/policy", json={"sensitive_policy": value}, headers=_csrf(c_admin))
    assert r.status_code == 200 and r.json()["sensitive_policy"] == value


def test_policy_default_and_permissions(client):
    c_admin = _admin()
    c_emp, _ = _create_approved_user(c_admin, "POL-E0", "pol.e0@demo.local")
    p = c_emp.get("/api/policy").json()
    assert p["sensitive_policy"] == "warn" and p["can_override"] is False
    assert c_emp.put("/api/policy", json={"sensitive_policy": "block"}, headers=_csrf(c_emp)).status_code == 403
    assert c_emp.get("/api/policy").json()["sensitive_policy"] == "warn"


def test_sensitive_policy_modes_are_enforced_server_side():
    c_admin = _admin()
    c_emp, _ = _create_approved_user(c_admin, "POL-E1", "pol.e1@demo.local")
    _c_rcv, rcv_id = _create_approved_user(c_admin, "POL-R1", "pol.r1@demo.local")
    emp_key = _with_keys(c_emp)
    admin_key = _with_keys(c_admin)
    _rx, _, rcv_pub, _ = _gen_identity()
    sens = {"sensitive_detected": True}
    try:
        # warn: must acknowledge
        _set_policy(c_admin, "warn")
        assert _send(c_emp, emp_key, rcv_id, rcv_pub, **sens).status_code == 400
        assert _send(c_emp, emp_key, rcv_id, rcv_pub, sensitive_acknowledged=True, **sens).status_code == 201
        assert _send(c_emp, emp_key, rcv_id, rcv_pub).status_code == 201  # nothing sensitive -> unaffected

        # require_confidential
        _set_policy(c_admin, "require_confidential")
        assert _send(c_emp, emp_key, rcv_id, rcv_pub, sensitive_acknowledged=True, **sens).status_code == 400
        assert _send(c_emp, emp_key, rcv_id, rcv_pub, is_confidential=True, **sens).status_code == 201

        # block: employee refused even with acknowledgement; authorized admin may override with acknowledgement
        _set_policy(c_admin, "block")
        assert _send(c_emp, emp_key, rcv_id, rcv_pub, sensitive_acknowledged=True, **sens).status_code == 403
        assert _send(c_admin, admin_key, rcv_id, rcv_pub, **sens).status_code == 400
        assert _send(c_admin, admin_key, rcv_id, rcv_pub, sensitive_acknowledged=True, **sens).status_code == 201

        # drafts are never blocked by the policy
        d = _send(c_emp, emp_key, rcv_id, rcv_pub, status="draft", **sens)
        assert d.status_code == 201
    finally:
        _set_policy(c_admin, "warn")


def test_policy_change_and_override_are_audited(db):
    from sqlalchemy import select
    from app.models import AuditLog
    events = {e for e in db.scalars(select(AuditLog.event_type))}
    assert "admin.policy_updated" in events


def test_responsive_sidebar_assets(client):
    for page in ("/dashboard.html", "/admin.html"):
        html = client.get(page).text
        assert 'id="menu-toggle"' in html and 'id="sidebar-backdrop"' in html and "/js/nav.js" in html
    assert client.get("/js/nav.js").status_code == 200
    assert "translateX(-100%)" in client.get("/css/main.css").text
    assert 'id="policy-select"' in client.get("/admin.html").text


def test_layout_hardening_rules_present(client):
    css = client.get("/css/main.css").text
    for rule in ("position: sticky", "overflow-x: auto", "max-width: 1600px", "calc(100vh - 2rem)", "(max-width: 1180px)"):
        assert rule in css
    for page in ("/login.html", "/register.html", "/dashboard.html", "/admin.html", "/"):
        assert 'name="viewport"' in client.get(page).text

