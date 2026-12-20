from fastapi.testclient import TestClient
from sqlalchemy import select

from app.main import app
from app.models import LoginAttempt, SecurityAlert, User


def _login(c: TestClient, email: str, password: str):
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    return r


def _csrf_headers(c: TestClient) -> dict:
    return {"X-CSRF-Token": c.cookies.get("cipher_csrf", "")}


def test_pages_served_and_security_headers(client):
    for page in ("/", "/login.html", "/register.html", "/dashboard.html", "/admin.html"):
        r = client.get(page)
        assert r.status_code == 200
        assert r.headers["x-content-type-options"] == "nosniff"
        assert "script-src 'self'" in r.headers["content-security-policy"]


def test_registration_approval_login_and_csrf(client, db):
    with TestClient(app) as c_user, TestClient(app) as c_admin:
        # Bad access code rejected
        bad = c_user.post(
            "/api/auth/register",
            json={
                "employee_name": "Bob Vance",
                "employee_id": "EMP-201",
                "organization_code": "DEMO",
                "department_code": "IT",
                "designation": "Engineer",
                "email": "bob@demo.local",
                "password": "Password#123",
                "organization_access_code": "WRONG-CODE",
            },
        )
        assert bad.status_code == 403

        # Valid registration -> pending
        reg = c_user.post(
            "/api/auth/register",
            json={
                "employee_name": "Bob Vance",
                "employee_id": "EMP-201",
                "organization_code": "DEMO",
                "department_code": "IT",
                "designation": "Engineer",
                "email": "bob@demo.local",
                "password": "Password#123",
                "organization_access_code": "TEST-ACCESS-CODE",
            },
        )
        assert reg.status_code == 201
        assert reg.json()["status"] == "pending"
        bob_id = reg.json()["id"]

        # Pending user cannot log in
        denied = _login(c_user, "bob@demo.local", "Password#123")
        assert denied.status_code == 403

        # Admin logs in and approves Bob
        adm = _login(c_admin, "admin@demo.local", "TestAdmin#2026!")
        assert adm.status_code == 200

        # CSRF missing should fail with 403
        no_csrf = c_admin.post(f"/api/admin/users/{bob_id}/approve")
        assert no_csrf.status_code == 403

        app_res = c_admin.post(f"/api/admin/users/{bob_id}/approve", headers=_csrf_headers(c_admin))
        assert app_res.status_code == 200
        assert app_res.json()["status"] == "approved"

        # Now Bob can log in, transitioning status to active
        ok = _login(c_user, "bob@demo.local", "Password#123")
        assert ok.status_code == 200
        me = c_user.get("/api/auth/me").json()
        assert me["status"] == "active"
        assert me["role"] == "employee"

        # Logout revokes session
        lo = c_user.post("/api/auth/logout", headers=_csrf_headers(c_user))
        assert lo.status_code == 200
        assert c_user.get("/api/auth/me").status_code == 401


def test_failed_login_lockout_and_suspicious_alert(client, db):
    with TestClient(app) as c_admin, TestClient(app) as c_victim:
        assert _login(c_admin, "admin@demo.local", "TestAdmin#2026!").status_code == 200
        reg = c_victim.post(
            "/api/auth/register",
            json={
                "employee_name": "Lock Test",
                "employee_id": "EMP-LOCK1",
                "organization_code": "DEMO",
                "department_code": "HR",
                "designation": "Analyst",
                "email": "locktest@demo.local",
                "password": "Password#123",
                "organization_access_code": "TEST-ACCESS-CODE",
            },
        )
        uid = reg.json()["id"]
        assert c_admin.post(f"/api/admin/users/{uid}/approve", headers=_csrf_headers(c_admin)).status_code == 200

        for _ in range(5):
            r = _login(c_victim, "locktest@demo.local", "WrongPass!1")
            assert r.status_code == 401

        # 6th attempt even with right password is locked (423)
        locked = _login(c_victim, "locktest@demo.local", "Password#123")
        assert locked.status_code == 423

        user = db.scalar(select(User).where(User.email == "locktest@demo.local"))
        assert user.locked_until is not None
        attempts = db.scalars(select(LoginAttempt).where(LoginAttempt.user_id == user.id)).all()
        assert len(attempts) >= 5
        alert = db.scalar(
            select(SecurityAlert).where(
                SecurityAlert.user_id == user.id,
                SecurityAlert.alert_type == "brute_force_lockout",
            )
        )
        assert alert is not None


def test_rbac_department_and_multi_org_isolation(client, db):
    with TestClient(app) as c_super, TestClient(app) as c_dept_adm, TestClient(app) as c_emp2:
        assert _login(c_super, "admin@demo.local", "TestAdmin#2026!").status_code == 200

        # Create HR dept_admin & IT employee in DEMO org
        r_hr = c_dept_adm.post(
            "/api/auth/register",
            json={
                "employee_name": "HR Dept Lead",
                "employee_id": "EMP-HR1",
                "organization_code": "DEMO",
                "department_code": "HR",
                "designation": "HR Manager",
                "email": "hrlead@demo.local",
                "password": "Password#123",
                "organization_access_code": "TEST-ACCESS-CODE",
            },
        )
        hr_id = r_hr.json()["id"]
        assert c_super.post(f"/api/admin/users/{hr_id}/approve", headers=_csrf_headers(c_super)).status_code == 200
        assert (
            c_super.patch(
                f"/api/admin/users/{hr_id}",
                json={"role_name": "dept_admin"},
                headers=_csrf_headers(c_super),
            ).status_code
            == 200
        )

        # Register IT pending employee
        r_it = c_emp2.post(
            "/api/auth/register",
            json={
                "employee_name": "IT Pending",
                "employee_id": "EMP-IT99",
                "organization_code": "DEMO",
                "department_code": "IT",
                "designation": "SysAdmin",
                "email": "itpend@demo.local",
                "password": "Password#123",
                "organization_access_code": "TEST-ACCESS-CODE",
            },
        )
        it_id = r_it.json()["id"]

        # HR dept_admin cannot approve IT employee (department isolation)
        assert _login(c_dept_adm, "hrlead@demo.local", "Password#123").status_code == 200
        cross_dept = c_dept_adm.post(f"/api/admin/users/{it_id}/approve", headers=_csrf_headers(c_dept_adm))
        assert cross_dept.status_code == 403

        # Employee cannot access admin metrics
        assert c_super.post(f"/api/admin/users/{it_id}/approve", headers=_csrf_headers(c_super)).status_code == 200
        assert _login(c_emp2, "itpend@demo.local", "Password#123").status_code == 200
        assert c_emp2.get("/api/admin/metrics").status_code == 403

        # Super admin creates isolated Org 2
        org2 = c_super.post(
            "/api/admin/organizations",
            json={"name": "Beta Corp", "code": "BETA", "access_code": "BETA-SECRET"},
            headers=_csrf_headers(c_super),
        )
        assert org2.status_code == 201
        org2_id = org2.json()["id"]

        # Register employee in BETA org
        with TestClient(app) as c_beta:
            r_b = c_beta.post(
                "/api/auth/register",
                json={
                    "employee_name": "Beta User",
                    "employee_id": "BETA-01",
                    "organization_code": "BETA",
                    "department_code": "IT",
                    "designation": "Analyst",
                    "email": "user@beta.local",
                    "password": "Password#123",
                    "organization_access_code": "BETA-SECRET",
                },
            )
            assert r_b.status_code == 201
            beta_uid = r_b.json()["id"]
            assert c_super.post(f"/api/admin/users/{beta_uid}/approve", headers=_csrf_headers(c_super)).status_code == 200
            assert _login(c_beta, "user@beta.local", "Password#123").status_code == 200

            # BETA user cannot look up DEMO user's keys or admin metrics
            assert c_beta.get(f"/api/auth/keys/{hr_id}").status_code == 403
            assert c_dept_adm.get(f"/api/admin/metrics?organization_id={org2_id}").status_code == 403
            # Directory only shows BETA employees
            dir_emails = [e["email"] for e in c_beta.get("/api/auth/directory").json()["employees"]]
            assert "hrlead@demo.local" not in dir_emails
            assert "user@beta.local" in dir_emails
