import os
import json
import pytest


@pytest.fixture
def app():
    os.environ["FLASK_ENV"] = "testing"
    os.environ["DATABASE_URL"] = "sqlite:///:memory:"
    os.environ["SECRET_KEY"] = "test-secret"
    os.environ["JWT_SECRET_KEY"] = "test-jwt-secret"
    os.environ["ADMIN_PASSWORD"] = "TestPass123!!"
    os.environ["HEALTH_CHECK_TOKEN"] = "test-token"

    from app import create_app
    app = create_app()
    app.config["TESTING"] = True
    return app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def auth_token(client):
    client.post("/api/auth/register", json={
        "email": "user@test.com", "username": "testuser",
        "password": "TestPass123!!"
    })
    r = client.post("/api/auth/login", json={
        "email": "user@test.com", "password": "TestPass123!!"
    })
    return r.get_json()["access_token"]


@pytest.fixture
def admin_token(client):
    r = client.post("/api/auth/login", json={
        "email": "admin@infosec.local", "password": "TestPass123!!"
    })
    return r.get_json()["access_token"]


class TestHome:
    def test_index_returns_200(self, client):
        r = client.get("/")
        assert r.status_code == 200
        assert b"InfoSec" in r.data

    def test_security_headers(self, client):
        r = client.get("/")
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert r.headers.get("X-Frame-Options") == "DENY"
        assert "default-src" in (r.headers.get("Content-Security-Policy") or "")

    def test_health_endpoint(self, client):
        r = client.get("/health?token=test-token")
        assert r.status_code == 200
        d = r.get_json()
        assert d["status"] == "healthy"
        assert d["database"] == "connected"

    def test_health_requires_token(self, client):
        r = client.get("/health")
        assert r.status_code == 403


class TestAuth:
    def test_register_success(self, client):
        r = client.post("/api/auth/register", json={
            "email": "new@test.com", "username": "newuser",
            "password": "ValidPass123!!"
        })
        assert r.status_code == 201
        assert r.get_json()["message"] == "Registration successful"

    def test_register_weak_password(self, client):
        r = client.post("/api/auth/register", json={
            "email": "a@b.com", "username": "a", "password": "short"
        })
        assert r.status_code == 400

    def test_register_duplicate_email(self, client):
        client.post("/api/auth/register", json={
            "email": "dup@test.com", "username": "dup1", "password": "ValidPass123!!"
        })
        r = client.post("/api/auth/register", json={
            "email": "dup@test.com", "username": "dup2", "password": "ValidPass123!!"
        })
        assert r.status_code == 409

    def test_login_success(self, client):
        client.post("/api/auth/register", json={
            "email": "login@test.com", "username": "loginuser",
            "password": "ValidPass123!!"
        })
        r = client.post("/api/auth/login", json={
            "email": "login@test.com", "password": "ValidPass123!!"
        })
        assert r.status_code == 200
        d = r.get_json()
        assert "access_token" in d
        assert "refresh_token" in d
        assert d["user"]["username"] == "loginuser"

    def test_login_invalid_credentials(self, client):
        r = client.post("/api/auth/login", json={
            "email": "nonexistent@test.com", "password": "WrongPass123!!"
        })
        assert r.status_code == 401


class TestAuthRequired:
    def test_me_authenticated(self, client, auth_token):
        r = client.get("/api/auth/me", headers={
            "Authorization": f"Bearer {auth_token}"
        })
        assert r.status_code == 200
        assert r.get_json()["user"]["username"] == "testuser"

    def test_me_unauthenticated(self, client):
        r = client.get("/api/auth/me")
        assert r.status_code == 401

    def test_assessment_requires_auth(self, client):
        r = client.post("/api/assess", json={"controls": []})
        assert r.status_code == 401

    def test_admin_requires_admin(self, client, auth_token):
        r = client.get("/api/admin/audit-logs", headers={
            "Authorization": f"Bearer {auth_token}"
        })
        assert r.status_code == 403


class TestAssessment:
    def test_assessment_returns_gap_analysis(self, client, auth_token):
        r = client.post("/api/assess", json={
            "controls": [
                {"control_id": "A.5.1", "status": "implemented"},
                {"control_id": "A.5.2", "status": "partial"},
            ],
            "organization": "TestCorp",
            "title": "Q1 Audit"
        }, headers={"Authorization": f"Bearer {auth_token}"})
        assert r.status_code == 200
        d = r.get_json()
        assert d["assessment_id"] == 1
        assert d["gap_analysis"]["total_controls"] == 93
        assert d["gap_analysis"]["implemented"] == 1
        assert d["gap_analysis"]["partial"] == 1
        assert d["gap_analysis"]["missing"] == 91
        assert len(d["regulatory_analysis"]) == 3  # GDPR, NIST, PCI

    def test_assessment_empty_controls_fails(self, client, auth_token):
        r = client.post("/api/assess", json={"controls": []},
                        headers={"Authorization": f"Bearer {auth_token}"})
        assert r.status_code == 400

    def test_list_assessments(self, client, auth_token):
        client.post("/api/assess", json={
            "controls": [{"control_id": "A.5.1", "status": "implemented"}]
        }, headers={"Authorization": f"Bearer {auth_token}"})
        r = client.get("/api/assessments",
                       headers={"Authorization": f"Bearer {auth_token}"})
        assert r.status_code == 200
        d = r.get_json()
        assert d["total"] == 1


class TestAdmin:
    def test_admin_can_view_audit_logs(self, client, admin_token):
        r = client.get("/api/admin/audit-logs", headers={
            "Authorization": f"Bearer {admin_token}"
        })
        assert r.status_code == 200
        d = r.get_json()
        assert d["total"] >= 0

    def test_admin_can_list_users(self, client, admin_token):
        r = client.get("/api/admin/users", headers={
            "Authorization": f"Bearer {admin_token}"
        })
        assert r.status_code == 200
        d = r.get_json()
        assert len(d["users"]) >= 1
        # Should include the admin user
        emails = [u["email"] for u in d["users"]]
        assert "admin@infosec.local" in emails

    def test_rate_limiting(self, client):
        for _ in range(15):
            client.post("/api/auth/login", json={
                "email": "spam@test.com", "password": "WrongPass123!!"
            })
        r = client.post("/api/auth/login", json={
            "email": "spam@test.com", "password": "WrongPass123!!"
        })
        assert r.status_code == 429


class TestGapAnalysis:
    def test_full_implementation_score(self, client, auth_token):
        controls = [
            {"control_id": c["id"], "status": "implemented"}
            for c in _all_controls()[:10]
        ]
        r = client.post("/api/assess", json={"controls": controls},
                        headers={"Authorization": f"Bearer {auth_token}"})
        d = r.get_json()
        assert d["gap_analysis"]["implemented"] == 10
        assert d["gap_analysis"]["missing"] == 83

    def test_regulatory_mapping(self, client, auth_token):
        # Implementing all GDPR-mapped controls
        gdpr_controls = [
            "A.5.1", "A.5.31", "A.5.33", "A.5.34",
            "A.8.10", "A.5.2", "A.5.4", "A.5.19",
            "A.5.20", "A.5.22", "A.5.23", "A.6.6",
            "A.6.3", "A.6.1", "A.6.7", "A.6.8",
        ]
        controls = [{"control_id": c, "status": "implemented"} for c in gdpr_controls]
        r = client.post("/api/assess", json={"controls": controls},
                        headers={"Authorization": f"Bearer {auth_token}"})
        d = r.get_json()
        regs = {reg["regulation_id"]: reg for reg in d["regulatory_analysis"]}
        assert regs["GDPR"]["compliance_pct"] > 0


def _all_controls():
    import os, json
    path = os.path.join(os.path.dirname(__file__), "..", "data", "iso_27001_controls.json")
    with open(path) as f:
        data = json.load(f)
    controls = []
    for domain in data["domains"]:
        controls.extend(domain["controls"])
    return controls
