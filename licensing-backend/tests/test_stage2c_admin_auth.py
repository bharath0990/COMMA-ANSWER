import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.cli import bootstrap_first_admin_sync
from app.core.config import Settings
from app.core.security import (
    AdminRole,
    Permission,
    compute_totp_code,
    has_permission,
    validate_password_strength,
)
from app.main import create_app
from app.models import Admin, AdminMfaRecoveryCode, AdminSession, LicenseEvent, utc_now


class SyncToAsyncSessionAdapter:
    """Test-only adapter delegating AsyncSession calls to a real sync SQLite Session."""

    def __init__(self, sync_session: Session) -> None:
        self._s = sync_session

    @property
    def bind(self):
        return self._s.bind

    def add(self, instance) -> None:
        self._s.add(instance)

    async def execute(self, statement, params=None):
        return self._s.execute(statement, params)

    async def flush(self) -> None:
        self._s.flush()

    async def commit(self) -> None:
        self._s.commit()

    async def rollback(self) -> None:
        self._s.rollback()

    async def refresh(self, instance) -> None:
        self._s.refresh(instance)


def _setup_sqlite_db(tmp_path: Path):
    db_path = tmp_path / "stage2c_auth.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    engine = create_engine(db_url)

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_connection, _record):
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    return engine


@pytest.fixture()
def admin_env(tmp_path: Path):
    engine = _setup_sqlite_db(tmp_path)
    settings = Settings(
        APP_ENV="test",
        APP_NAME="Comma Answer Licensing API",
        ADMIN_SESSION_SECRET="test-admin-session-secret-with-more-than-32-chars",
        ADMIN_MAX_FAILED_LOGINS=3,
        ADMIN_LOCKOUT_MINUTES=15,
        ADMIN_SESSION_TTL_MINUTES=480,
        ADMIN_SESSION_IDLE_MINUTES=60,
    )
    app = create_app(settings=settings)

    async def _override_get_db():
        with Session(engine) as sync_db:
            yield SyncToAsyncSessionAdapter(sync_db)

    app.dependency_overrides[get_db] = _override_get_db

    with Session(engine) as sync_db:
        super_admin = bootstrap_first_admin_sync(
            sync_db, "super@example.com", "K9x!Qp2#Lm8$Zv4R"
        )
        super_id = super_admin.id

    with TestClient(app) as client:
        yield client, app, engine, super_id

    engine.dispose()


def _login_and_enroll_mfa(client: TestClient, email: str, password: str) -> tuple[str, str, list[str]]:
    res = client.post("/v1/admin/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    data = res.json()
    csrf = data["csrf_token"]

    enroll = client.post("/v1/admin/auth/mfa/enroll", headers={"X-CSRF-Token": csrf})
    assert enroll.status_code == 200
    secret = enroll.json()["secret"]

    code = compute_totp_code(secret)
    confirm = client.post(
        "/v1/admin/auth/mfa/confirm",
        headers={"X-CSRF-Token": csrf},
        json={"totp_code": code},
    )
    assert confirm.status_code == 200
    return csrf, secret, confirm.json()["recovery_codes"]


def test_first_admin_bootstrap_cannot_be_repeated_and_logs_event(admin_env):
    _client, _app, engine, super_id = admin_env
    with Session(engine) as db:
        with pytest.raises(RuntimeError, match="already exists"):
            bootstrap_first_admin_sync(db, "attacker@example.com", "Another!StrongPass2026")

        evt = db.execute(
            select(LicenseEvent).where(LicenseEvent.event_type == "admin_bootstrapped")
        ).scalar_one()
        assert evt.details["admin_id"] == str(super_id)


def test_password_policy_and_role_permission_matrix():
    assert validate_password_strength("short", "a@b.com")
    assert validate_password_strength("alllowercase123!", "a@b.com")
    assert validate_password_strength("SuperAdmin123!", "superadmin@example.com")
    assert validate_password_strength("ValidStrong!Pass2026", "admin@example.com") == []

    for perm in Permission:
        assert has_permission(AdminRole.SUPER_ADMIN.value, perm) is True

    assert has_permission(AdminRole.SUPPORT_ADMIN.value, Permission.USERS_VIEW) is True
    assert has_permission(AdminRole.SUPPORT_ADMIN.value, Permission.LICENSES_VIEW) is True
    assert has_permission(AdminRole.SUPPORT_ADMIN.value, Permission.DEVICES_VIEW) is True
    assert has_permission(AdminRole.SUPPORT_ADMIN.value, Permission.SECURITY_LOGS_VIEW) is True
    assert has_permission(AdminRole.SUPPORT_ADMIN.value, Permission.DEVICES_RESET) is False
    assert has_permission(AdminRole.SUPPORT_ADMIN.value, Permission.LICENSES_GENERATE) is False
    assert has_permission(AdminRole.SUPPORT_ADMIN.value, Permission.ADMINS_MANAGE) is False


def test_valid_login_mfa_enrollment_totp_recovery_and_csrf_protection(admin_env):
    client, app, engine, _super_id = admin_env

    # Pre-MFA login succeeds; privileged endpoint blocked until MFA enrolled
    login_res = client.post(
        "/v1/admin/auth/login",
        json={"email": "super@example.com", "password": "K9x!Qp2#Lm8$Zv4R"},
    )
    assert login_res.status_code == 200
    assert login_res.json()["mfa_enrollment_required"] is True
    csrf = login_res.json()["csrf_token"]
    assert app.state.settings.admin_cookie_name in client.cookies

    # CSRF check rejects mutating request without X-CSRF-Token
    no_csrf = client.post("/v1/admin/auth/mfa/enroll")
    assert no_csrf.status_code == 403
    assert no_csrf.json()["detail"]["code"] == "CSRF_TOKEN_MISSING"

    # Privileged super_admin action blocked before MFA enrollment
    no_mfa = client.get("/v1/admin/admins")
    assert no_mfa.status_code == 403
    assert no_mfa.json()["detail"]["code"] == "MFA_ENROLLMENT_REQUIRED"

    # Enroll + confirm MFA
    enroll = client.post("/v1/admin/auth/mfa/enroll", headers={"X-CSRF-Token": csrf})
    secret = enroll.json()["secret"]

    bad_confirm = client.post(
        "/v1/admin/auth/mfa/confirm",
        headers={"X-CSRF-Token": csrf},
        json={"totp_code": "000000"},
    )
    assert bad_confirm.status_code == 401

    confirm = client.post(
        "/v1/admin/auth/mfa/confirm",
        headers={"X-CSRF-Token": csrf},
        json={"totp_code": compute_totp_code(secret)},
    )
    assert confirm.status_code == 200
    recovery_codes = confirm.json()["recovery_codes"]
    assert len(recovery_codes) == 10

    # Verify DB stores only Argon2id hashes of recovery codes and encrypted TOTP secret
    with Session(engine) as db:
        stored_admin = db.execute(select(Admin).where(Admin.email == "super@example.com")).scalar_one()
        assert stored_admin.mfa_secret_enc != secret
        assert stored_admin.password_hash.startswith("$argon2id$")
        rec_rows = db.execute(select(AdminMfaRecoveryCode)).scalars().all()
        assert len(rec_rows) == 10
        assert all(r.code_hash.startswith("$argon2id$") for r in rec_rows)

    # Logout and test MFA verify with TOTP + recovery code
    logout_res = client.post("/v1/admin/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout_res.status_code == 200

    # Second login requires MFA verification
    login2 = client.post(
        "/v1/admin/auth/login",
        json={"email": "super@example.com", "password": "K9x!Qp2#Lm8$Zv4R"},
    )
    assert login2.status_code == 200
    assert login2.json()["mfa_required"] is True
    csrf2 = login2.json()["csrf_token"]

    # Blocked before MFA verify
    assert client.get("/v1/admin/admins").status_code == 403

    # Invalid MFA code rejected
    bad_mfa = client.post(
        "/v1/admin/auth/mfa/verify",
        headers={"X-CSRF-Token": csrf2},
        json={"code": "999999"},
    )
    assert bad_mfa.status_code == 401

    # Single-use recovery code succeeds and rotates CSRF/session
    ok_rec = client.post(
        "/v1/admin/auth/mfa/verify",
        headers={"X-CSRF-Token": csrf2},
        json={"code": recovery_codes[0]},
    )
    assert ok_rec.status_code == 200
    assert ok_rec.json()["used_recovery_code"] is True
    csrf3 = ok_rec.json()["csrf_token"]
    assert csrf3 != csrf2

    assert client.get("/v1/admin/admins").status_code == 200

    # Reusing same recovery code fails
    client.post("/v1/admin/auth/logout", headers={"X-CSRF-Token": csrf3})
    login3 = client.post(
        "/v1/admin/auth/login",
        json={"email": "super@example.com", "password": "K9x!Qp2#Lm8$Zv4R"},
    )
    csrf4 = login3.json()["csrf_token"]
    reuse_rec = client.post(
        "/v1/admin/auth/mfa/verify",
        headers={"X-CSRF-Token": csrf4},
        json={"code": recovery_codes[0]},
    )
    assert reuse_rec.status_code == 401

    # Valid TOTP code succeeds
    ok_totp = client.post(
        "/v1/admin/auth/mfa/verify",
        headers={"X-CSRF-Token": csrf4},
        json={"code": compute_totp_code(secret)},
    )
    assert ok_totp.status_code == 200
    assert ok_totp.json()["used_recovery_code"] is False


def test_invalid_password_lockout_and_rate_limiting(admin_env):
    client, app, _engine, _super_id = admin_env

    # Wrong password returns generic error message; 3 failures lock the account
    for _ in range(3):
        r = client.post(
            "/v1/admin/auth/login",
            json={"email": "super@example.com", "password": "WrongPassword!123"},
        )
        assert r.status_code == 401
        assert r.json()["detail"]["message"] == "Invalid credentials or verification failed."

    # Even the correct password fails while locked out, with identical generic message
    locked = client.post(
        "/v1/admin/auth/login",
        json={"email": "super@example.com", "password": "K9x!Qp2#Lm8$Zv4R"},
    )
    assert locked.status_code == 401
    assert locked.json()["detail"]["message"] == "Invalid credentials or verification failed."

    # Exceeding per-account rate limit (8/min) triggers 429
    for _ in range(4):
        client.post(
            "/v1/admin/auth/login",
            json={"email": "super@example.com", "password": "WrongPassword!123"},
        )
    limited = client.post(
        "/v1/admin/auth/login",
        json={"email": "super@example.com", "password": "WrongPassword!123"},
    )
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers
    app.state.rate_limiter.reset()


def test_support_admin_rbac_disablement_password_change_and_session_expiry(admin_env):
    client, app, engine, _super_id = admin_env

    super_csrf, _secret, _codes = _login_and_enroll_mfa(
        client, "super@example.com", "K9x!Qp2#Lm8$Zv4R"
    )

    # super_admin creates a support_admin
    created = client.post(
        "/v1/admin/admins",
        headers={"X-CSRF-Token": super_csrf},
        json={
            "email": "support@example.com",
            "password": "T7w@Mn3%Vx9&Bc2Y",
            "role": "support_admin",
        },
    )
    assert created.status_code == 201
    support_id = created.json()["id"]

    # Password change rotates token and revokes other sessions
    pw_res = client.post(
        "/v1/admin/auth/change-password",
        headers={"X-CSRF-Token": super_csrf},
        json={
            "current_password": "K9x!Qp2#Lm8$Zv4R",
            "new_password": "W4n!Rt6*Gy1^Hj5K",
        },
    )
    assert pw_res.status_code == 200
    super_csrf = pw_res.json()["csrf_token"]
    client.post("/v1/admin/auth/logout", headers={"X-CSRF-Token": super_csrf})

    # Log in as support_admin and enroll MFA
    support_csrf, _sup_secret, _sup_codes = _login_and_enroll_mfa(
        client, "support@example.com", "T7w@Mn3%Vx9&Bc2Y"
    )

    # support_admin CAN access read-only views and security logs
    assert client.get("/v1/admin/users").status_code == 200
    assert client.get("/v1/admin/licenses").status_code == 200
    assert client.get("/v1/admin/devices").status_code == 200
    logs_res = client.get("/v1/admin/security-logs")
    assert logs_res.status_code == 200

    # support_admin CANNOT perform super_admin actions
    denied_list = client.get("/v1/admin/admins")
    assert denied_list.status_code == 403
    assert denied_list.json()["detail"]["code"] == "INSUFFICIENT_PERMISSIONS"

    denied_create = client.post(
        "/v1/admin/admins",
        headers={"X-CSRF-Token": support_csrf},
        json={
            "email": "rogue@example.com",
            "password": "Rogue!StrongPass2026",
            "role": "super_admin",
        },
    )
    assert denied_create.status_code == 403

    # Verify RBAC denial was recorded in security audit logs
    with Session(engine) as db:
        denials = db.execute(
            select(LicenseEvent).where(LicenseEvent.event_type == "rbac_access_denied")
        ).scalars().all()
        assert len(denials) >= 2

    # Simulate session expiration on support_admin's active session
    with Session(engine) as db:
        sess = db.execute(
            select(AdminSession).where(AdminSession.admin_id == uuid.UUID(support_id))
        ).scalars().all()
        for s in sess:
            if s.revoked_at is None:
                s.expires_at = utc_now() - timedelta(minutes=1)
        db.commit()

    expired_resp = client.get("/v1/admin/users")
    assert expired_resp.status_code == 401
    assert expired_resp.json()["detail"]["code"] == "SESSION_EXPIRED"

    # Log back in as super_admin and disable support_admin
    app.state.rate_limiter.reset()
    login_super = client.post(
        "/v1/admin/auth/login",
        json={"email": "super@example.com", "password": "W4n!Rt6*Gy1^Hj5K"},
    )
    csrf_s = login_super.json()["csrf_token"]
    client.post(
        "/v1/admin/auth/mfa/verify",
        headers={"X-CSRF-Token": csrf_s},
        json={"code": compute_totp_code(_secret)},
    )
    # Grab updated CSRF cookie after rotation
    csrf_s = client.cookies.get(app.state.settings.admin_csrf_cookie_name)

    # Support logs in in a second client, then gets disabled -> immediate session revocation
    with TestClient(app) as support_client:
        sup_login = support_client.post(
            "/v1/admin/auth/login",
            json={"email": "support@example.com", "password": "T7w@Mn3%Vx9&Bc2Y"},
        )
        sup_csrf2 = sup_login.json()["csrf_token"]
        support_client.post(
            "/v1/admin/auth/mfa/verify",
            headers={"X-CSRF-Token": sup_csrf2},
            json={"code": compute_totp_code(_sup_secret)},
        )
        assert support_client.get("/v1/admin/users").status_code == 200

        # super_admin revokes all support_admin sessions explicitly
        rev_res = client.post(
            f"/v1/admin/admins/{support_id}/revoke-sessions",
            headers={"X-CSRF-Token": csrf_s},
        )
        assert rev_res.status_code == 200
        assert rev_res.json()["revoked_count"] >= 1
        assert support_client.get("/v1/admin/users").status_code == 401

        # Re-login support_admin, then disable support_admin
        app.state.rate_limiter.reset()
        sup_login2 = support_client.post(
            "/v1/admin/auth/login",
            json={"email": "support@example.com", "password": "T7w@Mn3%Vx9&Bc2Y"},
        )
        sup_csrf3 = sup_login2.json()["csrf_token"]
        support_client.post(
            "/v1/admin/auth/mfa/verify",
            headers={"X-CSRF-Token": sup_csrf3},
            json={"code": compute_totp_code(_sup_secret)},
        )
        assert support_client.get("/v1/admin/users").status_code == 200

        dis_res = client.post(
            f"/v1/admin/admins/{support_id}/disable",
            headers={"X-CSRF-Token": csrf_s},
        )
        assert dis_res.status_code == 200
        assert dis_res.json()["is_active"] is False

        # Existing support_admin session is immediately revoked
        revoked_check = support_client.get("/v1/admin/users")
        assert revoked_check.status_code == 401

        # Disabled support_admin cannot log in again
        relogin = support_client.post(
            "/v1/admin/auth/login",
            json={"email": "support@example.com", "password": "T7w@Mn3%Vx9&Bc2Y"},
        )
        assert relogin.status_code == 401
        assert relogin.json()["detail"]["message"] == "Invalid credentials or verification failed."
