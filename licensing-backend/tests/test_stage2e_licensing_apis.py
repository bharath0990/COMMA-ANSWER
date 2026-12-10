import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.cli import bootstrap_first_admin_sync
from app.core.config import Settings
from app.core.crypto import (
    build_canonical_challenge_message,
    generate_p256_keypair_pem,
    load_p256_public_key_pem,
    parse_device_public_key_spki,
    public_key_to_spki_der,
    sign_p1363,
    verify_es256_lease,
)
from app.core.security import compute_totp_code
from app.main import create_app
from app.models import Device, License, LicenseEvent
from tests.test_stage2c_admin_auth import SyncToAsyncSessionAdapter


class DeviceClientSim:
    """Simulates a Windows .NET 4.8 client holding an ECDSA P-256 keypair."""

    def __init__(self, label: str, storage_kind: str = "tpm_ksp") -> None:
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.spki_b64 = base64.b64encode(
            public_key_to_spki_der(self.private_key.public_key())
        ).decode("ascii")
        _, _, self.thumbprint = parse_device_public_key_spki(self.spki_b64)
        self.label = label
        self.storage_kind = storage_kind

    def sign_challenge(self, *, purpose: str, nonce: str, key_id: str, ts: int) -> str:
        msg = build_canonical_challenge_message(
            purpose=purpose,
            nonce=nonce,
            key_id=key_id,
            device_thumbprint=self.thumbprint,
            timestamp_utc=ts,
        )
        return base64.b64encode(sign_p1363(self.private_key, msg)).decode("ascii")


def _setup_sqlite(tmp_path: Path):
    db_path = tmp_path / "stage2e_api.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    engine = create_engine(db_url, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_connection, _record):
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    return engine


@pytest.fixture()
def stage2e_env(tmp_path: Path):
    engine = _setup_sqlite(tmp_path)
    priv_pem, pub_pem = generate_p256_keypair_pem()
    settings = Settings(
        APP_ENV="test",
        APP_NAME="Comma Answer Licensing API",
        ADMIN_SESSION_SECRET="stage2e-admin-session-secret-more-than-32-chars",
        LICENSE_PEPPER="stage2e-license-pepper-more-than-32-characters",
        ES256_PRIVATE_KEY=priv_pem,
        ES256_PUBLIC_KEY=pub_pem,
        ES256_SIGNING_KEY_ID="ca-lease-v1",
        MAX_REQUEST_BODY_BYTES=16384,
    )
    app = create_app(settings=settings)

    async def _override_get_db():
        with Session(engine) as sync_db:
            yield SyncToAsyncSessionAdapter(sync_db)

    app.dependency_overrides[get_db] = _override_get_db

    with Session(engine) as sync_db:
        bootstrap_first_admin_sync(sync_db, "super@example.com", "K9x!Qp2#Lm8$Zv4R")

    with TestClient(app) as client:
        yield client, app, engine

    engine.dispose()


def _admin_login_with_mfa(client: TestClient, email: str, password: str) -> tuple[str, str]:
    login_r = client.post("/v1/admin/auth/login", json={"email": email, "password": password})
    assert login_r.status_code == 200
    csrf = login_r.json()["csrf_token"]
    if login_r.json()["mfa_enrollment_required"]:
        enroll = client.post("/v1/admin/auth/mfa/enroll", headers={"X-CSRF-Token": csrf})
        secret = enroll.json()["secret"]
        confirm = client.post(
            "/v1/admin/auth/mfa/confirm",
            headers={"X-CSRF-Token": csrf},
            json={"totp_code": compute_totp_code(secret)},
        )
        assert confirm.status_code == 200
        return csrf, secret
    raise AssertionError("Expected fresh account in helper")


def _get_challenge(client: TestClient, purpose: str, key_id: str | None = None, license_id: str | None = None) -> str:
    payload: dict = {"purpose": purpose}
    if key_id:
        payload["key_id"] = key_id
    if license_id:
        payload["license_id"] = license_id
    r = client.post("/v1/auth/challenge", json=payload)
    assert r.status_code == 200
    return r.json()["nonce"]


def test_complete_activation_verify_refresh_deactivate_reset_and_revoke(stage2e_env):
    client, app, engine = stage2e_env
    super_csrf, super_totp_secret = _admin_login_with_mfa(client, "super@example.com", "K9x!Qp2#Lm8$Zv4R")

    # Create a support_admin to verify RBAC restrictions
    sup_res = client.post(
        "/v1/admin/admins",
        headers={"X-CSRF-Token": super_csrf},
        json={"email": "support@example.com", "password": "T7w@Mn3%Vx9&Bc2Y", "role": "support_admin"},
    )
    assert sup_res.status_code == 201

    # super_admin creates a user and generates a license
    user_r = client.post(
        "/v1/admin/users",
        headers={"X-CSRF-Token": super_csrf},
        json={"email": "alice@example.com", "full_name": "Alice User"},
    )
    assert user_r.status_code == 201
    user_id = user_r.json()["id"]

    lic_r = client.post(
        "/v1/admin/licenses",
        headers={"X-CSRF-Token": super_csrf},
        json={"user_id": user_id, "offline_grace_hours": 48, "max_device_resets": 1},
    )
    assert lic_r.status_code == 201
    lic_data = lic_r.json()
    activation_key = lic_data["activation_key"]
    key_id = lic_data["key_id"]
    license_id = lic_data["id"]

    # Ensure plaintext activation key is NEVER stored in DB or audit events
    with Session(engine) as db:
        row = db.execute(select(License).where(License.key_id == key_id)).scalar_one()
        assert row.key_hmac != activation_key
        events = db.execute(select(LicenseEvent)).scalars().all()
        assert all(activation_key not in str(e.details) for e in events)

    # Device 1 activates cleanly
    dev1 = DeviceClientSim("ALICE-LAPTOP")
    ts = int(datetime.now(timezone.utc).timestamp())
    n_act = _get_challenge(client, "activate", key_id=key_id)
    act1 = client.post(
        "/v1/licenses/activate",
        json={
            "activation_key": activation_key,
            "nonce": n_act,
            "timestamp_utc": ts,
            "device_public_key_spki": dev1.spki_b64,
            "key_storage_kind": dev1.storage_kind,
            "machine_label": dev1.label,
            "signature": dev1.sign_challenge(purpose="activate", nonce=n_act, key_id=key_id, ts=ts),
        },
    )
    assert act1.status_code == 200
    act1_json = act1.json()
    device1_id = act1_json["device_id"]
    assert act1_json["refresh_interval_seconds"] == 21600
    assert act1_json["offline_grace_hours"] == 48
    assert act1_json["permissions"] == ["ai:answer", "file:inspect"]

    # Verify offline ES256 lease token using returned public key only
    pub_keys = {k["kid"]: load_p256_public_key_pem(k["public_key_pem"]) for k in act1_json["public_keys"]}
    claims = verify_es256_lease(
        act1_json["lease_token"],
        pub_keys,
        expected_device_thumbprint=dev1.thumbprint,
        now_ts=ts + 60,
    )
    assert claims.license_id == license_id
    assert claims.device_id == device1_id

    # Invalid activation key rejected with generic message
    n_bad = _get_challenge(client, "activate", key_id=key_id)
    bad_act = client.post(
        "/v1/licenses/activate",
        json={
            "activation_key": activation_key[:-1] + ("0" if activation_key[-1] != "0" else "1"),
            "nonce": n_bad,
            "timestamp_utc": ts,
            "device_public_key_spki": dev1.spki_b64,
            "key_storage_kind": "tpm_ksp",
            "signature": dev1.sign_challenge(purpose="activate", nonce=n_bad, key_id=key_id, ts=ts),
        },
    )
    assert bad_act.status_code == 401
    assert bad_act.json()["detail"]["code"] == "INVALID_ACTIVATION_CREDENTIALS"

    # Second device blocked from sharing same license
    dev2 = DeviceClientSim("BOB-DESKTOP", storage_kind="dpapi_cng")
    n_dev2 = _get_challenge(client, "activate", key_id=key_id)
    act2_blocked = client.post(
        "/v1/licenses/activate",
        json={
            "activation_key": activation_key,
            "nonce": n_dev2,
            "timestamp_utc": ts,
            "device_public_key_spki": dev2.spki_b64,
            "key_storage_kind": dev2.storage_kind,
            "signature": dev2.sign_challenge(purpose="activate", nonce=n_dev2, key_id=key_id, ts=ts),
        },
    )
    assert act2_blocked.status_code == 409
    assert act2_blocked.json()["detail"]["code"] == "DEVICE_ALREADY_BOUND"

    # Device 1 verify & 6h refresh succeed
    n_ver = _get_challenge(client, "verify", key_id=key_id, license_id=license_id)
    ver_r = client.post(
        "/v1/licenses/verify",
        json={
            "license_id": license_id,
            "device_id": device1_id,
            "nonce": n_ver,
            "timestamp_utc": ts,
            "device_public_key_spki": dev1.spki_b64,
            "signature": dev1.sign_challenge(purpose="verify", nonce=n_ver, key_id=key_id, ts=ts),
        },
    )
    assert ver_r.status_code == 200

    n_ref = _get_challenge(client, "refresh", key_id=key_id, license_id=license_id)
    ref_r = client.post(
        "/v1/licenses/refresh",
        json={
            "license_id": license_id,
            "device_id": device1_id,
            "nonce": n_ref,
            "timestamp_utc": ts,
            "device_public_key_spki": dev1.spki_b64,
            "signature": dev1.sign_challenge(purpose="refresh", nonce=n_ref, key_id=key_id, ts=ts),
        },
    )
    assert ref_r.status_code == 200

    # Wrong device attempting refresh fails
    n_w = _get_challenge(client, "refresh", key_id=key_id, license_id=license_id)
    wrong_ref = client.post(
        "/v1/licenses/refresh",
        json={
            "license_id": license_id,
            "device_id": device1_id,
            "nonce": n_w,
            "timestamp_utc": ts,
            "device_public_key_spki": dev2.spki_b64,
            "signature": dev2.sign_challenge(purpose="refresh", nonce=n_w, key_id=key_id, ts=ts),
        },
    )
    assert wrong_ref.status_code == 403
    assert wrong_ref.json()["detail"]["code"] == "WRONG_DEVICE"

    # Client deactivation revokes device & blocks self-service re-activation until admin reset
    n_deact = _get_challenge(client, "deactivate", key_id=key_id, license_id=license_id)
    deact_r = client.post(
        "/v1/licenses/deactivate",
        json={
            "license_id": license_id,
            "device_id": device1_id,
            "nonce": n_deact,
            "timestamp_utc": ts,
            "device_public_key_spki": dev1.spki_b64,
            "signature": dev1.sign_challenge(purpose="deactivate", nonce=n_deact, key_id=key_id, ts=ts),
            "reason": "Retiring old laptop",
        },
    )
    assert deact_r.status_code == 200
    assert deact_r.json()["admin_reset_required"] is True

    n_try2 = _get_challenge(client, "activate", key_id=key_id)
    blocked_until_reset = client.post(
        "/v1/licenses/activate",
        json={
            "activation_key": activation_key,
            "nonce": n_try2,
            "timestamp_utc": ts,
            "device_public_key_spki": dev2.spki_b64,
            "key_storage_kind": dev2.storage_kind,
            "signature": dev2.sign_challenge(purpose="activate", nonce=n_try2, key_id=key_id, ts=ts),
        },
    )
    assert blocked_until_reset.status_code == 403
    assert blocked_until_reset.json()["detail"]["code"] == "ADMIN_RESET_REQUIRED"

    # support_admin cannot reset devices, create users, generate/suspend/revoke licenses
    with TestClient(app) as sup_client:
        sup_csrf, _ = _admin_login_with_mfa(sup_client, "support@example.com", "T7w@Mn3%Vx9&Bc2Y")
        assert sup_client.get("/v1/admin/users").status_code == 200
        assert sup_client.get("/v1/admin/licenses").status_code == 200
        assert sup_client.get("/v1/admin/events").status_code == 200

        assert (
            sup_client.post(
                "/v1/admin/users",
                headers={"X-CSRF-Token": sup_csrf},
                json={"email": "denied@example.com"},
            ).status_code
            == 403
        )
        assert (
            sup_client.post(
                f"/v1/admin/licenses/{license_id}/reset-device",
                headers={"X-CSRF-Token": sup_csrf},
                json={"reason": "Unauthorized attempt", "totp_code": "123456"},
            ).status_code
            == 403
        )
        assert (
            sup_client.post(
                f"/v1/admin/licenses/{license_id}/revoke",
                headers={"X-CSRF-Token": sup_csrf},
                json={"reason": "Unauthorized revoke"},
            ).status_code
            == 403
        )

    # super_admin performs authorized device reset with mandatory fresh TOTP
    reset_r = client.post(
        f"/v1/admin/licenses/{license_id}/reset-device",
        headers={"X-CSRF-Token": super_csrf},
        json={
            "reason": "Verified hardware replacement",
            "totp_code": compute_totp_code(super_totp_secret),
        },
    )
    assert reset_r.status_code == 200
    assert reset_r.json()["reset_count"] == 1
    assert reset_r.json()["device_reset_required"] is False

    # Device 2 now activates cleanly, and old Device 1 history is preserved
    n_dev2_ok = _get_challenge(client, "activate", key_id=key_id)
    act2_ok = client.post(
        "/v1/licenses/activate",
        json={
            "activation_key": activation_key,
            "nonce": n_dev2_ok,
            "timestamp_utc": ts,
            "device_public_key_spki": dev2.spki_b64,
            "key_storage_kind": dev2.storage_kind,
            "signature": dev2.sign_challenge(purpose="activate", nonce=n_dev2_ok, key_id=key_id, ts=ts),
        },
    )
    assert act2_ok.status_code == 200
    device2_id = act2_ok.json()["device_id"]

    with Session(engine) as db:
        dev_rows = db.execute(select(Device)).scalars().all()
        assert len(dev_rows) == 2

    # Suspend blocks refresh
    susp_r = client.post(
        f"/v1/admin/licenses/{license_id}/suspend",
        headers={"X-CSRF-Token": super_csrf},
        json={"reason": "Billing hold"},
    )
    assert susp_r.status_code == 200
    assert susp_r.json()["status"] == "suspended"

    n_susp = _get_challenge(client, "refresh", key_id=key_id, license_id=license_id)
    ref_susp = client.post(
        "/v1/licenses/refresh",
        json={
            "license_id": license_id,
            "device_id": device2_id,
            "nonce": n_susp,
            "timestamp_utc": ts,
            "device_public_key_spki": dev2.spki_b64,
            "signature": dev2.sign_challenge(purpose="refresh", nonce=n_susp, key_id=key_id, ts=ts),
        },
    )
    assert ref_susp.status_code == 403
    assert ref_susp.json()["detail"]["code"] == "LICENSE_SUSPENDED"

    # Revoke blocks everything permanently while prior offline lease remains cryptographically valid until exp
    rev_r = client.post(
        f"/v1/admin/licenses/{license_id}/revoke",
        headers={"X-CSRF-Token": super_csrf},
        json={"reason": "Refunded"},
    )
    assert rev_r.status_code == 200
    assert rev_r.json()["status"] == "revoked"
    assert rev_r.json()["active_device"] is None

    n_rev = _get_challenge(client, "verify", key_id=key_id, license_id=license_id)
    ver_rev = client.post(
        "/v1/licenses/verify",
        json={
            "license_id": license_id,
            "device_id": device2_id,
            "nonce": n_rev,
            "timestamp_utc": ts,
            "device_public_key_spki": dev2.spki_b64,
            "signature": dev2.sign_challenge(purpose="verify", nonce=n_rev, key_id=key_id, ts=ts),
        },
    )
    assert ver_rev.status_code == 403
    assert ver_rev.json()["detail"]["code"] == "LICENSE_REVOKED"

    # Previously issued offline lease for Device 2 still verifies offline until its 48h exp
    assert verify_es256_lease(
        act2_ok.json()["lease_token"],
        pub_keys,
        expected_device_thumbprint=dev2.thumbprint,
        now_ts=ts + 120,
    ).device_id == device2_id


def test_simultaneous_activation_race_permits_only_one_device(stage2e_env):
    client, app, engine = stage2e_env
    super_csrf, _ = _admin_login_with_mfa(client, "super@example.com", "K9x!Qp2#Lm8$Zv4R")

    user_r = client.post(
        "/v1/admin/users",
        headers={"X-CSRF-Token": super_csrf},
        json={"email": "race@example.com", "full_name": "Race Tester"},
    )
    lic_r = client.post(
        "/v1/admin/licenses",
        headers={"X-CSRF-Token": super_csrf},
        json={"user_id": user_r.json()["id"]},
    )
    activation_key = lic_r.json()["activation_key"]
    key_id = lic_r.json()["key_id"]
    lic_id = lic_r.json()["id"]

    dev_a = DeviceClientSim("RACE-A")
    dev_b = DeviceClientSim("RACE-B")
    ts = int(datetime.now(timezone.utc).timestamp())
    nonce_a = _get_challenge(client, "activate", key_id=key_id)
    nonce_b = _get_challenge(client, "activate", key_id=key_id)

    def _activate(dev: DeviceClientSim, nonce: str) -> int:
        with TestClient(app) as c:
            resp = c.post(
                "/v1/licenses/activate",
                json={
                    "activation_key": activation_key,
                    "nonce": nonce,
                    "timestamp_utc": ts,
                    "device_public_key_spki": dev.spki_b64,
                    "key_storage_kind": dev.storage_kind,
                    "machine_label": dev.label,
                    "signature": dev.sign_challenge(purpose="activate", nonce=nonce, key_id=key_id, ts=ts),
                },
            )
            return resp.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_a = pool.submit(_activate, dev_a, nonce_a)
        f_b = pool.submit(_activate, dev_b, nonce_b)
        statuses = sorted([f_a.result(), f_b.result()])

    assert statuses == [200, 409]
    with Session(engine) as db:
        active_devs = db.execute(
            select(Device).where(Device.is_active.is_(True))
        ).scalars().all()
        # Only one active device exists for this license
        assert sum(1 for d in active_devs if str(d.license_id) == lic_id) == 1


def test_expired_license_request_size_limit_and_production_https_enforcement(stage2e_env, tmp_path: Path):
    client, _app, _engine = stage2e_env
    super_csrf, _ = _admin_login_with_mfa(client, "super@example.com", "K9x!Qp2#Lm8$Zv4R")

    user_r = client.post(
        "/v1/admin/users",
        headers={"X-CSRF-Token": super_csrf},
        json={"email": "exp@example.com"},
    )
    lic_r = client.post(
        "/v1/admin/licenses",
        headers={"X-CSRF-Token": super_csrf},
        json={
            "user_id": user_r.json()["id"],
            "expires_at": (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(),
        },
    )
    exp_key = lic_r.json()["activation_key"]
    key_id = lic_r.json()["key_id"]

    dev = DeviceClientSim("EXP-PC")
    ts = int(datetime.now(timezone.utc).timestamp())
    nonce = _get_challenge(client, "activate", key_id=key_id)
    exp_resp = client.post(
        "/v1/licenses/activate",
        json={
            "activation_key": exp_key,
            "nonce": nonce,
            "timestamp_utc": ts,
            "device_public_key_spki": dev.spki_b64,
            "key_storage_kind": "tpm_ksp",
            "signature": dev.sign_challenge(purpose="activate", nonce=nonce, key_id=key_id, ts=ts),
        },
    )
    assert exp_resp.status_code == 403
    assert exp_resp.json()["detail"]["code"] == "LICENSE_EXPIRED"

    # Security headers present
    assert exp_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert exp_resp.headers["X-Frame-Options"] == "DENY"
    assert exp_resp.headers["Cache-Control"] == "no-store"

    # Oversized body (> 16384 bytes) rejected with 413
    oversized = client.post(
        "/v1/auth/challenge",
        content=b'{"purpose":"activate","pad":"' + (b"x" * 20000) + b'"}',
        headers={"Content-Type": "application/json"},
    )
    assert oversized.status_code == 413
    assert oversized.json()["detail"]["code"] == "REQUEST_TOO_LARGE"

    # Production HTTPS enforcement middleware
    priv_pem, pub_pem = generate_p256_keypair_pem()
    prod_settings = Settings(
        APP_ENV="production",
        APP_DEBUG=False,
        DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/comma_answer",
        ADMIN_SESSION_SECRET="p" * 40,
        LICENSE_PEPPER="q" * 40,
        ES256_PRIVATE_KEY=priv_pem,
        ES256_PUBLIC_KEY=pub_pem,
    )
    prod_app = create_app(settings=prod_settings)
    with TestClient(prod_app) as prod_client:
        http_blocked = prod_client.post("/v1/auth/challenge", json={"purpose": "activate"})
        assert http_blocked.status_code == 400
        assert http_blocked.json()["detail"]["code"] == "HTTPS_REQUIRED"
