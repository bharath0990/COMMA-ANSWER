import base64
import json
import shutil
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.cli import bootstrap_first_admin_sync
from app.core.config import Settings
from app.core.crypto import (
    b64url_encode,
    generate_p256_keypair_pem,
    load_p256_public_key_pem,
    verify_es256_lease,
)
from app.core.rate_limit import SlidingWindowRateLimiter
from app.core.security import compute_totp_code
from app.main import create_app
from app.models import AuthChallenge, Device, LicenseEvent
from app.services.challenges import issue_challenge, purge_expired_challenges
from tests.test_stage2c_admin_auth import SyncToAsyncSessionAdapter
from tests.test_stage2e_licensing_apis import DeviceClientSim, _admin_login_with_mfa, _get_challenge


def _init_db(db_path: Path):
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


def test_unauthenticated_enumeration_and_lease_tampering_defenses(tmp_path: Path):
    engine = _init_db(tmp_path / "sec_enum.db")
    priv_pem, pub_pem = generate_p256_keypair_pem()
    settings = Settings(
        APP_ENV="test",
        ADMIN_SESSION_SECRET="s" * 40,
        LICENSE_PEPPER="p" * 40,
        ES256_PRIVATE_KEY=priv_pem,
        ES256_PUBLIC_KEY=pub_pem,
    )
    app = create_app(settings=settings)

    async def _override_get_db():
        with Session(engine) as sync_db:
            yield SyncToAsyncSessionAdapter(sync_db)

    app.dependency_overrides[get_db] = _override_get_db

    try:
        with TestClient(app) as client:
            dev = DeviceClientSim("PROBE-PC")
            ts = int(datetime.now(timezone.utc).timestamp())
            sig = dev.sign_challenge(purpose="verify", nonce="n" * 32, key_id="AAAAAAAA", ts=ts)

            # Unknown license_id and unknown device_id return identical generic response
            r1 = client.post(
                "/v1/licenses/verify",
                json={
                    "license_id": "11111111-1111-1111-1111-111111111111",
                    "device_id": "22222222-2222-2222-2222-222222222222",
                    "nonce": "n" * 32,
                    "timestamp_utc": ts,
                    "device_public_key_spki": dev.spki_b64,
                    "signature": sig,
                },
            )
            assert r1.status_code == 403
            assert r1.json()["detail"]["code"] == "LICENSE_VERIFICATION_FAILED"

            # Forged JWS with alg=none rejected
            forged_hdr = b64url_encode(json.dumps({"alg": "none", "kid": "ca-lease-v1", "typ": "ca_lease+jwt"}).encode())
            forged_pay = b64url_encode(json.dumps({"license_id": "x"}).encode())
            pub_key = load_p256_public_key_pem(pub_pem)
            with pytest.raises(ValueError):
                verify_es256_lease(f"{forged_hdr}.{forged_pay}.AAAA", {"ca-lease-v1": pub_key})

            # SQL injection strings in activation_key / challenge key_id safely handled
            sqli_act = client.post(
                "/v1/licenses/activate",
                json={
                    "activation_key": "' OR 1=1; DROP TABLE licenses;--",
                    "nonce": "n" * 32,
                    "timestamp_utc": ts,
                    "device_public_key_spki": dev.spki_b64,
                    "key_storage_kind": "tpm_ksp",
                    "signature": sig,
                },
            )
            assert sqli_act.status_code == 401
    finally:
        engine.dispose()


def test_proxy_header_spoof_resistance_and_bounded_rate_limiter():
    # Spoofed X-Forwarded-Proto must NOT bypass HTTPS in production when TRUST_PROXY_HEADERS=False
    priv_pem, pub_pem = generate_p256_keypair_pem()
    prod_settings = Settings(
        APP_ENV="production",
        APP_DEBUG=False,
        DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/comma_answer",
        ADMIN_SESSION_SECRET="a" * 40,
        LICENSE_PEPPER="b" * 40,
        ES256_PRIVATE_KEY=priv_pem,
        ES256_PUBLIC_KEY=pub_pem,
        TRUST_PROXY_HEADERS=False,
    )
    prod_app = create_app(settings=prod_settings)
    with TestClient(prod_app) as client:
        spoofed = client.post(
            "/v1/auth/challenge",
            json={"purpose": "activate"},
            headers={"X-Forwarded-Proto": "https"},
        )
        assert spoofed.status_code == 400
        assert spoofed.json()["detail"]["code"] == "HTTPS_REQUIRED"

    # Spoofed X-Forwarded-For must NOT bypass rate limiting when TRUST_PROXY_HEADERS=False
    dev_app = create_app(settings=Settings(APP_ENV="test", TRUST_PROXY_HEADERS=False))
    with TestClient(dev_app) as client:
        # Exhaust 10 login attempts using different spoofed X-Forwarded-For headers
        for idx in range(10):
            r = client.post(
                "/v1/admin/auth/login",
                json={"email": f"user{idx}@example.com", "password": "SomePassword!123"},
                headers={"X-Forwarded-For": f"10.0.0.{idx + 1}"},
            )
            assert r.status_code in (401, 503)  # DB unconfigured -> 503 after rate-limit check
        blocked = client.post(
            "/v1/admin/auth/login",
            json={"email": "user99@example.com", "password": "SomePassword!123"},
            headers={"X-Forwarded-For": "198.51.100.77"},
        )
        assert blocked.status_code == 429

    # Bounded rate limiter evicts oldest buckets instead of growing infinitely
    limiter = SlidingWindowRateLimiter(max_buckets=3)
    for i in range(10):
        limiter.allow(f"ip:{i}", max_requests=5, window_seconds=60)
    assert len(limiter._buckets) <= 3


def test_database_failure_readiness_restart_concurrent_refresh_and_backup_restore(tmp_path: Path):
    db_path = tmp_path / "reliability.db"
    backup_path = tmp_path / "reliability_backup.db"
    engine = _init_db(db_path)

    priv_pem, pub_pem = generate_p256_keypair_pem()
    app_settings = Settings(
        APP_ENV="test",
        ADMIN_SESSION_SECRET="r" * 40,
        LICENSE_PEPPER="l" * 40,
        ES256_PRIVATE_KEY=priv_pem,
        ES256_PUBLIC_KEY=pub_pem,
    )

    def _make_wired_app(target_engine):
        application = create_app(settings=app_settings)

        async def _override_get_db():
            with Session(target_engine) as sync_db:
                yield SyncToAsyncSessionAdapter(sync_db)

        application.dependency_overrides[get_db] = _override_get_db
        return application

    # 1. Verify /ready returns 503 on DB outage without leaking secrets/URIs
    broken_app = create_app(settings=Settings(APP_ENV="test"))

    async def _broken_db():
        class BrokenSession:
            async def execute(self, *_args, **_kwargs):
                raise OperationalError("SELECT 1", {}, Exception("connection refused postgres://secret@host"))

        yield BrokenSession()

    broken_app.dependency_overrides[get_db] = _broken_db
    with TestClient(broken_app) as broken_client:
        assert broken_client.get("/health").status_code == 200
        ready_fail = broken_client.get("/ready")
        assert ready_fail.status_code == 503
        assert ready_fail.json()["detail"]["code"] == "DATABASE_UNAVAILABLE"
        assert "postgres://" not in ready_fail.text

    # 2. Bootstrap, activate device, then simulate backend restart & concurrent refresh
    with Session(engine) as sync_db:
        bootstrap_first_admin_sync(sync_db, "super@example.com", "K9x!Qp2#Lm8$Zv4R")

    app1 = _make_wired_app(engine)
    with TestClient(app1) as c1:
        assert c1.get("/ready").status_code == 200
        csrf, _totp_secret = _admin_login_with_mfa(c1, "super@example.com", "K9x!Qp2#Lm8$Zv4R")
        user_r = c1.post("/v1/admin/users", headers={"X-CSRF-Token": csrf}, json={"email": "rel@example.com"})
        lic_r = c1.post("/v1/admin/licenses", headers={"X-CSRF-Token": csrf}, json={"user_id": user_r.json()["id"]})
        act_key = lic_r.json()["activation_key"]
        key_id = lic_r.json()["key_id"]
        lic_id = lic_r.json()["id"]

        dev = DeviceClientSim("REL-PC")
        ts = int(datetime.now(timezone.utc).timestamp())
        nonce = _get_challenge(c1, "activate", key_id=key_id)
        act_r = c1.post(
            "/v1/licenses/activate",
            json={
                "activation_key": act_key,
                "nonce": nonce,
                "timestamp_utc": ts,
                "device_public_key_spki": dev.spki_b64,
                "key_storage_kind": "tpm_ksp",
                "signature": dev.sign_challenge(purpose="activate", nonce=nonce, key_id=key_id, ts=ts),
            },
        )
        assert act_r.status_code == 200
        dev_id = act_r.json()["device_id"]

    # Simulate backend process restart (fresh FastAPI app instance against same DB + secrets)
    app2 = _make_wired_app(engine)
    with TestClient(app2) as c2:
        # Concurrent 5x refresh requests
        nonces = [_get_challenge(c2, "refresh", key_id=key_id, license_id=lic_id) for _ in range(5)]

        def _do_refresh(n: str) -> int:
            with TestClient(app2) as tc:
                resp = tc.post(
                    "/v1/licenses/refresh",
                    json={
                        "license_id": lic_id,
                        "device_id": dev_id,
                        "nonce": n,
                        "timestamp_utc": ts,
                        "device_public_key_spki": dev.spki_b64,
                        "signature": dev.sign_challenge(purpose="refresh", nonce=n, key_id=key_id, ts=ts),
                    },
                )
                return resp.status_code

        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(_do_refresh, nonces))
        assert results == [200, 200, 200, 200, 200]

        # Audit logs never contain raw activation key or private key
        with Session(engine) as db:
            events = db.execute(select(LicenseEvent)).scalars().all()
            for evt in events:
                serialized = json.dumps(evt.details)
                assert act_key not in serialized
                assert "BEGIN PRIVATE KEY" not in serialized
                assert "K9x!Qp2#Lm8$Zv4R" not in serialized

    engine.dispose()

    # 3. Backup and Restore test
    shutil.copy2(db_path, backup_path)
    db_path.unlink()
    assert not db_path.exists()
    shutil.copy2(backup_path, db_path)

    restored_engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    try:
        app_restored = _make_wired_app(restored_engine)
        with TestClient(app_restored) as c_restored:
            n_after = _get_challenge(c_restored, "verify", key_id=key_id, license_id=lic_id)
            v_after = c_restored.post(
                "/v1/licenses/verify",
                json={
                    "license_id": lic_id,
                    "device_id": dev_id,
                    "nonce": n_after,
                    "timestamp_utc": ts,
                    "device_public_key_spki": dev.spki_b64,
                    "signature": dev.sign_challenge(purpose="verify", nonce=n_after, key_id=key_id, ts=ts),
                },
            )
            assert v_after.status_code == 200
    finally:
        restored_engine.dispose()


@pytest.mark.anyio
async def test_purge_expired_challenges_keeps_active_challenges(tmp_path: Path):
    engine = _init_db(tmp_path / "purge.db")
    try:
        now = datetime.now(timezone.utc)
        with Session(engine) as sync_db:
            db = SyncToAsyncSessionAdapter(sync_db)
            ch_old = await issue_challenge(db, purpose="activate", ttl_seconds=1)
            ch_old.expires_at = now - timedelta(minutes=5)
            ch_live = await issue_challenge(db, purpose="activate", ttl_seconds=120)
            await db.commit()

            deleted = await purge_expired_challenges(db, now=now)
            await db.commit()
            assert deleted == 1

            remaining = sync_db.execute(select(AuthChallenge)).scalars().all()
            assert len(remaining) == 1
            assert remaining[0].nonce == ch_live.nonce
    finally:
        engine.dispose()
