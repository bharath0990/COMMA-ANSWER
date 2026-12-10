import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

import app.core.security as security_mod
from app.core.config import Settings
from app.core.crypto import (
    generate_p256_keypair_pem,
    load_p256_private_key,
    load_p256_public_key_pem,
    sign_es256_key_manifest,
    sign_es256_lease,
    verify_es256_key_manifest,
    verify_es256_lease,
)
from app.core.rate_limit import (
    RateLimiterUnavailableError,
    RedisSlidingWindowRateLimiter,
)
from app.core.security import compute_totp_code
from app.models import Admin, LicenseEvent
from app.services.key_management import register_initial_signing_key, rotate_signing_key
from tests.test_stage2c_admin_auth import SyncToAsyncSessionAdapter
from tests.test_stage2e_licensing_apis import (
    DeviceClientSim,
    _admin_login_with_mfa,
    _get_challenge,
    stage2e_env,  # noqa: F401
)


def test_mandatory_totp_device_reset_and_replay_prevention(stage2e_env, monkeypatch):
    client, _app, engine = stage2e_env
    super_csrf, super_secret = _admin_login_with_mfa(
        client, "super@example.com", "K9x!Qp2#Lm8$Zv4R"
    )

    # Create user + license + bind device 1
    u = client.post(
        "/v1/admin/users",
        headers={"X-CSRF-Token": super_csrf},
        json={"email": "reset_test@example.com", "full_name": "Reset Tester"},
    ).json()
    lic = client.post(
        "/v1/admin/licenses",
        headers={"X-CSRF-Token": super_csrf},
        json={"user_id": u["id"], "offline_grace_hours": 48},
    ).json()
    lic_id = lic["id"]
    key_id = lic["key_id"]
    act_key = lic["activation_key"]

    dev1 = DeviceClientSim("DEV-1")
    ts = int(time.time())
    n1 = _get_challenge(client, "activate", key_id=key_id)
    assert (
        client.post(
            "/v1/licenses/activate",
            json={
                "activation_key": act_key,
                "nonce": n1,
                "timestamp_utc": ts,
                "device_public_key_spki": dev1.spki_b64,
                "key_storage_kind": "tpm_ksp",
                "signature": dev1.sign_challenge(
                    purpose="activate", nonce=n1, key_id=key_id, ts=ts
                ),
            },
        ).status_code
        == 200
    )

    # 1. Missing totp_code -> rejected at API schema level (422)
    missing_res = client.post(
        f"/v1/admin/licenses/{lic_id}/reset-device",
        headers={"X-CSRF-Token": super_csrf},
        json={"reason": "Missing TOTP attempt"},
    )
    assert missing_res.status_code == 422

    # 2. Invalid totp_code -> rejected (401) and recorded in audit log
    bad_res = client.post(
        f"/v1/admin/licenses/{lic_id}/reset-device",
        headers={"X-CSRF-Token": super_csrf},
        json={"reason": "Invalid TOTP attempt", "totp_code": "000000"},
    )
    assert bad_res.status_code == 401
    assert bad_res.json()["detail"]["code"] == "INVALID_MFA_CODE"

    # Freeze clock inside fixed step for deterministic replay check
    base_ts = (int(time.time()) // 30) * 30 + 10
    monkeypatch.setattr(security_mod.time, "time", lambda: base_ts)
    code_step_1 = compute_totp_code(super_secret, for_time=base_ts)

    # 3. Valid fresh TOTP code -> reset succeeds
    ok_res = client.post(
        f"/v1/admin/licenses/{lic_id}/reset-device",
        headers={"X-CSRF-Token": super_csrf},
        json={"reason": "Verified laptop swap", "totp_code": code_step_1},
    )
    assert ok_res.status_code == 200
    assert ok_res.json()["reset_count"] == 1

    # Re-bind Device 2 cleanly
    dev2 = DeviceClientSim("DEV-2")
    n2 = _get_challenge(client, "activate", key_id=key_id)
    ts_real = int(datetime_ts := __import__("datetime").datetime.now(__import__("datetime").timezone.utc).timestamp())
    assert (
        client.post(
            "/v1/licenses/activate",
            json={
                "activation_key": act_key,
                "nonce": n2,
                "timestamp_utc": ts_real,
                "device_public_key_spki": dev2.spki_b64,
                "key_storage_kind": "dpapi_cng",
                "signature": dev2.sign_challenge(
                    purpose="activate", nonce=n2, key_id=key_id, ts=ts_real
                ),
            },
        ).status_code
        == 200
    )

    # 4. Reused TOTP code from same 30s time step -> rejected (TOTP_CODE_REUSED)
    replay_res = client.post(
        f"/v1/admin/licenses/{lic_id}/reset-device",
        headers={"X-CSRF-Token": super_csrf},
        json={"reason": "Replay same TOTP", "totp_code": code_step_1},
    )
    assert replay_res.status_code == 401
    assert replay_res.json()["detail"]["code"] == "TOTP_CODE_REUSED"

    # 5. Advancing +30s to next TOTP window accepts the fresh code
    next_ts = base_ts + 30
    monkeypatch.setattr(security_mod.time, "time", lambda: next_ts)
    code_step_2 = compute_totp_code(super_secret, for_time=next_ts)
    ok_res_2 = client.post(
        f"/v1/admin/licenses/{lic_id}/reset-device",
        headers={"X-CSRF-Token": super_csrf},
        json={"reason": "Fresh next-step swap", "totp_code": code_step_2},
    )
    assert ok_res_2.status_code == 200
    assert ok_res_2.json()["reset_count"] == 2

    # Verify failed reset audit logs exist
    with Session(engine) as db:
        failed_events = (
            db.execute(
                select(LicenseEvent).where(LicenseEvent.event_type == "device_reset_failed")
            )
            .scalars()
            .all()
        )
        reasons = {e.details.get("reason") for e in failed_events}
        assert {"invalid_mfa_code", "totp_code_reused"}.issubset(reasons)


@pytest.mark.anyio
async def test_authenticated_signing_key_rollover_and_untrusted_rejection(stage2e_env):
    client, app, engine = stage2e_env

    priv1_pem = app.state.settings.es256_private_key
    pub1_pem = app.state.signing_public_pem
    priv1 = load_p256_private_key(priv1_pem)
    pub1 = load_p256_public_key_pem(pub1_pem)

    priv2_pem, pub2_pem = generate_p256_keypair_pem()
    priv2 = load_p256_private_key(priv2_pem)
    pub2 = load_p256_public_key_pem(pub2_pem)

    evil_priv_pem, evil_pub_pem = generate_p256_keypair_pem()
    evil_priv = load_p256_private_key(evil_priv_pem)

    with Session(engine) as sync_db:
        adb = SyncToAsyncSessionAdapter(sync_db)
        await register_initial_signing_key(adb, kid="ca-lease-v1", public_key_pem=pub1_pem)
        rotated = await rotate_signing_key(
            adb,
            new_kid="ca-lease-v2",
            new_public_key_pem=pub2_pem,
            endorsement_private_key=priv1,
            endorsement_kid="ca-lease-v1",
        )
        assert rotated.rollover_manifest_token is not None
        manifest_token = rotated.rollover_manifest_token
        await adb.commit()

    # Client trusts ONLY original anchor ca-lease-v1
    verified_manifest = verify_es256_key_manifest(
        manifest_token,
        {"ca-lease-v1": pub1},
        expected_product="comma-answer-desktop",
    )
    assert verified_manifest["signer_kid"] == "ca-lease-v1"
    accepted = {
        k["kid"]: load_p256_public_key_pem(k["public_key_pem"])
        for k in verified_manifest["keys"]
        if k["status"] in {"active", "verify_only"}
    }
    assert "ca-lease-v1" in accepted and "ca-lease-v2" in accepted

    # Leases signed by BOTH old key v1 and new key v2 verify cleanly during migration
    v1_lease, _ = sign_es256_lease(
        private_key=priv1,
        kid="ca-lease-v1",
        license_id="lic-1",
        device_id="dev-1",
        device_thumbprint="a" * 64,
        product="comma-answer-desktop",
        revocation_version=1,
        permissions=["ai:answer"],
    )
    v2_lease, _ = sign_es256_lease(
        private_key=priv2,
        kid="ca-lease-v2",
        license_id="lic-1",
        device_id="dev-1",
        device_thumbprint="a" * 64,
        product="comma-answer-desktop",
        revocation_version=1,
        permissions=["ai:answer"],
    )
    assert verify_es256_lease(v1_lease, accepted).kid == "ca-lease-v1"
    assert verify_es256_lease(v2_lease, accepted).kid == "ca-lease-v2"

    # Untrusted manifest signed by rogue key MUST be rejected
    rogue_manifest = sign_es256_key_manifest(
        signer_private_key=evil_priv,
        signer_kid="ca-evil-v9",
        keys=[{"kid": "ca-evil-v9", "status": "active", "public_key_pem": evil_pub_pem}],
        seq=99,
    )
    with pytest.raises(ValueError, match="Unknown or untrusted"):
        verify_es256_key_manifest(rogue_manifest, {"ca-lease-v1": pub1})

    # Public endpoint distributes both keys and signed manifest
    pub_resp = client.get("/v1/keys/public")
    assert pub_resp.status_code == 200
    body = pub_resp.json()
    assert {k["kid"] for k in body["keys"]} == {"ca-lease-v1", "ca-lease-v2"}
    assert body["key_manifest_token"] == manifest_token


def test_multiworker_redis_requirement_and_fail_closed_rate_limiting():
    priv_pem, pub_pem = generate_p256_keypair_pem()

    with pytest.raises(ValueError, match="REDIS_URL is required in production"):
        Settings(
            APP_ENV="production",
            APP_DEBUG=False,
            DATABASE_URL="postgresql+asyncpg://u:p@db.example.com:5432/postgres",
            ADMIN_SESSION_SECRET="x" * 40,
            LICENSE_PEPPER="y" * 40,
            ES256_PRIVATE_KEY=priv_pem,
            ES256_PUBLIC_KEY=pub_pem,
            WEB_CONCURRENCY=4,
            REDIS_URL="",
        )

    class _DownRedis:
        def eval(self, *_args, **_kwargs):
            raise ConnectionError("Redis unavailable")

    limiter = RedisSlidingWindowRateLimiter(
        redis_client=_DownRedis(),
        fail_closed_sensitive=True,
    )
    # Sensitive auth/activation buckets MUST fail closed
    for bucket in ("admin_login_ip", "admin_mfa", "license_activate_ip", "challenge_issue"):
        with pytest.raises(RateLimiterUnavailableError):
            limiter.allow(f"{bucket}:127.0.0.1", 10, 60)

    # Non-sensitive verify bucket degrades gracefully to bounded local ceiling
    ok, _ = limiter.allow("license_verify_ip:127.0.0.1", 10, 60)
    assert ok is True
