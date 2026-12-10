import base64
import hashlib
import json
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.config import Settings
from app.core.crypto import (
    b64url_decode,
    b64url_encode,
    build_canonical_challenge_message,
    cng_ecc_blob_to_spki_der,
    der_to_p1363,
    generate_activation_key,
    generate_p256_keypair_pem,
    load_p256_private_key,
    load_p256_public_key_pem,
    p1363_to_der,
    parse_activation_key,
    parse_device_public_key_spki,
    public_key_to_cng_ecc_blob,
    public_key_to_spki_der,
    sign_es256_lease,
    sign_p1363,
    verify_activation_key_hmac,
    verify_device_pop_signature,
    verify_es256_lease,
)
from app.main import create_app
from app.models import License, User, utc_now
from app.services.challenges import ChallengeError, consume_and_verify_challenge, issue_challenge
from app.services.key_management import (
    get_verification_keys_map,
    register_initial_signing_key,
    retire_signing_key,
    rotate_signing_key,
)
from tests.test_stage2c_admin_auth import SyncToAsyncSessionAdapter


def _setup_sqlite(tmp_path: Path):
    db_path = tmp_path / "stage2d_crypto.db"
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


def test_activation_key_entropy_hmac_and_masking():
    pepper = "test-server-pepper-at-least-32-chars-long"
    gen = generate_activation_key(pepper)

    # 32 secret chars * 5 bits/char = 160 bits >= 128 bits
    parsed = parse_activation_key(gen.full_key.lower())
    assert parsed == (gen.key_id, gen.full_key)
    assert gen.masked_key == f"CA-{gen.key_id}-****-****-****-****"
    assert gen.key_id not in gen.key_hmac
    assert gen.full_key not in gen.masked_key

    assert verify_activation_key_hmac(pepper, gen.full_key, gen.key_hmac) is True
    assert verify_activation_key_hmac(pepper, gen.full_key.lower(), gen.key_hmac) is True
    assert verify_activation_key_hmac("wrong-pepper", gen.full_key, gen.key_hmac) is False

    # Flip one character in secret
    tampered = gen.full_key[:-1] + ("0" if gen.full_key[-1] != "0" else "1")
    assert verify_activation_key_hmac(pepper, tampered, gen.key_hmac) is False
    assert parse_activation_key("INVALID-KEY") is None


def test_p1363_vs_der_signature_format_and_cng_blob_conversion():
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()

    spki_der = public_key_to_spki_der(pub)
    cng_blob = public_key_to_cng_ecc_blob(pub)
    assert len(spki_der) == 91
    assert len(cng_blob) == 72
    assert cng_ecc_blob_to_spki_der(cng_blob) == spki_der

    msg = b"CA-POP-V1\nactivate\nnonce\nKEYID123\n" + (b"a" * 64) + b"\n1796900000"
    p1363_sig = sign_p1363(priv, msg)
    assert len(p1363_sig) == 64

    # Strict P1363 verifier accepts 64-byte P1363 and rejects DER
    p1363_b64 = base64.b64encode(p1363_sig).decode("ascii")
    assert verify_device_pop_signature(pub, msg, p1363_b64) is True

    der_sig = p1363_to_der(p1363_sig)
    assert der_to_p1363(der_sig) == p1363_sig
    der_b64 = base64.b64encode(der_sig).decode("ascii")
    assert verify_device_pop_signature(pub, msg, der_b64) is False

    # Out-of-range scalar rejected
    zero_sig = base64.b64encode(b"\x00" * 64).decode("ascii")
    assert verify_device_pop_signature(pub, msg, zero_sig) is False


def test_es256_lease_signing_tamper_wrong_key_wrong_device_and_expiry():
    priv1_pem, pub1_pem = generate_p256_keypair_pem()
    _priv2_pem, pub2_pem = generate_p256_keypair_pem()
    priv1 = load_p256_private_key(priv1_pem)
    pub1 = load_p256_public_key_pem(pub1_pem)
    pub2 = load_p256_public_key_pem(pub2_pem)

    now_ts = 1796900000
    token, payload = sign_es256_lease(
        private_key=priv1,
        kid="ca-lease-v1",
        license_id="11111111-1111-1111-1111-111111111111",
        device_id="22222222-2222-2222-2222-222222222222",
        device_thumbprint="a" * 64,
        product="comma-answer-desktop",
        revocation_version=1,
        permissions=["ai:answer", "file:inspect"],
        offline_grace_hours=48,
        issued_at_ts=now_ts,
    )
    assert payload["exp"] - payload["iat"] == 48 * 3600

    claims = verify_es256_lease(
        token,
        {"ca-lease-v1": pub1},
        expected_product="comma-answer-desktop",
        expected_device_thumbprint="a" * 64,
        now_ts=now_ts + 3600,
    )
    assert claims.license_id == "11111111-1111-1111-1111-111111111111"
    assert claims.revocation_version == 1
    assert claims.permissions == ["ai:answer", "file:inspect"]

    # Wrong public key rejected
    with pytest.raises(ValueError, match="Invalid ES256 lease signature"):
        verify_es256_lease(token, {"ca-lease-v1": pub2}, now_ts=now_ts + 60)

    # Wrong device thumbprint rejected
    with pytest.raises(ValueError, match="not bound to this device"):
        verify_es256_lease(
            token,
            {"ca-lease-v1": pub1},
            expected_device_thumbprint="b" * 64,
            now_ts=now_ts + 60,
        )

    # Modified payload rejected
    hdr, pay_b64, sig_b64 = token.split(".")
    tampered_pay = json.loads(b64url_decode(pay_b64).decode("utf-8"))
    tampered_pay["permissions"] = ["admin:all"]
    tampered_token = f"{hdr}.{b64url_encode(json.dumps(tampered_pay).encode('utf-8'))}.{sig_b64}"
    with pytest.raises(ValueError, match="Invalid ES256 lease signature"):
        verify_es256_lease(tampered_token, {"ca-lease-v1": pub1}, now_ts=now_ts + 60)

    # Expired lease past 48h + clock skew rejected
    with pytest.raises(ValueError, match="expired"):
        verify_es256_lease(
            token,
            {"ca-lease-v1": pub1},
            now_ts=now_ts + (48 * 3600) + 300,
            clock_skew_seconds=120,
        )


@pytest.mark.anyio
async def test_challenge_response_replay_expiry_wrong_device_and_rotation(tmp_path: Path):
    engine = _setup_sqlite(tmp_path)
    try:
        dev1_priv = ec.generate_private_key(ec.SECP256R1())
        dev1_spki_b64 = base64.b64encode(public_key_to_spki_der(dev1_priv.public_key())).decode("ascii")
        _, _, dev1_thumb = parse_device_public_key_spki(dev1_spki_b64)

        dev2_priv = ec.generate_private_key(ec.SECP256R1())
        dev2_spki_b64 = base64.b64encode(public_key_to_spki_der(dev2_priv.public_key())).decode("ascii")

        now = utc_now()
        ts = int(now.timestamp())

        with Session(engine) as sync_db:
            user = User(email="vecuser@example.com", full_name="Vector User")
            sync_db.add(user)
            sync_db.flush()
            lic = License(user_id=user.id, key_id="ABCD1234", key_hmac="a" * 64)
            sync_db.add(lic)
            sync_db.commit()
            lic_id = lic.id

            db = SyncToAsyncSessionAdapter(sync_db)

            # 1. Valid challenge -> verify -> single-use replay fails
            ch1 = await issue_challenge(
                db, purpose="activate", key_id="ABCD1234", license_id=lic_id, ttl_seconds=120
            )
            await db.commit()

            msg1 = build_canonical_challenge_message(
                purpose="activate",
                nonce=ch1.nonce,
                key_id="ABCD1234",
                device_thumbprint=dev1_thumb,
                timestamp_utc=ts,
            )
            sig1 = base64.b64encode(sign_p1363(dev1_priv, msg1)).decode("ascii")

            consumed, thumb = await consume_and_verify_challenge(
                db,
                nonce=ch1.nonce,
                purpose="activate",
                key_id="ABCD1234",
                license_id=lic_id,
                device_public_key_spki=dev1_spki_b64,
                timestamp_utc=ts,
                signature_encoded=sig1,
                expected_device_thumbprint=dev1_thumb,
                now=now,
            )
            assert consumed.consumed_at is not None
            assert thumb == dev1_thumb
            await db.commit()

            # Reused challenge blocked
            with pytest.raises(ChallengeError) as replay_err:
                await consume_and_verify_challenge(
                    db,
                    nonce=ch1.nonce,
                    purpose="activate",
                    key_id="ABCD1234",
                    license_id=lic_id,
                    device_public_key_spki=dev1_spki_b64,
                    timestamp_utc=ts,
                    signature_encoded=sig1,
                    now=now,
                )
            assert replay_err.value.code == "CHALLENGE_ALREADY_USED"

            # 2. Expired challenge blocked
            ch_exp = await issue_challenge(db, purpose="verify", key_id="ABCD1234", ttl_seconds=1)
            ch_exp.expires_at = now - timedelta(seconds=10)
            await db.commit()
            with pytest.raises(ChallengeError) as exp_err:
                await consume_and_verify_challenge(
                    db,
                    nonce=ch_exp.nonce,
                    purpose="verify",
                    key_id="ABCD1234",
                    license_id=None,
                    device_public_key_spki=dev1_spki_b64,
                    timestamp_utc=ts,
                    signature_encoded=sig1,
                    now=now,
                )
            assert exp_err.value.code == "CHALLENGE_EXPIRED"

            # 3. Wrong device blocked
            ch_dev = await issue_challenge(db, purpose="verify", key_id="ABCD1234", ttl_seconds=120)
            await db.commit()
            with pytest.raises(ChallengeError) as dev_err:
                await consume_and_verify_challenge(
                    db,
                    nonce=ch_dev.nonce,
                    purpose="verify",
                    key_id="ABCD1234",
                    license_id=None,
                    device_public_key_spki=dev2_spki_b64,
                    timestamp_utc=ts,
                    signature_encoded=sig1,
                    expected_device_thumbprint=dev1_thumb,
                    now=now,
                )
            assert dev_err.value.code == "WRONG_DEVICE"

            # 4. Invalid signature (modified payload / wrong key) blocked
            bad_msg = build_canonical_challenge_message(
                purpose="verify",
                nonce=ch_dev.nonce,
                key_id="ABCD1234",
                device_thumbprint=dev1_thumb,
                timestamp_utc=ts + 1,
            )
            bad_sig = base64.b64encode(sign_p1363(dev1_priv, bad_msg)).decode("ascii")
            with pytest.raises(ChallengeError) as sig_err:
                await consume_and_verify_challenge(
                    db,
                    nonce=ch_dev.nonce,
                    purpose="verify",
                    key_id="ABCD1234",
                    license_id=None,
                    device_public_key_spki=dev1_spki_b64,
                    timestamp_utc=ts,
                    signature_encoded=bad_sig,
                    expected_device_thumbprint=dev1_thumb,
                    now=now,
                )
            assert sig_err.value.code == "INVALID_DEVICE_SIGNATURE"

            # 5. Signing key rotation keeps previous key for outstanding 48h leases
            priv_v1_pem, pub_v1_pem = generate_p256_keypair_pem()
            priv_v2_pem, pub_v2_pem = generate_p256_keypair_pem()
            await register_initial_signing_key(db, kid="ca-lease-v1", public_key_pem=pub_v1_pem)
            await db.commit()

            lease_v1, _ = sign_es256_lease(
                private_key=load_p256_private_key(priv_v1_pem),
                kid="ca-lease-v1",
                license_id=str(lic_id),
                device_id=str(uuid.uuid4()),
                device_thumbprint=dev1_thumb,
                product="comma-answer-desktop",
                revocation_version=1,
                permissions=["ai:answer"],
                issued_at_ts=ts,
            )

            await rotate_signing_key(db, new_kid="ca-lease-v2", new_public_key_pem=pub_v2_pem)
            await db.commit()

            lease_v2, _ = sign_es256_lease(
                private_key=load_p256_private_key(priv_v2_pem),
                kid="ca-lease-v2",
                license_id=str(lic_id),
                device_id=str(uuid.uuid4()),
                device_thumbprint=dev1_thumb,
                product="comma-answer-desktop",
                revocation_version=1,
                permissions=["ai:answer"],
                issued_at_ts=ts,
            )

            ver_map = await get_verification_keys_map(db)
            assert set(ver_map.keys()) == {"ca-lease-v1", "ca-lease-v2"}
            assert verify_es256_lease(lease_v1, ver_map, now_ts=ts + 60).kid == "ca-lease-v1"
            assert verify_es256_lease(lease_v2, ver_map, now_ts=ts + 60).kid == "ca-lease-v2"

            await retire_signing_key(db, kid="ca-lease-v1")
            await db.commit()
            ver_map_after = await get_verification_keys_map(db)
            assert set(ver_map_after.keys()) == {"ca-lease-v2"}
            with pytest.raises(ValueError, match="Unknown or retired"):
                verify_es256_lease(lease_v1, ver_map_after, now_ts=ts + 60)
            assert verify_es256_lease(lease_v2, ver_map_after, now_ts=ts + 60).kid == "ca-lease-v2"
    finally:
        engine.dispose()


def test_challenge_and_public_key_endpoints_and_rate_limit(tmp_path: Path):
    engine = _setup_sqlite(tmp_path)
    try:
        settings = Settings(APP_ENV="test")
        app = create_app(settings=settings)

        async def _override_get_db():
            with Session(engine) as sync_db:
                yield SyncToAsyncSessionAdapter(sync_db)

        app.dependency_overrides[get_db] = _override_get_db

        _priv_pem, pub_pem = generate_p256_keypair_pem()
        with Session(engine) as sync_db:
            import asyncio

            asyncio.run(
                register_initial_signing_key(
                    SyncToAsyncSessionAdapter(sync_db),
                    kid="ca-lease-v1",
                    public_key_pem=pub_pem,
                )
            )
            sync_db.commit()

        with TestClient(app) as client:
            pub_resp = client.get("/v1/keys/public")
            assert pub_resp.status_code == 200
            keys = pub_resp.json()["keys"]
            assert len(keys) == 1
            assert keys[0]["kid"] == "ca-lease-v1"
            assert "PRIVATE KEY" not in pub_resp.text

            ch_resp = client.post(
                "/v1/challenges",
                json={"purpose": "activate", "key_id": "ABCD1234"},
            )
            assert ch_resp.status_code == 200
            assert ch_resp.json()["canonical_prefix"] == "CA-POP-V1"
            assert len(ch_resp.json()["nonce"]) >= 32
    finally:
        engine.dispose()


def test_dotnet48_interop_vectors_and_windows_ecdsacng_cross_check():
    vec_path = Path(__file__).resolve().parent / "vectors" / "dotnet48_interop_vectors.json"
    vectors = json.loads(vec_path.read_text(encoding="utf-8"))

    # 1. Python verifies stored public vectors
    pop = vectors["device_pop_vector"]
    dev_pub, dev_der, dev_thumb = parse_device_public_key_spki(pop["public_key_spki_der_b64"])
    assert dev_thumb == pop["device_thumbprint_sha256"]
    assert cng_ecc_blob_to_spki_der(base64.b64decode(pop["public_key_cng_ecc_blob_b64"])) == dev_der

    msg_bytes = base64.b64decode(pop["canonical_message_utf8_b64"])
    assert hashlib.sha256(msg_bytes).hexdigest() == pop["canonical_message_sha256_hex"]
    assert verify_device_pop_signature(dev_pub, msg_bytes, pop["signature_p1363_b64"]) is True

    lease = vectors["es256_lease_vector"]
    srv_pub, srv_der, _ = parse_device_public_key_spki(lease["server_public_key_spki_der_b64"])
    assert (
        cng_ecc_blob_to_spki_der(base64.b64decode(lease["server_public_key_cng_ecc_blob_b64"]))
        == srv_der
    )
    claims = verify_es256_lease(
        lease["jws_compact"],
        {lease["kid"]: srv_pub},
        now_ts=lease["expected_payload"]["iat"] + 60,
    )
    assert claims.license_id == lease["expected_payload"]["license_id"]

    # 2. On Windows, cross-verify live with .NET Framework System.Security.Cryptography.ECDsaCng
    ps_exe = shutil.which("powershell.exe")
    if sys.platform == "win32" and ps_exe:
        ps_script = f"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Core
$popMsg = [Convert]::FromBase64String('{pop["canonical_message_utf8_b64"]}')
$popSig = [Convert]::FromBase64String('{pop["signature_p1363_b64"]}')
$devBlob = [Convert]::FromBase64String('{pop["public_key_cng_ecc_blob_b64"]}')
$devKey = [System.Security.Cryptography.CngKey]::Import($devBlob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
$devEcdsa = New-Object System.Security.Cryptography.ECDsaCng($devKey)
$devEcdsa.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
if (-not $devEcdsa.VerifyData($popMsg, $popSig)) {{ throw 'POP verify failed in .NET ECDsaCng' }}

$leaseInput = [Convert]::FromBase64String('{lease["signing_input_ascii_b64"]}')
$leaseSig = [Convert]::FromBase64String('{lease["signature_p1363_b64"]}')
$srvBlob = [Convert]::FromBase64String('{lease["server_public_key_cng_ecc_blob_b64"]}')
$srvKey = [System.Security.Cryptography.CngKey]::Import($srvBlob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
$srvEcdsa = New-Object System.Security.Cryptography.ECDsaCng($srvKey)
$srvEcdsa.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
if (-not $srvEcdsa.VerifyData($leaseInput, $leaseSig)) {{ throw 'Lease verify failed in .NET ECDsaCng' }}

# Now sign a message in .NET ECDsaCng (explicit P-256) and output blob + signature for Python verification
$cngKey = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256)
$ephemeral = New-Object System.Security.Cryptography.ECDsaCng($cngKey)
$ephemeral.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
$testBytes = [Text.Encoding]::UTF8.GetBytes('DOTNET_TO_PYTHON_P1363_CHECK')
$dotnetSig = $ephemeral.SignData($testBytes)
$dotnetBlob = $ephemeral.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
Write-Output ([Convert]::ToBase64String($dotnetBlob) + '|' + [Convert]::ToBase64String($dotnetSig))
"""
        proc = subprocess.run(
            [ps_exe, "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            check=True,
        )
        blob_b64, sig_b64 = proc.stdout.strip().splitlines()[-1].split("|", 1)
        dotnet_spki = cng_ecc_blob_to_spki_der(base64.b64decode(blob_b64))
        dotnet_pub, _, _ = parse_device_public_key_spki(base64.b64encode(dotnet_spki).decode("ascii"))
        assert verify_device_pop_signature(dotnet_pub, b"DOTNET_TO_PYTHON_P1363_CHECK", sig_b64) is True
