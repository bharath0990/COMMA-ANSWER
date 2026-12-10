"""Licensing activation, verification, 48h lease refresh, and device deactivation logic."""

import uuid
from datetime import datetime, timezone
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.crypto import (
    decode_p1363_signature_string,
    generate_p256_keypair_pem,
    load_p256_private_key,
    mask_activation_key,
    parse_activation_key,
    parse_device_public_key_spki,
    sign_es256_lease,
    verify_activation_key_hmac,
)
from app.database.session import build_locked_license_query
from app.models import Device, License, SigningKey, ensure_utc, utc_now
from app.schemas.crypto import PublicSigningKeyItem
from app.schemas.licensing import (
    LicenseActivateRequest,
    LicenseBoundRequest,
    LicenseDeactivateRequest,
    LicenseDeactivateResponse,
    LicenseLeaseResponse,
)
from app.services.audit import add_audit_event
from app.services.challenges import ChallengeError, consume_and_verify_challenge
from app.services.key_management import (
    get_latest_key_manifest_token,
    list_public_verification_keys,
)

DEFAULT_LICENSE_PERMISSIONS = ["ai:answer", "file:inspect"]

GENERIC_ACTIVATION_ERROR = {
    "code": "INVALID_ACTIVATION_CREDENTIALS",
    "message": "Activation failed. Verify your activation key and device credentials.",
}


def resolve_app_signing_keypair(settings: Settings) -> tuple[str, ec.EllipticCurvePrivateKey, str]:
    """Load configured ES256 private key, or generate ephemeral keypair in non-production."""
    if settings.has_configured_es256_keys:
        priv = load_p256_private_key(settings.es256_private_key)
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        return settings.es256_signing_key_id, priv, pub_pem

    if settings.is_production:
        raise RuntimeError("ES256_PRIVATE_KEY must be configured in production.")

    priv_pem, pub_pem = generate_p256_keypair_pem()
    return settings.es256_signing_key_id, load_p256_private_key(priv_pem), pub_pem


def _assert_license_active(lic: License, now: datetime) -> None:
    if lic.status == "revoked":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "LICENSE_REVOKED", "message": "This license has been revoked."},
        )
    if lic.status == "suspended":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "LICENSE_SUSPENDED", "message": "This license is currently suspended."},
        )
    exp = ensure_utc(lic.expires_at)
    if lic.status == "expired" or (exp is not None and exp <= now):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "LICENSE_EXPIRED", "message": "This license has expired."},
        )
    if lic.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "LICENSE_INACTIVE", "message": "This license is not active."},
        )


async def _public_keys_for_response(
    db: AsyncSession,
    *,
    active_kid: str,
    active_public_pem: str,
    now: datetime,
) -> list[PublicSigningKeyItem]:
    rows = await list_public_verification_keys(db)
    items = [
        PublicSigningKeyItem(
            kid=k.kid,
            algorithm=k.algorithm,
            status=k.status,
            public_key_pem=k.public_key_pem,
            activated_at=ensure_utc(k.activated_at),
        )
        for k in rows
    ]
    if not any(i.kid == active_kid for i in items):
        items.insert(
            0,
            PublicSigningKeyItem(
                kid=active_kid,
                algorithm="ES256",
                status="active",
                public_key_pem=active_public_pem,
                activated_at=now,
            ),
        )
    return items


async def _mint_lease_response(
    db: AsyncSession,
    *,
    lic: License,
    device: Device,
    settings: Settings,
    signing_kid: str,
    signing_private_key: ec.EllipticCurvePrivateKey,
    signing_public_pem: str,
    now: datetime,
) -> LicenseLeaseResponse:
    exp_utc = ensure_utc(lic.expires_at)
    token, payload = sign_es256_lease(
        private_key=signing_private_key,
        kid=signing_kid,
        license_id=str(lic.id),
        device_id=str(device.id),
        device_thumbprint=device.key_thumbprint,
        product=settings.product_identifier,
        revocation_version=lic.revocation_epoch,
        permissions=DEFAULT_LICENSE_PERMISSIONS,
        offline_grace_hours=lic.offline_grace_hours,
        license_expires_at_ts=int(exp_utc.timestamp()) if exp_utc is not None else None,
        issued_at_ts=int(now.timestamp()),
    )
    public_keys = await _public_keys_for_response(
        db,
        active_kid=signing_kid,
        active_public_pem=signing_public_pem,
        now=now,
    )
    key_manifest_token = await get_latest_key_manifest_token(db)
    return LicenseLeaseResponse(
        license_id=lic.id,
        device_id=device.id,
        key_id=lic.key_id,
        status=lic.status,
        lease_token=token,
        lease_expires_at=datetime.fromtimestamp(payload["exp"], tz=timezone.utc),
        license_expires_at=exp_utc,
        revocation_version=lic.revocation_epoch,
        offline_grace_hours=lic.offline_grace_hours,
        refresh_interval_seconds=settings.lease_refresh_interval_seconds,
        permissions=list(payload["permissions"]),
        public_keys=public_keys,
        key_manifest_token=key_manifest_token,
    )


async def activate_license_for_device(
    db: AsyncSession,
    *,
    req: LicenseActivateRequest,
    settings: Settings,
    signing_kid: str,
    signing_private_key: ec.EllipticCurvePrivateKey,
    signing_public_pem: str,
    ip_hash: str,
    user_agent: str,
) -> LicenseLeaseResponse:
    """Activate a license on a single device using transactional row locking + PoP."""
    parsed = parse_activation_key(req.activation_key)
    if parsed is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_ACTIVATION_ERROR,
        )
    key_id, _canonical_full_key = parsed
    now = utc_now()

    try:
        _challenge, verified_thumbprint = await consume_and_verify_challenge(
            db,
            nonce=req.nonce,
            purpose="activate",
            key_id=key_id,
            license_id=None,
            device_public_key_spki=req.device_public_key_spki,
            timestamp_utc=req.timestamp_utc,
            signature_encoded=req.signature,
            allowed_clock_skew_seconds=settings.allowed_clock_skew_seconds,
            now=now,
        )
    except ChallengeError as exc:
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    lic_stmt = build_locked_license_query(key_id, dialect_name)
    lic = (await db.execute(lic_stmt)).scalar_one_or_none()

    if lic is None or not verify_activation_key_hmac(
        settings.effective_license_pepper, req.activation_key, lic.key_hmac
    ):
        add_audit_event(
            db,
            actor_type="client",
            actor_id=mask_activation_key(key_id),
            event_type="activation_denied",
            ip_hash=ip_hash,
            user_agent=user_agent,
            license_id=lic.id if lic else None,
            details={"reason": "invalid_credentials"},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_ACTIVATION_ERROR,
        )

    try:
        _assert_license_active(lic, now)
    except HTTPException as exc:
        add_audit_event(
            db,
            actor_type="client",
            actor_id=verified_thumbprint,
            event_type="activation_denied",
            ip_hash=ip_hash,
            user_agent=user_agent,
            license_id=lic.id,
            details={"reason": exc.detail["code"]},
        )
        await db.commit()
        raise

    if lic.device_reset_required:
        add_audit_event(
            db,
            actor_type="client",
            actor_id=verified_thumbprint,
            event_type="activation_denied",
            ip_hash=ip_hash,
            user_agent=user_agent,
            license_id=lic.id,
            details={"reason": "admin_reset_required"},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "ADMIN_RESET_REQUIRED",
                "message": "Device reset by an administrator is required before activating.",
            },
        )

    existing_device = (
        await db.execute(
            select(Device).where(Device.license_id == lic.id, Device.is_active.is_(True))
        )
    ).scalar_one_or_none()

    if existing_device is not None:
        if existing_device.key_thumbprint != verified_thumbprint:
            add_audit_event(
                db,
                actor_type="client",
                actor_id=verified_thumbprint,
                event_type="activation_denied",
                ip_hash=ip_hash,
                user_agent=user_agent,
                license_id=lic.id,
                device_id=existing_device.id,
                details={"reason": "device_already_bound"},
            )
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "DEVICE_ALREADY_BOUND",
                    "message": "This license is already active on another device. Contact an administrator to reset.",
                },
            )
        # Idempotent reactivation on the already-bound device
        existing_device.last_verified_at = now
        existing_device.device_fingerprint_hash = req.device_fingerprint_hash.lower()
        if req.machine_label:
            existing_device.machine_label = req.machine_label.strip()
        bound_device = existing_device
        event_type = "license_reactivated"
    else:
        bound_device = Device(
            license_id=lic.id,
            public_key_spki=req.device_public_key_spki.strip(),
            key_thumbprint=verified_thumbprint,
            key_storage_kind=req.key_storage_kind,
            device_fingerprint_hash=req.device_fingerprint_hash.lower(),
            machine_label=req.machine_label.strip(),
            is_active=True,
            registered_at=now,
            last_verified_at=now,
        )
        db.add(bound_device)
        try:
            await db.flush()
        except IntegrityError as exc:
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "DEVICE_ALREADY_BOUND",
                    "message": "This license is already active on another device.",
                },
            ) from exc
        event_type = "license_activated"

    add_audit_event(
        db,
        actor_type="client",
        actor_id=verified_thumbprint,
        event_type=event_type,
        ip_hash=ip_hash,
        user_agent=user_agent,
        license_id=lic.id,
        device_id=bound_device.id,
        details={"key_id": lic.key_id, "key_storage_kind": req.key_storage_kind},
    )

    lease_resp = await _mint_lease_response(
        db,
        lic=lic,
        device=bound_device,
        settings=settings,
        signing_kid=signing_kid,
        signing_private_key=signing_private_key,
        signing_public_pem=signing_public_pem,
        now=now,
    )
    await db.commit()
    return lease_resp


GENERIC_BOUND_AUTH_ERROR = {
    "code": "LICENSE_VERIFICATION_FAILED",
    "message": "License or device verification failed.",
}


async def verify_or_refresh_lease(
    db: AsyncSession,
    *,
    req: LicenseBoundRequest,
    purpose: str,
    settings: Settings,
    signing_kid: str,
    signing_private_key: ec.EllipticCurvePrivateKey,
    signing_public_pem: str,
    ip_hash: str,
    user_agent: str,
) -> LicenseLeaseResponse:
    """Verify device PoP, license status/expiry, and issue a fresh 48-hour signed lease."""
    now = utc_now()
    # Validate cryptographic input format before touching DB to avoid unauthenticated enumeration
    try:
        _pub, _der, presented_thumbprint = parse_device_public_key_spki(req.device_public_key_spki)
        decode_p1363_signature_string(req.signature)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_BOUND_AUTH_ERROR,
        )

    lic = (await db.execute(select(License).where(License.id == req.license_id))).scalar_one_or_none()
    device = None
    if lic is not None:
        device = (
            await db.execute(
                select(Device).where(Device.id == req.device_id, Device.license_id == lic.id)
            )
        ).scalar_one_or_none()

    if lic is None or device is None:
        add_audit_event(
            db,
            actor_type="client",
            actor_id=presented_thumbprint,
            event_type="lease_verification_failed",
            ip_hash=ip_hash,
            user_agent=user_agent,
            details={"reason": "unknown_license_or_device", "purpose": purpose},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=GENERIC_BOUND_AUTH_ERROR,
        )

    try:
        _challenge, verified_thumbprint = await consume_and_verify_challenge(
            db,
            nonce=req.nonce,
            purpose=purpose,
            key_id=lic.key_id,
            license_id=lic.id,
            device_public_key_spki=req.device_public_key_spki,
            expected_device_thumbprint=device.key_thumbprint,
            timestamp_utc=req.timestamp_utc,
            signature_encoded=req.signature,
            allowed_clock_skew_seconds=settings.allowed_clock_skew_seconds,
            now=now,
        )
    except ChallengeError as exc:
        add_audit_event(
            db,
            actor_type="client",
            actor_id=str(device.id),
            event_type="lease_verification_failed",
            ip_hash=ip_hash,
            user_agent=user_agent,
            license_id=lic.id,
            device_id=device.id,
            details={"reason": exc.code, "purpose": purpose},
        )
        await db.commit()
        code_status = (
            status.HTTP_403_FORBIDDEN if exc.code == "WRONG_DEVICE" else status.HTTP_401_UNAUTHORIZED
        )
        raise HTTPException(
            status_code=code_status,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    try:
        _assert_license_active(lic, now)
    except HTTPException as exc:
        add_audit_event(
            db,
            actor_type="client",
            actor_id=verified_thumbprint,
            event_type="lease_denied",
            ip_hash=ip_hash,
            user_agent=user_agent,
            license_id=lic.id,
            device_id=device.id,
            details={"reason": exc.detail["code"], "purpose": purpose},
        )
        await db.commit()
        raise

    if not device.is_active:
        add_audit_event(
            db,
            actor_type="client",
            actor_id=verified_thumbprint,
            event_type="lease_denied",
            ip_hash=ip_hash,
            user_agent=user_agent,
            license_id=lic.id,
            device_id=device.id,
            details={"reason": "device_revoked", "purpose": purpose},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "DEVICE_REVOKED",
                "message": "This device registration is inactive. Administrator reset is required.",
            },
        )

    device.last_verified_at = now
    add_audit_event(
        db,
        actor_type="client",
        actor_id=verified_thumbprint,
        event_type="lease_refreshed" if purpose == "refresh" else "license_verified",
        ip_hash=ip_hash,
        user_agent=user_agent,
        license_id=lic.id,
        device_id=device.id,
        details={"key_id": lic.key_id},
    )

    lease_resp = await _mint_lease_response(
        db,
        lic=lic,
        device=device,
        settings=settings,
        signing_kid=signing_kid,
        signing_private_key=signing_private_key,
        signing_public_pem=signing_public_pem,
        now=now,
    )
    await db.commit()
    return lease_resp


async def deactivate_bound_device(
    db: AsyncSession,
    *,
    req: LicenseDeactivateRequest,
    settings: Settings,
    ip_hash: str,
    user_agent: str,
) -> LicenseDeactivateResponse:
    """Deactivate the calling device while enforcing admin-only device reset before re-binding."""
    now = utc_now()
    try:
        _pub, _der, presented_thumbprint = parse_device_public_key_spki(req.device_public_key_spki)
        decode_p1363_signature_string(req.signature)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_BOUND_AUTH_ERROR,
        )

    lic = (await db.execute(select(License).where(License.id == req.license_id))).scalar_one_or_none()
    device = None
    if lic is not None:
        device = (
            await db.execute(
                select(Device).where(Device.id == req.device_id, Device.license_id == lic.id)
            )
        ).scalar_one_or_none()

    if lic is None or device is None:
        add_audit_event(
            db,
            actor_type="client",
            actor_id=presented_thumbprint,
            event_type="deactivation_failed",
            ip_hash=ip_hash,
            user_agent=user_agent,
            details={"reason": "unknown_license_or_device"},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=GENERIC_BOUND_AUTH_ERROR,
        )

    try:
        _challenge, verified_thumbprint = await consume_and_verify_challenge(
            db,
            nonce=req.nonce,
            purpose="deactivate",
            key_id=lic.key_id,
            license_id=lic.id,
            device_public_key_spki=req.device_public_key_spki,
            expected_device_thumbprint=device.key_thumbprint,
            timestamp_utc=req.timestamp_utc,
            signature_encoded=req.signature,
            allowed_clock_skew_seconds=settings.allowed_clock_skew_seconds,
            now=now,
        )
    except ChallengeError as exc:
        await db.commit()
        code_status = (
            status.HTTP_403_FORBIDDEN if exc.code == "WRONG_DEVICE" else status.HTTP_401_UNAUTHORIZED
        )
        raise HTTPException(
            status_code=code_status,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    if device.is_active:
        device.is_active = False
        device.deactivated_at = now
        device.deactivation_reason = f"client_deactivated: {req.reason.strip()}"[:500]
        lic.revocation_epoch += 1
        lic.device_reset_required = True

        add_audit_event(
            db,
            actor_type="client",
            actor_id=verified_thumbprint,
            event_type="device_deactivated_by_client",
            ip_hash=ip_hash,
            user_agent=user_agent,
            license_id=lic.id,
            device_id=device.id,
            details={"reason": req.reason.strip()},
        )
    await db.commit()
    return LicenseDeactivateResponse(
        deactivated=True,
        license_id=lic.id,
        device_id=device.id,
        admin_reset_required=lic.device_reset_required,
    )
