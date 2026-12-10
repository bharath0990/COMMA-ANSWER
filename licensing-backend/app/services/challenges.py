"""Single-use Proof-of-Possession challenge issuance and verification service."""

import secrets
import uuid
from datetime import datetime, timedelta
from typing import Literal, Optional

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import (
    build_canonical_challenge_message,
    parse_device_public_key_spki,
    verify_device_pop_signature,
)
from app.models import AuthChallenge, ensure_utc, utc_now


class ChallengeError(Exception):
    """Structured challenge-response verification failure."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


async def issue_challenge(
    db: AsyncSession,
    *,
    purpose: Literal["activate", "verify", "refresh", "deactivate"],
    key_id: Optional[str] = None,
    license_id: Optional[uuid.UUID] = None,
    ttl_seconds: int = 120,
) -> AuthChallenge:
    """Create and persist a short-lived, single-use CSPRNG challenge nonce."""
    now = utc_now()
    expires_at = now + timedelta(seconds=ttl_seconds)
    nonce = secrets.token_urlsafe(32)  # 256 bits of CSPRNG entropy

    challenge = AuthChallenge(
        nonce=nonce,
        purpose=purpose,
        key_id=key_id.strip().upper() if key_id else None,
        license_id=license_id,
        expires_at=expires_at,
        created_at=now,
    )
    db.add(challenge)
    await db.flush()
    return challenge


async def consume_and_verify_challenge(
    db: AsyncSession,
    *,
    nonce: str,
    purpose: str,
    key_id: str,
    license_id: Optional[uuid.UUID],
    device_public_key_spki: str,
    timestamp_utc: int,
    signature_encoded: str,
    expected_device_thumbprint: Optional[str] = None,
    allowed_clock_skew_seconds: int = 120,
    now: Optional[datetime] = None,
) -> tuple[AuthChallenge, str]:
    """Atomically consume a challenge nonce and verify the ECDSA P-256 P1363 PoP signature.

    Returns (consumed_challenge, verified_device_thumbprint).
    """
    current_time = now or utc_now()
    if abs(int(current_time.timestamp()) - int(timestamp_utc)) > allowed_clock_skew_seconds:
        raise ChallengeError(
            "CLOCK_SKEW_EXCEEDED",
            "Client UTC timestamp differs too much from server time.",
        )

    try:
        pub_key, _der, device_thumbprint = parse_device_public_key_spki(device_public_key_spki)
    except ValueError as exc:
        raise ChallengeError("INVALID_DEVICE_KEY", str(exc)) from exc

    if (
        expected_device_thumbprint is not None
        and device_thumbprint.lower() != expected_device_thumbprint.strip().lower()
    ):
        raise ChallengeError(
            "WRONG_DEVICE",
            "Presented device public key does not match the registered device.",
        )

    normalized_key_id = key_id.strip().upper()

    # Atomic single-use update prevents concurrent replay races.
    stmt = (
        update(AuthChallenge)
        .where(
            AuthChallenge.nonce == nonce,
            AuthChallenge.purpose == purpose,
            AuthChallenge.consumed_at.is_(None),
            AuthChallenge.expires_at >= current_time,
            (AuthChallenge.key_id.is_(None)) | (AuthChallenge.key_id == normalized_key_id),
        )
        .values(consumed_at=current_time)
        .execution_options(synchronize_session=False)
    )
    if license_id is not None:
        stmt = stmt.where(
            (AuthChallenge.license_id.is_(None)) | (AuthChallenge.license_id == license_id)
        )

    result = await db.execute(stmt)
    if result.rowcount != 1:
        existing = (
            await db.execute(select(AuthChallenge).where(AuthChallenge.nonce == nonce))
        ).scalar_one_or_none()
        if existing is None:
            raise ChallengeError("CHALLENGE_NOT_FOUND", "Challenge nonce does not exist.")
        if existing.consumed_at is not None:
            raise ChallengeError("CHALLENGE_ALREADY_USED", "Challenge nonce has already been used.")
        if ensure_utc(existing.expires_at) < current_time:
            raise ChallengeError("CHALLENGE_EXPIRED", "Challenge nonce has expired.")
        if existing.purpose != purpose:
            raise ChallengeError("CHALLENGE_PURPOSE_MISMATCH", "Challenge purpose mismatch.")
        raise ChallengeError(
            "CHALLENGE_BINDING_MISMATCH",
            "Challenge is bound to a different license or key.",
        )

    consumed = (
        await db.execute(
            select(AuthChallenge)
            .where(AuthChallenge.nonce == nonce)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()

    message = build_canonical_challenge_message(
        purpose=purpose,
        nonce=nonce,
        key_id=normalized_key_id,
        device_thumbprint=device_thumbprint,
        timestamp_utc=timestamp_utc,
    )
    if not verify_device_pop_signature(pub_key, message, signature_encoded):
        raise ChallengeError(
            "INVALID_DEVICE_SIGNATURE",
            "Device ECDSA P-256 signature verification failed.",
        )

    return consumed, device_thumbprint


async def purge_expired_challenges(db: AsyncSession, *, now: Optional[datetime] = None) -> int:
    """Delete expired or long-consumed challenge nonces to keep auth_challenges bounded."""
    current_time = now or utc_now()
    result = await db.execute(
        delete(AuthChallenge)
        .where(AuthChallenge.expires_at < current_time)
        .execution_options(synchronize_session=False)
    )
    return int(result.rowcount or 0)
