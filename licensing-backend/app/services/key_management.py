"""ES256 public verification key registry and rotation management."""

import uuid
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import load_p256_public_key_pem, sign_es256_key_manifest
from app.models import SigningKey, utc_now
from app.services.audit import add_audit_event


async def register_initial_signing_key(
    db: AsyncSession,
    *,
    kid: str,
    public_key_pem: str,
    created_by: Optional[uuid.UUID] = None,
) -> SigningKey:
    """Register the initial active ES256 public key (never stores private keys)."""
    load_p256_public_key_pem(public_key_pem)
    key = SigningKey(
        kid=kid.strip(),
        algorithm="ES256",
        public_key_pem=public_key_pem.strip(),
        status="active",
        created_by=created_by,
    )
    db.add(key)
    await db.flush()
    return key


async def rotate_signing_key(
    db: AsyncSession,
    *,
    new_kid: str,
    new_public_key_pem: str,
    rotated_by: Optional[uuid.UUID] = None,
    endorsement_private_key: Optional[ec.EllipticCurvePrivateKey] = None,
    endorsement_kid: Optional[str] = None,
    product: str = "comma-answer-desktop",
    ip_hash: str = "",
    user_agent: str = "",
) -> SigningKey:
    """Rotate ES256 signing key while preserving previous active key as 'verify_only'.

    When an already-trusted endorsement key is provided (typically the retiring
    active key or a separately pinned root key), signs an authenticated ES256
    key-rollover manifest so desktop clients only accept verified key updates.
    """
    load_p256_public_key_pem(new_public_key_pem)
    now = utc_now()

    await db.execute(
        update(SigningKey)
        .where(SigningKey.status == "active")
        .values(status="verify_only")
    )

    new_key = SigningKey(
        kid=new_kid.strip(),
        algorithm="ES256",
        public_key_pem=new_public_key_pem.strip(),
        status="active",
        activated_at=now,
        created_by=rotated_by,
    )
    db.add(new_key)
    await db.flush()

    if endorsement_private_key is not None and endorsement_kid:
        total_keys = int((await db.execute(select(func.count(SigningKey.id)))).scalar_one())
        all_rows = (
            await db.execute(select(SigningKey).order_by(SigningKey.activated_at.desc()))
        ).scalars().all()
        manifest_entries = [
            {
                "kid": row.kid,
                "status": row.status,
                "public_key_pem": row.public_key_pem,
            }
            for row in all_rows
        ]
        new_key.rollover_manifest_token = sign_es256_key_manifest(
            signer_private_key=endorsement_private_key,
            signer_kid=endorsement_kid.strip(),
            keys=manifest_entries,
            seq=max(1, total_keys),
            product=product,
            issued_at_ts=int(now.timestamp()),
        )
        await db.flush()

    add_audit_event(
        db,
        actor_type="admin" if rotated_by else "system",
        actor_id=str(rotated_by) if rotated_by else "system",
        event_type="signing_key_rotated",
        ip_hash=ip_hash,
        user_agent=user_agent,
        details={"new_kid": new_key.kid},
    )
    return new_key


async def retire_signing_key(
    db: AsyncSession,
    *,
    kid: str,
    retired_by: Optional[uuid.UUID] = None,
    ip_hash: str = "",
    user_agent: str = "",
) -> SigningKey:
    """Retire a previous 'verify_only' public key after outstanding leases have expired."""
    key = (await db.execute(select(SigningKey).where(SigningKey.kid == kid))).scalar_one_or_none()
    if key is None:
        raise ValueError(f"Signing key '{kid}' not found.")
    if key.status == "active":
        raise ValueError("Cannot retire the currently active signing key; rotate first.")

    key.status = "retired"
    key.retired_at = utc_now()
    add_audit_event(
        db,
        actor_type="admin" if retired_by else "system",
        actor_id=str(retired_by) if retired_by else "system",
        event_type="signing_key_retired",
        ip_hash=ip_hash,
        user_agent=user_agent,
        details={"kid": key.kid},
    )
    await db.flush()
    return key


async def list_public_verification_keys(db: AsyncSession) -> list[SigningKey]:
    """Return active and previous verify_only public keys for distribution."""
    rows = (
        await db.execute(
            select(SigningKey)
            .where(SigningKey.status.in_(["active", "verify_only"]))
            .order_by(SigningKey.activated_at.desc())
        )
    ).scalars().all()
    return list(rows)


async def get_verification_keys_map(db: AsyncSession) -> dict[str, ec.EllipticCurvePublicKey]:
    """Return {kid: EllipticCurvePublicKey} for active and verify_only keys."""
    keys = await list_public_verification_keys(db)
    return {k.kid: load_p256_public_key_pem(k.public_key_pem) for k in keys}


async def get_latest_key_manifest_token(db: AsyncSession) -> Optional[str]:
    """Return the most recent signed ES256 key-rollover manifest token, if present."""
    row = (
        await db.execute(
            select(SigningKey.rollover_manifest_token)
            .where(SigningKey.rollover_manifest_token.is_not(None))
            .order_by(SigningKey.activated_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    return row
