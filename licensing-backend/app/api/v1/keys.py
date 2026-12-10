"""Public ES256 verification key distribution endpoint (Stage 2D)."""

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.models import ensure_utc
from app.schemas.crypto import PublicKeysResponse, PublicSigningKeyItem
from app.services.key_management import (
    get_latest_key_manifest_token,
    list_public_verification_keys,
)

router = APIRouter(prefix="/keys", tags=["keys"])


@router.get("/public", response_model=PublicKeysResponse)
async def get_public_keys(db: AsyncSession = Depends(get_db)) -> PublicKeysResponse:
    """Distribute active and verify_only ES256 public keys (never private keys)."""
    keys = await list_public_verification_keys(db)
    manifest_token = await get_latest_key_manifest_token(db)
    await db.commit()
    return PublicKeysResponse(
        keys=[
            PublicSigningKeyItem(
                kid=k.kid,
                algorithm=k.algorithm,
                status=k.status,
                public_key_pem=k.public_key_pem,
                activated_at=ensure_utc(k.activated_at),
            )
            for k in keys
        ],
        key_manifest_token=manifest_token,
    )
