"""Client authentication challenge endpoint (/v1/auth/challenge)."""

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, get_settings_dep, rate_limit_by_ip
from app.core.config import Settings
from app.core.rate_limit import DEFAULT_RATE_LIMIT_POLICY
from app.models import ensure_utc
from app.schemas.crypto import ChallengeIssueRequest, ChallengeIssueResponse
from app.services.challenges import issue_challenge

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/challenge",
    response_model=ChallengeIssueResponse,
    dependencies=[
        Depends(
            rate_limit_by_ip(
                "auth_challenge",
                DEFAULT_RATE_LIMIT_POLICY.challenge_requests_per_ip,
                DEFAULT_RATE_LIMIT_POLICY.window_seconds,
            )
        )
    ],
)
async def issue_auth_challenge(
    body: ChallengeIssueRequest,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> ChallengeIssueResponse:
    """Issue a short-lived, single-use CSPRNG challenge nonce for device PoP."""

    challenge = await issue_challenge(
        db,
        purpose=body.purpose,
        key_id=body.key_id,
        license_id=body.license_id,
        ttl_seconds=settings.challenge_ttl_seconds,
    )
    await db.commit()

    return ChallengeIssueResponse(
        nonce=challenge.nonce,
        purpose=challenge.purpose,
        expires_at=ensure_utc(challenge.expires_at),
    )
