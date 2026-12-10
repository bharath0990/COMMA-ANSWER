"""Authentication challenge issuance endpoint (Stage 2D)."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import enforce_rate_limit, get_client_ip, get_db, get_settings_dep
from app.core.config import Settings
from app.core.rate_limit import DEFAULT_RATE_LIMIT_POLICY
from app.models import ensure_utc
from app.schemas.crypto import ChallengeIssueRequest, ChallengeIssueResponse
from app.services.challenges import issue_challenge

router = APIRouter(prefix="/challenges", tags=["challenges"])


@router.post("", response_model=ChallengeIssueResponse)
async def create_challenge(
    body: ChallengeIssueRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> ChallengeIssueResponse:
    """Issue a short-lived, single-use challenge nonce for device Proof-of-Possession."""
    enforce_rate_limit(
        request,
        "challenge_issue",
        get_client_ip(request),
        DEFAULT_RATE_LIMIT_POLICY.challenge_requests_per_ip,
        DEFAULT_RATE_LIMIT_POLICY.window_seconds,
    )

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
