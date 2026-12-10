"""Client-facing licensing API endpoints (activate, verify, refresh, deactivate)."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    enforce_rate_limit,
    get_db,
    get_hashed_ip,
    get_settings_dep,
    get_user_agent,
    rate_limit_by_ip,
)
from app.core.config import Settings
from app.core.crypto import parse_activation_key
from app.core.rate_limit import DEFAULT_RATE_LIMIT_POLICY
from app.schemas.licensing import (
    LicenseActivateRequest,
    LicenseBoundRequest,
    LicenseDeactivateRequest,
    LicenseDeactivateResponse,
    LicenseLeaseResponse,
)
from app.services.licensing import (
    activate_license_for_device,
    deactivate_bound_device,
    verify_or_refresh_lease,
)

router = APIRouter(prefix="/licenses", tags=["licenses"])


@router.post(
    "/activate",
    response_model=LicenseLeaseResponse,
    dependencies=[
        Depends(
            rate_limit_by_ip(
                "license_activate_ip",
                DEFAULT_RATE_LIMIT_POLICY.activation_attempts_per_ip,
                DEFAULT_RATE_LIMIT_POLICY.window_seconds,
            )
        )
    ],
)
async def activate_license(
    body: LicenseActivateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> LicenseLeaseResponse:
    """Activate an activation key on one device with cryptographic PoP."""
    parsed = parse_activation_key(body.activation_key)
    if parsed is not None:
        enforce_rate_limit(
            request,
            "license_activate_key",
            parsed[0],
            DEFAULT_RATE_LIMIT_POLICY.activation_attempts_per_key_id,
            DEFAULT_RATE_LIMIT_POLICY.window_seconds,
        )

    return await activate_license_for_device(
        db,
        req=body,
        settings=settings,
        signing_kid=request.app.state.signing_kid,
        signing_private_key=request.app.state.signing_private_key,
        signing_public_pem=request.app.state.signing_public_pem,
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
    )


@router.post(
    "/verify",
    response_model=LicenseLeaseResponse,
    dependencies=[
        Depends(
            rate_limit_by_ip(
                "license_verify_ip",
                DEFAULT_RATE_LIMIT_POLICY.license_verify_attempts_per_ip,
                DEFAULT_RATE_LIMIT_POLICY.window_seconds,
            )
        )
    ],
)
async def verify_license(
    body: LicenseBoundRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> LicenseLeaseResponse:
    """Verify bound device PoP and server-side license status."""
    return await verify_or_refresh_lease(
        db,
        req=body,
        purpose="verify",
        settings=settings,
        signing_kid=request.app.state.signing_kid,
        signing_private_key=request.app.state.signing_private_key,
        signing_public_pem=request.app.state.signing_public_pem,
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
    )


@router.post(
    "/refresh",
    response_model=LicenseLeaseResponse,
    dependencies=[
        Depends(
            rate_limit_by_ip(
                "license_refresh_ip",
                DEFAULT_RATE_LIMIT_POLICY.license_verify_attempts_per_ip,
                DEFAULT_RATE_LIMIT_POLICY.window_seconds,
            )
        )
    ],
)
async def refresh_lease(
    body: LicenseBoundRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> LicenseLeaseResponse:
    """Refresh 48-hour signed license lease (intended for periodic 6h client checks)."""
    return await verify_or_refresh_lease(
        db,
        req=body,
        purpose="refresh",
        settings=settings,
        signing_kid=request.app.state.signing_kid,
        signing_private_key=request.app.state.signing_private_key,
        signing_public_pem=request.app.state.signing_public_pem,
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
    )


@router.post(
    "/deactivate",
    response_model=LicenseDeactivateResponse,
    dependencies=[
        Depends(
            rate_limit_by_ip(
                "license_deactivate_ip",
                DEFAULT_RATE_LIMIT_POLICY.activation_attempts_per_ip,
                DEFAULT_RATE_LIMIT_POLICY.window_seconds,
            )
        )
    ],
)
async def deactivate_license(
    body: LicenseDeactivateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> LicenseDeactivateResponse:
    """Deactivate current device registration; requires admin reset to re-bind."""
    return await deactivate_bound_device(
        db,
        req=body,
        settings=settings,
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
    )
