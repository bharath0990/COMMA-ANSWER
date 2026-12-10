"""Shared FastAPI dependencies for database sessions, rate limiting, CSRF, and RBAC."""

import hmac
from dataclasses import dataclass
from datetime import timedelta
from typing import AsyncGenerator, Callable

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.rate_limit import (
    RateLimiterBackend,
    RateLimiterUnavailableError,
    SlidingWindowRateLimiter,
)
from app.core.security import Permission, has_permission, hmac_digest_hex
from app.models.admin import Admin
from app.models.admin_session import AdminSession
from app.models.base import ensure_utc, utc_now
from app.services.audit import add_audit_event


@dataclass
class AdminAuthContext:
    admin: Admin
    session: AdminSession


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


def get_rate_limiter_dep(request: Request) -> SlidingWindowRateLimiter:
    return request.app.state.rate_limiter


async def get_db(request: Request) -> AsyncGenerator[AsyncSession, None]:
    session_factory = request.app.state.session_factory
    if session_factory is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "DATABASE_UNCONFIGURED", "message": "Database is not configured."},
        )
    async with session_factory() as session:
        yield session


def get_client_ip(request: Request) -> str:
    settings: Settings = request.app.state.settings
    if settings.trust_proxy_headers:
        xff = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        if xff:
            return xff[:64]
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def get_hashed_ip(request: Request, settings: Settings) -> str:
    return hmac_digest_hex(settings.effective_ip_pepper, "ip", get_client_ip(request))


def get_user_agent(request: Request) -> str:
    return (request.headers.get("user-agent") or "")[:256]


def enforce_rate_limit(
    request: Request,
    bucket: str,
    identifier: str,
    max_requests: int,
    window_seconds: int,
) -> None:
    limiter: RateLimiterBackend = request.app.state.rate_limiter
    try:
        allowed, retry_after = limiter.allow(
            f"{bucket}:{identifier}", max_requests, window_seconds
        )
    except RateLimiterUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            headers={"Retry-After": "30"},
            detail={
                "code": "RATE_LIMIT_UNAVAILABLE",
                "message": "Rate-limiting service unavailable. Try again shortly.",
            },
        ) from exc
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
            detail={"code": "RATE_LIMITED", "message": "Too many requests. Try again later."},
        )


def rate_limit_by_ip(bucket: str, max_requests: int, window_seconds: int):
    """Dependency executing IP rate limiting before database session acquisition."""

    def _check(request: Request) -> None:
        enforce_rate_limit(request, bucket, get_client_ip(request), max_requests, window_seconds)

    return _check


async def get_admin_session(
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminAuthContext:
    """Authenticate an administrator via HttpOnly session cookie + CSRF header verification."""
    raw_token = request.cookies.get(settings.admin_cookie_name)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "AUTH_REQUIRED", "message": "Authentication required."},
        )

    token_hash = hmac_digest_hex(
        settings.effective_admin_session_secret, "session", raw_token
    )
    row = (
        await db.execute(
            select(AdminSession, Admin)
            .join(Admin, Admin.id == AdminSession.admin_id)
            .where(AdminSession.session_token_hash == token_hash)
        )
    ).first()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_SESSION", "message": "Session is invalid or expired."},
        )

    session, admin = row
    now = utc_now()

    if session.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "SESSION_REVOKED", "message": "Session has been revoked."},
        )

    if not admin.is_active or admin.disabled_at is not None:
        session.revoked_at = now
        session.revoked_reason = "admin_disabled"
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "ACCOUNT_DISABLED", "message": "Administrator account is disabled."},
        )

    expires_at = ensure_utc(session.expires_at)
    last_seen = ensure_utc(session.last_seen_at)
    idle_deadline = last_seen + timedelta(minutes=settings.admin_session_idle_minutes)
    if expires_at <= now or idle_deadline <= now:
        session.revoked_at = now
        session.revoked_reason = "session_expired"
        add_audit_event(
            db,
            actor_type="system",
            actor_id=str(admin.id),
            event_type="admin_session_expired",
            ip_hash=get_hashed_ip(request, settings),
            user_agent=get_user_agent(request),
            details={"session_id": str(session.id)},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "SESSION_EXPIRED", "message": "Session has expired."},
        )

    # Enforce double-submit / session-bound CSRF validation on all mutating cookie requests
    if request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
        csrf_header = request.headers.get("X-CSRF-Token", "").strip()
        if not csrf_header:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "CSRF_TOKEN_MISSING", "message": "Missing X-CSRF-Token header."},
            )
        presented_hash = hmac_digest_hex(
            settings.effective_admin_session_secret, "csrf", csrf_header
        )
        if not hmac.compare_digest(presented_hash, session.csrf_token_hash):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "CSRF_TOKEN_INVALID", "message": "Invalid CSRF token."},
            )

    session.last_seen_at = now
    return AdminAuthContext(admin=admin, session=session)


async def get_mfa_ready_admin_session(
    ctx: AdminAuthContext = Depends(get_admin_session),
) -> AdminAuthContext:
    """Block access if MFA is enabled on the account but not yet verified in this session."""
    if ctx.admin.mfa_enabled and not ctx.session.mfa_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "MFA_REQUIRED", "message": "MFA verification is required for this session."},
        )
    return ctx


def require_permission(
    permission: Permission,
    *,
    require_mfa_enrollment: bool = False,
) -> Callable[..., AdminAuthContext]:
    """Enforce MFA state and RBAC role permission with audit logging on denial."""

    async def _dependency(
        request: Request,
        ctx: AdminAuthContext = Depends(get_mfa_ready_admin_session),
        db: AsyncSession = Depends(get_db),
        settings: Settings = Depends(get_settings_dep),
    ) -> AdminAuthContext:
        if require_mfa_enrollment and not ctx.admin.mfa_enabled:
            add_audit_event(
                db,
                actor_type="admin",
                actor_id=str(ctx.admin.id),
                event_type="mfa_enrollment_required_denied",
                ip_hash=get_hashed_ip(request, settings),
                user_agent=get_user_agent(request),
                details={"permission": permission.value, "path": request.url.path},
            )
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "MFA_ENROLLMENT_REQUIRED",
                    "message": "Privileged administrator operations require enrolled and verified MFA.",
                },
            )

        if not has_permission(ctx.admin.role, permission):
            add_audit_event(
                db,
                actor_type="admin",
                actor_id=str(ctx.admin.id),
                event_type="rbac_access_denied",
                ip_hash=get_hashed_ip(request, settings),
                user_agent=get_user_agent(request),
                details={
                    "role": ctx.admin.role,
                    "required_permission": permission.value,
                    "path": request.url.path,
                },
            )
            await db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "INSUFFICIENT_PERMISSIONS",
                    "message": "Your administrator role is not authorized for this action.",
                },
            )

        return ctx

    return _dependency
