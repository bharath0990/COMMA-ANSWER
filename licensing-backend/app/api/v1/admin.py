"""Administrator authentication, MFA, session management, RBAC, and audit endpoints."""

import uuid
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    AdminAuthContext,
    enforce_rate_limit,
    get_admin_session,
    get_client_ip,
    get_db,
    get_hashed_ip,
    get_mfa_ready_admin_session,
    get_settings_dep,
    get_user_agent,
    rate_limit_by_ip,
    require_permission,
)
from app.core.config import Settings
from app.core.crypto import generate_activation_key, mask_activation_key
from app.core.rate_limit import DEFAULT_RATE_LIMIT_POLICY, compute_lockout_duration
from app.database.session import build_locked_license_query
from app.core.security import (
    AdminRole,
    Permission,
    build_totp_provisioning_uri,
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    generate_csrf_token,
    generate_recovery_codes,
    generate_session_token,
    generate_totp_secret,
    hash_password,
    hash_recovery_code,
    hmac_digest_hex,
    password_needs_rehash,
    validate_password_strength,
    verify_dummy_password,
    verify_password,
    verify_recovery_code,
    verify_totp_code,
    verify_totp_code_with_step,
)
from app.models import (
    Admin,
    AdminMfaRecoveryCode,
    AdminSession,
    Device,
    License,
    LicenseEvent,
    User,
    ensure_utc,
    utc_now,
)
from app.schemas.admin import (
    AdminChangePasswordRequest,
    AdminChangePasswordResponse,
    AdminLoginRequest,
    AdminLoginResponse,
    AdminLogoutResponse,
    AdminMfaConfirmRequest,
    AdminMfaConfirmResponse,
    AdminMfaEnrollResponse,
    AdminMfaVerifyRequest,
    AdminMfaVerifyResponse,
    AdminProfileResponse,
    AdminRecoveryCodesResponse,
    AdminRegenerateRecoveryCodesRequest,
    AdminSessionResponse,
    AuditLogResponse,
    CreateAdminRequest,
    DeviceReadResponse,
    LicenseReadResponse,
    SessionRevokeResponse,
    UpdateAdminRoleRequest,
    UserReadResponse,
)
from app.schemas.licensing import (
    AdminLicenseDetailResponse,
    AdminReasonRequest,
    AdminResetDeviceRequest,
    CreateLicenseRequest,
    CreateUserRequest,
    IssuedLicenseResponse,
    OverviewResponse,
    SecuritySettingsResponse,
    UpdateUserRequest,
)
from app.services.audit import add_audit_event

router = APIRouter(prefix="/admin", tags=["admin"])

GENERIC_LOGIN_ERROR = {
    "code": "INVALID_CREDENTIALS",
    "message": "Invalid credentials or verification failed.",
}


def _to_admin_profile(admin: Admin, mfa_verified: Optional[bool] = None) -> AdminProfileResponse:
    return AdminProfileResponse(
        id=admin.id,
        email=admin.email,
        role=admin.role,
        is_active=admin.is_active,
        mfa_enabled=admin.mfa_enabled,
        mfa_verified=mfa_verified,
        last_login_at=ensure_utc(admin.last_login_at),
        password_changed_at=ensure_utc(admin.password_changed_at),
        created_at=ensure_utc(admin.created_at),
    )


def _set_auth_cookies(
    response: Response,
    settings: Settings,
    session_token: str,
    csrf_token: str,
    max_age_seconds: int,
) -> None:
    response.set_cookie(
        key=settings.admin_cookie_name,
        value=session_token,
        max_age=max_age_seconds,
        httponly=True,
        secure=settings.is_production,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key=settings.admin_csrf_cookie_name,
        value=csrf_token,
        max_age=max_age_seconds,
        httponly=False,
        secure=settings.is_production,
        samesite="lax",
        path="/",
    )


def _clear_auth_cookies(response: Response, settings: Settings) -> None:
    response.delete_cookie(key=settings.admin_cookie_name, path="/")
    response.delete_cookie(key=settings.admin_csrf_cookie_name, path="/")


@router.post(
    "/auth/login",
    response_model=AdminLoginResponse,
    dependencies=[
        Depends(
            rate_limit_by_ip(
                "admin_login_ip",
                DEFAULT_RATE_LIMIT_POLICY.admin_login_attempts_per_ip,
                DEFAULT_RATE_LIMIT_POLICY.window_seconds,
            )
        )
    ],
)
async def admin_login(
    body: AdminLoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminLoginResponse:
    """Authenticate an administrator using Argon2id and establish a secure server-side session."""
    normalized_email = body.email.strip().lower()
    enforce_rate_limit(
        request,
        "admin_login_acct",
        normalized_email,
        DEFAULT_RATE_LIMIT_POLICY.admin_login_attempts_per_account,
        DEFAULT_RATE_LIMIT_POLICY.window_seconds,
    )

    now = utc_now()
    ip_hash = get_hashed_ip(request, settings)
    ua = get_user_agent(request)

    admin = (await db.execute(select(Admin).where(Admin.email == normalized_email))).scalar_one_or_none()
    if admin is None:
        verify_dummy_password(body.password)
        add_audit_event(
            db,
            actor_type="system",
            actor_id="unknown_admin",
            event_type="admin_login_failed",
            ip_hash=ip_hash,
            user_agent=ua,
            details={"reason": "unknown_email"},
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)

    if not admin.is_active or admin.disabled_at is not None:
        verify_dummy_password(body.password)
        add_audit_event(
            db,
            actor_type="admin",
            actor_id=str(admin.id),
            event_type="admin_login_failed",
            ip_hash=ip_hash,
            user_agent=ua,
            details={"reason": "account_disabled"},
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)

    locked_until = ensure_utc(admin.locked_until)
    if locked_until is not None and locked_until > now:
        verify_dummy_password(body.password)
        add_audit_event(
            db,
            actor_type="admin",
            actor_id=str(admin.id),
            event_type="admin_login_failed",
            ip_hash=ip_hash,
            user_agent=ua,
            details={"reason": "account_locked"},
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)

    if not verify_password(body.password, admin.password_hash):
        admin.failed_login_attempts += 1
        admin.last_failed_login_at = now
        lock_duration = compute_lockout_duration(
            admin.failed_login_attempts,
            settings.admin_max_failed_logins,
            settings.admin_lockout_minutes,
        )
        if lock_duration > timedelta(0):
            admin.locked_until = now + lock_duration
            add_audit_event(
                db,
                actor_type="system",
                actor_id=str(admin.id),
                event_type="admin_account_locked",
                ip_hash=ip_hash,
                user_agent=ua,
                details={
                    "failed_attempts": admin.failed_login_attempts,
                    "locked_until": admin.locked_until.isoformat(),
                },
            )
        else:
            add_audit_event(
                db,
                actor_type="admin",
                actor_id=str(admin.id),
                event_type="admin_login_failed",
                ip_hash=ip_hash,
                user_agent=ua,
                details={"reason": "invalid_password", "failed_attempts": admin.failed_login_attempts},
            )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)

    if password_needs_rehash(admin.password_hash):
        admin.password_hash = hash_password(body.password)

    admin.failed_login_attempts = 0
    admin.last_failed_login_at = None
    admin.locked_until = None
    admin.last_login_at = now

    session_token = generate_session_token()
    csrf_token = generate_csrf_token()
    ttl_minutes = (
        settings.admin_pre_mfa_ttl_minutes
        if admin.mfa_enabled
        else settings.admin_session_ttl_minutes
    )
    expires_at = now + timedelta(minutes=ttl_minutes)

    session = AdminSession(
        admin_id=admin.id,
        session_token_hash=hmac_digest_hex(
            settings.effective_admin_session_secret, "session", session_token
        ),
        csrf_token_hash=hmac_digest_hex(
            settings.effective_admin_session_secret, "csrf", csrf_token
        ),
        mfa_verified=False,
        ip_hash=ip_hash,
        user_agent=ua,
        expires_at=expires_at,
        last_seen_at=now,
    )
    db.add(session)
    await db.flush()

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(admin.id),
        event_type="admin_login_succeeded",
        ip_hash=ip_hash,
        user_agent=ua,
        details={"session_id": str(session.id), "mfa_enabled": admin.mfa_enabled},
    )
    await db.commit()

    _set_auth_cookies(response, settings, session_token, csrf_token, ttl_minutes * 60)

    return AdminLoginResponse(
        authenticated=True,
        mfa_required=admin.mfa_enabled,
        mfa_enrollment_required=not admin.mfa_enabled,
        csrf_token=csrf_token,
        admin=_to_admin_profile(admin),
    )


@router.post("/auth/logout", response_model=AdminLogoutResponse)
async def admin_logout(
    request: Request,
    response: Response,
    ctx: AdminAuthContext = Depends(get_admin_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminLogoutResponse:
    """Revoke the current administrator session and clear cookies."""
    now = utc_now()
    ctx.session.revoked_at = now
    ctx.session.revoked_reason = "logout"

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_logout",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"session_id": str(ctx.session.id)},
    )
    await db.commit()

    _clear_auth_cookies(response, settings)
    return AdminLogoutResponse(logged_out=True)


@router.get("/auth/me", response_model=AdminProfileResponse)
async def admin_me(
    ctx: AdminAuthContext = Depends(get_admin_session),
    db: AsyncSession = Depends(get_db),
) -> AdminProfileResponse:
    await db.commit()
    return _to_admin_profile(ctx.admin, mfa_verified=ctx.session.mfa_verified)


@router.post("/auth/mfa/enroll", response_model=AdminMfaEnrollResponse)
async def admin_mfa_enroll(
    request: Request,
    ctx: AdminAuthContext = Depends(get_admin_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminMfaEnrollResponse:
    """Begin TOTP MFA enrollment (requires verified MFA if already enabled)."""
    if ctx.admin.mfa_enabled and not ctx.session.mfa_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "MFA_REQUIRED", "message": "Verify existing MFA before re-enrolling."},
        )

    secret = generate_totp_secret()
    ctx.admin.mfa_pending_secret_enc = encrypt_mfa_secret(
        settings.effective_admin_session_secret, secret
    )
    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_mfa_enroll_started",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"session_id": str(ctx.session.id)},
    )
    await db.commit()

    uri = build_totp_provisioning_uri(secret, ctx.admin.email, settings.admin_totp_issuer)
    return AdminMfaEnrollResponse(secret=secret, provisioning_uri=uri, issuer=settings.admin_totp_issuer)


@router.post("/auth/mfa/confirm", response_model=AdminMfaConfirmResponse)
async def admin_mfa_confirm(
    body: AdminMfaConfirmRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(get_admin_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminMfaConfirmResponse:
    """Confirm TOTP enrollment, enable MFA, and issue single-use recovery codes."""
    if ctx.admin.mfa_enabled and not ctx.session.mfa_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "MFA_REQUIRED", "message": "Verify existing MFA before confirming new MFA."},
        )
    if not ctx.admin.mfa_pending_secret_enc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "MFA_ENROLL_NOT_STARTED", "message": "Start MFA enrollment first."},
        )

    pending_secret = decrypt_mfa_secret(
        settings.effective_admin_session_secret, ctx.admin.mfa_pending_secret_enc
    )
    if not verify_totp_code(pending_secret, body.totp_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_MFA_CODE", "message": "Invalid TOTP verification code."},
        )

    now = utc_now()
    ctx.admin.mfa_secret_enc = ctx.admin.mfa_pending_secret_enc
    ctx.admin.mfa_pending_secret_enc = None
    ctx.admin.mfa_enabled = True
    ctx.admin.mfa_enrolled_at = now
    ctx.session.mfa_verified = True
    ctx.session.mfa_verified_at = now
    ctx.session.expires_at = now + timedelta(minutes=settings.admin_session_ttl_minutes)

    await db.execute(
        delete(AdminMfaRecoveryCode).where(AdminMfaRecoveryCode.admin_id == ctx.admin.id)
    )
    plaintext_codes = generate_recovery_codes(10)
    for raw_code in plaintext_codes:
        db.add(
            AdminMfaRecoveryCode(
                admin_id=ctx.admin.id,
                code_hash=hash_recovery_code(raw_code),
            )
        )

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_mfa_enabled",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"session_id": str(ctx.session.id), "recovery_codes_issued": len(plaintext_codes)},
    )
    await db.commit()

    return AdminMfaConfirmResponse(mfa_enabled=True, recovery_codes=plaintext_codes)


@router.post("/auth/mfa/verify", response_model=AdminMfaVerifyResponse)
async def admin_mfa_verify(
    body: AdminMfaVerifyRequest,
    request: Request,
    response: Response,
    ctx: AdminAuthContext = Depends(get_admin_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminMfaVerifyResponse:
    """Verify TOTP code or single-use recovery code and upgrade session with token rotation."""
    enforce_rate_limit(
        request,
        "admin_mfa",
        str(ctx.session.id),
        DEFAULT_RATE_LIMIT_POLICY.admin_mfa_attempts_per_session,
        DEFAULT_RATE_LIMIT_POLICY.window_seconds,
    )

    if not ctx.admin.mfa_enabled or not ctx.admin.mfa_secret_enc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "MFA_NOT_ENABLED", "message": "MFA is not enabled for this account."},
        )

    ip_hash = get_hashed_ip(request, settings)
    ua = get_user_agent(request)
    secret_b32 = decrypt_mfa_secret(
        settings.effective_admin_session_secret, ctx.admin.mfa_secret_enc
    )

    used_recovery = False
    verified = verify_totp_code(secret_b32, body.code)
    if not verified:
        unused_codes = (
            await db.execute(
                select(AdminMfaRecoveryCode).where(
                    AdminMfaRecoveryCode.admin_id == ctx.admin.id,
                    AdminMfaRecoveryCode.used_at.is_(None),
                )
            )
        ).scalars().all()
        for rec in unused_codes:
            if verify_recovery_code(body.code, rec.code_hash):
                rec.used_at = utc_now()
                verified = True
                used_recovery = True
                break

    if not verified:
        add_audit_event(
            db,
            actor_type="admin",
            actor_id=str(ctx.admin.id),
            event_type="admin_mfa_failed",
            ip_hash=ip_hash,
            user_agent=ua,
            details={"session_id": str(ctx.session.id)},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_MFA_CODE", "message": "Invalid credentials or verification failed."},
        )

    now = utc_now()
    new_session_token = generate_session_token()
    new_csrf_token = generate_csrf_token()
    ctx.session.session_token_hash = hmac_digest_hex(
        settings.effective_admin_session_secret, "session", new_session_token
    )
    ctx.session.csrf_token_hash = hmac_digest_hex(
        settings.effective_admin_session_secret, "csrf", new_csrf_token
    )
    ctx.session.mfa_verified = True
    ctx.session.mfa_verified_at = now
    ctx.session.expires_at = now + timedelta(minutes=settings.admin_session_ttl_minutes)

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_mfa_recovery_used" if used_recovery else "admin_mfa_verified",
        ip_hash=ip_hash,
        user_agent=ua,
        details={"session_id": str(ctx.session.id)},
    )
    await db.commit()

    _set_auth_cookies(
        response,
        settings,
        new_session_token,
        new_csrf_token,
        settings.admin_session_ttl_minutes * 60,
    )
    return AdminMfaVerifyResponse(
        mfa_verified=True,
        used_recovery_code=used_recovery,
        csrf_token=new_csrf_token,
    )


@router.post("/auth/mfa/recovery-codes/regenerate", response_model=AdminRecoveryCodesResponse)
async def regenerate_recovery_codes(
    body: AdminRegenerateRecoveryCodesRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(get_mfa_ready_admin_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminRecoveryCodesResponse:
    if not ctx.admin.mfa_enabled or not ctx.session.mfa_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "MFA_REQUIRED", "message": "Verified MFA is required."},
        )
    if not verify_password(body.current_password, ctx.admin.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_PASSWORD", "message": "Current password is incorrect."},
        )

    await db.execute(
        delete(AdminMfaRecoveryCode).where(AdminMfaRecoveryCode.admin_id == ctx.admin.id)
    )
    codes = generate_recovery_codes(10)
    for raw_code in codes:
        db.add(AdminMfaRecoveryCode(admin_id=ctx.admin.id, code_hash=hash_recovery_code(raw_code)))

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_mfa_recovery_regenerated",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"count": len(codes)},
    )
    await db.commit()
    return AdminRecoveryCodesResponse(recovery_codes=codes)


@router.post("/auth/change-password", response_model=AdminChangePasswordResponse)
async def change_password(
    body: AdminChangePasswordRequest,
    request: Request,
    response: Response,
    ctx: AdminAuthContext = Depends(get_mfa_ready_admin_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminChangePasswordResponse:
    """Change administrator password, revoke other sessions, and rotate current session token."""
    if not verify_password(body.current_password, ctx.admin.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_PASSWORD", "message": "Current password is incorrect."},
        )
    if body.current_password == body.new_password:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "PASSWORD_REUSE", "message": "New password must differ from current password."},
        )

    violations = validate_password_strength(body.new_password, ctx.admin.email)
    if violations:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "WEAK_PASSWORD", "message": " ".join(violations)},
        )

    now = utc_now()
    ctx.admin.password_hash = hash_password(body.new_password)
    ctx.admin.password_changed_at = now

    await db.execute(
        update(AdminSession)
        .where(
            AdminSession.admin_id == ctx.admin.id,
            AdminSession.id != ctx.session.id,
            AdminSession.revoked_at.is_(None),
        )
        .values(revoked_at=now, revoked_reason="password_changed")
    )

    new_session_token = generate_session_token()
    new_csrf_token = generate_csrf_token()
    ctx.session.session_token_hash = hmac_digest_hex(
        settings.effective_admin_session_secret, "session", new_session_token
    )
    ctx.session.csrf_token_hash = hmac_digest_hex(
        settings.effective_admin_session_secret, "csrf", new_csrf_token
    )

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_password_changed",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"session_id": str(ctx.session.id)},
    )
    await db.commit()

    _set_auth_cookies(
        response,
        settings,
        new_session_token,
        new_csrf_token,
        settings.admin_session_ttl_minutes * 60,
    )
    return AdminChangePasswordResponse(password_changed=True, csrf_token=new_csrf_token)


@router.get("/auth/sessions", response_model=list[AdminSessionResponse])
async def list_my_sessions(
    ctx: AdminAuthContext = Depends(get_mfa_ready_admin_session),
    db: AsyncSession = Depends(get_db),
) -> list[AdminSessionResponse]:
    rows = (
        await db.execute(
            select(AdminSession)
            .where(AdminSession.admin_id == ctx.admin.id)
            .order_by(AdminSession.created_at.desc())
            .limit(50)
        )
    ).scalars().all()
    await db.commit()
    return [
        AdminSessionResponse(
            id=s.id,
            admin_id=s.admin_id,
            mfa_verified=s.mfa_verified,
            ip_hash=s.ip_hash,
            user_agent=s.user_agent,
            expires_at=ensure_utc(s.expires_at),
            last_seen_at=ensure_utc(s.last_seen_at),
            revoked_at=ensure_utc(s.revoked_at),
            revoked_reason=s.revoked_reason,
            created_at=ensure_utc(s.created_at),
        )
        for s in rows
    ]


@router.post("/auth/sessions/{session_id}/revoke", response_model=SessionRevokeResponse)
async def revoke_own_session(
    session_id: uuid.UUID,
    request: Request,
    ctx: AdminAuthContext = Depends(get_mfa_ready_admin_session),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> SessionRevokeResponse:
    target = (
        await db.execute(
            select(AdminSession).where(
                AdminSession.id == session_id,
                AdminSession.admin_id == ctx.admin.id,
            )
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "SESSION_NOT_FOUND", "message": "Session not found."},
        )

    count = 0
    if target.revoked_at is None:
        target.revoked_at = utc_now()
        target.revoked_reason = "admin_self_revoke"
        count = 1
        add_audit_event(
            db,
            actor_type="admin",
            actor_id=str(ctx.admin.id),
            event_type="admin_session_revoked",
            ip_hash=get_hashed_ip(request, settings),
            user_agent=get_user_agent(request),
            details={"revoked_session_id": str(target.id)},
        )
    await db.commit()
    return SessionRevokeResponse(revoked_count=count)


# --- Super Admin Administrator Management (MFA Enrollment & Verification Required) ---


@router.post("/admins", response_model=AdminProfileResponse, status_code=status.HTTP_201_CREATED)
async def create_admin_account(
    body: CreateAdminRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.ADMINS_MANAGE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminProfileResponse:
    """Create a new super_admin or support_admin account (super_admin + MFA required)."""
    email = body.email.strip().lower()
    violations = validate_password_strength(body.password, email)
    if violations:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "WEAK_PASSWORD", "message": " ".join(violations)},
        )

    new_admin = Admin(
        email=email,
        password_hash=hash_password(body.password),
        role=body.role,
        is_active=True,
    )
    db.add(new_admin)
    try:
        await db.flush()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "ADMIN_EXISTS", "message": "An administrator with this email already exists."},
        )

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_created",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"target_admin_id": str(new_admin.id), "role": new_admin.role},
    )
    await db.commit()
    await db.refresh(new_admin)
    return _to_admin_profile(new_admin)


@router.get("/admins", response_model=list[AdminProfileResponse])
async def list_admin_accounts(
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.ADMINS_MANAGE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
) -> list[AdminProfileResponse]:
    rows = (await db.execute(select(Admin).order_by(Admin.created_at.asc()))).scalars().all()
    await db.commit()
    return [_to_admin_profile(a) for a in rows]


@router.patch("/admins/{admin_id}/role", response_model=AdminProfileResponse)
async def update_admin_role(
    admin_id: uuid.UUID,
    body: UpdateAdminRoleRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.ADMINS_MANAGE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminProfileResponse:
    target = (await db.execute(select(Admin).where(Admin.id == admin_id))).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ADMIN_NOT_FOUND", "message": "Administrator not found."},
        )

    if target.role == AdminRole.SUPER_ADMIN.value and body.role != AdminRole.SUPER_ADMIN.value:
        active_supers = (
            await db.execute(
                select(func.count(Admin.id)).where(
                    Admin.role == AdminRole.SUPER_ADMIN.value,
                    Admin.is_active.is_(True),
                )
            )
        ).scalar_one()
        if active_supers <= 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "LAST_SUPER_ADMIN",
                    "message": "Cannot demote the last active super_admin.",
                },
            )

    old_role = target.role
    target.role = body.role
    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_role_changed",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"target_admin_id": str(target.id), "old_role": old_role, "new_role": body.role},
    )
    await db.commit()
    await db.refresh(target)
    return _to_admin_profile(target)


@router.post("/admins/{admin_id}/disable", response_model=AdminProfileResponse)
async def disable_admin_account(
    admin_id: uuid.UUID,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.ADMINS_MANAGE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminProfileResponse:
    if admin_id == ctx.admin.id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "CANNOT_DISABLE_SELF", "message": "Administrators cannot disable themselves."},
        )

    target = (await db.execute(select(Admin).where(Admin.id == admin_id))).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ADMIN_NOT_FOUND", "message": "Administrator not found."},
        )

    now = utc_now()
    target.is_active = False
    target.disabled_at = now
    target.disabled_by = ctx.admin.id

    await db.execute(
        update(AdminSession)
        .where(AdminSession.admin_id == target.id, AdminSession.revoked_at.is_(None))
        .values(revoked_at=now, revoked_reason="admin_disabled")
    )

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_disabled",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"target_admin_id": str(target.id)},
    )
    await db.commit()
    await db.refresh(target)
    return _to_admin_profile(target)


@router.post("/admins/{admin_id}/enable", response_model=AdminProfileResponse)
async def enable_admin_account(
    admin_id: uuid.UUID,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.ADMINS_MANAGE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminProfileResponse:
    target = (await db.execute(select(Admin).where(Admin.id == admin_id))).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ADMIN_NOT_FOUND", "message": "Administrator not found."},
        )

    target.is_active = True
    target.disabled_at = None
    target.disabled_by = None
    target.failed_login_attempts = 0
    target.locked_until = None

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_enabled",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"target_admin_id": str(target.id)},
    )
    await db.commit()
    await db.refresh(target)
    return _to_admin_profile(target)


@router.post("/admins/{admin_id}/revoke-sessions", response_model=SessionRevokeResponse)
async def revoke_admin_sessions(
    admin_id: uuid.UUID,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.ADMINS_MANAGE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> SessionRevokeResponse:
    target = (await db.execute(select(Admin).where(Admin.id == admin_id))).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ADMIN_NOT_FOUND", "message": "Administrator not found."},
        )

    now = utc_now()
    result = await db.execute(
        update(AdminSession)
        .where(AdminSession.admin_id == target.id, AdminSession.revoked_at.is_(None))
        .values(revoked_at=now, revoked_reason="super_admin_revoked")
    )
    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="admin_sessions_revoked",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"target_admin_id": str(target.id), "revoked_count": result.rowcount},
    )
    await db.commit()
    return SessionRevokeResponse(revoked_count=int(result.rowcount or 0))


# --- Read-Only Support & Security Audit Views (support_admin & super_admin) ---


@router.get("/overview", response_model=OverviewResponse)
async def view_overview(
    ctx: AdminAuthContext = Depends(require_permission(Permission.LICENSES_VIEW)),
    db: AsyncSession = Depends(get_db),
) -> OverviewResponse:
    """Return high-level licensing counts and recent audit activity."""
    now = utc_now()
    total_users = int((await db.execute(select(func.count(User.id)))).scalar_one())
    licenses = (await db.execute(select(License))).scalars().all()
    active_count = 0
    expired_count = 0
    revoked_count = 0
    suspended_count = 0
    for lic in licenses:
        exp = ensure_utc(lic.expires_at)
        if lic.status == "revoked":
            revoked_count += 1
        elif lic.status == "suspended":
            suspended_count += 1
        elif lic.status == "expired" or (exp is not None and exp <= now):
            expired_count += 1
        elif lic.status == "active":
            active_count += 1

    registered_devices = int(
        (
            await db.execute(select(func.count(Device.id)).where(Device.is_active.is_(True)))
        ).scalar_one()
    )
    recent_rows = (
        await db.execute(select(LicenseEvent).order_by(LicenseEvent.created_at.desc()).limit(10))
    ).scalars().all()
    await db.commit()
    return OverviewResponse(
        total_users=total_users,
        active_licenses=active_count,
        expired_licenses=expired_count,
        revoked_licenses=revoked_count,
        suspended_licenses=suspended_count,
        registered_devices=registered_devices,
        recent_events=[
            AuditLogResponse(
                id=e.id,
                license_id=e.license_id,
                device_id=e.device_id,
                actor_type=e.actor_type,
                actor_id=e.actor_id,
                event_type=e.event_type,
                ip_hash=e.ip_hash,
                user_agent=e.user_agent,
                details=e.details,
                created_at=ensure_utc(e.created_at),
            )
            for e in recent_rows
        ],
    )


@router.get("/security-settings", response_model=SecuritySettingsResponse)
async def view_security_settings(
    request: Request,
    ctx: AdminAuthContext = Depends(require_permission(Permission.SECURITY_LOGS_VIEW)),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> SecuritySettingsResponse:
    """Return read-only enforced security policies (never exposes secrets)."""
    await db.commit()
    return SecuritySettingsResponse(
        app_env=settings.app_env,
        product_identifier=settings.product_identifier,
        offline_grace_hours=settings.offline_grace_hours,
        lease_refresh_interval_seconds=settings.lease_refresh_interval_seconds,
        admin_password_kdf="Argon2id",
        activation_key_mac="HMAC-SHA-256",
        device_auth_algorithm="ECDSA P-256 (IEEE P1363)",
        lease_signing_algorithm="ES256",
        admin_session_ttl_minutes=settings.admin_session_ttl_minutes,
        admin_session_idle_minutes=settings.admin_session_idle_minutes,
        admin_max_failed_logins=settings.admin_max_failed_logins,
        admin_lockout_minutes=settings.admin_lockout_minutes,
        gemini_mode="BYOK",
        signing_kid=request.app.state.signing_kid,
    )


@router.get("/security-logs", response_model=list[AuditLogResponse])
@router.get("/events", response_model=list[AuditLogResponse])
async def view_security_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    event_type: Optional[str] = Query(default=None),
    ctx: AdminAuthContext = Depends(require_permission(Permission.SECURITY_LOGS_VIEW)),
    db: AsyncSession = Depends(get_db),
) -> list[AuditLogResponse]:
    stmt = select(LicenseEvent).order_by(LicenseEvent.created_at.desc()).limit(limit).offset(offset)
    if event_type:
        stmt = stmt.where(LicenseEvent.event_type == event_type)
    rows = (await db.execute(stmt)).scalars().all()
    await db.commit()
    return [
        AuditLogResponse(
            id=e.id,
            license_id=e.license_id,
            device_id=e.device_id,
            actor_type=e.actor_type,
            actor_id=e.actor_id,
            event_type=e.event_type,
            ip_hash=e.ip_hash,
            user_agent=e.user_agent,
            details=e.details,
            created_at=ensure_utc(e.created_at),
        )
        for e in rows
    ]


@router.post("/users", response_model=UserReadResponse, status_code=status.HTTP_201_CREATED)
async def create_user_account(
    body: CreateUserRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.USERS_CREATE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> UserReadResponse:
    """Create an end-user license holder (super_admin + MFA required)."""
    user = User(
        email=body.email.strip().lower(),
        full_name=body.full_name.strip(),
        notes=body.notes.strip(),
        status="active",
    )
    db.add(user)
    try:
        await db.flush()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "USER_EXISTS", "message": "A user with this email already exists."},
        )

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="user_created",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"user_id": str(user.id)},
    )
    await db.commit()
    await db.refresh(user)
    return UserReadResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        notes=user.notes,
        status=user.status,
        license_count=0,
        created_at=ensure_utc(user.created_at),
    )


@router.get("/users", response_model=list[UserReadResponse])
async def view_users(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AdminAuthContext = Depends(require_permission(Permission.USERS_VIEW)),
    db: AsyncSession = Depends(get_db),
) -> list[UserReadResponse]:
    rows = (
        await db.execute(select(User).order_by(User.created_at.desc()).limit(limit).offset(offset))
    ).scalars().all()
    counts_rows = (
        await db.execute(select(License.user_id, func.count(License.id)).group_by(License.user_id))
    ).all()
    counts = {uid: int(cnt) for uid, cnt in counts_rows}
    await db.commit()
    return [
        UserReadResponse(
            id=u.id,
            email=u.email,
            full_name=u.full_name,
            notes=u.notes,
            status=u.status,
            license_count=counts.get(u.id, 0),
            created_at=ensure_utc(u.created_at),
        )
        for u in rows
    ]


@router.patch("/users/{user_id}", response_model=UserReadResponse)
async def update_user_account(
    user_id: uuid.UUID,
    body: UpdateUserRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.USERS_CREATE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> UserReadResponse:
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "USER_NOT_FOUND", "message": "User not found."},
        )
    if body.full_name is not None:
        user.full_name = body.full_name.strip()
    if body.notes is not None:
        user.notes = body.notes.strip()

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="user_updated",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"user_id": str(user.id)},
    )
    await db.commit()
    await db.refresh(user)
    cnt = int((await db.execute(select(func.count(License.id)).where(License.user_id == user.id))).scalar_one())
    return UserReadResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        notes=user.notes,
        status=user.status,
        license_count=cnt,
        created_at=ensure_utc(user.created_at),
    )


@router.post("/users/{user_id}/suspend", response_model=UserReadResponse)
async def suspend_user_account(
    user_id: uuid.UUID,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.USERS_CREATE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> UserReadResponse:
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "USER_NOT_FOUND", "message": "User not found."},
        )
    user.status = "suspended"
    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="user_suspended",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"user_id": str(user.id)},
    )
    await db.commit()
    await db.refresh(user)
    cnt = int((await db.execute(select(func.count(License.id)).where(License.user_id == user.id))).scalar_one())
    return UserReadResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        notes=user.notes,
        status=user.status,
        license_count=cnt,
        created_at=ensure_utc(user.created_at),
    )


@router.post("/users/{user_id}/activate", response_model=UserReadResponse)
async def activate_user_account(
    user_id: uuid.UUID,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.USERS_CREATE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> UserReadResponse:
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "USER_NOT_FOUND", "message": "User not found."},
        )
    user.status = "active"
    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="user_reactivated",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        details={"user_id": str(user.id)},
    )
    await db.commit()
    await db.refresh(user)
    cnt = int((await db.execute(select(func.count(License.id)).where(License.user_id == user.id))).scalar_one())
    return UserReadResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        notes=user.notes,
        status=user.status,
        license_count=cnt,
        created_at=ensure_utc(user.created_at),
    )


def _to_device_read(device: Optional[Device]) -> Optional[DeviceReadResponse]:
    if device is None:
        return None
    return DeviceReadResponse(
        id=device.id,
        license_id=device.license_id,
        key_thumbprint=device.key_thumbprint,
        key_storage_kind=device.key_storage_kind,
        machine_label=device.machine_label,
        is_active=device.is_active,
        registered_at=ensure_utc(device.registered_at),
        last_verified_at=ensure_utc(device.last_verified_at),
        deactivated_at=ensure_utc(device.deactivated_at),
        deactivation_reason=device.deactivation_reason,
    )


async def _license_detail_response(
    db: AsyncSession, lic: License
) -> AdminLicenseDetailResponse:
    active_dev = (
        await db.execute(
            select(Device).where(Device.license_id == lic.id, Device.is_active.is_(True))
        )
    ).scalar_one_or_none()
    return AdminLicenseDetailResponse(
        id=lic.id,
        user_id=lic.user_id,
        key_id=lic.key_id,
        masked_key=mask_activation_key(lic.key_id),
        status=lic.status,
        offline_grace_hours=lic.offline_grace_hours,
        expires_at=ensure_utc(lic.expires_at),
        revoked_at=ensure_utc(lic.revoked_at),
        revoked_reason=lic.revoked_reason,
        revocation_epoch=lic.revocation_epoch,
        max_device_resets=lic.max_device_resets,
        reset_count=lic.reset_count,
        device_reset_required=lic.device_reset_required,
        created_at=ensure_utc(lic.created_at),
        active_device=_to_device_read(active_dev),
    )


@router.post("/licenses", response_model=IssuedLicenseResponse, status_code=status.HTTP_201_CREATED)
async def generate_license(
    body: CreateLicenseRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.LICENSES_GENERATE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> IssuedLicenseResponse:
    """Issue a new activation key for a user; full key is returned ONCE and never stored."""
    user = (await db.execute(select(User).where(User.id == body.user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "USER_NOT_FOUND", "message": "User not found."},
        )
    if user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "USER_INACTIVE", "message": "Cannot issue license for an inactive user."},
        )

    generated = generate_activation_key(settings.effective_license_pepper)
    lic = License(
        user_id=user.id,
        key_id=generated.key_id,
        key_hmac=generated.key_hmac,
        status="active",
        offline_grace_hours=body.offline_grace_hours,
        expires_at=ensure_utc(body.expires_at),
        max_device_resets=body.max_device_resets,
        created_by=ctx.admin.id,
    )
    db.add(lic)
    await db.flush()

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="license_issued",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        license_id=lic.id,
        details={
            "key_id": generated.key_id,
            "masked_key": generated.masked_key,
            "user_id": str(user.id),
        },
    )
    await db.commit()
    await db.refresh(lic)

    return IssuedLicenseResponse(
        id=lic.id,
        user_id=lic.user_id,
        key_id=lic.key_id,
        masked_key=generated.masked_key,
        activation_key=generated.full_key,
        status=lic.status,
        offline_grace_hours=lic.offline_grace_hours,
        expires_at=ensure_utc(lic.expires_at),
        max_device_resets=lic.max_device_resets,
        created_at=ensure_utc(lic.created_at),
    )


@router.get("/licenses", response_model=list[AdminLicenseDetailResponse])
async def view_licenses(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    user_id: Optional[uuid.UUID] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AdminAuthContext = Depends(require_permission(Permission.LICENSES_VIEW)),
    db: AsyncSession = Depends(get_db),
) -> list[AdminLicenseDetailResponse]:
    stmt = select(License).order_by(License.created_at.desc()).limit(limit).offset(offset)
    if status_filter:
        stmt = stmt.where(License.status == status_filter)
    if user_id is not None:
        stmt = stmt.where(License.user_id == user_id)
    rows = (await db.execute(stmt)).scalars().all()
    results = [await _license_detail_response(db, lic) for lic in rows]
    await db.commit()
    return results


@router.post("/licenses/{license_id}/revoke", response_model=AdminLicenseDetailResponse)
async def revoke_license(
    license_id: uuid.UUID,
    body: AdminReasonRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.LICENSES_REVOKE, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminLicenseDetailResponse:
    """Permanently revoke a license and deactivate its active device (super_admin + MFA)."""
    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    stmt = select(License).where(License.id == license_id)
    if dialect_name != "sqlite":
        stmt = stmt.with_for_update()
    lic = (await db.execute(stmt)).scalar_one_or_none()
    if lic is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "LICENSE_NOT_FOUND", "message": "License not found."},
        )

    now = utc_now()
    reason = body.reason.strip()
    lic.status = "revoked"
    lic.revoked_at = now
    lic.revoked_by = ctx.admin.id
    lic.revoked_reason = reason
    lic.revocation_epoch += 1

    active_dev = (
        await db.execute(
            select(Device).where(Device.license_id == lic.id, Device.is_active.is_(True))
        )
    ).scalar_one_or_none()
    if active_dev is not None:
        active_dev.is_active = False
        active_dev.deactivated_at = now
        active_dev.deactivated_by = ctx.admin.id
        active_dev.deactivation_reason = reason

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="license_revoked",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        license_id=lic.id,
        device_id=active_dev.id if active_dev else None,
        details={"reason": reason},
    )
    await db.commit()
    await db.refresh(lic)
    return await _license_detail_response(db, lic)


@router.post("/licenses/{license_id}/suspend", response_model=AdminLicenseDetailResponse)
async def suspend_license(
    license_id: uuid.UUID,
    body: AdminReasonRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.LICENSES_SUSPEND, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminLicenseDetailResponse:
    """Suspend an active license (super_admin + MFA)."""
    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    stmt = select(License).where(License.id == license_id)
    if dialect_name != "sqlite":
        stmt = stmt.with_for_update()
    lic = (await db.execute(stmt)).scalar_one_or_none()
    if lic is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "LICENSE_NOT_FOUND", "message": "License not found."},
        )
    if lic.status == "revoked":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "LICENSE_REVOKED", "message": "Revoked licenses cannot be suspended."},
        )

    reason = body.reason.strip()
    lic.status = "suspended"
    lic.revocation_epoch += 1

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="license_suspended",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        license_id=lic.id,
        details={"reason": reason},
    )
    await db.commit()
    await db.refresh(lic)
    return await _license_detail_response(db, lic)


@router.post("/licenses/{license_id}/reactivate", response_model=AdminLicenseDetailResponse)
async def reactivate_suspended_license(
    license_id: uuid.UUID,
    body: AdminReasonRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.LICENSES_SUSPEND, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminLicenseDetailResponse:
    """Reactivate a suspended license (revoked licenses remain permanently revoked)."""
    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    stmt = select(License).where(License.id == license_id)
    if dialect_name != "sqlite":
        stmt = stmt.with_for_update()
    lic = (await db.execute(stmt)).scalar_one_or_none()
    if lic is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "LICENSE_NOT_FOUND", "message": "License not found."},
        )
    if lic.status != "suspended":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "LICENSE_NOT_SUSPENDED", "message": "Only suspended licenses can be reactivated."},
        )
    lic.status = "active"
    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="license_reactivated_by_admin",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        license_id=lic.id,
        details={"reason": body.reason.strip()},
    )
    await db.commit()
    await db.refresh(lic)
    return await _license_detail_response(db, lic)


@router.post("/licenses/{license_id}/reset-device", response_model=AdminLicenseDetailResponse)
async def reset_device(
    license_id: uuid.UUID,
    body: AdminResetDeviceRequest,
    request: Request,
    ctx: AdminAuthContext = Depends(
        require_permission(Permission.DEVICES_RESET, require_mfa_enrollment=True)
    ),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> AdminLicenseDetailResponse:
    """Atomically revoke old bound device and permit reactivation (super_admin + fresh TOTP MFA)."""
    ip_hash = get_hashed_ip(request, settings)
    ua = get_user_agent(request)

    if not ctx.admin.mfa_enabled or not ctx.admin.mfa_secret_enc:
        add_audit_event(
            db,
            actor_type="admin",
            actor_id=str(ctx.admin.id),
            event_type="device_reset_failed",
            ip_hash=ip_hash,
            user_agent=ua,
            license_id=license_id,
            details={"reason": "mfa_not_enrolled"},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "MFA_ENROLLMENT_REQUIRED", "message": "MFA secret not configured."},
        )

    secret_b32 = decrypt_mfa_secret(
        settings.effective_admin_session_secret, ctx.admin.mfa_secret_enc
    )
    verified, matched_step = verify_totp_code_with_step(secret_b32, body.totp_code)
    if not verified or matched_step is None:
        add_audit_event(
            db,
            actor_type="admin",
            actor_id=str(ctx.admin.id),
            event_type="device_reset_failed",
            ip_hash=ip_hash,
            user_agent=ua,
            license_id=license_id,
            details={"reason": "invalid_mfa_code"},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_MFA_CODE", "message": "Step-up MFA verification failed."},
        )

    if (
        ctx.admin.last_reset_totp_step is not None
        and matched_step <= ctx.admin.last_reset_totp_step
    ):
        add_audit_event(
            db,
            actor_type="admin",
            actor_id=str(ctx.admin.id),
            event_type="device_reset_failed",
            ip_hash=ip_hash,
            user_agent=ua,
            license_id=license_id,
            details={"reason": "totp_code_reused"},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "TOTP_CODE_REUSED",
                "message": "This TOTP code has already been used. Wait for the next code.",
            },
        )

    ctx.admin.last_reset_totp_step = matched_step

    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    stmt = select(License).where(License.id == license_id)
    if dialect_name != "sqlite":
        stmt = stmt.with_for_update()
    lic = (await db.execute(stmt)).scalar_one_or_none()
    if lic is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "LICENSE_NOT_FOUND", "message": "License not found."},
        )
    if lic.status != "active":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "LICENSE_NOT_ACTIVE", "message": "Only active licenses can reset devices."},
        )

    if (
        not body.force
        and lic.max_device_resets is not None
        and lic.reset_count >= lic.max_device_resets
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "RESET_LIMIT_REACHED",
                "message": "Maximum device resets reached.",
            },
        )

    active_dev = (
        await db.execute(
            select(Device).where(Device.license_id == lic.id, Device.is_active.is_(True))
        )
    ).scalar_one_or_none()
    if active_dev is None and not lic.device_reset_required:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "NO_ACTIVE_DEVICE", "message": "License has no bound device to reset."},
        )

    now = utc_now()
    reason = body.reason.strip()
    if active_dev is not None:
        active_dev.is_active = False
        active_dev.deactivated_at = now
        active_dev.deactivated_by = ctx.admin.id
        active_dev.deactivation_reason = reason

    lic.device_reset_required = False
    lic.reset_count += 1
    lic.revocation_epoch += 1

    add_audit_event(
        db,
        actor_type="admin",
        actor_id=str(ctx.admin.id),
        event_type="device_reset",
        ip_hash=get_hashed_ip(request, settings),
        user_agent=get_user_agent(request),
        license_id=lic.id,
        device_id=active_dev.id if active_dev else None,
        details={"reason": reason, "force": body.force, "reset_count": lic.reset_count},
    )
    await db.commit()
    await db.refresh(lic)
    return await _license_detail_response(db, lic)


@router.get("/devices", response_model=list[DeviceReadResponse])
async def view_devices(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AdminAuthContext = Depends(require_permission(Permission.DEVICES_VIEW)),
    db: AsyncSession = Depends(get_db),
) -> list[DeviceReadResponse]:
    rows = (
        await db.execute(select(Device).order_by(Device.registered_at.desc()).limit(limit).offset(offset))
    ).scalars().all()
    await db.commit()
    return [
        DeviceReadResponse(
            id=d.id,
            license_id=d.license_id,
            key_thumbprint=d.key_thumbprint,
            key_storage_kind=d.key_storage_kind,
            machine_label=d.machine_label,
            is_active=d.is_active,
            registered_at=ensure_utc(d.registered_at),
            last_verified_at=ensure_utc(d.last_verified_at),
            deactivated_at=ensure_utc(d.deactivated_at),
            deactivation_reason=d.deactivation_reason,
        )
        for d in rows
    ]
