import uuid
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

from app.schemas.admin import AuditLogResponse, DeviceReadResponse, EmailField
from app.schemas.crypto import PublicSigningKeyItem


# --- Client Licensing Requests & Responses ---


class LicenseActivateRequest(BaseModel):
    activation_key: str = Field(min_length=16, max_length=64)
    nonce: str = Field(min_length=16, max_length=128)
    timestamp_utc: int
    device_public_key_spki: str = Field(min_length=32, max_length=1024)
    key_storage_kind: Literal["tpm_ksp", "dpapi_cng"]
    device_fingerprint_hash: str = Field(
        default="0" * 64,
        pattern=r"^[a-fA-F0-9]{64}$",
    )
    machine_label: str = Field(default="", max_length=128)
    signature: str = Field(min_length=32, max_length=512)


class LicenseBoundRequest(BaseModel):
    license_id: uuid.UUID
    device_id: uuid.UUID
    nonce: str = Field(min_length=16, max_length=128)
    timestamp_utc: int
    device_public_key_spki: str = Field(min_length=32, max_length=1024)
    signature: str = Field(min_length=32, max_length=512)


class LicenseDeactivateRequest(LicenseBoundRequest):
    reason: str = Field(default="Client requested deactivation", max_length=256)


class LicenseLeaseResponse(BaseModel):
    license_id: uuid.UUID
    device_id: uuid.UUID
    key_id: str
    status: str
    lease_token: str
    lease_expires_at: datetime
    license_expires_at: Optional[datetime]
    revocation_version: int
    offline_grace_hours: int
    refresh_interval_seconds: int
    permissions: list[str]
    public_keys: list[PublicSigningKeyItem]
    key_manifest_token: Optional[str] = None


class LicenseDeactivateResponse(BaseModel):
    deactivated: bool
    license_id: uuid.UUID
    device_id: uuid.UUID
    admin_reset_required: bool


# --- Administrator User & License Management ---


class CreateUserRequest(BaseModel):
    email: EmailField
    full_name: str = Field(default="", max_length=200)
    notes: str = Field(default="", max_length=1000)


class UpdateUserRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, max_length=200)
    notes: Optional[str] = Field(default=None, max_length=1000)


class CreateLicenseRequest(BaseModel):
    user_id: uuid.UUID
    expires_at: Optional[datetime] = None
    offline_grace_hours: int = Field(default=48, ge=0, le=720)
    max_device_resets: Optional[int] = Field(default=None, ge=0, le=1000)


class IssuedLicenseResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    key_id: str
    masked_key: str
    activation_key: str  # Returned ONCE at issuance
    status: str
    offline_grace_hours: int
    expires_at: Optional[datetime]
    max_device_resets: Optional[int]
    created_at: datetime


class AdminLicenseDetailResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    key_id: str
    masked_key: str
    status: str
    offline_grace_hours: int
    expires_at: Optional[datetime]
    revoked_at: Optional[datetime]
    revoked_reason: str
    revocation_epoch: int
    max_device_resets: Optional[int]
    reset_count: int
    device_reset_required: bool
    created_at: datetime
    active_device: Optional[DeviceReadResponse] = None


class AdminReasonRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


class AdminResetDeviceRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)
    force: bool = False
    totp_code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class OverviewResponse(BaseModel):
    total_users: int
    active_licenses: int
    expired_licenses: int
    revoked_licenses: int
    suspended_licenses: int
    registered_devices: int
    recent_events: list[AuditLogResponse]


class SecuritySettingsResponse(BaseModel):
    app_env: str
    product_identifier: str
    offline_grace_hours: int
    lease_refresh_interval_seconds: int
    admin_password_kdf: str
    activation_key_mac: str
    device_auth_algorithm: str
    lease_signing_algorithm: str
    admin_session_ttl_minutes: int
    admin_session_idle_minutes: int
    admin_max_failed_logins: int
    admin_lockout_minutes: int
    gemini_mode: str
    signing_kid: str
