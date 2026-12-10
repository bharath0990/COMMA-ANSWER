import uuid
from datetime import datetime
from typing import Annotated, Literal, Optional

from pydantic import BaseModel, Field, StringConstraints

EmailField = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        min_length=5,
        max_length=320,
        pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
    ),
]


class AdminProfileResponse(BaseModel):
    id: uuid.UUID
    email: str
    role: str
    is_active: bool
    mfa_enabled: bool
    mfa_verified: Optional[bool] = None
    last_login_at: Optional[datetime]
    password_changed_at: datetime
    created_at: datetime


class AdminLoginRequest(BaseModel):
    email: EmailField
    password: str = Field(min_length=1, max_length=256)


class AdminLoginResponse(BaseModel):
    authenticated: bool
    mfa_required: bool
    mfa_enrollment_required: bool
    csrf_token: str
    admin: AdminProfileResponse


class AdminLogoutResponse(BaseModel):
    logged_out: bool


class AdminMfaEnrollResponse(BaseModel):
    secret: str
    provisioning_uri: str
    issuer: str


class AdminMfaConfirmRequest(BaseModel):
    totp_code: str = Field(min_length=6, max_length=12)


class AdminMfaConfirmResponse(BaseModel):
    mfa_enabled: bool
    recovery_codes: list[str]


class AdminMfaVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class AdminMfaVerifyResponse(BaseModel):
    mfa_verified: bool
    used_recovery_code: bool
    csrf_token: str


class AdminRegenerateRecoveryCodesRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)


class AdminRecoveryCodesResponse(BaseModel):
    recovery_codes: list[str]


class AdminChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=128)


class AdminChangePasswordResponse(BaseModel):
    password_changed: bool
    csrf_token: str


class CreateAdminRequest(BaseModel):
    email: EmailField
    password: str = Field(min_length=12, max_length=128)
    role: Literal["super_admin", "support_admin"] = "support_admin"


class UpdateAdminRoleRequest(BaseModel):
    role: Literal["super_admin", "support_admin"]


class AdminSessionResponse(BaseModel):
    id: uuid.UUID
    admin_id: uuid.UUID
    mfa_verified: bool
    ip_hash: str
    user_agent: str
    expires_at: datetime
    last_seen_at: datetime
    revoked_at: Optional[datetime]
    revoked_reason: str
    created_at: datetime


class SessionRevokeResponse(BaseModel):
    revoked_count: int


class AuditLogResponse(BaseModel):
    id: uuid.UUID
    license_id: Optional[uuid.UUID]
    device_id: Optional[uuid.UUID]
    actor_type: str
    actor_id: str
    event_type: str
    ip_hash: str
    user_agent: str
    details: dict
    created_at: datetime


class UserReadResponse(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    notes: str = ""
    status: str
    license_count: int = 0
    created_at: datetime


class LicenseReadResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    key_id: str
    status: str
    offline_grace_hours: int
    expires_at: Optional[datetime]
    revoked_at: Optional[datetime]
    revoked_reason: str
    reset_count: int
    created_at: datetime


class DeviceReadResponse(BaseModel):
    id: uuid.UUID
    license_id: uuid.UUID
    key_thumbprint: str
    key_storage_kind: str
    machine_label: str
    is_active: bool
    registered_at: datetime
    last_verified_at: datetime
    deactivated_at: Optional[datetime]
    deactivation_reason: str
