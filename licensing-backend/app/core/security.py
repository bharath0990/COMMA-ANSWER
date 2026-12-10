"""Administrator password security, RBAC permissions, TOTP MFA, and session tokens."""

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from dataclasses import dataclass
from enum import Enum
from typing import Optional
from urllib.parse import quote

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass(frozen=True)
class SecurityPolicy:
    """Confirmed Comma Answer licensing security parameters."""

    admin_password_kdf: str = "Argon2id"
    activation_key_mac: str = "HMAC-SHA-256"
    offline_grace_hours: int = 48
    max_active_devices_per_license: int = 1
    gemini_mode: str = "BYOK"


DEFAULT_SECURITY_POLICY = SecurityPolicy()


class AdminRole(str, Enum):
    SUPER_ADMIN = "super_admin"
    SUPPORT_ADMIN = "support_admin"


class Permission(str, Enum):
    USERS_CREATE = "users:create"
    USERS_VIEW = "users:view"
    LICENSES_GENERATE = "licenses:generate"
    LICENSES_REVOKE = "licenses:revoke"
    LICENSES_SUSPEND = "licenses:suspend"
    LICENSES_VIEW = "licenses:view"
    DEVICES_RESET = "devices:reset"
    DEVICES_VIEW = "devices:view"
    ADMINS_MANAGE = "admins:manage"
    SECURITY_LOGS_VIEW = "security_logs:view"


ROLE_PERMISSIONS: dict[AdminRole, frozenset[Permission]] = {
    AdminRole.SUPER_ADMIN: frozenset(Permission),
    AdminRole.SUPPORT_ADMIN: frozenset(
        {
            Permission.USERS_VIEW,
            Permission.LICENSES_VIEW,
            Permission.DEVICES_VIEW,
            Permission.SECURITY_LOGS_VIEW,
        }
    ),
}


def has_permission(role: str, permission: Permission) -> bool:
    """Check whether an administrator role grants a specific permission."""
    try:
        parsed_role = AdminRole(role)
    except ValueError:
        return False
    return permission in ROLE_PERMISSIONS[parsed_role]


# Argon2id password hasher (OWASP-aligned parameters)
_ARGON2_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

# Precomputed dummy hash so unknown-email login attempts still incur Argon2id cost
_DUMMY_ARGON2_HASH = _ARGON2_HASHER.hash("DummyPasswordForTimingEqualization!99")

_UPPER_RE = re.compile(r"[A-Z]")
_LOWER_RE = re.compile(r"[a-z]")
_DIGIT_RE = re.compile(r"[0-9]")
_SPECIAL_RE = re.compile(r"[^A-Za-z0-9\s]")

_RECOVERY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"


def validate_password_strength(password: str, email: Optional[str] = None) -> list[str]:
    """Enforce strong administrator password policy; returns list of violations."""
    errors: list[str] = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if len(password) > 128:
        errors.append("Password must be at most 128 characters long.")
    if not _UPPER_RE.search(password):
        errors.append("Password must contain at least one uppercase letter.")
    if not _LOWER_RE.search(password):
        errors.append("Password must contain at least one lowercase letter.")
    if not _DIGIT_RE.search(password):
        errors.append("Password must contain at least one digit.")
    if not _SPECIAL_RE.search(password):
        errors.append("Password must contain at least one special character.")
    if email:
        cleaned_email = email.strip().lower()
        local_part = cleaned_email.split("@", 1)[0]
        lowered = password.lower()
        if cleaned_email and cleaned_email in lowered:
            errors.append("Password must not contain your email address.")
        elif len(local_part) >= 3 and local_part in lowered:
            errors.append("Password must not contain your email username.")
    return errors


def hash_password(password: str) -> str:
    """Hash an administrator password using Argon2id."""
    return _ARGON2_HASHER.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify an administrator password against an Argon2id hash."""
    if not password or not stored_hash:
        return False
    try:
        return bool(_ARGON2_HASHER.verify(stored_hash, password))
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def verify_dummy_password(password: str) -> None:
    """Perform constant-work Argon2id verification when an email does not exist."""
    verify_password(password or "x", _DUMMY_ARGON2_HASH)


def password_needs_rehash(stored_hash: str) -> bool:
    try:
        return bool(_ARGON2_HASHER.check_needs_rehash(stored_hash))
    except Exception:
        return False


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def hmac_digest_hex(secret: str, domain: str, value: str) -> str:
    """Compute domain-separated HMAC-SHA-256 hex digest."""
    return hmac.new(
        secret.encode("utf-8"),
        f"{domain}:{value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _fernet_for_secret(secret: str) -> Fernet:
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"comma-answer-admin-mfa-salt-v1",
        info=b"totp-secret-encryption",
    ).derive(secret.encode("utf-8"))
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_mfa_secret(secret_key_material: str, totp_secret_b32: str) -> str:
    """Encrypt a base32 TOTP secret at rest using HKDF-derived Fernet."""
    return _fernet_for_secret(secret_key_material).encrypt(totp_secret_b32.encode("ascii")).decode("ascii")


def decrypt_mfa_secret(secret_key_material: str, encrypted_secret: str) -> str:
    """Decrypt a stored base32 TOTP secret."""
    try:
        plain = _fernet_for_secret(secret_key_material).decrypt(encrypted_secret.encode("ascii"))
    except InvalidToken as exc:
        raise ValueError("Unable to decrypt MFA secret.") from exc
    return plain.decode("ascii")


def generate_totp_secret() -> str:
    """Generate a 160-bit RFC 6238 TOTP secret encoded as base32 without padding."""
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def build_totp_provisioning_uri(secret_b32: str, account_email: str, issuer: str) -> str:
    """Build standard otpauth:// URI for authenticator apps."""
    label = f"{quote(issuer)}:{quote(account_email)}"
    return (
        f"otpauth://totp/{label}?secret={secret_b32}"
        f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    )


def compute_totp_code(secret_b32: str, for_time: Optional[int] = None, step: int = 30, digits: int = 6) -> str:
    """Compute RFC 6238 TOTP code for a given Unix timestamp."""
    padded = secret_b32.strip().upper()
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = ts // step
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp_code_with_step(
    secret_b32: str,
    code: str,
    window: int = 1,
    now_ts: Optional[int] = None,
    step: int = 30,
) -> tuple[bool, Optional[int]]:
    """Verify a 6-digit TOTP code allowing +/- `window` steps and return matched time step."""
    cleaned = code.strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", cleaned):
        return False, None
    ts = int(time.time()) if now_ts is None else int(now_ts)
    base_step = ts // step
    for offset in range(-window, window + 1):
        candidate_step = base_step + offset
        expected = compute_totp_code(secret_b32, for_time=candidate_step * step, step=step)
        if hmac.compare_digest(cleaned, expected):
            return True, candidate_step
    return False, None


def verify_totp_code(
    secret_b32: str,
    code: str,
    window: int = 1,
    now_ts: Optional[int] = None,
    step: int = 30,
) -> bool:
    """Verify a 6-digit TOTP code allowing +/- `window` time steps."""
    verified, _ = verify_totp_code_with_step(
        secret_b32, code, window=window, now_ts=now_ts, step=step
    )
    return verified


def normalize_recovery_code(raw_code: str) -> str:
    """Normalize recovery code formatting before Argon2id verification."""
    return re.sub(r"[^A-Za-z0-9]", "", raw_code).upper()


def generate_recovery_codes(count: int = 10) -> list[str]:
    """Generate human-readable single-use MFA recovery codes (XXXX-XXXX)."""
    codes: list[str] = []
    for _ in range(count):
        left = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(4))
        right = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(4))
        codes.append(f"{left}-{right}")
    return codes


def hash_recovery_code(raw_code: str) -> str:
    return _ARGON2_HASHER.hash(normalize_recovery_code(raw_code))


def verify_recovery_code(raw_code: str, stored_hash: str) -> bool:
    normalized = normalize_recovery_code(raw_code)
    if len(normalized) < 8:
        return False
    return verify_password(normalized, stored_hash)
