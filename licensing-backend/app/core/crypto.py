"""Cryptographic foundation for Comma Answer licensing (Stage 2D).

Implements:
- High-entropy activation key generation (>=128 bits) and keyed HMAC-SHA-256 verification.
- ECDSA P-256 device public-key parsing (SPKI DER & .NET CNG ECCPUBLIC_BLOB) and PoP checks.
- ES256 (ECDSA P-256 + SHA-256) JWS license lease signing & verification using
  64-byte IEEE P1363 (r || s) signatures compatible with .NET Framework 4.8 ECDsaCng.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

# Standard ASN.1 SubjectPublicKeyInfo prefix for NIST P-256 (secp256r1 / OID 1.2.840.10045.3.1.7)
# uncompressed 65-byte EC point (0x04 || X || Y). Total SPKI DER length = 26 + 65 = 91 bytes.
P256_SPKI_DER_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
)
# Windows CNG BCRYPT_ECCPUBLIC_BLOB header for ECDSA_P256: magic "ECS1" (0x31534345 LE) + cbKey=32
CNG_ECDSA_P256_MAGIC = b"ECS1" + (32).to_bytes(4, "little")
# NIST P-256 group order n
P256_CURVE_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# 32-symbol unambiguous alphabet (5 bits/char):
# 8-char key_id (40 bits) + 32-char secret (160 bits >= 128 bits required).
KEY_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
ACTIVATION_KEY_RE = re.compile(
    r"\ACA-([0-9A-HJKMNP-TV-Z]{8})-([0-9A-HJKMNP-TV-Z]{8})-([0-9A-HJKMNP-TV-Z]{8})-([0-9A-HJKMNP-TV-Z]{8})-([0-9A-HJKMNP-TV-Z]{8})\Z"
)

CANONICAL_POP_PREFIX = "CA-POP-V1"
LEASE_ISSUER = "comma-answer-licensing"
LEASE_TOKEN_TYP = "ca_lease+jwt"
KEYSET_TOKEN_TYP = "ca_keyset+jwt"


@dataclass(frozen=True)
class CryptoSpec:
    """Interoperability specification between FastAPI (Python) and .NET Framework 4.8."""

    lease_signing_algorithm: str = "ES256"
    device_key_algorithm: str = "ECDSA-P256"
    device_signature_format: str = "IEEE-P1363-64-byte-r||s"
    hash_algorithm: str = "SHA-256"


DEFAULT_CRYPTO_SPEC = CryptoSpec()


@dataclass(frozen=True)
class GeneratedActivationKey:
    """Activation key issuance result (full_key must only be shown once to the operator)."""

    full_key: str
    key_id: str
    key_hmac: str
    masked_key: str


@dataclass(frozen=True)
class LeaseClaims:
    """Verified ES256 license lease claims."""

    license_id: str
    device_id: str
    product: str
    iat: int
    exp: int
    revocation_version: int
    permissions: list[str]
    kid: str
    device_thumbprint: str


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode(encoded: str) -> bytes:
    cleaned = encoded.strip()
    if not cleaned:
        raise ValueError("Empty base64url segment.")
    pad_len = (-len(cleaned)) % 4
    return base64.urlsafe_b64decode(cleaned + ("=" * pad_len))


def normalize_pem(pem_text: str) -> str:
    return pem_text.replace("\\n", "\n").strip()


# --- 1. Activation Key Generation & Keyed HMAC-SHA-256 Verification ---


def _random_group(length: int) -> str:
    return "".join(secrets.choice(KEY_ALPHABET) for _ in range(length))


def mask_activation_key(key_id: str) -> str:
    return f"CA-{key_id.upper()}-****-****-****-****"


def generate_activation_key(pepper: str) -> GeneratedActivationKey:
    """Generate a high-entropy (160-bit secret) activation key and keyed HMAC-SHA-256."""
    if not pepper:
        raise ValueError("Server pepper is required to hash activation keys.")
    key_id = _random_group(8)
    secret_groups = [_random_group(8) for _ in range(4)]
    full_key = f"CA-{key_id}-" + "-".join(secret_groups)
    key_hmac = compute_activation_key_hmac(pepper, full_key)
    return GeneratedActivationKey(
        full_key=full_key,
        key_id=key_id,
        key_hmac=key_hmac,
        masked_key=mask_activation_key(key_id),
    )


def parse_activation_key(raw_key: str) -> Optional[tuple[str, str]]:
    """Validate and normalize an activation key, returning (key_id, canonical_full_key)."""
    normalized = raw_key.strip().upper()
    match = ACTIVATION_KEY_RE.match(normalized)
    if not match:
        return None
    key_id = match.group(1)
    return key_id, normalized


def compute_activation_key_hmac(pepper: str, canonical_full_key: str) -> str:
    """Compute keyed HMAC-SHA-256 hex digest using the server-only pepper."""
    if not pepper:
        raise ValueError("Server pepper is required.")
    return hmac.new(
        pepper.encode("utf-8"),
        f"ca-activation-key-v1:{canonical_full_key}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_activation_key_hmac(pepper: str, raw_key: str, expected_hmac: str) -> bool:
    """Verify an activation key against stored HMAC-SHA-256 in constant time."""
    parsed = parse_activation_key(raw_key)
    if parsed is None or not expected_hmac:
        return False
    _, canonical = parsed
    actual_hmac = compute_activation_key_hmac(pepper, canonical)
    return hmac.compare_digest(actual_hmac, expected_hmac.strip().lower())


# --- 2. ECDSA P-256 Device Keys & P1363 Interoperability ---


def generate_p256_keypair_pem() -> tuple[str, str]:
    """Generate an ECDSA P-256 private/public PEM pair."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def load_p256_private_key(pem_text: str) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(normalize_pem(pem_text).encode("ascii"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Private key must be an ECDSA P-256 (secp256r1) key.")
    return key


def load_p256_public_key_pem(pem_text: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(normalize_pem(pem_text).encode("ascii"))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Public key must be an ECDSA P-256 (secp256r1) key.")
    return key


def public_key_to_spki_der(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_to_cng_ecc_blob(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """Export P-256 public key in Windows CNG BCRYPT_ECCPUBLIC_BLOB (ECS1) 72-byte format."""
    nums = public_key.public_numbers()
    return (
        CNG_ECDSA_P256_MAGIC
        + nums.x.to_bytes(32, "big")
        + nums.y.to_bytes(32, "big")
    )


def cng_ecc_blob_to_spki_der(cng_blob: bytes) -> bytes:
    """Convert a 72-byte Windows CNG ECS1 ECDSA_P256 public blob to 91-byte X.509 SPKI DER."""
    if len(cng_blob) != 72 or cng_blob[:8] != CNG_ECDSA_P256_MAGIC:
        raise ValueError("Invalid Windows CNG ECDSA_P256 ECCPUBLIC_BLOB.")
    return P256_SPKI_DER_PREFIX + cng_blob[8:]


def parse_device_public_key_spki(spki_b64: str) -> tuple[ec.EllipticCurvePublicKey, bytes, str]:
    """Parse base64 DER SubjectPublicKeyInfo, enforcing P-256, returning (key, der_bytes, thumbprint)."""
    try:
        der_bytes = base64.b64decode(spki_b64.strip(), validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 device public key encoding.") from exc

    try:
        pub = serialization.load_der_public_key(der_bytes)
    except Exception as exc:
        raise ValueError("Invalid DER SubjectPublicKeyInfo public key.") from exc

    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise ValueError("Device public key must use ECDSA P-256 (secp256r1).")

    canonical_der = public_key_to_spki_der(pub)
    if der_bytes != canonical_der:
        raise ValueError("Device public key must use canonical uncompressed SPKI DER encoding.")

    thumbprint = hashlib.sha256(canonical_der).hexdigest()
    return pub, canonical_der, thumbprint


def p1363_to_der(raw_p1363: bytes) -> bytes:
    """Convert 64-byte IEEE P1363 ECDSA P-256 signature (r || s) into ASN.1 DER."""
    if len(raw_p1363) != 64:
        raise ValueError("IEEE P1363 P-256 signature must be exactly 64 bytes (r || s).")
    r = int.from_bytes(raw_p1363[:32], "big")
    s = int.from_bytes(raw_p1363[32:], "big")
    if not (1 <= r < P256_CURVE_ORDER and 1 <= s < P256_CURVE_ORDER):
        raise ValueError("Signature components r, s out of P-256 scalar range.")
    return encode_dss_signature(r, s)


def der_to_p1363(der_sig: bytes) -> bytes:
    """Convert ASN.1 DER ECDSA P-256 signature into 64-byte IEEE P1363 (r || s)."""
    r, s = decode_dss_signature(der_sig)
    if not (1 <= r < P256_CURVE_ORDER and 1 <= s < P256_CURVE_ORDER):
        raise ValueError("DER signature components out of P-256 scalar range.")
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def sign_p1363(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    """Sign message with ECDSA P-256 SHA-256 and emit 64-byte IEEE P1363 (r || s)."""
    der_sig = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    return der_to_p1363(der_sig)


def verify_p1363_signature(
    public_key: ec.EllipticCurvePublicKey,
    message: bytes,
    raw_p1363: bytes,
) -> bool:
    """Verify a 64-byte IEEE P1363 ECDSA P-256 SHA-256 signature."""
    try:
        der_sig = p1363_to_der(raw_p1363)
    except ValueError:
        return False
    try:
        public_key.verify(der_sig, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# --- 3. Canonical Challenge-Response Message & Verification ---


def build_canonical_challenge_message(
    *,
    purpose: str,
    nonce: str,
    key_id: str,
    device_thumbprint: str,
    timestamp_utc: int,
) -> bytes:
    """Build deterministic UTF-8 canonical bytes signed by both .NET 4.8 and Python."""
    if purpose not in {"activate", "verify", "refresh", "deactivate"}:
        raise ValueError(
            "Challenge purpose must be 'activate', 'verify', 'refresh', or 'deactivate'."
        )
    for field_name, val in (
        ("nonce", nonce),
        ("key_id", key_id),
        ("device_thumbprint", device_thumbprint),
    ):
        if not val or "\n" in val or "\r" in val:
            raise ValueError(f"Invalid canonical field '{field_name}'.")

    canonical = (
        f"{CANONICAL_POP_PREFIX}\n"
        f"{purpose}\n"
        f"{nonce.strip()}\n"
        f"{key_id.strip().upper()}\n"
        f"{device_thumbprint.strip().lower()}\n"
        f"{int(timestamp_utc)}"
    )
    return canonical.encode("utf-8")


def decode_p1363_signature_string(signature_encoded: str) -> bytes:
    """Decode base64 or base64url 64-byte P1363 signature string strictly."""
    cleaned = signature_encoded.strip()
    if not cleaned:
        raise ValueError("Empty signature.")
    # Support standard base64 (with =) and base64url (with or without =)
    if "-" in cleaned or "_" in cleaned or (len(cleaned) == 86 and "=" not in cleaned):
        raw = b64url_decode(cleaned)
    else:
        raw = base64.b64decode(cleaned, validate=True)
    if len(raw) != 64:
        raise ValueError("Signature must decode to 64-byte IEEE P1363 (r || s).")
    return raw


def verify_device_pop_signature(
    public_key: ec.EllipticCurvePublicKey,
    message: bytes,
    signature_encoded: str,
) -> bool:
    """Verify base64/base64url 64-byte IEEE P1363 Proof-of-Possession signature."""
    try:
        raw_sig = decode_p1363_signature_string(signature_encoded)
    except Exception:
        return False
    return verify_p1363_signature(public_key, message, raw_sig)


# --- 4. ES256 Signed License Leases (JWS Compact with P1363 Signature) ---


def canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    """Deterministic UTF-8 JSON encoding without extra whitespace and sorted keys."""
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def _sign_es256_jws(
    *,
    private_key: ec.EllipticCurvePrivateKey,
    kid: str,
    typ: str,
    payload: dict[str, Any],
) -> str:
    if not isinstance(private_key.curve, ec.SECP256R1):
        raise ValueError("ES256 signing requires an ECDSA P-256 private key.")
    header = {"alg": "ES256", "kid": kid, "typ": typ}
    header_b64 = b64url_encode(canonical_json_bytes(header))
    payload_b64 = b64url_encode(canonical_json_bytes(payload))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_p1363 = sign_p1363(private_key, signing_input)
    return f"{header_b64}.{payload_b64}.{b64url_encode(sig_p1363)}"


def _verify_es256_jws(
    token: str,
    public_keys_by_kid: dict[str, ec.EllipticCurvePublicKey],
    *,
    expected_typ: str,
) -> tuple[str, dict[str, Any]]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Malformed ES256 JWS token.")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
        sig_bytes = b64url_decode(sig_b64)
    except Exception as exc:
        raise ValueError("Invalid JWS base64url or JSON encoding.") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWS header and payload must be JSON objects.")
    if header.get("alg") != "ES256" or header.get("typ") != expected_typ:
        raise ValueError("Unsupported JWS algorithm or token type.")

    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in public_keys_by_kid:
        if expected_typ == LEASE_TOKEN_TYP:
            raise ValueError("Unknown or retired lease signing key identifier (kid).")
        raise ValueError("Unknown or untrusted ES256 signing key identifier (kid).")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    if not verify_p1363_signature(public_keys_by_kid[kid], signing_input, sig_bytes):
        if expected_typ == LEASE_TOKEN_TYP:
            raise ValueError("Invalid ES256 lease signature.")
        raise ValueError("Invalid ES256 key manifest signature.")

    return kid, payload


def sign_es256_lease(
    *,
    private_key: ec.EllipticCurvePrivateKey,
    kid: str,
    license_id: str,
    device_id: str,
    device_thumbprint: str,
    product: str,
    revocation_version: int,
    permissions: list[str],
    offline_grace_hours: int = 48,
    license_expires_at_ts: Optional[int] = None,
    issued_at_ts: Optional[int] = None,
) -> tuple[str, dict[str, Any]]:
    """Sign an ES256 license lease JWT using 64-byte IEEE P1363 (r || s) JWS encoding."""
    if revocation_version < 1:
        raise ValueError("revocation_version must be >= 1.")

    iat = int(time.time()) if issued_at_ts is None else int(issued_at_ts)
    exp = iat + (offline_grace_hours * 3600)
    if license_expires_at_ts is not None and int(license_expires_at_ts) < exp:
        exp = int(license_expires_at_ts)

    payload = {
        "iss": LEASE_ISSUER,
        "license_id": license_id,
        "device_id": device_id,
        "ktp": device_thumbprint.lower(),
        "product": product,
        "iat": iat,
        "exp": exp,
        "revocation_version": int(revocation_version),
        "permissions": sorted(set(permissions)),
    }
    token = _sign_es256_jws(
        private_key=private_key, kid=kid, typ=LEASE_TOKEN_TYP, payload=payload
    )
    return token, payload


def verify_es256_lease(
    token: str,
    public_keys_by_kid: dict[str, ec.EllipticCurvePublicKey],
    *,
    expected_product: Optional[str] = None,
    expected_device_thumbprint: Optional[str] = None,
    now_ts: Optional[int] = None,
    clock_skew_seconds: int = 120,
) -> LeaseClaims:
    """Verify an ES256 JWS license lease token against trusted public keys."""
    kid, payload = _verify_es256_jws(
        token, public_keys_by_kid, expected_typ=LEASE_TOKEN_TYP
    )

    required_fields = (
        "iss",
        "license_id",
        "device_id",
        "ktp",
        "product",
        "iat",
        "exp",
        "revocation_version",
        "permissions",
    )
    for field in required_fields:
        if field not in payload:
            raise ValueError(f"Missing required lease claim: {field}")

    if payload["iss"] != LEASE_ISSUER:
        raise ValueError("Invalid lease issuer.")

    now = int(time.time()) if now_ts is None else int(now_ts)
    exp = int(payload["exp"])
    iat = int(payload["iat"])
    if iat > now + clock_skew_seconds:
        raise ValueError("Lease issued-at timestamp is in the future.")
    if exp + clock_skew_seconds <= now:
        raise ValueError("License lease has expired.")

    if expected_product is not None and payload["product"] != expected_product:
        raise ValueError("Lease product mismatch.")
    if (
        expected_device_thumbprint is not None
        and str(payload["ktp"]).lower() != expected_device_thumbprint.lower()
    ):
        raise ValueError("Lease is not bound to this device key.")

    perms = payload["permissions"]
    if not isinstance(perms, list) or not all(isinstance(p, str) for p in perms):
        raise ValueError("Invalid lease permissions claim.")

    return LeaseClaims(
        license_id=str(payload["license_id"]),
        device_id=str(payload["device_id"]),
        product=str(payload["product"]),
        iat=iat,
        exp=exp,
        revocation_version=int(payload["revocation_version"]),
        permissions=list(perms),
        kid=kid,
        device_thumbprint=str(payload["ktp"]).lower(),
    )


def sign_es256_key_manifest(
    *,
    signer_private_key: ec.EllipticCurvePrivateKey,
    signer_kid: str,
    keys: list[dict[str, str]],
    seq: int = 1,
    product: str = "comma-answer-desktop",
    ttl_days: int = 30,
    issued_at_ts: Optional[int] = None,
) -> str:
    """Sign an authenticated ES256 key-rollover manifest using an existing trusted key."""
    if seq < 1:
        raise ValueError("Key manifest sequence must be >= 1.")
    normalized_keys: list[dict[str, str]] = []
    for item in keys:
        kid = str(item["kid"]).strip()
        status_val = str(item["status"]).strip()
        pem = normalize_pem(str(item["public_key_pem"]))
        if status_val not in {"active", "verify_only", "retired"}:
            raise ValueError(f"Unsupported key status in manifest: {status_val}")
        load_p256_public_key_pem(pem)
        normalized_keys.append({"kid": kid, "status": status_val, "public_key_pem": pem})

    iat = int(time.time()) if issued_at_ts is None else int(issued_at_ts)
    exp = iat + (ttl_days * 86400)
    payload = {
        "iss": LEASE_ISSUER,
        "product": product,
        "iat": iat,
        "exp": exp,
        "seq": int(seq),
        "keys": normalized_keys,
    }
    return _sign_es256_jws(
        private_key=signer_private_key, kid=signer_kid, typ=KEYSET_TOKEN_TYP, payload=payload
    )


def verify_es256_key_manifest(
    token: str,
    trusted_public_keys_by_kid: dict[str, ec.EllipticCurvePublicKey],
    *,
    expected_product: Optional[str] = None,
    now_ts: Optional[int] = None,
    clock_skew_seconds: int = 120,
    min_seq: int = 0,
) -> dict[str, Any]:
    """Verify a signed ES256 key-rollover manifest strictly against already-trusted keys."""
    signer_kid, payload = _verify_es256_jws(
        token, trusted_public_keys_by_kid, expected_typ=KEYSET_TOKEN_TYP
    )
    for field in ("iss", "product", "iat", "exp", "seq", "keys"):
        if field not in payload:
            raise ValueError(f"Missing required key manifest claim: {field}")

    if payload["iss"] != LEASE_ISSUER:
        raise ValueError("Invalid key manifest issuer.")
    if expected_product is not None and payload["product"] != expected_product:
        raise ValueError("Key manifest product mismatch.")

    now = int(time.time()) if now_ts is None else int(now_ts)
    iat = int(payload["iat"])
    exp = int(payload["exp"])
    seq = int(payload["seq"])
    if iat > now + clock_skew_seconds:
        raise ValueError("Key manifest issued-at timestamp is in the future.")
    if exp + clock_skew_seconds <= now:
        raise ValueError("Key manifest has expired.")
    if seq <= min_seq:
        raise ValueError("Key manifest sequence rollback detected.")

    raw_keys = payload["keys"]
    if not isinstance(raw_keys, list) or not raw_keys:
        raise ValueError("Key manifest keys list is empty.")

    verified_entries: list[dict[str, str]] = []
    for entry in raw_keys:
        if not isinstance(entry, dict):
            raise ValueError("Malformed key entry in manifest.")
        kid = str(entry.get("kid", "")).strip()
        st = str(entry.get("status", "")).strip()
        pem = normalize_pem(str(entry.get("public_key_pem", "")))
        if not kid or st not in {"active", "verify_only", "retired"}:
            raise ValueError("Invalid key metadata in manifest.")
        load_p256_public_key_pem(pem)
        verified_entries.append({"kid": kid, "status": st, "public_key_pem": pem})

    return {
        "signer_kid": signer_kid,
        "seq": seq,
        "iat": iat,
        "exp": exp,
        "keys": verified_entries,
    }
