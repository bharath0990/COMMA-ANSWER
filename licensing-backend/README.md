# Comma Answer Licensing Backend

Centralized licensing service for the **Comma Answer** Windows desktop application (`D:\COMMA ANSWER`).

> [!IMPORTANT]
> **Implementation Boundary:** This repository is currently at **Stage 2A (Backend Architecture & Environment Setup)**. Only configuration validation, the virtual environment, Alembic/SQLAlchemy scaffolding, and the minimal `/health` endpoint are implemented. All licensing, cryptography, challenge-response, admin, and database operations documented below are **planned for Stage 2B+** and are **not yet active**.

---

## Status Matrix: Implemented vs. Planned

| Component | Stage 2A Status | Notes |
| :--- | :--- | :--- |
| Virtual environment (`.venv`) & dependency manifest | **Implemented** | Python 3.12.10 isolated `.venv` |
| Environment configuration (`app/core/config.py`) | **Implemented** | Development/test/production validation; fails closed on placeholder prod secrets |
| FastAPI startup & `GET /health` | **Implemented** | Minimal liveness check (`app/main.py`) |
| SQLAlchemy `Base` & lazy async engine (`app/database/session.py`) | **Implemented** | No live DB connection opened in Stage 2A |
| Alembic scaffolding (`alembic.ini`, `migrations/`) | **Implemented** | Configured for async PostgreSQL; no migrations executed yet |
| `GET /ready`, `/v1/client`, `/v1/admin`, `/v1/challenges` | **Planned (Stage 2B)** | Empty router skeletons only (`app/api/v1/`) |
| Argon2id admin auth, HMAC-SHA-256 activation key verification | **Planned (Stage 2B)** | Spec constants defined in `app/core/security.py` |
| ECDSA P-256 device auth & ES256 48h signed leases | **Planned (Stage 2B)** | Spec constants defined in `app/core/crypto.py` |
| Rate limiting & audit event persistence | **Planned (Stage 2B)** | Policy defined in `app/core/rate_limit.py` |
| Supabase PostgreSQL schema & migrations | **Planned (Stage 2B)** | Documented below; no Supabase project created or modified |

---

## Planned Database Architecture (Supabase PostgreSQL)

All tables will be managed via SQLAlchemy 2.0 ORM models and Alembic migrations targeting **Supabase PostgreSQL**, with Row-Level Security (RLS) enabled and default-deny policies for public Supabase `anon` / `authenticated` PostgREST roles so clients can never query the database directly.

### Planned Tables & Relationships

1. **`admins`**
   - `id (UUID PK)`, `email (TEXT UNIQUE NOT NULL)`, `password_hash (TEXT NOT NULL — Argon2id)`, `is_active (BOOLEAN NOT NULL DEFAULT TRUE)`, `created_at`, `updated_at`.
2. **`users`**
   - `id (UUID PK)`, `email (TEXT UNIQUE NOT NULL)`, `full_name (TEXT)`, `notes (TEXT)`, `created_at`, `updated_at`.
   - One-to-many relationship to `licenses` (`ON DELETE RESTRICT`).
3. **`licenses`**
   - `id (UUID PK)`, `user_id (UUID FK -> users.id)`, `key_id (VARCHAR(16) UNIQUE NOT NULL)` (indexed public prefix for O(1) lookup), `key_mac (CHAR(64) NOT NULL)` (HMAC-SHA-256 of the activation key using server-side `LICENSE_PEPPER`), `status (VARCHAR(24) CHECK IN ('active','revoked','expired','suspended'))`, `expires_at (TIMESTAMPTZ NULL)`, `revoked_at (TIMESTAMPTZ NULL)`, `revoked_reason (TEXT)`, `revocation_epoch (INTEGER NOT NULL DEFAULT 1)`, `max_device_resets (INTEGER NULL)`, `reset_count (INTEGER NOT NULL DEFAULT 0)`, `created_at`, `updated_at`.
4. **`devices`**
   - `id (UUID PK)`, `license_id (UUID FK -> licenses.id ON DELETE CASCADE)`, `public_key_spki (TEXT NOT NULL)`, `key_thumbprint (CHAR(64) NOT NULL)`, `key_storage_kind (VARCHAR(24) CHECK IN ('tpm_ksp','dpapi_cng'))`, `device_fingerprint_hash (CHAR(64) NOT NULL)`, `machine_label (VARCHAR(128))`, `is_active (BOOLEAN NOT NULL DEFAULT TRUE)`, `registered_at`, `last_verified_at`, `deactivated_at`, `deactivated_by (UUID FK -> admins.id)`, `deactivation_reason (TEXT)`.
   - **Single-Device Database Constraint:**
     ```sql
     CREATE UNIQUE INDEX uq_active_device_per_license
         ON devices (license_id)
         WHERE is_active = TRUE;
     ```
   - **Concurrency Control:** Every activation transaction must lock the parent license row (`SELECT ... FROM licenses WHERE key_id = :key_id FOR UPDATE`) before checking/inserting into `devices`, combining row-level locking with the partial unique index to eliminate concurrent activation races.
5. **`auth_challenges`**
   - `id (UUID PK)`, `nonce (VARCHAR(64) UNIQUE NOT NULL)`, `purpose (VARCHAR(24) CHECK IN ('activate','verify'))`, `key_id (VARCHAR(16) NULL)`, `expires_at (TIMESTAMPTZ NOT NULL)`, `consumed_at (TIMESTAMPTZ NULL)`, `created_at`.
   - Consumed atomically (`UPDATE auth_challenges SET consumed_at = NOW() WHERE nonce = :nonce AND consumed_at IS NULL AND expires_at >= NOW()`) to prevent replay attacks.
6. **`license_events`**
   - `id (BIGINT IDENTITY PK)`, `license_id (UUID FK -> licenses.id SET NULL)`, `device_id (UUID FK -> devices.id SET NULL)`, `actor_type ('admin'|'client'|'system')`, `actor_id (TEXT)`, `event_type (VARCHAR(48))`, `ip_hash (CHAR(64))`, `details (JSONB)`, `created_at`.
   - Append-only security and audit trail for issuances, activations, denials, revocations, and admin device resets.
7. **`signing_keys`**
   - `kid (VARCHAR(32) PK)`, `algorithm (VARCHAR(16) DEFAULT 'ES256')`, `public_key_pem (TEXT NOT NULL)`, `is_active (BOOLEAN NOT NULL)`, `created_at`, `retired_at (TIMESTAMPTZ NULL)`.
   - Supports zero-downtime ES256 verification key rotation while private signing keys stay strictly in server secret storage.

---

## Planned Security Architecture (Stage 2B+)

### 1. Activation-Key Security
- Each person receives a single high-entropy activation key (e.g., `CA-<key_id>-<secret>` with >=128 bits of CSPRNG entropy).
- The public `key_id` enables `O(1)` indexed lookup; the full key is verified server-side via **HMAC-SHA-256** using the secret `LICENSE_PEPPER` and constant-time comparison (`hmac.compare_digest`). Plaintext activation keys are never persisted in the database.

### 2. Device Key Generation
- On activation, the Windows `.NET Framework 4.8` desktop client generates a non-exportable **ECDSA P-256** (`secp256r1`) keypair via Windows CNG:
  - Primary: `CngProvider.MicrosoftPlatformCryptoProvider` (TPM 2.0 KSP).
  - Fallback: `CngProvider.MicrosoftSoftwareKeyStorageProvider` / DPAPI (`ProtectedData`, `CurrentUser`) when TPM 2.0 is unavailable.
- Only the public key (DER `SubjectPublicKeyInfo`) and metadata are sent to the server; private keys never leave the client device.

### 3. ECDSA P-256 Challenge-Response & .NET 4.8 Interoperability
- Before `/activate` or `/verify`, the client requests a short-lived, single-use random `nonce` from `/v1/challenges`.
- The client signs a canonical UTF-8 payload (`purpose|nonce|key_id|device_fingerprint_hash|timestamp_utc`) using `ECDsaCng.SignData(..., HashAlgorithmName.SHA256)`.
- **P1363 64-byte Signature Format:** `.NET Framework 4.8` `ECDsaCng.SignData` outputs **IEEE P1363 raw format** (`r || s`, exact 64 bytes: 32-byte big-endian `r` + 32-byte big-endian `s`), whereas Python `cryptography` expects ASN.1 DER (`encode_dss_signature(r, s)`). Stage 2B will normalize incoming 64-byte P1363 signatures to DER prior to verification, ensuring seamless C# 5 / .NET 4.8 compatibility without adding third-party NuGet dependencies to the desktop app.

### 4. ES256 Signed Leases & 48-Hour Offline Grace
- Upon valid activation or verification, the backend signs a short-lived **ES256** (ECDSA P-256 + SHA-256) lease JWT (`exp = min(now + 48 hours, license.expires_at)`), binding `sub` (`license_id`), `dev` (`device_id`), `ktp` (device key thumbprint), and `rev_epoch`.
- The desktop application embeds **only the backend's ES256 public verifying key** (never the private signing key) and stores the encrypted lease via Windows DPAPI alongside a monotonic UTC watermark to detect clock rollback.
- If the license is missing, invalid, expired, or past the 48-hour offline grace window:
  - **AI screenshot answering** is locked.
  - **Offline PE File Inspector** (`FileInspector` / `FileInspectorDialog`) remains available.

### 5. License Revocation & Admin-Only Device Reset
- **Revocation:** Administrators revoke compromised or refunded licenses via authenticated `/v1/admin` endpoints (verified with **Argon2id** passwords + `ADMIN_SESSION_SECRET`). Revocation sets `status = 'revoked'`, increments `revocation_epoch`, deactivates the active device, and logs to `license_events`. Online `/verify` checks reject revoked licenses immediately; offline clients stop once the 48-hour lease expires.
- **Admin-Only Device Reset:** Users cannot unbind devices themselves. When a device is replaced, an administrator deactivates the bound `devices` row (`is_active = FALSE`), increments `reset_count` and `revocation_epoch`, and logs the reason, allowing a fresh single-device activation.

### 6. BYOK Gemini Architecture
- Comma Answer uses **Bring Your Own Key (BYOK)**: each user provides their own Google Gemini API key locally (stored in DPAPI-encrypted `gemini.dpapi`).
- The licensing backend **never** collects, logs, stores, or proxies Gemini API keys. Gemini requests continue going directly over HTTPS (TLS 1.2+) from the desktop client to Google.

### 7. Database Security, Secret Management & Rate Limiting
- **Database Security:** TLS-encrypted PostgreSQL connection (`asyncpg` with `statement_cache_size=0` for PgBouncer compatibility), RLS enabled on all tables, parameterized SQLAlchemy queries only.
- **Secret Management:** All secrets (`DATABASE_URL`, `ADMIN_SESSION_SECRET`, `LICENSE_PEPPER`, `ES256_PRIVATE_KEY`) are supplied via environment variables / secret manager; `.env` is excluded via `.gitignore`, and `Settings` fails closed in `production` if any required secret is missing or still uses `CHANGE_ME`.
- **Rate Limiting:** Stage 2B will enforce IP- and key-scoped sliding-window rate limits (in-memory or Redis via `REDIS_URL`) on challenge issuance, license activation, and admin login endpoints.

---

## Local Development Setup (Stage 2A)

```powershell
cd "D:\COMMA ANSWER LICENSING"
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
