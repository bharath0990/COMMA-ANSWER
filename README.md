# Comma Answer — Licensing Backend, Admin Dashboard & Desktop Client

## Repository Layout

- `licensing-backend/` — Python FastAPI + SQLAlchemy + Alembic licensing API, ES256 lease issuer, Argon2id/TOTP admin authentication, and Same-Origin Administrator Dashboard (`/admin`).
- `desktop/src/` — C# (.NET Framework 4.8) Windows Forms desktop client with ECDSA P-256 device binding (TPM CNG / DPAPI), authenticated ES256 key-rollover support, 48-hour offline lease cache, BYOK Gemini integration, and offline PE File Inspector.
- `desktop/installer/` — Inno Setup 6 (`CommaAnswer.iss`), clean Release build script (`build_release.ps1`), and Authenticode signing helper (`sign_release.ps1`).

## Hosting the Admin Panel & Licensing API (Render / Railway / Docker)

1. Connect this repository to Render (`render.yaml` included), Railway, or any container host using `Dockerfile`.
   - Service root / working directory: `licensing-backend`
   - Start command: `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT --workers 1`
2. Configure required **environment variables** in your hosting dashboard (never commit `.env` or secrets):
   - `APP_ENV=production`
   - `APP_DEBUG=false`
   - `TRUST_PROXY_HEADERS=true`
   - `WEB_CONCURRENCY=1` (if running `>1` worker, also set `REDIS_URL`)
   - `DATABASE_URL=postgresql+asyncpg://postgres:<DB_PASSWORD>@<HOST>:5432/postgres`
   - `ADMIN_SESSION_SECRET` (random string, minimum 32 characters)
   - `LICENSE_PEPPER` (random string, minimum 32 characters)
   - `ES256_SIGNING_KEY_ID=ca-lease-v1`
   - `ES256_PRIVATE_KEY` and `ES256_PUBLIC_KEY` (generated via `python -m app.cli generate-signing-keys`)
3. Bootstrap the first `super_admin` once the database is migrated:
   ```bash
   cd licensing-backend
   python -m app.cli bootstrap-admin --email admin@your-domain.com
   ```
4. Open `https://<your-hosted-domain>/admin` to sign in and enroll TOTP MFA.
