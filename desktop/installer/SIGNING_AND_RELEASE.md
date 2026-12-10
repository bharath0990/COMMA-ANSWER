# Comma Answer – Authenticode Code Signing & Release Guide

## 1. Prerequisites

- Windows with **Microsoft .NET Framework 4.8** compiler (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`).
- **Inno Setup 6** (`ISCC.exe`, version 6.7.x or compatible).
- A **legitimate Authenticode Code-Signing Certificate** (OV or EV code-signing certificate issued by a trusted public Certificate Authority, via Windows Certificate Store / hardware USB token / HSM thumbprint or `.pfx`).
- **Never** generate or distribute self-signed certificates as production signatures.
- Optional: **Windows SDK Signing Tools** (`signtool.exe`), or built-in PowerShell `Set-AuthenticodeSignature` fallback (provided by `sign_release.ps1`).

## 2. Clean Release Build (Unsigned Preparation Mode)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "D:\COMMA ANSWER\installer\build_release.ps1" `
  -LicenseBaseUrl "https://licensing.your-domain.com" `
  -SigningKeyId "ca-lease-v1" `
  -PublicKeyPemPath "C:\path\to\es256_public.pem" `
  -LockReleaseConfig
```

- Embeds **only** the public ES256 verification key (`-----BEGIN PUBLIC KEY-----`). `build_release.ps1` explicitly aborts if a `PRIVATE KEY` block is detected.
- Compiles with `/optimize+ /debug-` (no `.pdb` debug symbols).
- Packages only `dist\release\CommaAnswer.exe` into `dist\installer\CommaAnswerSetup-1.8.0.exe`.
- Excludes `src\`, `backend\`, `.env*`, `.bak`, logs, API keys, and test data.

## 3. Signed Production Release Build

Pass a certificate thumbprint (preferred for EV hardware token / Windows Store cert) or `.pfx` + password via environment variable:

```powershell
$env:CA_CODESIGN_CERT_THUMBPRINT = "<40-HEX-THUMBPRINT>"
powershell -NoProfile -ExecutionPolicy Bypass -File "D:\COMMA ANSWER\installer\build_release.ps1" `
  -LicenseBaseUrl "https://licensing.your-domain.com" `
  -SigningKeyId "ca-lease-v1" `
  -PublicKeyPemPath "C:\path\to\es256_public.pem" `
  -LockReleaseConfig
```

This signs in order:
1. `dist\release\CommaAnswer.exe` (SHA-256 + RFC 3161 timestamp)
2. Embedded Inno uninstaller (`SignedUninstaller=yes`)
3. `dist\installer\CommaAnswerSetup-1.8.0.exe` (SHA-256 + RFC 3161 timestamp)

Verify signatures independently:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "D:\COMMA ANSWER\installer\sign_release.ps1" -File "D:\COMMA ANSWER\dist\release\CommaAnswer.exe" -VerifyOnly
powershell -NoProfile -ExecutionPolicy Bypass -File "D:\COMMA ANSWER\installer\sign_release.ps1" -File "D:\COMMA ANSWER\dist\installer\CommaAnswerSetup-1.8.0.exe" -VerifyOnly
```

## 4. Certificate Expiration, Timestamping & Renewal Policy

- **Always use RFC 3161 trusted timestamping** (`/tr http://timestamp.digicert.com` or CA equivalent). Timestamped Authenticode signatures remain valid on Windows even after the signing certificate expires, as long as the certificate was valid at signing time and was not revoked.
- **Monitor certificate validity window** (typically 1–3 years per CA/Browser Forum code-signing rules). Begin renewal at least **30 days before `NotAfter`** expiration.
- **On renewal**:
  - Update `$env:CA_CODESIGN_CERT_THUMBPRINT` (or `.pfx` secret in your secure CI vault).
  - Do **not** commit `.pfx`, certificate passwords, or signing PINs into source control.
  - Rebuild and re-sign all newly distributed binaries and installers with the renewed certificate. Existing already-installed timestamped binaries do not break at certificate expiry.
- **Emergency revocation**: If a signing key is ever compromised, immediately revoke the certificate with your CA, obtain a new keypair/certificate, audit release artifacts, and ship an updated signed installer.

## 5. ES256 Lease Signing-Key Rotation, Compromise & Recovery

### Planned Routine Rollover (Zero Downtime)
1. Generate a new ES256 (`secp256r1`) keypair in your KMS / secrets vault (`kid = ca-lease-v2`).
2. Use the currently trusted active key (`ca-lease-v1`) — or a separately pinned offline root trust anchor — to sign the rollover manifest (`ca_keyset+jwt`, monotonically incremented `seq`) containing both the new `active` key (`ca-lease-v2`) and the previous `verify_only` key (`ca-lease-v1`), via `rotate_signing_key(..., endorsement_private_key=..., endorsement_kid=...)`.
3. Update the backend environment (`ES256_PRIVATE_KEY`, `ES256_SIGNING_KEY_ID=ca-lease-v2`, `ES256_PUBLIC_KEY`) and restart the backend.
4. Desktop clients automatically verify the signed `key_manifest_token` against their pinned trust anchor, store `ca-lease-v2` in DPAPI-protected `license.keys.dat`, verify newly signed `v2` leases immediately, and keep verifying valid outstanding `v1` leases until expiration.
5. After >48 hours (once all outstanding `v1` leases have expired), retire `ca-lease-v1` (`status = 'retired'`).

### Key Compromise Emergency Recovery
1. **If an active lease-signing key (`ca-lease-v1`) is compromised:**
   - Do **not** rely on an unauthenticated manifest. If the client pins a separate offline **root trust anchor** (`ca-root-v1`), sign a new rollover manifest with `ca-root-v1` (at higher `seq`) setting the compromised `kid` to `status = "retired"` and activating a clean replacement key (`ca-lease-emergency`).
   - If the compromised key was the sole pinned client key (`pinnedPublicKeys`), generate a brand-new ES256 keypair (`ca-lease-v2`), retire the compromised key in `signing_keys`, deploy backend with `ca-lease-v2`, **and build + code-sign + distribute an updated desktop installer** pinning `ca-lease-v2` (and dropping the compromised key from `pinnedPublicKeys`).
2. Audit `license_events` for suspicious issuances or abnormal activation bursts during the exposure window and rotate `ADMIN_SESSION_SECRET` / `LICENSE_PEPPER` only if secret store compromise was broader than the single ECDSA key.

