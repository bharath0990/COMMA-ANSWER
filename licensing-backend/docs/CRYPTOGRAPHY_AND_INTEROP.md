# Comma Answer – Stage 2D Cryptography & .NET Framework 4.8 Interoperability

## 1. Activation Keys & Keyed Verification
- **Format:** `CA-<KEY_ID_8>-<SECRET_8>-<SECRET_8>-<SECRET_8>-<SECRET_8>` using a 32-character unambiguous Base32 alphabet (`0-9`, `A-H`, `J-K`, `M-N`, `P-T`, `V-Z`; 5 bits/character).
- **Entropy:** `key_id` = 8 chars (40 bits public lookup prefix); secret = 32 chars (**160 bits** of CSPRNG entropy via `secrets.choice`, exceeding the 128-bit minimum).
- **Storage & Verification:** Full keys are shown **once** at creation. The database stores only `key_id` and `key_hmac = HMAC-SHA-256(LICENSE_PEPPER, "ca-activation-key-v1:" + canonical_key)`. Logs and UI only display `CA-<KEY_ID>-****-****-****-****`.

## 2. Device Cryptographic Identity (TPM vs. Software Fallback)
- **Algorithm:** ECDSA over NIST **P-256** (`secp256r1`, OID `1.2.840.10045.3.1.7`).
- **Primary Key Storage (Recommended):** Non-exportable Windows CNG key in `CngProvider.MicrosoftPlatformCryptoProvider` (TPM 2.0 KSP). Private key material cannot leave the TPM hardware boundary.
- **Fallback Key Storage:** When TPM 2.0 is unavailable (e.g., older VMs), the client falls back to `CngProvider.MicrosoftSoftwareKeyStorageProvider` (user-scoped CNG protected by Windows DPAPI) or DPAPI-encrypted key material (`DataProtectionScope.CurrentUser`).
- **Security Guarantee Comparison:**
  - *TPM 2.0 KSP (`tpm_ksp`):* Private key is hardware-bound and non-exportable even by an elevated local process; copying `%LocalAppData%` files to another PC cannot forge Proof-of-Possession signatures.
  - *Software Fallback (`dpapi_cng`):* Weaker guarantee — an attacker executing code under the same Windows user session or extracting DPAPI master keys from offline disk/credentials can potentially export or misuse the software key. For this reason, `devices.key_storage_kind` is recorded server-side for audit visibility.
- **No Hardware-ID Primary Auth:** MAC addresses, hostnames, and disk serials are never used as primary authentication because they are trivially spoofed or break across hardware updates.

## 3. .NET Framework 4.8 Cross-Language Interoperability

| Parameter | Standard Used | Notes for .NET Framework 4.8 (`C# 5`) |
| :--- | :--- | :--- |
| **Curve** | NIST P-256 (`secp256r1`) | `CngAlgorithm.ECDsaP256` (`ECC_CURVE_NIST_P256`) |
| **Hash** | SHA-256 | `CngAlgorithm.Sha256` (`ECDsaCng.HashAlgorithm = CngAlgorithm.Sha256`) |
| **Public Key Wire Format** | Base64 DER `SubjectPublicKeyInfo` (91 bytes) | Prepend 26-byte SPKI header `3059301306072a8648ce3d020106082a8648ce3d03010703420004` to the 64-byte `(X \|\| Y)` from `CngKey.Export(CngKeyBlobFormat.EccPublicBlob)` (skipping the 8-byte `"ECS1" + 0x20000000` header). |
| **Signature Wire Format** | **IEEE P1363 64-byte `r \|\| s`** | Native output of `.NET ECDsaCng.SignData` and native input of `ECDsaCng.VerifyData`. Python `cryptography` emits ASN.1 DER by default, so backend converts `DER <-> P1363` explicitly. |
| **Timestamps** | UTC Unix epoch seconds (`int64`) | `DateTimeOffset.UtcNow.ToUnixTimeSeconds()` (or `(long)(DateTime.UtcNow - Epoch).TotalSeconds` on .NET 4.x). |
| **Challenge Message** | `CA-POP-V1\n{purpose}\n{nonce}\n{key_id}\n{device_thumbprint}\n{timestamp_utc}` | UTF-8 bytes (`Encoding.UTF8.GetBytes`), LF (`\n`) separators, lowercase hex `device_thumbprint`, uppercase `key_id`. |
| **ES256 Lease Token** | JWS Compact (`header.payload.sig`) | Base64url without `=`; canonical sorted JSON (`separators=(",",":")`); P1363 64-byte signature over ASCII `"{header_b64}.{payload_b64}"`. |

### Why Python DER Signatures Must Not Be Sent Directly to .NET
Python `cryptography`'s `ec.ECDSA(hashes.SHA256())` produces variable-length **ASN.1 DER** (`SEQUENCE { INTEGER r, INTEGER s }`, typically 70–72 bytes). `.NET Framework 4.8`'s `ECDsaCng.VerifyData` expects fixed **64-byte IEEE P1363 (`r || s`)** and will reject DER signatures. `app/core/crypto.py` performs explicit `der_to_p1363` / `p1363_to_der` conversion and enforces 64-byte P1363 at the boundary.

## 4. Key Management, Rotation & Private-Key Recovery
- **Key Identifiers (`kid`):** Every ES256 lease includes `"kid"` in the JWS header.
- **Zero-Downtime Rotation:** Rotating a signing key via `rotate_signing_key(...)` transitions the prior `active` key in `signing_keys` to `verify_only` and activates the new `kid`. Both keys are returned by `GET /v1/keys/public` (and embedded/refreshed on clients) so already-issued **48-hour** offline leases remain valid until expiry. Once `>= 48h` has passed, the old key is moved to `retired`.
- **Private Key Security & Backup:**
  - Private signing keys live **only** in the backend secret manager / HSM (`ES256_PRIVATE_KEY`) and are never stored in the database, Git, or the desktop `.exe`.
  - Maintain encrypted offline backup of `ES256_PRIVATE_KEY` (e.g., KMS/HSM escrow or hardware-encrypted vault) with dual-custody access so disaster recovery can restore signing without invalidating active 48-hour leases; if a private key is ever suspected compromised, immediately rotate and retire the compromised `kid`.
