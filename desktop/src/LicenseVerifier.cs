using System;
using System.Collections;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace CommaAnswer
{
    internal sealed class LicenseValidationResult
    {
        public bool IsValid;
        public string FailureCode;
        public string Message;
        public string LicenseId;
        public string DeviceId;
        public long IssuedAtUtc;
        public long ExpiresAtUtc;
        public int RevocationVersion;
        public List<string> Permissions;
    }

    internal sealed class KeyManifestVerificationResult
    {
        public bool IsValid;
        public string FailureCode;
        public string SignerKid;
        public long Sequence;
        public Dictionary<string, string> AcceptedKeys;
        public List<string> RetiredKids;
    }

    internal static class LicenseVerifier
    {
        public static LicenseValidationResult VerifyLease(
            string token,
            IDictionary<string, string> publicKeysByKid,
            string expectedDeviceThumbprint,
            string expectedProduct,
            long nowUtcSeconds,
            int clockSkewSeconds)
        {
            if (string.IsNullOrWhiteSpace(token))
            {
                return Fail("LEASE_MISSING", "No license lease is present.");
            }
            if (publicKeysByKid == null || publicKeysByKid.Count == 0)
            {
                return Fail("PUBLIC_KEY_MISSING", "No license verification public key is available.");
            }

            string[] parts = token.Trim().Split('.');
            if (parts.Length != 3)
            {
                return Fail("LEASE_MALFORMED", "The cached license lease is corrupted.");
            }

            string headerB64 = parts[0];
            string payloadB64 = parts[1];
            string sigB64 = parts[2];

            IDictionary<string, object> header;
            IDictionary<string, object> payload;
            byte[] signatureBytes;
            try
            {
                var serializer = new JavaScriptSerializer();
                header = serializer.DeserializeObject(Encoding.UTF8.GetString(Base64UrlDecode(headerB64))) as IDictionary<string, object>;
                payload = serializer.DeserializeObject(Encoding.UTF8.GetString(Base64UrlDecode(payloadB64))) as IDictionary<string, object>;
                signatureBytes = Base64UrlDecode(sigB64);
            }
            catch (Exception)
            {
                return Fail("LEASE_CORRUPTED", "The cached license lease could not be decoded.");
            }

            if (header == null || payload == null)
            {
                return Fail("LEASE_CORRUPTED", "The cached license lease structure is invalid.");
            }

            string alg = ReadString(header, "alg");
            string typ = ReadString(header, "typ");
            string kid = ReadString(header, "kid");
            if (!string.Equals(alg, "ES256", StringComparison.Ordinal)
                || !string.Equals(typ, LicenseConfig.ExpectedTokenType, StringComparison.Ordinal))
            {
                return Fail("INVALID_SIGNATURE", "Unsupported license signature algorithm or token type.");
            }

            string pubPem;
            if (string.IsNullOrEmpty(kid) || !publicKeysByKid.TryGetValue(kid, out pubPem))
            {
                return Fail("UNKNOWN_KEY_ID", "The license signing key is unrecognized or retired.");
            }

            if (signatureBytes == null || signatureBytes.Length != 64)
            {
                return Fail("INVALID_SIGNATURE", "Invalid ES256 signature length.");
            }

            byte[] signingInput = Encoding.ASCII.GetBytes(headerB64 + "." + payloadB64);
            if (!VerifyEs256Signature(pubPem, signingInput, signatureBytes))
            {
                return Fail("INVALID_SIGNATURE", "License signature verification failed.");
            }

            string issuer = ReadString(payload, "iss");
            string licenseId = ReadString(payload, "license_id");
            string deviceId = ReadString(payload, "device_id");
            string ktp = ReadString(payload, "ktp");
            string product = ReadString(payload, "product");
            long iat;
            long exp;
            int revVersion;

            if (!string.Equals(issuer, LicenseConfig.ExpectedIssuer, StringComparison.Ordinal)
                || string.IsNullOrEmpty(licenseId)
                || string.IsNullOrEmpty(deviceId)
                || string.IsNullOrEmpty(ktp)
                || !TryReadLong(payload, "iat", out iat)
                || !TryReadLong(payload, "exp", out exp)
                || !TryReadInt(payload, "revocation_version", out revVersion)
                || revVersion < 1)
            {
                return Fail("LEASE_CORRUPTED", "License lease is missing required security claims.");
            }

            if (!string.Equals(product, expectedProduct, StringComparison.Ordinal))
            {
                return Fail("PRODUCT_MISMATCH", "This license is not valid for Comma Answer Desktop.");
            }

            if (!string.Equals(ktp, expectedDeviceThumbprint, StringComparison.OrdinalIgnoreCase))
            {
                return Fail("DEVICE_MISMATCH", "This license lease belongs to a different device.");
            }

            if (iat > nowUtcSeconds + clockSkewSeconds)
            {
                return Fail("CLOCK_ROLLBACK", "Windows system clock appears to be behind the license issue time.");
            }

            if (exp + clockSkewSeconds <= nowUtcSeconds)
            {
                return Fail("LEASE_EXPIRED", "Your offline license grace period has expired. Connect to the internet to verify.");
            }

            var perms = new List<string>();
            object permsObj;
            if (payload.TryGetValue("permissions", out permsObj))
            {
                var list = permsObj as IEnumerable;
                if (list != null)
                {
                    foreach (object item in list)
                    {
                        string p = item as string;
                        if (!string.IsNullOrEmpty(p))
                        {
                            perms.Add(p);
                        }
                    }
                }
            }

            return new LicenseValidationResult
            {
                IsValid = true,
                LicenseId = licenseId,
                DeviceId = deviceId,
                IssuedAtUtc = iat,
                ExpiresAtUtc = exp,
                RevocationVersion = revVersion,
                Permissions = perms
            };
        }

        public static KeyManifestVerificationResult VerifyKeyManifest(
            string manifestToken,
            IDictionary<string, string> trustedKeysByKid,
            string expectedProduct,
            long nowUtcSeconds,
            int clockSkewSeconds,
            long minSequence)
        {
            if (string.IsNullOrWhiteSpace(manifestToken))
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_MISSING" };
            }
            if (trustedKeysByKid == null || trustedKeysByKid.Count == 0)
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "NO_TRUSTED_ANCHOR" };
            }

            string[] parts = manifestToken.Trim().Split('.');
            if (parts.Length != 3)
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_MALFORMED" };
            }

            IDictionary<string, object> header;
            IDictionary<string, object> payload;
            byte[] signatureBytes;
            try
            {
                var serializer = new JavaScriptSerializer();
                header = serializer.DeserializeObject(Encoding.UTF8.GetString(Base64UrlDecode(parts[0]))) as IDictionary<string, object>;
                payload = serializer.DeserializeObject(Encoding.UTF8.GetString(Base64UrlDecode(parts[1]))) as IDictionary<string, object>;
                signatureBytes = Base64UrlDecode(parts[2]);
            }
            catch (Exception)
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_CORRUPTED" };
            }

            if (header == null || payload == null || signatureBytes == null || signatureBytes.Length != 64)
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_CORRUPTED" };
            }

            string alg = ReadString(header, "alg");
            string typ = ReadString(header, "typ");
            string signerKid = ReadString(header, "kid");
            if (!string.Equals(alg, "ES256", StringComparison.Ordinal)
                || !string.Equals(typ, LicenseConfig.ExpectedKeyManifestTokenType, StringComparison.Ordinal))
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "UNSUPPORTED_MANIFEST_TYPE" };
            }

            string signerPem;
            if (string.IsNullOrEmpty(signerKid) || !trustedKeysByKid.TryGetValue(signerKid, out signerPem))
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "UNTRUSTED_MANIFEST_SIGNER" };
            }

            byte[] signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            if (!VerifyEs256Signature(signerPem, signingInput, signatureBytes))
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "INVALID_MANIFEST_SIGNATURE" };
            }

            string issuer = ReadString(payload, "iss");
            string product = ReadString(payload, "product");
            long iat;
            long exp;
            long seq;
            if (!string.Equals(issuer, LicenseConfig.ExpectedIssuer, StringComparison.Ordinal)
                || !string.Equals(product, expectedProduct, StringComparison.Ordinal)
                || !TryReadLong(payload, "iat", out iat)
                || !TryReadLong(payload, "exp", out exp)
                || !TryReadLong(payload, "seq", out seq))
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_CLAIMS_INVALID" };
            }

            if (iat > nowUtcSeconds + clockSkewSeconds || exp + clockSkewSeconds <= nowUtcSeconds || seq <= minSequence)
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_STALE_OR_REPLAYED" };
            }

            object rawKeysObj;
            var rawKeys = payload.TryGetValue("keys", out rawKeysObj) ? rawKeysObj as IEnumerable : null;
            if (rawKeys == null)
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_EMPTY_KEYS" };
            }

            var accepted = new Dictionary<string, string>(StringComparer.Ordinal);
            var retired = new List<string>();
            foreach (object itemObj in rawKeys)
            {
                var entry = itemObj as IDictionary<string, object>;
                if (entry == null)
                {
                    return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_ENTRY_INVALID" };
                }
                string kId = ReadString(entry, "kid");
                string kStatus = ReadString(entry, "status");
                string kPem = ReadString(entry, "public_key_pem");
                if (string.IsNullOrWhiteSpace(kId) || string.IsNullOrWhiteSpace(kStatus) || string.IsNullOrWhiteSpace(kPem))
                {
                    return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_ENTRY_INVALID" };
                }
                if (!IsValidP256PublicKeyPem(kPem))
                {
                    return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_PUBLIC_KEY_INVALID" };
                }
                if (kStatus == "active" || kStatus == "verify_only")
                {
                    accepted[kId.Trim()] = kPem.Replace("\\n", "\n").Trim();
                }
                else if (kStatus == "retired")
                {
                    retired.Add(kId.Trim());
                }
            }

            if (accepted.Count == 0)
            {
                return new KeyManifestVerificationResult { IsValid = false, FailureCode = "MANIFEST_NO_ACTIVE_KEYS" };
            }

            return new KeyManifestVerificationResult
            {
                IsValid = true,
                SignerKid = signerKid,
                Sequence = seq,
                AcceptedKeys = accepted,
                RetiredKids = retired
            };
        }

        internal static bool IsValidP256PublicKeyPem(string publicKeyPem)
        {
            try
            {
                byte[] spkiDer = DecodePemToDer(publicKeyPem);
                byte[] eccBlob = DeviceKeyStore.SpkiDerToEccPublicBlob(spkiDer);
                using (CngKey key = CngKey.Import(eccBlob, CngKeyBlobFormat.EccPublicBlob))
                {
                    return key.KeySize == 256;
                }
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static bool VerifyEs256Signature(string publicKeyPem, byte[] signingInput, byte[] p1363Sig)
        {
            try
            {
                byte[] spkiDer = DecodePemToDer(publicKeyPem);
                byte[] eccBlob = DeviceKeyStore.SpkiDerToEccPublicBlob(spkiDer);
                using (CngKey key = CngKey.Import(eccBlob, CngKeyBlobFormat.EccPublicBlob))
                using (var ecdsa = new ECDsaCng(key))
                {
                    ecdsa.HashAlgorithm = CngAlgorithm.Sha256;
                    return ecdsa.VerifyData(signingInput, p1363Sig);
                }
            }
            catch (Exception)
            {
                return false;
            }
        }

        internal static byte[] DecodePemToDer(string pemText)
        {
            string normalized = pemText.Replace("\r", string.Empty).Trim();
            const string beginMarker = "-----BEGIN PUBLIC KEY-----";
            const string endMarker = "-----END PUBLIC KEY-----";
            int start = normalized.IndexOf(beginMarker, StringComparison.Ordinal);
            int end = normalized.IndexOf(endMarker, StringComparison.Ordinal);
            if (start < 0 || end <= start)
            {
                throw new CryptographicException("Invalid PEM public key format.");
            }
            string body = normalized.Substring(start + beginMarker.Length, end - (start + beginMarker.Length));
            body = body.Replace("\n", string.Empty).Replace(" ", string.Empty).Trim();
            return Convert.FromBase64String(body);
        }

        internal static byte[] Base64UrlDecode(string input)
        {
            string s = input.Trim().Replace('-', '+').Replace('_', '/');
            int mod = s.Length % 4;
            if (mod == 2) s += "==";
            else if (mod == 3) s += "=";
            else if (mod == 1) throw new FormatException("Invalid base64url length.");
            return Convert.FromBase64String(s);
        }

        private static string ReadString(IDictionary<string, object> dict, string key)
        {
            object v;
            return dict.TryGetValue(key, out v) ? v as string : null;
        }

        private static bool TryReadLong(IDictionary<string, object> dict, string key, out long result)
        {
            object v;
            if (dict.TryGetValue(key, out v) && v != null)
            {
                result = Convert.ToInt64(v);
                return true;
            }
            result = 0;
            return false;
        }

        private static bool TryReadInt(IDictionary<string, object> dict, string key, out int result)
        {
            object v;
            if (dict.TryGetValue(key, out v) && v != null)
            {
                result = Convert.ToInt32(v);
                return true;
            }
            result = 0;
            return false;
        }

        private static LicenseValidationResult Fail(string code, string message)
        {
            return new LicenseValidationResult
            {
                IsValid = false,
                FailureCode = code,
                Message = message
            };
        }
    }
}
