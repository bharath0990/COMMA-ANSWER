using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace CommaAnswer
{
    internal enum LicenseCallOutcome
    {
        Success = 0,
        AuthorizationDenied = 1,
        InvalidRequest = 2,
        DeviceConflict = 3,
        TransientUnavailable = 4
    }

    internal sealed class LicenseServerResponse
    {
        public LicenseCallOutcome Outcome;
        public string ErrorCode;
        public string ErrorMessage;
        public string LicenseId;
        public string DeviceId;
        public string KeyId;
        public string LeaseToken;
        public string KeyManifestToken;
        public int RefreshIntervalSeconds;
    }

    internal sealed class LicenseStatusSnapshot
    {
        public bool IsAiAuthorized;
        public bool IsOfflineGrace;
        public string StatusCode;
        public string StatusMessage;
        public string MaskedKey;
        public long ExpiresAtUtc;
        public string StorageKind;
    }

    internal sealed class LicenseClient : IDisposable
    {
        private readonly HttpClient client;
        private readonly string baseUrl;

        public LicenseClient()
            : this(new HttpClientHandler { AllowAutoRedirect = false }, LicenseConfig.ResolveBaseUrl())
        {
        }

        internal LicenseClient(HttpMessageHandler handler, string baseUrl)
        {
            this.baseUrl = (baseUrl ?? LicenseConfig.DefaultBaseUrl).TrimEnd('/');
            client = new HttpClient(handler);
            client.Timeout = TimeSpan.FromSeconds(15);
        }

        public static byte[] BuildCanonicalPopMessage(
            string purpose,
            string nonce,
            string keyId,
            string deviceThumbprintHex,
            long timestampUtc)
        {
            string canonical =
                "CA-POP-V1\n" +
                purpose + "\n" +
                nonce.Trim() + "\n" +
                keyId.Trim().ToUpperInvariant() + "\n" +
                deviceThumbprintHex.Trim().ToLowerInvariant() + "\n" +
                timestampUtc.ToString();
            return Encoding.UTF8.GetBytes(canonical);
        }

        public async Task<LicenseServerResponse> ActivateAsync(
            string activationKey,
            DeviceKeyStore keyStore,
            CancellationToken cancellation)
        {
            if (!LicenseConfig.IsActivationKeyFormat(activationKey))
            {
                return Error(LicenseCallOutcome.InvalidRequest, "INVALID_FORMAT", "Enter a valid activation key (CA-XXXXXXXX-...).");
            }

            string normalizedKey = activationKey.Trim().ToUpperInvariant();
            string keyId = LicenseConfig.ExtractKeyId(normalizedKey);

            try
            {
                keyStore.EnsureInitialized();
            }
            catch (Exception)
            {
                return Error(LicenseCallOutcome.InvalidRequest, "DEVICE_KEY_ERROR", "Windows could not initialize a cryptographic device key.");
            }

            string nonce;
            LicenseServerResponse challengeErr = await RequestChallengeAsync("activate", keyId, null, cancellation);
            if (challengeErr.Outcome != LicenseCallOutcome.Success)
            {
                return challengeErr;
            }
            nonce = challengeErr.LeaseToken; // Temporarily carries nonce

            long ts = LicenseConfig.UtcNowUnixSeconds();
            byte[] popMessage = BuildCanonicalPopMessage("activate", nonce, keyId, keyStore.ThumbprintHex, ts);
            string sigB64 = keyStore.SignBase64(popMessage);
            string deviceDigest = DeviceKeyStore.ComputeSha256Hex(Encoding.UTF8.GetBytes("ca-dev:" + keyStore.ThumbprintHex));

            var serializer = new JavaScriptSerializer();
            string payload = serializer.Serialize(new
            {
                activation_key = normalizedKey,
                nonce = nonce,
                timestamp_utc = ts,
                device_public_key_spki = keyStore.PublicKeySpkiBase64,
                key_storage_kind = keyStore.StorageKind,
                device_fingerprint_hash = deviceDigest,
                machine_label = string.Empty,
                signature = sigB64
            });

            return await PostJsonForLeaseAsync("/v1/licenses/activate", payload, cancellation);
        }

        public async Task<LicenseServerResponse> VerifyOrRefreshAsync(
            string purpose,
            StoredLicenseState state,
            DeviceKeyStore keyStore,
            CancellationToken cancellation)
        {
            if (state == null)
            {
                return Error(LicenseCallOutcome.AuthorizationDenied, "NOT_ACTIVATED", "No active license found.");
            }

            try
            {
                keyStore.EnsureInitialized();
            }
            catch (Exception)
            {
                return Error(LicenseCallOutcome.AuthorizationDenied, "DEVICE_KEY_ERROR", "Device key is unavailable.");
            }

            LicenseServerResponse challengeResp = await RequestChallengeAsync(purpose, state.KeyId, state.LicenseId, cancellation);
            if (challengeResp.Outcome != LicenseCallOutcome.Success)
            {
                return challengeResp;
            }
            string nonce = challengeResp.LeaseToken;

            long ts = LicenseConfig.UtcNowUnixSeconds();
            byte[] popMessage = BuildCanonicalPopMessage(purpose, nonce, state.KeyId, keyStore.ThumbprintHex, ts);
            string sigB64 = keyStore.SignBase64(popMessage);

            var serializer = new JavaScriptSerializer();
            string payload = serializer.Serialize(new
            {
                license_id = state.LicenseId,
                device_id = state.DeviceId,
                nonce = nonce,
                timestamp_utc = ts,
                device_public_key_spki = keyStore.PublicKeySpkiBase64,
                signature = sigB64
            });

            string path = purpose == "refresh" ? "/v1/licenses/refresh" : "/v1/licenses/verify";
            return await PostJsonForLeaseAsync(path, payload, cancellation);
        }

        private async Task<LicenseServerResponse> RequestChallengeAsync(
            string purpose,
            string keyId,
            string licenseId,
            CancellationToken cancellation)
        {
            var serializer = new JavaScriptSerializer();
            object bodyObj = string.IsNullOrEmpty(licenseId)
                ? (object)new { purpose = purpose, key_id = keyId }
                : (object)new { purpose = purpose, key_id = keyId, license_id = licenseId };
            string payload = serializer.Serialize(bodyObj);

            try
            {
                using (var req = new HttpRequestMessage(HttpMethod.Post, baseUrl + "/v1/auth/challenge"))
                {
                    req.Content = new StringContent(payload, Encoding.UTF8, "application/json");
                    using (HttpResponseMessage resp = await client.SendAsync(req, cancellation).ConfigureAwait(false))
                    {
                        string text = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                        if (!resp.IsSuccessStatusCode)
                        {
                            return ParseErrorResponse((int)resp.StatusCode, serializer, text);
                        }
                        var root = serializer.DeserializeObject(text) as IDictionary<string, object>;
                        string nonce = ReadString(root, "nonce");
                        if (string.IsNullOrEmpty(nonce))
                        {
                            return Error(LicenseCallOutcome.TransientUnavailable, "INVALID_SERVER_RESPONSE", "Licensing server returned an invalid challenge.");
                        }
                        return new LicenseServerResponse
                        {
                            Outcome = LicenseCallOutcome.Success,
                            LeaseToken = nonce
                        };
                    }
                }
            }
            catch (HttpRequestException)
            {
                return Error(LicenseCallOutcome.TransientUnavailable, "BACKEND_UNAVAILABLE", "Could not reach the licensing server.");
            }
            catch (TaskCanceledException)
            {
                return Error(LicenseCallOutcome.TransientUnavailable, "BACKEND_TIMEOUT", "Licensing server request timed out.");
            }
        }

        private async Task<LicenseServerResponse> PostJsonForLeaseAsync(
            string relativePath,
            string jsonPayload,
            CancellationToken cancellation)
        {
            var serializer = new JavaScriptSerializer();
            try
            {
                using (var req = new HttpRequestMessage(HttpMethod.Post, baseUrl + relativePath))
                {
                    req.Content = new StringContent(jsonPayload, Encoding.UTF8, "application/json");
                    using (HttpResponseMessage resp = await client.SendAsync(req, cancellation).ConfigureAwait(false))
                    {
                        string text = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                        if (!resp.IsSuccessStatusCode)
                        {
                            return ParseErrorResponse((int)resp.StatusCode, serializer, text);
                        }

                        var root = serializer.DeserializeObject(text) as IDictionary<string, object>;
                        string leaseToken = ReadString(root, "lease_token");
                        string keyManifestToken = ReadString(root, "key_manifest_token");
                        string licenseId = ReadString(root, "license_id");
                        string deviceId = ReadString(root, "device_id");
                        string keyId = ReadString(root, "key_id");
                        int refreshSec = LicenseConfig.RefreshIntervalMs / 1000;
                        object refreshObj;
                        if (root != null && root.TryGetValue("refresh_interval_seconds", out refreshObj) && refreshObj != null)
                        {
                            refreshSec = Convert.ToInt32(refreshObj);
                        }

                        if (string.IsNullOrEmpty(leaseToken) || string.IsNullOrEmpty(licenseId) || string.IsNullOrEmpty(deviceId))
                        {
                            return Error(LicenseCallOutcome.TransientUnavailable, "INVALID_SERVER_RESPONSE", "Licensing server returned an incomplete lease.");
                        }

                        return new LicenseServerResponse
                        {
                            Outcome = LicenseCallOutcome.Success,
                            LicenseId = licenseId,
                            DeviceId = deviceId,
                            KeyId = keyId,
                            LeaseToken = leaseToken,
                            KeyManifestToken = keyManifestToken,
                            RefreshIntervalSeconds = refreshSec
                        };
                    }
                }
            }
            catch (HttpRequestException)
            {
                return Error(LicenseCallOutcome.TransientUnavailable, "BACKEND_UNAVAILABLE", "Could not reach the licensing server.");
            }
            catch (TaskCanceledException)
            {
                return Error(LicenseCallOutcome.TransientUnavailable, "BACKEND_TIMEOUT", "Licensing server request timed out.");
            }
        }

        public async Task<string> FetchKeyManifestAsync(CancellationToken cancellation)
        {
            var serializer = new JavaScriptSerializer();
            try
            {
                using (var req = new HttpRequestMessage(HttpMethod.Get, baseUrl + "/v1/keys/public"))
                using (HttpResponseMessage resp = await client.SendAsync(req, cancellation).ConfigureAwait(false))
                {
                    if (!resp.IsSuccessStatusCode)
                    {
                        return null;
                    }
                    string text = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                    var root = serializer.DeserializeObject(text) as IDictionary<string, object>;
                    return ReadString(root, "key_manifest_token");
                }
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static LicenseServerResponse ParseErrorResponse(
            int statusCode,
            JavaScriptSerializer serializer,
            string body)
        {
            string code = "HTTP_" + statusCode.ToString();
            string message = "Licensing verification failed (HTTP " + statusCode.ToString() + ").";
            try
            {
                var root = serializer.DeserializeObject(body) as IDictionary<string, object>;
                if (root != null)
                {
                    object detailObj;
                    if (root.TryGetValue("detail", out detailObj))
                    {
                        var detail = detailObj as IDictionary<string, object>;
                        if (detail != null)
                        {
                            string parsedCode = ReadString(detail, "code");
                            string parsedMsg = ReadString(detail, "message");
                            if (!string.IsNullOrEmpty(parsedCode)) code = parsedCode;
                            if (!string.IsNullOrEmpty(parsedMsg)) message = parsedMsg;
                        }
                        else if (detailObj is string)
                        {
                            message = (string)detailObj;
                        }
                    }
                }
            }
            catch (Exception)
            {
            }

            if (statusCode >= 500 || statusCode == 429)
            {
                return Error(LicenseCallOutcome.TransientUnavailable, code, message);
            }
            if (statusCode == 409)
            {
                return Error(LicenseCallOutcome.DeviceConflict, code, message);
            }
            if (statusCode == 403 || code == "LICENSE_REVOKED" || code == "LICENSE_SUSPENDED"
                || code == "LICENSE_EXPIRED" || code == "DEVICE_REVOKED" || code == "ADMIN_RESET_REQUIRED"
                || code == "WRONG_DEVICE" || code == "LICENSE_VERIFICATION_FAILED")
            {
                return Error(LicenseCallOutcome.AuthorizationDenied, code, message);
            }
            return Error(LicenseCallOutcome.InvalidRequest, code, message);
        }

        private static string ReadString(IDictionary<string, object> dict, string key)
        {
            object val;
            if (dict != null && dict.TryGetValue(key, out val))
            {
                return val as string;
            }
            return null;
        }

        private static LicenseServerResponse Error(LicenseCallOutcome outcome, string code, string message)
        {
            return new LicenseServerResponse
            {
                Outcome = outcome,
                ErrorCode = code,
                ErrorMessage = message
            };
        }

        public void Dispose()
        {
            client.Dispose();
        }
    }

    internal sealed class LicenseManager : IDisposable
    {
        private readonly LicenseClient client;
        private readonly LicenseStore store;
        private readonly DeviceKeyStore keyStore;
        private readonly IDictionary<string, string> pinnedPublicKeys;
        private readonly object syncLock = new object();

        public event EventHandler StatusChanged;

        public LicenseStatusSnapshot CurrentStatus { get; private set; }

        public LicenseManager()
            : this(new LicenseClient(), new LicenseStore(), new DeviceKeyStore(), LicenseConfig.GetDefaultPinnedPublicKeys())
        {
        }

        internal LicenseManager(
            LicenseClient client,
            LicenseStore store,
            DeviceKeyStore keyStore,
            IDictionary<string, string> pinnedPublicKeys)
        {
            this.client = client;
            this.store = store;
            this.keyStore = keyStore;
            this.pinnedPublicKeys = pinnedPublicKeys;
            CurrentStatus = new LicenseStatusSnapshot
            {
                IsAiAuthorized = false,
                StatusCode = "NOT_ACTIVATED",
                StatusMessage = "Activation required to enable AI screenshot answering."
            };
        }

        public LicenseStatusSnapshot EvaluateLocalState()
        {
            lock (syncLock)
            {
                try
                {
                    keyStore.EnsureInitialized();
                }
                catch (Exception)
                {
                    CurrentStatus = LockedSnapshot("DEVICE_KEY_ERROR", "Windows could not access the device cryptographic key.", null, 0);
                    return CurrentStatus;
                }

                StoredLicenseState stored;
                try
                {
                    stored = store.Load();
                }
                catch (Exception ex)
                {
                    if (ex is CryptographicException || ex is InvalidDataException || ex is IOException || ex is UnauthorizedAccessException)
                    {
                        store.ClearLease();
                        CurrentStatus = LockedSnapshot("LEASE_CORRUPTED", "Local license data is corrupted. Please reactivate.", null, 0);
                        return CurrentStatus;
                    }
                    throw;
                }

                if (stored == null)
                {
                    CurrentStatus = LockedSnapshot("NOT_ACTIVATED", "Enter your activation key to enable AI screenshot answering.", null, 0);
                    return CurrentStatus;
                }

                long nowUtc = LicenseConfig.UtcNowUnixSeconds();
                IDictionary<string, string> trustedKeys = BuildTrustedKeyMap();
                LicenseValidationResult verified = LicenseVerifier.VerifyLease(
                    stored.LeaseToken,
                    trustedKeys,
                    keyStore.ThumbprintHex,
                    LicenseConfig.ProductIdentifier,
                    nowUtc,
                    LicenseConfig.AllowedClockSkewSeconds);

                if (!verified.IsValid)
                {
                    CurrentStatus = LockedSnapshot(verified.FailureCode, verified.Message, stored.KeyId, 0);
                    return CurrentStatus;
                }

                bool clockOk;
                try
                {
                    clockOk = store.CheckAndAdvanceClock(nowUtc, verified.IssuedAtUtc, LicenseConfig.AllowedClockSkewSeconds);
                }
                catch (Exception)
                {
                    CurrentStatus = LockedSnapshot("LEASE_CORRUPTED", "Local license clock state is corrupted. Please reactivate.", stored.KeyId, 0);
                    return CurrentStatus;
                }

                if (!clockOk)
                {
                    CurrentStatus = LockedSnapshot("CLOCK_ROLLBACK", "Windows system clock rollback detected. Restore accurate time and verify online.", stored.KeyId, 0);
                    return CurrentStatus;
                }

                if (!string.Equals(verified.LicenseId, stored.LicenseId, StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(verified.DeviceId, stored.DeviceId, StringComparison.OrdinalIgnoreCase))
                {
                    store.ClearLease();
                    CurrentStatus = LockedSnapshot("LEASE_CORRUPTED", "Cached license metadata mismatch. Please reactivate.", stored.KeyId, 0);
                    return CurrentStatus;
                }

                CurrentStatus = new LicenseStatusSnapshot
                {
                    IsAiAuthorized = true,
                    IsOfflineGrace = false,
                    StatusCode = "ACTIVE",
                    StatusMessage = "Licensed (" + LicenseConfig.MaskActivationKey(stored.KeyId) + ")",
                    MaskedKey = LicenseConfig.MaskActivationKey(stored.KeyId),
                    ExpiresAtUtc = verified.ExpiresAtUtc,
                    StorageKind = keyStore.StorageKind
                };
                return CurrentStatus;
            }
        }

        public bool CanUseAiAnswering()
        {
            LicenseStatusSnapshot snap = EvaluateLocalState();
            return snap.IsAiAuthorized;
        }

        public async Task<LicenseStatusSnapshot> ActivateAsync(string activationKey, CancellationToken cancellation)
        {
            LicenseServerResponse resp = await client.ActivateAsync(activationKey, keyStore, cancellation).ConfigureAwait(false);
            if (resp.Outcome != LicenseCallOutcome.Success)
            {
                return UpdateLockedStatus(resp.ErrorCode, resp.ErrorMessage, LicenseConfig.ExtractKeyId(activationKey));
            }

            return AcceptServerLease(resp);
        }

        public async Task<LicenseStatusSnapshot> RefreshOnlineAsync(string purpose, CancellationToken cancellation)
        {
            StoredLicenseState stored;
            lock (syncLock)
            {
                try
                {
                    stored = store.Load();
                }
                catch (Exception)
                {
                    return EvaluateLocalState();
                }
            }

            if (stored == null)
            {
                return EvaluateLocalState();
            }

            LicenseServerResponse resp = await client.VerifyOrRefreshAsync(purpose, stored, keyStore, cancellation).ConfigureAwait(false);
            if (resp.Outcome == LicenseCallOutcome.Success)
            {
                return AcceptServerLease(resp);
            }

            if (resp.Outcome == LicenseCallOutcome.AuthorizationDenied
                || resp.Outcome == LicenseCallOutcome.DeviceConflict
                || resp.Outcome == LicenseCallOutcome.InvalidRequest)
            {
                lock (syncLock)
                {
                    store.ClearLease();
                }
                return UpdateLockedStatus(resp.ErrorCode, resp.ErrorMessage, stored.KeyId);
            }

            // Transient network/server failure: preserve offline grace only if cached lease is still valid
            LicenseStatusSnapshot local = EvaluateLocalState();
            if (local.IsAiAuthorized)
            {
                lock (syncLock)
                {
                    CurrentStatus.IsOfflineGrace = true;
                    CurrentStatus.StatusMessage = "Offline grace active (" + local.MaskedKey + ")";
                }
                NotifyChanged();
                return CurrentStatus;
            }
            return local;
        }

        internal bool ApplyAuthenticatedKeyManifest(string manifestToken)
        {
            if (string.IsNullOrWhiteSpace(manifestToken))
            {
                return false;
            }

            lock (syncLock)
            {
                IDictionary<string, string> trusted = BuildTrustedKeyMap();
                KeyCacheState cache = store.LoadKeyCacheState();
                long minSeq = cache != null ? cache.Sequence : 0;
                long nowUtc = LicenseConfig.UtcNowUnixSeconds();

                KeyManifestVerificationResult res = LicenseVerifier.VerifyKeyManifest(
                    manifestToken,
                    trusted,
                    LicenseConfig.ProductIdentifier,
                    nowUtc,
                    LicenseConfig.AllowedClockSkewSeconds,
                    minSeq);

                if (!res.IsValid)
                {
                    return false;
                }

                var updatedDynamic = new Dictionary<string, string>(StringComparer.Ordinal);
                if (cache != null && cache.Keys != null)
                {
                    foreach (KeyValuePair<string, string> kv in cache.Keys)
                    {
                        updatedDynamic[kv.Key] = kv.Value;
                    }
                }
                foreach (KeyValuePair<string, string> kv in res.AcceptedKeys)
                {
                    updatedDynamic[kv.Key] = kv.Value;
                }
                if (res.RetiredKids != null)
                {
                    foreach (string retiredKid in res.RetiredKids)
                    {
                        updatedDynamic.Remove(retiredKid);
                    }
                }

                store.SaveKeyCacheState(res.Sequence, updatedDynamic);
                return true;
            }
        }

        internal IDictionary<string, string> BuildTrustedKeyMap()
        {
            var merged = new Dictionary<string, string>(StringComparer.Ordinal);
            KeyCacheState cached = null;
            try
            {
                cached = store.LoadKeyCacheState();
            }
            catch (Exception)
            {
                cached = null;
            }
            if (cached != null && cached.Keys != null)
            {
                foreach (KeyValuePair<string, string> kv in cached.Keys)
                {
                    merged[kv.Key] = kv.Value;
                }
            }
            if (pinnedPublicKeys != null)
            {
                // Maintain original pinned trust anchors immutably
                foreach (KeyValuePair<string, string> kv in pinnedPublicKeys)
                {
                    merged[kv.Key] = kv.Value;
                }
            }
            return merged;
        }

        public async Task<bool> SyncTrustedKeysAsync(CancellationToken cancellation)
        {
            string manifest = await client.FetchKeyManifestAsync(cancellation).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(manifest))
            {
                return false;
            }
            return ApplyAuthenticatedKeyManifest(manifest);
        }

        private LicenseStatusSnapshot AcceptServerLease(LicenseServerResponse resp)
        {
            long nowUtc = LicenseConfig.UtcNowUnixSeconds();
            if (!string.IsNullOrWhiteSpace(resp.KeyManifestToken))
            {
                ApplyAuthenticatedKeyManifest(resp.KeyManifestToken);
            }
            IDictionary<string, string> trustedKeys = BuildTrustedKeyMap();
            LicenseValidationResult verified = LicenseVerifier.VerifyLease(
                resp.LeaseToken,
                trustedKeys,
                keyStore.ThumbprintHex,
                LicenseConfig.ProductIdentifier,
                nowUtc,
                LicenseConfig.AllowedClockSkewSeconds);

            if (!verified.IsValid)
            {
                return UpdateLockedStatus(verified.FailureCode, verified.Message, resp.KeyId);
            }

            lock (syncLock)
            {
                if (!store.CheckAndAdvanceClock(nowUtc, verified.IssuedAtUtc, LicenseConfig.AllowedClockSkewSeconds))
                {
                    return UpdateLockedStatus("CLOCK_ROLLBACK", "Windows system clock appears out of sync with the server lease.", resp.KeyId);
                }

                store.Save(new StoredLicenseState
                {
                    LicenseId = resp.LicenseId,
                    DeviceId = resp.DeviceId,
                    KeyId = resp.KeyId,
                    LeaseToken = resp.LeaseToken,
                    LastServerSyncUtc = nowUtc
                });
            }

            return EvaluateLocalState();
        }

        public void ResetLocalState()
        {
            lock (syncLock)
            {
                store.ClearAll();
                keyStore.Clear();
                CurrentStatus = LockedSnapshot("NOT_ACTIVATED", "License cleared locally. Activation required.", null, 0);
            }
            NotifyChanged();
        }

        private LicenseStatusSnapshot UpdateLockedStatus(string code, string message, string keyId)
        {
            lock (syncLock)
            {
                CurrentStatus = LockedSnapshot(code, message, keyId, 0);
            }
            NotifyChanged();
            return CurrentStatus;
        }

        private LicenseStatusSnapshot LockedSnapshot(string code, string message, string keyId, long exp)
        {
            return new LicenseStatusSnapshot
            {
                IsAiAuthorized = false,
                IsOfflineGrace = false,
                StatusCode = code,
                StatusMessage = message,
                MaskedKey = LicenseConfig.MaskActivationKey(keyId),
                ExpiresAtUtc = exp,
                StorageKind = keyStore.StorageKind
            };
        }

        private void NotifyChanged()
        {
            EventHandler handler = StatusChanged;
            if (handler != null)
            {
                handler(this, EventArgs.Empty);
            }
        }

        public void Dispose()
        {
            client.Dispose();
        }
    }
}
