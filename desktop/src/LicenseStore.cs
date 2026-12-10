using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace CommaAnswer
{
    internal sealed class KeyCacheState
    {
        public long Sequence;
        public Dictionary<string, string> Keys;
    }

    internal sealed class StoredLicenseState
    {
        public string LicenseId;
        public string DeviceId;
        public string KeyId;
        public string LeaseToken;
        public long LastServerSyncUtc;
    }

    internal sealed class LicenseStore
    {
        private static readonly byte[] LeaseEntropy = Encoding.UTF8.GetBytes("CommaAnswer-LicenseLease-Entropy-v1");
        private static readonly byte[] ClockEntropy = Encoding.UTF8.GetBytes("CommaAnswer-ClockWatermark-Entropy-v1");
        private static readonly byte[] KeysEntropy = Encoding.UTF8.GetBytes("CommaAnswer-PublicKeys-Entropy-v1");

        private readonly string leasePath;
        private readonly string watermarkPath;
        private readonly string keysPath;

        public LicenseStore()
            : this(LicenseConfig.LeasePath, LicenseConfig.ClockWatermarkPath, LicenseConfig.PublicKeysCachePath)
        {
        }

        internal LicenseStore(string leasePath, string watermarkPath, string keysPath)
        {
            this.leasePath = leasePath;
            this.watermarkPath = watermarkPath;
            this.keysPath = keysPath;
        }

        public bool Exists()
        {
            return File.Exists(leasePath);
        }

        public StoredLicenseState Load()
        {
            if (!File.Exists(leasePath))
            {
                return null;
            }

            byte[] encrypted = File.ReadAllBytes(leasePath);
            byte[] plain = ProtectedData.Unprotect(encrypted, LeaseEntropy, DataProtectionScope.CurrentUser);
            try
            {
                string jsonText = Encoding.UTF8.GetString(plain);
                var serializer = new JavaScriptSerializer();
                var dict = serializer.DeserializeObject(jsonText) as IDictionary<string, object>;
                if (dict == null)
                {
                    throw new InvalidDataException("Corrupted license store payload.");
                }

                var state = new StoredLicenseState();
                state.LicenseId = GetString(dict, "license_id");
                state.DeviceId = GetString(dict, "device_id");
                state.KeyId = GetString(dict, "key_id");
                state.LeaseToken = GetString(dict, "lease_token");
                state.LastServerSyncUtc = GetLong(dict, "last_server_sync_utc");

                if (string.IsNullOrEmpty(state.LicenseId)
                    || string.IsNullOrEmpty(state.DeviceId)
                    || string.IsNullOrEmpty(state.KeyId)
                    || string.IsNullOrEmpty(state.LeaseToken))
                {
                    throw new InvalidDataException("Incomplete license store fields.");
                }
                return state;
            }
            finally
            {
                Array.Clear(plain, 0, plain.Length);
            }
        }

        public void Save(StoredLicenseState state)
        {
            var serializer = new JavaScriptSerializer();
            string jsonText = serializer.Serialize(new
            {
                license_id = state.LicenseId,
                device_id = state.DeviceId,
                key_id = state.KeyId,
                lease_token = state.LeaseToken,
                last_server_sync_utc = state.LastServerSyncUtc
            });

            byte[] plain = Encoding.UTF8.GetBytes(jsonText);
            try
            {
                byte[] encrypted = ProtectedData.Protect(plain, LeaseEntropy, DataProtectionScope.CurrentUser);
                WriteAtomic(leasePath, encrypted);
            }
            finally
            {
                Array.Clear(plain, 0, plain.Length);
            }
        }

        public Dictionary<string, string> LoadCachedPublicKeys()
        {
            KeyCacheState cache = LoadKeyCacheState();
            return cache != null ? cache.Keys : null;
        }

        public void SaveCachedPublicKeys(IDictionary<string, string> keys)
        {
            KeyCacheState existing = LoadKeyCacheState();
            long seq = existing != null ? existing.Sequence : 0;
            SaveKeyCacheState(seq, keys);
        }

        public KeyCacheState LoadKeyCacheState()
        {
            if (!File.Exists(keysPath))
            {
                return null;
            }
            byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(keysPath), KeysEntropy, DataProtectionScope.CurrentUser);
            try
            {
                var serializer = new JavaScriptSerializer();
                var root = serializer.DeserializeObject(Encoding.UTF8.GetString(plain)) as IDictionary<string, object>;
                if (root == null)
                {
                    return null;
                }
                long seq = 0;
                IDictionary<string, object> rawKeys = root;
                object seqObj;
                object nestedKeysObj;
                if (root.TryGetValue("seq", out seqObj) && root.TryGetValue("keys", out nestedKeysObj))
                {
                    if (seqObj != null)
                    {
                        seq = Convert.ToInt64(seqObj);
                    }
                    rawKeys = nestedKeysObj as IDictionary<string, object>;
                }
                if (rawKeys == null)
                {
                    return null;
                }

                var result = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (KeyValuePair<string, object> kv in rawKeys)
                {
                    string val = kv.Value as string;
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        result[kv.Key] = val;
                    }
                }
                return new KeyCacheState { Sequence = seq, Keys = result };
            }
            finally
            {
                Array.Clear(plain, 0, plain.Length);
            }
        }

        public void SaveKeyCacheState(long sequence, IDictionary<string, string> keys)
        {
            if (keys == null)
            {
                return;
            }
            var serializer = new JavaScriptSerializer();
            byte[] plain = Encoding.UTF8.GetBytes(serializer.Serialize(new
            {
                seq = sequence,
                keys = keys
            }));
            try
            {
                byte[] encrypted = ProtectedData.Protect(plain, KeysEntropy, DataProtectionScope.CurrentUser);
                WriteAtomic(keysPath, encrypted);
            }
            finally
            {
                Array.Clear(plain, 0, plain.Length);
            }
        }

        public bool CheckAndAdvanceClock(long nowUtcSeconds, long leaseIssuedAtUtc, int allowedSkewSeconds)
        {
            long maxObserved = 0;
            bool hadWatermark = File.Exists(watermarkPath);
            if (hadWatermark)
            {
                byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(watermarkPath), ClockEntropy, DataProtectionScope.CurrentUser);
                try
                {
                    string text = Encoding.UTF8.GetString(plain).Trim();
                    long parsed;
                    if (!long.TryParse(text, out parsed))
                    {
                        return false;
                    }
                    maxObserved = parsed;
                }
                finally
                {
                    Array.Clear(plain, 0, plain.Length);
                }
            }
            else if (leaseIssuedAtUtc > 0)
            {
                maxObserved = leaseIssuedAtUtc;
            }

            if (nowUtcSeconds + allowedSkewSeconds < maxObserved)
            {
                return false;
            }

            long updated = Math.Max(maxObserved, nowUtcSeconds);
            byte[] outPlain = Encoding.UTF8.GetBytes(updated.ToString());
            byte[] outEnc = ProtectedData.Protect(outPlain, ClockEntropy, DataProtectionScope.CurrentUser);
            WriteAtomic(watermarkPath, outEnc);
            return true;
        }

        public void ClearLease()
        {
            TryDeleteFile(leasePath);
        }

        public void ClearAll()
        {
            TryDeleteFile(leasePath);
            TryDeleteFile(keysPath);
            TryDeleteFile(watermarkPath);
        }

        private static string GetString(IDictionary<string, object> dict, string key)
        {
            object val;
            if (dict.TryGetValue(key, out val))
            {
                return val as string;
            }
            return null;
        }

        private static long GetLong(IDictionary<string, object> dict, string key)
        {
            object val;
            if (!dict.TryGetValue(key, out val) || val == null)
            {
                return 0;
            }
            return Convert.ToInt64(val);
        }

        private static void WriteAtomic(string path, byte[] data)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            string pending = path + ".pending";
            File.WriteAllBytes(pending, data);
            if (File.Exists(path))
            {
                File.Replace(pending, path, null);
            }
            else
            {
                File.Move(pending, path);
            }
        }

        private static void TryDeleteFile(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
