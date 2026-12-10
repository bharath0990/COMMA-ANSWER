using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace CommaAnswer
{
    internal sealed class DeviceKeyStore
    {
        private const string CngKeyName = "CommaAnswer_DeviceKey_v1";
        private static readonly CngProvider PlatformCryptoProvider = new CngProvider("Microsoft Platform Crypto Provider");
        private static readonly byte[] SoftwareKeyEntropy = Encoding.UTF8.GetBytes("CommaAnswer-DeviceKey-Entropy-v1");
        private static readonly byte[] MetaEntropy = Encoding.UTF8.GetBytes("CommaAnswer-DeviceMeta-Entropy-v1");

        // ASN.1 SubjectPublicKeyInfo prefix for ECDSA P-256 uncompressed EC point (0x04 || X || Y)
        internal static readonly byte[] P256SpkiPrefix = new byte[]
        {
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04
        };

        private readonly string keyBlobPath;
        private readonly string metaPath;
        private readonly string keyName;
        private readonly bool allowTpm;

        public string StorageKind { get; private set; }
        public string PublicKeySpkiBase64 { get; private set; }
        public string ThumbprintHex { get; private set; }

        public DeviceKeyStore()
            : this(LicenseConfig.DeviceKeyBlobPath, LicenseConfig.DeviceMetaPath, CngKeyName, true)
        {
        }

        internal DeviceKeyStore(string keyBlobPath, string metaPath, string keyName, bool allowTpm)
        {
            this.keyBlobPath = keyBlobPath;
            this.metaPath = metaPath;
            this.keyName = keyName;
            this.allowTpm = allowTpm;
        }

        public void EnsureInitialized()
        {
            if (!string.IsNullOrEmpty(PublicKeySpkiBase64) && !string.IsNullOrEmpty(ThumbprintHex))
            {
                return;
            }

            using (CngKey key = OpenOrCreateDeviceKey())
            {
                byte[] eccBlob = key.Export(CngKeyBlobFormat.EccPublicBlob);
                byte[] spkiDer = EccPublicBlobToSpkiDer(eccBlob);
                PublicKeySpkiBase64 = Convert.ToBase64String(spkiDer);
                ThumbprintHex = ComputeSha256Hex(spkiDer);
            }
        }

        public string SignBase64(byte[] messageBytes)
        {
            EnsureInitialized();
            using (CngKey key = OpenOrCreateDeviceKey())
            using (var ecdsa = new ECDsaCng(key))
            {
                ecdsa.HashAlgorithm = CngAlgorithm.Sha256;
                byte[] p1363Sig = ecdsa.SignData(messageBytes);
                return Convert.ToBase64String(p1363Sig);
            }
        }

        public void Clear()
        {
            DeleteCngIfExists(PlatformCryptoProvider);
            DeleteCngIfExists(CngProvider.MicrosoftSoftwareKeyStorageProvider);
            TryDeleteFile(keyBlobPath);
            TryDeleteFile(metaPath);
            StorageKind = null;
            PublicKeySpkiBase64 = null;
            ThumbprintHex = null;
        }

        private CngKey OpenOrCreateDeviceKey()
        {
            string recordedKind = ReadMetaStorageKind();

            // 1. Prefer hardware TPM 2.0 CNG key when available
            if (allowTpm && (recordedKind == null || recordedKind == "tpm_ksp"))
            {
                CngKey tpmKey = TryOpenOrCreateCng(PlatformCryptoProvider, false);
                if (tpmKey != null)
                {
                    StorageKind = "tpm_ksp";
                    if (recordedKind != "tpm_ksp")
                    {
                        SaveMetaStorageKind("tpm_ksp");
                    }
                    return tpmKey;
                }
            }

            // 2. Fallback A: Software CNG KSP (user DPAPI-protected, non-exportable)
            if (recordedKind == null || recordedKind == "dpapi_cng")
            {
                if (!File.Exists(keyBlobPath))
                {
                    CngKey softKey = TryOpenOrCreateCng(CngProvider.MicrosoftSoftwareKeyStorageProvider, false);
                    if (softKey != null)
                    {
                        StorageKind = "dpapi_cng";
                        if (recordedKind != "dpapi_cng")
                        {
                            SaveMetaStorageKind("dpapi_cng");
                        }
                        return softKey;
                    }
                }
            }

            // 3. Fallback B: DPAPI-encrypted EccPrivateBlob in %LocalAppData%
            StorageKind = "dpapi_cng";
            SaveMetaStorageKind("dpapi_cng");
            return OpenOrCreateDpapiBlobKey();
        }

        private CngKey TryOpenOrCreateCng(CngProvider provider, bool allowExport)
        {
            try
            {
                if (CngKey.Exists(keyName, provider))
                {
                    return CngKey.Open(keyName, provider);
                }

                var parameters = new CngKeyCreationParameters
                {
                    Provider = provider,
                    KeyUsage = CngKeyUsages.Signing,
                    ExportPolicy = allowExport ? CngExportPolicies.AllowPlaintextExport : CngExportPolicies.None
                };
                return CngKey.Create(CngAlgorithm.ECDsaP256, keyName, parameters);
            }
            catch (CryptographicException)
            {
                return null;
            }
            catch (PlatformNotSupportedException)
            {
                return null;
            }
        }

        private CngKey OpenOrCreateDpapiBlobKey()
        {
            if (File.Exists(keyBlobPath))
            {
                byte[] encrypted = File.ReadAllBytes(keyBlobPath);
                byte[] plain = ProtectedData.Unprotect(encrypted, SoftwareKeyEntropy, DataProtectionScope.CurrentUser);
                try
                {
                    return CngKey.Import(plain, CngKeyBlobFormat.EccPrivateBlob);
                }
                finally
                {
                    Array.Clear(plain, 0, plain.Length);
                }
            }

            var parameters = new CngKeyCreationParameters
            {
                Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
                KeyUsage = CngKeyUsages.Signing,
                ExportPolicy = CngExportPolicies.AllowPlaintextExport
            };
            CngKey created = CngKey.Create(CngAlgorithm.ECDsaP256, null, parameters);
            byte[] exported = created.Export(CngKeyBlobFormat.EccPrivateBlob);
            try
            {
                byte[] encrypted = ProtectedData.Protect(exported, SoftwareKeyEntropy, DataProtectionScope.CurrentUser);
                WriteAtomic(keyBlobPath, encrypted);
            }
            finally
            {
                Array.Clear(exported, 0, exported.Length);
            }
            return created;
        }

        private void DeleteCngIfExists(CngProvider provider)
        {
            try
            {
                if (CngKey.Exists(keyName, provider))
                {
                    using (CngKey key = CngKey.Open(keyName, provider))
                    {
                        key.Delete();
                    }
                }
            }
            catch (CryptographicException)
            {
            }
            catch (PlatformNotSupportedException)
            {
            }
        }

        private string ReadMetaStorageKind()
        {
            try
            {
                if (!File.Exists(metaPath))
                {
                    return null;
                }
                byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(metaPath), MetaEntropy, DataProtectionScope.CurrentUser);
                try
                {
                    return Encoding.UTF8.GetString(plain).Trim();
                }
                finally
                {
                    Array.Clear(plain, 0, plain.Length);
                }
            }
            catch (Exception)
            {
                return null;
            }
        }

        private void SaveMetaStorageKind(string kind)
        {
            try
            {
                byte[] plain = Encoding.UTF8.GetBytes(kind);
                byte[] encrypted = ProtectedData.Protect(plain, MetaEntropy, DataProtectionScope.CurrentUser);
                WriteAtomic(metaPath, encrypted);
            }
            catch (Exception)
            {
            }
        }

        internal static byte[] EccPublicBlobToSpkiDer(byte[] eccBlob)
        {
            // BCRYPT_ECCPUBLIC_BLOB for P-256: "ECS1" (4) + 32 (4 LE) + X (32) + Y (32) = 72 bytes
            if (eccBlob == null || eccBlob.Length != 72
                || eccBlob[0] != 0x45 || eccBlob[1] != 0x43 || eccBlob[2] != 0x53 || eccBlob[3] != 0x31
                || eccBlob[4] != 32 || eccBlob[5] != 0 || eccBlob[6] != 0 || eccBlob[7] != 0)
            {
                throw new CryptographicException("Invalid CNG ECDSA P-256 public key blob.");
            }

            byte[] spki = new byte[P256SpkiPrefix.Length + 64];
            Buffer.BlockCopy(P256SpkiPrefix, 0, spki, 0, P256SpkiPrefix.Length);
            Buffer.BlockCopy(eccBlob, 8, spki, P256SpkiPrefix.Length, 64);
            return spki;
        }

        internal static byte[] SpkiDerToEccPublicBlob(byte[] spkiDer)
        {
            if (spkiDer == null || spkiDer.Length != P256SpkiPrefix.Length + 64)
            {
                throw new CryptographicException("Invalid ECDSA P-256 SubjectPublicKeyInfo DER length.");
            }
            for (int i = 0; i < P256SpkiPrefix.Length; i++)
            {
                if (spkiDer[i] != P256SpkiPrefix[i])
                {
                    throw new CryptographicException("Unsupported SubjectPublicKeyInfo key format; expected ECDSA P-256.");
                }
            }

            byte[] eccBlob = new byte[72];
            eccBlob[0] = 0x45; // E
            eccBlob[1] = 0x43; // C
            eccBlob[2] = 0x53; // S
            eccBlob[3] = 0x31; // 1
            eccBlob[4] = 32;
            Buffer.BlockCopy(spkiDer, P256SpkiPrefix.Length, eccBlob, 8, 64);
            return eccBlob;
        }

        internal static string ComputeSha256Hex(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                return BitConverter.ToString(hash).Replace("-", string.Empty).ToLowerInvariant();
            }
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
