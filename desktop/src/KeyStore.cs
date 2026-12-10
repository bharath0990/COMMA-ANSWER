using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace CommaAnswer
{
    internal static class KeyStore
    {
        private static readonly string KeyPath = Path.Combine(SetupConfig.DataFolder, "gemini.dpapi");

        public static string Load()
        {
            try
            {
                byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(KeyPath), null, DataProtectionScope.CurrentUser);
                try
                {
                    return Encoding.UTF8.GetString(plain);
                }
                finally
                {
                    Array.Clear(plain, 0, plain.Length);
                }
            }
            catch (FileNotFoundException)
            {
                return null;
            }
            catch (DirectoryNotFoundException)
            {
                return null;
            }
        }

        public static void Save(string apiKey)
        {
            byte[] plain = Encoding.UTF8.GetBytes(apiKey);
            try
            {
                byte[] encrypted = ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser);
                Directory.CreateDirectory(Path.GetDirectoryName(KeyPath));
                string pending = KeyPath + ".pending";
                File.WriteAllBytes(pending, encrypted);
                if (File.Exists(KeyPath))
                {
                    File.Replace(pending, KeyPath, null);
                }
                else
                {
                    File.Move(pending, KeyPath);
                }
            }
            finally
            {
                Array.Clear(plain, 0, plain.Length);
            }
        }

        public static string Mask(string apiKey)
        {
            if (string.IsNullOrEmpty(apiKey))
            {
                return "not set";
            }

            string trimmed = apiKey.Trim();
            if (trimmed.Length <= 12)
            {
                return new string('\u2022', trimmed.Length);
            }

            return trimmed.Substring(0, 6) + "…" + trimmed.Substring(trimmed.Length - 4);
        }

        public static void Clear()
        {
            try
            {
                if (File.Exists(KeyPath))
                {
                    File.Delete(KeyPath);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        public static bool IsStorageError(Exception ex)
        {
            return ex is IOException
                || ex is UnauthorizedAccessException
                || ex is CryptographicException;
        }
    }
}
