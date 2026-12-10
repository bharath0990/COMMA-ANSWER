using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace CommaAnswer
{
    internal static class SetupStore
    {
        private const string Magic = "CA-SETUP-1";
        private static readonly string StatePath = Path.Combine(SetupConfig.DataFolder, "setup.dat");

        private static readonly Func<byte[], byte[]> Protect = delegate(byte[] data)
        {
            return ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);
        };

        private static readonly Func<byte[], byte[]> Unprotect = delegate(byte[] data)
        {
            return ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);
        };

        private static readonly byte[] DefaultSalt = new byte[]
        {
            67, 111, 109, 109, 97, 45, 65, 110, 115, 119, 101, 114, 45, 49, 0, 1
        };

        public static bool IsSetupCompleted()
        {
            Dictionary<string, string> values = Read();
            string completed;
            if (values != null && values.TryGetValue("completed", out completed))
            {
                return completed == "1";
            }
            return false;
        }

        public static void SavePassword(string password)
        {
            byte[] salt = new byte[16];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(salt);
            }

            var values = new Dictionary<string, string>(StringComparer.Ordinal);
            values["completed"] = "1";
            values["passwordSalt"] = Convert.ToBase64String(salt);
            values["passwordHash"] = Convert.ToBase64String(Hash(password, salt));
            Write(values);
        }

        public static bool VerifyPassword(string password)
        {
            if (password == null)
            {
                return false;
            }

            Dictionary<string, string> values = Read();
            string hashB64;
            string saltB64;
            if (values == null || !values.TryGetValue("passwordHash", out hashB64) || !values.TryGetValue("passwordSalt", out saltB64))
            {
                return false;
            }

            byte[] salt;
            byte[] expectedHash;
            try
            {
                salt = Convert.FromBase64String(saltB64);
                expectedHash = Convert.FromBase64String(hashB64);
            }
            catch (FormatException)
            {
                return false;
            }

            return FixedTimeEquals(Hash(password, salt), expectedHash);
        }

        public static void Clear()
        {
            try
            {
                if (File.Exists(StatePath))
                {
                    File.Delete(StatePath);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        private static byte[] Hash(string value, byte[] salt)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] utf8 = Encoding.UTF8.GetBytes(value ?? string.Empty);
                byte[] combined = new byte[salt.Length + utf8.Length];
                try
                {
                    Buffer.BlockCopy(salt, 0, combined, 0, salt.Length);
                    Buffer.BlockCopy(utf8, 0, combined, salt.Length, utf8.Length);
                    return sha.ComputeHash(combined);
                }
                finally
                {
                    Array.Clear(utf8, 0, utf8.Length);
                    Array.Clear(combined, 0, combined.Length);
                }
            }
        }

        private static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length)
            {
                return false;
            }

            int diff = 0;
            for (int i = 0; i < a.Length; i++)
            {
                diff |= a[i] ^ b[i];
            }
            return diff == 0;
        }

        private static Dictionary<string, string> Read()
        {
            try
            {
                if (!File.Exists(StatePath))
                {
                    return null;
                }

                byte[] encrypted = File.ReadAllBytes(StatePath);
                byte[] plain = Unprotect(encrypted);
                try
                {
                    return Parse(Encoding.UTF8.GetString(plain));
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
            catch (CryptographicException)
            {
                return null;
            }
        }

        private static void Write(Dictionary<string, string> values)
        {
            var sb = new StringBuilder();
            sb.Append(Magic).Append('\n');
            foreach (KeyValuePair<string, string> kv in values)
            {
                sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\n');
            }

            byte[] plain = Encoding.UTF8.GetBytes(sb.ToString());
            try
            {
                byte[] encrypted = Protect(plain);
                Directory.CreateDirectory(Path.GetDirectoryName(StatePath));
                string pending = StatePath + ".pending";
                File.WriteAllBytes(pending, encrypted);
                if (File.Exists(StatePath))
                {
                    File.Replace(pending, StatePath, null);
                }
                else
                {
                    File.Move(pending, StatePath);
                }
            }
            finally
            {
                Array.Clear(plain, 0, plain.Length);
            }
        }

        private static Dictionary<string, string> Parse(string text)
        {
            string[] lines = text.Split('\n');
            if (lines.Length == 0 || lines[0].Trim() != Magic)
            {
                return null;
            }

            var values = new Dictionary<string, string>(StringComparer.Ordinal);
            for (int i = 1; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (line.Length == 0)
                {
                    continue;
                }

                int idx = line.IndexOf('=');
                if (idx > 0)
                {
                    values[line.Substring(0, idx)] = line.Substring(idx + 1);
                }
            }
            return values;
        }
    }
}
