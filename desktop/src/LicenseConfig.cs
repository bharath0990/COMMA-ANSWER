using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace CommaAnswer
{
    internal static class LicenseConfig
    {
        public const string DefaultBaseUrl = "https://licensing.commaanswer.example";
        public const string ProductIdentifier = "comma-answer-desktop";
        public const string ExpectedIssuer = "comma-answer-licensing";
        public const string ExpectedTokenType = "ca_lease+jwt";
        public const string ExpectedKeyManifestTokenType = "ca_keyset+jwt";
        public const int OfflineGraceHours = 48;
        public const int RefreshIntervalMs = 21600000; // 6 hours
        public const int AllowedClockSkewSeconds = 120;

        // Default pinned ES256 public key (SPKI PEM). Replace with production public key at release time.
        // Private signing keys must NEVER be placed in the desktop application.
        public const string DefaultKeyId = "ca-lease-v1";
        public const string DefaultPublicKeyPem =
            "-----BEGIN PUBLIC KEY-----\n" +
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" +
            "-----END PUBLIC KEY-----";

        private static readonly Regex ActivationKeyRegex = new Regex(
            @"\ACA-[0-9A-HJKMNP-TV-Z]{8}-[0-9A-HJKMNP-TV-Z]{8}-[0-9A-HJKMNP-TV-Z]{8}-[0-9A-HJKMNP-TV-Z]{8}-[0-9A-HJKMNP-TV-Z]{8}\z",
            RegexOptions.CultureInvariant);

        public static string LeasePath
        {
            get { return Path.Combine(SetupConfig.DataFolder, "license.dat"); }
        }

        public static string ClockWatermarkPath
        {
            get { return Path.Combine(SetupConfig.DataFolder, "license.clock.dat"); }
        }

        public static string DeviceKeyBlobPath
        {
            get { return Path.Combine(SetupConfig.DataFolder, "device.key.dat"); }
        }

        public static string DeviceMetaPath
        {
            get { return Path.Combine(SetupConfig.DataFolder, "device.meta.dat"); }
        }

        public static string PublicKeysCachePath
        {
            get { return Path.Combine(SetupConfig.DataFolder, "license.keys.dat"); }
        }

        public static string ResolveBaseUrl()
        {
#if RELEASE_CONFIG_OVERRIDE
            if (ReleaseConfigOverride.AllowEnvOverride)
#endif
            {
                string overrideUrl = Environment.GetEnvironmentVariable("COMMA_ANSWER_LICENSE_URL");
                if (!string.IsNullOrWhiteSpace(overrideUrl))
                {
                    string trimmed = overrideUrl.Trim().TrimEnd('/');
                    Uri parsed;
                    if (Uri.TryCreate(trimmed, UriKind.Absolute, out parsed))
                    {
                        bool isHttps = string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
                        bool isLocalHttp = string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                            && (parsed.IsLoopback || string.Equals(parsed.Host, "localhost", StringComparison.OrdinalIgnoreCase));
                        if (isHttps || isLocalHttp)
                        {
                            return trimmed;
                        }
                    }
                }
            }
#if RELEASE_CONFIG_OVERRIDE
            return ReleaseConfigOverride.BaseUrl;
#else
            return DefaultBaseUrl;
#endif
        }

        public static bool IsActivationKeyFormat(string rawKey)
        {
            if (string.IsNullOrWhiteSpace(rawKey))
            {
                return false;
            }
            return ActivationKeyRegex.IsMatch(rawKey.Trim().ToUpperInvariant());
        }

        public static string ExtractKeyId(string rawKey)
        {
            if (!IsActivationKeyFormat(rawKey))
            {
                return null;
            }
            string normalized = rawKey.Trim().ToUpperInvariant();
            return normalized.Substring(3, 8);
        }

        public static string MaskActivationKey(string keyId)
        {
            if (string.IsNullOrWhiteSpace(keyId))
            {
                return "not activated";
            }
            return "CA-" + keyId.Trim().ToUpperInvariant() + "-****-****-****-****";
        }

        public static Dictionary<string, string> GetDefaultPinnedPublicKeys()
        {
            var dict = new Dictionary<string, string>(StringComparer.Ordinal);
#if RELEASE_CONFIG_OVERRIDE
            if (ReleaseConfigOverride.AllowEnvOverride)
#endif
            {
                string envKeyId = Environment.GetEnvironmentVariable("COMMA_ANSWER_SIGNING_KID");
                string envPubPem = Environment.GetEnvironmentVariable("COMMA_ANSWER_SIGNING_PUBLIC_KEY_PEM");
                if (!string.IsNullOrWhiteSpace(envKeyId) && !string.IsNullOrWhiteSpace(envPubPem))
                {
                    dict[envKeyId.Trim()] = envPubPem.Replace("\\n", "\n").Trim();
                    return dict;
                }
            }
#if RELEASE_CONFIG_OVERRIDE
            dict[ReleaseConfigOverride.KeyId] = ReleaseConfigOverride.PublicKeyPem;
#else
            dict[DefaultKeyId] = DefaultPublicKeyPem;
#endif
            return dict;
        }

        public static long UtcNowUnixSeconds()
        {
            DateTime epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            return (long)(DateTime.UtcNow - epoch).TotalSeconds;
        }
    }
}
