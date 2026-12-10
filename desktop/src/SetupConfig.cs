using System;
using System.IO;

namespace CommaAnswer
{
    internal static class SetupConfig
    {
        public const int MaxPasswordAttempts = 3;

        public static string DataFolder
        {
            get
            {
                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "Comma Answer");
            }
        }
    }
}
