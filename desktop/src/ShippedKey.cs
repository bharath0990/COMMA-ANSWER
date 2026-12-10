namespace CommaAnswer
{
    internal static class ShippedKey
    {
        public static string Value
        {
            get { return string.Empty; }
        }

        public static string Resolve(string storedKey)
        {
            if (!string.IsNullOrWhiteSpace(storedKey))
            {
                return storedKey;
            }
            return string.Empty;
        }

        public static bool ShouldAskForKey(bool firstRun, bool hasSavedKey)
        {
            return !hasSavedKey;
        }
    }
}
