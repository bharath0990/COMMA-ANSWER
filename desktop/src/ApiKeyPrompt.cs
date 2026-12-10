using System;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal static class ApiKeyPrompt
    {
        public static bool CaptureAndStore()
        {
            using (var dialog = new KeyDialog())
            {
                if (dialog.ShowDialog() != DialogResult.OK)
                {
                    return false;
                }

                try
                {
                    KeyStore.Save(dialog.ApiKey);
                }
                catch (Exception ex)
                {
                    if (!KeyStore.IsStorageError(ex))
                    {
                        throw;
                    }
                    MessageBox.Show("Windows could not save the API key. It will work for this session.", "Comma Answer");
                }

                return true;
            }
        }
    }
}
