using System;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal static class FirstRunSetup
    {
        public static bool Run(LicenseManager licenseManager)
        {
            LicenseStatusSnapshot status = licenseManager.EvaluateLocalState();
            if (!status.IsAiAuthorized)
            {
                string banner = status.StatusCode == "NOT_ACTIVATED"
                    ? string.Empty
                    : status.StatusMessage;

                using (var dialog = new ActivationDialog(licenseManager, banner))
                {
                    DialogResult result = dialog.ShowDialog();
                    if (result == DialogResult.Cancel)
                    {
                        return false;
                    }
                    // DialogResult.OK -> activated; DialogResult.Ignore -> Inspector-only locked mode
                    status = licenseManager.CurrentStatus;
                }
            }

            if (status.IsAiAuthorized && ShippedKey.ShouldAskForKey(true, !string.IsNullOrEmpty(LoadSavedKey())))
            {
                ApiKeyPrompt.CaptureAndStore();
            }
            return true;
        }

        public static void Reset(LicenseManager licenseManager)
        {
            SetupStore.Clear();
            KeyStore.Clear();
            if (licenseManager != null)
            {
                licenseManager.ResetLocalState();
            }
        }

        private static string LoadSavedKey()
        {
            try
            {
                return KeyStore.Load();
            }
            catch (Exception ex)
            {
                if (!KeyStore.IsStorageError(ex))
                {
                    throw;
                }
                return null;
            }
        }
    }
}
