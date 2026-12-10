using System;
using System.Net;
using System.Threading;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;

            bool createdNew;
            using (var mutex = new Mutex(true, @"Local\CommaAnswer.Tray", out createdNew))
            {
                if (!createdNew)
                {
                    using (var dialog = new AlreadyRunningDialog(mutex))
                    {
                        dialog.ShowDialog();
                    }
                    return;
                }

                try
                {
                    using (var licenseManager = new LicenseManager())
                    {
                        if (!FirstRunSetup.Run(licenseManager))
                        {
                            return;
                        }

                        using (var app = new TrayApp(licenseManager))
                        {
                            Application.Run(app);
                        }
                    }
                }
                finally
                {
                    mutex.ReleaseMutex();
                }
            }
        }
    }
}
