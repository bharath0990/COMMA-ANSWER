using System;
using System.Drawing;
using System.Net.Http;
using System.Threading;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal sealed class TrayApp : ApplicationContext
    {
        private readonly HotkeyWindow hotkey;
        private readonly AnswerPopup popup;
        private readonly GeminiClient api;
        private readonly Func<string> loadKey;
        private readonly LicenseManager licenseManager;
        private readonly bool ownsLicenseManager;
        private readonly NotifyIcon tray;
        private readonly ContextMenuStrip menu;
        private readonly ToolStripMenuItem pause;
        private readonly ToolStripMenuItem plainComma;
        private readonly ToolStripMenuItem modifiedComma;
        private readonly ToolStripMenuItem delayedCapture;
        private readonly ToolStripMenuItem licenseStatusItem;
        private readonly ToolStripMenuItem apiKeyInfo;
        private readonly ToolStripMenuItem clearApiKey;
        private readonly System.Windows.Forms.Timer captureTimer;
        private readonly System.Windows.Forms.Timer licenseRefreshTimer;
        private readonly SynchronizationContext uiContext;

        private string apiKey;
        private bool useModifiers;
        private bool configuring;
        private bool paused;
        private bool closing;
        private string pauseResumeShortcut;
        private KeyDialog keyDialog;
        private ActivationDialog activationDialog;
        private FileInspectorDialog inspector;
        private CancellationTokenSource request;
        private CancellationTokenSource licenseRefreshCts;

        public string ActiveKey
        {
            get { return ShippedKey.Resolve(apiKey); }
        }

        public TrayApp()
            : this(new GeminiClient(new HttpClientHandler { AllowAutoRedirect = false }), KeyStore.Load, null, new LicenseManager(), true)
        {
        }

        public TrayApp(LicenseManager licenseManager)
            : this(new GeminiClient(new HttpClientHandler { AllowAutoRedirect = false }), KeyStore.Load, null, licenseManager, false)
        {
        }

        public TrayApp(GeminiClient api, Func<string> loadKey, HotkeyWindow hotkey, LicenseManager licenseManager, bool ownsLicenseManager)
        {
            popup = new AnswerPopup();
            menu = new ContextMenuStrip();
            captureTimer = new System.Windows.Forms.Timer { Interval = 3000 };
            licenseRefreshTimer = new System.Windows.Forms.Timer { Interval = LicenseConfig.RefreshIntervalMs };
            uiContext = SynchronizationContext.Current;
            this.api = api;
            this.loadKey = loadKey;
            this.hotkey = hotkey ?? new HotkeyWindow();
            this.licenseManager = licenseManager;
            this.ownsLicenseManager = ownsLicenseManager;

            pause = new ToolStripMenuItem("Pause answering", null, delegate { SetPaused(!paused); });
            plainComma = new ToolStripMenuItem("Use ,", null, delegate { ChangeShortcut(false); });
            modifiedComma = new ToolStripMenuItem("Use Ctrl+Alt+,", null, delegate { ChangeShortcut(true); });
            delayedCapture = new ToolStripMenuItem("Capture in 3 seconds", null, delegate
            {
                captureTimer.Stop();
                captureTimer.Start();
            });

            captureTimer.Tick += delegate
            {
                captureTimer.Stop();
                CaptureAndAnswer(this, EventArgs.Empty);
            };
            licenseRefreshTimer.Tick += delegate
            {
                RefreshLicenseInBackground("refresh");
            };
            this.licenseManager.StatusChanged += OnLicenseStatusChanged;

            menu.Items.Add(delayedCapture);
            menu.Items.Add(new ToolStripMenuItem("Inspect a file…", null, delegate { ShowInspector(); }));
            menu.Items.Add(new ToolStripSeparator());
            licenseStatusItem = new ToolStripMenuItem("License: checking…") { Enabled = false };
            menu.Items.Add(licenseStatusItem);
            menu.Items.Add(new ToolStripMenuItem("Activate / Manage license…", null, delegate { ConfigureLicense(); }));
            menu.Items.Add(new ToolStripMenuItem("Set Gemini API key…", null, delegate { ConfigureKey(); }));

            apiKeyInfo = new ToolStripMenuItem("API key") { Enabled = false };
            clearApiKey = new ToolStripMenuItem("Clear saved API key…", null, delegate { ClearApiKey(); });
            menu.Items.Add(apiKeyInfo);
            menu.Items.Add(clearApiKey);
            menu.Items.Add(new ToolStripMenuItem("Reset setup…", null, delegate { ResetSetup(); }));
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(pause);
            menu.Items.Add(plainComma);
            menu.Items.Add(modifiedComma);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(new ToolStripMenuItem("Exit", null, delegate { ExitThread(); }));

            tray = new NotifyIcon
            {
                Icon = LoadTrayIcon(),
                ContextMenuStrip = menu,
                Visible = true
            };

            this.hotkey.Pressed += CaptureAndAnswer;
            this.hotkey.PausePressed += delegate { SetPaused(true); };
            this.hotkey.ResumePressed += delegate { SetPaused(false); };
            popup.Dismissed += delegate
            {
                if (request != null)
                {
                    request.Cancel();
                }
            };
            popup.SettingsRequested += delegate
            {
                ConfigureKey();
            };

            Application.Idle += Initialize;
        }

        private void Initialize(object sender, EventArgs e)
        {
            Application.Idle -= Initialize;
            ApplyStoredKey();
            licenseManager.EvaluateLocalState();
            pauseResumeShortcut = hotkey.RegisterPauseOrResume(false);
            RegisterCaptureShortcut(true);
            licenseRefreshTimer.Start();

            if (licenseManager.CurrentStatus.IsAiAuthorized)
            {
                RefreshLicenseInBackground("verify");
            }
            else
            {
                tray.ShowBalloonTip(
                    4000,
                    "Comma Answer — License required",
                    "AI answering is locked until activated. PE File Inspector remains available.",
                    ToolTipIcon.Warning);
            }
        }

        private void ApplyStoredKey()
        {
            apiKey = null;
            try
            {
                string loaded = loadKey();
                if (!string.IsNullOrEmpty(loaded) && GeminiClient.IsKeyFormat(loaded))
                {
                    apiKey = loaded;
                }
            }
            catch (Exception ex)
            {
                if (!KeyStore.IsStorageError(ex))
                {
                    throw;
                }
            }
        }

        private void ClearApiKey()
        {
            if (closing)
            {
                return;
            }
            KeyStore.Clear();
            apiKey = null;
            UpdateTray();
        }

        private void ShowInspector()
        {
            if (inspector == null || inspector.IsDisposed)
            {
                inspector = new FileInspectorDialog();
            }
            if (!inspector.Visible)
            {
                inspector.Show();
            }
            inspector.Activate();
        }

        private void ConfigureKey()
        {
            if (configuring || closing)
            {
                return;
            }

            captureTimer.Stop();
            configuring = true;
            hotkey.Release();

            try
            {
                using (var dialog = new KeyDialog(KeyStore.Mask(ActiveKey)))
                {
                    keyDialog = dialog;
                    try
                    {
                        if (dialog.ShowDialog() == DialogResult.OK && !closing)
                        {
                            string newKey = dialog.ApiKey;
                            try
                            {
                                KeyStore.Save(newKey);
                            }
                            catch (Exception ex)
                            {
                                if (!KeyStore.IsStorageError(ex))
                                {
                                    throw;
                                }
                                MessageBox.Show("Windows could not save the API key. It will work for this session.", "Comma Answer");
                            }

                            apiKey = newKey;
                            UpdateTray();
                        }
                    }
                    finally
                    {
                        keyDialog = null;
                    }
                }
            }
            finally
            {
                configuring = false;
                if (!closing)
                {
                    RegisterCaptureShortcut(true);
                }
            }
        }

        private void OnLicenseStatusChanged(object sender, EventArgs e)
        {
            if (closing)
            {
                return;
            }
            if (uiContext != null && SynchronizationContext.Current != uiContext)
            {
                uiContext.Post(delegate
                {
                    if (!closing)
                    {
                        UpdateTray();
                    }
                }, null);
                return;
            }
            UpdateTray();
        }

        private async void RefreshLicenseInBackground(string purpose)
        {
            if (closing || licenseRefreshCts != null)
            {
                return;
            }
            var cts = new CancellationTokenSource();
            licenseRefreshCts = cts;
            try
            {
                await licenseManager.RefreshOnlineAsync(purpose, cts.Token);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception)
            {
            }
            finally
            {
                if (licenseRefreshCts == cts)
                {
                    licenseRefreshCts = null;
                }
                cts.Dispose();
                if (!closing)
                {
                    UpdateTray();
                }
            }
        }

        private void ConfigureLicense()
        {
            if (configuring || closing)
            {
                return;
            }

            captureTimer.Stop();
            configuring = true;
            hotkey.Release();

            try
            {
                using (var dialog = new ActivationDialog(licenseManager, licenseManager.CurrentStatus.StatusMessage))
                {
                    activationDialog = dialog;
                    try
                    {
                        DialogResult res = dialog.ShowDialog();
                        if (!closing && res == DialogResult.OK && string.IsNullOrEmpty(ActiveKey))
                        {
                            configuring = false;
                            ConfigureKey();
                            return;
                        }
                    }
                    finally
                    {
                        activationDialog = null;
                    }
                }
                UpdateTray();
            }
            finally
            {
                configuring = false;
                if (!closing)
                {
                    RegisterCaptureShortcut(true);
                }
            }
        }

        private void ResetSetup()
        {
            if (configuring || closing)
            {
                return;
            }

            captureTimer.Stop();
            configuring = true;
            hotkey.Release();

            try
            {
                FirstRunSetup.Reset(licenseManager);
                if (!FirstRunSetup.Run(licenseManager))
                {
                    ExitThread();
                    return;
                }
                ApplyStoredKey();
                UpdateTray();
            }
            finally
            {
                configuring = false;
                if (!closing)
                {
                    RegisterCaptureShortcut(true);
                }
            }
        }

        private void ChangeShortcut(bool useModifiers)
        {
            this.useModifiers = useModifiers;
            RegisterCaptureShortcut(true);
        }

        private void SetPaused(bool paused)
        {
            if (closing || this.paused == paused)
            {
                return;
            }

            this.paused = paused;
            pauseResumeShortcut = hotkey.RegisterPauseOrResume(this.paused);

            if (this.paused)
            {
                captureTimer.Stop();
                CancellationTokenSource currentRequest = request;
                request = null;
                if (currentRequest != null)
                {
                    currentRequest.Cancel();
                }
                if (popup.Visible)
                {
                    popup.Hide();
                }
                if (keyDialog != null && keyDialog.Visible)
                {
                    keyDialog.Close();
                }
            }

            RegisterCaptureShortcut(false);
        }

        private void RegisterCaptureShortcut(bool notifyOnFallback)
        {
            hotkey.Release();
            if (!paused && !configuring && !hotkey.TryRegister(useModifiers))
            {
                if (!useModifiers && hotkey.TryRegister(true))
                {
                    useModifiers = true;
                    if (notifyOnFallback)
                    {
                        tray.ShowBalloonTip(4000, "Comma Answer", "The comma shortcut is in use. Press Ctrl+Alt+, instead.", ToolTipIcon.Warning);
                    }
                }
                else if (notifyOnFallback)
                {
                    MessageBox.Show("Windows could not register that shortcut. Try the other shortcut from the tray menu.", "Comma Answer");
                }
            }
            UpdateTray();
        }

        private void UpdateTray()
        {
            LicenseStatusSnapshot lic = licenseManager.CurrentStatus;
            bool licensed = lic.IsAiAuthorized;
            string shortcutLabel = useModifiers ? "Ctrl+Alt+," : ",";

            if (!licensed)
            {
                tray.Text = "Comma Answer • License required (Inspector available)";
                licenseStatusItem.Text = "License: " + lic.StatusCode;
            }
            else
            {
                licenseStatusItem.Text = lic.IsOfflineGrace
                    ? "License: Offline grace (" + lic.MaskedKey + ")"
                    : "License: Active (" + lic.MaskedKey + ")";

                if (paused)
                {
                    tray.Text = "Comma Answer • Paused";
                }
                else if (hotkey.Registered)
                {
                    tray.Text = "Comma Answer • Capture with " + shortcutLabel;
                }
                else
                {
                    tray.Text = "Comma Answer • Capture from tray";
                }
            }

            string pauseLabel = paused ? "Resume answering" : "Pause answering";
            pause.Text = pauseResumeShortcut != null
                ? pauseLabel + " (" + pauseResumeShortcut + ")"
                : pauseLabel;

            apiKeyInfo.Text = "API key: " + KeyStore.Mask(ActiveKey);
            clearApiKey.Enabled = !string.IsNullOrEmpty(apiKey);
            delayedCapture.Enabled = !paused && licensed;
            plainComma.Checked = !useModifiers;
            modifiedComma.Checked = useModifiers;
        }

        private async void CaptureAndAnswer(object sender, EventArgs e)
        {
            if (paused || request != null || configuring || closing)
            {
                return;
            }

            captureTimer.Stop();

            if (!licenseManager.CanUseAiAnswering())
            {
                UpdateTray();
                IntPtr activeWindow = Native.GetForegroundWindow();
                Rectangle lockArea = Screen.FromHandle(activeWindow).WorkingArea;
                popup.Present(
                    lockArea,
                    "License required",
                    licenseManager.CurrentStatus.StatusMessage + " Choose 'Activate / Manage license…' from the tray menu.");
                return;
            }

            string activeKey = ActiveKey;
            if (string.IsNullOrWhiteSpace(activeKey))
            {
                ConfigureKey();
                return;
            }

            IntPtr foreground = Native.GetForegroundWindow();
            Rectangle area = Screen.FromHandle(foreground).WorkingArea;

            var cancellation = new CancellationTokenSource();
            request = cancellation;

            try
            {
                if (popup.Visible)
                {
                    popup.Hide();
                    Native.DwmFlush();
                }

                byte[] image = WindowCapture.Read(foreground);
                popup.Present(area, "Reading question…", "Scanning the active window.");

                string answer = await api.AnswerAsync(activeKey, image, cancellation.Token);
                if (!closing && !cancellation.IsCancellationRequested)
                {
                    popup.ShowAnswer(answer);
                }
            }
            catch (OperationCanceledException)
            {
                if (!closing && !cancellation.IsCancellationRequested)
                {
                    popup.Present(area, "Request timed out", "Press your shortcut to try again.");
                }
            }
            catch (Exception ex)
            {
                if (closing || cancellation.IsCancellationRequested)
                {
                    return;
                }

                if (ex is CaptureException)
                {
                    popup.Present(area, "Couldn't capture the window", ex.Message);
                    return;
                }

                string message = "Something went wrong. Press your shortcut to try again.";
                if (ex is AnswerException)
                {
                    message = ex.Message;
                }
                else if (ex is HttpRequestException)
                {
                    message = "Could not reach Gemini. Check your internet connection and try again.";
                }
                popup.Present(area, "Couldn't get an answer", message);
            }
            finally
            {
                if (request == cancellation)
                {
                    request = null;
                }
                cancellation.Dispose();
            }
        }

        protected override void ExitThreadCore()
        {
            if (!closing)
            {
                closing = true;
                captureTimer.Stop();
                licenseRefreshTimer.Stop();
                if (request != null)
                {
                    request.Cancel();
                }
                if (licenseRefreshCts != null)
                {
                    licenseRefreshCts.Cancel();
                }
                hotkey.Release();
                hotkey.ReleasePauseOrResume();
                tray.Visible = false;
                if (keyDialog != null && keyDialog.Visible)
                {
                    keyDialog.Close();
                }
                if (activationDialog != null && activationDialog.Visible)
                {
                    activationDialog.Close();
                }
                if (inspector != null && !inspector.IsDisposed)
                {
                    inspector.Close();
                }
                base.ExitThreadCore();
            }
        }

        private static Icon LoadTrayIcon()
        {
            try
            {
                Icon associated = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
                if (associated != null)
                {
                    return associated;
                }
            }
            catch (Exception)
            {
            }
            return SystemIcons.Information;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                Application.Idle -= Initialize;
                licenseManager.StatusChanged -= OnLicenseStatusChanged;
                tray.Dispose();
                captureTimer.Dispose();
                licenseRefreshTimer.Dispose();
                menu.Dispose();
                hotkey.Dispose();
                popup.Dispose();
                api.Dispose();
                if (ownsLicenseManager)
                {
                    licenseManager.Dispose();
                }
            }
            base.Dispose(disposing);
        }
    }
}
