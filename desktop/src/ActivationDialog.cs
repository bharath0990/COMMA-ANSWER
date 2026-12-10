using System;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal sealed class ActivationDialog : Form
    {
        private readonly LicenseManager licenseManager;
        private readonly TextBox keyInput;
        private readonly Label statusLabel;
        private readonly Button activateButton;
        private readonly Button inspectorOnlyButton;
        private readonly Button exitButton;
        private CancellationTokenSource activeRequest;

        public ActivationDialog(LicenseManager licenseManager, string initialStatusMessage)
        {
            if (licenseManager == null)
            {
                throw new ArgumentNullException("licenseManager");
            }
            this.licenseManager = licenseManager;

            Text = "Comma Answer — License activation";
            Font = UiFont.Body(10f);
            AutoScaleMode = AutoScaleMode.Font;
            AutoScaleDimensions = new SizeF(96f, 96f);
            ClientSize = new Size(460, 265);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterScreen;
            MaximizeBox = false;
            MinimizeBox = false;
            TopMost = true;

            var intro = new Label();
            intro.Text = "Enter your unique Comma Answer activation key to enable AI screenshot answering on this computer. Local PE file inspection remains available without a license.";
            intro.Location = new Point(16, 14);
            intro.Size = new Size(428, 56);

            var label = new Label();
            label.Text = "Activation key (CA-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX)";
            label.Location = new Point(16, 78);
            label.AutoSize = true;

            keyInput = new TextBox();
            keyInput.Location = new Point(16, 102);
            keyInput.Width = 428;
            keyInput.Font = UiFont.Mono(9.5f);
            keyInput.AccessibleName = "Activation key";

            statusLabel = new Label();
            statusLabel.Location = new Point(16, 134);
            statusLabel.Size = new Size(428, 62);
            statusLabel.ForeColor = Color.FromArgb(176, 32, 32);
            statusLabel.Text = initialStatusMessage ?? string.Empty;

            inspectorOnlyButton = new Button();
            inspectorOnlyButton.Text = "Inspector only";
            inspectorOnlyButton.Location = new Point(16, 212);
            inspectorOnlyButton.Size = new Size(124, 34);
            inspectorOnlyButton.DialogResult = DialogResult.Ignore;

            activateButton = new Button();
            activateButton.Text = "Activate";
            activateButton.Location = new Point(268, 212);
            activateButton.Size = new Size(88, 34);
            activateButton.Click += OnActivateClick;

            exitButton = new Button();
            exitButton.Text = "Close";
            exitButton.Location = new Point(364, 212);
            exitButton.Size = new Size(80, 34);
            exitButton.DialogResult = DialogResult.Cancel;

            Controls.AddRange(new Control[]
            {
                intro, label, keyInput, statusLabel, inspectorOnlyButton, activateButton, exitButton
            });
            AcceptButton = activateButton;
            CancelButton = exitButton;
            ActiveControl = keyInput;
        }

        private async void OnActivateClick(object sender, EventArgs e)
        {
            string rawKey = keyInput.Text.Trim();
            if (!LicenseConfig.IsActivationKeyFormat(rawKey))
            {
                statusLabel.ForeColor = Color.FromArgb(176, 32, 32);
                statusLabel.Text = "Enter a valid activation key in CA-XXXXXXXX-... format.";
                keyInput.Focus();
                return;
            }

            SetBusy(true, "Verifying license and registering this device…");
            var cts = new CancellationTokenSource();
            activeRequest = cts;

            try
            {
                LicenseStatusSnapshot result = await licenseManager.ActivateAsync(rawKey, cts.Token);
                if (IsDisposed)
                {
                    return;
                }

                if (result.IsAiAuthorized)
                {
                    DialogResult = DialogResult.OK;
                    Close();
                    return;
                }

                statusLabel.ForeColor = Color.FromArgb(176, 32, 32);
                statusLabel.Text = result.StatusMessage;
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception)
            {
                if (!IsDisposed)
                {
                    statusLabel.ForeColor = Color.FromArgb(176, 32, 32);
                    statusLabel.Text = "Could not complete activation. Check your internet connection and try again.";
                }
            }
            finally
            {
                if (activeRequest == cts)
                {
                    activeRequest = null;
                }
                cts.Dispose();
                if (!IsDisposed)
                {
                    SetBusy(false, null);
                }
            }
        }

        private void SetBusy(bool busy, string message)
        {
            keyInput.Enabled = !busy;
            activateButton.Enabled = !busy;
            inspectorOnlyButton.Enabled = !busy;
            if (message != null)
            {
                statusLabel.ForeColor = Color.FromArgb(27, 41, 69);
                statusLabel.Text = message;
            }
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            if (activeRequest != null)
            {
                activeRequest.Cancel();
            }
            base.OnFormClosed(e);
        }
    }
}
