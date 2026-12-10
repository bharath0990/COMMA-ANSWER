using System;
using System.Drawing;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal sealed class KeyDialog : Form
    {
        private readonly TextBox input;

        public string ApiKey
        {
            get { return input.Text.Trim(); }
        }

        public KeyDialog()
            : this(null)
        {
        }

        public KeyDialog(string currentKeyMasked)
        {
            Text = "Comma Answer setup";
            ClientSize = new Size(415, 220);
            Font = UiFont.Body(10f);
            AutoScaleMode = AutoScaleMode.Font;
            AutoScaleDimensions = new SizeF(96f, 96f);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterScreen;
            MaximizeBox = false;
            MinimizeBox = false;
            TopMost = true;

            var intro = new Label();
            intro.Text = "Enter a key to send questions to Gemini. Local file inspection is available from the Windows tray without a key.";
            intro.Location = new Point(16, 14);
            intro.Size = new Size(380, 64);

            var label = new Label();
            label.Text = "Gemini API key";
            label.Location = new Point(16, 83);
            label.AutoSize = true;

            input = new TextBox();
            input.UseSystemPasswordChar = true;
            input.Location = new Point(16, 107);
            input.Width = 383;
            input.AccessibleName = "Gemini API key";

            var hint = new Label();
            hint.Text = string.IsNullOrEmpty(currentKeyMasked) || currentKeyMasked == "not set"
                ? "Windows encrypts the saved key for your account."
                : "Current key: " + currentKeyMasked + " (encrypted for your account).";
            hint.Location = new Point(16, 140);
            hint.AutoSize = true;

            var save = new Button();
            save.Text = "Save";
            save.Location = new Point(229, 175);
            save.Size = new Size(80, 31);

            var cancel = new Button();
            cancel.Text = "Cancel";
            cancel.Location = new Point(319, 175);
            cancel.Size = new Size(80, 31);
            cancel.DialogResult = DialogResult.Cancel;

            save.Click += OnSave;

            Controls.AddRange(new Control[] { intro, label, input, hint, save, cancel });
            AcceptButton = save;
            CancelButton = cancel;
            ActiveControl = input;
        }

        private void OnSave(object sender, EventArgs e)
        {
            if (!GeminiClient.IsKeyFormat(ApiKey))
            {
                MessageBox.Show(this, "Paste a Gemini API key from Google AI Studio.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                input.Focus();
                return;
            }
            DialogResult = DialogResult.OK;
        }
    }
}
