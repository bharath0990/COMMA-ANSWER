using System;
using System.Drawing;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal sealed class PasswordDialog : Form
    {
        private readonly TextBox input;
        private readonly Label error;
        private readonly Func<string, bool> verify;
        private int attempts;

        public string Password
        {
            get { return input.Text; }
        }

        public PasswordDialog(Func<string, bool> verify)
        {
            if (verify == null)
            {
                throw new ArgumentNullException("verify");
            }
            this.verify = verify;

            Text = "Comma Answer setup";
            Font = UiFont.Body(10f);
            AutoScaleMode = AutoScaleMode.Font;
            AutoScaleDimensions = new SizeF(96f, 96f);
            ClientSize = new Size(420, 210);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterScreen;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = true;

            var intro = new Label();
            intro.Text = "Enter the setup password to finish installing Comma Answer on this computer.";
            intro.Location = new Point(16, 14);
            intro.Size = new Size(388, 40);

            var label = new Label();
            label.Text = "Setup password";
            label.Location = new Point(16, 62);
            label.AutoSize = true;

            input = new TextBox();
            input.UseSystemPasswordChar = true;
            input.Location = new Point(16, 84);
            input.Width = 388;
            input.AccessibleName = "Setup password";

            error = new Label();
            error.Location = new Point(16, 116);
            error.Size = new Size(388, 32);
            error.ForeColor = Color.FromArgb(176, 32, 32);
            error.Text = string.Empty;

            var cont = new Button();
            cont.Text = "Continue";
            cont.Location = new Point(234, 162);
            cont.Size = new Size(84, 32);

            var cancel = new Button();
            cancel.Text = "Cancel";
            cancel.Location = new Point(324, 162);
            cancel.Size = new Size(84, 32);
            cancel.DialogResult = DialogResult.Cancel;

            cont.Click += OnAccept;
            input.KeyDown += OnInputKeyDown;

            Controls.AddRange(new Control[] { intro, label, input, error, cont, cancel });
            AcceptButton = cont;
            CancelButton = cancel;
            ActiveControl = input;
        }

        private void OnInputKeyDown(object sender, KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                AcceptButton.PerformClick();
            }
        }

        private void OnAccept(object sender, EventArgs e)
        {
            string password = input.Text;
            bool ok;
            try
            {
                ok = verify(password);
            }
            catch (Exception)
            {
                ok = false;
            }

            if (ok)
            {
                DialogResult = DialogResult.OK;
                return;
            }

            attempts++;
            if (attempts >= SetupConfig.MaxPasswordAttempts)
            {
                DialogResult = DialogResult.Cancel;
                return;
            }

            int remaining = SetupConfig.MaxPasswordAttempts - attempts;
            error.Text = string.Format("That password isn't right. {0} attempt{1} left.", remaining, remaining == 1 ? string.Empty : "s");
            input.Clear();
            input.Focus();
        }
    }
}
