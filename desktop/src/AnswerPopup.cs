using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal sealed class AnswerPopup : Form
    {
        private readonly Label headline;
        private readonly TextBox detail;
        private readonly ToolTip tip;

        public event EventHandler Dismissed;
        public event EventHandler SettingsRequested;

        protected override bool ShowWithoutActivation
        {
            get { return true; }
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= 134217856; // WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW
                return cp;
            }
        }

        public AnswerPopup()
        {
            Text = "Comma Answer";
            Font = UiFont.Body(10f);
            AutoScaleMode = AutoScaleMode.Font;
            AutoScaleDimensions = new SizeF(96f, 96f);
            BackColor = Color.FromArgb(249, 250, 253);
            ForeColor = Color.FromArgb(25, 35, 57);
            ClientSize = new Size(362, 190);
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            TopMost = true;

            tip = new ToolTip();

            var header = new Panel();
            header.Dock = DockStyle.Top;
            header.Height = 42;
            header.BackColor = Color.FromArgb(27, 41, 69);

            var title = new Label();
            title.Text = "Comma Answer";
            title.AutoSize = true;
            title.Location = new Point(14, 11);
            title.ForeColor = Color.White;

            var settingsButton = new Button();
            settingsButton.Text = string.Empty;
            settingsButton.AccessibleName = "Change Gemini API key";
            settingsButton.FlatStyle = FlatStyle.Flat;
            settingsButton.Size = new Size(36, 42);
            settingsButton.Dock = DockStyle.Right;
            settingsButton.ForeColor = Color.White;
            settingsButton.TabStop = false;
            settingsButton.FlatAppearance.BorderSize = 0;
            settingsButton.FlatAppearance.MouseOverBackColor = Color.FromArgb(48, 64, 98);
            settingsButton.Paint += PaintGearIcon;
            settingsButton.Click += delegate(object sender, EventArgs e)
            {
                EventHandler handler = SettingsRequested;
                if (handler != null)
                {
                    handler(this, EventArgs.Empty);
                }
            };
            tip.SetToolTip(settingsButton, "Change Gemini API key");

            var closeButton = new Button();
            closeButton.Text = "×";
            closeButton.AccessibleName = "Close answer";
            closeButton.FlatStyle = FlatStyle.Flat;
            closeButton.Size = new Size(40, 42);
            closeButton.Dock = DockStyle.Right;
            closeButton.ForeColor = Color.White;
            closeButton.TabStop = false;
            closeButton.FlatAppearance.BorderSize = 0;
            closeButton.FlatAppearance.MouseOverBackColor = Color.FromArgb(48, 64, 98);
            closeButton.Click += delegate(object sender, EventArgs e)
            {
                Hide();
                EventHandler handler = Dismissed;
                if (handler != null)
                {
                    handler(this, EventArgs.Empty);
                }
            };

            header.Controls.Add(title);
            header.Controls.Add(settingsButton);
            header.Controls.Add(closeButton);

            headline = new Label();
            headline.Location = new Point(14, 52);
            headline.Size = new Size(334, 28);
            headline.AutoEllipsis = true;
            headline.Font = UiFont.Semibold(13f);
            headline.AccessibleName = "Suggested answer";

            detail = new TextBox();
            detail.Location = new Point(16, 84);
            detail.Size = new Size(330, 94);
            detail.BackColor = BackColor;
            detail.ForeColor = ForeColor;
            detail.BorderStyle = BorderStyle.None;
            detail.Multiline = true;
            detail.ReadOnly = true;
            detail.WordWrap = true;
            detail.ScrollBars = ScrollBars.Vertical;
            detail.AccessibleName = "Answer explanation";

            Controls.Add(header);
            Controls.Add(headline);
            Controls.Add(detail);
        }

        private static void PaintGearIcon(object sender, PaintEventArgs e)
        {
            var button = sender as Button;
            if (button == null)
            {
                return;
            }

            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            float scale = button.Height / 42f;
            float cx = button.Width / 2f;
            float cy = button.Height / 2f;
            float outerR = 4.4f * scale;
            float innerR = 2.0f * scale;
            float toothLen = 1.9f * scale;

            using (var pen = new Pen(button.ForeColor, 1.5f * scale))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;

                g.DrawEllipse(pen, cx - outerR, cy - outerR, outerR * 2f, outerR * 2f);
                g.DrawEllipse(pen, cx - innerR, cy - innerR, innerR * 2f, innerR * 2f);

                for (int i = 0; i < 8; i++)
                {
                    double angle = i * Math.PI / 4.0;
                    float cos = (float)Math.Cos(angle);
                    float sin = (float)Math.Sin(angle);
                    float x1 = cx + cos * (outerR + 0.1f * scale);
                    float y1 = cy + sin * (outerR + 0.1f * scale);
                    float x2 = cx + cos * (outerR + toothLen);
                    float y2 = cy + sin * (outerR + toothLen);
                    g.DrawLine(pen, x1, y1, x2, y2);
                }
            }
        }

        public void Present(Rectangle area, string title, string body)
        {
            IntPtr handle = Handle;
            int x = Math.Max(area.Left, area.Right - Width - 16);
            int y = Math.Max(area.Top, area.Bottom - Height - 16);
            Location = new Point(x, y);
            headline.Text = title;
            detail.Text = body;
            if (!Visible)
            {
                Show();
            }
        }

        public void ShowAnswer(string text)
        {
            string[] parts = text.Split(new char[] { '\n' }, 2);
            string firstLine = parts[0].Trim();
            headline.Text = firstLine.Length <= 37 ? firstLine : "Suggested answer";

            string body;
            if (firstLine.Length <= 37)
            {
                body = parts.Length > 1 ? parts[1].Trim() : string.Empty;
            }
            else
            {
                body = text;
            }

            detail.Text = body.Replace("\r\n", "\n").Replace("\n", Environment.NewLine);
            detail.SelectionStart = 0;
            detail.ScrollToCaret();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                tip.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
