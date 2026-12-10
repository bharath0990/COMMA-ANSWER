using System;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal sealed class AlreadyRunningDialog : Form
    {
        private readonly System.Windows.Forms.Timer watch;

        public AlreadyRunningDialog(Mutex instance)
        {
            watch = new System.Windows.Forms.Timer();
            watch.Interval = 200;

            Text = "Comma Answer";
            Font = UiFont.Body(10f);
            AutoScaleDimensions = new SizeF(96f, 96f);
            AutoScaleMode = AutoScaleMode.Font;
            ClientSize = new Size(410, 142);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterScreen;
            MaximizeBox = false;
            MinimizeBox = false;

            var message = new Label();
            message.Text = "Comma Answer is already running. Press . to pause or / to resume. Choose Exit from the Windows tray to close it.";
            message.Location = new Point(16, 18);
            message.Size = new Size(378, 62);

            var ok = new Button();
            ok.Text = "OK";
            ok.DialogResult = DialogResult.OK;
            ok.Location = new Point(310, 94);
            ok.Size = new Size(84, 32);

            Controls.AddRange(new Control[] { message, ok });
            CancelButton = ok;
            AcceptButton = ok;

            watch.Tick += delegate(object sender, EventArgs e)
            {
                bool acquired;
                try
                {
                    acquired = instance.WaitOne(0);
                }
                catch (AbandonedMutexException)
                {
                    acquired = true;
                }
                if (acquired)
                {
                    instance.ReleaseMutex();
                    Close();
                }
            };

            Shown += delegate(object sender, EventArgs e)
            {
                watch.Start();
            };
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                watch.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
