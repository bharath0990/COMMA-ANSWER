using System;
using System.Drawing;
using System.IO;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal sealed class FileInspectorDialog : Form
    {
        private readonly Button open;
        private readonly TextBox report;
        private readonly Label status;
        private CancellationTokenSource inspection;

        public FileInspectorDialog()
        {
            Text = "Comma Answer — File inspector";
            Font = UiFont.Body(10f);
            AutoScaleDimensions = new SizeF(96f, 96f);
            AutoScaleMode = AutoScaleMode.Font;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(674, 446);
            MinimumSize = new Size(470, 300);

            open = new Button();
            open.Text = "Choose file…";
            open.Location = new Point(14, 14);
            open.Size = new Size(115, 34);

            status = new Label();
            status.Text = "Inspect a Windows executable or library. Files are read locally and never run.";
            status.Location = new Point(145, 13);
            status.Size = new Size(515, 42);
            status.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            report = new TextBox();
            report.AccessibleName = "File inspection results";
            report.Location = new Point(14, 64);
            report.Size = new Size(646, 368);
            report.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            report.Multiline = true;
            report.ReadOnly = true;
            report.WordWrap = false;
            report.ScrollBars = ScrollBars.Both;
            report.BackColor = SystemColors.Window;
            report.Font = UiFont.Mono(10f);

            Controls.AddRange(new Control[] { open, status, report });
            open.Click += ChooseFile;
        }

        private async void ChooseFile(object sender, EventArgs e)
        {
            using (var picker = new OpenFileDialog())
            {
                picker.Filter = "Windows PE files (*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi)|*.exe;*.dll;*.sys;*.ocx;*.scr;*.efi|All files (*.*)|*.*";
                picker.CheckFileExists = true;
                picker.RestoreDirectory = true;
                picker.DereferenceLinks = false;
                picker.Title = "Choose a file to inspect";

                if (picker.ShowDialog(this) == DialogResult.OK && !IsDisposed)
                {
                    await InspectFileAsync(picker.FileName);
                }
            }
        }

        public async Task InspectFileAsync(string path)
        {
            if (inspection != null)
            {
                return;
            }

            var work = new CancellationTokenSource();
            inspection = work;
            open.Enabled = false;
            report.Clear();
            status.Text = "Reading file…";

            try
            {
                string result = await Task.Run(delegate()
                {
                    return FileInspector.Inspect(path, work.Token);
                }, work.Token);

                if (!IsDisposed)
                {
                    report.Text = result;
                    report.Select(0, 0);
                    status.Text = "Inspection complete.";
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                if (!(ex is InvalidDataException)
                    && !(ex is NotSupportedException)
                    && !(ex is UnauthorizedAccessException)
                    && !(ex is IOException)
                    && !(ex is SecurityException))
                {
                    throw;
                }

                if (!IsDisposed)
                {
                    status.Text = "Couldn’t inspect this file.";
                    if (ex is InvalidDataException)
                    {
                        report.Text = "Invalid or incomplete PE file. " + ex.Message;
                    }
                    else if (ex is NotSupportedException)
                    {
                        report.Text = ex.Message;
                    }
                    else if (ex is UnauthorizedAccessException || ex is SecurityException)
                    {
                        report.Text = "Windows denied access to this file.";
                    }
                    else
                    {
                        report.Text = "The file could not be read. It may have moved or be open for writing.";
                    }
                }
            }
            finally
            {
                inspection = null;
                work.Dispose();
                if (!IsDisposed)
                {
                    open.Enabled = true;
                }
            }
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            if (inspection != null)
            {
                inspection.Cancel();
            }
            base.OnFormClosed(e);
        }
    }
}
