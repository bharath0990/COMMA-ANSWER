using System;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal sealed class HotkeyWindow : NativeWindow, IDisposable
    {
        private const int HotkeyId = 1;
        private const int PauseHotkeyId = 2;
        private const int ResumeHotkeyId = 3;
        private const uint NoRepeat = 16384;
        private const uint ControlAndAlt = 3;
        private const int WmHotkey = 786;

        private int pauseResumeId;

        public bool Registered { get; private set; }

        public event EventHandler Pressed;
        public event EventHandler PausePressed;
        public event EventHandler ResumePressed;

        public HotkeyWindow()
        {
            var cp = new CreateParams();
            cp.Parent = new IntPtr(-3);
            CreateHandle(cp);
        }

        public bool TryRegister(bool useModifiers)
        {
            uint modifiers = NoRepeat | (useModifiers ? ControlAndAlt : 0u);
            Registered = Native.RegisterHotKey(Handle, HotkeyId, modifiers, 188u);
            return Registered;
        }

        public string RegisterPauseOrResume(bool paused)
        {
            ReleasePauseOrResume();
            int id = paused ? ResumeHotkeyId : PauseHotkeyId;
            uint vk = paused ? 191u : 190u;
            string label = paused ? "/" : ".";

            if (Native.RegisterHotKey(Handle, id, NoRepeat, vk))
            {
                pauseResumeId = id;
                return label;
            }
            if (Native.RegisterHotKey(Handle, id, NoRepeat | ControlAndAlt, vk))
            {
                pauseResumeId = id;
                return "Ctrl+Alt+" + label;
            }
            return null;
        }

        public void ReleasePauseOrResume()
        {
            if (pauseResumeId != 0)
            {
                Native.UnregisterHotKey(Handle, pauseResumeId);
                pauseResumeId = 0;
            }
        }

        public void Release()
        {
            if (Registered)
            {
                Native.UnregisterHotKey(Handle, HotkeyId);
                Registered = false;
            }
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WmHotkey)
            {
                int id = m.WParam.ToInt32();
                EventHandler handler = null;
                if (id == HotkeyId && Registered)
                {
                    handler = Pressed;
                }
                else if (id == PauseHotkeyId && pauseResumeId == id)
                {
                    handler = PausePressed;
                }
                else if (id == ResumeHotkeyId && pauseResumeId == id)
                {
                    handler = ResumePressed;
                }

                if (handler != null)
                {
                    handler(this, EventArgs.Empty);
                }
                return;
            }

            base.WndProc(ref m);
        }

        public void Dispose()
        {
            Release();
            ReleasePauseOrResume();
            DestroyHandle();
        }
    }
}
