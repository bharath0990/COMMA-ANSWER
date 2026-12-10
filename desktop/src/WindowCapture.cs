using System;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace CommaAnswer
{
    internal static class WindowCapture
    {
        private const int DetailThreshold = 16;

        public static byte[] Read(IntPtr window)
        {
            if (window == IntPtr.Zero)
            {
                throw new CaptureException("Windows did not expose an active window on this desktop.");
            }

            uint processId;
            Native.GetWindowThreadProcessId(window, out processId);
            if (processId == 0)
            {
                throw new CaptureException("The active window closed or became unavailable before capture.");
            }

            if (processId == Native.GetCurrentProcessId() || window == Native.GetShellWindow())
            {
                throw NoQuestionWindow();
            }

            var classBuilder = new StringBuilder(128);
            Native.GetClassName(window, classBuilder, classBuilder.Capacity);
            string className = classBuilder.ToString();
            if (className == "Shell_TrayWnd" || className == "Shell_SecondaryTrayWnd")
            {
                throw NoQuestionWindow();
            }

            uint affinity;
            if (Native.GetWindowDisplayAffinity(window, out affinity) && affinity != 0)
            {
                throw new CaptureException("This window marks its content as protected from screen capture.");
            }

            Native.Rect rect;
            if (Native.DwmGetWindowAttribute(window, 9, out rect, Marshal.SizeOf(typeof(Native.Rect))) != 0
                && !Native.GetWindowRect(window, out rect))
            {
                throw new CaptureException("Windows did not provide the active window's bounds.");
            }

            Rectangle bounds = Rectangle.Intersect(
                SystemInformation.VirtualScreen,
                Rectangle.FromLTRB(rect.Left, rect.Top, rect.Right, rect.Bottom));

            if (bounds.Width < 50 || bounds.Height < 50)
            {
                throw new CaptureException("The active window has too little visible area. Open or restore the question window and try again.");
            }

            return ReadVisiblePixels(bounds);
        }

        public static byte[] ReadVisiblePixels(Rectangle bounds)
        {
            try
            {
                using (var bitmap = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppRgb))
                {
                    Capture(bitmap, bounds, CopyPixelOperation.SourceCopy);
                    if (!HasVisibleDetail(bitmap))
                    {
                        CaptureWithCaptureBlt(bitmap, bounds);
                        if (!HasVisibleDetail(bitmap))
                        {
                            throw new CaptureException("Windows returned a blank image. Bring the question into view and try again.");
                        }
                    }

                    using (var stream = new MemoryStream())
                    {
                        bitmap.Save(stream, ImageFormat.Png);
                        return stream.ToArray();
                    }
                }
            }
            catch (Win32Exception)
            {
                throw new CaptureException("Windows couldn't capture this window. Bring the question into view and try again.");
            }
        }

        private static void Capture(Bitmap bitmap, Rectangle bounds, CopyPixelOperation operation)
        {
            using (Graphics graphics = Graphics.FromImage(bitmap))
            {
                graphics.CopyFromScreen(bounds.Location, Point.Empty, bounds.Size, operation);
            }
        }

        public static bool CaptureWithCaptureBlt(Bitmap bitmap, Rectangle bounds)
        {
            IntPtr screenDc = IntPtr.Zero;
            IntPtr memoryDc = IntPtr.Zero;
            IntPtr compatBitmap = IntPtr.Zero;
            IntPtr previousObj = IntPtr.Zero;

            try
            {
                screenDc = Native.GetDC(IntPtr.Zero);
                if (screenDc == IntPtr.Zero)
                {
                    return false;
                }

                memoryDc = Native.CreateCompatibleDC(screenDc);
                if (memoryDc == IntPtr.Zero)
                {
                    return false;
                }

                compatBitmap = Native.CreateCompatibleBitmap(screenDc, bounds.Width, bounds.Height);
                if (compatBitmap == IntPtr.Zero)
                {
                    return false;
                }

                previousObj = Native.SelectObject(memoryDc, compatBitmap);
                if (!Native.BitBlt(memoryDc, 0, 0, bounds.Width, bounds.Height, screenDc, bounds.X, bounds.Y, 1087111200))
                {
                    return false;
                }

                using (Graphics graphics = Graphics.FromImage(bitmap))
                {
                    IntPtr destDc = graphics.GetHdc();
                    try
                    {
                        return Native.BitBlt(destDc, 0, 0, bounds.Width, bounds.Height, memoryDc, 0, 0, 13369376);
                    }
                    finally
                    {
                        graphics.ReleaseHdc(destDc);
                    }
                }
            }
            catch (DllNotFoundException)
            {
                return false;
            }
            catch (EntryPointNotFoundException)
            {
                return false;
            }
            finally
            {
                if (memoryDc != IntPtr.Zero)
                {
                    if (previousObj != IntPtr.Zero)
                    {
                        Native.SelectObject(memoryDc, previousObj);
                    }
                    Native.DeleteDC(memoryDc);
                }
                if (compatBitmap != IntPtr.Zero)
                {
                    Native.DeleteObject(compatBitmap);
                }
                if (screenDc != IntPtr.Zero)
                {
                    Native.ReleaseDC(IntPtr.Zero, screenDc);
                }
            }
        }

        public static bool HasVisibleDetail(Bitmap bitmap)
        {
            BitmapData data;
            try
            {
                data = bitmap.LockBits(
                    new Rectangle(0, 0, bitmap.Width, bitmap.Height),
                    ImageLockMode.ReadOnly,
                    PixelFormat.Format32bppRgb);
            }
            catch (ArgumentException)
            {
                return HasVisibleDetailBySampling(bitmap);
            }

            try
            {
                int step = Math.Max(1, Math.Min(bitmap.Width, bitmap.Height) / 160);
                int stride = data.Stride;
                byte[] row = new byte[stride];
                int minLum = 255;
                int maxLum = 0;

                for (int y = 0; y < bitmap.Height; y += step)
                {
                    Marshal.Copy(IntPtr.Add(data.Scan0, y * stride), row, 0, stride);
                    for (int x = 0; x < bitmap.Width; x += step)
                    {
                        int idx = x * 4;
                        int lum = (row[idx + 2] * 299 + row[idx + 1] * 587 + row[idx] * 114) / 1000;
                        if (lum < minLum)
                        {
                            minLum = lum;
                        }
                        if (lum > maxLum)
                        {
                            maxLum = lum;
                        }
                        if (maxLum - minLum >= DetailThreshold)
                        {
                            return true;
                        }
                    }
                }

                return maxLum - minLum >= DetailThreshold;
            }
            finally
            {
                bitmap.UnlockBits(data);
            }
        }

        private static bool HasVisibleDetailBySampling(Bitmap bitmap)
        {
            int first = bitmap.GetPixel(0, 0).ToArgb();
            for (int y = 0; y < 40; y++)
            {
                for (int x = 0; x < 40; x++)
                {
                    int px = x * (bitmap.Width - 1) / 39;
                    int py = y * (bitmap.Height - 1) / 39;
                    if (bitmap.GetPixel(px, py).ToArgb() != first)
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private static CaptureException NoQuestionWindow()
        {
            return new CaptureException("Focus the window that contains the question, then try again.");
        }
    }
}
