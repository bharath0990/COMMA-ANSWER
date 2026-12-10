using System;
using System.Drawing;
using System.Drawing.Text;

namespace CommaAnswer
{
    internal static class UiFont
    {
        public static Font Body(float size)
        {
            return Create("Segoe UI", size);
        }

        public static Font Semibold(float size)
        {
            return Create("Segoe UI Semibold", size);
        }

        public static Font Mono(float size)
        {
            return Create("Consolas", size);
        }

        private static Font Create(string preferredFamily, float size)
        {
            try
            {
                if (IsInstalled(preferredFamily))
                {
                    return new Font(preferredFamily, size);
                }
            }
            catch (Exception)
            {
            }

            try
            {
                using (var installed = new InstalledFontCollection())
                {
                    FontFamily[] families = installed.Families;
                    if (families.Length > 0)
                    {
                        return new Font(families[0], size);
                    }
                }
            }
            catch (Exception)
            {
            }

            try
            {
                return new Font(FontFamily.GenericSansSerif, size);
            }
            catch (Exception)
            {
            }

            try
            {
                return SystemFonts.DefaultFont;
            }
            catch (Exception)
            {
            }

            throw new InvalidOperationException("This computer has no usable fonts installed.");
        }

        private static bool IsInstalled(string familyName)
        {
            try
            {
                using (var installed = new InstalledFontCollection())
                {
                    FontFamily[] families = installed.Families;
                    for (int i = 0; i < families.Length; i++)
                    {
                        if (string.Equals(families[i].Name, familyName, StringComparison.OrdinalIgnoreCase))
                        {
                            return true;
                        }
                    }
                }
            }
            catch (Exception)
            {
            }

            return false;
        }
    }
}
