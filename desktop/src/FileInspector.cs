using System;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace CommaAnswer
{
    internal static class FileInspector
    {
        public static string Inspect(string path, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();

            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
            using (var reader = new BinaryReader(stream))
            {
                string detected = Detect(reader.ReadBytes(8));
                if (detected != "Windows PE candidate")
                {
                    throw new NotSupportedException(detected + ". Select a Windows PE executable or library.");
                }

                RequireRange(stream.Length, 0, 64, "The DOS header is truncated.");
                stream.Position = 60;
                uint peOffset = reader.ReadUInt32();
                if (peOffset < 64)
                {
                    throw new InvalidDataException("The PE header offset is invalid.");
                }

                RequireRange(stream.Length, peOffset, 24, "The PE header is truncated or outside the file.");
                stream.Position = peOffset;
                uint peSig = reader.ReadUInt32();
                if (peSig != 17744u)
                {
                    ushort sig16 = (ushort)peSig;
                    if (sig16 == 17742 || sig16 == 17740 || sig16 == 22604)
                    {
                        throw new NotSupportedException("This is a legacy executable format. Only Windows PE images are supported.");
                    }
                    throw new InvalidDataException("The DOS header points to an invalid PE signature.");
                }

                ushort machine = reader.ReadUInt16();
                ushort sectionCount = reader.ReadUInt16();
                stream.Position += 12;
                ushort optHeaderSize = reader.ReadUInt16();
                ushort characteristics = reader.ReadUInt16();

                if (sectionCount < 1 || sectionCount > 96)
                {
                    throw new InvalidDataException("The PE section count is invalid.");
                }

                long optHeaderPos = stream.Position;
                RequireRange(stream.Length, optHeaderPos, optHeaderSize, "The PE optional header is truncated.");
                if (optHeaderSize < 2)
                {
                    throw new InvalidDataException("The PE image header is missing.");
                }

                ushort magic = reader.ReadUInt16();
                if (magic == 263)
                {
                    throw new NotSupportedException("PE ROM images are unsupported.");
                }
                if (magic != 267 && magic != 523)
                {
                    throw new InvalidDataException("The PE image format marker is invalid.");
                }

                bool isPe32Plus = magic == 523;
                int minOptSize = isPe32Plus ? 112 : 96;
                if (optHeaderSize < minOptSize)
                {
                    throw new InvalidDataException("The PE image header is incomplete.");
                }

                stream.Position = optHeaderPos + 68;
                ushort subsystem = reader.ReadUInt16();

                stream.Position = optHeaderPos + minOptSize - 4;
                uint dataDirCount = reader.ReadUInt32();
                if ((long)dataDirCount > (optHeaderSize - minOptSize) / 8)
                {
                    throw new InvalidDataException("The PE data directories extend past the image header.");
                }

                bool hasClr = false;
                if (dataDirCount > 14)
                {
                    stream.Position = optHeaderPos + minOptSize + 112;
                    uint clrRva = reader.ReadUInt32();
                    uint clrSize = reader.ReadUInt32();
                    hasClr = clrRva != 0 && clrSize > 0;
                }

                long sectionTablePos = optHeaderPos + optHeaderSize;
                RequireRange(stream.Length, sectionTablePos, (long)sectionCount * 40, "The PE section table is truncated.");

                var sectionsSb = new StringBuilder();
                for (int i = 0; i < sectionCount; i++)
                {
                    cancellation.ThrowIfCancellationRequested();
                    stream.Position = sectionTablePos + (long)i * 40;
                    string secName = ReadSectionName(reader.ReadBytes(8));
                    stream.Position += 8;
                    uint rawSize = reader.ReadUInt32();
                    uint rawPtr = reader.ReadUInt32();
                    if (rawSize != 0)
                    {
                        if ((long)rawPtr < sectionTablePos + (long)sectionCount * 40)
                        {
                            throw new InvalidDataException("A PE section overlaps the image headers.");
                        }
                        RequireRange(stream.Length, rawPtr, rawSize, "A PE section points beyond the end of the file.");
                    }
                    sectionsSb.AppendFormat(CultureInfo.InvariantCulture, "  {0,-8}  {1:N0} bytes on disk\r\n", secName, rawSize);
                }

                string imageKind = (characteristics & 8192) != 0
                    ? "Dynamic-link library"
                    : ((characteristics & 2) != 0 ? "Executable image" : "PE image");

                return string.Format(
                    CultureInfo.InvariantCulture,
                    "File       {0}\r\nFormat     {1}, {2}\r\nMachine    {3}\r\nSubsystem  {4}\r\nCLR header {5}\r\nSize       {6:N0} bytes\r\nSHA-256    {7}\r\n\r\nSections ({8})\r\n{9}",
                    Path.GetFileName(path),
                    isPe32Plus ? "PE32+" : "PE32",
                    imageKind,
                    MachineName(machine),
                    SubsystemName(subsystem),
                    hasClr ? "Declared" : "None declared",
                    stream.Length,
                    Hash(stream, cancellation),
                    sectionCount,
                    sectionsSb);
            }
        }

        private static string Detect(byte[] header)
        {
            if (header.Length == 0)
            {
                return "The file is empty";
            }
            if (StartsWith(header, new byte[] { 77, 90 }))
            {
                return "Windows PE candidate";
            }
            if (StartsWith(header, new byte[] { 127, 69, 76, 70 }))
            {
                return "ELF executable or library";
            }
            if (StartsWith(header, new byte[] { 254, 237, 250, 206 })
                || StartsWith(header, new byte[] { 206, 250, 237, 254 })
                || StartsWith(header, new byte[] { 254, 237, 250, 207 })
                || StartsWith(header, new byte[] { 207, 250, 237, 254 }))
            {
                return "Mach-O executable or library";
            }
            if (StartsWith(header, new byte[] { 80, 75, 3, 4 })
                || StartsWith(header, new byte[] { 80, 75, 5, 6 })
                || StartsWith(header, new byte[] { 80, 75, 7, 8 }))
            {
                return "ZIP-based archive or document";
            }
            if (StartsWith(header, new byte[] { 37, 80, 68, 70, 45 }))
            {
                return "PDF document";
            }
            if (StartsWith(header, new byte[] { 208, 207, 17, 224, 161, 177, 26, 225 }))
            {
                return "Compound file such as an MSI package or legacy Office document";
            }
            return "Unrecognized file format";
        }

        private static bool StartsWith(byte[] data, byte[] prefix)
        {
            if (data.Length < prefix.Length)
            {
                return false;
            }
            for (int i = 0; i < prefix.Length; i++)
            {
                if (data[i] != prefix[i])
                {
                    return false;
                }
            }
            return true;
        }

        private static void RequireRange(long length, long offset, long size, string message)
        {
            if (offset > length || size > length - offset)
            {
                throw new InvalidDataException(message);
            }
        }

        private static string ReadSectionName(byte[] raw)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < raw.Length; i++)
            {
                byte b = raw[i];
                if (b == 0)
                {
                    break;
                }
                sb.Append(b >= 32 && b <= 126 ? (char)b : '?');
            }
            return sb.Length != 0 ? sb.ToString() : "(unnamed)";
        }

        private static string Hash(FileStream stream, CancellationToken cancellation)
        {
            stream.Position = 0;
            using (SHA256 sha = SHA256.Create())
            {
                byte[] buffer = new byte[65536];
                int read;
                while ((read = stream.Read(buffer, 0, buffer.Length)) != 0)
                {
                    cancellation.ThrowIfCancellationRequested();
                    sha.TransformBlock(buffer, 0, read, buffer, 0);
                }
                cancellation.ThrowIfCancellationRequested();
                sha.TransformFinalBlock(buffer, 0, 0);
                return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
            }
        }

        private static string MachineName(ushort machine)
        {
            if (machine == 332) return "x86 (I386)";
            if (machine == 34404) return "x64 (AMD64)";
            if (machine == 452) return "ARM Thumb-2";
            if (machine == 43620) return "ARM64";
            if (machine == 42561) return "ARM64EC";
            if (machine == 42574) return "ARM64X";
            return "0x" + machine.ToString("X4", CultureInfo.InvariantCulture);
        }

        private static string SubsystemName(ushort subsystem)
        {
            switch (subsystem)
            {
                case 1: return "Native";
                case 2: return "Windows GUI";
                case 3: return "Windows console";
                case 10: return "EFI application";
                case 11: return "EFI boot-service driver";
                case 12: return "EFI runtime driver";
                default: return "0x" + subsystem.ToString("X4", CultureInfo.InvariantCulture);
            }
        }
    }
}
