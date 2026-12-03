// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace optiSCAN.Platform;

/// <summary>
/// Détecte les points de réanalyse qui renvoient ailleurs (jonction, lien symbolique).
/// Un dossier OneDrive porte aussi un point de réanalyse, mais ce n'est pas un substitut de nom :
/// le parcours s'y arrête seulement quand le bit « name surrogate » est posé.
/// </summary>
internal static class PathReparse
{
    internal static bool ContainsNameSurrogate(string path)
    {
        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            return true;
        }

        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root))
            return true;

        if (Classify(root) == ComponentKind.Surrogate)
            return true;

        var current = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var rest = full.Length > root.Length ? full[root.Length..] : string.Empty;
        foreach (var part in rest.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            switch (Classify(current))
            {
                case ComponentKind.Surrogate:
                    return true;
                case ComponentKind.Missing:
                    return false;
                case ComponentKind.Plain:
                    break;
            }
        }

        return false;
    }

    internal static bool IsNameSurrogate(string path) => Classify(path) == ComponentKind.Surrogate;

    private enum ComponentKind { Plain, Missing, Surrogate }

    private static ComponentKind Classify(string path)
    {
        using var handle = OpenNoFollow(path, out var error);
        if (handle == null)
            return error is ErrorFileNotFound or ErrorPathNotFound ? ComponentKind.Missing : ComponentKind.Surrogate;
        return HasNameSurrogateTag(handle) ? ComponentKind.Surrogate : ComponentKind.Plain;
    }

    private static bool HasNameSurrogateTag(SafeFileHandle handle)
    {
        if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfoClass, out var tag, (uint)Marshal.SizeOf<FileAttributeTagInfo>()))
            return true;
        if ((tag.FileAttributes & FileAttributeReparsePoint) == 0)
            return false;
        return (tag.ReparseTag & NameSurrogateBit) != 0;
    }

    private static SafeFileHandle? OpenNoFollow(string path, out int error)
    {
        var handle = CreateFile(
            path,
            FileReadAttributes,
            ShareRead | ShareWrite | ShareDelete,
            IntPtr.Zero,
            OpenExisting,
            FlagOpenReparsePoint | FlagBackupSemantics,
            IntPtr.Zero);
        error = Marshal.GetLastWin32Error();
        if (!handle.IsInvalid)
            return handle;
        handle.Dispose();
        return null;
    }

    private const uint FileReadAttributes = 0x0080;
    private const uint ShareRead = 0x1;
    private const uint ShareWrite = 0x2;
    private const uint ShareDelete = 0x4;
    private const uint OpenExisting = 3;
    private const uint FlagOpenReparsePoint = 0x00200000;
    private const uint FlagBackupSemantics = 0x02000000;
    private const uint FileAttributeReparsePoint = 0x400;
    private const uint NameSurrogateBit = 0x20000000;
    private const int FileAttributeTagInfoClass = 9;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;

    [StructLayout(LayoutKind.Sequential)]
    private struct FileAttributeTagInfo
    {
        public uint FileAttributes;
        public uint ReparseTag;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string fileName,
        uint access,
        uint share,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(
        SafeFileHandle handle,
        int fileInformationClass,
        out FileAttributeTagInfo info,
        uint bufferSize);
}
