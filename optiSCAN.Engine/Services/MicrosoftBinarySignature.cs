// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Platform;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace optiSCAN.Services;

/// <summary>
/// Binaire dont la signature Authenticode est celle de Microsoft, embarquée ou de catalogue.
/// La vérification ne contacte pas le réseau : un échec de révocation ne doit pas faire
/// passer un fichier de Windows pour non signé.
/// </summary>
internal static class MicrosoftBinarySignature
{
    private const int CertQueryObjectFile = 1;
    private const int CertQueryContentPkcs7Signed = 0x100;
    private const int CertQueryContentPkcs7SignedEmbed = 0x400;
    private const int CertQueryFormatAll = 14;
    private const string CodeSigningEku = "1.3.6.1.5.5.7.3.3";

    /// <summary>Vrai si le fichier porte une signature Microsoft de confiance, catalogue compris.</summary>
    internal static bool IsTrustedMicrosoftBinary(string path)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(path))
            return false;
        try
        {
            if (!File.Exists(path))
                return false;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (EmbeddedSignerIsMicrosoft(path))
                return true;
            return CatalogSignerIsMicrosoft(path, stream.SafeFileHandle);
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Warn("MicrosoftBinarySignature", "Vérification impossible, fichier non retenu comme signé par Microsoft", ex);
            return false;
        }
    }

    private static bool EmbeddedSignerIsMicrosoft(string path)
    {
        var file = new WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = path,
        };
        var filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(file, filePtr, false);
            return VerifyChoice(WinTrustChoiceFile, filePtr, path);
        }
        finally
        {
            Marshal.FreeHGlobal(filePtr);
        }
    }

    private static bool CatalogSignerIsMicrosoft(string path, SafeFileHandle file)
    {
        foreach (var algorithm in new[] { "SHA256", "SHA1" })
        {
            if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0))
                continue;
            try
            {
                var hashSize = 0;
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref hashSize, null, 0) || hashSize <= 0)
                    continue;
                var hash = new byte[hashSize];
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref hashSize, hash, 0))
                    continue;

                var catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, hash.Length, 0, IntPtr.Zero);
                if (catalog == IntPtr.Zero)
                    continue;
                try
                {
                    var info = new CatalogInfo { cbStruct = (uint)Marshal.SizeOf<CatalogInfo>() };
                    if (!CryptCATCatalogInfoFromContext(catalog, ref info, 0) || string.IsNullOrEmpty(info.wszCatalogFile))
                        continue;

                    var tag = Convert.ToHexString(hash);
                    var cat = new WinTrustCatalogInfo
                    {
                        cbStruct = (uint)Marshal.SizeOf<WinTrustCatalogInfo>(),
                        pcwszCatalogFilePath = info.wszCatalogFile,
                        pcwszMemberFilePath = path,
                        pcwszMemberTag = tag,
                        pbCalculatedFileHash = Marshal.AllocHGlobal(hash.Length),
                        cbCalculatedFileHash = (uint)hash.Length,
                        hMemberFile = file.DangerousGetHandle(),
                    };
                    Marshal.Copy(hash, 0, cat.pbCalculatedFileHash, hash.Length);
                    var catPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustCatalogInfo>());
                    try
                    {
                        Marshal.StructureToPtr(cat, catPtr, false);
                        if (VerifyChoice(WinTrustChoiceCatalog, catPtr, info.wszCatalogFile))
                            return true;
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(cat.pbCalculatedFileHash);
                        Marshal.FreeHGlobal(catPtr);
                    }
                }
                finally
                {
                    CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
                }
            }
            finally
            {
                CryptCATAdminReleaseContext(admin, 0);
            }
        }

        return false;
    }

    /// <summary>La vérification WinVerifyTrust a réussi et un certificat de signature de code Microsoft est présent.</summary>
    private static bool VerifyChoice(uint choice, IntPtr choicePtr, string signedObjectPath)
    {
        var data = new WinTrustData
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
            dwUIChoice = WtdUiNone,
            fdwRevocationChecks = WtdRevokeNone,
            dwUnionChoice = choice,
            pChoice = choicePtr,
            dwStateAction = WtdStateActionVerify,
            dwProvFlags = WtdCacheOnlyUrlRetrieval,
        };
        var action = GenericVerifyV2;
        var result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        try
        {
            return result == 0 && SignedObjectContainsMicrosoftCodeSigner(signedObjectPath);
        }
        finally
        {
            data.dwStateAction = WtdStateActionClose;
            _ = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        }
    }

    private static bool SignedObjectContainsMicrosoftCodeSigner(string path)
    {
        if (!CryptQueryObject(
                CertQueryObjectFile,
                path,
                CertQueryContentPkcs7Signed | CertQueryContentPkcs7SignedEmbed,
                CertQueryFormatAll,
                0,
                out _,
                out _,
                out _,
                out var store,
                out var message,
                IntPtr.Zero))
            return false;

        try
        {
            var context = IntPtr.Zero;
            while ((context = CertEnumCertificatesInStore(store, context)) != IntPtr.Zero)
            {
                var cert = Marshal.PtrToStructure<CertContext>(context);
                if (cert.pbCertEncoded == IntPtr.Zero || cert.cbCertEncoded <= 0)
                    continue;
                var raw = new byte[cert.cbCertEncoded];
                Marshal.Copy(cert.pbCertEncoded, raw, 0, raw.Length);
                using var parsed = X509CertificateLoader.LoadCertificate(raw);
                if (IsMicrosoftCodeSigner(parsed))
                {
                    CertFreeCertificateContext(context);
                    return true;
                }
            }

            return false;
        }
        finally
        {
            if (store != IntPtr.Zero)
                CertCloseStore(store, 0);
            if (message != IntPtr.Zero)
                CryptMsgClose(message);
        }
    }

    private static bool IsMicrosoftCodeSigner(X509Certificate2 cert)
    {
        var codeSigning = false;
        foreach (var extension in cert.Extensions)
        {
            if (extension is not X509EnhancedKeyUsageExtension eku)
                continue;
            foreach (var oid in eku.EnhancedKeyUsages)
            {
                if (oid.Value == CodeSigningEku)
                    codeSigning = true;
            }
        }

        if (!codeSigning)
            return false;
        var subject = cert.Subject;
        return subject.Contains("O=Microsoft Corporation", StringComparison.OrdinalIgnoreCase)
            || subject.Contains("CN=Microsoft Windows", StringComparison.OrdinalIgnoreCase);
    }

    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WinTrustChoiceFile = 1;
    private const uint WinTrustChoiceCatalog = 2;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x1000;
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustCatalogInfo
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszMemberFilePath;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszMemberTag;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pChoice;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CertContext
    {
        public int dwCertEncodingType;
        public IntPtr pbCertEncoded;
        public int cbCertEncoded;
        public IntPtr pCertInfo;
        public IntPtr hCertStore;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WinTrustData data);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(
        out IntPtr phCatAdmin,
        IntPtr pgSubsystem,
        string pwszHashAlgorithm,
        IntPtr pStrongHashPolicy,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin,
        SafeFileHandle hFile,
        ref int pcbHash,
        byte[]? pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin,
        byte[] pbHash,
        int cbHash,
        uint dwFlags,
        IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CatalogInfo psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptQueryObject(
        int dwObjectType,
        string pvObject,
        int dwExpectedContentTypeFlags,
        int dwExpectedFormatTypeFlags,
        int dwFlags,
        out int pdwMsgAndCertEncodingType,
        out int pdwContentType,
        out int pdwFormatType,
        out IntPtr phCertStore,
        out IntPtr phMsg,
        IntPtr ppvContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern IntPtr CertEnumCertificatesInStore(IntPtr hCertStore, IntPtr pPrevCertContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertCloseStore(IntPtr hCertStore, int dwFlags);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptMsgClose(IntPtr hCryptMsg);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertFreeCertificateContext(IntPtr pCertContext);
}
