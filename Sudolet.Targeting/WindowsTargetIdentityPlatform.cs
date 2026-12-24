namespace Sudolet.Targeting
{
    using System;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Security.Cryptography;
    using System.Security.Cryptography.X509Certificates;
    using System.Text;
    using Microsoft.Win32.SafeHandles;

    internal sealed class WindowsTargetIdentityPlatform : ITargetIdentityPlatform
    {
        private const uint FileNameNormalized = 0;
        private const uint WtdUiNone = 2;
        private const uint WtdRevokeNone = 0;
        private const uint WtdChoiceFile = 1;
        private const uint WtdStateActionVerify = 1;
        private const uint WtdStateActionClose = 2;
        private static readonly Guid GenericVerifyV2 = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        private const int TrustENoSignature = unchecked((int)0x800B0100);

        public bool TryResolveFileIdentity(SafeFileHandle handle, string normalizedPath, out TargetFileIdentity? identity, out string error)
        {
            identity = null;
            error = string.Empty;
            StringBuilder path = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandleW(handle, path, (uint)path.Capacity, FileNameNormalized);
            if (length == 0 || length >= path.Capacity)
            {
                error = "canonical_path_unavailable";
                return false;
            }

            string canonical = path.ToString();
            if (canonical.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)
                || canonical.StartsWith(@"\\.\", StringComparison.OrdinalIgnoreCase))
            {
                error = "unc_or_device_path";
                return false;
            }

            if (canonical.StartsWith(@"\\?\", StringComparison.Ordinal))
            {
                canonical = canonical.Substring(4);
            }

            if (canonical.Length < 3 || !char.IsLetter(canonical[0]) || canonical[1] != ':' || canonical[2] != '\\')
            {
                error = "canonical_path_not_local_drive";
                return false;
            }

            if (!GetFileInformationByHandle(handle, out ByHandleFileInformation info))
            {
                error = "file_identity_unavailable";
                return false;
            }

            string fileId = string.Format(
                System.Globalization.CultureInfo.InvariantCulture,
                "{0:x8}:{1:x8}{2:x8}",
                info.VolumeSerialNumber,
                info.FileIndexHigh,
                info.FileIndexLow);
            identity = new TargetFileIdentity(canonical, fileId);
            return true;
        }

        public PublisherVerificationResult VerifyPublisher(SafeFileHandle handle, string canonicalPath, string sha256)
        {
            int result = VerifyFileSignature(handle, canonicalPath);
            if (result == 0)
            {
                try
                {
                    // WinVerifyTrust requires pcwszFilePath even when hFile is supplied.
                    // The retained handle was opened with FileShare.Read (denying write/delete)
                    // on the canonical path derived from that same handle, pinning the object
                    // for the trust check; signer metadata extraction still reopens the path.
#pragma warning disable SYSLIB0057 // Win32 signed-PE certificate extraction; no portable replacement exists for CreateFromSignedFile.
                    using X509Certificate certificate = X509Certificate.CreateFromSignedFile(canonicalPath);
#pragma warning restore SYSLIB0057
                    using X509Certificate2 certificate2 = new X509Certificate2(certificate);
                    string publisher = certificate2.GetNameInfo(X509NameType.SimpleName, false);
                    if (string.IsNullOrWhiteSpace(publisher))
                    {
                        publisher = certificate2.Subject;
                    }

                    return new PublisherVerificationResult(TargetPublisherStatus.Trusted, publisher, certificate2.Thumbprint);
                }
                catch (CryptographicException)
                {
                    // Trusted by WinVerifyTrust but no embedded signer certificate: catalog-signed file.
                    return new PublisherVerificationResult(TargetPublisherStatus.CatalogSigned);
                }
                catch (Exception exception) when (exception is IOException || exception is NotSupportedException || exception is UnauthorizedAccessException)
                {
                    return new PublisherVerificationResult(TargetPublisherStatus.Unavailable, error: "publisher_certificate_unavailable");
                }
            }

            if (result == TrustENoSignature)
            {
                return new PublisherVerificationResult(TargetPublisherStatus.Unsigned, error: "unsigned");
            }

            return new PublisherVerificationResult(TargetPublisherStatus.InvalidSignature, error: "invalid_signature");
        }

        private static int VerifyFileSignature(SafeFileHandle handle, string canonicalPath)
        {
            IntPtr fileInfoPtr = IntPtr.Zero;
            IntPtr trustDataPtr = IntPtr.Zero;
            bool addedReference = false;
            try
            {
                handle.DangerousAddRef(ref addedReference);
                WinTrustFileInfo fileInfo = new WinTrustFileInfo
                {
                    cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                    pcwszFilePath = canonicalPath,
                    hFile = handle.DangerousGetHandle(), // NOSONAR: AddRef keeps the retained handle alive for the synchronous WinVerifyTrust call.
                    pgKnownSubject = IntPtr.Zero,
                };
                fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                WinTrustData trustData = new WinTrustData
                {
                    cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                    dwUIChoice = WtdUiNone,
                    fdwRevocationChecks = WtdRevokeNone,
                    dwUnionChoice = WtdChoiceFile,
                    pFile = fileInfoPtr,
                    dwStateAction = WtdStateActionVerify,
                };
                trustDataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
                Marshal.StructureToPtr(trustData, trustDataPtr, false);

                Guid action = GenericVerifyV2;
                int result = WinVerifyTrust(IntPtr.Zero, ref action, trustDataPtr);

                WinTrustData closeData = Marshal.PtrToStructure<WinTrustData>(trustDataPtr);
                closeData.dwStateAction = WtdStateActionClose;
                Marshal.StructureToPtr(closeData, trustDataPtr, false);
                WinVerifyTrust(IntPtr.Zero, ref action, trustDataPtr);
                return result;
            }
            finally
            {
                if (addedReference)
                {
                    handle.DangerousRelease();
                }

                if (trustDataPtr != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(trustDataPtr);
                }

                if (fileInfoPtr != IntPtr.Zero)
                {
                    Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPtr);
                    Marshal.FreeHGlobal(fileInfoPtr);
                }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileTime
        {
            public uint LowDateTime;
            public uint HighDateTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ByHandleFileInformation
        {
            public uint FileAttributes;
            public FileTime CreationTime;
            public FileTime LastAccessTime;
            public FileTime LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WinTrustFileInfo
        {
            public uint cbStruct;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string? pcwszFilePath;

            public IntPtr hFile;

            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WinTrustData
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation lpFileInformation);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWVTData);
    }
}
