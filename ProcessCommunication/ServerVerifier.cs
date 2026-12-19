//
// Copyright 2026, Sudolet contributors.
// Licensed under the GNU General Public License, version 3.
//

namespace Sudolet
{
    using System;
    using System.IO;
    using System.IO.Pipes;
    using System.Runtime.InteropServices;
    using System.Security.Principal;

    public interface IServerVerifier
    {
        void Verify(NamedPipeClientStream pipe);
    }

    /// <summary>
    /// Verifies that the named-pipe owner is SYSTEM. A standard user cannot create a
    /// kernel object owned by SYSTEM, so this prevents local named-pipe squatting.
    /// </summary>
    public sealed class SystemPipeOwnerVerifier : IServerVerifier
    {
        private const int SeKernelObject = 6;
        private const uint OwnerSecurityInformation = 0x00000001;
        private const string LocalSystemSid = "S-1-5-18";

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint GetSecurityInfo(
            IntPtr handle,
            int objectType,
            uint securityInfo,
            out IntPtr ownerSid,
            out IntPtr groupSid,
            out IntPtr dacl,
            out IntPtr sacl,
            out IntPtr securityDescriptor);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool ConvertSidToStringSid(IntPtr sid, out IntPtr sidString);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        public void Verify(NamedPipeClientStream pipe)
        {
            if (pipe == null)
            {
                throw new ArgumentNullException(nameof(pipe));
            }

            uint result = GetSecurityInfo(
                pipe.SafePipeHandle.DangerousGetHandle(),
                SeKernelObject,
                OwnerSecurityInformation,
                out IntPtr ownerSid,
                out IntPtr groupSid,
                out IntPtr dacl,
                out IntPtr sacl,
                out IntPtr securityDescriptor);

            if (result != 0 || ownerSid == IntPtr.Zero || securityDescriptor == IntPtr.Zero)
            {
                throw new IOException("Unable to verify the Sudolet pipe owner.");
            }

            try
            {
                if (!ConvertSidToStringSid(ownerSid, out IntPtr sidString) || sidString == IntPtr.Zero)
                {
                    throw new IOException("Unable to convert the Sudolet pipe owner SID.");
                }

                try
                {
                    string owner = Marshal.PtrToStringUni(sidString);
                    if (!string.Equals(owner, LocalSystemSid, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new IOException("The named pipe is not owned by SYSTEM.");
                    }
                }
                finally
                {
                    LocalFree(sidString);
                }
            }
            finally
            {
                LocalFree(securityDescriptor);
            }
        }
    }
}
