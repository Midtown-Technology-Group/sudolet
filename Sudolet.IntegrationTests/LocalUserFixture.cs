namespace Sudolet.IntegrationTests
{
    using System;
    using System.Runtime.InteropServices;
    using System.Security.Principal;
    using Microsoft.Win32.SafeHandles;

    internal sealed class LocalUserFixture : IDisposable
    {
        public const int Logon32LogonInteractive = 2;
        public const int Logon32LogonNetwork = 3;
        public const int Logon32LogonBatch = 4;
        private const int Logon32ProviderDefault = 0;
        private const uint DisableMaxPrivilege = 0x00000001;
        private const uint UserPrivUser = 1;
        private const uint UserFlagsScript = 1;
        private const uint ErrorMemberInAlias = 1378;
        private const uint ErrorMemberNotInAlias = 1376;

        private bool disposed;

        public LocalUserFixture()
        {
            this.UserName = "SudoletTest" + Guid.NewGuid().ToString("N").Substring(0, 8);
            this.Password = "Sl!" + Guid.NewGuid().ToString("N") + "a9Z";
            USER_INFO_1 info = new USER_INFO_1
            {
                name = this.UserName,
                password = this.Password,
                passwordAge = 0,
                privilege = UserPrivUser,
                homeDir = null,
                comment = "Temporary Sudolet integration-test account.",
                flags = UserFlagsScript,
                scriptPath = null,
            };

            uint result = NetUserAdd(null, 1, ref info, out _);
            if (result != 0)
            {
                throw new InvalidOperationException("NetUserAdd failed with error " + result + ".");
            }
        }

        public string UserName { get; }

        public string Password { get; }

        public static IntPtr LogonToken(string userName, string password, int logonType)
        {
            if (!LogonUser(userName, ".", password, logonType, Logon32ProviderDefault, out IntPtr token))
            {
                throw new InvalidOperationException("LogonUser failed with error " + Marshal.GetLastWin32Error() + ".");
            }

            return token;
        }

        public static IntPtr CreateRestricted(IntPtr token)
        {
            if (!CreateRestrictedToken(token, DisableMaxPrivilege, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out IntPtr restricted))
            {
                throw new InvalidOperationException("CreateRestrictedToken failed with error " + Marshal.GetLastWin32Error() + ".");
            }

            return restricted;
        }

        public static void RunAs(IntPtr token, Action action)
        {
            using (SafeAccessTokenHandle safeToken = new SafeAccessTokenHandle(token))
            {
                WindowsIdentity.RunImpersonated(safeToken, action);
            }
        }

        public static void AddToAdministrators(string userName)
        {
            LOCALGROUP_MEMBERS_INFO_3 info = new LOCALGROUP_MEMBERS_INFO_3 { domainandname = userName };
            uint result = NetLocalGroupAddMembers(null, "Administrators", 3, ref info, 1);
            if (result != 0 && result != ErrorMemberInAlias)
            {
                throw new InvalidOperationException("NetLocalGroupAddMembers failed with error " + result + ".");
            }
        }

        public static void RemoveFromAdministrators(string userName)
        {
            LOCALGROUP_MEMBERS_INFO_3 info = new LOCALGROUP_MEMBERS_INFO_3 { domainandname = userName };
            uint result = NetLocalGroupDelMembers(null, "Administrators", 3, ref info, 1);
            if (result != 0 && result != ErrorMemberNotInAlias)
            {
                // Best effort cleanup.
            }
        }

        public bool IsInAdministrators(string userName)
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                uint result = NetLocalGroupGetMembers(null, "Administrators", 3, out buffer, -1, out uint entriesRead, out _, out _);
                if (result != 0)
                {
                    return false;
                }

                int pointerSize = IntPtr.Size;
                for (int i = 0; i < entriesRead; i++)
                {
                    IntPtr entry = IntPtr.Add(buffer, i * pointerSize);
                    IntPtr namePointer = Marshal.ReadIntPtr(entry);
                    string? member = Marshal.PtrToStringUni(namePointer);
                    if (member != null && (member.Equals(userName, StringComparison.OrdinalIgnoreCase) || member.EndsWith("\\" + userName, StringComparison.OrdinalIgnoreCase)))
                    {
                        return true;
                    }
                }

                return false;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    NetApiBufferFree(buffer);
                }
            }
        }

        public void Dispose()
        {
            if (this.disposed)
            {
                return;
            }

            this.disposed = true;
            RemoveFromAdministrators(this.UserName);
            NetUserDel(null, this.UserName);
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct USER_INFO_1
        {
            [MarshalAs(UnmanagedType.LPWStr)]
            public string name;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string password;

            public uint passwordAge;

            public uint privilege;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string? homeDir;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string? comment;

            public uint flags;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string? scriptPath;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct LOCALGROUP_MEMBERS_INFO_3
        {
            [MarshalAs(UnmanagedType.LPWStr)]
            public string domainandname;
        }

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint NetUserAdd(string? servername, int level, ref USER_INFO_1 buffer, out uint parameterError);

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint NetUserDel(string? servername, string username);

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint NetLocalGroupAddMembers(string? servername, string groupname, int level, ref LOCALGROUP_MEMBERS_INFO_3 buffer, int totalEntries);

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint NetLocalGroupDelMembers(string? servername, string groupname, int level, ref LOCALGROUP_MEMBERS_INFO_3 buffer, int totalEntries);

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern uint NetLocalGroupGetMembers(string? servername, string groupname, int level, out IntPtr buffer, int prefmaxlen, out uint entriesRead, out uint totalEntries, out IntPtr resumeHandle);

        [DllImport("netapi32.dll")]
        private static extern uint NetApiBufferFree(IntPtr buffer);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LogonUser(
            string userName,
            string domain,
            string password,
            int logonType,
            int logonProvider,
            out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CreateRestrictedToken(
            IntPtr existingTokenHandle,
            uint flags,
            uint disableSidCount,
            IntPtr sidsToDisable,
            uint deletePrivilegeCount,
            IntPtr privilegesToDelete,
            uint restrictedSidCount,
            IntPtr sidsToRestrict,
            out IntPtr newTokenHandle);
    }
}
