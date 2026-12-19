namespace Sudolet.IntegrationTests
{
    using System;
    using System.Diagnostics;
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

        private bool disposed;

        public LocalUserFixture()
        {
            this.UserName = "SudoletTest" + Guid.NewGuid().ToString("N").Substring(0, 8);
            this.Password = "Sl!" + Guid.NewGuid().ToString("N") + "a9Z";
            RunNet($"user \"{this.UserName}\" \"{this.Password}\" /add /expires:never");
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
            RunNet($"localgroup Administrators \"{userName}\" /add");
        }

        public static void RemoveFromAdministrators(string userName)
        {
            RunNet($"localgroup Administrators \"{userName}\" /delete", ignoreFailure: true);
        }

        public bool IsInAdministrators(string userName)
        {
            ProcessStartInfo startInfo = new ProcessStartInfo("cmd.exe", "/c net localgroup Administrators")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            using (Process? process = Process.Start(startInfo))
            {
                if (process == null)
                {
                    return false;
                }

                string output = process.StandardOutput.ReadToEnd();
                process.WaitForExit();
                return output.IndexOf(userName, StringComparison.OrdinalIgnoreCase) >= 0;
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
            RunNet($"user \"{this.UserName}\" /delete", ignoreFailure: true);
        }

        private static void RunNet(string arguments, bool ignoreFailure = false)
        {
            ProcessStartInfo startInfo = new ProcessStartInfo("cmd.exe", "/c net " + arguments)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            using (Process? process = Process.Start(startInfo))
            {
                if (process == null)
                {
                    if (!ignoreFailure)
                    {
                        throw new InvalidOperationException("Unable to start net.exe.");
                    }

                    return;
                }

                process.WaitForExit();
                if (process.ExitCode != 0 && !ignoreFailure)
                {
                    throw new InvalidOperationException("net " + arguments.Split(' ')[0] + " failed with exit code " + process.ExitCode + ".");
                }
            }
        }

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
