namespace Sudolet.UI
{
    using System;
    using System.Net;
    using System.Runtime.InteropServices;
    using System.Security.Principal;
    using System.Text;
    using Sudolet.UI.Core;

    internal static class NativeCredentialPrompt
    {
        private const int Logon32ProviderDefault = 0;
        private const int Logon32LogonNetwork = 3;
        private const uint CredUiWinEnumerateCurrentUser = 0x200;

        [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredPackAuthenticationBuffer(
            int flags,
            string userName,
            string password,
            IntPtr packedCredentials,
            ref int packedCredentialsSize);

        [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredUnPackAuthenticationBuffer(
            int flags,
            IntPtr authBuffer,
            uint authBufferSize,
            StringBuilder userName,
            ref int maxUserName,
            StringBuilder domainName,
            ref int maxDomainName,
            StringBuilder password,
            ref int maxPassword);

        [DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int CredUIPromptForWindowsCredentials(
            ref CredUiInfo info,
            int authError,
            ref uint authPackage,
            IntPtr inAuthBuffer,
            int inAuthBufferSize,
            out IntPtr outAuthBuffer,
            out uint outAuthBufferSize,
            ref bool save,
            uint flags);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LogonUser(
            string username,
            string domain,
            IntPtr password,
            int logonType,
            int logonProvider,
            ref IntPtr token);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static bool Authenticate(IntPtr ownerHandle)
        {
            string expectedUser;
            SecurityIdentifier? expectedSid;
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                expectedUser = identity.Name;
                expectedSid = identity.User;
            }

            if (expectedSid == null)
            {
                return false;
            }

            int errorCode = 0;

            while (true)
            {
                NetworkCredential? credentials = Prompt(ownerHandle, expectedUser, errorCode, out int promptResult);
                if (credentials == null || promptResult != 0)
                {
                    return false;
                }

                errorCode = ValidateCredentials(credentials, expectedSid);
                if (errorCode == 0)
                {
                    return true;
                }
            }
        }

        private static NetworkCredential? Prompt(IntPtr ownerHandle, string userName, int errorCode, out int result)
        {
            CredUiInfo info = new CredUiInfo
            {
                cbSize = Marshal.SizeOf<CredUiInfo>(),
                hwndParent = ownerHandle,
                pszMessageText = UiStrings.CredentialsPrompt,
                pszCaptionText = UiStrings.CredentialsTitle,
                hbmBanner = IntPtr.Zero,
            };

            uint authPackage = 0;
            bool save = false;
            IntPtr inputBuffer = IntPtr.Zero;
            int inputSize = 0;

            try
            {
                if (!string.IsNullOrEmpty(userName))
                {
                    inputSize = 1024;
                    inputBuffer = Marshal.AllocCoTaskMem(inputSize);
                    if (!CredPackAuthenticationBuffer(0, userName, string.Empty, inputBuffer, ref inputSize))
                    {
                        Marshal.FreeCoTaskMem(inputBuffer);
                        inputBuffer = IntPtr.Zero;
                        inputSize = 0;
                    }
                }

                result = CredUIPromptForWindowsCredentials(
                    ref info,
                    errorCode,
                    ref authPackage,
                    inputBuffer,
                    inputSize,
                    out IntPtr outputBuffer,
                    out uint outputSize,
                    ref save,
                    CredUiWinEnumerateCurrentUser);

                if (result != 0 || outputBuffer == IntPtr.Zero || outputSize == 0)
                {
                    if (outputBuffer != IntPtr.Zero)
                    {
                        Marshal.FreeCoTaskMem(outputBuffer);
                    }

                    return null;
                }

                try
                {
                    StringBuilder username = new StringBuilder(1);
                    StringBuilder domain = new StringBuilder(1);
                    StringBuilder password = new StringBuilder(1);
                    int maxUsername = username.Length;
                    int maxDomain = domain.Length;
                    int maxPassword = password.Length;

                    if (!CredUnPackAuthenticationBuffer(0, outputBuffer, outputSize, username, ref maxUsername, domain, ref maxDomain, password, ref maxPassword))
                    {
                        username = new StringBuilder(maxUsername);
                        domain = new StringBuilder(maxDomain);
                        password = new StringBuilder(maxPassword);
                        if (!CredUnPackAuthenticationBuffer(0, outputBuffer, outputSize, username, ref maxUsername, domain, ref maxDomain, password, ref maxPassword))
                        {
                            return null;
                        }
                    }

                    return new NetworkCredential(username.ToString(), password.ToString(), domain.ToString());
                }
                finally
                {
                    if (outputBuffer != IntPtr.Zero)
                    {
                        Marshal.FreeCoTaskMem(outputBuffer);
                    }
                }
            }
            finally
            {
                if (inputBuffer != IntPtr.Zero)
                {
                    Marshal.FreeCoTaskMem(inputBuffer);
                }
            }
        }

        private static int ValidateCredentials(NetworkCredential credentials, SecurityIdentifier? expectedSid)
        {
            string userName = credentials.UserName;
            string domain = credentials.Domain;
            if (string.IsNullOrEmpty(domain) && userName.IndexOf('\\') >= 0)
            {
                int slashIndex = userName.IndexOf('\\');
                domain = userName.Substring(0, slashIndex);
                userName = userName.Substring(slashIndex + 1);
            }

            IntPtr tokenHandle = IntPtr.Zero;
            IntPtr passwordPtr = IntPtr.Zero;
            int error = 0;
            try
            {
                passwordPtr = Marshal.SecureStringToGlobalAllocUnicode(credentials.SecurePassword);
                bool success = LogonUser(userName, domain, passwordPtr, Logon32LogonNetwork, Logon32ProviderDefault, ref tokenHandle);
                if (!success)
                {
                    error = Marshal.GetLastWin32Error();
                }
                else if (tokenHandle != IntPtr.Zero)
                {
                    using (WindowsIdentity authenticated = new WindowsIdentity(tokenHandle))
                    {
                        if ((authenticated.User == null) || (expectedSid == null) || !authenticated.User.Equals(expectedSid))
                        {
                            error = 1326;
                        }
                    }
                }
            }
            finally
            {
                if (passwordPtr != IntPtr.Zero)
                {
                    Marshal.ZeroFreeGlobalAllocUnicode(passwordPtr);
                }

                if (tokenHandle != IntPtr.Zero)
                {
                    CloseHandle(tokenHandle);
                }
            }

            return error;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CredUiInfo
        {
            public int cbSize;

            public IntPtr hwndParent;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string pszMessageText;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string pszCaptionText;

            public IntPtr hbmBanner;
        }
    }
}
