namespace Sudolet.UI
{
    using System;
    using System.Runtime.InteropServices;
    using System.Threading;
    using System.Threading.Tasks;
    using System.Windows;
    using System.Windows.Interop;
    using Sudolet.Targeting;
    using Sudolet.UI.Core;

    internal sealed class ShellLauncher : ILauncher
    {
        private const int ErrorCancelled = 1223;
        private const uint SeeMaskNoCloseProcess = 0x00000040;
        private const int SwShowNormal = 1;

        public Task<LaunchResult> LaunchAsync(LaunchRequest request, CancellationToken cancellationToken = default)
        {
            IntPtr ownerHandle = IntPtr.Zero;
            Window? owner = Application.Current?.MainWindow;
            if (owner != null)
            {
                ownerHandle = new WindowInteropHelper(owner).Handle;
            }

            return Task.Run(() => Launch(request, ownerHandle), cancellationToken);
        }

        private static LaunchResult Launch(LaunchRequest request, IntPtr ownerHandle)
        {
            if (!LaunchCommandBuilder.TryValidate(request, out _))
            {
                return LaunchResult.Failed;
            }

            try
            {
                LaunchCommand command = LaunchCommandBuilder.Build(request);
                SHELLEXECUTEINFO info = new SHELLEXECUTEINFO
                {
                    cbSize = Marshal.SizeOf<SHELLEXECUTEINFO>(),
                    fMask = SeeMaskNoCloseProcess,
                    hwnd = ownerHandle,
                    lpVerb = command.Verb,
                    lpFile = command.FileName,
                    lpParameters = string.IsNullOrEmpty(command.Arguments) ? null : command.Arguments,
                    nShow = SwShowNormal,
                };

                if (!ShellExecuteEx(ref info))
                {
                    int error = Marshal.GetLastWin32Error();
                    return error == ErrorCancelled ? LaunchResult.Cancelled : LaunchResult.Failed;
                }

                if (info.hProcess != IntPtr.Zero)
                {
                    CloseHandle(info.hProcess);
                }

                return LaunchResult.Launched;
            }
            catch (Exception)
            {
                return LaunchResult.Failed;
            }
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ShellExecuteEx(ref SHELLEXECUTEINFO executeInfo);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct SHELLEXECUTEINFO
        {
            public int cbSize;

            public uint fMask;

            public IntPtr hwnd;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string? lpVerb;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string? lpFile;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string? lpParameters;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string? lpDirectory;

            public int nShow;

            public IntPtr hInstApp;

            public IntPtr lpIDList;

            [MarshalAs(UnmanagedType.LPWStr)]
            public string? lpClass;

            public IntPtr hkeyClass;

            public uint dwHotKey;

            public IntPtr hIcon;

            public IntPtr hProcess;
        }
    }
}
