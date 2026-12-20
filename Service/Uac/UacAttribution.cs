#nullable enable
namespace Sudolet
{
    using System;
    using System.Runtime.InteropServices;
    using System.Security.Principal;

    internal sealed class UacSessionAttribution
    {
        public string? UserName { get; set; }

        public string? UserSid { get; set; }

        public int? SessionId { get; set; }
    }

    internal static class UacAttribution
    {
        private const int WtsUserName = 5;
        private const int WtsDomainName = 7;
        private const uint InvalidSessionId = 0xFFFFFFFF;
        private const uint ScManagerConnect = 0x0001;
        private const uint ServiceQueryStatus = 0x0004;
        private const int ScStatusProcessInfo = 0;

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool WTSQuerySessionInformation(IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenService(IntPtr scManager, string serviceName, uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatusEx(IntPtr service, int infoLevel, out SERVICE_STATUS_PROCESS status, int bufferSize, out int bytesNeeded);

        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr handle);

        public static UacSessionAttribution GetActiveConsoleSession()
        {
            UacSessionAttribution result = new UacSessionAttribution();
            try
            {
                uint sessionId = WTSGetActiveConsoleSessionId();
                if (sessionId == InvalidSessionId || sessionId > int.MaxValue)
                {
                    return result;
                }

                result.SessionId = (int)sessionId;
                string? user = QuerySessionString((int)sessionId, WtsUserName);
                string? domain = QuerySessionString((int)sessionId, WtsDomainName);
                if (!string.IsNullOrWhiteSpace(user))
                {
                    result.UserName = string.IsNullOrWhiteSpace(domain) ? user : domain + "\\" + user;
                }

                SecurityIdentifier sid = LsaLogonSessions.LogonSessions.GetSidForSessionId((int)sessionId);
                if (sid != null)
                {
                    result.UserSid = sid.Value;
                }
            }
            catch (Exception)
            {
            }

            return result;
        }

        public static bool IsAppInfoProcess(int processId)
        {
            if (processId <= 0)
            {
                return false;
            }

            uint appInfoPid = GetServiceProcessId("Appinfo");
            return (appInfoPid != 0) && (appInfoPid == (uint)processId);
        }

        private static uint GetServiceProcessId(string serviceName)
        {
            IntPtr scm = IntPtr.Zero;
            IntPtr service = IntPtr.Zero;
            try
            {
                scm = OpenSCManager(null, null, ScManagerConnect);
                if (scm == IntPtr.Zero)
                {
                    return 0;
                }

                service = OpenService(scm, serviceName, ServiceQueryStatus);
                if (service == IntPtr.Zero)
                {
                    return 0;
                }

                int size = Marshal.SizeOf<SERVICE_STATUS_PROCESS>();
                if (!QueryServiceStatusEx(service, ScStatusProcessInfo, out SERVICE_STATUS_PROCESS status, size, out _))
                {
                    return 0;
                }

                return status.dwProcessId;
            }
            catch (Exception)
            {
                return 0;
            }
            finally
            {
                if (service != IntPtr.Zero)
                {
                    CloseServiceHandle(service);
                }

                if (scm != IntPtr.Zero)
                {
                    CloseServiceHandle(scm);
                }
            }
        }

        private static string? QuerySessionString(int sessionId, int infoClass)
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, infoClass, out buffer, out int bytes) || buffer == IntPtr.Zero || bytes <= 2)
                {
                    return null;
                }

                return Marshal.PtrToStringUni(buffer)?.TrimEnd('\0');
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    WTSFreeMemory(buffer);
                }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SERVICE_STATUS_PROCESS
        {
            public uint dwServiceType;
            public uint dwCurrentState;
            public uint dwControlsAccepted;
            public uint dwWin32ExitCode;
            public uint dwServiceSpecificExitCode;
            public uint dwCheckPoint;
            public uint dwWaitHint;
            public uint dwProcessId;
            public uint dwServiceFlags;
        }
    }
}
