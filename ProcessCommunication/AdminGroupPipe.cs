//
// Copyright 2026, KeyWindow contributors.
// Based on Make Me Admin, Copyright 2010-2025 Sinclair Community College.
// Licensed under the GNU General Public License, version 3.
//

namespace KeyWindow
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.IO.Pipes;
    using System.Runtime.InteropServices;
    using System.Security.AccessControl;
    using System.Security.Principal;
    using System.Text;
    using System.Text.Json;
    using System.Threading;
    using System.Threading.Tasks;

    internal sealed class PipeRequest
    {
        public string Method { get; set; }
        public int? Reason { get; set; }
    }

    internal sealed class PipeResponse
    {
        public bool Ok { get; set; }
        public bool Result { get; set; }
        public string Error { get; set; }
    }

    /// <summary>
    /// Secure local-only named pipe server replacing the .NET Framework WCF endpoint.
    /// </summary>
    public sealed class AdminGroupPipeServer : IDisposable
    {
        public const string PipeName = "KeyWindow.AdminGroup";
        private const int MaxInstances = 16;
        private const int BufferSize = 65536;

        private readonly CancellationTokenSource cancellation = new CancellationTokenSource();
        private readonly AdminGroupManipulator manipulator = new AdminGroupManipulator();
        private Task acceptLoop;
        private bool disposed;

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool ImpersonateNamedPipeClient(IntPtr hNamedPipe);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool RevertToSelf();

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        public void Start()
        {
            if (this.acceptLoop != null)
            {
                return;
            }

            this.acceptLoop = Task.Run(() => this.AcceptLoopAsync(this.cancellation.Token));
        }

        public void Stop()
        {
            if (this.disposed)
            {
                return;
            }

            this.disposed = true;
            this.cancellation.Cancel();
            try
            {
                this.acceptLoop?.Wait(TimeSpan.FromSeconds(3));
            }
            catch (AggregateException)
            {
            }
            catch (Exception)
            {
            }
            this.cancellation.Dispose();
        }

        public void Dispose()
        {
            this.Stop();
        }

        private static NamedPipeServerStream CreatePipe()
        {
            PipeSecurity security = new PipeSecurity();
            SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            SecurityIdentifier interactive = new SecurityIdentifier("S-1-5-4");
            security.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(admins, PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(interactive, PipeAccessRights.ReadWrite, AccessControlType.Allow));

            return NamedPipeServerStreamAcl.Create(
                PipeName,
                PipeDirection.InOut,
                MaxInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.WriteThrough,
                BufferSize,
                BufferSize,
                security);
        }

        private async Task AcceptLoopAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                NamedPipeServerStream pipe = null;
                try
                {
                    pipe = CreatePipe();
                    await pipe.WaitForConnectionAsync(token).ConfigureAwait(false);
                    NamedPipeServerStream connected = pipe;
                    pipe = null;
                    _ = Task.Run(() => this.HandleClientAsync(connected));
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception exception)
                {
                    ApplicationLog.WriteEvent(
                        "Admin pipe accept failed: " + exception.Message,
                        EventID.DebugMessage,
                        EventLogEntryType.Warning);
                    try
                    {
                        await Task.Delay(500, token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
                finally
                {
                    pipe?.Dispose();
                }
            }
        }

        private static bool IsInteractiveClient(WindowsIdentity identity)
        {
            if (identity == null || identity.Groups == null)
            {
                return false;
            }

            SecurityIdentifier interactive = new SecurityIdentifier("S-1-5-4");
            foreach (IdentityReference group in identity.Groups)
            {
                try
                {
                    if (group.Translate(typeof(SecurityIdentifier)).Equals(interactive))
                    {
                        return true;
                    }
                }
                catch (Exception)
                {
                }
            }

            return false;
        }

        private async Task HandleClientAsync(NamedPipeServerStream pipe)
        {
            using (pipe)
            using (StreamReader reader = new StreamReader(pipe, new UTF8Encoding(false), false, 8192, true))
            using (StreamWriter writer = new StreamWriter(pipe, new UTF8Encoding(false), 8192, true) { AutoFlush = true })
            {
                PipeResponse response = new PipeResponse();
                WindowsIdentity identity = null;
                bool impersonating = false;
                try
                {
                    string line = await reader.ReadLineAsync().ConfigureAwait(false);
                    if (string.IsNullOrWhiteSpace(line) || line.Length > 16384)
                    {
                        throw new InvalidOperationException("Invalid request.");
                    }

                    PipeRequest request = JsonSerializer.Deserialize<PipeRequest>(line, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                    if (request == null || string.IsNullOrWhiteSpace(request.Method))
                    {
                        throw new InvalidOperationException("Invalid request method.");
                    }

                    if (!ImpersonateNamedPipeClient(pipe.SafePipeHandle.DangerousGetHandle()))
                    {
                        throw new InvalidOperationException("Unable to identify pipe client.");
                    }
                    impersonating = true;
                    identity = WindowsIdentity.GetCurrent();
                    if (!IsInteractiveClient(identity))
                    {
                        throw new UnauthorizedAccessException("Local interactive logon required.");
                    }

                    bool result = this.Dispatch(request, identity);
                    response.Ok = true;
                    response.Result = result;
                }
                catch (Exception exception)
                {
                    response.Ok = false;
                    response.Error = exception.Message;
                }
                finally
                {
                    if (impersonating)
                    {
                        RevertToSelf();
                    }
                    identity?.Dispose();
                }

                try
                {
                    string payload = JsonSerializer.Serialize(response);
                    await writer.WriteLineAsync(payload).ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
            }
        }

        private bool Dispatch(PipeRequest request, WindowsIdentity identity)
        {
            switch (request.Method)
            {
                case "AddUserToAdministratorsGroup":
                    this.manipulator.AddUserToAdministratorsGroup(identity, null);
                    return true;
                case "RemoveUserFromAdministratorsGroup":
                    if (!request.Reason.HasValue || !Enum.IsDefined(typeof(RemovalReason), request.Reason.Value))
                    {
                        throw new ArgumentException("Invalid removal reason.");
                    }
                    this.manipulator.RemoveUserFromAdministratorsGroup(identity, (RemovalReason)request.Reason.Value);
                    return true;
                case "UserIsInList":
                    return this.manipulator.UserIsInList(identity);
                case "UserSessionIsInList":
                    if (!request.Reason.HasValue)
                    {
                        throw new ArgumentException("Missing session id.");
                    }
                    return this.manipulator.UserSessionIsInList(request.Reason.Value);
                case "UserIsAuthorizedLocally":
                    return this.manipulator.UserIsAuthorizedLocally(identity);
                case "UserIsAuthorizedRemotely":
                    return false;
                default:
                    throw new InvalidOperationException("Unknown method.");
            }
        }
    }

    /// <summary>
    /// Named pipe client implementing the UI-facing admin-group interface.
    /// </summary>
    public sealed class AdminGroupClient : IAdminGroup, IDisposable
    {
        private const int ConnectTimeoutMilliseconds = 3000;
        private readonly string pipeName;

        public AdminGroupClient(string pipeName = AdminGroupPipeServer.PipeName)
        {
            this.pipeName = pipeName;
        }

        public void AddUserToAdministratorsGroup()
        {
            this.Call("AddUserToAdministratorsGroup", null);
        }

        public void RemoveUserFromAdministratorsGroup(RemovalReason reason)
        {
            this.Call("RemoveUserFromAdministratorsGroup", (int)reason);
        }

        public bool UserIsInList()
        {
            return this.Call("UserIsInList", null);
        }

        public bool UserSessionIsInList(int sessionID)
        {
            return this.Call("UserSessionIsInList", sessionID);
        }

        public bool UserIsAuthorizedLocally()
        {
            return this.Call("UserIsAuthorizedLocally", null);
        }

        public bool UserIsAuthorizedRemotely()
        {
            return this.Call("UserIsAuthorizedRemotely", null);
        }

        public void Dispose()
        {
        }

        private bool Call(string method, int? argument)
        {
            using (NamedPipeClientStream pipe = new NamedPipeClientStream(
                ".",
                this.pipeName,
                PipeDirection.InOut,
                PipeOptions.None,
                TokenImpersonationLevel.Impersonation))
            {
                pipe.Connect(ConnectTimeoutMilliseconds);
                using (StreamReader reader = new StreamReader(pipe, new UTF8Encoding(false), false, 8192, true))
                using (StreamWriter writer = new StreamWriter(pipe, new UTF8Encoding(false), 8192, true) { AutoFlush = true })
                {
                    PipeRequest request = new PipeRequest
                    {
                        Method = method,
                        Reason = argument,
                    };
                    writer.WriteLine(JsonSerializer.Serialize(request));
                    writer.Flush();
                    string line = reader.ReadLine();
                    if (string.IsNullOrWhiteSpace(line))
                    {
                        throw new IOException("Empty response from KeyWindow service.");
                    }
                    PipeResponse response = JsonSerializer.Deserialize<PipeResponse>(line, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                    if (response == null)
                    {
                        throw new IOException("Invalid response from KeyWindow service.");
                    }
                    if (!response.Ok)
                    {
                        throw new InvalidOperationException(response.Error ?? "KeyWindow service rejected the request.");
                    }
                    return response.Result;
                }
            }
        }
    }
}
