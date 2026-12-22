//
// Copyright 2026, Sudolet contributors.
// Based on Make Me Admin, Copyright 2010-2025 Sinclair Community College.
// Licensed under the GNU General Public License, version 3.
//

namespace Sudolet
{
    using System;
    using System.Collections.Concurrent;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.IO;
    using System.IO.Pipes;
    using System.Linq;
    using System.Runtime.InteropServices;
    using System.Security.AccessControl;
    using System.Security.Principal;
    using System.Text;
    using System.Text.Json;
    using System.Text.Json.Serialization;
    using System.Threading;
    using System.Threading.Tasks;
    using Microsoft.Win32.SafeHandles;
    using Sudolet.Targeting;

    internal sealed class PipeRequest
    {
        public int V { get; set; } = 1;

        public string Method { get; set; }

        public int? Reason { get; set; }

        public string ReasonText { get; set; }

        public string TargetPath { get; set; }
    }

    internal sealed class PipeResponse
    {
        public int V { get; set; } = 1;

        public bool Ok { get; set; }

        public bool Result { get; set; }

        public int? Status { get; set; }

        public string ErrorCode { get; set; }
    }

    [JsonSerializable(typeof(PipeRequest))]
    [JsonSerializable(typeof(PipeResponse))]
    internal partial class PipeJsonContext : JsonSerializerContext
    {
    }

    public sealed class SudoletPipeException : Exception
    {
        public SudoletPipeException(string errorCode)
            : base("Sudolet service rejected the request: " + errorCode)
        {
            this.ErrorCode = errorCode;
        }

        public string ErrorCode { get; }
    }

    /// <summary>
    /// Local-only named-pipe server replacing the .NET Framework WCF endpoint.
    /// Caller impersonation is captured as a snapshot and reverted before any
    /// privileged state change or registry/disk access runs as SYSTEM.
    /// </summary>
    public sealed class AdminGroupPipeServer : IDisposable
    {
        public const string PipeName = "Sudolet.AdminGroup";
        private const int MaxInstances = 16;
        private const int PreArmedInstances = 4;
        private const int BufferSize = 16384;
        private const int MaxRequestBytes = 4096;
        private const int RequestTimeoutMilliseconds = 2000;
        private const int TokenQueryAccess = 0x0008;
        private const int ErrorNoToken = 1008;

        private readonly string pipeName;
        private readonly CancellationTokenSource cancellation = new CancellationTokenSource();
        private readonly AdminGroupManipulator manipulator = new AdminGroupManipulator();
        private readonly LaunchAuditService launchAuditService;
        private readonly LaunchAuditRateLimiter launchRateLimiter;
        private readonly LaunchTargetInspectionRunner launchRunner;
        private readonly ConcurrentDictionary<int, Task> handlers = new ConcurrentDictionary<int, Task>();
        private Task acceptLoop;
        private int nextHandlerId;
        private bool disposed;
        private long serviceIdentityChecks;
        private long impersonationLeaks;

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool ImpersonateNamedPipeClient(IntPtr hNamedPipe);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool RevertToSelf();

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenThreadToken(IntPtr threadHandle, int desiredAccess, bool openAsSelf, out IntPtr tokenHandle);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentThread();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(IntPtr hNamedPipe, out uint clientProcessId);

        public AdminGroupPipeServer(string pipeName = PipeName)
            : this(pipeName, new LaunchAuditService(), new LaunchAuditRateLimiter())
        {
        }

        internal AdminGroupPipeServer(string pipeName, LaunchAuditService auditService, LaunchAuditRateLimiter rateLimiter)
        {
            if (string.IsNullOrWhiteSpace(pipeName) || pipeName.Length > 200)
            {
                throw new ArgumentException("A valid pipe name is required.", nameof(pipeName));
            }

            this.pipeName = pipeName;
            this.launchAuditService = auditService ?? throw new ArgumentNullException(nameof(auditService));
            this.launchRateLimiter = rateLimiter ?? throw new ArgumentNullException(nameof(rateLimiter));
            this.launchRunner = new LaunchTargetInspectionRunner(this.cancellation.Token);
        }

        public void Start()
        {
            if (this.acceptLoop != null)
            {
                return;
            }

            List<NamedPipeServerStream> initial = new List<NamedPipeServerStream>();
            try
            {
                for (int index = 0; index < PreArmedInstances; index++)
                {
                    initial.Add(CreatePipe(index == 0));
                }
            }
            catch
            {
                foreach (NamedPipeServerStream pipe in initial)
                {
                    pipe.Dispose();
                }
                this.disposed = true;
                this.cancellation.Dispose();
                throw;
            }

            this.acceptLoop = Task.WhenAll(initial.Select(pipe => this.AcceptWorkerAsync(pipe, this.cancellation.Token)));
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

            try
            {
                Task.WhenAll(this.handlers.Values).Wait(TimeSpan.FromSeconds(3));
            }
            catch (AggregateException)
            {
            }
            catch (Exception)
            {
            }

            if ((this.acceptLoop == null || this.acceptLoop.IsCompleted) && this.handlers.IsEmpty)
            {
                this.cancellation.Dispose();
            }
        }

        public void Dispose()
        {
            this.Stop();
        }

        public LaunchAuditHealth GetLaunchAuditHealth()
        {
            return new LaunchAuditHealth
            {
                AcceptedRecords = this.launchAuditService.AcceptedRecords,
                EventLogWriteFailures = this.launchAuditService.EventLogWriteFailures,
                AuditFileWriteFailures = this.launchAuditService.AuditFileWriteFailures,
                RulesLoadFailures = this.launchAuditService.RulesLoadFailures,
                RateLimitedRequests = this.launchRateLimiter.RejectedCount,
                AbandonedInspections = this.launchRunner.AbandonedInspections,
                ActiveInspections = this.launchRunner.ActiveInspections,
                ServiceIdentityChecks = Interlocked.Read(ref this.serviceIdentityChecks),
                ImpersonationLeaks = Interlocked.Read(ref this.impersonationLeaks),
                LastAuditFileError = this.launchAuditService.LastAuditFileError,
            };
        }

        private NamedPipeServerStream CreatePipe(bool firstInstance)
        {
            PipeSecurity security = new PipeSecurity();
            SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            SecurityIdentifier interactive = UserIdentitySnapshot.InteractiveSid;
            PipeAccessRights interactiveRights =
                PipeAccessRights.ReadData |
                PipeAccessRights.WriteData |
                PipeAccessRights.ReadAttributes |
                PipeAccessRights.ReadPermissions |
                PipeAccessRights.Synchronize;

            using (WindowsIdentity current = WindowsIdentity.GetCurrent())
            {
                if (current.IsSystem)
                {
                    security.SetOwner(system);
                }
            }

            security.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(admins, PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(interactive, interactiveRights, AccessControlType.Allow));

            PipeOptions options = PipeOptions.Asynchronous | PipeOptions.WriteThrough;
            if (firstInstance)
            {
                options |= PipeOptions.FirstPipeInstance;
            }

            return NamedPipeServerStreamAcl.Create(
                this.pipeName,
                PipeDirection.InOut,
                MaxInstances,
                PipeTransmissionMode.Byte,
                options,
                BufferSize,
                BufferSize,
                security);
        }

        private async Task AcceptWorkerAsync(NamedPipeServerStream initialPipe, CancellationToken token)
        {
            NamedPipeServerStream pipe = initialPipe;
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await pipe.WaitForConnectionAsync(token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    pipe.Dispose();
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (Exception exception)
                {
                    ApplicationLog.WriteEvent(
                        "Admin pipe accept failed: " + exception.Message,
                        EventID.DebugMessage,
                        EventLogEntryType.Warning);
                    pipe.Dispose();
                    await Task.Delay(250, token).ConfigureAwait(false);
                    pipe = await this.CreateReplacementPipeAsync(token).ConfigureAwait(false);
                    if (pipe == null)
                    {
                        break;
                    }
                    continue;
                }

                NamedPipeServerStream connected = pipe;
                pipe = null;
                int handlerId = Interlocked.Increment(ref this.nextHandlerId);
                Task handler = this.HandleClientAsync(connected);
                this.handlers[handlerId] = handler;
                _ = handler.ContinueWith(
                    _ => this.handlers.TryRemove(handlerId, out _),
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);

                pipe = await this.CreateReplacementPipeAsync(token).ConfigureAwait(false);
                if (pipe == null)
                {
                    break;
                }
            }

            pipe?.Dispose();
        }

        private async Task<NamedPipeServerStream> CreateReplacementPipeAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    return CreatePipe(false);
                }
                catch (Exception exception)
                {
                    ApplicationLog.WriteEvent(
                        "Admin pipe recreate failed: " + exception.Message,
                        EventID.DebugMessage,
                        EventLogEntryType.Warning);
                    try
                    {
                        await Task.Delay(500, token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return null;
                    }
                }
            }

            return null;
        }

        private static async Task<string> ReadBoundedLineAsync(Stream stream, int maxBytes, CancellationToken token)
        {
            byte[] buffer = new byte[1024];
            using (MemoryStream collected = new MemoryStream())
            {
                while (true)
                {
                    int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), token).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    int newline = Array.IndexOf(buffer, (byte)'\n', 0, read);
                    int copyCount = newline >= 0 ? newline : read;
                    if (collected.Length + copyCount > maxBytes)
                    {
                        throw new InvalidDataException("request_too_large");
                    }

                    collected.Write(buffer, 0, copyCount);
                    if (newline >= 0)
                    {
                        break;
                    }
                }

                if (collected.Length == 0)
                {
                    throw new InvalidDataException("empty_request");
                }

                return Encoding.UTF8.GetString(collected.GetBuffer(), 0, (int)collected.Length).Trim();
            }
        }

        private static bool TryCaptureClientProcessId(NamedPipeServerStream pipe, out int processId)
        {
            processId = 0;
            try
            {
                uint nativeProcessId;
                if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out nativeProcessId))
                {
                    return false;
                }

                processId = checked((int)nativeProcessId);
                return processId > 0;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private async Task HandleClientAsync(NamedPipeServerStream pipe)
        {
            using (pipe)
            {
                PipeResponse response = await this.ProcessClientAsync(pipe).ConfigureAwait(false);
                await WriteResponseAsync(pipe, response).ConfigureAwait(false);
            }
        }

        private async Task<PipeResponse> ProcessClientAsync(NamedPipeServerStream pipe)
        {
            PipeResponse response = new PipeResponse();
            try
            {
                string line;
                using (CancellationTokenSource timeout = new CancellationTokenSource(RequestTimeoutMilliseconds))
                {
                    line = await ReadBoundedLineAsync(pipe, MaxRequestBytes, timeout.Token).ConfigureAwait(false);
                }

                PipeRequest request = JsonSerializer.Deserialize(line, PipeJsonContext.Default.PipeRequest);
                await this.DispatchClientRequestAsync(pipe, request, response).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                response.ErrorCode = "request_timeout";
            }
            catch (JsonException)
            {
                response.ErrorCode = "invalid_request";
            }
            catch (SudoletPipeException exception)
            {
                response.ErrorCode = exception.ErrorCode;
            }
            catch (InvalidDataException exception)
            {
                response.ErrorCode = exception.Message;
            }
            catch (Exception exception)
            {
                response.ErrorCode = "internal_error";
                ApplicationLog.WriteEvent(
                    string.Format("Admin pipe handler failed: {0}: {1}", exception.GetType().Name, exception.Message),
                    EventID.DebugMessage,
                    EventLogEntryType.Error);
            }

            return response;
        }

        private static async Task WriteResponseAsync(NamedPipeServerStream pipe, PipeResponse response)
        {
            try
            {
                byte[] payload = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(response, PipeJsonContext.Default.PipeResponse) + "\n");
                using (CancellationTokenSource timeout = new CancellationTokenSource(RequestTimeoutMilliseconds))
                {
                    await pipe.WriteAsync(payload.AsMemory(0, payload.Length), timeout.Token).ConfigureAwait(false);
                    await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);
                }
            }
            catch (Exception exception)
            {
                System.Diagnostics.Debug.WriteLine("Admin pipe response write failed: " + exception.GetType().Name);
            }
        }

        private async Task DispatchClientRequestAsync(NamedPipeServerStream pipe, PipeRequest request, PipeResponse response)
        {
            if (!IsValidRequest(request))
            {
                response.ErrorCode = "invalid_request";
                return;
            }

            if (!TryCaptureClientProcessId(pipe, out _))
            {
                response.ErrorCode = "untrusted_client";
                return;
            }

            UserIdentitySnapshot snapshot = CaptureClientIdentity(pipe);
            if (snapshot == null)
            {
                response.ErrorCode = "untrusted_client";
                return;
            }

            string identityError = GetIdentityError(snapshot);
            if (identityError.Length > 0)
            {
                response.ErrorCode = identityError;
                return;
            }

            if (string.Equals(request.Method, "AuditLaunchTarget", StringComparison.Ordinal))
            {
                await this.AuditLaunchTargetAsync(pipe, request, snapshot, response).ConfigureAwait(false);
                return;
            }

            this.Dispatch(request, snapshot, response);
            response.Ok = true;
        }

        private static bool IsValidRequest(PipeRequest request)
        {
            if (request == null || request.V != 1 || string.IsNullOrWhiteSpace(request.Method))
            {
                return false;
            }

            return !string.Equals(request.Method, "AuditLaunchTarget", StringComparison.Ordinal)
                || !string.IsNullOrWhiteSpace(request.TargetPath);
        }

        private static string GetIdentityError(UserIdentitySnapshot snapshot)
        {
            if (!snapshot.IsInteractive || snapshot.IsRemoteInteractive)
            {
                return "interactive_local_logon_required";
            }

            return snapshot.IsRestricted ? "restricted_token" : string.Empty;
        }

        private async Task AuditLaunchTargetAsync(NamedPipeServerStream pipe, PipeRequest request, UserIdentitySnapshot snapshot, PipeResponse response)
        {
            if (!this.manipulator.UserIsAuthorizedLocally(snapshot))
            {
                response.ErrorCode = "not_authorized";
                return;
            }

            if (!this.launchRateLimiter.TryAcquire(snapshot.UserSid.Value))
            {
                response.ErrorCode = "rate_limited";
                return;
            }

            LaunchTargetInspection inspection;
            if (LaunchTargetInspector.TryValidateLaunchPath(request.TargetPath, out string normalizedPath, out string validationError))
            {
                inspection = await this.launchRunner.InspectAsync(pipe, normalizedPath).ConfigureAwait(false);
            }
            else
            {
                inspection = LaunchTargetInspection.Failure(null, validationError);
            }

            EnsureServiceIdentity();
            LaunchAuditResult result = this.launchAuditService.Audit(inspection);
            response.Result = result.Accepted;
            response.Ok = true;
        }

        private void EnsureServiceIdentity()
        {
            if (!RevertToSelf())
            {
                Environment.FailFast("Sudolet failed to revert client impersonation.");
            }

            if (IsCurrentThreadImpersonating())
            {
                Interlocked.Increment(ref this.impersonationLeaks);
                Environment.FailFast("Sudolet client impersonation remained active before audit work.");
            }

            Interlocked.Increment(ref this.serviceIdentityChecks);
        }

        private static bool IsCurrentThreadImpersonating()
        {
            if (OpenThreadToken(GetCurrentThread(), TokenQueryAccess, true, out IntPtr tokenHandle))
            {
                CloseHandle(tokenHandle);
                return true;
            }

            return Marshal.GetLastWin32Error() != ErrorNoToken;
        }

        private static UserIdentitySnapshot CaptureClientIdentity(NamedPipeServerStream pipe)
        {
            bool impersonating = false;
            try
            {
                if (!ImpersonateNamedPipeClient(pipe.SafePipeHandle.DangerousGetHandle()))
                {
                    return null;
                }

                impersonating = true;
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    return UserIdentitySnapshot.Capture(identity);
                }
            }
            catch (Exception)
            {
                return null;
            }
            finally
            {
                if (impersonating && !RevertToSelf())
                {
                    Environment.FailFast("Sudolet failed to revert client impersonation.");
                }
            }
        }

        private void Dispatch(PipeRequest request, UserIdentitySnapshot identity, PipeResponse response)
        {
            switch (request.Method)
            {
                case "AddUserToAdministratorsGroup":
                    ElevationStatus status = this.manipulator.AddUserToAdministratorsGroup(identity, request.ReasonText, null);
                    response.Status = (int)status;
                    response.Result = status == ElevationStatus.Granted;
                    break;
                case "RemoveUserFromAdministratorsGroup":
                    if (!request.Reason.HasValue || request.Reason.Value != (int)RemovalReason.UserRequest)
                    {
                        throw new SudoletPipeException("invalid_reason");
                    }
                    response.Result = this.manipulator.RemoveUserFromAdministratorsGroup(identity, RemovalReason.UserRequest);
                    break;
                case "UserIsInList":
                    response.Result = this.manipulator.UserIsInList(identity);
                    break;
                case "UserIsAuthorizedLocally":
                    response.Result = this.manipulator.UserIsAuthorizedLocally(identity);
                    break;
                default:
                    throw new SudoletPipeException("unknown_method");
            }
        }
    }

    /// <summary>
    /// Named pipe client implementing the UI-facing admin-group interface.
    /// </summary>
    public sealed class AdminGroupClient : IAdminGroup, IDisposable
    {
        private const int ConnectTimeoutMilliseconds = 3000;
        private const int RequestTimeoutMilliseconds = 45000;
        private const int MaxResponseBytes = 4096;
        private static readonly PipeAccessRights ClientPipeAccess =
            PipeAccessRights.ReadData |
            PipeAccessRights.WriteData |
            PipeAccessRights.ReadAttributes |
            PipeAccessRights.ReadPermissions |
            PipeAccessRights.Synchronize;

        private readonly string pipeName;
        private readonly IServerVerifier serverVerifier;

        public AdminGroupClient(string pipeName = AdminGroupPipeServer.PipeName, IServerVerifier serverVerifier = null)
        {
            this.pipeName = pipeName;
            this.serverVerifier = serverVerifier ?? new SystemPipeOwnerVerifier();
        }

        public ElevationStatus AddUserToAdministratorsGroup(string reason)
        {
            PipeResponse response = this.Call("AddUserToAdministratorsGroup", null, reason);
            return response.Status.HasValue ? (ElevationStatus)response.Status.Value : ElevationStatus.Failed;
        }

        public bool RemoveUserFromAdministratorsGroup(RemovalReason reason)
        {
            return this.Call("RemoveUserFromAdministratorsGroup", (int)reason).Result;
        }

        public bool UserIsInList()
        {
            return this.Call("UserIsInList", null).Result;
        }

        public bool UserIsAuthorizedLocally()
        {
            return this.Call("UserIsAuthorizedLocally", null).Result;
        }

        public bool AuditLaunchTarget(string targetPath)
        {
            if (string.IsNullOrWhiteSpace(targetPath))
            {
                throw new ArgumentException("A target path is required.", nameof(targetPath));
            }

            return this.Call("AuditLaunchTarget", null, null, targetPath).Result;
        }

        public void Dispose()
        {
        }

        private static async Task<string> ReadBoundedResponseAsync(Stream stream, int maxBytes, CancellationToken token)
        {
            byte[] buffer = new byte[512];
            using (MemoryStream collected = new MemoryStream())
            {
                while (true)
                {
                    int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), token).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    int newline = Array.IndexOf(buffer, (byte)'\n', 0, read);
                    int copyCount = newline >= 0 ? newline : read;
                    if (collected.Length + copyCount > maxBytes)
                    {
                        throw new IOException("Sudolet service response too large.");
                    }

                    collected.Write(buffer, 0, copyCount);
                    if (newline >= 0)
                    {
                        break;
                    }
                }

                if (collected.Length == 0)
                {
                    throw new IOException("Empty response from Sudolet service.");
                }

                return Encoding.UTF8.GetString(collected.GetBuffer(), 0, (int)collected.Length).Trim();
            }
        }

        private PipeResponse Call(string method, int? argument, string reasonText = null, string targetPath = null)
        {
            using (NamedPipeClientStream pipe = new NamedPipeClientStream(
                ".",
                this.pipeName,
                ClientPipeAccess,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Impersonation,
                HandleInheritability.None))
            {
                pipe.Connect(ConnectTimeoutMilliseconds);
                this.serverVerifier.Verify(pipe);

                using (CancellationTokenSource timeout = new CancellationTokenSource(RequestTimeoutMilliseconds))
                {
                    PipeRequest request = new PipeRequest
                    {
                        V = 1,
                        Method = method,
                        Reason = argument,
                        ReasonText = reasonText,
                        TargetPath = targetPath,
                    };
                    byte[] payload = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(request, PipeJsonContext.Default.PipeRequest) + "\n");
                    pipe.WriteAsync(payload.AsMemory(0, payload.Length), timeout.Token).AsTask().GetAwaiter().GetResult();
                    pipe.FlushAsync(timeout.Token).GetAwaiter().GetResult();

                    string line = ReadBoundedResponseAsync(pipe, MaxResponseBytes, timeout.Token).GetAwaiter().GetResult();
                    PipeResponse response = JsonSerializer.Deserialize(line, PipeJsonContext.Default.PipeResponse);
                    if (response == null || response.V != 1)
                    {
                        throw new IOException("Invalid response from Sudolet service.");
                    }

                    if (!response.Ok)
                    {
                        throw new SudoletPipeException(response.ErrorCode ?? "unknown_error");
                    }

                    return response;
                }
            }
        }
    }
}
