namespace Sudolet.IntegrationTests
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.IO.Pipes;
    using System.Linq;
    using System.Security.Principal;
    using System.Text;
    using System.Text.Json;
    using System.Threading;
    using System.Threading.Tasks;
    using Sudolet;
    using Sudolet.Targeting;
    using Xunit;

    public sealed class LaunchAuditIntegrationTests
    {
        private static readonly PipeAccessRights ClientAccess =
            PipeAccessRights.ReadData |
            PipeAccessRights.WriteData |
            PipeAccessRights.ReadAttributes |
            PipeAccessRights.ReadPermissions |
            PipeAccessRights.Synchronize;

        private sealed class TrustingServerVerifier : IServerVerifier
        {
            public void Verify(NamedPipeClientStream pipe)
            {
            }
        }

        [WindowsIntegrationFact]
        public void Audit_requires_authorization_before_inspection_or_audit_write()
        {
            EnsureAuditPrerequisites();
            using LocalUserFixture user = new LocalUserFixture();
            SecurityIdentifier userSid = LocalUserFixture.GetTokenUserSid(
                LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive));
            string[]? previousDenied = Settings.LocalDeniedEntities;
            string pipeName = NewPipeName();
            string target = CreateReadableTarget();
            string auditFile = LaunchAuditPath();
            long before = File.Exists(auditFile) ? new FileInfo(auditFile).Length : 0;
            try
            {
                Settings.LocalDeniedEntities = new[] { userSid.Value };
                using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
                server.Start();
                using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());

                SudoletPipeException? error = null;
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () =>
                    {
                        try
                        {
                            RunWithRetry(() => client.AuditLaunchTarget(target));
                        }
                        catch (SudoletPipeException exception)
                        {
                            error = exception;
                        }
                    });

                Assert.NotNull(error);
                Assert.Equal("not_authorized", error!.ErrorCode);
                long after = File.Exists(auditFile) ? new FileInfo(auditFile).Length : 0;
                Assert.Equal(before, after);
            }
            finally
            {
                Settings.LocalDeniedEntities = previousDenied ?? Array.Empty<string>();
                DeleteTarget(target);
            }
        }

        [WindowsIntegrationFact]
        public void Audit_checks_file_access_with_caller_token_and_writes_protected_record()
        {
            EnsureAuditPrerequisites();
            using LocalUserFixture user = new LocalUserFixture();
            string pipeName = NewPipeName();
            string target = CreateProtectedTarget();
            string auditFile = LaunchAuditPath();
            try
            {
                using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
                server.Start();
                using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());
                int linesBefore = File.Exists(auditFile) ? File.ReadAllLines(auditFile).Length : 0;

                bool accepted = false;
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () => RunWithRetry(() => accepted = client.AuditLaunchTarget(target)));

                LaunchAuditHealth health = server.GetLaunchAuditHealth();
                Assert.True(health.ServiceIdentityChecks >= 1);
                Assert.Equal(0, health.ImpersonationLeaks);
                int linesAfter = File.Exists(auditFile) ? File.ReadAllLines(auditFile).Length : 0;
                Assert.True(
                    linesAfter > linesBefore,
                    string.Format(
                        System.Globalization.CultureInfo.InvariantCulture,
                        "No new JSONL record was written; accepted={0} eventLogFailures={1} auditFileFailures={2} lastError={3}",
                        accepted,
                        health.EventLogWriteFailures,
                        health.AuditFileWriteFailures,
                        health.LastAuditFileError));
                Assert.True(accepted);
                Assert.True(File.Exists(auditFile));
                JsonElement record = ReadLastAuditRecord(auditFile, target);
                Assert.Equal("target_unreadable", record.GetProperty("hashStatus").GetString());
                Assert.Equal("unknown", record.GetProperty("wouldDecision").GetString());
                Assert.Equal("inspection_failed", record.GetProperty("reason").GetString());
                Assert.False(record.GetProperty("enforced").GetBoolean());
                Assert.False(record.TryGetProperty("userName", out _));
                Assert.False(record.TryGetProperty("commandLine", out _));

                bool healthy = false;
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () => RunWithRetry(() => healthy = client.UserIsAuthorizedLocally()));
                Assert.True(healthy);
            }
            finally
            {
                DeleteTarget(target);
            }
        }

        [WindowsIntegrationFact]
        public void Audit_rejects_restricted_and_remote_callers_without_audit_write()
        {
            EnsureAuditPrerequisites();
            using LocalUserFixture user = new LocalUserFixture();
            string pipeName = NewPipeName();
            string target = CreateReadableTarget();
            string auditFile = LaunchAuditPath();
            long before = File.Exists(auditFile) ? new FileInfo(auditFile).Length : 0;
            IntPtr interactive = LocalUserFixture.LogonToken(
                user.UserName,
                user.Password,
                LocalUserFixture.Logon32LogonInteractive);
            IntPtr restricted = LocalUserFixture.CreateRestricted(interactive);
            try
            {
                using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
                server.Start();
                using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());

                Exception? restrictedError = null;
                LocalUserFixture.RunAs(restricted, () =>
                {
                    restrictedError = Assert.ThrowsAny<Exception>(
                        () => RunWithRetry(() => client.AuditLaunchTarget(target)));
                });
                SudoletPipeException? restrictedPipeError = restrictedError as SudoletPipeException;
                Assert.NotNull(restrictedPipeError);
                Assert.Equal("restricted_token", restrictedPipeError!.ErrorCode);

                Exception? remoteError = null;
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonNetwork),
                    () =>
                    {
                        remoteError = Assert.ThrowsAny<Exception>(
                            () => RunWithRetry(() => client.AuditLaunchTarget(target)));
                    });
                Assert.True(
                    remoteError is UnauthorizedAccessException
                        || (remoteError is SudoletPipeException pipeError && pipeError.ErrorCode == "interactive_local_logon_required"),
                    "Unexpected exception: " + remoteError);

                long after = File.Exists(auditFile) ? new FileInfo(auditFile).Length : 0;
                Assert.Equal(before, after);
            }
            finally
            {
                LocalUserFixture.RunAs(interactive, () => { });
                DeleteTarget(target);
            }
        }

        [WindowsIntegrationFact]
        public void Audit_rate_limits_per_caller_without_breaking_other_requests()
        {
            EnsureAuditPrerequisites();
            using LocalUserFixture user = new LocalUserFixture();
            string pipeName = NewPipeName();
            string target = CreateReadableTarget();
            DateTimeOffset fixedWindow = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);
            try
            {
                using AdminGroupPipeServer server = new AdminGroupPipeServer(
                    pipeName,
                    new LaunchAuditService(),
                    new LaunchAuditRateLimiter(() => fixedWindow));
                server.Start();
                using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());

                for (int index = 0; index < LaunchAuditRateLimiter.MaximumRequestsPerCaller; index++)
                {
                    LocalUserFixture.RunAs(
                        LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                        () => RunWithRetry(() => client.AuditLaunchTarget(target)));
                }

                SudoletPipeException? error = null;
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () =>
                    {
                        try
                        {
                            RunWithRetry(() => client.AuditLaunchTarget(target));
                        }
                        catch (SudoletPipeException exception)
                        {
                            error = exception;
                        }
                    });

                Assert.NotNull(error);
                Assert.Equal("rate_limited", error!.ErrorCode);

                bool healthy = false;
                RunWithRetry(() => healthy = client.UserIsAuthorizedLocally());
                Assert.True(healthy);
            }
            finally
            {
                DeleteTarget(target);
            }
        }

        [WindowsIntegrationFact]
        public async Task Audit_missing_malformed_and_oversized_requests_fail_safely()
        {
            EnsureAuditPrerequisites();
            string pipeName = NewPipeName();
            string auditFile = LaunchAuditPath();
            using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
            server.Start();

            string missing = await SendRawAsync(pipeName, "{\"v\":1,\"method\":\"AuditLaunchTarget\"}\n");
            Assert.Contains("invalid_request", missing, StringComparison.Ordinal);

            string malformed = await SendRawAsync(pipeName, "{not-json\n");
            Assert.Contains("invalid_request", malformed, StringComparison.Ordinal);

            string oversized = await SendRawAsync(
                pipeName,
                "{\"v\":1,\"method\":\"AuditLaunchTarget\",\"targetPath\":\"" + new string('a', 5000) + "\"}\n");
            Assert.Contains("request_too_large", oversized, StringComparison.Ordinal);

            string longPath = @"C:\" + new string('b', LaunchTargetInspector.MaximumPathLength + 10) + ".exe";
            using LocalUserFixture user = new LocalUserFixture();
            using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());
            bool accepted = false;
            LocalUserFixture.RunAs(
                LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                () => RunWithRetry(() => accepted = client.AuditLaunchTarget(longPath)));

            Assert.True(accepted);
            JsonElement record = ReadLastAuditRecord(auditFile, "unsupported_path");
            Assert.Equal("unknown", record.GetProperty("targetPath").GetString());
            Assert.Equal("unsupported_path", record.GetProperty("hashStatus").GetString());
            Assert.Equal("unknown", record.GetProperty("wouldDecision").GetString());
            Assert.False(record.TryGetProperty("arguments", out _));
        }

        [WindowsIntegrationFact]
        public async Task Audit_concurrent_requests_leave_impersonation_and_server_healthy()
        {
            EnsureAuditPrerequisites();
            using LocalUserFixture user = new LocalUserFixture();
            string pipeName = NewPipeName();
            string target = CreateReadableTarget();
            try
            {
                using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
                server.Start();

                const int Requests = 6;
                Task[] tasks = new Task[Requests];
                for (int index = 0; index < Requests; index++)
                {
                    tasks[index] = Task.Run(() =>
                    {
                        using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());
                        LocalUserFixture.RunAs(
                            LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                            () => RunWithRetry(() => client.AuditLaunchTarget(target)));
                    });
                }

                await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(30));

                bool healthy = false;
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () => RunWithRetry(() => healthy = IsClientHealthy(pipeName)));
                Assert.True(healthy);
            }
            finally
            {
                DeleteTarget(target);
            }
        }

        [WindowsIntegrationFact]
        public void Audit_rotates_protected_jsonl_and_bounds_backups()
        {
            EnsureAuditPrerequisites();
            using LocalUserFixture user = new LocalUserFixture();
            string pipeName = NewPipeName();
            string target = CreateReadableTarget();
            string auditFile = LaunchAuditPath();
            try
            {
                File.WriteAllBytes(auditFile, new byte[LaunchAuditLogFile.MaximumFileBytes + 1]);
                for (int index = 1; index <= LaunchAuditLogFile.MaximumBackups; index++)
                {
                    File.WriteAllText(auditFile + "." + index, "backup-" + index);
                }

                using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
                server.Start();
                using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());
                bool accepted = false;
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () => RunWithRetry(() => accepted = client.AuditLaunchTarget(target)));

                Assert.True(accepted);
                Assert.Equal(LaunchAuditLogFile.MaximumFileBytes + 1, new FileInfo(auditFile + ".1").Length);
                Assert.Equal("backup-4", File.ReadAllText(auditFile + ".5"));
                Assert.Equal("backup-1", File.ReadAllText(auditFile + ".2"));
                Assert.False(File.Exists(auditFile + ".6"));
                JsonElement record = ReadLastAuditRecord(auditFile, target);
                Assert.Equal("ok", record.GetProperty("hashStatus").GetString());
            }
            finally
            {
                DeleteTarget(target);
                DeleteFileIfExists(auditFile);
                for (int index = 1; index <= LaunchAuditLogFile.MaximumBackups; index++)
                {
                    DeleteFileIfExists(auditFile + "." + index);
                }
            }
        }

        [WindowsIntegrationFact]
        public void Audit_global_rate_limit_applies_across_callers()
        {
            EnsureAuditPrerequisites();
            using LocalUserFixture user1 = new LocalUserFixture();
            using LocalUserFixture user2 = new LocalUserFixture();
            using LocalUserFixture user3 = new LocalUserFixture();
            using LocalUserFixture user4 = new LocalUserFixture();
            string pipeName = NewPipeName();
            string longPath = @"C:\" + new string('g', LaunchTargetInspector.MaximumPathLength + 10) + ".exe";
            LaunchAuditService auditService = new LaunchAuditService(_ => true, _ => true);
            DateTimeOffset fixedWindow = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);
            using AdminGroupPipeServer server = new AdminGroupPipeServer(
                pipeName,
                auditService,
                new LaunchAuditRateLimiter(() => fixedWindow));
            server.Start();
            using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());

            foreach (LocalUserFixture user in new[] { user1, user2, user3 })
            {
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () =>
                    {
                        for (int index = 0; index < LaunchAuditRateLimiter.MaximumRequestsPerCaller; index++)
                        {
                            RunWithRetry(() => client.AuditLaunchTarget(longPath));
                        }
                    });
            }

            SudoletPipeException? error = null;
            LocalUserFixture.RunAs(
                LocalUserFixture.LogonToken(user4.UserName, user4.Password, LocalUserFixture.Logon32LogonInteractive),
                () =>
                {
                    try
                    {
                        RunWithRetry(() => client.AuditLaunchTarget(longPath));
                    }
                    catch (SudoletPipeException exception)
                    {
                        error = exception;
                    }
                });

            Assert.NotNull(error);
            Assert.Equal("rate_limited", error!.ErrorCode);
            LaunchAuditHealth health = server.GetLaunchAuditHealth();
            Assert.True(health.RateLimitedRequests >= 1);
        }

        [WindowsIntegrationFact]
        public void Audit_both_sinks_failing_returns_false_and_counts_failures()
        {
            EnsureAuditPrerequisites();
            using LocalUserFixture user = new LocalUserFixture();
            string pipeName = NewPipeName();
            string target = CreateReadableTarget();
            try
            {
                LaunchAuditService auditService = new LaunchAuditService(_ => false, _ => false);
                using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName, auditService, new LaunchAuditRateLimiter());
                server.Start();
                using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());

                bool result = true;
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () => RunWithRetry(() => result = client.AuditLaunchTarget(target)));

                Assert.False(result);
                LaunchAuditHealth health = server.GetLaunchAuditHealth();
                Assert.Equal(1, health.EventLogWriteFailures);
                Assert.Equal(1, health.AuditFileWriteFailures);
                Assert.Equal(0, health.AcceptedRecords);
                Assert.True(health.ServiceIdentityChecks >= 1);
                Assert.Equal(0, health.ImpersonationLeaks);
            }
            finally
            {
                DeleteTarget(target);
            }
        }

        [WindowsIntegrationFact]
        public async Task Inspection_runner_timeout_and_shutdown_dispose_safely()
        {
            string pipeName = NewPipeName();
            using NamedPipeServerStream serverPipe = new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);
            using NamedPipeClientStream clientPipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            Task connection = serverPipe.WaitForConnectionAsync();
            clientPipe.Connect(3000);
            await connection.WaitAsync(TimeSpan.FromSeconds(5));

            using CancellationTokenSource shutdown = new CancellationTokenSource();
            LaunchTargetInspectionRunner runner = new LaunchTargetInspectionRunner(
                shutdown.Token,
                TimeSpan.FromMilliseconds(20),
                (handle, path, token) =>
                {
                    Thread.Sleep(80);
                    return LaunchTargetInspection.Failure(path, "inspection_failed");
                });
            LaunchTargetInspection timeoutResult = await runner.InspectAsync(serverPipe, @"C:\Tools\app.exe");
            Assert.Equal("timeout", timeoutResult.Error);
            Assert.Equal(1, runner.AbandonedInspections);
            await Task.Delay(150);
            Assert.Equal(0, runner.ActiveInspections);

            using CancellationTokenSource shutdownSecond = new CancellationTokenSource();
            LaunchTargetInspectionRunner shutdownRunner = new LaunchTargetInspectionRunner(
                shutdownSecond.Token,
                TimeSpan.FromSeconds(5),
                (handle, path, token) =>
                {
                    Thread.Sleep(80);
                    return LaunchTargetInspection.Failure(path, "inspection_failed");
                });
            Task<LaunchTargetInspection> pending = shutdownRunner.InspectAsync(serverPipe, @"C:\Tools\app.exe");
            await Task.Delay(20);
            shutdownSecond.Cancel();
            LaunchTargetInspection shutdownResult = await pending;
            Assert.Equal("service_stopping", shutdownResult.Error);
            await Task.Delay(150);
            Assert.Equal(0, shutdownRunner.ActiveInspections);
        }

        private static bool IsClientHealthy(string pipeName)
        {
            using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());
            return client.UserIsAuthorizedLocally();
        }

        private static void EnsureAuditPrerequisites()
        {
            try
            {
                ApplicationLog.CreateSource();
            }
            catch (Exception)
            {
                // Best effort; the protected JSONL sink still accepts the record.
            }

            EncryptedSettings.EnsureSecureStorage();
        }

        private static string NewPipeName()
        {
            return "Sudolet.Test." + Guid.NewGuid().ToString("N");
        }

        private static string LaunchAuditPath()
        {
            return Path.Combine(Path.GetDirectoryName(EncryptedSettings.SettingsFilePath)!, "launch-audit.jsonl");
        }

        private static void DeleteFileIfExists(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch (Exception)
            {
                // Best effort cleanup for a disposable test file.
            }
        }

        private static string CreateReadableTarget()
        {
            string path = Path.Combine(Path.GetTempPath(), "sudolet-read-" + Guid.NewGuid().ToString("N") + ".exe");
            File.WriteAllBytes(path, new byte[] { 0x4D, 0x5A, 1, 2, 3 });
            return path;
        }

        private static string CreateProtectedTarget()
        {
            string directory = Path.GetDirectoryName(EncryptedSettings.SettingsFilePath)!;
            string path = Path.Combine(directory, "launch-test-" + Guid.NewGuid().ToString("N") + ".exe");
            File.WriteAllBytes(path, new byte[] { 0x4D, 0x5A, 4, 5, 6 });
            return path;
        }

        private static void DeleteTarget(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch (Exception)
            {
                // Best effort cleanup for a disposable test file.
            }
        }

        private static JsonElement ReadLastAuditRecord(string auditFile, string expectedText)
        {
            List<string> observed = new List<string>();
            foreach (string candidate in File.ReadAllLines(auditFile).Reverse())
            {
                using JsonDocument document = JsonDocument.Parse(candidate);
                JsonElement root = document.RootElement;
                string? targetPath = root.TryGetProperty("targetPath", out JsonElement pathElement) ? pathElement.GetString() : null;
                string? hashStatus = root.TryGetProperty("hashStatus", out JsonElement hashElement) ? hashElement.GetString() : null;
                bool matched = expectedText == "unsupported_path"
                    ? string.Equals(hashStatus, "unsupported_path", StringComparison.OrdinalIgnoreCase)
                    : string.Equals(targetPath, expectedText, StringComparison.OrdinalIgnoreCase);
                if (matched)
                {
                    return root.Clone();
                }

                if (observed.Count < 5)
                {
                    observed.Add((targetPath ?? "<missing>") + ":" + (hashStatus ?? "<missing>"));
                }
            }

            throw new InvalidOperationException("No matching launch audit record for '" + expectedText + "'; observed tail: " + string.Join(" | ", observed));
        }

        private static void RunWithRetry(Action action)
        {
            Exception? last = null;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    action();
                    return;
                }
                catch (Exception exception) when (exception is IOException || exception is TimeoutException)
                {
                    last = exception;
                    Thread.Sleep(200);
                }
            }

            throw last ?? new InvalidOperationException("Pipe operation failed.");
        }

        private static async Task<string> SendRawAsync(string pipeName, string payload)
        {
            using NamedPipeClientStream pipe = new NamedPipeClientStream(
                ".",
                pipeName,
                ClientAccess,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Impersonation,
                HandleInheritability.None);
            pipe.Connect(3000);
            byte[] bytes = Encoding.UTF8.GetBytes(payload);
            await pipe.WriteAsync(bytes, 0, bytes.Length).WaitAsync(TimeSpan.FromSeconds(5));
            await pipe.FlushAsync().WaitAsync(TimeSpan.FromSeconds(5));
            return await ReadLineAsync(pipe);
        }

        private static async Task<string> ReadLineAsync(Stream stream)
        {
            using MemoryStream collected = new MemoryStream();
            byte[] buffer = new byte[512];
            while (true)
            {
                int read = await stream.ReadAsync(buffer, 0, buffer.Length).WaitAsync(TimeSpan.FromSeconds(5));
                if (read == 0)
                {
                    break;
                }

                int newline = Array.IndexOf(buffer, (byte)'\n', 0, read);
                collected.Write(buffer, 0, newline >= 0 ? newline : read);
                if (newline >= 0)
                {
                    break;
                }
            }

            return Encoding.UTF8.GetString(collected.ToArray());
        }
    }
}
