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
            try
            {
                using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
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
