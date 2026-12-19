namespace Sudolet.IntegrationTests
{
    using System;
    using System.IO;
    using System.IO.Pipes;
    using System.Security.Principal;
    using System.Threading;
    using Xunit;

    public sealed class PipeIntegrationTests
    {
        private sealed class TrustingServerVerifier : IServerVerifier
        {
            public void Verify(NamedPipeClientStream pipe)
            {
            }
        }

        private static string NewPipeName()
        {
            return "Sudolet.Test." + Guid.NewGuid().ToString("N");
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

        [WindowsIntegrationFact]
        public void Interactive_local_user_can_query_authorization_over_pipe()
        {
            using LocalUserFixture user = new LocalUserFixture();
            string pipeName = NewPipeName();
            using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
            server.Start();

            IntPtr token = LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive);
            bool? authorized = null;
            LocalUserFixture.RunAs(token, () =>
            {
                using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());
                RunWithRetry(() => authorized = client.UserIsAuthorizedLocally());
            });

            Assert.True(authorized);
        }

        [WindowsIntegrationFact]
        public void Network_logon_token_is_rejected()
        {
            using LocalUserFixture user = new LocalUserFixture();
            string pipeName = NewPipeName();
            using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
            server.Start();

            IntPtr token = LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonNetwork);
            SudoletPipeException? error = null;
            LocalUserFixture.RunAs(token, () =>
            {
                using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());
                error = Assert.Throws<SudoletPipeException>(() => RunWithRetry(() => client.UserIsAuthorizedLocally()));
            });

            Assert.NotNull(error);
            Assert.Equal("interactive_local_logon_required", error!.ErrorCode);
        }

        [WindowsIntegrationFact]
        public void Restricted_token_is_rejected()
        {
            using LocalUserFixture user = new LocalUserFixture();
            string pipeName = NewPipeName();
            using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
            server.Start();

            IntPtr interactive = LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive);
            IntPtr restricted = LocalUserFixture.CreateRestricted(interactive);
            try
            {
                SudoletPipeException? error = null;
                LocalUserFixture.RunAs(restricted, () =>
                {
                    using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());
                    error = Assert.Throws<SudoletPipeException>(() => RunWithRetry(() => client.UserIsAuthorizedLocally()));
                });

                Assert.NotNull(error);
                Assert.Equal("restricted_token", error!.ErrorCode);
            }
            finally
            {
                LocalUserFixture.RunAs(interactive, () => { });
            }
        }

        [WindowsIntegrationFact]
        public void Pipe_owner_verifier_rejects_non_system_runner_server()
        {
            using (WindowsIdentity current = WindowsIdentity.GetCurrent())
            {
                if (current.IsSystem)
                {
                    return;
                }
            }

            string pipeName = NewPipeName();
            using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
            server.Start();

            using AdminGroupClient client = new AdminGroupClient(pipeName);
            IOException error = Assert.Throws<IOException>(() => RunWithRetry(() => client.UserIsAuthorizedLocally()));
            Assert.Contains("SYSTEM", error.Message, StringComparison.OrdinalIgnoreCase);
        }

        [WindowsIntegrationFact]
        public void Standard_user_can_grant_once_tracked_and_remove_own_rights()
        {
            EnsureEventSource();
            using LocalUserFixture user = new LocalUserFixture();
            SecurityIdentifier userSid = (SecurityIdentifier)new NTAccount(".", user.UserName).Translate(typeof(SecurityIdentifier));
            string pipeName = NewPipeName();
            using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
            server.Start();

            IntPtr token = LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive);
            ElevationStatus first = ElevationStatus.Failed;
            ElevationStatus second = ElevationStatus.Failed;
            DateTime? firstExpiry = null;
            DateTime? secondExpiry = null;
            int trackedCount = 0;
            bool removed = false;
            try
            {
                LocalUserFixture.RunAs(token, () =>
                {
                    using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());
                    RunWithRetry(() => first = client.AddUserToAdministratorsGroup("Install test software"));
                    Assert.True(user.IsInAdministrators(user.UserName));

                    EncryptedSettings afterFirst = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    Assert.True(afterFirst.ContainsSID(userSid));
                    firstExpiry = afterFirst.GetExpirationTime(userSid);
                    trackedCount = afterFirst.AddedUserSIDs.Length;

                    RunWithRetry(() => second = client.AddUserToAdministratorsGroup("Install test software"));
                    EncryptedSettings afterSecond = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    secondExpiry = afterSecond.GetExpirationTime(userSid);
                    Assert.Single(afterSecond.AddedUserSIDs);
                    Assert.Equal(firstExpiry, secondExpiry);

                    RunWithRetry(() => removed = client.RemoveUserFromAdministratorsGroup(RemovalReason.UserRequest));
                    Assert.False(user.IsInAdministrators(user.UserName));
                    EncryptedSettings afterRemoval = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    Assert.False(afterRemoval.ContainsSID(userSid));
                });
            }
            finally
            {
                LocalUserFixture.RemoveFromAdministrators(user.UserName);
                if (File.Exists(EncryptedSettings.SettingsFilePath))
                {
                    EncryptedSettings cleanup = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    cleanup.RemoveUser(userSid);
                }
            }

            Assert.Equal(ElevationStatus.Granted, first);
            Assert.Equal(ElevationStatus.Granted, second);
            Assert.Equal(1, trackedCount);
            Assert.True(removed);
        }

        [WindowsIntegrationFact]
        public void Existing_untracked_admin_is_not_claimed_or_removed()
        {
            EnsureEventSource();
            using LocalUserFixture user = new LocalUserFixture();
            SecurityIdentifier userSid = (SecurityIdentifier)new NTAccount(".", user.UserName).Translate(typeof(SecurityIdentifier));
            LocalUserFixture.AddToAdministrators(user.UserName);
            string pipeName = NewPipeName();
            using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
            server.Start();

            IntPtr token = LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive);
            ElevationStatus status = ElevationStatus.Failed;
            bool removeResult = true;
            try
            {
                LocalUserFixture.RunAs(token, () =>
                {
                    using AdminGroupClient client = new AdminGroupClient(pipeName, new TrustingServerVerifier());
                    RunWithRetry(() => status = client.AddUserToAdministratorsGroup("Need admin"));
                    Assert.True(user.IsInAdministrators(user.UserName));
                    EncryptedSettings settings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    Assert.False(settings.ContainsSID(userSid));

                    RunWithRetry(() => removeResult = client.RemoveUserFromAdministratorsGroup(RemovalReason.UserRequest));
                    Assert.True(user.IsInAdministrators(user.UserName));
                });
            }
            finally
            {
                LocalUserFixture.RemoveFromAdministrators(user.UserName);
            }

            Assert.Equal(ElevationStatus.AlreadyAdmin, status);
            Assert.False(removeResult);
        }

        private static void EnsureEventSource()
        {
            try
            {
                ApplicationLog.CreateSource();
            }
            catch (Exception)
            {
            }
        }
    }
}
