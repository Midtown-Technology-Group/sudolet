namespace Sudolet.IntegrationTests
{
    using System;
    using System.IO;
    using System.Security.Principal;
    using System.Threading;
    using Xunit;

    public sealed class ServiceEndToEndTests
    {
        private sealed class ServiceFactAttribute : FactAttribute
        {
            public ServiceFactAttribute()
            {
                if (!OperatingSystem.IsWindows())
                {
                    this.Skip = "Windows-only service end-to-end test.";
                }
                else if (!string.Equals(Environment.GetEnvironmentVariable("SUDOLET_RUN_SERVICE_E2E"), "1", StringComparison.Ordinal))
                {
                    this.Skip = "Set SUDOLET_RUN_SERVICE_E2E=1 with the Sudolet service installed.";
                }
            }
        }

        private static void RunWithRetry(Action action)
        {
            Exception? last = null;
            for (int attempt = 0; attempt < 15; attempt++)
            {
                try
                {
                    action();
                    return;
                }
                catch (Exception exception) when (exception is IOException || exception is TimeoutException)
                {
                    last = exception;
                    Thread.Sleep(500);
                }
            }

            throw last ?? new InvalidOperationException("Service pipe operation failed.");
        }

        [ServiceFact]
        [Trait("Category", "ServiceE2E")]
        public void Installed_system_service_grants_and_removes_standard_user_rights()
        {
            using LocalUserFixture user = new LocalUserFixture();
            SecurityIdentifier userSid = LocalUserFixture.GetTokenUserSid(
                LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive));
            using AdminGroupClient client = new AdminGroupClient();

            // Verifies SYSTEM pipe ownership and warms the client types before impersonation.
            bool authorizedAsCaller = false;
            RunWithRetry(() => authorizedAsCaller = client.UserIsAuthorizedLocally());
            Assert.True(authorizedAsCaller);

            ElevationStatus first = ElevationStatus.Failed;
            ElevationStatus second = ElevationStatus.Failed;
            bool removed = false;
            int trackedCount = 0;
            bool listedAfterGrant = false;
            bool listedAfterRemoval = true;
            try
            {
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () => RunWithRetry(() => first = client.AddUserToAdministratorsGroup("Service E2E test")));
                Assert.True(user.IsInAdministrators(user.UserName));
                EncryptedSettings afterFirst = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                Assert.True(afterFirst.ContainsSID(userSid));
                trackedCount = afterFirst.AddedUserSIDs.Length;

                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () => RunWithRetry(() => second = client.AddUserToAdministratorsGroup("Service E2E test")));
                Assert.Single(new EncryptedSettings(EncryptedSettings.SettingsFilePath).AddedUserSIDs);
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () => RunWithRetry(() => listedAfterGrant = client.UserIsInList()));

                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () => RunWithRetry(() => removed = client.RemoveUserFromAdministratorsGroup(RemovalReason.UserRequest)));
                Assert.False(user.IsInAdministrators(user.UserName));
                Assert.False(new EncryptedSettings(EncryptedSettings.SettingsFilePath).ContainsSID(userSid));
                LocalUserFixture.RunAs(
                    LocalUserFixture.LogonToken(user.UserName, user.Password, LocalUserFixture.Logon32LogonInteractive),
                    () => RunWithRetry(() => listedAfterRemoval = client.UserIsInList()));

                Assert.True(listedAfterGrant);
                Assert.False(listedAfterRemoval);
                Assert.Equal(ElevationStatus.Granted, first);
                Assert.Equal(ElevationStatus.Granted, second);
                Assert.Equal(1, trackedCount);
                Assert.True(removed);
            }
            finally
            {
                LocalUserFixture.RemoveFromAdministrators(user.UserName);
            }
        }
    }
}
