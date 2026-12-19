namespace Sudolet.IntegrationTests
{
    using System;
    using System.IO;
    using System.Linq;
    using System.Security.AccessControl;
    using System.Security.Principal;
    using Xunit;

    public sealed class EncryptedSettingsIntegrationTests
    {
        [WindowsIntegrationFact]
        public void Storage_directory_is_private_to_system_and_administrators()
        {
            EncryptedSettings.EnsureSecureStorage();
            string directory = Path.GetDirectoryName(EncryptedSettings.SettingsFilePath)!;
            DirectorySecurity security = new DirectoryInfo(directory).GetAccessControl();
            SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();

            Assert.NotEmpty(rules);
            Assert.All(rules, rule =>
            {
                Assert.True(rule.IsInherited == false || rule.IdentityReference.Equals(system) || rule.IdentityReference.Equals(admins));
                SecurityIdentifier? sid = rule.IdentityReference as SecurityIdentifier;
                Assert.True(sid != null && (sid.Equals(system) || sid.Equals(admins)));
                Assert.Equal(AccessControlType.Allow, rule.AccessControlType);
            });
        }

        [WindowsIntegrationFact]
        public void Save_is_atomic_creates_backup_and_round_trips()
        {
            EncryptedSettings.EnsureSecureStorage();
            SecurityIdentifier synthetic = new SecurityIdentifier("S-1-5-21-1-2-3-9001");
            try
            {
                EncryptedSettings settings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                settings.RemoveUser(synthetic);
                settings.AddUser(synthetic, "TEST\\Synthetic", DateTime.UtcNow.AddMinutes(5), null);
                settings.AddUser(synthetic, "TEST\\Synthetic", DateTime.UtcNow.AddMinutes(10), null);

                EncryptedSettings reloaded = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                Assert.True(reloaded.ContainsSID(synthetic));
                Assert.True(File.Exists(EncryptedSettings.SettingsFilePath + ".bak"));
                Assert.False(File.Exists(EncryptedSettings.SettingsFilePath + ".tmp"));
            }
            finally
            {
                if (File.Exists(EncryptedSettings.SettingsFilePath))
                {
                    EncryptedSettings cleanup = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    cleanup.RemoveUser(synthetic);
                }
            }
        }

        [WindowsIntegrationFact]
        public void Corrupt_main_list_recovers_from_backup()
        {
            EncryptedSettings.EnsureSecureStorage();
            SecurityIdentifier synthetic = new SecurityIdentifier("S-1-5-21-1-2-3-9002");
            try
            {
                EncryptedSettings settings = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                settings.RemoveUser(synthetic);
                settings.AddUser(synthetic, "TEST\\Synthetic", DateTime.UtcNow.AddMinutes(5), null);
                settings.AddUser(synthetic, "TEST\\Synthetic", DateTime.UtcNow.AddMinutes(10), null);
                Assert.True(File.Exists(EncryptedSettings.SettingsFilePath + ".bak"));

                File.WriteAllBytes(EncryptedSettings.SettingsFilePath, new byte[] { 1, 2, 3, 4 });
                EncryptedSettings recovered = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                Assert.True(recovered.ContainsSID(synthetic));
                recovered.RemoveUser(synthetic);
            }
            finally
            {
                string backup = EncryptedSettings.SettingsFilePath + ".bak";
                if (File.Exists(backup))
                {
                    File.Delete(backup);
                }

                if (File.Exists(EncryptedSettings.SettingsFilePath))
                {
                    EncryptedSettings cleanup = new EncryptedSettings(EncryptedSettings.SettingsFilePath);
                    cleanup.RemoveUser(synthetic);
                }
            }
        }
    }
}
