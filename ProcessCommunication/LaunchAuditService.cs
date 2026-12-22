namespace Sudolet
{
    using System;
    using System.IO;
    using System.Text;
    using Sudolet.Policy;
    using Sudolet.Targeting;

    /// <summary>
    /// Audit-only shell-launcher target evaluation. File access inspection happens
    /// earlier under the captured caller token; rules, policy decisions and protected
    /// audit writes happen here as the service account.
    /// </summary>
    internal sealed class LaunchAuditService
    {
        private const long MaximumAuditFileBytes = 5L * 1024 * 1024;
        private const string AuditFileName = "launch-audit.jsonl";

        private readonly object rulesLock = new object();
        private UacRuleSet currentRules = UacRuleStore.CreateDefaultRuleSet();
        private DateTime lastRulesWriteUtc = DateTime.MinValue;
        private long lastRulesLength = -1;
        private DateTime lastRulesErrorLogUtc = DateTime.MinValue;

        public LaunchAuditService()
        {
            this.ReloadRules(force: true, logErrors: true);
        }

        public LaunchAuditRecord Audit(LaunchTargetInspection inspection)
        {
            LaunchTargetInspection effective = inspection ?? LaunchTargetInspection.Failure(null, "inspection_unavailable");
            UacRuleSet rules = this.GetCurrentRules();
            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(effective, rules, DateTimeOffset.UtcNow);
            WriteAuditRecord(record);
            return record;
        }

        private UacRuleSet GetCurrentRules()
        {
            lock (this.rulesLock)
            {
                this.ReloadRules(force: false, logErrors: true);
                return this.currentRules;
            }
        }

        private void ReloadRules(bool force, bool logErrors)
        {
            try
            {
                string path = UacRuleStore.DefaultRulesPath;
                FileInfo info = new FileInfo(path);
                bool exists = info.Exists;
                DateTime writeTime = exists ? info.LastWriteTimeUtc : DateTime.MinValue;
                long length = exists ? info.Length : -1;
                if (!force && writeTime == this.lastRulesWriteUtc && length == this.lastRulesLength)
                {
                    return;
                }

                UacRuleLoadResult result = UacRuleStore.Load(path);
                if (!result.Succeeded)
                {
                    if (logErrors && DateTime.UtcNow.Subtract(this.lastRulesErrorLogUtc) >= TimeSpan.FromSeconds(60))
                    {
                        this.lastRulesErrorLogUtc = DateTime.UtcNow;
                        LogError("Launch audit rules could not be loaded (" + result.Error + "); keeping the last known-good rules.");
                    }

                    return;
                }

                this.lastRulesWriteUtc = writeTime;
                this.lastRulesLength = length;
                this.currentRules = result.Rules;
            }
            catch (Exception exception)
            {
                if (logErrors)
                {
                    LogError("Launch audit rules reload failed: " + exception.GetType().Name);
                }
            }
        }

        private static void WriteAuditRecord(LaunchAuditRecord record)
        {
            try
            {
                ApplicationLog.WriteEvent(
                    LaunchAuditFormatter.ToEventLogSummary(record),
                    EventID.LaunchAuditObserved,
                    System.Diagnostics.EventLogEntryType.Information);
            }
            catch (Exception)
            {
            }

            try
            {
                TryWriteAuditJsonLine(record);
            }
            catch (Exception)
            {
            }
        }

        private static bool TryWriteAuditJsonLine(LaunchAuditRecord record)
        {
            string line = LaunchAuditFormatter.ToJsonLine(record) + "\n";
            lock (EncryptedSettings.SyncRoot)
            {
                try
                {
                    EncryptedSettings.EnsureSecureStorage();
                }
                catch (Exception)
                {
                    return false;
                }

                string directory = Path.GetDirectoryName(EncryptedSettings.SettingsFilePath)
                    ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Sudolet");
                string path = Path.Combine(directory, AuditFileName);
                FileInfo file = new FileInfo(path);
                if (file.Exists && file.Length > MaximumAuditFileBytes)
                {
                    File.Move(path, path + ".1", true);
                }

                File.AppendAllText(path, line, new UTF8Encoding(false));
                return true;
            }
        }

        private static void LogError(string message)
        {
            try
            {
                ApplicationLog.WriteEvent(
                    message,
                    EventID.DebugMessage,
                    System.Diagnostics.EventLogEntryType.Warning);
            }
            catch (Exception)
            {
            }
        }
    }
}
