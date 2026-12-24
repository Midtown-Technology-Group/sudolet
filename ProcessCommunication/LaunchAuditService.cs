namespace Sudolet
{
    using System;
    using System.IO;
    using System.Threading;
    using Sudolet.Policy;
    using Sudolet.Targeting;

    internal sealed class LaunchAuditResult
    {
        public LaunchAuditResult(LaunchAuditRecord record, bool eventLogWritten, bool jsonlWritten)
        {
            this.Record = record;
            this.EventLogWritten = eventLogWritten;
            this.JsonlWritten = jsonlWritten;
        }

        public LaunchAuditRecord Record { get; }

        public bool EventLogWritten { get; }

        public bool JsonlWritten { get; }

        public bool Accepted => this.EventLogWritten || this.JsonlWritten;
    }

    public sealed class LaunchAuditHealth
    {
        public long AcceptedRecords { get; init; }

        public long EventLogWriteFailures { get; init; }

        public long AuditFileWriteFailures { get; init; }

        public long RulesLoadFailures { get; init; }

        public long RateLimitedRequests { get; init; }

        public long AbandonedInspections { get; init; }

        public int ActiveInspections { get; init; }

        public long ServiceIdentityChecks { get; init; }

        public long ImpersonationLeaks { get; init; }

        public string LastAuditFileError { get; init; } = string.Empty;
    }

    /// <summary>
    /// Audit-only shell-launcher target evaluation. File access inspection happens
    /// earlier under the captured caller token; rules, policy decisions and protected
    /// audit writes happen here as the service account.
    /// </summary>
    internal sealed class LaunchAuditService
    {
        private const string AuditFileName = "launch-audit.jsonl";
        private const int ErrorLogIntervalSeconds = 60;

        // Serializes audit file rotation/appends only. EncryptedSettings.SyncRoot is
        // acquired briefly inside EnsureSecureStorage before the audit I/O, never
        // across the audit file read/write operations that could block expiry work.
        private static readonly Lock AuditFileGate = new Lock();

        private readonly Lock rulesGate = new Lock();
        private readonly Lock errorLogGate = new Lock();
        private readonly Func<LaunchAuditRecord, bool> eventLogWriter;
        private readonly Func<LaunchAuditRecord, bool> auditFileWriter;
        private UacRuleSet currentRules = UacRuleStore.CreateDefaultRuleSet();
        private DateTime nextErrorLogUtc = DateTime.MinValue;
        private long eventLogWriteFailures;
        private long auditFileWriteFailures;
        private long rulesLoadFailures;
        private long acceptedRecords;
        private string lastAuditFileError = string.Empty;

        public LaunchAuditService()
            : this(WriteEventLogDefault, WriteAuditFileDefault)
        {
        }

        internal LaunchAuditService(Func<LaunchAuditRecord, bool> eventLogWriter, Func<LaunchAuditRecord, bool> auditFileWriter)
        {
            this.eventLogWriter = eventLogWriter ?? throw new ArgumentNullException(nameof(eventLogWriter));
            this.auditFileWriter = auditFileWriter ?? throw new ArgumentNullException(nameof(auditFileWriter));
        }

        public long EventLogWriteFailures => Interlocked.Read(ref this.eventLogWriteFailures);

        public long AuditFileWriteFailures => Interlocked.Read(ref this.auditFileWriteFailures);

        public long RulesLoadFailures => Interlocked.Read(ref this.rulesLoadFailures);

        public long AcceptedRecords => Interlocked.Read(ref this.acceptedRecords);

        public string LastAuditFileError => Volatile.Read(ref this.lastAuditFileError);

        public LaunchAuditResult Audit(LaunchTargetInspection inspection)
        {
            LaunchTargetInspection effective = inspection ?? LaunchTargetInspection.Failure(null, "inspection_unavailable");
            UacRuleSet rules = this.LoadRules();
            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(effective, rules, DateTimeOffset.UtcNow);
            bool eventLogWritten = this.TryWriteEventLog(record);
            bool jsonlWritten = this.TryWriteAuditFile(record);
            if (eventLogWritten || jsonlWritten)
            {
                Interlocked.Increment(ref this.acceptedRecords);
            }

            return new LaunchAuditResult(record, eventLogWritten, jsonlWritten);
        }

        private static bool WriteEventLogDefault(LaunchAuditRecord record)
        {
            ApplicationLog.WriteEvent(
                LaunchAuditFormatter.ToEventLogSummary(record),
                EventID.LaunchAuditObserved,
                System.Diagnostics.EventLogEntryType.Information);
            return true;
        }

        private static bool WriteAuditFileDefault(LaunchAuditRecord record)
        {
            string line = LaunchAuditFormatter.ToJsonLine(record) + "\n";
            EncryptedSettings.EnsureSecureStorage();
            lock (AuditFileGate)
            {
                string directory = Path.GetDirectoryName(EncryptedSettings.SettingsFilePath)
                    ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Sudolet");
                string path = Path.Combine(directory, AuditFileName);
                LaunchAuditLogFile.AppendLine(path, line);
            }

            return true;
        }

        private UacRuleSet LoadRules()
        {
            lock (this.rulesGate)
            {
                try
                {
                    UacRuleLoadResult result = UacRuleStore.Load(UacRuleStore.DefaultRulesPath);
                    if (result.Succeeded)
                    {
                        this.currentRules = result.Rules;
                        return this.currentRules;
                    }

                    Interlocked.Increment(ref this.rulesLoadFailures);
                    this.LogFailureRateLimited("Launch audit rules could not be loaded (" + result.Error + "); keeping the last known-good rules.");
                }
                catch (Exception exception)
                {
                    Interlocked.Increment(ref this.rulesLoadFailures);
                    this.LogFailureRateLimited("Launch audit rules reload failed: " + exception.GetType().Name);
                }

                return this.currentRules;
            }
        }

        private bool TryWriteEventLog(LaunchAuditRecord record)
        {
            try
            {
                if (this.eventLogWriter(record))
                {
                    return true;
                }

                Interlocked.Increment(ref this.eventLogWriteFailures);
                this.LogFailureRateLimited("Launch audit event log sink rejected the record.");
                return false;
            }
            catch (Exception exception)
            {
                Interlocked.Increment(ref this.eventLogWriteFailures);
                this.LogFailureRateLimited("Launch audit event log write failed: " + exception.GetType().Name);
                return false;
            }
        }

        private bool TryWriteAuditFile(LaunchAuditRecord record)
        {
            try
            {
                if (this.auditFileWriter(record))
                {
                    Volatile.Write(ref this.lastAuditFileError, string.Empty);
                    return true;
                }

                Interlocked.Increment(ref this.auditFileWriteFailures);
                Volatile.Write(ref this.lastAuditFileError, "sink_rejected");
                this.LogFailureRateLimited("Launch audit file sink rejected the record.");
                return false;
            }
            catch (Exception exception)
            {
                Interlocked.Increment(ref this.auditFileWriteFailures);
                string site = exception.TargetSite == null
                    ? string.Empty
                    : (exception.TargetSite.DeclaringType?.Name ?? string.Empty) + "." + exception.TargetSite.Name;
                Volatile.Write(
                    ref this.lastAuditFileError,
                    exception.GetType().Name + ":" + exception.HResult.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" + site);
                this.LogFailureRateLimited("Launch audit file write failed: " + exception.GetType().Name);
                return false;
            }
        }

        private void LogFailureRateLimited(string message)
        {
            lock (this.errorLogGate)
            {
                DateTime now = DateTime.UtcNow;
                if (now < this.nextErrorLogUtc)
                {
                    return;
                }

                this.nextErrorLogUtc = now.AddSeconds(ErrorLogIntervalSeconds);
            }

            try
            {
                string counters = string.Format(
                    System.Globalization.CultureInfo.InvariantCulture,
                    "counters eventLog={0} auditFile={1} rules={2}",
                    this.EventLogWriteFailures,
                    this.AuditFileWriteFailures,
                    this.RulesLoadFailures);
                ApplicationLog.WriteEvent(
                    message + "; " + counters,
                    EventID.DebugMessage,
                    System.Diagnostics.EventLogEntryType.Warning);
            }
            catch (Exception exception)
            {
                System.Diagnostics.Debug.WriteLine("Launch audit error logging failed: " + exception.GetType().Name);
            }
        }
    }
}
