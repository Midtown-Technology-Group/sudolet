#nullable enable
namespace Sudolet
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;
    using System.Threading.Channels;
    using System.Threading.Tasks;
    using Microsoft.Diagnostics.Tracing;
    using Microsoft.Diagnostics.Tracing.Session;
    using Sudolet.Policy;
    using Sudolet.Uac;
    using Sudolet.Uac.Telemetry;

    /// <summary>
    /// Audit-only UAC observation via the Microsoft-Windows-LUA ETW provider. It never
    /// blocks, hooks, dismisses, or replaces the Windows consent prompt; it records what
    /// Sudolet's policy would decide so rules can be tuned before any enforcement exists.
    /// </summary>
    internal sealed class UacAuditMonitor : IDisposable
    {
        public const string DefaultSessionName = "Sudolet UAC Audit";
        public const int ConsentRequestEventId = 15028;
        public static readonly Guid LuaProviderGuid = new Guid("93c05d69-51a3-485e-877f-1806a8731346");

        private const int ChannelCapacity = 1024;
        private const long MaximumHashableFileBytes = 512L * 1024 * 1024;
        private const long MaximumAuditFileBytes = 5L * 1024 * 1024;
        private const int MaximumAbandonedHashes = 8;

        private readonly string sessionName;
        private readonly Channel<UacRawEvent> channel;
        private readonly CancellationTokenSource stopSource = new CancellationTokenSource();
        private readonly object rulesLock = new object();
        private readonly object appInfoLock = new object();
        private UacRuleSet currentRules;
        private DateTime lastRulesWriteUtc = DateTime.MinValue;
        private long lastRulesLength = -1;
        private DateTime lastRulesErrorLogUtc = DateTime.MinValue;
        private uint appInfoProcessId;
        private DateTime nextAppInfoRefreshUtc = DateTime.MinValue;
        private TraceEventSession? session;
        private Task? consumerTask;
        private Task? workerTask;
        private long droppedEvents;
        private long parseFailures;
        private long unverifiedEvents;
        private long callbackFailures;
        private long processingFailures;
        private long eventLogWriteFailures;
        private long auditFileWriteFailures;
        private long discardedOnStop;
        private readonly EtwLossTracker etwLoss = new EtwLossTracker();

        // Keeps a health read from counting the session again after it has been ended.
        private readonly object lossLock = new object();
        private int state = (int)TelemetryState.NotStarted;
        private long nextUnverifiedLogTicks;
        private DateTime lastCallbackTimestampUtc;
        private int lastCallbackProcessId;
        private int started;
        private int disposed;
        private static int abandonedHashes;

        public UacAuditMonitor(string sessionName = DefaultSessionName)
        {
            this.sessionName = string.IsNullOrWhiteSpace(sessionName) ? DefaultSessionName : sessionName;
            this.currentRules = UacRuleStore.CreateDefaultRuleSet();
            this.channel = Channel.CreateBounded<UacRawEvent>(new BoundedChannelOptions(ChannelCapacity)
            {
                FullMode = BoundedChannelFullMode.Wait,
                SingleReader = true,
                SingleWriter = false,
            });
            this.ReloadRules(force: true, logErrors: true);
        }

        public long DroppedEvents => Interlocked.Read(ref this.droppedEvents);

        public long ParseFailures => Interlocked.Read(ref this.parseFailures);

        public long UnverifiedEvents => Interlocked.Read(ref this.unverifiedEvents);

        public bool IsRunning => this.consumerTask != null && !this.consumerTask.IsCompleted;

        public TelemetryHealthSnapshot GetHealth()
        {
            lock (this.lossLock)
            {
                if (this.session != null && Volatile.Read(ref this.state) != (int)TelemetryState.Stopped)
                {
                    this.etwLoss.Observe(ReadEventsLost(this.session));
                }
            }

            return new TelemetryHealthSnapshot(
                "uac_audit",
                (TelemetryState)Volatile.Read(ref this.state),
                this.etwLoss.Total,
                this.etwLoss.IsComplete,
                new TelemetryCounter("droppedEvents", this.DroppedEvents),
                new TelemetryCounter("unverifiedEvents", this.UnverifiedEvents),
                new TelemetryCounter("parseFailures", this.ParseFailures),
                new TelemetryCounter("callbackFailures", Interlocked.Read(ref this.callbackFailures)),
                new TelemetryCounter("processingFailures", Interlocked.Read(ref this.processingFailures)),
                new TelemetryCounter("eventLogWriteFailures", Interlocked.Read(ref this.eventLogWriteFailures)),
                new TelemetryCounter("auditFileWriteFailures", Interlocked.Read(ref this.auditFileWriteFailures)),
                new TelemetryCounter("discardedOnStop", Interlocked.Read(ref this.discardedOnStop)));
        }

        public void Start()
        {
            if (Interlocked.Exchange(ref this.started, 1) != 0)
            {
                return;
            }

            try
            {
                using (TraceEventSession? stale = TraceEventSession.GetActiveSession(this.sessionName))
                {
                    stale?.Stop();
                }
            }
            catch (Exception)
            {
            }

            TraceEventSession newSession = new TraceEventSession(this.sessionName)
            {
                StopOnDispose = true,
            };

            try
            {
                newSession.EnableProvider(
                    LuaProviderGuid,
                    TraceEventLevel.Verbose,
                    ulong.MaxValue,
                    new TraceEventProviderOptions
                    {
                        EventIDsToEnable = new List<int> { ConsentRequestEventId },
                    });
                newSession.Source.Dynamic.All += this.OnDynamicEvent;
                newSession.Source.UnhandledEvents += this.OnDynamicEvent;
                this.session = newSession;
                Volatile.Write(ref this.state, (int)TelemetryState.Running);
                this.workerTask = Task.Run(() => this.ProcessEventsAsync(this.stopSource.Token));
                this.consumerTask = Task.Run(() =>
                {
                    try
                    {
                        newSession.Source.Process();
                        if (!this.stopSource.IsCancellationRequested)
                        {
                            Volatile.Write(ref this.state, (int)TelemetryState.Failed);
                            LogError("UAC audit ETW consumer stopped unexpectedly.");
                        }
                    }
                    catch (Exception exception)
                    {
                        if (!this.stopSource.IsCancellationRequested)
                        {
                            Volatile.Write(ref this.state, (int)TelemetryState.Failed);
                            LogError("UAC audit ETW consumer stopped: " + exception.GetType().Name + ": " + exception.Message);
                        }
                    }
                });
            }
            catch
            {
                newSession.Dispose();
                this.session = null;
                Volatile.Write(ref this.state, (int)TelemetryState.Failed);
                throw;
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref this.disposed, 1) != 0)
            {
                return;
            }

            try
            {
                this.stopSource.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            this.channel.Writer.TryComplete();
            lock (this.lossLock)
            {
                Volatile.Write(ref this.state, (int)TelemetryState.Stopped);
                if (this.session != null)
                {
                    this.etwLoss.EndSession(ReadEventsLost(this.session));
                }
            }

            try
            {
                this.session?.Dispose();
            }
            catch (Exception)
            {
            }

            this.session = null;
            try
            {
                this.consumerTask?.Wait(TimeSpan.FromSeconds(2));
            }
            catch (Exception)
            {
            }

            try
            {
                this.workerTask?.Wait(TimeSpan.FromSeconds(2));
            }
            catch (Exception)
            {
            }

            // Anything still queued after the worker wait will not be recorded.
            Interlocked.Add(ref this.discardedOnStop, this.channel.Reader.Count);
            this.stopSource.Dispose();
        }

        private static long? ReadEventsLost(TraceEventSession traceSession)
        {
            try
            {
                return traceSession.EventsLost;
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static (string? Hash, string Status) HashTargetCore(string targetPath)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(targetPath) || targetPath.Length > 512)
                {
                    return (null, "unsupported_path");
                }

                if (targetPath.StartsWith(@"\\", StringComparison.Ordinal) || targetPath.Length < 3 || !char.IsLetter(targetPath[0]) || targetPath[1] != ':' || targetPath[2] != '\\')
                {
                    return (null, "unsupported_path");
                }

                if (targetPath.IndexOf(':', 3) >= 0)
                {
                    return (null, "alternate_data_stream");
                }

                string? root = Path.GetPathRoot(targetPath);
                if (string.IsNullOrEmpty(root) || new DriveInfo(root).DriveType != DriveType.Fixed)
                {
                    return (null, "not_fixed_drive");
                }

                FileInfo info = new FileInfo(targetPath);
                if (!info.Exists)
                {
                    return (null, "not_found");
                }

                if (info.Length > MaximumHashableFileBytes)
                {
                    return (null, "too_large");
                }

                using (FileStream stream = new FileStream(
                    targetPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete,
                    81920,
                    FileOptions.SequentialScan))
                using (SHA256 sha256 = SHA256.Create())
                {
                    byte[] buffer = new byte[81920];
                    int read;
                    while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        sha256.TransformBlock(buffer, 0, read, null, 0);
                    }

                    sha256.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                    return (Convert.ToHexString(sha256.Hash!).ToLowerInvariant(), "ok");
                }
            }
            catch (Exception)
            {
                return (null, "error");
            }
        }

        private static async Task<(string? Hash, string Status)> TryHashTargetAsync(string targetPath)
        {
            if (Volatile.Read(ref abandonedHashes) >= MaximumAbandonedHashes)
            {
                return (null, "busy");
            }

            Task<(string? Hash, string Status)> hashTask = Task.Run(() => HashTargetCore(targetPath));
            Task timeoutTask = Task.Delay(TimeSpan.FromSeconds(5));
            Task completed = await Task.WhenAny(hashTask, timeoutTask).ConfigureAwait(false);
            if (completed != hashTask)
            {
                Interlocked.Increment(ref abandonedHashes);
                _ = hashTask.ContinueWith(
                    _ => Interlocked.Decrement(ref abandonedHashes),
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
                return (null, "timeout");
            }

            try
            {
                return await hashTask.ConfigureAwait(false);
            }
            catch (Exception)
            {
                return (null, "error");
            }
        }

        private static string? ComputeCommandLineHmac(string commandLine)
        {
            try
            {
                byte[] key = EncryptedSettings.GetStorageEntropyCopy();
                return UacAuditRecordFormatter.ComputeHmacSha256(commandLine, key);
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static string DecisionText(UacRuleAction decision)
        {
            return decision switch
            {
                UacRuleAction.Allow => "allow",
                UacRuleAction.Deny => "deny",
                _ => "prompt",
            };
        }

        private void WriteAuditRecord(UacAuditRecord record)
        {
            try
            {
                ApplicationLog.WriteEvent(
                    UacAuditRecordFormatter.ToEventLogSummary(record),
                    EventID.UacAuditObserved,
                    System.Diagnostics.EventLogEntryType.Information);
            }
            catch (Exception)
            {
                Interlocked.Increment(ref this.eventLogWriteFailures);
            }

            try
            {
                if (!TryWriteAuditJsonLine(record))
                {
                    Interlocked.Increment(ref this.auditFileWriteFailures);
                }
            }
            catch (Exception)
            {
                Interlocked.Increment(ref this.auditFileWriteFailures);
            }
        }

        private static bool TryWriteAuditJsonLine(UacAuditRecord record)
        {
            string line = UacAuditRecordFormatter.ToJsonLine(record) + "\n";
            lock (EncryptedSettings.SyncRoot)
            {
                try
                {
                    EncryptedSettings.EnsureSecureStorage();
                }
                catch (Exception)
                {
                    // Never write raw command lines unless the protected storage is verified.
                    return false;
                }

                string directory = Path.GetDirectoryName(EncryptedSettings.SettingsFilePath) ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Sudolet");
                string path = Path.Combine(directory, "uac-audit.jsonl");
                FileInfo file = new FileInfo(path);
                if (file.Exists && file.Length > MaximumAuditFileBytes)
                {
                    string backupPath = path + ".1";
                    File.Move(path, backupPath, true);
                }

                File.AppendAllText(path, line, new UTF8Encoding(false));
                return true;
            }
        }

        private static void LogError(string message)
        {
            try
            {
                ApplicationLog.WriteEvent(message, EventID.UacAuditError, System.Diagnostics.EventLogEntryType.Error);
            }
            catch (Exception)
            {
            }
        }

        private static void LogInfo(string message)
        {
            try
            {
                ApplicationLog.WriteEvent(message, EventID.UacAuditInfo, System.Diagnostics.EventLogEntryType.Information);
            }
            catch (Exception)
            {
            }
        }

        private bool IsVerifiedSource(int processId)
        {
            if (processId <= 0)
            {
                return false;
            }

            lock (this.appInfoLock)
            {
                if (this.appInfoProcessId != 0 && this.appInfoProcessId == (uint)processId)
                {
                    return true;
                }

                DateTime now = DateTime.UtcNow;
                if (now < this.nextAppInfoRefreshUtc)
                {
                    return false;
                }

                uint fresh = UacAttribution.GetAppInfoProcessId();
                this.appInfoProcessId = fresh;
                this.nextAppInfoRefreshUtc = now.AddSeconds(30);
                return fresh != 0 && fresh == (uint)processId;
            }
        }

        private void OnDynamicEvent(TraceEvent traceEvent)
        {
            try
            {
                if (traceEvent == null || traceEvent.ProviderGuid != LuaProviderGuid || (int)traceEvent.ID != ConsentRequestEventId)
                {
                    return;
                }

                if (!this.IsVerifiedSource(traceEvent.ProcessID))
                {
                    long count = Interlocked.Increment(ref this.unverifiedEvents);
                    long nowTicks = DateTime.UtcNow.Ticks;
                    long next = Interlocked.Read(ref this.nextUnverifiedLogTicks);
                    if (nowTicks >= next && Interlocked.CompareExchange(ref this.nextUnverifiedLogTicks, nowTicks + TimeSpan.FromMinutes(1).Ticks, next) == next)
                    {
                        Task.Run(() => LogError("Dropped unverified UAC ETW event(s); total=" + count + "; source is not the Appinfo service."));
                    }

                    return;
                }

                DateTime timestampUtc = traceEvent.TimeStamp.ToUniversalTime();
                if (timestampUtc == this.lastCallbackTimestampUtc && traceEvent.ProcessID == this.lastCallbackProcessId)
                {
                    return;
                }

                byte[]? payload = traceEvent.EventData();
                if (payload == null || payload.Length == 0)
                {
                    Interlocked.Increment(ref this.callbackFailures);
                    return;
                }

                this.lastCallbackTimestampUtc = timestampUtc;
                this.lastCallbackProcessId = traceEvent.ProcessID;
                UacRawEvent raw = new UacRawEvent(payload, traceEvent.ProcessID, traceEvent.Version, timestampUtc);
                if (!this.channel.Writer.TryWrite(raw))
                {
                    Interlocked.Increment(ref this.droppedEvents);
                }
            }
            catch (Exception)
            {
                Interlocked.Increment(ref this.callbackFailures);
            }
        }

        private async Task ProcessEventsAsync(CancellationToken cancellationToken)
        {
            try
            {
                while (await this.channel.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    while (this.channel.Reader.TryRead(out UacRawEvent? rawEvent))
                    {
                        if (rawEvent == null)
                        {
                            continue;
                        }

                        try
                        {
                            await this.ProcessEventAsync(rawEvent, cancellationToken).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            Interlocked.Increment(ref this.discardedOnStop);
                            return;
                        }
                        catch (Exception exception)
                        {
                            Interlocked.Increment(ref this.processingFailures);
                            LogError("UAC audit processing failed: " + exception.GetType().Name + ": " + exception.Message);
                        }
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
        }

        private async Task ProcessEventAsync(UacRawEvent rawEvent, CancellationToken cancellationToken)
        {
            UacSessionAttribution attribution = UacAttribution.GetActiveConsoleSession();
            UacConsentRequest? request = UacConsentPayloadParser.Parse(rawEvent.Payload);
            if (request == null)
            {
                Interlocked.Increment(ref this.parseFailures);
                this.WriteAuditRecord(new UacAuditRecord
                {
                    ObservedAtUtc = rawEvent.TimestampUtc,
                    EtwEventVersion = rawEvent.Version,
                    SourceVerified = true,
                    TargetPath = UacAuditRecord.UnknownValue,
                    CommandLine = string.Empty,
                    CommandLineLength = null,
                    HashStatus = "unparsed",
                    ConsoleUserName = attribution.UserName,
                    ConsoleUserSid = attribution.UserSid,
                    SessionId = attribution.SessionId,
                    Mode = "audit",
                    Enforced = false,
                    WouldDecision = UacAuditRecord.UnknownValue,
                    Reason = "unparsed_payload",
                });
                return;
            }

            (string? sha256, string hashStatus) = await TryHashTargetAsync(request.TargetPath).ConfigureAwait(false);
            if (cancellationToken.IsCancellationRequested)
            {
                Interlocked.Increment(ref this.discardedOnStop);
                return;
            }

            UacRequestFacts facts = new UacRequestFacts
            {
                TargetPath = request.TargetPath,
                CommandLine = request.CommandLine,
                Sha256 = sha256 is null ? null : sha256,
                ObservedAtUtc = rawEvent.TimestampUtc,
            };

            UacRuleSet rules = this.GetCurrentRules();
            UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(rules, facts);
            bool rulesOff = string.Equals(evaluation.Mode, "off", StringComparison.Ordinal);

            UacAuditRecord record = new UacAuditRecord
            {
                ObservedAtUtc = rawEvent.TimestampUtc,
                EtwEventVersion = rawEvent.Version,
                SourceVerified = true,
                TargetPath = request.TargetPath,
                CommandLine = request.CommandLineObserved ? request.CommandLine : string.Empty,
                CommandLineLength = request.CommandLineObserved ? request.CommandLine.Length : (int?)null,
                CommandLineHmac = request.CommandLineObserved ? ComputeCommandLineHmac(request.CommandLine) : null,
                Sha256 = sha256 is null ? null : sha256,
                HashStatus = hashStatus,
                ConsoleUserName = attribution.UserName,
                ConsoleUserSid = attribution.UserSid,
                SessionId = attribution.SessionId,
                Mode = evaluation.Mode,
                Enforced = false,
                WouldDecision = DecisionText(evaluation.Decision),
                MatchedRuleId = evaluation.MatchedRuleId,
                MatchedRuleName = evaluation.MatchedRuleName,
                Reason = rulesOff ? "rules_mode_off" : (evaluation.MatchedRuleId == null ? "no_rule_matched" : "rule_matched"),
            };

            this.WriteAuditRecord(record);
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
                        LogError("UAC rules could not be loaded (" + result.Error + "); keeping the last known-good rules.");
                    }

                    return;
                }

                this.lastRulesWriteUtc = writeTime;
                this.lastRulesLength = length;
                this.currentRules = result.Rules;
                if (logErrors && result.FileExists)
                {
                    LogInfo(
                        string.Format(
                            "Loaded UAC audit rules: mode={0}, default={1}, rules={2}; enforcement=audit-only.",
                            result.Rules.Mode,
                            result.Rules.DefaultDecision,
                            result.Rules.Rules.Count));
                }
            }
            catch (Exception exception)
            {
                if (logErrors)
                {
                    LogError("UAC rules reload failed: " + exception.GetType().Name + ": " + exception.Message);
                }
            }
        }

        private sealed class UacRawEvent
        {
            public UacRawEvent(byte[] payload, int headerProcessId, int version, DateTime timestampUtc)
            {
                this.Payload = payload;
                this.HeaderProcessId = headerProcessId;
                this.Version = version;
                this.TimestampUtc = timestampUtc;
            }

            public byte[] Payload { get; }

            public int HeaderProcessId { get; }

            public int Version { get; }

            public DateTime TimestampUtc { get; }
        }
    }
}
