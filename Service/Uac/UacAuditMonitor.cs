#nullable enable
namespace Sudolet
{
    using System;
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

        private readonly string sessionName;
        private readonly Channel<UacRawEvent> channel;
        private readonly CancellationTokenSource stopSource = new CancellationTokenSource();
        private readonly object rulesLock = new object();
        private UacRuleSet currentRules;
        private DateTime lastRulesWriteUtc = DateTime.MinValue;
        private long lastRulesLength = -1;
        private TraceEventSession? session;
        private Task? consumerTask;
        private Task? workerTask;
        private long droppedEvents;
        private long parseFailures;
        private int started;
        private int disposed;

        public UacAuditMonitor(string sessionName = DefaultSessionName)
        {
            this.sessionName = string.IsNullOrWhiteSpace(sessionName) ? DefaultSessionName : sessionName;
            this.currentRules = UacRuleStore.CreateDefaultRuleSet();
            this.channel = Channel.CreateBounded<UacRawEvent>(new BoundedChannelOptions(ChannelCapacity)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = true,
                SingleWriter = false,
            });
            this.ReloadRules(force: true, logErrors: false);
        }

        public long DroppedEvents => Interlocked.Read(ref this.droppedEvents);

        public long ParseFailures => Interlocked.Read(ref this.parseFailures);

        public bool IsRunning => this.consumerTask != null && !this.consumerTask.IsCompleted;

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
                newSession.EnableProvider(LuaProviderGuid, TraceEventLevel.Verbose, ulong.MaxValue);
                newSession.Source.Dynamic.All += this.OnDynamicEvent;
                this.session = newSession;
                this.workerTask = Task.Run(() => this.ProcessEventsAsync(this.stopSource.Token));
                this.consumerTask = Task.Run(() =>
                {
                    try
                    {
                        newSession.Source.Process();
                    }
                    catch (Exception exception)
                    {
                        if (!this.stopSource.IsCancellationRequested)
                        {
                            LogError("UAC audit ETW consumer stopped: " + exception.GetType().Name + ": " + exception.Message);
                        }
                    }
                });
            }
            catch
            {
                newSession.Dispose();
                this.session = null;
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

            this.stopSource.Dispose();
        }

        private static async Task<string?> TryHashTargetAsync(string targetPath, CancellationToken cancellationToken)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(targetPath) || targetPath.Length > 512)
                {
                    return null;
                }

                if (targetPath.Length < 3 || targetPath.StartsWith(@"\\", StringComparison.Ordinal) || !char.IsLetter(targetPath[0]) || targetPath[1] != ':' || targetPath[2] != '\\')
                {
                    return null;
                }

                if (targetPath.IndexOf(':', 3) >= 0)
                {
                    return null;
                }

                string? root = Path.GetPathRoot(targetPath);
                if (string.IsNullOrEmpty(root) || new DriveInfo(root).DriveType != DriveType.Fixed)
                {
                    return null;
                }

                FileInfo info = new FileInfo(targetPath);
                if (!info.Exists || info.Length > MaximumHashableFileBytes)
                {
                    return null;
                }

                using (CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
                {
                    timeout.CancelAfter(TimeSpan.FromSeconds(5));
                    using (FileStream stream = new FileStream(
                        targetPath,
                        FileMode.Open,
                        FileAccess.Read,
                        FileShare.ReadWrite | FileShare.Delete,
                        65536,
                        FileOptions.Asynchronous | FileOptions.SequentialScan))
                    {
                        byte[] hash = await SHA256.HashDataAsync(stream, timeout.Token).ConfigureAwait(false);
                        return Convert.ToHexString(hash).ToLowerInvariant();
                    }
                }
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static string ComputeStringSha256(string value)
        {
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
            return Convert.ToHexString(hash).ToLowerInvariant();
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

        private static void WriteAuditRecord(UacAuditRecord record)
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
            }

            try
            {
                WriteAuditJsonLine(record);
            }
            catch (Exception)
            {
            }
        }

        private static void WriteAuditJsonLine(UacAuditRecord record)
        {
            string directory = Path.GetDirectoryName(EncryptedSettings.SettingsFilePath) ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Sudolet");
            Directory.CreateDirectory(directory);
            string path = Path.Combine(directory, "uac-audit.jsonl");
            string line = UacAuditRecordFormatter.ToJsonLine(record) + "\n";
            lock (EncryptedSettings.SyncRoot)
            {
                try
                {
                    EncryptedSettings.EnsureSecureStorage();
                }
                catch (Exception)
                {
                }

                FileInfo file = new FileInfo(path);
                if (file.Exists && file.Length > MaximumAuditFileBytes)
                {
                    string backupPath = path + ".1";
                    File.Move(path, backupPath, true);
                }

                File.AppendAllText(path, line, new UTF8Encoding(false));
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

        private void OnDynamicEvent(TraceEvent traceEvent)
        {
            try
            {
                if (traceEvent == null || traceEvent.ProviderGuid != LuaProviderGuid || (int)traceEvent.ID != ConsentRequestEventId)
                {
                    return;
                }

                byte[]? payload = traceEvent.EventData();
                if (payload == null || payload.Length == 0)
                {
                    Interlocked.Increment(ref this.parseFailures);
                    return;
                }

                UacRawEvent raw = new UacRawEvent(payload, traceEvent.ProcessID, traceEvent.Version, traceEvent.TimeStamp.ToUniversalTime());
                if (!this.channel.Writer.TryWrite(raw))
                {
                    Interlocked.Increment(ref this.droppedEvents);
                }
            }
            catch (Exception)
            {
                Interlocked.Increment(ref this.parseFailures);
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
                            return;
                        }
                        catch (Exception exception)
                        {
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
            UacConsentRequest? request = UacConsentPayloadParser.Parse(rawEvent.Payload);
            if (request == null)
            {
                Interlocked.Increment(ref this.parseFailures);
                return;
            }

            string? sha256 = await TryHashTargetAsync(request.TargetPath, cancellationToken).ConfigureAwait(false);
            UacRequestFacts facts = new UacRequestFacts
            {
                TargetPath = request.TargetPath,
                CommandLine = request.CommandLine,
                Sha256 = sha256,
                ObservedAtUtc = rawEvent.TimestampUtc,
            };

            UacRuleSet rules = this.GetCurrentRules();
            UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(rules, facts);
            UacSessionAttribution attribution = UacAttribution.GetActiveConsoleSession();
            bool sourceVerified = UacAttribution.IsAppInfoProcess(rawEvent.HeaderProcessId);

            UacAuditRecord record = new UacAuditRecord
            {
                ObservedAtUtc = rawEvent.TimestampUtc,
                EtwEventVersion = rawEvent.Version,
                SourceVerified = sourceVerified,
                TargetPath = request.TargetPath,
                CommandLine = request.CommandLine,
                CommandLineLength = request.CommandLine.Length,
                CommandLineSha256 = ComputeStringSha256(request.CommandLine),
                Sha256 = sha256,
                UserName = attribution.UserName,
                UserSid = attribution.UserSid,
                SessionId = attribution.SessionId,
                Mode = "audit",
                Enforced = false,
                WouldDecision = DecisionText(evaluation.Decision),
                MatchedRuleId = evaluation.MatchedRuleId,
                MatchedRuleName = evaluation.MatchedRuleName,
                Reason = evaluation.MatchedRuleId == null ? "no_rule_matched" : "rule_matched",
            };

            WriteAuditRecord(record);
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

                this.lastRulesWriteUtc = writeTime;
                this.lastRulesLength = length;
                UacRuleLoadResult result = UacRuleStore.Load(path);
                if (!result.Succeeded)
                {
                    if (logErrors)
                    {
                        LogError("UAC rules could not be loaded (" + result.Error + "); keeping the last known-good rules.");
                    }

                    return;
                }

                this.currentRules = result.Rules;
                if (logErrors && result.FileExists)
                {
                    try
                    {
                        ApplicationLog.WriteEvent(
                            string.Format(
                                "Loaded UAC audit rules: mode={0}, default={1}, rules={2}; enforcement=audit-only.",
                                result.Rules.Mode,
                                result.Rules.DefaultDecision,
                                result.Rules.Rules.Count),
                            EventID.UacAuditError,
                            System.Diagnostics.EventLogEntryType.Information);
                    }
                    catch (Exception)
                    {
                    }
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
