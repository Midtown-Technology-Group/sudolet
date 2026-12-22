namespace Sudolet.Targeting
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics.CodeAnalysis;
    using System.Globalization;
    using System.IO;
    using System.Text;
    using System.Text.Json;
    using System.Text.Json.Serialization;
    using System.Threading;
    using Microsoft.Win32.SafeHandles;
    using Sudolet.Policy;

    /// <summary>
    /// Result of a bounded, single-handle inspection of a shell-launcher target.
    /// Failed inspections stay explicit and never imply a hash or publisher.
    /// </summary>
    public sealed class LaunchTargetInspection
    {
        private LaunchTargetInspection(string? normalizedPath, TargetIdentityResult? identity, string error)
        {
            this.NormalizedPath = normalizedPath;
            this.Identity = identity;
            this.Error = error ?? string.Empty;
        }

        public string? NormalizedPath { get; }

        public TargetIdentityResult? Identity { get; }

        public string Error { get; }

        public bool Succeeded => this.Identity != null && this.Error.Length == 0;

        public static LaunchTargetInspection Success(string normalizedPath, TargetIdentityResult identity)
        {
            if (string.IsNullOrWhiteSpace(normalizedPath))
            {
                throw new ArgumentException("A normalized target path is required.", nameof(normalizedPath));
            }

            ArgumentNullException.ThrowIfNull(identity);
            return new LaunchTargetInspection(normalizedPath, identity, string.Empty);
        }

        public static LaunchTargetInspection Failure(string? normalizedPath, string error)
        {
            if (string.IsNullOrWhiteSpace(error))
            {
                throw new ArgumentException("An inspection error code is required.", nameof(error));
            }

            return new LaunchTargetInspection(normalizedPath, null, error);
        }
    }

    /// <summary>
    /// Bounded single-handle target inspection. A caller inspecting an untrusted
    /// client-supplied path must validate and open the file under that client token.
    /// </summary>
    public static class LaunchTargetInspector
    {
        public const int MaximumPathLength = 512;
        public const long MaximumFileBytes = TargetIdentityInspector.MaximumHashedFileBytes;
        public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(5);

        public static LaunchTargetInspection InspectFile(string? path)
        {
            return InspectFile(path, DefaultTimeout);
        }

        public static LaunchTargetInspection InspectFile(string? path, TimeSpan timeout)
        {
            ValidateTimeout(timeout);
            if (!TryValidateLaunchPath(path, out string normalized, out string error))
            {
                return LaunchTargetInspection.Failure(null, error);
            }

            using (CancellationTokenSource timeoutSource = new CancellationTokenSource(timeout))
            {
                bool ok = TargetIdentityInspector.TryInspectFile(normalized, timeoutSource.Token, out TargetIdentityResult? result, out string inspectionError);
                return BuildInspection(normalized, ok, result, inspectionError, timeoutSource.IsCancellationRequested);
            }
        }

        public static LaunchTargetInspection InspectOpenedFile(string normalizedPath, SafeFileHandle handle, CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(normalizedPath) || normalizedPath.Length > MaximumPathLength)
            {
                return LaunchTargetInspection.Failure(null, "unsupported_path");
            }

            bool ok = TargetIdentityInspector.TryInspectOpenedFile(normalizedPath, handle, cancellationToken, out TargetIdentityResult? result, out string inspectionError);
            return BuildInspection(normalizedPath, ok, result, inspectionError, cancellationToken.IsCancellationRequested);
        }

        public static bool TryValidateLaunchPath(string? path, out string normalizedPath, out string error)
        {
            normalizedPath = string.Empty;
            error = string.Empty;
            if (!TargetPathValidator.TryNormalize(path, out string candidate, out _) || candidate.Length > MaximumPathLength)
            {
                error = "unsupported_path";
                return false;
            }

            if (!IsFixedLocalDrive(candidate))
            {
                error = "not_fixed_drive";
                return false;
            }

            normalizedPath = candidate;
            return true;
        }

        private static void ValidateTimeout(TimeSpan timeout)
        {
            if (timeout <= TimeSpan.Zero || timeout.TotalMilliseconds > int.MaxValue)
            {
                throw new ArgumentOutOfRangeException(nameof(timeout));
            }
        }

        private static bool IsFixedLocalDrive(string normalizedPath)
        {
            try
            {
                string? root = Path.GetPathRoot(normalizedPath);
                return !string.IsNullOrEmpty(root) && new DriveInfo(root).DriveType == DriveType.Fixed;
            }
            catch (Exception exception) when (exception is ArgumentException || exception is IOException || exception is UnauthorizedAccessException || exception is NotSupportedException)
            {
                return false;
            }
        }

        private static LaunchTargetInspection BuildInspection(string normalizedPath, bool ok, TargetIdentityResult? result, string error, bool canceled)
        {
            if (ok && result != null)
            {
                return LaunchTargetInspection.Success(normalizedPath, result);
            }

            if (canceled || string.Equals(error, "target_timeout", StringComparison.Ordinal))
            {
                return LaunchTargetInspection.Failure(normalizedPath, "timeout");
            }

            return LaunchTargetInspection.Failure(normalizedPath, MapInspectionError(error));
        }

        private static string MapInspectionError(string error)
        {
            if (string.IsNullOrWhiteSpace(error))
            {
                return "error";
            }

            if (string.Equals(error, "target_too_large", StringComparison.Ordinal))
            {
                return "too_large";
            }

            return string.Equals(error, "target_timeout", StringComparison.Ordinal) ? "timeout" : error;
        }
    }

    /// <summary>
    /// Shell-launcher target audit record. Target/canonical paths may contain usernames
    /// or personal path segments and remain sensitive even in protected storage.
    /// </summary>
    public sealed class LaunchAuditRecord
    {
        public const string UnknownValue = "unknown";
        public const int MaximumRecordedPathLength = LaunchTargetInspector.MaximumPathLength;

        public string Type { get; set; } = "launch_audit";

        public int SchemaVersion { get; set; } = 1;

        public DateTimeOffset ObservedAtUtc { get; set; }

        public string Signal { get; set; } = "shell_launcher";

        public string TargetPath { get; set; } = UnknownValue;

        public string CanonicalPath { get; set; } = UnknownValue;

        public string? Sha256 { get; set; }

        public string HashStatus { get; set; } = UnknownValue;

        public string PublisherStatus { get; set; } = UnknownValue;

        public string? Publisher { get; set; }

        public string? SignerThumbprint { get; set; }

        public string Mode { get; set; } = "audit";

        public bool Enforced { get; set; }

        public string WouldDecision { get; set; } = UnknownValue;

        public string Outcome { get; set; } = UnknownValue;

        public string? MatchedRuleId { get; set; }

        public string? MatchedRuleName { get; set; }

        public string Reason { get; set; } = UnknownValue;

        public string? InspectionError { get; set; }
    }

    [JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = false)]
    [JsonSerializable(typeof(LaunchAuditRecord))]
    public partial class LaunchAuditJsonContext : JsonSerializerContext
    {
    }

    /// <summary>
    /// Formats shell-launcher audit records without arguments, command lines, or
    /// caller identity. Event Log output is a single unambiguous JSON document so
    /// path/publisher characters cannot forge key=value fields.
    /// </summary>
    public static class LaunchAuditFormatter
    {
        public static string ToJsonLine(LaunchAuditRecord record)
        {
            ArgumentNullException.ThrowIfNull(record);
            return JsonSerializer.Serialize(record, LaunchAuditJsonContext.Default.LaunchAuditRecord);
        }

        public static string ToEventLogSummary(LaunchAuditRecord record)
        {
            ArgumentNullException.ThrowIfNull(record);
            return "launch_audit=1 " + ToJsonLine(record);
        }

        public static string Sanitize(string? value, int maximumLength)
        {
            if (string.IsNullOrEmpty(value) || maximumLength <= 0)
            {
                return string.Empty;
            }

            int limit = Math.Min(value.Length, maximumLength);
            char[] characters = new char[limit];
            int count = 0;
            for (int index = 0; index < value.Length && count < maximumLength; index++)
            {
                char character = value[index];
                if (char.IsHighSurrogate(character) && index + 1 < value.Length && char.IsLowSurrogate(value[index + 1]))
                {
                    if (count + 2 > maximumLength)
                    {
                        break;
                    }

                    characters[count++] = character;
                    characters[count++] = value[++index];
                    continue;
                }

                bool safe = !char.IsControl(character)
                    && character != '"'
                    && CharUnicodeInfo.GetUnicodeCategory(character) != UnicodeCategory.Format;
                characters[count++] = safe ? character : ' ';
            }

            return new string(characters, 0, count).Trim();
        }
    }

    /// <summary>
    /// Audit-only bridge from W3 target identity to the existing Sudolet.Policy rules.
    /// Failed inspections never feed unverified path/default facts into rule evaluation,
    /// and every result remains unenforced.
    /// </summary>
    public static class LaunchTargetAudit
    {
        private static readonly Dictionary<TargetPublisherStatus, string> PublisherStatusNames =
            new Dictionary<TargetPublisherStatus, string>
            {
                [TargetPublisherStatus.Trusted] = "trusted",
                [TargetPublisherStatus.Unsigned] = "unsigned",
                [TargetPublisherStatus.InvalidSignature] = "invalid_signature",
                [TargetPublisherStatus.CatalogSigned] = "catalog_signed",
                [TargetPublisherStatus.Unavailable] = "unavailable",
                [TargetPublisherStatus.Ambiguous] = "ambiguous",
            };

        public static LaunchAuditRecord Evaluate(LaunchTargetInspection inspection, UacRuleSet ruleSet, DateTimeOffset observedAtUtc)
        {
            ArgumentNullException.ThrowIfNull(inspection);
            ArgumentNullException.ThrowIfNull(ruleSet);
            if (!inspection.Succeeded || inspection.Identity == null)
            {
                return CreateFailedInspectionRecord(inspection, ruleSet, observedAtUtc);
            }

            return EvaluateVerified(inspection.Identity, inspection.NormalizedPath, ruleSet, observedAtUtc);
        }

        private static LaunchAuditRecord CreateFailedInspectionRecord(LaunchTargetInspection inspection, UacRuleSet ruleSet, DateTimeOffset observedAtUtc)
        {
            string hashStatus = BoundText(inspection.Error, 64);
            return new LaunchAuditRecord
            {
                ObservedAtUtc = observedAtUtc,
                TargetPath = BoundPathOrUnknown(inspection.NormalizedPath),
                CanonicalPath = LaunchAuditRecord.UnknownValue,
                HashStatus = hashStatus.Length == 0 ? LaunchAuditRecord.UnknownValue : hashStatus,
                PublisherStatus = LaunchAuditRecord.UnknownValue,
                Mode = ruleSet.Mode == UacControlMode.Off ? "off" : "audit",
                Enforced = false,
                WouldDecision = LaunchAuditRecord.UnknownValue,
                Outcome = LaunchAuditRecord.UnknownValue,
                Reason = "inspection_failed",
                InspectionError = hashStatus.Length == 0 ? LaunchAuditRecord.UnknownValue : hashStatus,
            };
        }

        private static LaunchAuditRecord EvaluateVerified(TargetIdentityResult identity, string? normalizedPath, UacRuleSet ruleSet, DateTimeOffset observedAtUtc)
        {
            bool trustedPublisher = identity.PublisherStatus == TargetPublisherStatus.Trusted;
            string? publisher = trustedPublisher ? BoundText(identity.Publisher, 256) : null;
            string? signerThumbprint = trustedPublisher ? BoundText(identity.SignerThumbprint, 128) : null;
            string factsPath = string.IsNullOrWhiteSpace(identity.CanonicalPath)
                ? (normalizedPath ?? string.Empty)
                : identity.CanonicalPath;
            UacRequestFacts facts = new UacRequestFacts
            {
                TargetPath = factsPath,
                CommandLine = string.Empty,
                Sha256 = identity.Sha256,
                Publisher = publisher,
                SignerThumbprint = signerThumbprint,
                ObservedAtUtc = observedAtUtc,
            };
            UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(ruleSet, facts);
            string reason = evaluation.MatchedRuleId == null ? "no_rule_matched" : "rule_matched";
            if (string.Equals(evaluation.Mode, "off", StringComparison.Ordinal))
            {
                reason = "rules_mode_off";
            }

            return new LaunchAuditRecord
            {
                ObservedAtUtc = observedAtUtc,
                TargetPath = BoundPathOrUnknown(normalizedPath),
                CanonicalPath = BoundPathOrUnknown(identity.CanonicalPath),
                Sha256 = string.IsNullOrWhiteSpace(identity.Sha256) ? null : identity.Sha256,
                HashStatus = "ok",
                PublisherStatus = PublisherStatusText(identity.PublisherStatus),
                Publisher = EmptyToNull(publisher),
                SignerThumbprint = EmptyToNull(signerThumbprint),
                Mode = evaluation.Mode,
                Enforced = false,
                WouldDecision = DecisionText(evaluation.Decision),
                Outcome = LaunchAuditRecord.UnknownValue,
                MatchedRuleId = EmptyToNull(BoundText(evaluation.MatchedRuleId, 100)),
                MatchedRuleName = EmptyToNull(BoundText(evaluation.MatchedRuleName, 160)),
                Reason = reason,
                InspectionError = null,
            };
        }

        private static string PublisherStatusText(TargetPublisherStatus status)
        {
            return PublisherStatusNames.TryGetValue(status, out string? name) ? name : LaunchAuditRecord.UnknownValue;
        }

        private static string DecisionText(UacRuleAction decision)
        {
            if (decision == UacRuleAction.Allow)
            {
                return "allow";
            }

            return decision == UacRuleAction.Deny ? "deny" : "prompt";
        }

        private static string BoundPathOrUnknown(string? value)
        {
            string sanitized = BoundText(value, LaunchAuditRecord.MaximumRecordedPathLength);
            return sanitized.Length == 0 ? LaunchAuditRecord.UnknownValue : sanitized;
        }

        private static string BoundText(string? value, int maximumLength)
        {
            return LaunchAuditFormatter.Sanitize(value, maximumLength);
        }

        private static string? EmptyToNull(string? value)
        {
            return string.IsNullOrEmpty(value) ? null : value;
        }
    }

    /// <summary>
    /// Fixed-window in-memory rate limiter for launch audit requests. Caller keys may
    /// be SIDs and are never written to audit records or logs.
    /// </summary>
    public sealed class LaunchAuditRateLimiter
    {
        public const int MaximumRequestsPerCaller = 10;
        public const int MaximumRequestsGlobal = 30;
        public const int MaximumTrackedCallers = 256;
        public static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

        private readonly Lock gate = new Lock();
        private readonly Func<DateTimeOffset> utcNow;
        private readonly int maximumRequestsPerCaller;
        private readonly int maximumRequestsGlobal;
        private readonly int maximumTrackedCallers;
        private readonly Dictionary<string, CallerWindow> callers = new Dictionary<string, CallerWindow>(StringComparer.Ordinal);
        private DateTimeOffset globalWindowStart = DateTimeOffset.MinValue;
        private int globalCount;
        private long rejected;

        public LaunchAuditRateLimiter(
            Func<DateTimeOffset>? utcNow = null,
            int maximumRequestsPerCaller = MaximumRequestsPerCaller,
            int maximumRequestsGlobal = MaximumRequestsGlobal,
            int maximumTrackedCallers = MaximumTrackedCallers)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumRequestsPerCaller);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumRequestsGlobal);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumTrackedCallers);

            this.utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
            this.maximumRequestsPerCaller = maximumRequestsPerCaller;
            this.maximumRequestsGlobal = maximumRequestsGlobal;
            this.maximumTrackedCallers = maximumTrackedCallers;
        }

        public long RejectedCount => Interlocked.Read(ref this.rejected);

        public bool TryAcquire(string callerKey)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(callerKey);
            DateTimeOffset now = this.utcNow();
            lock (this.gate)
            {
                this.PruneExpired(now);
                if ((now - this.globalWindowStart) >= Window)
                {
                    this.globalWindowStart = now;
                    this.globalCount = 0;
                }

                if (this.globalCount >= this.maximumRequestsGlobal)
                {
                    Interlocked.Increment(ref this.rejected);
                    return false;
                }

                if (!this.TryGetCallerWindow(callerKey, now, out CallerWindow? window))
                {
                    Interlocked.Increment(ref this.rejected);
                    return false;
                }

                if (window.Count >= this.maximumRequestsPerCaller)
                {
                    Interlocked.Increment(ref this.rejected);
                    return false;
                }

                window.Count++;
                this.globalCount++;
                return true;
            }
        }

        private bool TryGetCallerWindow(string callerKey, DateTimeOffset now, [NotNullWhen(true)] out CallerWindow? window)
        {
            if (this.callers.TryGetValue(callerKey, out window) && (now - window.Start) < Window)
            {
                return true;
            }

            if (this.callers.Count >= this.maximumTrackedCallers && !this.callers.ContainsKey(callerKey))
            {
                window = null;
                return false;
            }

            window = new CallerWindow(now);
            this.callers[callerKey] = window;
            return true;
        }

        private void PruneExpired(DateTimeOffset now)
        {
            List<string>? expired = null;
            foreach (KeyValuePair<string, CallerWindow> entry in this.callers)
            {
                if ((now - entry.Value.Start) >= Window)
                {
                    expired ??= new List<string>();
                    expired.Add(entry.Key);
                }
            }

            if (expired != null)
            {
                foreach (string key in expired)
                {
                    this.callers.Remove(key);
                }
            }
        }

        private sealed class CallerWindow
        {
            public CallerWindow(DateTimeOffset start)
            {
                this.Start = start;
            }

            public DateTimeOffset Start { get; }

            public int Count { get; set; }
        }
    }

    /// <summary>
    /// Bounded append-only audit file rotation. Keeps the active file plus up to
    /// five backups, each capped at the configured size.
    /// </summary>
    public static class LaunchAuditLogFile
    {
        public const long MaximumFileBytes = 5L * 1024 * 1024;
        public const int MaximumBackups = 5;

        public static void AppendLine(string path, string line)
        {
            AppendLine(path, line, MaximumFileBytes, MaximumBackups);
        }

        public static void AppendLine(string path, string line, long maximumBytes, int maximumBackups)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(path);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumBytes);
            ArgumentOutOfRangeException.ThrowIfNegative(maximumBackups);

            RotateIfNeeded(path, maximumBytes, maximumBackups);
            File.AppendAllText(path, line, new UTF8Encoding(false));
        }

        private static void RotateIfNeeded(string path, long maximumBytes, int maximumBackups)
        {
            FileInfo file = new FileInfo(path);
            if (!file.Exists || file.Length <= maximumBytes)
            {
                return;
            }

            if (maximumBackups == 0)
            {
                File.Delete(path);
                return;
            }

            string oldest = path + "." + maximumBackups.ToString(CultureInfo.InvariantCulture);
            if (File.Exists(oldest))
            {
                File.Delete(oldest);
            }

            for (int index = maximumBackups - 1; index >= 1; index--)
            {
                string from = path + "." + index.ToString(CultureInfo.InvariantCulture);
                string to = path + "." + (index + 1).ToString(CultureInfo.InvariantCulture);
                if (File.Exists(from))
                {
                    File.Move(from, to, true);
                }
            }

            File.Move(path, path + ".1", true);
        }
    }
}
