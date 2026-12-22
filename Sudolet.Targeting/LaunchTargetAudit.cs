namespace Sudolet.Targeting
{
    using System;
    using System.IO;
    using System.Text;
    using System.Text.Json;
    using System.Text.Json.Serialization;
    using System.Threading;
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

            if (identity == null)
            {
                throw new ArgumentNullException(nameof(identity));
            }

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
    /// client-supplied path must invoke this while impersonating that client.
    /// </summary>
    public static class LaunchTargetInspector
    {
        public const int MaximumPathLength = 512;
        public const long MaximumFileBytes = 512L * 1024 * 1024;
        public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(5);

        public static LaunchTargetInspection InspectFile(string? path)
        {
            return InspectFile(path, DefaultTimeout);
        }

        public static LaunchTargetInspection InspectFile(string? path, TimeSpan timeout)
        {
            if (timeout <= TimeSpan.Zero || timeout.TotalMilliseconds > int.MaxValue)
            {
                throw new ArgumentOutOfRangeException(nameof(timeout));
            }

            if (!TargetPathValidator.TryNormalize(path, out string normalized, out string error))
            {
                return LaunchTargetInspection.Failure(null, "unsupported_path");
            }

            if (normalized.Length > MaximumPathLength)
            {
                return LaunchTargetInspection.Failure(normalized, "unsupported_path");
            }

            string? root = Path.GetPathRoot(normalized);
            bool fixedDrive = false;
            try
            {
                fixedDrive = !string.IsNullOrEmpty(root) && new DriveInfo(root).DriveType == DriveType.Fixed;
            }
            catch (Exception exception) when (exception is ArgumentException || exception is IOException || exception is UnauthorizedAccessException || exception is NotSupportedException)
            {
                fixedDrive = false;
            }

            if (!fixedDrive)
            {
                return LaunchTargetInspection.Failure(normalized, "not_fixed_drive");
            }

            try
            {
                FileInfo info = new FileInfo(normalized);
                if (!info.Exists)
                {
                    return LaunchTargetInspection.Failure(normalized, "not_found");
                }

                if (info.Length > MaximumFileBytes)
                {
                    return LaunchTargetInspection.Failure(normalized, "too_large");
                }
            }
            catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException || exception is NotSupportedException || exception is ArgumentException)
            {
                return LaunchTargetInspection.Failure(normalized, "target_unreadable");
            }

            using (CancellationTokenSource timeoutSource = new CancellationTokenSource(timeout))
            {
                bool ok = TargetIdentityInspector.TryInspectFile(normalized, timeoutSource.Token, out TargetIdentityResult? result, out string inspectionError);
                if (ok && result != null)
                {
                    return LaunchTargetInspection.Success(normalized, result);
                }

                if (timeoutSource.IsCancellationRequested || string.Equals(inspectionError, "target_timeout", StringComparison.Ordinal))
                {
                    return LaunchTargetInspection.Failure(normalized, "timeout");
                }

                return LaunchTargetInspection.Failure(normalized, MapInspectionError(inspectionError));
            }
        }

        private static string MapInspectionError(string error)
        {
            if (string.IsNullOrWhiteSpace(error))
            {
                return "error";
            }

            return error == "target_too_large" ? "too_large" : error!;
        }
    }

    public sealed class LaunchAuditRecord
    {
        public const string UnknownValue = "unknown";

        public string Type { get; set; } = "launch_audit";

        public int SchemaVersion { get; set; } = 1;

        public DateTimeOffset ObservedAtUtc { get; set; }

        public string Signal { get; set; } = "shell_launcher";

        public string TargetPath { get; set; } = UnknownValue;

        public string CanonicalPath { get; set; } = UnknownValue;

        public string? Sha256 { get; set; }

        public string HashStatus { get; set; } = "unknown";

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
    /// caller identity. Both sinks receive only the observed target metadata.
    /// </summary>
    public static class LaunchAuditFormatter
    {
        public static string ToJsonLine(LaunchAuditRecord record)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }

            return JsonSerializer.Serialize(record, LaunchAuditJsonContext.Default.LaunchAuditRecord);
        }

        public static string ToEventLogSummary(LaunchAuditRecord record)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }

            return string.Join(
                " ",
                "launch_audit=1",
                "mode=" + Sanitize(record.Mode, 32),
                "enforced=" + (record.Enforced ? "true" : "false"),
                "signal=" + Sanitize(record.Signal, 32),
                "target=\"" + Sanitize(record.TargetPath, 512) + "\"",
                "canonicalPath=\"" + Sanitize(record.CanonicalPath, 512) + "\"",
                "sha256=" + Sanitize(record.Sha256 ?? LaunchAuditRecord.UnknownValue, 64),
                "hashStatus=" + Sanitize(record.HashStatus, 64),
                "publisherStatus=" + Sanitize(record.PublisherStatus, 32),
                "publisher=\"" + Sanitize(record.Publisher ?? LaunchAuditRecord.UnknownValue, 256) + "\"",
                "signerThumbprint=" + Sanitize(record.SignerThumbprint ?? LaunchAuditRecord.UnknownValue, 128),
                "wouldDecision=" + Sanitize(record.WouldDecision, 32),
                "outcome=" + Sanitize(record.Outcome, 32),
                "matchedRule=\"" + Sanitize(record.MatchedRuleId ?? string.Empty, 100) + "\"",
                "matchedRuleName=\"" + Sanitize(record.MatchedRuleName ?? string.Empty, 160) + "\"",
                "reason=\"" + Sanitize(record.Reason, 128) + "\"",
                "inspectionError=\"" + Sanitize(record.InspectionError ?? string.Empty, 64) + "\"");
        }

        public static string Sanitize(string? value, int maximumLength)
        {
            if (string.IsNullOrEmpty(value))
            {
                return string.Empty;
            }

            StringBuilder builder = new StringBuilder(Math.Min(value!.Length, maximumLength));
            foreach (char character in value)
            {
                bool unsafeCharacter = char.IsControl(character)
                    || char.GetUnicodeCategory(character) == System.Globalization.UnicodeCategory.Format
                    || character == '"';
                builder.Append(unsafeCharacter ? ' ' : character);
                if (builder.Length >= maximumLength)
                {
                    break;
                }
            }

            return builder.ToString().Trim();
        }
    }

    /// <summary>
    /// Audit-only bridge from W3 target identity to the existing Sudolet.Policy rules.
    /// It never returns an enforced decision.
    /// </summary>
    public static class LaunchTargetAudit
    {
        public static LaunchAuditRecord Evaluate(LaunchTargetInspection inspection, UacRuleSet ruleSet, DateTimeOffset observedAtUtc)
        {
            if (inspection == null)
            {
                throw new ArgumentNullException(nameof(inspection));
            }

            if (ruleSet == null)
            {
                throw new ArgumentNullException(nameof(ruleSet));
            }

            string normalizedPath = (inspection.NormalizedPath ?? string.Empty).Trim();
            TargetIdentityResult? identity = inspection.Identity;
            string? canonicalPath = identity != null && !string.IsNullOrWhiteSpace(identity.CanonicalPath)
                ? identity.CanonicalPath
                : null;
            bool trustedPublisher = identity != null && identity.PublisherStatus == TargetPublisherStatus.Trusted;
            string? publisher = trustedPublisher && !string.IsNullOrWhiteSpace(identity!.Publisher)
                ? identity.Publisher
                : null;
            string? signerThumbprint = trustedPublisher && !string.IsNullOrWhiteSpace(identity!.SignerThumbprint)
                ? identity.SignerThumbprint
                : null;

            UacRequestFacts facts = new UacRequestFacts
            {
                TargetPath = canonicalPath ?? normalizedPath,
                CommandLine = string.Empty,
                Sha256 = identity?.Sha256,
                Publisher = publisher,
                SignerThumbprint = signerThumbprint,
                ObservedAtUtc = observedAtUtc,
            };

            UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(ruleSet, facts);
            bool rulesOff = string.Equals(evaluation.Mode, "off", StringComparison.Ordinal);
            string inspectionError = inspection.Succeeded
                ? string.Empty
                : (string.IsNullOrWhiteSpace(inspection.Error) ? LaunchAuditRecord.UnknownValue : inspection.Error);

            return new LaunchAuditRecord
            {
                ObservedAtUtc = observedAtUtc,
                TargetPath = normalizedPath.Length == 0 ? LaunchAuditRecord.UnknownValue : normalizedPath,
                CanonicalPath = canonicalPath ?? LaunchAuditRecord.UnknownValue,
                Sha256 = identity?.Sha256,
                HashStatus = inspection.Succeeded ? "ok" : (inspectionError.Length == 0 ? LaunchAuditRecord.UnknownValue : inspectionError),
                PublisherStatus = identity != null ? PublisherStatusText(identity.PublisherStatus) : LaunchAuditRecord.UnknownValue,
                Publisher = publisher,
                SignerThumbprint = signerThumbprint,
                Mode = evaluation.Mode,
                Enforced = false,
                WouldDecision = DecisionText(evaluation.Decision),
                Outcome = LaunchAuditRecord.UnknownValue,
                MatchedRuleId = evaluation.MatchedRuleId,
                MatchedRuleName = evaluation.MatchedRuleName,
                Reason = rulesOff ? "rules_mode_off" : (evaluation.MatchedRuleId == null ? "no_rule_matched" : "rule_matched"),
                InspectionError = inspection.Succeeded ? null : inspectionError,
            };
        }

        private static string PublisherStatusText(TargetPublisherStatus status)
        {
            switch (status)
            {
                case TargetPublisherStatus.Trusted:
                    return "trusted";
                case TargetPublisherStatus.Unsigned:
                    return "unsigned";
                case TargetPublisherStatus.InvalidSignature:
                    return "invalid_signature";
                case TargetPublisherStatus.CatalogSigned:
                    return "catalog_signed";
                case TargetPublisherStatus.Unavailable:
                    return "unavailable";
                case TargetPublisherStatus.Ambiguous:
                    return "ambiguous";
                case TargetPublisherStatus.Unknown:
                default:
                    return LaunchAuditRecord.UnknownValue;
            }
        }

        private static string DecisionText(UacRuleAction decision)
        {
            switch (decision)
            {
                case UacRuleAction.Allow:
                    return "allow";
                case UacRuleAction.Deny:
                    return "deny";
                case UacRuleAction.Prompt:
                default:
                    return "prompt";
            }
        }
    }
}
