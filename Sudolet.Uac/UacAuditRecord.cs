namespace Sudolet.Uac
{
    using System;
    using System.Text;
    using System.Text.Json;
    using System.Text.Json.Serialization;

    public sealed class UacAuditRecord
    {
        public const string UnknownValue = "unknown";

        private string? attribution;

        public string Type { get; set; } = "uac_audit";

        public int SchemaVersion { get; set; } = 1;

        public DateTimeOffset ObservedAtUtc { get; set; }

        public string Signal { get; set; } = "etw:Microsoft-Windows-LUA/15028";

        public int EtwEventId { get; set; } = 15028;

        public int EtwEventVersion { get; set; }

        public bool SourceVerified { get; set; }

        public string TargetPath { get; set; } = string.Empty;

        public string CanonicalPath { get; set; } = UnknownValue;

        public string CommandLine { get; set; } = string.Empty;

        /// <summary>Null when no command line was observed.</summary>
        public int? CommandLineLength { get; set; }

        public string? CommandLineHmac { get; set; }

        public string? Sha256 { get; set; }

        public string HashStatus { get; set; } = "unavailable";

        public string PublisherStatus { get; set; } = UnknownValue;

        public string? Publisher { get; set; }

        public string? SignerThumbprint { get; set; }

        public string? ConsoleUserName { get; set; }

        public string? ConsoleUserSid { get; set; }

        /// <summary>How the console user fields were obtained; unknown when none were resolved.</summary>
        public string Attribution
        {
            get => this.attribution ?? (this.ConsoleUserName == null && this.ConsoleUserSid == null ? UnknownValue : "console_session");
            set => this.attribution = value;
        }

        public int? SessionId { get; set; }

        public string Mode { get; set; } = "audit";

        public bool Enforced { get; set; }

        public string WouldDecision { get; set; } = UnknownValue;

        /// <summary>Whether the elevation was approved. The 15028 signal does not say.</summary>
        public string Outcome { get; set; } = UnknownValue;

        public string? MatchedRuleId { get; set; }

        public string? MatchedRuleName { get; set; }

        public string? Reason { get; set; }
    }

    [JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = false)]
    [JsonSerializable(typeof(UacAuditRecord))]
    public partial class UacAuditJsonContext : JsonSerializerContext
    {
    }

    /// <summary>
    /// Formats UAC audit records for untrusted sinks. Raw command lines go only to the
    /// protected JSONL store; the Application Event Log (readable by Interactive Users)
    /// receives target metadata, command-line length/hash, and the would-be decision.
    /// </summary>
    public static class UacAuditRecordFormatter
    {
        public static string ToJsonLine(UacAuditRecord record)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }

            return JsonSerializer.Serialize(record, UacAuditJsonContext.Default.UacAuditRecord);
        }

        public static string ToEventLogSummary(UacAuditRecord record)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }

            return string.Join(
                " ",
                "uac_audit=1",
                "mode=" + Sanitize(record.Mode, 32),
                "enforced=" + (record.Enforced ? "true" : "false"),
                "etw=Microsoft-Windows-LUA/15028",
                "etwVersion=" + record.EtwEventVersion.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "sourceVerified=" + (record.SourceVerified ? "true" : "false"),
                "target=\"" + Sanitize(record.TargetPath, 512) + "\"",
                "canonical=\"" + Sanitize(record.CanonicalPath ?? UacAuditRecord.UnknownValue, 512) + "\"",
                "sha256=" + (record.Sha256 ?? "unavailable"),
                "commandLineLength=" + (record.CommandLineLength?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? UacAuditRecord.UnknownValue),
                "commandLineHmac=" + (record.CommandLineHmac ?? "unavailable"),
                "hashStatus=" + Sanitize(record.HashStatus, 32),
                "publisherStatus=" + Sanitize(record.PublisherStatus ?? UacAuditRecord.UnknownValue, 32),
                "publisher=\"" + Sanitize(record.Publisher ?? UacAuditRecord.UnknownValue, 256) + "\"",
                "attribution=" + Sanitize(record.Attribution, 32),
                "consoleUser=\"" + Sanitize(record.ConsoleUserName ?? UacAuditRecord.UnknownValue, 256) + "\"",
                "session=" + (record.SessionId.HasValue ? record.SessionId.Value.ToString(System.Globalization.CultureInfo.InvariantCulture) : "unknown"),
                "wouldDecision=" + Sanitize(record.WouldDecision, 32),
                "outcome=" + Sanitize(record.Outcome, 32),
                "matchedRule=\"" + Sanitize(record.MatchedRuleId ?? string.Empty, 100) + "\"",
                "matchedRuleName=\"" + Sanitize(record.MatchedRuleName ?? string.Empty, 160) + "\"",
                "reason=\"" + Sanitize(record.Reason ?? string.Empty, 128) + "\"");
        }

        public static string ComputeHmacSha256(string value, byte[] key)
        {
            if (value == null)
            {
                throw new ArgumentNullException(nameof(value));
            }

            if (key == null || key.Length == 0)
            {
                throw new ArgumentException("A non-empty key is required.", nameof(key));
            }

            using (System.Security.Cryptography.HMACSHA256 hmac = new System.Security.Cryptography.HMACSHA256(key))
            {
                return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
            }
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
}
