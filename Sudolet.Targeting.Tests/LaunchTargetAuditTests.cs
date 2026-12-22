namespace Sudolet.Targeting.Tests
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Security.Cryptography;
    using System.Text;
    using Sudolet.Policy;
    using Sudolet.Targeting;
    using Xunit;

    public sealed class LaunchTargetAuditTests
    {
        private const string TargetHash = "1111111111111111111111111111111111111111111111111111111111111111";
        private const string Thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";

        [Fact]
        public void Evaluate_matches_canonical_path_hash_publisher_and_thumbprint_without_enforcement()
        {
            TargetIdentityResult identity = Identity(
                @"C:\Program Files\Contoso\Setup.exe",
                TargetPublisherStatus.Trusted,
                TargetHash,
                "Contoso Software Ltd",
                Thumbprint);
            LaunchTargetInspection inspection = LaunchTargetInspection.Success(@"C:\PROGRA~1\Contoso\Setup.exe", identity);
            UacRuleSet rules = RuleSet(new UacRuleDefinition
            {
                Id = "allow-contoso",
                Name = "Allow pinned Contoso installer",
                Action = UacRuleAction.Allow,
                Match = new UacRuleMatch
                {
                    Path = @"C:\Program Files\Contoso\*.exe",
                    Sha256 = TargetHash.ToUpperInvariant(),
                    Publisher = "Contoso*",
                    SignerThumbprint = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67",
                },
            });
            DateTimeOffset observed = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(inspection, rules, observed);

            Assert.Equal("allow", record.WouldDecision);
            Assert.Equal("rule_matched", record.Reason);
            Assert.Equal("allow-contoso", record.MatchedRuleId);
            Assert.Equal("Allow pinned Contoso installer", record.MatchedRuleName);
            Assert.Equal("audit", record.Mode);
            Assert.False(record.Enforced);
            Assert.Equal(observed, record.ObservedAtUtc);
            Assert.Equal(@"C:\PROGRA~1\Contoso\Setup.exe", record.TargetPath);
            Assert.Equal(@"C:\Program Files\Contoso\Setup.exe", record.CanonicalPath);
            Assert.Equal(TargetHash, record.Sha256);
            Assert.Equal("ok", record.HashStatus);
            Assert.Equal("trusted", record.PublisherStatus);
            Assert.Equal("Contoso Software Ltd", record.Publisher);
            Assert.Equal(Thumbprint, record.SignerThumbprint);
            Assert.Equal(LaunchAuditRecord.UnknownValue, record.Outcome);
            Assert.Null(record.InspectionError);
        }

        [Fact]
        public void Canonical_path_drives_path_rules_not_the_short_name()
        {
            TargetIdentityResult identity = Identity(
                @"C:\Program Files\Contoso\Setup.exe",
                TargetPublisherStatus.Trusted,
                TargetHash,
                "Contoso Software Ltd",
                Thumbprint);
            LaunchTargetInspection inspection = LaunchTargetInspection.Success(@"C:\PROGRA~1\Contoso\Setup.exe", identity);
            UacRuleSet rules = RuleSet(
                new UacRuleDefinition
                {
                    Id = "allow-short-name",
                    Action = UacRuleAction.Allow,
                    Match = new UacRuleMatch { Path = @"C:\PROGRA~1\**" },
                },
                new UacRuleDefinition
                {
                    Id = "deny-real-path",
                    Action = UacRuleAction.Deny,
                    Match = new UacRuleMatch { Path = @"C:\Program Files\Contoso\*.exe" },
                });

            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(inspection, rules, DateTimeOffset.UtcNow);

            Assert.Equal("deny", record.WouldDecision);
            Assert.Equal("deny-real-path", record.MatchedRuleId);
            Assert.False(record.Enforced);
        }

        [Fact]
        public void Inspection_failure_stays_unknown_and_still_audits_without_enforcement()
        {
            LaunchTargetInspection inspection = LaunchTargetInspection.Failure(@"C:\Users\Test\AppData\Local\Temp\missing.exe", "not_found");
            UacRuleSet rules = RuleSet(
                new UacRuleDefinition
                {
                    Id = "deny-temp",
                    Action = UacRuleAction.Deny,
                    Match = new UacRuleMatch { Path = @"C:\Users\*\AppData\Local\Temp\*.exe" },
                },
                new UacRuleDefinition
                {
                    Id = "allow-any-hash",
                    Action = UacRuleAction.Allow,
                    Match = new UacRuleMatch { Sha256 = TargetHash },
                });

            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(inspection, rules, DateTimeOffset.UtcNow);

            Assert.Equal("deny", record.WouldDecision);
            Assert.Equal("deny-temp", record.MatchedRuleId);
            Assert.Equal("not_found", record.HashStatus);
            Assert.Equal("not_found", record.InspectionError);
            Assert.Equal(LaunchAuditRecord.UnknownValue, record.PublisherStatus);
            Assert.Equal(LaunchAuditRecord.UnknownValue, record.CanonicalPath);
            Assert.Null(record.Sha256);
            Assert.Null(record.Publisher);
            Assert.Null(record.SignerThumbprint);
            Assert.Equal("audit", record.Mode);
            Assert.False(record.Enforced);
        }

        [Fact]
        public void Invalid_path_failure_records_unknown_target_and_prompts_by_default()
        {
            LaunchTargetInspection inspection = LaunchTargetInspection.Failure(null, "unsupported_path");
            UacRuleSet rules = RuleSet(new UacRuleDefinition
            {
                Id = "deny-all",
                Action = UacRuleAction.Deny,
                Match = new UacRuleMatch { Path = @"C:\*" },
            });

            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(inspection, rules, DateTimeOffset.UtcNow);

            Assert.Equal(LaunchAuditRecord.UnknownValue, record.TargetPath);
            Assert.Equal("prompt", record.WouldDecision);
            Assert.Equal("no_rule_matched", record.Reason);
            Assert.Equal("unsupported_path", record.HashStatus);
            Assert.False(record.Enforced);
        }

        [Fact]
        public void Publisher_criteria_only_use_trusted_identity_metadata()
        {
            TargetIdentityResult identity = Identity(
                @"C:\Tools\tool.exe",
                TargetPublisherStatus.Unsigned,
                TargetHash,
                "Contoso Software Ltd",
                Thumbprint);
            LaunchTargetInspection inspection = LaunchTargetInspection.Success(@"C:\Tools\tool.exe", identity);
            UacRuleSet rules = RuleSet(
                new UacRuleDefinition
                {
                    Id = "publisher-allow",
                    Action = UacRuleAction.Allow,
                    Match = new UacRuleMatch { Publisher = "Contoso*" },
                },
                new UacRuleDefinition
                {
                    Id = "thumbprint-allow",
                    Action = UacRuleAction.Allow,
                    Match = new UacRuleMatch { SignerThumbprint = Thumbprint },
                });

            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(inspection, rules, DateTimeOffset.UtcNow);

            Assert.Equal("prompt", record.WouldDecision);
            Assert.Equal("no_rule_matched", record.Reason);
            Assert.Equal("unsigned", record.PublisherStatus);
            Assert.Null(record.Publisher);
            Assert.Null(record.SignerThumbprint);
            Assert.False(record.Enforced);
        }

        [Fact]
        public void Rules_mode_off_is_reported_as_off_and_unenforced()
        {
            TargetIdentityResult identity = Identity(
                @"C:\Tools\tool.exe",
                TargetPublisherStatus.Trusted,
                TargetHash,
                "Contoso Software Ltd",
                Thumbprint);
            LaunchTargetInspection inspection = LaunchTargetInspection.Success(@"C:\Tools\tool.exe", identity);
            UacRuleSet rules = RuleSet(new UacRuleDefinition
            {
                Id = "allow-tool",
                Action = UacRuleAction.Allow,
                Match = new UacRuleMatch { Path = @"C:\Tools\*.exe" },
            });
            rules.Mode = UacControlMode.Off;

            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(inspection, rules, DateTimeOffset.UtcNow);

            Assert.Equal("off", record.Mode);
            Assert.Equal("rules_mode_off", record.Reason);
            Assert.False(record.Enforced);
        }

        [Fact]
        public void Formatter_redacts_control_characters_and_never_adds_arguments_or_user_identity()
        {
            LaunchAuditRecord record = new LaunchAuditRecord
            {
                ObservedAtUtc = DateTimeOffset.UtcNow,
                TargetPath = "C:\\Tools\\bad\"name\r\nsecret.exe",
                CanonicalPath = "C:\\Tools\\real.exe",
                Sha256 = TargetHash,
                HashStatus = "ok",
                PublisherStatus = "trusted",
                Publisher = "Contoso\" Ltd",
                SignerThumbprint = Thumbprint,
                WouldDecision = "allow",
                MatchedRuleId = "allow-tool",
                MatchedRuleName = "Allow tool",
                Reason = "rule_matched",
            };

            string summary = LaunchAuditFormatter.ToEventLogSummary(record);
            string json = LaunchAuditFormatter.ToJsonLine(record);

            Assert.Contains("enforced=false", summary, StringComparison.Ordinal);
            Assert.Contains("signerThumbprint=" + Thumbprint, summary, StringComparison.Ordinal);
            Assert.DoesNotContain("\r", summary, StringComparison.Ordinal);
            Assert.DoesNotContain("\n", summary, StringComparison.Ordinal);
            Assert.DoesNotContain("\"name", summary, StringComparison.Ordinal);
            Assert.DoesNotContain("commandLine", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("userName", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("sessionId", json, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("\"enforced\":false", json, StringComparison.Ordinal);
            Assert.Contains("\"signerThumbprint\":\"" + Thumbprint + "\"", json, StringComparison.Ordinal);
            Assert.Contains("\"wouldDecision\":\"allow\"", json, StringComparison.Ordinal);
        }

        [Fact]
        public void Inspector_rejects_unsafe_paths_and_invalid_timeouts_without_opening()
        {
            Assert.Equal("unsupported_path", LaunchTargetInspector.InspectFile(null).Error);
            Assert.Equal("unsupported_path", LaunchTargetInspector.InspectFile(@"\\server\share\app.exe").Error);
            Assert.Equal("unsupported_path", LaunchTargetInspector.InspectFile(@"relative\app.exe").Error);
            Assert.Equal("unsupported_path", LaunchTargetInspector.InspectFile(@"C:\Tools\app.exe:stream").Error);
            Assert.Equal("unsupported_path", LaunchTargetInspector.InspectFile(@"C:\Tools\").Error);

            string tooLong = @"C:\" + new string('a', LaunchTargetInspector.MaximumPathLength) + ".exe";
            LaunchTargetInspection longPath = LaunchTargetInspector.InspectFile(tooLong);
            Assert.False(longPath.Succeeded);
            Assert.Equal("unsupported_path", longPath.Error);
            Assert.Equal(tooLong, longPath.NormalizedPath);

            Assert.Throws<ArgumentOutOfRangeException>(() => LaunchTargetInspector.InspectFile(@"C:\Tools\app.exe", TimeSpan.Zero));
        }

        [Fact]
        public void Inspector_reports_missing_or_unavailable_drive_as_failure()
        {
            LaunchTargetInspection inspection = LaunchTargetInspector.InspectFile(@"C:\SudoletMissingTargetFolder\missing.exe");

            Assert.False(inspection.Succeeded);
            Assert.Null(inspection.Identity);
            Assert.Contains(
                inspection.Error,
                new[] { "not_fixed_drive", "not_found", "target_unreadable" });
        }

        [Fact]
        public void Inspector_reads_real_file_on_windows_and_keeps_publisher_status_explicit()
        {
            if (!OperatingSystem.IsWindows())
            {
                return;
            }

            string path = Path.Combine(Path.GetTempPath(), "sudolet-launch-" + Guid.NewGuid().ToString("N") + ".exe");
            File.Copy(typeof(LaunchTargetInspector).Assembly.Location, path);
            try
            {
                byte[] bytes = File.ReadAllBytes(path);
                string expectedHash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
                LaunchTargetInspection inspection = LaunchTargetInspector.InspectFile(path);
                Assert.True(inspection.Succeeded, inspection.Error);
                Assert.Equal(path, inspection.NormalizedPath);
                Assert.Equal(expectedHash, inspection.Identity!.Sha256);
                Assert.Equal(TargetPublisherStatus.Unsigned, inspection.Identity.PublisherStatus);

                LaunchAuditRecord record = LaunchTargetAudit.Evaluate(inspection, UacRuleStore.CreateDefaultRuleSet(), DateTimeOffset.UtcNow);
                Assert.Equal("ok", record.HashStatus);
                Assert.Equal("unsigned", record.PublisherStatus);
                Assert.Null(record.Publisher);
                Assert.False(record.Enforced);
            }
            finally
            {
                File.Delete(path);
            }
        }

        private static TargetIdentityResult Identity(
            string canonicalPath,
            TargetPublisherStatus status,
            string sha256,
            string publisher,
            string thumbprint)
        {
            return new TargetIdentityResult(
                canonicalPath,
                canonicalPath,
                "00112233:0000000100000002",
                128,
                sha256,
                new PublisherVerificationResult(status, publisher, thumbprint));
        }

        private static UacRuleSet RuleSet(params UacRuleDefinition[] rules)
        {
            return new UacRuleSet
            {
                Mode = UacControlMode.Audit,
                DefaultDecision = UacRuleAction.Prompt,
                Rules = new List<UacRuleDefinition>(rules),
            };
        }
    }
}
