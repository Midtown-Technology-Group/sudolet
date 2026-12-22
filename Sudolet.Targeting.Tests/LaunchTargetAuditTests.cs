namespace Sudolet.Targeting.Tests
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Security.Cryptography;
    using System.Text.Json;
    using System.Threading;
    using Microsoft.Win32.SafeHandles;
    using Sudolet.Policy;
    using Sudolet.Targeting;
    using Xunit;

    public sealed class LaunchTargetAuditTests
    {
        private const string TargetHash = "1111111111111111111111111111111111111111111111111111111111111111";
        private const string Thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";
        private static readonly string[] ExpectedMissingInspectionErrors = new[] { "not_fixed_drive", "not_found", "target_unreadable" };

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
        public void Failed_inspection_never_evaluates_path_rules_and_stays_unknown()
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

            Assert.Equal(LaunchAuditRecord.UnknownValue, record.WouldDecision);
            Assert.Null(record.MatchedRuleId);
            Assert.Equal("inspection_failed", record.Reason);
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
        public void Invalid_path_failure_records_unknown_target_and_unknown_decision()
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
            Assert.Equal(LaunchAuditRecord.UnknownValue, record.WouldDecision);
            Assert.Equal("inspection_failed", record.Reason);
            Assert.Equal("unsupported_path", record.HashStatus);
            Assert.False(record.Enforced);
        }

        [Fact]
        public void Failed_inspection_bounds_over_length_paths_in_records()
        {
            string hugePath = @"C:\" + new string('x', 2000) + ".exe";
            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(
                LaunchTargetInspection.Failure(hugePath, "unsupported_path"),
                UacRuleStore.CreateDefaultRuleSet(),
                DateTimeOffset.UtcNow);

            Assert.Equal(LaunchAuditRecord.MaximumRecordedPathLength, record.TargetPath.Length);
            Assert.DoesNotContain(hugePath, record.TargetPath, StringComparison.Ordinal);
            Assert.Equal(LaunchAuditRecord.UnknownValue, record.WouldDecision);
        }

        [Fact]
        public void Failed_inspection_with_rules_off_reports_off_and_no_decision()
        {
            LaunchTargetInspection inspection = LaunchTargetInspection.Failure(@"C:\Tools\tool.exe", "timeout");
            UacRuleSet rules = RuleSet();
            rules.Mode = UacControlMode.Off;

            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(inspection, rules, DateTimeOffset.UtcNow);

            Assert.Equal("off", record.Mode);
            Assert.Equal(LaunchAuditRecord.UnknownValue, record.WouldDecision);
            Assert.Equal("inspection_failed", record.Reason);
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
        public void Trusted_publisher_metadata_is_sanitized_and_all_statuses_map()
        {
            TargetIdentityResult identity = Identity(
                @"C:\Tools\tool.exe",
                TargetPublisherStatus.Trusted,
                TargetHash,
                "Contoso\"\r\nLtd",
                Thumbprint);
            LaunchAuditRecord record = LaunchTargetAudit.Evaluate(
                LaunchTargetInspection.Success(@"C:\Tools\tool.exe", identity),
                UacRuleStore.CreateDefaultRuleSet(),
                DateTimeOffset.UtcNow);

            Assert.Equal("Contoso   Ltd", record.Publisher);
            Assert.DoesNotContain("\r", record.Publisher!, StringComparison.Ordinal);
            Assert.DoesNotContain("\n", record.Publisher!, StringComparison.Ordinal);

            Dictionary<TargetPublisherStatus, string> expected = new Dictionary<TargetPublisherStatus, string>
            {
                [TargetPublisherStatus.Trusted] = "trusted",
                [TargetPublisherStatus.Unsigned] = "unsigned",
                [TargetPublisherStatus.InvalidSignature] = "invalid_signature",
                [TargetPublisherStatus.CatalogSigned] = "catalog_signed",
                [TargetPublisherStatus.Unavailable] = "unavailable",
                [TargetPublisherStatus.Ambiguous] = "ambiguous",
                [TargetPublisherStatus.Unknown] = "unknown",
            };
            foreach (KeyValuePair<TargetPublisherStatus, string> entry in expected)
            {
                TargetIdentityResult statusIdentity = Identity(@"C:\Tools\tool.exe", entry.Key, TargetHash, "Publisher", Thumbprint);
                LaunchAuditRecord statusRecord = LaunchTargetAudit.Evaluate(
                    LaunchTargetInspection.Success(@"C:\Tools\tool.exe", statusIdentity),
                    UacRuleStore.CreateDefaultRuleSet(),
                    DateTimeOffset.UtcNow);
                Assert.Equal(entry.Value, statusRecord.PublisherStatus);
            }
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
        public void Formatter_emits_unambiguous_json_and_escapes_path_controls()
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
            const string Prefix = "launch_audit=1 ";

            Assert.StartsWith(Prefix, summary, StringComparison.Ordinal);
            Assert.DoesNotContain("\r", summary, StringComparison.Ordinal);
            Assert.DoesNotContain("\n", summary, StringComparison.Ordinal);
            Assert.DoesNotContain("commandLine", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("userName", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("sessionId", json, StringComparison.OrdinalIgnoreCase);
            using (JsonDocument parsed = JsonDocument.Parse(summary.Substring(Prefix.Length)))
            {
                JsonElement root = parsed.RootElement;
                Assert.False(root.GetProperty("enforced").GetBoolean());
                Assert.Equal(Thumbprint, root.GetProperty("signerThumbprint").GetString());
                Assert.Equal("allow", root.GetProperty("wouldDecision").GetString());
                Assert.Equal(record.TargetPath, root.GetProperty("targetPath").GetString());
            }
        }

        [Fact]
        public void Formatter_sanitize_handles_empty_controls_lengths_and_surrogate_pairs()
        {
            Assert.Equal(string.Empty, LaunchAuditFormatter.Sanitize(null, 10));
            Assert.Equal(string.Empty, LaunchAuditFormatter.Sanitize("value", 0));
            Assert.Equal("ab   cd", LaunchAuditFormatter.Sanitize("ab\"\r\ncd", 10));
            Assert.Equal("ab", LaunchAuditFormatter.Sanitize("abcdef", 2));
            Assert.Equal(string.Empty, LaunchAuditFormatter.Sanitize("\u202E\"", 10));

            string surrogatePair = "\U0001F600";
            Assert.Equal("a", LaunchAuditFormatter.Sanitize("a" + surrogatePair, 2));
            Assert.Equal("a" + surrogatePair, LaunchAuditFormatter.Sanitize("a" + surrogatePair, 3));
        }

        [Fact]
        public void Null_and_invalid_arguments_are_rejected()
        {
            Assert.Throws<ArgumentException>(() => LaunchTargetInspection.Success(" ", Identity(@"C:\Tools\tool.exe", TargetPublisherStatus.Trusted, TargetHash, "P", Thumbprint)));
            Assert.Throws<ArgumentNullException>(() => LaunchTargetInspection.Success(@"C:\Tools\tool.exe", null!));
            Assert.Throws<ArgumentException>(() => LaunchTargetInspection.Failure(@"C:\Tools\tool.exe", " "));
            Assert.Throws<ArgumentNullException>(() => LaunchAuditFormatter.ToJsonLine(null!));
            Assert.Throws<ArgumentNullException>(() => LaunchAuditFormatter.ToEventLogSummary(null!));
            Assert.Throws<ArgumentNullException>(() => LaunchTargetAudit.Evaluate(null!, UacRuleStore.CreateDefaultRuleSet(), DateTimeOffset.UtcNow));
            Assert.Throws<ArgumentNullException>(() => LaunchTargetAudit.Evaluate(LaunchTargetInspection.Failure(null, "not_found"), null!, DateTimeOffset.UtcNow));
        }

        [Fact]
        public void Inspector_rejects_unsafe_and_over_length_paths()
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
            Assert.Null(longPath.NormalizedPath);

            Assert.Throws<ArgumentOutOfRangeException>(() => LaunchTargetInspector.InspectFile(@"C:\Tools\app.exe", TimeSpan.Zero));
            Assert.Throws<ArgumentOutOfRangeException>(() => LaunchTargetInspector.InspectFile(@"C:\Tools\app.exe", TimeSpan.FromMilliseconds((double)int.MaxValue + 1)));
        }

        [Fact]
        public void Path_validation_reports_drive_failures_and_rejects_over_length()
        {
            Assert.False(LaunchTargetInspector.TryValidateLaunchPath(null, out string normalized, out string error));
            Assert.Equal(string.Empty, normalized);
            Assert.Equal("unsupported_path", error);

            bool valid = LaunchTargetInspector.TryValidateLaunchPath(@"C:\Tools\app.exe", out normalized, out error);
            if (OperatingSystem.IsWindows())
            {
                Assert.True(valid);
                Assert.Equal(@"C:\Tools\app.exe", normalized);
                Assert.Equal(string.Empty, error);
            }
            else
            {
                Assert.False(valid);
                Assert.Equal(string.Empty, normalized);
                Assert.True(error == "not_fixed_drive" || error == "unsupported_path");
            }
        }

        [Fact]
        public void Inspect_opened_file_hashes_a_real_handle_and_handles_cancellation_and_size_limit()
        {
            string path = Path.Combine(Path.GetTempPath(), "sudolet-inspect-" + Guid.NewGuid().ToString("N") + ".bin");
            File.WriteAllBytes(path, new byte[] { 1, 2, 3, 4 });
            try
            {
                string expectedHash = Convert.ToHexString(SHA256.HashData(new byte[] { 1, 2, 3, 4 })).ToLowerInvariant();
                using (SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    LaunchTargetInspection success = LaunchTargetInspector.InspectOpenedFile(path, handle, CancellationToken.None);
                    Assert.True(success.Succeeded, success.Error);
                    Assert.Equal(expectedHash, success.Identity!.Sha256);
                    Assert.True(
                        success.Identity.PublisherStatus == TargetPublisherStatus.Unavailable
                            || success.Identity.PublisherStatus == TargetPublisherStatus.InvalidSignature);
                    Assert.Equal(Path.GetFullPath(path), success.Identity.CanonicalPath);
                }

                using (SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (CancellationTokenSource canceled = new CancellationTokenSource())
                {
                    canceled.Cancel();
                    LaunchTargetInspection timeout = LaunchTargetInspector.InspectOpenedFile(path, handle, canceled.Token);
                    Assert.False(timeout.Succeeded);
                    Assert.Equal("timeout", timeout.Error);
                }

                using (SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    LaunchTargetInspection blank = LaunchTargetInspector.InspectOpenedFile(" ", handle, CancellationToken.None);
                    Assert.Equal("unsupported_path", blank.Error);
                }

                string longPath = @"C:\" + new string('a', LaunchTargetInspector.MaximumPathLength);
                using (SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    LaunchTargetInspection longInspection = LaunchTargetInspector.InspectOpenedFile(longPath, handle, CancellationToken.None);
                    Assert.Equal("unsupported_path", longInspection.Error);
                    Assert.Null(longInspection.NormalizedPath);
                }
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Inspect_opened_file_enforces_512_mb_on_the_open_handle()
        {
            string path = Path.Combine(Path.GetTempPath(), "sudolet-large-" + Guid.NewGuid().ToString("N") + ".bin");
            try
            {
                using (FileStream stream = File.Create(path))
                {
                    stream.SetLength(TargetIdentityInspector.MaximumHashedFileBytes + 1);
                }

                using (SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    LaunchTargetInspection tooLarge = LaunchTargetInspector.InspectOpenedFile(path, handle, CancellationToken.None);
                    Assert.False(tooLarge.Succeeded);
                    Assert.Equal("too_large", tooLarge.Error);
                }
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Rate_limiter_bounds_per_caller_global_and_tracked_callers()
        {
            DateTimeOffset now = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);
            LaunchAuditRateLimiter limiter = new LaunchAuditRateLimiter(() => now);

            for (int i = 0; i < LaunchAuditRateLimiter.MaximumRequestsPerCaller; i++)
            {
                Assert.True(limiter.TryAcquire("S-1-5-21-1"));
            }

            Assert.False(limiter.TryAcquire("S-1-5-21-1"));
            Assert.Equal(1, limiter.RejectedCount);

            now = now.Add(LaunchAuditRateLimiter.Window);
            Assert.True(limiter.TryAcquire("S-1-5-21-1"));
            Assert.Throws<ArgumentException>(() => limiter.TryAcquire(" "));

            LaunchAuditRateLimiter globalLimiter = new LaunchAuditRateLimiter(() => now);
            for (int caller = 0; caller < LaunchAuditRateLimiter.MaximumRequestsPerCaller + 2; caller++)
            {
                for (int request = 0; request < LaunchAuditRateLimiter.MaximumRequestsPerCaller; request++)
                {
                    bool allowed = globalLimiter.TryAcquire("S-1-5-21-" + caller);
                    if ((caller * LaunchAuditRateLimiter.MaximumRequestsPerCaller) + request >= LaunchAuditRateLimiter.MaximumRequestsGlobal)
                    {
                        Assert.False(allowed);
                    }
                    else
                    {
                        Assert.True(allowed);
                    }
                }
            }

            LaunchAuditRateLimiter trackedLimiter = new LaunchAuditRateLimiter(
                () => now,
                maximumRequestsGlobal: LaunchAuditRateLimiter.MaximumTrackedCallers + 10);
            for (int caller = 0; caller < LaunchAuditRateLimiter.MaximumTrackedCallers; caller++)
            {
                Assert.True(trackedLimiter.TryAcquire("caller-" + caller));
            }

            Assert.False(trackedLimiter.TryAcquire("caller-overflow"));
        }

        [Fact]
        public void Audit_log_file_keeps_bounded_multiple_backups()
        {
            string directory = Path.Combine(Path.GetTempPath(), "sudolet-log-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                string path = Path.Combine(directory, "launch-audit.jsonl");
                LaunchAuditLogFile.AppendLine(path, "line1\n", 5, 2);
                LaunchAuditLogFile.AppendLine(path, "line2\n", 5, 2);
                LaunchAuditLogFile.AppendLine(path, "line3\n", 5, 2);
                LaunchAuditLogFile.AppendLine(path, "line4\n", 5, 2);
                LaunchAuditLogFile.AppendLine(path, "line5\n", 5, 2);

                Assert.Equal("line5\n", File.ReadAllText(path));
                Assert.Equal("line4\n", File.ReadAllText(path + ".1"));
                Assert.Equal("line3\n", File.ReadAllText(path + ".2"));
                Assert.False(File.Exists(path + ".3"));

                LaunchAuditLogFile.AppendLine(path, "x", 1, 0);
                Assert.Equal("x", File.ReadAllText(path));
                Assert.Throws<ArgumentOutOfRangeException>(() => LaunchAuditLogFile.AppendLine(path, "x", 0, 1));
                Assert.Throws<ArgumentOutOfRangeException>(() => LaunchAuditLogFile.AppendLine(path, "x", 1, -1));
                Assert.Throws<ArgumentException>(() => LaunchAuditLogFile.AppendLine(" ", "x"));
            }
            finally
            {
                Directory.Delete(directory, true);
            }
        }

        [Fact]
        public void Inspector_reports_missing_or_unavailable_drive_as_failure()
        {
            LaunchTargetInspection inspection = LaunchTargetInspector.InspectFile(@"C:\SudoletMissingTargetFolder\missing.exe");

            Assert.False(inspection.Succeeded);
            Assert.Null(inspection.Identity);
            Assert.Contains(inspection.Error, ExpectedMissingInspectionErrors);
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
