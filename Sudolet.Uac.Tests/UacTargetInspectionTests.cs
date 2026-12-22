namespace Sudolet.Uac.Tests
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Security.Cryptography;
    using System.Threading;
    using System.Threading.Tasks;
    using Sudolet.Policy;
    using Sudolet.Targeting;
    using Sudolet.Uac;
    using Xunit;

    public sealed class UacTargetInspectionTests
    {
        private const string TargetHash = "1111111111111111111111111111111111111111111111111111111111111111";
        private const string Thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";

        [Fact]
        public void InspectOpenedFile_hashes_and_returns_canonical_path()
        {
            string path = Path.Combine(Path.GetTempPath(), "sudolet-uac-" + Guid.NewGuid().ToString("N") + ".exe");
            byte[] content = System.Text.Encoding.UTF8.GetBytes("sudolet uac inspection fixture");
            File.WriteAllBytes(path, content);
            try
            {
                string expectedHash = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
                using Microsoft.Win32.SafeHandles.SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                UacTargetInspection inspection = UacTargetInspector.InspectOpenedFile(path, handle, CancellationToken.None);

                Assert.True(inspection.Succeeded, inspection.HashStatus);
                Assert.Equal("ok", inspection.HashStatus);
                Assert.Equal(expectedHash, inspection.Sha256);
                Assert.False(string.IsNullOrWhiteSpace(inspection.CanonicalPath));
                Assert.NotNull(inspection.Identity);
                Assert.Contains(
                    inspection.PublisherStatus,
                    new[] { "trusted", "unsigned", "invalid_signature", "catalog_signed", "unavailable", "ambiguous", "unknown" });
                if (inspection.PublisherStatus != "trusted")
                {
                    Assert.Null(inspection.Publisher);
                    Assert.Null(inspection.SignerThumbprint);
                }
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void InspectOpenedFile_already_canceled_reports_timeout()
        {
            string path = Path.Combine(Path.GetTempPath(), "sudolet-uac-" + Guid.NewGuid().ToString("N") + ".exe");
            File.WriteAllBytes(path, new byte[] { 1, 2, 3 });
            try
            {
                using Microsoft.Win32.SafeHandles.SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                using CancellationTokenSource cancellation = new CancellationTokenSource();
                cancellation.Cancel();
                UacTargetInspection inspection = UacTargetInspector.InspectOpenedFile(path, handle, cancellation.Token);

                Assert.False(inspection.Succeeded);
                Assert.Equal("timeout", inspection.HashStatus);
                Assert.Null(inspection.Sha256);
                Assert.Null(inspection.CanonicalPath);
                Assert.Null(inspection.Identity);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Inspect_validates_target_path_before_opening()
        {
            Assert.Equal("unsupported_path", UacTargetInspector.Inspect(null, CancellationToken.None).HashStatus);
            Assert.Equal("unsupported_path", UacTargetInspector.Inspect("relative\\app.exe", CancellationToken.None).HashStatus);
            Assert.Equal("unsupported_path", UacTargetInspector.Inspect(@"\\server\share\app.exe", CancellationToken.None).HashStatus);
            Assert.Equal("unsupported_path", UacTargetInspector.Inspect(@"C:\Tools\*.exe", CancellationToken.None).HashStatus);
            Assert.Equal("unsupported_path", UacTargetInspector.Inspect(@"C:\" + new string('a', 510) + ".exe", CancellationToken.None).HashStatus);
            Assert.Equal("alternate_data_stream", UacTargetInspector.Inspect(@"C:\Tools\app.exe:stream", CancellationToken.None).HashStatus);
        }

        [Fact]
        public void Trusted_identity_drives_canonical_path_hash_publisher_and_thumbprint_rules()
        {
            TargetIdentityResult identity = new TargetIdentityResult(
                @"C:\PROGRA~1\Contoso\Setup.exe",
                @"C:\Program Files\Contoso\Setup.exe",
                "00112233:0000000100000002",
                1234,
                TargetHash,
                new PublisherVerificationResult(TargetPublisherStatus.Trusted, "Contoso Software Ltd", Thumbprint));
            UacTargetInspection inspection = UacTargetInspection.Success(identity);
            DateTimeOffset observed = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

            UacRequestFacts facts = UacTargetAudit.CreateRuleFacts(@"C:\PROGRA~1\Contoso\Setup.exe", "\"Setup.exe\" /quiet", inspection, observed);
            Assert.Equal(@"C:\Program Files\Contoso\Setup.exe", facts.TargetPath);
            Assert.Equal(TargetHash, facts.Sha256);
            Assert.Equal("Contoso Software Ltd", facts.Publisher);
            Assert.Equal(Thumbprint, facts.SignerThumbprint);
            Assert.Equal(observed, facts.ObservedAtUtc);

            UacRuleSet rules = new UacRuleSet
            {
                Mode = UacControlMode.Audit,
                Rules = new List<UacRuleDefinition>
                {
                    new UacRuleDefinition
                    {
                        Id = "allow-contoso",
                        Name = "Allow pinned Contoso installer",
                        Action = UacRuleAction.Allow,
                        Match = new UacRuleMatch
                        {
                            Path = @"C:\Program Files\Contoso\*.exe",
                            Sha256 = TargetHash,
                            Publisher = "Contoso*",
                            SignerThumbprint = Thumbprint,
                        },
                    },
                },
            };

            UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(rules, facts);
            Assert.Equal(UacRuleAction.Allow, evaluation.Decision);
            Assert.Equal("allow-contoso", evaluation.MatchedRuleId);
            Assert.False(evaluation.Enforced);

            UacAuditRecord record = new UacAuditRecord();
            UacTargetAudit.PopulateRecord(record, inspection);
            Assert.Equal("ok", record.HashStatus);
            Assert.Equal(TargetHash, record.Sha256);
            Assert.Equal(@"C:\Program Files\Contoso\Setup.exe", record.CanonicalPath);
            Assert.Equal("trusted", record.PublisherStatus);
            Assert.Equal("Contoso Software Ltd", record.Publisher);
            Assert.Equal(Thumbprint, record.SignerThumbprint);
            Assert.Contains("\"canonicalPath\":\"C:\\\\Program Files\\\\Contoso\\\\Setup.exe\"", UacAuditRecordFormatter.ToJsonLine(record), StringComparison.Ordinal);
        }

        [Fact]
        public void Non_trusted_publisher_statuses_never_supply_publisher_metadata()
        {
            Dictionary<TargetPublisherStatus, string> expected = new Dictionary<TargetPublisherStatus, string>
            {
                [TargetPublisherStatus.Unsigned] = "unsigned",
                [TargetPublisherStatus.InvalidSignature] = "invalid_signature",
                [TargetPublisherStatus.CatalogSigned] = "catalog_signed",
                [TargetPublisherStatus.Unavailable] = "unavailable",
                [TargetPublisherStatus.Ambiguous] = "ambiguous",
            };

            foreach (KeyValuePair<TargetPublisherStatus, string> pair in expected)
            {
                TargetIdentityResult identity = new TargetIdentityResult(
                    @"C:\Tools\tool.exe",
                    @"C:\Tools\tool.exe",
                    null,
                    10,
                    TargetHash,
                    new PublisherVerificationResult(pair.Key, "Ignored Publisher", Thumbprint));
                UacTargetInspection inspection = UacTargetInspection.Success(identity);
                UacRequestFacts facts = UacTargetAudit.CreateRuleFacts(@"C:\Tools\tool.exe", string.Empty, inspection, DateTimeOffset.UtcNow);
                UacAuditRecord record = new UacAuditRecord();
                UacTargetAudit.PopulateRecord(record, inspection);

                Assert.Equal(pair.Value, record.PublisherStatus);
                Assert.Equal(pair.Value, inspection.PublisherStatus);
                Assert.Null(record.Publisher);
                Assert.Null(record.SignerThumbprint);
                Assert.Null(facts.Publisher);
                Assert.Null(facts.SignerThumbprint);

                UacRuleSet rules = new UacRuleSet
                {
                    Mode = UacControlMode.Audit,
                    DefaultDecision = UacRuleAction.Prompt,
                    Rules = new List<UacRuleDefinition>
                    {
                        new UacRuleDefinition
                        {
                            Id = "publisher-allow",
                            Action = UacRuleAction.Allow,
                            Match = new UacRuleMatch { Publisher = "Ignored*" },
                        },
                        new UacRuleDefinition
                        {
                            Id = "thumbprint-allow",
                            Action = UacRuleAction.Allow,
                            Match = new UacRuleMatch { SignerThumbprint = Thumbprint },
                        },
                    },
                };
                UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(rules, facts);
                Assert.Equal(UacRuleAction.Prompt, evaluation.Decision);
                Assert.Null(evaluation.MatchedRuleId);
            }
        }

        [Fact]
        public void Trusted_publisher_and_thumbprint_are_sanitized_and_bounded()
        {
            TargetIdentityResult identity = new TargetIdentityResult(
                @"C:\Tools\tool.exe",
                @"C:\Tools\tool.exe",
                null,
                10,
                TargetHash,
                new PublisherVerificationResult(TargetPublisherStatus.Trusted, "Contoso\"\r\nLtd" + new string('x', 300), new string('A', 200)));
            UacTargetInspection inspection = UacTargetInspection.Success(identity);
            UacAuditRecord record = new UacAuditRecord();
            UacTargetAudit.PopulateRecord(record, inspection);

            Assert.Equal("trusted", record.PublisherStatus);
            Assert.DoesNotContain("\"", record.Publisher!, StringComparison.Ordinal);
            Assert.DoesNotContain("\r", record.Publisher!, StringComparison.Ordinal);
            Assert.DoesNotContain("\n", record.Publisher!, StringComparison.Ordinal);
            Assert.True(record.Publisher!.Length <= 256);
            Assert.True(record.SignerThumbprint!.Length <= 128);
        }

        [Fact]
        public void Failed_inspection_keeps_observed_path_for_rules_with_unknown_metadata()
        {
            UacTargetInspection inspection = UacTargetInspection.Failure("not_found");
            const string observedPath = @"C:\Users\Test\AppData\Local\Temp\missing.exe";

            UacRequestFacts facts = UacTargetAudit.CreateRuleFacts(observedPath, string.Empty, inspection, DateTimeOffset.UtcNow);
            Assert.Equal(observedPath, facts.TargetPath);
            Assert.Null(facts.Sha256);
            Assert.Null(facts.Publisher);
            Assert.Null(facts.SignerThumbprint);

            UacRuleSet rules = new UacRuleSet
            {
                Mode = UacControlMode.Audit,
                DefaultDecision = UacRuleAction.Prompt,
                Rules = new List<UacRuleDefinition>
                {
                    new UacRuleDefinition
                    {
                        Id = "deny-temp",
                        Action = UacRuleAction.Deny,
                        Match = new UacRuleMatch { Path = @"C:\Users\*\AppData\Local\Temp\*.exe" },
                    },
                },
            };
            UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(rules, facts);
            Assert.Equal(UacRuleAction.Deny, evaluation.Decision);
            Assert.False(evaluation.Enforced);

            UacAuditRecord record = new UacAuditRecord();
            UacTargetAudit.PopulateRecord(record, inspection);
            Assert.Equal("not_found", record.HashStatus);
            Assert.Null(record.Sha256);
            Assert.Equal(UacAuditRecord.UnknownValue, record.CanonicalPath);
            Assert.Equal(UacAuditRecord.UnknownValue, record.PublisherStatus);
            Assert.Null(record.Publisher);
            Assert.Null(record.SignerThumbprint);
        }

        [Fact]
        public async Task Runner_times_out_and_releases_abandoned_slot_after_worker_returns()
        {
            using ManualResetEventSlim release = new ManualResetEventSlim(false);
            UacTargetInspectionRunner runner = new UacTargetInspectionRunner(
                TimeSpan.FromMilliseconds(50),
                (_, _) =>
                {
                    release.Wait();
                    return UacTargetInspection.Failure("not_found");
                });

            UacTargetInspection result = await runner.InspectAsync(@"C:\Tools\slow.exe", CancellationToken.None);

            Assert.False(result.Succeeded);
            Assert.Equal("timeout", result.HashStatus);
            Assert.Equal(1, runner.AbandonedInspections);
            release.Set();
            Assert.True(SpinWait.SpinUntil(() => runner.AbandonedInspections == 0, TimeSpan.FromSeconds(5)));
        }

        [Fact]
        public async Task Runner_stops_accepting_work_at_abandoned_cap_and_recovers_when_slots_return()
        {
            using ManualResetEventSlim release = new ManualResetEventSlim(false);
            UacTargetInspectionRunner runner = new UacTargetInspectionRunner(
                TimeSpan.FromMilliseconds(50),
                (_, _) =>
                {
                    release.Wait();
                    return UacTargetInspection.Failure("not_found");
                });

            for (int index = 0; index < UacTargetInspectionRunner.MaximumAbandonedInspections; index++)
            {
                UacTargetInspection timedOut = await runner.InspectAsync(@"C:\Tools\slow.exe", CancellationToken.None);
                Assert.Equal("timeout", timedOut.HashStatus);
            }

            Assert.Equal(UacTargetInspectionRunner.MaximumAbandonedInspections, runner.AbandonedInspections);
            UacTargetInspection busy = await runner.InspectAsync(@"C:\Tools\slow.exe", CancellationToken.None);
            Assert.Equal("busy", busy.HashStatus);

            release.Set();
            Assert.True(SpinWait.SpinUntil(() => runner.AbandonedInspections == 0, TimeSpan.FromSeconds(5)));
            UacTargetInspection recovered = await runner.InspectAsync(@"C:\Tools\slow.exe", CancellationToken.None);
            Assert.Equal("not_found", recovered.HashStatus);
        }

        [Fact]
        public async Task Runner_honors_stop_cancellation_and_rejects_invalid_timeout()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new UacTargetInspectionRunner(TimeSpan.Zero));
            using ManualResetEventSlim release = new ManualResetEventSlim(false);
            UacTargetInspectionRunner runner = new UacTargetInspectionRunner(
                TimeSpan.FromSeconds(5),
                (_, token) =>
                {
                    release.Wait();
                    return UacTargetInspection.Failure(token.IsCancellationRequested ? "timeout" : "error");
                });
            using CancellationTokenSource stop = new CancellationTokenSource();
            stop.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => runner.InspectAsync(@"C:\Tools\slow.exe", stop.Token));
            release.Set();
        }

        [Fact]
        public void Windows_inspection_returns_trusted_or_catalog_status_for_system_binary()
        {
            if (!OperatingSystem.IsWindows())
            {
                return;
            }

            string[] candidates =
            {
                Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                Path.Combine(Environment.SystemDirectory, "notepad.exe"),
                Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
            };

            foreach (string candidate in candidates)
            {
                if (!File.Exists(candidate))
                {
                    continue;
                }

                UacTargetInspection inspection = UacTargetInspector.Inspect(candidate, CancellationToken.None);
                Assert.True(inspection.Succeeded, candidate + ": " + inspection.HashStatus);
                if (inspection.PublisherStatus == "trusted")
                {
                    Assert.False(string.IsNullOrWhiteSpace(inspection.Publisher));
                    Assert.False(string.IsNullOrWhiteSpace(inspection.SignerThumbprint));
                    return;
                }

                if (inspection.PublisherStatus == "catalog_signed")
                {
                    return;
                }
            }

            Assert.Fail("No signed Windows system binary was available for publisher inspection.");
        }
    }
}
