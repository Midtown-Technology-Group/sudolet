namespace Sudolet.Uac.Tests
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Security.Cryptography;
    using System.Threading;
    using System.Threading.Tasks;
    using Microsoft.Win32.SafeHandles;
    using Sudolet.Policy;
    using Sudolet.Targeting;
    using Sudolet.Uac;
    using Xunit;

    public sealed class UacTargetInspectionTests
    {
        private const string TargetHash = "1111111111111111111111111111111111111111111111111111111111111111";
        private const string Thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";
        private static readonly string[] PublisherStatusNames =
        {
            "trusted", "unsigned", "invalid_signature", "catalog_signed", "unavailable", "ambiguous", "unknown",
        };

        [Fact]
        public void InspectOpenedFile_hashes_and_returns_canonical_path()
        {
            string path = Path.Combine(Path.GetTempPath(), "sudolet-uac-" + Guid.NewGuid().ToString("N") + ".exe");
            byte[] content = System.Text.Encoding.UTF8.GetBytes("sudolet uac inspection fixture");
            File.WriteAllBytes(path, content);
            try
            {
                string expectedHash = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
                using SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                UacTargetInspection inspection = UacTargetInspector.InspectOpenedFile(path, handle, CancellationToken.None);

                Assert.True(inspection.Succeeded, inspection.HashStatus);
                Assert.Equal("ok", inspection.HashStatus);
                Assert.Equal(expectedHash, inspection.Sha256);
                Assert.False(string.IsNullOrWhiteSpace(inspection.CanonicalPath));
                Assert.NotNull(inspection.Identity);
                Assert.Contains(inspection.PublisherStatus, PublisherStatusNames);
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
                using SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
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
            Assert.Equal("unsupported_path", UacTargetInspector.Inspect(@"C:\Tools\" + "\u0001" + "app.exe", CancellationToken.None).HashStatus);
            Assert.Equal("unsupported_path", UacTargetInspector.Inspect(@"C:\" + new string('a', 510) + ".exe", CancellationToken.None).HashStatus);
            Assert.Equal("alternate_data_stream", UacTargetInspector.Inspect(@"C:\Tools\app.exe:stream", CancellationToken.None).HashStatus);
            Assert.Equal("relative_segment", UacTargetInspector.Inspect(@"C:\Tools\..\Windows\System32\cmd.exe", CancellationToken.None).HashStatus);
            Assert.Equal("trailing_dot_or_space", UacTargetInspector.Inspect(@"C:\Tools\app.exe.", CancellationToken.None).HashStatus);
            Assert.Equal("trailing_dot_or_space", UacTargetInspector.Inspect(@"C:\Tools \app.exe", CancellationToken.None).HashStatus);
            Assert.Equal("not_fixed_drive", UacTargetInspector.InspectCore(@"C:\Tools\app.exe", CancellationToken.None, _ => false, _ => throw new InvalidOperationException()).HashStatus);
            Assert.Equal("not_fixed_drive", UacTargetInspector.InspectCore(@"C:\Tools\app.exe", CancellationToken.None, _ => throw new IOException("drive"), _ => throw new InvalidOperationException()).HashStatus);

            string? fixedDriveCandidate = null;
            UacTargetInspection normalized = UacTargetInspector.InspectCore(
                "C:/Tools/app.exe",
                CancellationToken.None,
                candidate =>
                {
                    fixedDriveCandidate = candidate;
                    return false;
                },
                _ => throw new InvalidOperationException());
            Assert.Equal("not_fixed_drive", normalized.HashStatus);
            Assert.Equal(@"C:\Tools\app.exe", fixedDriveCandidate);
        }

        [Fact]
        public void Inspect_core_maps_open_failures_and_success()
        {
            string path = Path.Combine(Path.GetTempPath(), "sudolet-uac-core-" + Guid.NewGuid().ToString("N") + ".exe");
            File.WriteAllBytes(path, new byte[] { 4, 5, 6 });
            try
            {
                UacTargetInspection success = UacTargetInspector.InspectCore(
                    @"C:\Tools\app.exe",
                    CancellationToken.None,
                    _ => true,
                    _ => File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read));
                Assert.True(success.Succeeded, success.HashStatus);
                Assert.Equal("ok", success.HashStatus);

                UacTargetInspection cancelled = UacTargetInspector.InspectCore(
                    @"C:\Tools\app.exe",
                    new CancellationToken(true),
                    _ => true,
                    _ => File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read));
                Assert.Equal("timeout", cancelled.HashStatus);
            }
            finally
            {
                File.Delete(path);
            }

            Assert.Equal("not_found", MapOpenFailure(new FileNotFoundException()).HashStatus);
            Assert.Equal("not_found", MapOpenFailure(new DirectoryNotFoundException()).HashStatus);
            Assert.Equal("target_unreadable", MapOpenFailure(new UnauthorizedAccessException()).HashStatus);
            Assert.Equal("target_unreadable", MapOpenFailure(new IOException()).HashStatus);
            Assert.Equal("unsupported_path", MapOpenFailure(new ArgumentException()).HashStatus);
            Assert.Equal("unsupported_path", MapOpenFailure(new NotSupportedException()).HashStatus);
            Assert.Equal("timeout", MapOpenFailure(new OperationCanceledException()).HashStatus);
            Assert.Equal("error", MapOpenFailure(new InvalidOperationException()).HashStatus);
        }

        [Fact]
        public void InspectOpenedFile_rejects_invalid_inputs_and_maps_failures()
        {
            using SafeFileHandle invalid = new SafeFileHandle(new IntPtr(-1), false);
            Assert.Equal("unsupported_path", UacTargetInspector.InspectOpenedFile(string.Empty, invalid, CancellationToken.None).HashStatus);
            Assert.Equal("unsupported_path", UacTargetInspector.InspectOpenedFile(@"C:\" + new string('a', 510) + ".exe", invalid, CancellationToken.None).HashStatus);
            Assert.Equal("target_unreadable", UacTargetInspector.InspectOpenedFile(@"C:\Tools\app.exe", invalid, CancellationToken.None).HashStatus);

            string path = Path.Combine(Path.GetTempPath(), "sudolet-uac-large-" + Guid.NewGuid().ToString("N") + ".exe");
            try
            {
                using (FileStream stream = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write))
                {
                    stream.SetLength(TargetIdentityInspector.MaximumHashedFileBytes + 1);
                }

                using SafeFileHandle huge = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                UacTargetInspection tooLarge = UacTargetInspector.InspectOpenedFile(@"C:\Tools\large.exe", huge, CancellationToken.None);
                Assert.Equal("too_large", tooLarge.HashStatus);
            }
            finally
            {
                File.Delete(path);
            }

            Assert.Equal("timeout", UacTargetInspector.InspectOpenedFile(@"C:\Tools\app.exe", invalid, new CancellationToken(true)).HashStatus);
        }

        private static UacTargetInspection MapOpenFailure(Exception exception)
        {
            return UacTargetInspector.InspectCore(
                @"C:\Tools\app.exe",
                CancellationToken.None,
                _ => true,
                _ => throw exception);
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
        public void Failed_inspection_never_matches_combined_hash_or_publisher_rules()
        {
            UacTargetInspection inspection = UacTargetInspection.Failure("target_unreadable");
            UacRequestFacts facts = UacTargetAudit.CreateRuleFacts(
                @"C:\Tools\missing.exe",
                string.Empty,
                inspection,
                DateTimeOffset.UtcNow);
            UacRuleSet rules = new UacRuleSet
            {
                Mode = UacControlMode.Audit,
                DefaultDecision = UacRuleAction.Prompt,
                Rules = new List<UacRuleDefinition>
                {
                    new UacRuleDefinition
                    {
                        Id = "path-hash",
                        Action = UacRuleAction.Allow,
                        Match = new UacRuleMatch { Path = @"C:\Tools\*.exe", Sha256 = TargetHash },
                    },
                    new UacRuleDefinition
                    {
                        Id = "path-publisher",
                        Action = UacRuleAction.Allow,
                        Match = new UacRuleMatch { Path = @"C:\Tools\*.exe", Publisher = "Contoso*" },
                    },
                },
            };

            UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(rules, facts);

            Assert.Equal(UacRuleAction.Prompt, evaluation.Decision);
            Assert.Null(evaluation.MatchedRuleId);
        }

        [Fact]
        public void Long_canonical_path_is_untruncated_for_rules_and_bounded_in_record()
        {
            string canonical = @"C:\" + new string('a', 600) + ".exe";
            TargetIdentityResult identity = new TargetIdentityResult(
                canonical,
                canonical,
                "00112233:1",
                10,
                TargetHash,
                new PublisherVerificationResult(TargetPublisherStatus.Trusted, "Contoso", Thumbprint));
            UacTargetInspection inspection = UacTargetInspection.Success(identity);

            UacRequestFacts facts = UacTargetAudit.CreateRuleFacts(canonical, string.Empty, inspection, DateTimeOffset.UtcNow);
            UacAuditRecord record = new UacAuditRecord();
            UacTargetAudit.PopulateRecord(record, inspection);

            Assert.Equal(canonical, facts.TargetPath);
            Assert.Equal(512, record.CanonicalPath.Length);
            Assert.EndsWith("a", record.CanonicalPath, StringComparison.Ordinal);
        }

        [Fact]
        public async Task Runner_times_out_and_releases_abandoned_slot_after_worker_returns()
        {
            using ManualResetEventSlim release = new ManualResetEventSlim(false);
            UacTargetInspectionRunner runner = new UacTargetInspectionRunner(
                TimeSpan.FromMilliseconds(50),
                (_, _) =>
                {
                    release.Wait(CancellationToken.None);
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
            const int maximumAbandoned = 2;
            using ManualResetEventSlim release = new ManualResetEventSlim(false);
            UacTargetInspectionRunner runner = new UacTargetInspectionRunner(
                TimeSpan.FromMilliseconds(50),
                (_, _) =>
                {
                    release.Wait(CancellationToken.None);
                    return UacTargetInspection.Failure("not_found");
                },
                maximumAbandoned);

            for (int index = 0; index < maximumAbandoned; index++)
            {
                UacTargetInspection timedOut = await runner.InspectAsync(@"C:\Tools\slow.exe", CancellationToken.None);
                Assert.Equal("timeout", timedOut.HashStatus);
            }

            Assert.Equal(maximumAbandoned, runner.AbandonedInspections);
            UacTargetInspection busy = await runner.InspectAsync(@"C:\Tools\slow.exe", CancellationToken.None);
            Assert.Equal("busy", busy.HashStatus);

            release.Set();
            Assert.True(SpinWait.SpinUntil(() => runner.AbandonedInspections == 0, TimeSpan.FromSeconds(5)));
            UacTargetInspection recovered = await runner.InspectAsync(@"C:\Tools\slow.exe", CancellationToken.None);
            Assert.Equal("not_found", recovered.HashStatus);
        }

        [Fact]
        public async Task Runner_maps_inspector_exception_to_error()
        {
            UacTargetInspectionRunner runner = new UacTargetInspectionRunner(
                TimeSpan.FromSeconds(1),
                (_, _) => throw new InvalidOperationException("boom"));

            UacTargetInspection result = await runner.InspectAsync(@"C:\Tools\app.exe", CancellationToken.None);

            Assert.False(result.Succeeded);
            Assert.Equal("error", result.HashStatus);
        }

        [Fact]
        public async Task Runner_honors_stop_cancellation_and_rejects_invalid_timeout()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new UacTargetInspectionRunner(TimeSpan.Zero));
            Assert.Throws<ArgumentOutOfRangeException>(() => new UacTargetInspectionRunner(maximumAbandonedInspections: 0));
            using ManualResetEventSlim started = new ManualResetEventSlim(false);
            using ManualResetEventSlim release = new ManualResetEventSlim(false);
            UacTargetInspectionRunner runner = new UacTargetInspectionRunner(
                TimeSpan.FromSeconds(5),
                (_, _) =>
                {
                    started.Set();
                    release.Wait(CancellationToken.None);
                    return UacTargetInspection.Failure("not_found");
                });
            using CancellationTokenSource stop = new CancellationTokenSource();

            Task<UacTargetInspection> pending = runner.InspectAsync(@"C:\Tools\slow.exe", stop.Token);
            Assert.True(started.Wait(TimeSpan.FromSeconds(5)));
            stop.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
            Assert.Equal(1, runner.AbandonedInspections);
            release.Set();
            Assert.True(SpinWait.SpinUntil(() => runner.AbandonedInspections == 0, TimeSpan.FromSeconds(5)));
        }

        [Fact]
        public async Task Runner_honors_pre_canceled_stop_token_and_inspector_cancellation()
        {
            using ManualResetEventSlim release = new ManualResetEventSlim(false);
            UacTargetInspectionRunner runner = new UacTargetInspectionRunner(
                TimeSpan.FromSeconds(5),
                (_, token) =>
                {
                    release.Wait(token);
                    return UacTargetInspection.Failure(token.IsCancellationRequested ? "timeout" : "error");
                });
            using CancellationTokenSource stop = new CancellationTokenSource();
            stop.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => runner.InspectAsync(@"C:\Tools\slow.exe", stop.Token));
            release.Set();

            UacTargetInspectionRunner cancelingRunner = new UacTargetInspectionRunner(
                TimeSpan.FromSeconds(5),
                (_, _) => throw new OperationCanceledException());
            UacTargetInspection canceled = await cancelingRunner.InspectAsync(@"C:\Tools\app.exe", CancellationToken.None);
            Assert.Equal("timeout", canceled.HashStatus);
        }

        [Fact]
        public void Windows_inspection_returns_trusted_or_catalog_status_for_system_binary()
        {
            if (!OperatingSystem.IsWindows())
            {
                return;
            }

            string systemDirectory = Environment.SystemDirectory;
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string[] candidates =
            {
                Path.Combine(systemDirectory, "cmd.exe"),
                Path.Combine(systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
                Path.Combine(systemDirectory, "notepad.exe"),
                Path.Combine(programFiles, "dotnet", "dotnet.exe"),
                Path.Combine(programFiles, "PowerShell", "7", "pwsh.exe"),
            };
            List<string> observed = new List<string>();
            foreach (string candidate in candidates)
            {
                if (!File.Exists(candidate))
                {
                    continue;
                }

                UacTargetInspection inspection = UacTargetInspector.Inspect(candidate, CancellationToken.None);
                Assert.True(inspection.Succeeded, candidate + ": " + inspection.HashStatus);
                observed.Add(candidate + "=" + inspection.PublisherStatus);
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

            Assert.Fail("No signed Windows binary was available for publisher inspection; observed: " + string.Join(", ", observed));
        }

        [Fact]
        public void Windows_inspection_reports_unsigned_for_unsigned_copy()
        {
            if (!OperatingSystem.IsWindows())
            {
                return;
            }

            string path = Path.Combine(Path.GetTempPath(), "sudolet-uac-" + Guid.NewGuid().ToString("N") + ".exe");
            File.Copy(typeof(UacTargetInspector).Assembly.Location, path);
            try
            {
                UacTargetInspection inspection = UacTargetInspector.Inspect(path, CancellationToken.None);

                Assert.True(inspection.Succeeded, inspection.HashStatus);
                Assert.Equal("unsigned", inspection.PublisherStatus);
                Assert.Null(inspection.Publisher);
                Assert.Null(inspection.SignerThumbprint);
            }
            finally
            {
                File.Delete(path);
            }
        }
    }
}
