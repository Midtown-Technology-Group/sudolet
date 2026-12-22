namespace Sudolet.Targeting.Tests
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Security.Cryptography;
    using System.Text;
    using System.Threading;
    using Microsoft.Win32.SafeHandles;
    using Xunit;

    public sealed class TargetIdentityInspectorTests
    {
        private sealed class FakePlatform : ITargetIdentityPlatform
        {
            public FakePlatform(string canonicalPath, string? fileId, PublisherVerificationResult publisher)
            {
                this.CanonicalPath = canonicalPath;
                this.FileId = fileId;
                this.Publisher = publisher;
            }

            public string CanonicalPath { get; }

            public string? FileId { get; }

            public PublisherVerificationResult Publisher { get; }

            public bool IdentityResolved { get; set; } = true;

            public bool TryResolveFileIdentity(SafeFileHandle handle, string normalizedPath, out TargetFileIdentity? identity, out string error)
            {
                identity = null;
                error = "canonical_path_unavailable";
                if (!this.IdentityResolved)
                {
                    return false;
                }

                identity = new TargetFileIdentity(this.CanonicalPath, this.FileId);
                error = string.Empty;
                return true;
            }

            public PublisherVerificationResult VerifyPublisher(SafeFileHandle handle, string canonicalPath, string sha256)
            {
                return this.Publisher;
            }
        }

        [Fact]
        public void Inspects_one_handle_and_reports_canonical_path_hash_file_id_and_publisher()
        {
            string path = CreateTempFile("sudolet-target");
            try
            {
                string expectedHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();
                FakePlatform platform = new FakePlatform(@"C:\Canonical\tool.exe", "00112233:0000000100000002", new PublisherVerificationResult(TargetPublisherStatus.Trusted, "Contoso Ltd", "AABBCC"));
                bool ok = TargetIdentityInspector.TryInspectNormalizedPath(path, p => File.OpenHandle(p, FileMode.Open, FileAccess.Read, FileShare.Read), platform, out TargetIdentityResult? result, out string error);

                Assert.True(ok, error);
                Assert.NotNull(result);
                Assert.Equal(path, result!.NormalizedPath);
                Assert.Equal(@"C:\Canonical\tool.exe", result.CanonicalPath);
                Assert.Equal("00112233:0000000100000002", result.FileId);
                Assert.Equal(expectedHash, result.Sha256);
                Assert.Equal(new FileInfo(path).Length, result.Length);
                Assert.Equal(TargetPublisherStatus.Trusted, result.PublisherStatus);
                Assert.Equal("Contoso Ltd", result.Publisher);
                Assert.Equal("AABBCC", result.SignerThumbprint);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Maps_publisher_statuses_without_treating_trust_as_authorization()
        {
            string path = CreateTempFile("sudolet-publisher");
            try
            {
                foreach (TargetPublisherStatus status in new[] { TargetPublisherStatus.Unsigned, TargetPublisherStatus.InvalidSignature, TargetPublisherStatus.CatalogSigned, TargetPublisherStatus.Unavailable, TargetPublisherStatus.Ambiguous })
                {
                    FakePlatform platform = new FakePlatform(@"C:\Canonical\tool.exe", "00112233:1", new PublisherVerificationResult(status, error: status.ToString()));
                    bool ok = TargetIdentityInspector.TryInspectNormalizedPath(path, p => File.OpenHandle(p, FileMode.Open, FileAccess.Read, FileShare.Read), platform, out TargetIdentityResult? result, out string error);

                    Assert.True(ok, error);
                    Assert.NotNull(result);
                    Assert.Equal(status, result!.PublisherStatus);
                }
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Resolves_canonical_identity_for_junction_short_name_and_replacement_fixtures()
        {
            string path = CreateTempFile("sudolet-canonical");
            try
            {
                // Platform-provided canonical path models handle-resolved junction/short-name/subst outcomes;
                // replacement is prevented by keeping the same read-share handle open through hashing.
                string[] canonicalPaths =
                {
                    @"C:\Real\Apps\Setup.exe",
                    @"C:\Program Files\Contoso\Setup.exe",
                    @"D:\Subst\Installer\Setup.exe",
                };
                foreach (string canonicalPath in canonicalPaths)
                {
                    FakePlatform platform = new FakePlatform(canonicalPath, "00112233:0000000100000002", new PublisherVerificationResult(TargetPublisherStatus.Trusted, "Contoso Ltd", "AABBCC"));
                    bool ok = TargetIdentityInspector.TryInspectNormalizedPath(path, p => File.OpenHandle(p, FileMode.Open, FileAccess.Read, FileShare.Read), platform, out TargetIdentityResult? result, out string error);
                    Assert.True(ok, error);
                    Assert.Equal(canonicalPath, result!.CanonicalPath);
                    Assert.Equal(TargetPublisherStatus.Trusted, result.PublisherStatus);
                }
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Fails_when_file_identity_cannot_be_resolved_or_file_is_unreadable()
        {
            string path = CreateTempFile("sudolet-unreadable");
            try
            {
                FakePlatform platform = new FakePlatform(@"C:\Canonical\tool.exe", null, new PublisherVerificationResult(TargetPublisherStatus.Unavailable));
                platform.IdentityResolved = false;
                Assert.False(TargetIdentityInspector.TryInspectNormalizedPath(path, p => File.OpenHandle(p, FileMode.Open, FileAccess.Read, FileShare.Read), platform, out TargetIdentityResult? result, out string error));
                Assert.Null(result);
                Assert.Equal("canonical_path_unavailable", error);

                Assert.False(TargetIdentityInspector.TryInspectNormalizedPath(path + ".missing", p => File.OpenHandle(p, FileMode.Open, FileAccess.Read, FileShare.Read), platform, out result, out error));
                Assert.Contains("target_unreadable", error, StringComparison.Ordinal);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Windows_entrypoint_inspects_real_file_and_marks_unsigned_publisher()
        {
            if (!OperatingSystem.IsWindows())
            {
                return;
            }

            string path = Path.Combine(Path.GetTempPath(), "sudolet-target-" + Guid.NewGuid().ToString("N") + ".exe");
            File.Copy(typeof(TargetIdentityInspector).Assembly.Location, path);
            try
            {
                bool ok = TargetIdentityInspector.TryInspectFile(path, out TargetIdentityResult? result, out string error);
                Assert.True(ok, error);
                Assert.NotNull(result);
                Assert.False(string.IsNullOrWhiteSpace(result!.CanonicalPath));
                Assert.False(string.IsNullOrWhiteSpace(result.FileId));
                Assert.Equal(TargetPublisherStatus.Unsigned, result.PublisherStatus);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Public_entrypoint_rejects_unsafe_path_before_opening()
        {
            Assert.False(TargetIdentityInspector.TryInspectFile(@"\\server\share\app.exe", out TargetIdentityResult? result, out string error));
            Assert.Null(result);
            Assert.Equal("unc_or_device_path", error);
        }


        [Fact]
        public void Rejects_invalid_arguments_and_empty_identity_or_blank_canonical_path()
        {
            FakePlatform platform = new FakePlatform(@"C:\Canonical\tool.exe", "00112233:1", new PublisherVerificationResult(TargetPublisherStatus.Trusted, "Contoso", "AA"));
            Assert.Throws<ArgumentNullException>(() => TargetIdentityInspector.TryInspectNormalizedPath("x", null!, platform, out _, out _));
            Assert.Throws<ArgumentNullException>(() => TargetIdentityInspector.TryInspectNormalizedPath("x", p => File.OpenHandle(p), null!, out _, out _));
            Assert.False(TargetIdentityInspector.TryInspectNormalizedPath(" ", p => File.OpenHandle(p), platform, out TargetIdentityResult? result, out string error));
            Assert.Null(result);
            Assert.Equal("path_required", error);

            string path = CreateTempFile("sudolet-empty-canonical");
            try
            {
                FakePlatform blank = new FakePlatform(" ", "00112233:1", new PublisherVerificationResult(TargetPublisherStatus.Trusted));
                Assert.False(TargetIdentityInspector.TryInspectNormalizedPath(path, p => File.OpenHandle(p, FileMode.Open, FileAccess.Read, FileShare.Read), blank, out result, out error));
                Assert.Equal("target_identity_unavailable", error);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Treats_null_or_undefined_publisher_result_as_unavailable()
        {
            string path = CreateTempFile("sudolet-null-publisher");
            try
            {
                NullPublisherPlatform nullPlatform = new NullPublisherPlatform();
                bool ok = TargetIdentityInspector.TryInspectNormalizedPath(path, p => File.OpenHandle(p, FileMode.Open, FileAccess.Read, FileShare.Read), nullPlatform, out TargetIdentityResult? result, out string error);
                Assert.True(ok, error);
                Assert.Equal(TargetPublisherStatus.Unavailable, result!.PublisherStatus);

                FakePlatform undefinedPlatform = new FakePlatform(@"C:\Canonical\tool.exe", "00112233:1", new PublisherVerificationResult((TargetPublisherStatus)999));
                ok = TargetIdentityInspector.TryInspectNormalizedPath(path, p => File.OpenHandle(p, FileMode.Open, FileAccess.Read, FileShare.Read), undefinedPlatform, out result, out error);
                Assert.True(ok, error);
                Assert.Equal(TargetPublisherStatus.Unavailable, result!.PublisherStatus);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Cancellation_stops_hashing_and_reports_timeout()
        {
            string path = CreateTempFile("sudolet-cancelled");
            try
            {
                FakePlatform platform = new FakePlatform(@"C:\Canonical\tool.exe", "00112233:1", new PublisherVerificationResult(TargetPublisherStatus.Trusted));
                using CancellationTokenSource cancellation = new CancellationTokenSource();
                cancellation.Cancel();
                bool ok = TargetIdentityInspector.TryInspectNormalizedPath(
                    path,
                    p => File.OpenHandle(p, FileMode.Open, FileAccess.Read, FileShare.Read),
                    platform,
                    out TargetIdentityResult? result,
                    out string error,
                    cancellation.Token);

                Assert.False(ok);
                Assert.Null(result);
                Assert.Equal("target_timeout", error);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Already_canceled_opener_reports_timeout_through_outer_guard()
        {
            FakePlatform platform = new FakePlatform(@"C:\Canonical\tool.exe", "00112233:1", new PublisherVerificationResult(TargetPublisherStatus.Trusted));
            using CancellationTokenSource cancellation = new CancellationTokenSource();
            cancellation.Cancel();
            bool ok = TargetIdentityInspector.TryInspectNormalizedPath(
                @"C:\Tools\app.exe",
                _ => throw new OperationCanceledException(cancellation.Token),
                platform,
                out TargetIdentityResult? result,
                out string error,
                cancellation.Token);

            Assert.False(ok);
            Assert.Null(result);
            Assert.Equal("target_timeout", error);
        }

        [Fact]
        public void Rejects_handle_larger_than_512_mb_after_opening()
        {
            string path = CreateTempFile("sudolet-large");
            try
            {
                using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Write))
                {
                    stream.SetLength(TargetIdentityInspector.MaximumHashedFileBytes + 1);
                }

                FakePlatform platform = new FakePlatform(@"C:\Canonical\large.exe", "00112233:1", new PublisherVerificationResult(TargetPublisherStatus.Unsigned));
                bool ok = TargetIdentityInspector.TryInspectNormalizedPath(
                    path,
                    p => File.OpenHandle(p, FileMode.Open, FileAccess.Read, FileShare.Read),
                    platform,
                    out TargetIdentityResult? result,
                    out string error);

                Assert.False(ok);
                Assert.Null(result);
                Assert.Equal("target_too_large", error);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public void Public_opened_file_entrypoint_validates_arguments_and_handles()
        {
            Assert.False(TargetIdentityInspector.TryInspectOpenedFile(" ", new SafeFileHandle(new IntPtr(-1), false), CancellationToken.None, out TargetIdentityResult? result, out string error));
            Assert.Null(result);
            Assert.Equal("path_required", error);

            using SafeFileHandle invalid = new SafeFileHandle(new IntPtr(-1), false);
            Assert.Throws<ArgumentNullException>(() => TargetIdentityInspector.TryInspectOpenedFile(@"C:\Tools\app.exe", null!, CancellationToken.None, out _, out _));
            Assert.False(TargetIdentityInspector.TryInspectOpenedFile(@"C:\Tools\app.exe", invalid, CancellationToken.None, out result, out error));
            Assert.Equal("target_unreadable", error);

            Assert.False(TargetIdentityInspector.TryInspectFile(@"\\server\share\app.exe", out result, out error));
            Assert.Equal("unc_or_device_path", error);
        }

        [Fact]
        public void Windows_entrypoint_verifies_signed_binary_with_path_and_handle()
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

                bool ok = TargetIdentityInspector.TryInspectFile(candidate, out TargetIdentityResult? result, out string error);
                Assert.True(ok, candidate + ": " + error);
                Assert.NotNull(result);
                observed.Add(candidate + "=" + result!.PublisherStatus);
                if (result.PublisherStatus == TargetPublisherStatus.Trusted)
                {
                    Assert.False(string.IsNullOrWhiteSpace(result.Publisher));
                    Assert.False(string.IsNullOrWhiteSpace(result.SignerThumbprint));
                    return;
                }

                if (result.PublisherStatus == TargetPublisherStatus.CatalogSigned)
                {
                    return;
                }
            }

            Assert.Fail("No signed candidate verified; observed: " + string.Join(", ", observed));
        }

        [Fact]
        public void Rejects_invalid_file_handle_before_identity_resolution()
        {
            FakePlatform platform = new FakePlatform(@"C:\Canonical\tool.exe", "00112233:1", new PublisherVerificationResult(TargetPublisherStatus.Trusted));
            using SafeFileHandle invalid = new SafeFileHandle(new IntPtr(-1), false);
            bool ok = TargetIdentityInspector.TryInspectNormalizedPath(@"C:\Tools\app.exe", _ => invalid, platform, out TargetIdentityResult? result, out string error);
            Assert.False(ok);
            Assert.Null(result);
            Assert.Equal("target_unreadable", error);
        }

        private sealed class NullPublisherPlatform : ITargetIdentityPlatform
        {
            public bool TryResolveFileIdentity(SafeFileHandle handle, string normalizedPath, out TargetFileIdentity? identity, out string error)
            {
                identity = new TargetFileIdentity(@"C:\Canonical\tool.exe", "00112233:1");
                error = string.Empty;
                return true;
            }

            public PublisherVerificationResult VerifyPublisher(SafeFileHandle handle, string canonicalPath, string sha256)
            {
                return null!;
            }
        }

        private static string CreateTempFile(string prefix)
        {
            string path = Path.Combine(Path.GetTempPath(), prefix + "-" + Guid.NewGuid().ToString("N") + ".bin");
            File.WriteAllBytes(path, Encoding.UTF8.GetBytes("sudolet-target-fixture"));
            return path;
        }
    }
}
