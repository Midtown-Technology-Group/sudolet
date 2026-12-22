namespace Sudolet.Targeting
{
    using System;
    using Microsoft.Win32.SafeHandles;

    public enum TargetPublisherStatus
    {
        Unknown,
        Trusted,
        Unsigned,
        InvalidSignature,
        CatalogSigned,
        Unavailable,
        Ambiguous,
    }

    public sealed class PublisherVerificationResult
    {
        public PublisherVerificationResult(TargetPublisherStatus status, string? publisher = null, string? signerThumbprint = null, string? error = null)
        {
            this.Status = status;
            this.Publisher = publisher;
            this.SignerThumbprint = signerThumbprint;
            this.Error = error;
        }

        public TargetPublisherStatus Status { get; }

        public string? Publisher { get; }

        public string? SignerThumbprint { get; }

        public string? Error { get; }
    }

    public sealed class TargetFileIdentity
    {
        public TargetFileIdentity(string canonicalPath, string? fileId, string? error = null)
        {
            this.CanonicalPath = canonicalPath;
            this.FileId = fileId;
            this.Error = error;
        }

        public string CanonicalPath { get; }

        public string? FileId { get; }

        public string? Error { get; }
    }

    public interface ITargetIdentityPlatform
    {
        bool TryResolveFileIdentity(SafeFileHandle handle, string normalizedPath, out TargetFileIdentity? identity, out string error);

        PublisherVerificationResult VerifyPublisher(SafeFileHandle handle, string canonicalPath, string sha256);
    }

    public sealed class TargetIdentityResult
    {
        public TargetIdentityResult(
            string normalizedPath,
            string canonicalPath,
            string? fileId,
            long length,
            string sha256,
            PublisherVerificationResult publisher)
        {
            this.NormalizedPath = normalizedPath;
            this.CanonicalPath = canonicalPath;
            this.FileId = fileId;
            this.Length = length;
            this.Sha256 = sha256;
            this.PublisherStatus = publisher.Status;
            this.Publisher = publisher.Publisher;
            this.SignerThumbprint = publisher.SignerThumbprint;
            this.PublisherError = publisher.Error;
        }

        public string NormalizedPath { get; }

        public string CanonicalPath { get; }

        public string? FileId { get; }

        public long Length { get; }

        public string Sha256 { get; }

        public TargetPublisherStatus PublisherStatus { get; }

        public string? Publisher { get; }

        public string? SignerThumbprint { get; }

        public string? PublisherError { get; }
    }
}
