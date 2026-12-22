namespace Sudolet.Targeting
{
    using System;
    using System.IO;
    using System.Security.Cryptography;
    using System.Threading;
    using Microsoft.Win32.SafeHandles;

    public static class TargetIdentityInspector
    {
        public static bool TryInspectFile(string? path, out TargetIdentityResult? result, out string error)
        {
            return TryInspectFile(path, CancellationToken.None, out result, out error);
        }

        public static bool TryInspectFile(string? path, CancellationToken cancellationToken, out TargetIdentityResult? result, out string error)
        {
            result = null;
            if (!TargetPathValidator.TryNormalize(path, out string normalizedPath, out error))
            {
                return false;
            }

            return TryInspectNormalizedPath(normalizedPath, pathToOpen => File.OpenHandle(pathToOpen, FileMode.Open, FileAccess.Read, FileShare.Read), TargetIdentityPlatform.Default, out result, out error, cancellationToken);
        }

        internal static bool TryInspectNormalizedPath(
            string normalizedPath,
            Func<string, SafeFileHandle> openHandle,
            ITargetIdentityPlatform platform,
            out TargetIdentityResult? result,
            out string error,
            CancellationToken cancellationToken = default)
        {
            result = null;
            error = string.Empty;
            if (string.IsNullOrWhiteSpace(normalizedPath))
            {
                error = "path_required";
                return false;
            }

            if (openHandle == null)
            {
                throw new ArgumentNullException(nameof(openHandle));
            }

            if (platform == null)
            {
                throw new ArgumentNullException(nameof(platform));
            }

            try
            {
                using SafeFileHandle handle = openHandle(normalizedPath);
                if (handle.IsInvalid)
                {
                    error = "target_unreadable";
                    return false;
                }

                if (!platform.TryResolveFileIdentity(handle, normalizedPath, out TargetFileIdentity? identity, out string identityError))
                {
                    error = string.IsNullOrWhiteSpace(identityError) ? "target_identity_unavailable" : identityError;
                    return false;
                }

                if (identity == null || string.IsNullOrWhiteSpace(identity.CanonicalPath))
                {
                    error = "target_identity_unavailable";
                    return false;
                }

                string sha256;
                try
                {
                    sha256 = ComputeSha256(handle, cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    error = "target_timeout";
                    return false;
                }
                catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException || exception is NotSupportedException)
                {
                    error = "target_unreadable";
                    return false;
                }

                cancellationToken.ThrowIfCancellationRequested();
                PublisherVerificationResult publisher = platform.VerifyPublisher(handle, identity.CanonicalPath, sha256)
                    ?? new PublisherVerificationResult(TargetPublisherStatus.Unavailable, error: "publisher_inspection_unavailable");
                if (!Enum.IsDefined(typeof(TargetPublisherStatus), publisher.Status) || publisher.Status == TargetPublisherStatus.Unknown)
                {
                    publisher = new PublisherVerificationResult(TargetPublisherStatus.Unavailable, error: "publisher_inspection_unavailable");
                }

                result = new TargetIdentityResult(
                    normalizedPath,
                    identity.CanonicalPath,
                    identity.FileId,
                    handleLength(handle),
                    sha256,
                    publisher);
                return true;
            }
            catch (OperationCanceledException)
            {
                error = "target_timeout";
                return false;
            }
            catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException || exception is NotSupportedException || exception is ArgumentException)
            {
                error = "target_unreadable";
                return false;
            }
        }

        private static long handleLength(SafeFileHandle handle)
        {
            try
            {
                return RandomAccess.GetLength(handle);
            }
            catch (Exception exception) when (exception is IOException || exception is NotSupportedException)
            {
                return 0;
            }
        }

        internal static string ComputeSha256(SafeFileHandle handle)
        {
            return ComputeSha256(handle, CancellationToken.None);
        }

        internal static string ComputeSha256(SafeFileHandle handle, CancellationToken cancellationToken)
        {
            using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[64 * 1024];
            long offset = 0;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int read = RandomAccess.Read(handle, buffer, offset);
                if (read == 0)
                {
                    break;
                }

                hash.AppendData(buffer, 0, read);
                offset += read;
            }

            return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }
    }

    internal static class TargetIdentityPlatform
    {
        public static ITargetIdentityPlatform Default
        {
            get
            {
                if (OperatingSystem.IsWindows())
                {
                    return new WindowsTargetIdentityPlatform();
                }

                return new PortableTargetIdentityPlatform();
            }
        }
    }

    internal sealed class PortableTargetIdentityPlatform : ITargetIdentityPlatform
    {
        public bool TryResolveFileIdentity(SafeFileHandle handle, string normalizedPath, out TargetFileIdentity? identity, out string error)
        {
            error = string.Empty;
            identity = new TargetFileIdentity(Path.GetFullPath(normalizedPath), null);
            return true;
        }

        public PublisherVerificationResult VerifyPublisher(SafeFileHandle handle, string canonicalPath, string sha256)
        {
            return new PublisherVerificationResult(TargetPublisherStatus.Unavailable, error: "publisher_verification_requires_windows");
        }
    }
}
