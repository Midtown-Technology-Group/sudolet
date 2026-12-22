namespace Sudolet.Targeting
{
    using System;
    using System.Diagnostics.CodeAnalysis;
    using System.IO;
    using System.Security.Cryptography;
    using System.Threading;
    using Microsoft.Win32.SafeHandles;

    public static class TargetIdentityInspector
    {
        public const long MaximumHashedFileBytes = 512L * 1024 * 1024;
        private const string TargetUnreadable = "target_unreadable";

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

            try
            {
                using SafeFileHandle handle = File.OpenHandle(normalizedPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                return TryInspectOpenedFile(normalizedPath, handle, cancellationToken, out result, out error);
            }
            catch (Exception exception) when (IsFileAccessException(exception))
            {
                error = TargetUnreadable;
                return false;
            }
        }

        public static bool TryInspectOpenedFile(string normalizedPath, SafeFileHandle handle, CancellationToken cancellationToken, out TargetIdentityResult? result, out string error)
        {
            result = null;
            error = string.Empty;
            if (string.IsNullOrWhiteSpace(normalizedPath))
            {
                error = "path_required";
                return false;
            }

            ArgumentNullException.ThrowIfNull(handle);
            return InspectOpenedFileCore(normalizedPath, handle, TargetIdentityPlatform.Default, cancellationToken, out result, out error);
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

            ArgumentNullException.ThrowIfNull(openHandle);
            ArgumentNullException.ThrowIfNull(platform);

            try
            {
                using SafeFileHandle handle = openHandle(normalizedPath);
                return InspectOpenedFileCore(normalizedPath, handle, platform, cancellationToken, out result, out error);
            }
            catch (OperationCanceledException)
            {
                error = "target_timeout";
                return false;
            }
            catch (Exception exception) when (IsFileAccessException(exception))
            {
                error = TargetUnreadable;
                return false;
            }
        }

        private static bool InspectOpenedFileCore(
            string normalizedPath,
            SafeFileHandle handle,
            ITargetIdentityPlatform platform,
            CancellationToken cancellationToken,
            out TargetIdentityResult? result,
            out string error)
        {
            result = null;
            if (handle.IsInvalid)
            {
                error = TargetUnreadable;
                return false;
            }

            try
            {
                if (!TryResolveIdentity(handle, normalizedPath, platform, out TargetFileIdentity? identity, out error))
                {
                    return false;
                }

                long length = GetHandleLength(handle);
                if (length < 0)
                {
                    error = TargetUnreadable;
                    return false;
                }

                if (length > MaximumHashedFileBytes)
                {
                    error = "target_too_large";
                    return false;
                }

                if (!TryComputeHash(handle, cancellationToken, out string sha256, out error))
                {
                    return false;
                }

                cancellationToken.ThrowIfCancellationRequested();
                PublisherVerificationResult publisher = NormalizePublisher(platform.VerifyPublisher(handle, identity.CanonicalPath, sha256));
                result = new TargetIdentityResult(
                    normalizedPath,
                    identity.CanonicalPath,
                    identity.FileId,
                    length,
                    sha256,
                    publisher);
                return true;
            }
            catch (OperationCanceledException)
            {
                error = "target_timeout";
                return false;
            }
            catch (Exception exception) when (IsFileAccessException(exception))
            {
                error = TargetUnreadable;
                return false;
            }
        }

        private static bool TryResolveIdentity(
            SafeFileHandle handle,
            string normalizedPath,
            ITargetIdentityPlatform platform,
            [NotNullWhen(true)] out TargetFileIdentity? identity,
            out string error)
        {
            identity = null;
            error = string.Empty;
            if (!platform.TryResolveFileIdentity(handle, normalizedPath, out identity, out string identityError))
            {
                error = string.IsNullOrWhiteSpace(identityError) ? "target_identity_unavailable" : identityError;
                return false;
            }

            if (identity == null || string.IsNullOrWhiteSpace(identity.CanonicalPath))
            {
                error = "target_identity_unavailable";
                return false;
            }

            return true;
        }

        private static bool TryComputeHash(SafeFileHandle handle, CancellationToken cancellationToken, out string sha256, out string error)
        {
            sha256 = string.Empty;
            error = string.Empty;
            try
            {
                sha256 = ComputeSha256(handle, cancellationToken);
                return true;
            }
            catch (OperationCanceledException)
            {
                error = "target_timeout";
                return false;
            }
            catch (Exception exception) when (IsFileAccessException(exception))
            {
                error = TargetUnreadable;
                return false;
            }
        }

        private static PublisherVerificationResult NormalizePublisher(PublisherVerificationResult? publisher)
        {
            if (publisher == null
                || !Enum.IsDefined(publisher.Status)
                || publisher.Status == TargetPublisherStatus.Unknown)
            {
                return new PublisherVerificationResult(TargetPublisherStatus.Unavailable, error: "publisher_inspection_unavailable");
            }

            return publisher;
        }

        private static long GetHandleLength(SafeFileHandle handle)
        {
            try
            {
                return RandomAccess.GetLength(handle);
            }
            catch (Exception exception) when (IsFileAccessException(exception))
            {
                return -1;
            }
        }

        private static bool IsFileAccessException(Exception exception)
        {
            return exception is IOException
                || exception is UnauthorizedAccessException
                || exception is NotSupportedException
                || exception is ArgumentException;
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
