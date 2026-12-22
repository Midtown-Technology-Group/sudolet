namespace Sudolet.Uac
{
    using System;
    using System.Buffers;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading;
    using Microsoft.Win32.SafeHandles;
    using Sudolet.Policy;
    using Sudolet.Targeting;

    /// <summary>
    /// Result of a bounded, single-handle UAC target inspection. Failed inspections
    /// keep explicit status codes and never imply a hash or publisher.
    /// </summary>
    public sealed class UacTargetInspection
    {
        private static readonly Dictionary<TargetPublisherStatus, string> PublisherStatusNames =
            new Dictionary<TargetPublisherStatus, string>
            {
                [TargetPublisherStatus.Trusted] = "trusted",
                [TargetPublisherStatus.Unsigned] = "unsigned",
                [TargetPublisherStatus.InvalidSignature] = "invalid_signature",
                [TargetPublisherStatus.CatalogSigned] = "catalog_signed",
                [TargetPublisherStatus.Unavailable] = "unavailable",
                [TargetPublisherStatus.Ambiguous] = "ambiguous",
            };

        private UacTargetInspection(TargetIdentityResult? identity, string error)
        {
            this.Error = string.IsNullOrWhiteSpace(error) ? "error" : Bound(error, 64);
            this.Identity = identity;
            if (identity == null)
            {
                this.HashStatus = this.Error;
                this.CanonicalPath = null;
                this.Sha256 = null;
                this.PublisherStatus = UacAuditRecord.UnknownValue;
                this.Publisher = null;
                this.SignerThumbprint = null;
                return;
            }

            this.HashStatus = "ok";
            this.CanonicalPath = EmptyToNull(Bound(identity.CanonicalPath, 512));
            this.Sha256 = string.IsNullOrWhiteSpace(identity.Sha256) ? null : identity.Sha256;
            this.PublisherStatus = PublisherStatusNames.TryGetValue(identity.PublisherStatus, out string? status)
                ? status
                : UacAuditRecord.UnknownValue;
            if (identity.PublisherStatus == TargetPublisherStatus.Trusted)
            {
                this.Publisher = EmptyToNull(Bound(identity.Publisher, 256));
                this.SignerThumbprint = EmptyToNull(Bound(identity.SignerThumbprint, 128));
            }
            else
            {
                this.Publisher = null;
                this.SignerThumbprint = null;
            }
        }

        public TargetIdentityResult? Identity { get; }

        public bool Succeeded => this.Identity != null && string.Equals(this.HashStatus, "ok", StringComparison.Ordinal);

        public string Error { get; }

        public string HashStatus { get; }

        public string? CanonicalPath { get; }

        public string? Sha256 { get; }

        public string PublisherStatus { get; }

        public string? Publisher { get; }

        public string? SignerThumbprint { get; }

        public static UacTargetInspection Success(TargetIdentityResult identity)
        {
            ArgumentNullException.ThrowIfNull(identity);
            return new UacTargetInspection(identity, string.Empty);
        }

        public static UacTargetInspection Failure(string error)
        {
            return new UacTargetInspection(null, error);
        }

        private static string Bound(string? value, int maximumLength)
        {
            return UacAuditRecordFormatter.Sanitize(value, maximumLength);
        }

        private static string? EmptyToNull(string? value)
        {
            return string.IsNullOrEmpty(value) ? null : value;
        }
    }

    /// <summary>
    /// UAC audit wrapper around the W3 single-handle target identity inspector.
    /// It only observes local fixed-drive targets and never authorizes a launch.
    /// </summary>
    public static class UacTargetInspector
    {
        public const int MaximumTargetPathLength = 512;

        private const string TimeoutError = "timeout";
        private const string UnsupportedPathError = "unsupported_path";
        private const string ErrorCode = "error";
        private static readonly SearchValues<char> InvalidPathCharacters = SearchValues.Create("*?<>|\"");

        public static UacTargetInspection Inspect(string? targetPath, CancellationToken cancellationToken)
        {
            return InspectCore(targetPath, cancellationToken, IsFixedLocalDrive, OpenPinnedTarget);
        }

        public static UacTargetInspection InspectOpenedFile(string normalizedPath, SafeFileHandle handle, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(handle);
            if (string.IsNullOrWhiteSpace(normalizedPath) || normalizedPath.Length > MaximumTargetPathLength)
            {
                return UacTargetInspection.Failure(UnsupportedPathError);
            }

            if (cancellationToken.IsCancellationRequested)
            {
                return UacTargetInspection.Failure(TimeoutError);
            }

            try
            {
                bool ok = TargetIdentityInspector.TryInspectOpenedFile(
                    normalizedPath,
                    handle,
                    cancellationToken,
                    out TargetIdentityResult? result,
                    out string error);
                if (ok && result != null)
                {
                    return UacTargetInspection.Success(result);
                }

                return UacTargetInspection.Failure(MapError(error, cancellationToken));
            }
            catch (Exception)
            {
                return UacTargetInspection.Failure(ErrorCode);
            }
        }

        internal static UacTargetInspection InspectCore(
            string? targetPath,
            CancellationToken cancellationToken,
            Func<string, bool> isFixedLocalDrive,
            Func<string, SafeFileHandle> openTargetFile)
        {
            ArgumentNullException.ThrowIfNull(isFixedLocalDrive);
            ArgumentNullException.ThrowIfNull(openTargetFile);
            if (!TryValidateTargetPath(targetPath, isFixedLocalDrive, out string normalizedPath, out string error))
            {
                return UacTargetInspection.Failure(error);
            }

            if (cancellationToken.IsCancellationRequested)
            {
                return UacTargetInspection.Failure(TimeoutError);
            }

            try
            {
                // FileShare.Read denies write/delete sharing so the retained handle pins
                // the object through hashing and trust verification.
                using SafeFileHandle handle = openTargetFile(normalizedPath);
                return InspectOpenedFile(normalizedPath, handle, cancellationToken);
            }
            catch (FileNotFoundException)
            {
                return UacTargetInspection.Failure("not_found");
            }
            catch (DirectoryNotFoundException)
            {
                return UacTargetInspection.Failure("not_found");
            }
            catch (UnauthorizedAccessException)
            {
                return UacTargetInspection.Failure("target_unreadable");
            }
            catch (IOException)
            {
                return UacTargetInspection.Failure("target_unreadable");
            }
            catch (ArgumentException)
            {
                return UacTargetInspection.Failure(UnsupportedPathError);
            }
            catch (NotSupportedException)
            {
                return UacTargetInspection.Failure(UnsupportedPathError);
            }
            catch (OperationCanceledException)
            {
                return UacTargetInspection.Failure(TimeoutError);
            }
            catch (Exception)
            {
                return UacTargetInspection.Failure(ErrorCode);
            }
        }

        private static SafeFileHandle OpenPinnedTarget(string normalizedPath)
        {
            return File.OpenHandle(normalizedPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        }

        private static bool IsFixedLocalDrive(string candidate)
        {
            string? root = Path.GetPathRoot(candidate);
            return !string.IsNullOrEmpty(root) && new DriveInfo(root).DriveType == DriveType.Fixed;
        }

        private static bool TryValidateTargetPath(string? targetPath, Func<string, bool> isFixedLocalDrive, out string normalizedPath, out string error)
        {
            normalizedPath = string.Empty;
            error = string.Empty;
            if (string.IsNullOrWhiteSpace(targetPath) || targetPath.Length > MaximumTargetPathLength)
            {
                error = UnsupportedPathError;
                return false;
            }

            string candidate = targetPath.Trim().Replace('/', '\\');
            if (candidate.Length > MaximumTargetPathLength
                || candidate.StartsWith(@"\\", StringComparison.Ordinal)
                || candidate.Length < 3
                || !char.IsLetter(candidate[0])
                || candidate[1] != ':'
                || candidate[2] != '\\')
            {
                error = UnsupportedPathError;
                return false;
            }

            if (candidate.IndexOf(':', 3) >= 0)
            {
                error = "alternate_data_stream";
                return false;
            }

            if (candidate.AsSpan().IndexOfAny(InvalidPathCharacters) >= 0)
            {
                error = UnsupportedPathError;
                return false;
            }

            foreach (char character in candidate)
            {
                if (char.IsControl(character))
                {
                    error = UnsupportedPathError;
                    return false;
                }
            }

            foreach (string segment in candidate.Split('\\'))
            {
                if (segment == "." || segment == "..")
                {
                    error = "relative_segment";
                    return false;
                }

                if (segment.EndsWith(" ", StringComparison.Ordinal) || segment.EndsWith(".", StringComparison.Ordinal))
                {
                    error = "trailing_dot_or_space";
                    return false;
                }
            }

            bool fixedLocalDrive;
            try
            {
                fixedLocalDrive = isFixedLocalDrive(candidate);
            }
            catch (Exception exception) when (exception is ArgumentException || exception is IOException || exception is UnauthorizedAccessException || exception is NotSupportedException)
            {
                fixedLocalDrive = false;
            }

            if (!fixedLocalDrive)
            {
                error = "not_fixed_drive";
                return false;
            }

            normalizedPath = candidate;
            return true;
        }

        private static string MapError(string error, CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested || string.Equals(error, "target_timeout", StringComparison.Ordinal))
            {
                return TimeoutError;
            }

            if (string.Equals(error, "target_too_large", StringComparison.Ordinal))
            {
                return "too_large";
            }

            return string.IsNullOrWhiteSpace(error) ? ErrorCode : error;
        }
    }

    /// <summary>
    /// Maps single-handle UAC target evidence into rule facts and audit records.
    /// Only a trusted Authenticode result supplies publisher metadata.
    /// </summary>
    public static class UacTargetAudit
    {
        public static UacRequestFacts CreateRuleFacts(
            string observedTargetPath,
            string commandLine,
            UacTargetInspection inspection,
            DateTimeOffset observedAtUtc)
        {
            ArgumentNullException.ThrowIfNull(inspection);
            string rulePath = observedTargetPath ?? string.Empty;
            if (inspection.Succeeded
                && inspection.Identity != null
                && !string.IsNullOrWhiteSpace(inspection.Identity.CanonicalPath))
            {
                // Match policy against the untruncated canonical path; the recorded
                // field is sanitized and bounded separately.
                rulePath = inspection.Identity.CanonicalPath;
            }

            return new UacRequestFacts
            {
                TargetPath = rulePath,
                CommandLine = commandLine ?? string.Empty,
                Sha256 = inspection.Succeeded ? inspection.Sha256 : null,
                Publisher = inspection.Succeeded ? inspection.Publisher : null,
                SignerThumbprint = inspection.Succeeded ? inspection.SignerThumbprint : null,
                ObservedAtUtc = observedAtUtc,
            };
        }

        public static void PopulateRecord(UacAuditRecord record, UacTargetInspection inspection)
        {
            ArgumentNullException.ThrowIfNull(record);
            ArgumentNullException.ThrowIfNull(inspection);

            record.HashStatus = inspection.HashStatus;
            record.Sha256 = inspection.Succeeded ? inspection.Sha256 : null;
            record.CanonicalPath = inspection.Succeeded && !string.IsNullOrWhiteSpace(inspection.CanonicalPath)
                ? inspection.CanonicalPath
                : UacAuditRecord.UnknownValue;
            record.PublisherStatus = inspection.Succeeded ? inspection.PublisherStatus : UacAuditRecord.UnknownValue;
            record.Publisher = inspection.Succeeded ? inspection.Publisher : null;
            record.SignerThumbprint = inspection.Succeeded ? inspection.SignerThumbprint : null;
        }
    }
}
