namespace Sudolet.Targeting
{
    using System;
    using System.IO;
    using System.Security.Cryptography;

    public sealed class TargetInspection
    {
        public TargetInspection(string normalizedPath, long length, string sha256)
        {
            this.NormalizedPath = normalizedPath;
            this.Length = length;
            this.Sha256 = sha256;
        }

        public string NormalizedPath { get; }

        public long Length { get; }

        public string Sha256 { get; }
    }

    public static class TargetInspector
    {
        public static bool TryInspectFile(string? path, out TargetInspection? inspection, out string error)
        {
            inspection = null;
            if (!TargetPathValidator.TryNormalize(path, out string normalized, out error))
            {
                return false;
            }

            try
            {
                using (FileStream stream = new FileStream(normalized, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (!stream.CanRead)
                    {
                        error = "target_unreadable";
                        return false;
                    }

                    inspection = new TargetInspection(normalized, stream.Length, ComputeSha256(stream));
                    return true;
                }
            }
            catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException || exception is NotSupportedException)
            {
                error = "target_unreadable";
                return false;
            }
        }

        public static string ComputeSha256(Stream stream)
        {
            if (stream == null)
            {
                throw new ArgumentNullException(nameof(stream));
            }

            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] hash = sha256.ComputeHash(stream);
                return Convert.ToHexString(hash).ToLowerInvariant();
            }
        }
    }
}
