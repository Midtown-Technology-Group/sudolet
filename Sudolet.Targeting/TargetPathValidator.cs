namespace Sudolet.Targeting
{
    using System;
    using System.Collections.Generic;

    /// <summary>
    /// Validates launcher targets before any file access. Rejects UNC/device paths,
    /// alternate-data-stream syntax, wildcards, relative paths, and disallowed extensions.
    /// </summary>
    public static class TargetPathValidator
    {
        private static readonly HashSet<string> AllowedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".exe",
            ".msi",
            ".bat",
            ".cmd",
        };

        public static bool TryNormalize(string? path, out string normalizedPath, out string error)
        {
            normalizedPath = string.Empty;
            error = string.Empty;
            if (string.IsNullOrWhiteSpace(path))
            {
                error = "path_required";
                return false;
            }

            string candidate = path!.Trim().Replace('/', '\\');
            if (candidate.StartsWith(@"\\", StringComparison.Ordinal))
            {
                error = "unc_or_device_path";
                return false;
            }

            if (candidate.Length < 3 || !char.IsLetter(candidate[0]) || candidate[1] != ':' || candidate[2] != '\\')
            {
                error = "absolute_local_path_required";
                return false;
            }

            if (candidate.IndexOf(':', 2) >= 0)
            {
                error = "alternate_data_stream";
                return false;
            }

            if (candidate.IndexOfAny(new[] { '*', '?', '<', '>', '|', '"' }) >= 0)
            {
                error = "invalid_path_character";
                return false;
            }

            foreach (char character in candidate)
            {
                if (char.IsControl(character))
                {
                    error = "invalid_path_character";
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

            string extension = System.IO.Path.GetExtension(candidate);
            if (string.IsNullOrEmpty(extension) || !AllowedExtensions.Contains(extension))
            {
                error = "disallowed_target_type";
                return false;
            }

            normalizedPath = candidate;
            return true;
        }
    }
}
