namespace Sudolet.Uac
{
    using System;
    using System.Collections.Generic;
    using System.Text;

    public sealed class UacConsentRequest
    {
        public UacConsentRequest(string targetPath, string commandLine)
        {
            this.TargetPath = targetPath;
            this.CommandLine = commandLine;
        }

        public string TargetPath { get; }

        public string CommandLine { get; }
    }

    /// <summary>
    /// Parses the raw UserData of Microsoft-Windows-LUA ETW event 15028. The payload has a
    /// version-specific binary header followed by UTF-16LE strings: the target path (twice)
    /// and the quoted command line. The parser never trusts binary offsets; it bounds and
    /// validates printable UTF-16LE string runs.
    /// </summary>
    public static class UacConsentPayloadParser
    {
        public const int MaximumPayloadBytes = 1024 * 1024;
        public const int MaximumStringLength = 4096;
        public const int MaximumCandidates = 64;

        public static UacConsentRequest? Parse(byte[]? raw)
        {
            if (raw == null || raw.Length < 8 || raw.Length > MaximumPayloadBytes)
            {
                return null;
            }

            List<string> candidates = ExtractStrings(raw);
            string? targetPath = null;
            string? commandLine = null;
            foreach (string candidate in candidates)
            {
                if (targetPath == null && IsDriveRootedTarget(candidate))
                {
                    targetPath = candidate.Trim();
                    continue;
                }

                if (commandLine == null && IsQuotedCommandLine(candidate))
                {
                    commandLine = candidate.TrimEnd('\0').Trim();
                }
            }

            if (targetPath == null || targetPath.Length == 0 || targetPath.Length > 512)
            {
                return null;
            }

            if (commandLine == null || commandLine.Length == 0 || commandLine.Length > MaximumStringLength)
            {
                commandLine = "\"" + targetPath + "\"";
            }

            return new UacConsentRequest(targetPath, commandLine);
        }

        private static List<string> ExtractStrings(byte[] raw)
        {
            List<string> strings = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            for (int alignment = 0; alignment < 2 && strings.Count < MaximumCandidates; alignment++)
            {
                StringBuilder current = new StringBuilder();
                for (int index = alignment; index + 1 < raw.Length && strings.Count < MaximumCandidates; index += 2)
                {
                    char character = (char)(raw[index] | (raw[index + 1] << 8));
                    if (IsStringCharacter(character))
                    {
                        if (current.Length < MaximumStringLength)
                        {
                            current.Append(character);
                        }
                        else
                        {
                            current.Clear();
                        }
                    }
                    else
                    {
                        AddCurrent(current, strings, seen);
                    }
                }

                AddCurrent(current, strings, seen);
            }

            return strings;
        }

        private static bool IsStringCharacter(char character)
        {
            return character >= 0x20 && character != '\u007f' && character != '\uFFFD' && !char.IsControl(character);
        }

        private static void AddCurrent(StringBuilder current, List<string> strings, HashSet<string> seen)
        {
            if (current.Length >= 4 && current.Length <= MaximumStringLength)
            {
                string value = current.ToString().Trim();
                if (value.Length >= 4 && strings.Count < MaximumCandidates && seen.Add(value))
                {
                    strings.Add(value);
                }
            }

            current.Clear();
        }

        private static bool IsDriveRootedTarget(string value)
        {
            string candidate = value.Trim();
            if (candidate.Length < 4 || candidate.Length > 512)
            {
                return false;
            }

            if (!char.IsLetter(candidate[0]) || candidate[1] != ':' || candidate[2] != '\\')
            {
                return false;
            }

            if (candidate.StartsWith("\"", StringComparison.Ordinal) || candidate.IndexOf('"', 2) >= 0)
            {
                return false;
            }

            foreach (char character in candidate)
            {
                if (char.IsControl(character))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool IsQuotedCommandLine(string value)
        {
            string candidate = value.Trim();
            if (candidate.Length < 5 || candidate[0] != '"' || !char.IsLetter(candidate[1]) || candidate[2] != ':' || candidate[3] != '\\')
            {
                return false;
            }

            foreach (char character in candidate)
            {
                if (char.IsControl(character))
                {
                    return false;
                }
            }

            return true;
        }
    }
}
