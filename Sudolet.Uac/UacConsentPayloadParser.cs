namespace Sudolet.Uac
{
    using System;
    using System.Collections.Generic;
    using System.Text;

    public sealed class UacConsentRequest
    {
        public UacConsentRequest(string targetPath, string commandLine, bool commandLineObserved = true)
        {
            this.TargetPath = targetPath;
            this.CommandLine = commandLine;
            this.CommandLineObserved = commandLineObserved;
        }

        public string TargetPath { get; }

        public string CommandLine { get; }

        /// <summary>False when the payload had no command line and one was synthesized from the target.</summary>
        public bool CommandLineObserved { get; }
    }

    /// <summary>
    /// Parses the raw UserData of Microsoft-Windows-LUA ETW event 15028. Executable payloads
    /// carry the target path twice in a row and the quoted command line; real MSI payloads
    /// instead carry product metadata and cached/source package paths without a command line.
    /// No manifest template exists for this event, so the parser scans bounded printable
    /// UTF-16LE runs instead of trusting binary offsets.
    /// </summary>
    public static class UacConsentPayloadParser
    {
        public const int MaximumPayloadBytes = 1024 * 1024;
        public const int MaximumStringLength = 4096;
        public const int MaximumHolders = 128;

        public static UacConsentRequest? Parse(byte[]? raw)
        {
            if (raw == null || raw.Length < 8 || raw.Length > MaximumPayloadBytes)
            {
                return null;
            }

            UacConsentRequest? fallback = null;
            UacConsentRequest? msiFallback = null;
            for (int alignment = 0; alignment < 2; alignment++)
            {
                List<string> runs = ExtractStrings(raw, alignment);
                for (int index = 0; index + 1 < runs.Count; index++)
                {
                    if (!string.Equals(runs[index], runs[index + 1], StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (!TryExtractTarget(runs[index], out string targetPath))
                    {
                        continue;
                    }

                    string? commandLine = FindCommandLine(runs, index + 2, targetPath);
                    if (commandLine != null)
                    {
                        return new UacConsentRequest(targetPath, commandLine);
                    }

                    if (fallback == null)
                    {
                        fallback = new UacConsentRequest(targetPath, "\"" + targetPath + "\"", commandLineObserved: false);
                    }

                    index++;
                }

                if (msiFallback == null)
                {
                    msiFallback = ParseMsiPackageLayout(runs);
                }
            }

            return fallback ?? msiFallback;
        }

        private static UacConsentRequest? ParseMsiPackageLayout(List<string> runs)
        {
            HashSet<string> msiPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string? lastMsiPath = null;
            foreach (string run in runs)
            {
                string candidate = run.Trim();
                if (!candidate.EndsWith(".msi", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!TryExtractTarget(candidate, out string path)
                    || !path.EndsWith(".msi", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                msiPaths.Add(path);
                lastMsiPath = path;
            }

            if (msiPaths.Count < 2 || lastMsiPath == null)
            {
                return null;
            }

            return new UacConsentRequest(lastMsiPath, "\"" + lastMsiPath + "\"", commandLineObserved: false);
        }

        private static List<string> ExtractStrings(byte[] raw, int alignment)
        {
            List<string> strings = new List<string>();
            StringBuilder current = new StringBuilder();
            for (int index = alignment; index + 1 < raw.Length && strings.Count < MaximumHolders; index += 2)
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
                    AddCurrent(current, strings);
                }
            }

            AddCurrent(current, strings);
            return strings;
        }

        private static bool IsStringCharacter(char character)
        {
            return character >= 0x20 && character != '\u007f' && character != '\uFFFD' && !char.IsControl(character);
        }

        private static void AddCurrent(StringBuilder current, List<string> strings)
        {
            if (current.Length >= 4 && current.Length <= MaximumStringLength)
            {
                string value = current.ToString().Trim();
                if (value.Length >= 4 && strings.Count < MaximumHolders)
                {
                    strings.Add(value);
                }
            }

            current.Clear();
        }

        private static bool TryExtractTarget(string value, out string targetPath)
        {
            targetPath = string.Empty;
            string candidate = value.Trim();
            int start = -1;
            if (candidate.StartsWith(@"\\", StringComparison.Ordinal))
            {
                start = 0;
            }
            else
            {
                for (int index = 0; index + 2 < candidate.Length; index++)
                {
                    if (char.IsLetter(candidate[index]) && candidate[index + 1] == ':' && candidate[index + 2] == '\\')
                    {
                        start = index;
                        break;
                    }
                }
            }

            if (start < 0)
            {
                return false;
            }

            candidate = candidate.Substring(start).Replace('/', '\\');
            if (candidate.Length < 4 || candidate.Length > 512)
            {
                return false;
            }

            foreach (char character in candidate)
            {
                if (char.IsControl(character) || character == '"')
                {
                    return false;
                }
            }

            if (candidate.StartsWith(@"\\", StringComparison.Ordinal))
            {
                string[] parts = candidate.Split('\\');
                if (parts.Length < 4 || parts[2].Length == 0 || parts[3].Length == 0)
                {
                    return false;
                }
            }

            targetPath = candidate;
            return true;
        }

        private static string? FindCommandLine(List<string> runs, int startIndex, string targetPath)
        {
            string quotedTarget = "\"" + targetPath;
            bool isMsi = targetPath.EndsWith(".msi", StringComparison.OrdinalIgnoreCase);
            for (int index = startIndex; index < runs.Count; index++)
            {
                string candidate = runs[index].Trim();
                if (candidate.Length < 5 || candidate[0] != '"' || candidate.Length > MaximumStringLength)
                {
                    continue;
                }

                if (candidate.StartsWith(quotedTarget, StringComparison.OrdinalIgnoreCase)
                    || (isMsi && candidate.IndexOf(targetPath, StringComparison.OrdinalIgnoreCase) >= 0))
                {
                    bool safe = true;
                    foreach (char character in candidate)
                    {
                        if (char.IsControl(character))
                        {
                            safe = false;
                            break;
                        }
                    }

                    if (safe)
                    {
                        return candidate;
                    }
                }
            }

            return null;
        }
    }
}
