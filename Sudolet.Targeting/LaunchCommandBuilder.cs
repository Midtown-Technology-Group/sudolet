namespace Sudolet.Targeting
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Text;

    public sealed class LaunchCommand
    {
        public LaunchCommand(string fileName, string arguments, string verb)
        {
            this.FileName = fileName;
            this.Arguments = arguments;
            this.Verb = verb;
        }

        public string FileName { get; }

        public string Arguments { get; }

        public string Verb { get; }
    }

    public static class LaunchCommandBuilder
    {
        private static readonly char[] UnsafeBatchCharacters = new[] { '"', '%', '!', '^', '&', '|', '<', '>', '(', ')' };

        public static bool TryValidate(LaunchRequest request, out string error)
        {
            error = string.Empty;
            if (request == null)
            {
                error = "request_required";
                return false;
            }

            if (!TargetPathValidator.TryNormalize(request.TargetPath, out string targetPath, out error))
            {
                return false;
            }

            string extension = Path.GetExtension(targetPath);
            if (IsBatchExtension(extension))
            {
                if (targetPath.IndexOf('%') >= 0 || targetPath.IndexOf('!') >= 0)
                {
                    error = "unsafe_batch_path";
                    return false;
                }

                foreach (string argument in request.Arguments)
                {
                    if (!IsSafeBatchArgument(argument))
                    {
                        error = "unsafe_batch_argument";
                        return false;
                    }
                }
            }

            return true;
        }

        public static string Describe(LaunchRequest request)
        {
            if (!TryValidate(request, out string error))
            {
                throw new ArgumentException("Invalid launch request: " + error, nameof(request));
            }

            string extension = Path.GetExtension(request.TargetPath);
            if (string.Equals(extension, ".msi", StringComparison.OrdinalIgnoreCase))
            {
                return "msiexec.exe /i " + QuoteArgument(request.TargetPath) + AppendArguments(request.Arguments);
            }

            if (IsBatchExtension(extension))
            {
                return "cmd.exe /d /s /c \"" + request.TargetPath + "\"" + AppendArguments(request.Arguments);
            }

            return request.TargetPath + AppendArguments(request.Arguments);
        }

        public static LaunchCommand Build(LaunchRequest request, string? systemDirectory = null)
        {
            if (!TryValidate(request, out string error))
            {
                throw new ArgumentException("Invalid launch request: " + error, nameof(request));
            }

            string targetPath = request.TargetPath;
            string extension = Path.GetExtension(targetPath);
            if (string.Equals(extension, ".exe", StringComparison.OrdinalIgnoreCase))
            {
                return new LaunchCommand(targetPath, JoinArguments(request.Arguments), "runas");
            }

            string systemDir = (systemDirectory ?? Environment.SystemDirectory).TrimEnd('\\', '/');
            if (string.Equals(extension, ".msi", StringComparison.OrdinalIgnoreCase))
            {
                string msiexec = systemDir + @"\msiexec.exe";
                string arguments = "/i " + QuoteArgument(targetPath) + AppendArguments(request.Arguments);
                return new LaunchCommand(msiexec, arguments, "runas");
            }

            string commandProcessor = systemDir + @"\cmd.exe";
            string inner = "\"" + targetPath + "\"" + AppendArguments(request.Arguments);
            return new LaunchCommand(commandProcessor, "/d /s /c \"" + inner + "\"", "runas");
        }

        public static string QuoteArgument(string argument)
        {
            if (string.IsNullOrEmpty(argument))
            {
                return "\"\"";
            }

            if (argument.IndexOfAny(new[] { ' ', '\t', '"' }) < 0)
            {
                return argument;
            }

            StringBuilder builder = new StringBuilder();
            builder.Append('"');
            int backslashes = 0;
            foreach (char character in argument)
            {
                if (character == '\\')
                {
                    backslashes++;
                }
                else if (character == '"')
                {
                    builder.Append('\\', (backslashes * 2) + 1);
                    builder.Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0)
                    {
                        builder.Append('\\', backslashes);
                        backslashes = 0;
                    }

                    builder.Append(character);
                }
            }

            if (backslashes > 0)
            {
                builder.Append('\\', backslashes * 2);
            }

            builder.Append('"');
            return builder.ToString();
        }

        private static bool IsBatchExtension(string extension)
        {
            return string.Equals(extension, ".bat", StringComparison.OrdinalIgnoreCase)
                || string.Equals(extension, ".cmd", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsSafeBatchArgument(string? argument)
        {
            if (string.IsNullOrEmpty(argument))
            {
                return true;
            }

            if (argument.IndexOfAny(UnsafeBatchCharacters) >= 0)
            {
                return false;
            }

            foreach (char character in argument)
            {
                if (char.IsControl(character))
                {
                    return false;
                }
            }

            return true;
        }

        private static string AppendArguments(IReadOnlyList<string> arguments)
        {
            string joined = JoinArguments(arguments);
            return joined.Length == 0 ? string.Empty : " " + joined;
        }

        private static string JoinArguments(IReadOnlyList<string> arguments)
        {
            StringBuilder builder = new StringBuilder();
            for (int i = 0; i < arguments.Count; i++)
            {
                if (i > 0)
                {
                    builder.Append(' ');
                }

                builder.Append(QuoteArgument(arguments[i]));
            }

            return builder.ToString();
        }
    }
}
