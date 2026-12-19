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
        public static LaunchCommand Build(LaunchRequest request, string? systemRoot = null, string? comSpec = null)
        {
            if (request == null)
            {
                throw new ArgumentNullException(nameof(request));
            }

            if (!TargetPathValidator.TryNormalize(request.TargetPath, out string targetPath, out string error))
            {
                throw new ArgumentException("Invalid target path: " + error, nameof(request));
            }

            string extension = Path.GetExtension(targetPath);
            if (string.Equals(extension, ".exe", StringComparison.OrdinalIgnoreCase))
            {
                return new LaunchCommand(targetPath, JoinArguments(request.Arguments), "runas");
            }

            if (string.Equals(extension, ".msi", StringComparison.OrdinalIgnoreCase))
            {
                string root = systemRoot ?? Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
                string msiexec = root.TrimEnd('\\', '/') + @"\System32\msiexec.exe";
                string arguments = "/i " + QuoteArgument(targetPath);
                if (request.Arguments.Count > 0)
                {
                    arguments += " " + JoinArguments(request.Arguments);
                }

                return new LaunchCommand(msiexec, arguments, "runas");
            }

            string? commandProcessor = comSpec ?? Environment.GetEnvironmentVariable("ComSpec");
            if (string.IsNullOrWhiteSpace(commandProcessor))
            {
                string root = systemRoot ?? Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
                commandProcessor = root.TrimEnd('\\', '/') + @"\System32\cmd.exe";
            }

            string inner = "\"" + targetPath + "\"";
            if (request.Arguments.Count > 0)
            {
                inner += " " + JoinArguments(request.Arguments);
            }

            return new LaunchCommand(commandProcessor, "/c \"" + inner + "\"", "runas");
        }

        public static string QuoteArgument(string argument)
        {
            if (argument == null)
            {
                return "\"\"";
            }

            if (argument.Length == 0)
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
