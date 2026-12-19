namespace Sudolet.UI.Core
{
    using System;
    using System.Collections.Generic;
    using Sudolet.Targeting;

    public sealed class CommandLineParseResult
    {
        public CommandLineParseResult(bool isLaunchRequested, LaunchRequest? request, string? error)
        {
            this.IsLaunchRequested = isLaunchRequested;
            this.Request = request;
            this.Error = error;
        }

        public bool IsLaunchRequested { get; }

        public LaunchRequest? Request { get; }

        public string? Error { get; }

        public bool Succeeded => this.Error == null;
    }

    public static class CommandLineParser
    {
        public static CommandLineParseResult Parse(IReadOnlyList<string>? args)
        {
            if (args == null || args.Count == 0)
            {
                return new CommandLineParseResult(false, null, null);
            }

            if (!string.Equals(args[0], "--run", StringComparison.OrdinalIgnoreCase))
            {
                return new CommandLineParseResult(false, null, "Unknown argument: " + args[0]);
            }

            if (args.Count < 2)
            {
                return new CommandLineParseResult(true, null, "A target path is required after --run.");
            }

            if (!TargetPathValidator.TryNormalize(args[1], out string normalized, out string error))
            {
                return new CommandLineParseResult(true, null, "Invalid target path: " + error);
            }

            List<string> targetArguments = new List<string>();
            for (int i = 2; i < args.Count; i++)
            {
                targetArguments.Add(args[i]);
            }

            LaunchRequest launchRequest = new LaunchRequest(normalized, targetArguments);
            if (!LaunchCommandBuilder.TryValidate(launchRequest, out string validationError))
            {
                return new CommandLineParseResult(true, null, "Invalid launch request: " + validationError);
            }

            return new CommandLineParseResult(true, launchRequest, null);
        }
    }
}
