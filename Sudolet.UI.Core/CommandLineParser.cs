namespace Sudolet.UI.Core
{
    using System;
    using System.Collections.Generic;
    using Sudolet.Policy;
    using Sudolet.Targeting;

    public enum UiMode
    {
        Main,
        Run,
        UacPreview,
        RenderUacPreview,
    }

    public sealed class CommandLineParseResult
    {
        public CommandLineParseResult(
            bool isLaunchRequested,
            LaunchRequest? request,
            string? error,
            UiMode mode = UiMode.Main,
            string? renderOutputPath = null,
            UacRuleAction uacDemoDecision = UacRuleAction.Prompt)
        {
            this.IsLaunchRequested = isLaunchRequested;
            this.Request = request;
            this.Error = error;
            this.Mode = mode;
            this.RenderOutputPath = renderOutputPath;
            this.UacDemoDecision = uacDemoDecision;
        }

        public bool IsLaunchRequested { get; }

        public LaunchRequest? Request { get; }

        public string? Error { get; }

        public UiMode Mode { get; }

        public string? RenderOutputPath { get; }

        public UacRuleAction UacDemoDecision { get; }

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

            if (string.Equals(args[0], "--run", StringComparison.OrdinalIgnoreCase))
            {
                return ParseRun(args);
            }

            if (string.Equals(args[0], "--uac-preview", StringComparison.OrdinalIgnoreCase))
            {
                return ParseUacPreview(args, UiMode.UacPreview, null, 1);
            }

            if (string.Equals(args[0], "--render-uac-preview", StringComparison.OrdinalIgnoreCase))
            {
                if (args.Count < 2 || string.IsNullOrWhiteSpace(args[1]) || args[1].StartsWith("--", StringComparison.Ordinal))
                {
                    return new CommandLineParseResult(false, null, "An output PNG path is required after --render-uac-preview.", UiMode.RenderUacPreview);
                }

                return ParseUacPreview(args, UiMode.RenderUacPreview, args[1], 2);
            }

            return new CommandLineParseResult(false, null, "Unknown argument: " + args[0]);
        }

        private static CommandLineParseResult ParseRun(IReadOnlyList<string> args)
        {
            if (args.Count < 2)
            {
                return new CommandLineParseResult(true, null, "A target path is required after --run.", UiMode.Run);
            }

            if (!TargetPathValidator.TryNormalize(args[1], out string normalized, out string error))
            {
                return new CommandLineParseResult(true, null, "Invalid target path: " + error, UiMode.Run);
            }

            List<string> targetArguments = new List<string>();
            for (int i = 2; i < args.Count; i++)
            {
                targetArguments.Add(args[i]);
            }

            LaunchRequest launchRequest = new LaunchRequest(normalized, targetArguments);
            if (!LaunchCommandBuilder.TryValidate(launchRequest, out string validationError))
            {
                return new CommandLineParseResult(true, null, "Invalid launch request: " + validationError, UiMode.Run);
            }

            return new CommandLineParseResult(true, launchRequest, null, UiMode.Run);
        }

        private static CommandLineParseResult ParseUacPreview(IReadOnlyList<string> args, UiMode mode, string? renderPath, int startIndex)
        {
            UacRuleAction demoDecision = UacRuleAction.Prompt;
            int index = startIndex;
            while (index < args.Count)
            {
                if (string.Equals(args[index], "--demo", StringComparison.OrdinalIgnoreCase))
                {
                    if (index + 1 >= args.Count || !TryParseDemoDecision(args[index + 1], out demoDecision))
                    {
                        return new CommandLineParseResult(false, null, "--demo requires allow, deny, or prompt.", mode, renderPath, demoDecision);
                    }

                    index += 2;
                    continue;
                }

                return new CommandLineParseResult(false, null, "Unknown argument: " + args[index], mode, renderPath, demoDecision);
            }

            return new CommandLineParseResult(false, null, null, mode, renderPath, demoDecision);
        }

        private static bool TryParseDemoDecision(string value, out UacRuleAction decision)
        {
            if (string.Equals(value, "allow", StringComparison.OrdinalIgnoreCase))
            {
                decision = UacRuleAction.Allow;
                return true;
            }

            if (string.Equals(value, "deny", StringComparison.OrdinalIgnoreCase))
            {
                decision = UacRuleAction.Deny;
                return true;
            }

            if (string.Equals(value, "prompt", StringComparison.OrdinalIgnoreCase))
            {
                decision = UacRuleAction.Prompt;
                return true;
            }

            decision = UacRuleAction.Prompt;
            return false;
        }
    }
}
