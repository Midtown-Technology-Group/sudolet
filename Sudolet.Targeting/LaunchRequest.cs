namespace Sudolet.Targeting
{
    using System;
    using System.Collections.Generic;

    public sealed class LaunchRequest
    {
        public LaunchRequest(string targetPath, IReadOnlyList<string> arguments)
        {
            if (!TargetPathValidator.TryNormalize(targetPath, out string normalized, out string error))
            {
                throw new ArgumentException("Invalid target path: " + error, nameof(targetPath));
            }

            this.TargetPath = normalized;
            this.Arguments = arguments ?? Array.Empty<string>();
        }

        public string TargetPath { get; }

        public IReadOnlyList<string> Arguments { get; }
    }
}
