namespace Sudolet.UI
{
    using System;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.Threading;
    using System.Threading.Tasks;
    using Sudolet.Targeting;
    using Sudolet.UI.Core;

    internal sealed class ShellLauncher : ILauncher
    {
        private const int ErrorCancelled = 1223;

        public Task<LaunchResult> LaunchAsync(LaunchRequest request, CancellationToken cancellationToken = default)
        {
            return Task.Run(() => this.Launch(request), cancellationToken);
        }

        private LaunchResult Launch(LaunchRequest request)
        {
            try
            {
                LaunchCommand command = LaunchCommandBuilder.Build(request);
                ProcessStartInfo startInfo = new ProcessStartInfo
                {
                    FileName = command.FileName,
                    Arguments = command.Arguments,
                    Verb = command.Verb,
                    UseShellExecute = true,
                    ErrorDialog = false,
                };
                using (Process? process = Process.Start(startInfo))
                {
                    return (process == null) ? LaunchResult.Failed : LaunchResult.Launched;
                }
            }
            catch (Win32Exception exception) when (exception.NativeErrorCode == ErrorCancelled)
            {
                return LaunchResult.Cancelled;
            }
            catch (Exception)
            {
                return LaunchResult.Failed;
            }
        }
    }
}
