namespace Sudolet.UI.Core
{
    using System.Threading;
    using System.Threading.Tasks;
    using Sudolet.Targeting;

    public enum LaunchResult
    {
        Launched,
        Cancelled,
        Failed,
    }

    public interface ILauncher
    {
        Task<LaunchResult> LaunchAsync(LaunchRequest request, CancellationToken cancellationToken = default);
    }
}
