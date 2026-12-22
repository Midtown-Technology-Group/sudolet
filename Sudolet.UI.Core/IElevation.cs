namespace Sudolet.UI.Core
{
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using Sudolet;

    public interface IElevationClient
    {
        Task<bool> UserIsInListAsync(CancellationToken cancellationToken = default);

        Task<bool> UserIsAuthorizedLocallyAsync(CancellationToken cancellationToken = default);

        Task<ElevationStatus> AddUserToAdministratorsGroupAsync(string reason, CancellationToken cancellationToken = default);

        Task<bool> RemoveUserFromAdministratorsGroupAsync(RemovalReason reason, CancellationToken cancellationToken = default);

        Task AuditLaunchTargetAsync(string targetPath, CancellationToken cancellationToken = default);
    }

    public interface IElevationSettings
    {
        ReasonPrompt PromptForReason { get; }

        bool AllowFreeTextReason { get; }

        string[] CannedReasons { get; }

        int MaximumReasonLength { get; }

        bool RequireAuthenticationForPrivileges { get; }
    }

    public interface IElevationPrompts
    {
        Task<bool> AuthenticateAsync(CancellationToken cancellationToken = default);

        Task<string?> RequestReasonAsync(
            ReasonPrompt promptForReason,
            bool allowFreeTextReason,
            IReadOnlyList<string> cannedReasons,
            string otherReasonText,
            int maximumReasonLength,
            CancellationToken cancellationToken = default);
    }
}
