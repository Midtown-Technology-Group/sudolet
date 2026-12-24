namespace Sudolet.UI
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Threading;
    using System.Threading.Tasks;
    using System.Windows;
    using System.Windows.Interop;
    using Sudolet;
    using Sudolet.UI.Core;

    internal sealed class AdminGroupClientAdapter : IElevationClient
    {
        public Task<bool> UserIsInListAsync(CancellationToken cancellationToken = default)
        {
            return Task.Run(() =>
            {
                using (AdminGroupClient client = new AdminGroupClient())
                {
                    return client.UserIsInList();
                }
            }, cancellationToken);
        }

        public Task<bool> UserIsAuthorizedLocallyAsync(CancellationToken cancellationToken = default)
        {
            return Task.Run(() =>
            {
                using (AdminGroupClient client = new AdminGroupClient())
                {
                    return client.UserIsAuthorizedLocally();
                }
            }, cancellationToken);
        }

        public Task<ElevationStatus> AddUserToAdministratorsGroupAsync(string reason, CancellationToken cancellationToken = default)
        {
            return Task.Run(() =>
            {
                using (AdminGroupClient client = new AdminGroupClient())
                {
                    return client.AddUserToAdministratorsGroup(reason);
                }
            }, cancellationToken);
        }

        public Task<bool> RemoveUserFromAdministratorsGroupAsync(RemovalReason reason, CancellationToken cancellationToken = default)
        {
            return Task.Run(() =>
            {
                using (AdminGroupClient client = new AdminGroupClient())
                {
                    return client.RemoveUserFromAdministratorsGroup(reason);
                }
            }, cancellationToken);
        }

        public Task AuditLaunchTargetAsync(string targetPath, CancellationToken cancellationToken = default)
        {
            return Task.Run(() =>
            {
                using (AdminGroupClient client = new AdminGroupClient())
                {
                    client.AuditLaunchTarget(targetPath);
                }
            }, cancellationToken);
        }
    }

    internal sealed class ElevationSettingsAdapter : IElevationSettings
    {
        public ReasonPrompt PromptForReason => Settings.PromptForReason;

        public bool AllowFreeTextReason => Settings.AllowFreeTextReason;

        public string[] CannedReasons => Settings.CannedReasons ?? Array.Empty<string>();

        public int MaximumReasonLength => Settings.MaximumReasonLength;

        public bool RequireAuthenticationForPrivileges => Settings.RequireAuthenticationForPrivileges;
    }

    internal sealed class ElevationPromptsAdapter : IElevationPrompts
    {
        private readonly Func<Window?> ownerProvider;

        public ElevationPromptsAdapter(Func<Window?> ownerProvider)
        {
            this.ownerProvider = ownerProvider ?? throw new ArgumentNullException(nameof(ownerProvider));
        }

        public Task<bool> AuthenticateAsync(CancellationToken cancellationToken = default)
        {
            Window? owner = this.ownerProvider();
            IntPtr handle = IntPtr.Zero;
            if (owner != null)
            {
                handle = new WindowInteropHelper(owner).Handle;
            }

            return Task.FromResult(NativeCredentialPrompt.Authenticate(handle));
        }

        public Task<string?> RequestReasonAsync(
            ReasonPrompt promptForReason,
            bool allowFreeTextReason,
            IReadOnlyList<string> cannedReasons,
            string otherReasonText,
            int maximumReasonLength,
            CancellationToken cancellationToken = default)
        {
            ReasonDialog dialog = new ReasonDialog(
                cannedReasons,
                allowFreeTextReason,
                otherReasonText,
                maximumReasonLength);
            Window? owner = this.ownerProvider();
            if (owner != null)
            {
                dialog.Owner = owner;
            }

            bool? accepted = dialog.ShowDialog();
            if (accepted == true)
            {
                return Task.FromResult<string?>(dialog.Reason);
            }

            return Task.FromResult<string?>(null);
        }
    }
}
