namespace Sudolet.UI.Core
{
    using System;
    using System.Collections.Generic;
    using System.Linq;
    using System.Threading;
    using System.Threading.Tasks;
    using CommunityToolkit.Mvvm.ComponentModel;
    using CommunityToolkit.Mvvm.Input;
    using Sudolet;
    using Sudolet.Targeting;

    public sealed partial class ElevationViewModel : ObservableObject
    {
        private readonly IElevationClient client;
        private readonly IElevationSettings settings;
        private readonly IElevationPrompts prompts;
        private readonly ILauncher? launcher;
        private readonly LaunchRequest? pendingLaunch;

        [ObservableProperty]
        [NotifyCanExecuteChangedFor(nameof(GrantCommand))]
        [NotifyCanExecuteChangedFor(nameof(RemoveCommand))]
        private bool isBusy;

        [ObservableProperty]
        [NotifyCanExecuteChangedFor(nameof(GrantCommand))]
        [NotifyCanExecuteChangedFor(nameof(RemoveCommand))]
        private bool isAuthorized;

        [ObservableProperty]
        [NotifyCanExecuteChangedFor(nameof(GrantCommand))]
        [NotifyCanExecuteChangedFor(nameof(RemoveCommand))]
        private bool isAdministrator;

        [ObservableProperty]
        private string statusTitle = UiStrings.CheckingStatus;

        [ObservableProperty]
        private string statusDetail = string.Empty;

        [ObservableProperty]
        private string? errorMessage;

        [ObservableProperty]
        private bool hasError;

        public ElevationViewModel(
            IElevationClient client,
            IElevationSettings settings,
            IElevationPrompts prompts,
            ILauncher? launcher = null,
            LaunchRequest? pendingLaunch = null)
        {
            this.client = client ?? throw new ArgumentNullException(nameof(client));
            this.settings = settings ?? throw new ArgumentNullException(nameof(settings));
            this.prompts = prompts ?? throw new ArgumentNullException(nameof(prompts));
            this.launcher = launcher;
            this.pendingLaunch = pendingLaunch;
        }

        public event EventHandler? AdministratorGranted;

        public event EventHandler? AdministratorRemoved;

        public event EventHandler? TargetLaunched;

        public bool HasPendingLaunch => this.pendingLaunch != null;

        public bool HasTarget => this.pendingLaunch != null;

        public string TargetNotice => this.pendingLaunch == null
            ? string.Empty
            : UiStrings.TargetLabel + LaunchCommandBuilder.Describe(this.pendingLaunch);

        public string GrantButtonText => this.pendingLaunch == null ? UiStrings.GrantButton : UiStrings.LaunchButton;

        public bool ShouldAutoStart => this.pendingLaunch != null
            && (this.settings.RequireAuthenticationForPrivileges || this.settings.PromptForReason != ReasonPrompt.None);

        public bool CanGrant => this.IsAuthorized && !this.IsBusy && (!this.IsAdministrator || this.pendingLaunch != null);

        public bool CanRemove => this.IsAdministrator && !this.IsBusy;

        public async Task InitializeAsync(CancellationToken cancellationToken = default)
        {
            this.IsBusy = true;
            try
            {
                bool authorized = await this.client.UserIsAuthorizedLocallyAsync(cancellationToken);
                bool inList = await this.client.UserIsInListAsync(cancellationToken);
                this.IsAuthorized = authorized;
                this.IsAdministrator = inList;
                this.UpdateDisplayText();
            }
            catch (Exception exception) when (IsServiceUnavailable(exception))
            {
                this.IsAuthorized = false;
                this.IsAdministrator = false;
                this.SetStatus(UiStrings.UnauthorizedTitle, UiStrings.ServiceUnavailable);
            }
            catch (Exception)
            {
                this.IsAuthorized = false;
                this.IsAdministrator = false;
                this.SetStatus(UiStrings.UnauthorizedTitle, UiStrings.GrantFailed);
            }
            finally
            {
                this.IsBusy = false;
            }
        }

        public async Task RefreshAsync(CancellationToken cancellationToken = default)
        {
            if (this.IsBusy)
            {
                return;
            }

            try
            {
                bool wasAdministrator = this.IsAdministrator;
                bool inList = await this.client.UserIsInListAsync(cancellationToken);
                this.IsAdministrator = inList;
                this.UpdateDisplayText();
                if (wasAdministrator && !inList)
                {
                    this.AdministratorRemoved?.Invoke(this, EventArgs.Empty);
                }
            }
            catch (Exception)
            {
            }
        }

        [RelayCommand(CanExecute = nameof(CanGrant))]
        private async Task GrantAsync(CancellationToken cancellationToken)
        {
            this.ClearError();
            this.IsBusy = true;
            try
            {
                (bool proceed, string reason) = await this.PromptForGrantAsync(cancellationToken);
                if (!proceed)
                {
                    return;
                }

                this.SetStatus(UiStrings.Granting, string.Empty);
                this.QueueLaunchTargetAudit();
                ElevationStatus status = await this.client.AddUserToAdministratorsGroupAsync(reason, cancellationToken);
                await this.CompleteGrantAsync(status, cancellationToken);
            }
            catch (Exception exception) when (IsServiceUnavailable(exception))
            {
                this.ShowError(UiStrings.ServiceUnavailable);
            }
            catch (Exception)
            {
                this.ShowError(UiStrings.GrantFailed);
            }
            finally
            {
                this.IsBusy = false;
            }
        }

        private async Task<(bool Proceed, string Reason)> PromptForGrantAsync(CancellationToken cancellationToken)
        {
            if (this.settings.RequireAuthenticationForPrivileges)
            {
                bool authenticated = await this.prompts.AuthenticateAsync(cancellationToken);
                if (!authenticated)
                {
                    this.ShowError(UiStrings.AuthenticationCancelled);
                    return (false, string.Empty);
                }
            }

            string? reason = await this.PromptForReasonIfNeededAsync(cancellationToken);
            if (reason == null && this.settings.PromptForReason == ReasonPrompt.Required)
            {
                this.ShowError(UiStrings.ReasonRequired);
                return (false, string.Empty);
            }

            return (true, reason ?? string.Empty);
        }

        private void QueueLaunchTargetAudit()
        {
            if (this.pendingLaunch == null)
            {
                return;
            }

            // Audit is advisory and deliberately concurrent with grant/launch: a slow or
            // unavailable audit service must not delay or fail elevation.
            _ = this.AuditLaunchTargetBestEffortAsync(this.pendingLaunch.TargetPath, CancellationToken.None);
        }

        private async Task AuditLaunchTargetBestEffortAsync(string targetPath, CancellationToken cancellationToken)
        {
            try
            {
                await this.client.AuditLaunchTargetAsync(targetPath, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                System.Diagnostics.Debug.WriteLine("Launch target audit failed: " + exception.GetType().Name);
            }
        }

        private async Task CompleteGrantAsync(ElevationStatus status, CancellationToken cancellationToken)
        {
            if (status == ElevationStatus.ReasonRequired)
            {
                this.ShowError(UiStrings.ReasonRequired);
                return;
            }

            if (status == ElevationStatus.Denied)
            {
                this.ShowError(UiStrings.ElevationDenied);
                return;
            }

            if (status == ElevationStatus.AlreadyAdmin)
            {
                await this.HandleAlreadyAdminAsync(cancellationToken);
                return;
            }

            if (status != ElevationStatus.Granted)
            {
                this.ShowError(UiStrings.GrantFailed);
                return;
            }

            bool inList = await this.client.UserIsInListAsync(cancellationToken);
            this.IsAdministrator = inList;
            this.UpdateDisplayText();
            if (!inList)
            {
                this.ShowError(UiStrings.GrantFailed);
                return;
            }

            await this.LaunchOrNotifyGrantedAsync(cancellationToken);
        }

        private async Task HandleAlreadyAdminAsync(CancellationToken cancellationToken)
        {
            if (this.pendingLaunch == null)
            {
                this.ShowError(UiStrings.AlreadyAdmin);
                return;
            }

            if (await this.TryLaunchAsync(cancellationToken))
            {
                this.TargetLaunched?.Invoke(this, EventArgs.Empty);
            }
        }

        private async Task LaunchOrNotifyGrantedAsync(CancellationToken cancellationToken)
        {
            if (this.pendingLaunch != null)
            {
                if (await this.TryLaunchAsync(cancellationToken))
                {
                    this.TargetLaunched?.Invoke(this, EventArgs.Empty);
                }

                return;
            }

            this.AdministratorGranted?.Invoke(this, EventArgs.Empty);
        }

        [RelayCommand(CanExecute = nameof(CanRemove))]
        private async Task RemoveAsync(CancellationToken cancellationToken)
        {
            this.ClearError();
            this.IsBusy = true;
            try
            {
                this.SetStatus(UiStrings.Removing, string.Empty);
                bool removed = await this.client.RemoveUserFromAdministratorsGroupAsync(RemovalReason.UserRequest, cancellationToken);
                if (!removed)
                {
                    this.ShowError(UiStrings.RemoveFailed);
                    return;
                }

                this.IsAdministrator = false;
                this.UpdateDisplayText();
                this.AdministratorRemoved?.Invoke(this, EventArgs.Empty);
            }
            catch (Exception exception) when (IsServiceUnavailable(exception))
            {
                this.ShowError(UiStrings.ServiceUnavailable);
            }
            catch (Exception)
            {
                this.ShowError(UiStrings.RemoveFailed);
            }
            finally
            {
                this.IsBusy = false;
            }
        }

        private async Task<bool> TryLaunchAsync(CancellationToken cancellationToken)
        {
            if (this.pendingLaunch == null || this.launcher == null)
            {
                this.ShowError(UiStrings.LaunchFailed);
                return false;
            }

            LaunchResult result = await this.launcher.LaunchAsync(this.pendingLaunch, cancellationToken);
            if (result == LaunchResult.Launched)
            {
                return true;
            }

            this.ShowError(result == LaunchResult.Cancelled ? UiStrings.LaunchCancelled : UiStrings.LaunchFailed);
            return false;
        }

        private async Task<string?> PromptForReasonIfNeededAsync(CancellationToken cancellationToken)
        {
            if (this.settings.PromptForReason == ReasonPrompt.None)
            {
                return string.Empty;
            }

            string[] canned = this.settings.CannedReasons ?? Array.Empty<string>();
            IReadOnlyList<string> options = canned;
            if (this.settings.AllowFreeTextReason && !options.Contains(UiStrings.OtherReason, StringComparer.OrdinalIgnoreCase))
            {
                options = options.Concat(new[] { UiStrings.OtherReason }).ToArray();
            }

            if (options.Count == 0 && !this.settings.AllowFreeTextReason)
            {
                return this.settings.PromptForReason == ReasonPrompt.Required ? null : string.Empty;
            }

            return await this.prompts.RequestReasonAsync(
                this.settings.PromptForReason,
                this.settings.AllowFreeTextReason,
                options,
                UiStrings.OtherReason,
                this.settings.MaximumReasonLength,
                cancellationToken);
        }

        private void UpdateDisplayText()
        {
            if (this.IsAdministrator)
            {
                this.SetStatus(UiStrings.AdministratorTitle, UiStrings.AdministratorDetail);
            }
            else if (this.IsAuthorized)
            {
                this.SetStatus(UiStrings.StandardUserTitle, UiStrings.StandardUserDetail);
            }
            else
            {
                this.SetStatus(UiStrings.UnauthorizedTitle, UiStrings.UnauthorizedDetail);
            }
        }

        private void SetStatus(string title, string detail)
        {
            this.StatusTitle = title;
            this.StatusDetail = detail;
        }

        private void ShowError(string message)
        {
            this.ErrorMessage = message;
            this.HasError = true;
            this.UpdateDisplayText();
        }

        private void ClearError()
        {
            this.ErrorMessage = null;
            this.HasError = false;
        }

        private static bool IsServiceUnavailable(Exception exception)
        {
            return exception is TimeoutException
                || exception is System.IO.IOException
                || exception is UnauthorizedAccessException;
        }
    }
}
