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

    public sealed partial class ElevationViewModel : ObservableObject
    {
        private readonly IElevationClient client;
        private readonly IElevationSettings settings;
        private readonly IElevationPrompts prompts;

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

        public ElevationViewModel(IElevationClient client, IElevationSettings settings, IElevationPrompts prompts)
        {
            this.client = client ?? throw new ArgumentNullException(nameof(client));
            this.settings = settings ?? throw new ArgumentNullException(nameof(settings));
            this.prompts = prompts ?? throw new ArgumentNullException(nameof(prompts));
        }

        public event EventHandler? AdministratorGranted;

        public event EventHandler? AdministratorRemoved;

        public bool CanGrant => this.IsAuthorized && !this.IsAdministrator && !this.IsBusy;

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
                if (this.settings.RequireAuthenticationForPrivileges)
                {
                    bool authenticated = await this.prompts.AuthenticateAsync(cancellationToken);
                    if (!authenticated)
                    {
                        this.ShowError(UiStrings.AuthenticationCancelled);
                        return;
                    }
                }

                string? reason = await this.PromptForReasonIfNeededAsync(cancellationToken);
                if (reason == null && this.settings.PromptForReason == ReasonPrompt.Required)
                {
                    this.ShowError(UiStrings.ReasonRequired);
                    return;
                }

                this.SetStatus(UiStrings.Granting, string.Empty);
                ElevationStatus status = await this.client.AddUserToAdministratorsGroupAsync(reason ?? string.Empty, cancellationToken);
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
                    this.ShowError(UiStrings.AlreadyAdmin);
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
                if (inList)
                {
                    this.AdministratorGranted?.Invoke(this, EventArgs.Empty);
                }
                else
                {
                    this.ShowError(UiStrings.GrantFailed);
                }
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
