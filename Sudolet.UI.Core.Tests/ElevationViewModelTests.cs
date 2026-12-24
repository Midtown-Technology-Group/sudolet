namespace Sudolet.UI.Core.Tests
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using Sudolet;
    using Sudolet.Targeting;
    using Sudolet.UI.Core;
    using Xunit;

    public sealed class ElevationViewModelTests
    {
        private static readonly string[] QuietArguments = new[] { "/quiet" };
        private static readonly string[] SecretArguments = new[] { "/quiet", "secret-argument" };
        private static readonly string[] ScriptArguments = new[] { "arg 1" };
        private static readonly string[] CannedReasonOptions = new[] { "Install software" };
        private static readonly string[] ExpectedTarget = new[] { @"C:\Tools\setup.exe" };
        private static readonly string[] AuditThenAdd = new[] { "audit", "add" };
        private static readonly string[] AddOnly = new[] { "add" };

        [Fact]
        public async Task Initialize_authorized_standard_user_shows_grant_state()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false };
            ElevationViewModel vm = Create(client, new FakeSettings());

            await vm.InitializeAsync();

            Assert.True(vm.IsAuthorized);
            Assert.False(vm.IsAdministrator);
            Assert.True(vm.CanGrant);
            Assert.False(vm.CanRemove);
            Assert.Equal(UiStrings.StandardUserTitle, vm.StatusTitle);
            Assert.True(vm.GrantCommand.CanExecute(null));
        }

        [Fact]
        public async Task Initialize_unauthorized_user_disables_grant()
        {
            FakeClient client = new FakeClient { Authorized = false, InList = false };
            ElevationViewModel vm = Create(client, new FakeSettings());

            await vm.InitializeAsync();

            Assert.False(vm.IsAuthorized);
            Assert.False(vm.CanGrant);
            Assert.Equal(UiStrings.UnauthorizedTitle, vm.StatusTitle);
        }

        [Fact]
        public async Task Initialize_existing_member_shows_administrator_state()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = true };
            ElevationViewModel vm = Create(client, new FakeSettings());

            await vm.InitializeAsync();

            Assert.True(vm.IsAdministrator);
            Assert.True(vm.CanRemove);
            Assert.False(vm.CanGrant);
            Assert.Equal(UiStrings.AdministratorTitle, vm.StatusTitle);
        }

        [Fact]
        public async Task Grant_requires_reason_when_configured_and_calls_add()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false };
            FakePrompts prompts = new FakePrompts { ReasonResult = "Install printer driver" };
            FakeSettings settings = new FakeSettings { PromptForReason = ReasonPrompt.Required, AllowFreeTextReason = true };
            ElevationViewModel vm = Create(client, settings, prompts);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal("Install printer driver", prompts.LastReason);
            Assert.Equal("Install printer driver", client.LastAddReason);
            Assert.True(client.AddCalled);
            Assert.True(vm.IsAdministrator);
            Assert.True(client.InList);
        }

        [Fact]
        public async Task Grant_cancelled_reason_does_not_add()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false };
            FakePrompts prompts = new FakePrompts { ReasonResult = null };
            FakeSettings settings = new FakeSettings { PromptForReason = ReasonPrompt.Required };
            ElevationViewModel vm = Create(client, settings, prompts);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.False(client.AddCalled);
            Assert.False(vm.IsAdministrator);
            Assert.True(vm.HasError);
        }

        [Fact]
        public async Task Grant_cancelled_authentication_does_not_add()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false };
            FakePrompts prompts = new FakePrompts { Authenticated = false };
            FakeSettings settings = new FakeSettings { RequireAuthenticationForPrivileges = true };
            ElevationViewModel vm = Create(client, settings, prompts);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.False(client.AddCalled);
            Assert.Equal(UiStrings.AuthenticationCancelled, vm.ErrorMessage);
        }

        [Fact]
        public async Task Grant_service_unavailable_shows_friendly_error()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false, ThrowOnAdd = new IOException("pipe unavailable") };
            ElevationViewModel vm = Create(client, new FakeSettings());
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.True(vm.HasError);
            Assert.Contains(UiStrings.ServiceUnavailable, vm.ErrorMessage);
            Assert.False(vm.IsAdministrator);
        }

        [Fact]
        public async Task Remove_requests_removal_and_updates_state()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = true };
            ElevationViewModel vm = Create(client, new FakeSettings());
            await vm.InitializeAsync();

            await vm.RemoveCommand.ExecuteAsync(null);

            Assert.Equal(RemovalReason.UserRequest, client.LastRemovalReason);
            Assert.False(vm.IsAdministrator);
            Assert.False(client.InList);
        }

        [Fact]
        public async Task Reason_prompt_offers_other_when_free_text_allowed()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false };
            FakePrompts prompts = new FakePrompts { ReasonResult = "Other: custom" };
            FakeSettings settings = new FakeSettings
            {
                PromptForReason = ReasonPrompt.Optional,
                AllowFreeTextReason = true,
                CannedReasons = CannedReasonOptions,
            };
            ElevationViewModel vm = Create(client, settings, prompts);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Contains(UiStrings.OtherReason, prompts.LastOptions);
            Assert.True(client.AddCalled);
        }

        [Fact]
        public async Task Refresh_notifies_when_admin_rights_are_removed_externally()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = true };
            ElevationViewModel vm = Create(client, new FakeSettings());
            await vm.InitializeAsync();
            int removedEvents = 0;
            vm.AdministratorRemoved += (sender, args) => removedEvents++;

            client.InList = false;
            await vm.RefreshAsync();

            Assert.False(vm.IsAdministrator);
            Assert.Equal(1, removedEvents);
            Assert.Equal(UiStrings.StandardUserTitle, vm.StatusTitle);
        }

        [Fact]
        public async Task Refresh_does_not_repeat_removed_notification_when_not_admin()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = true };
            ElevationViewModel vm = Create(client, new FakeSettings());
            await vm.InitializeAsync();
            int removedEvents = 0;
            vm.AdministratorRemoved += (sender, args) => removedEvents++;

            await vm.RefreshAsync();

            Assert.True(vm.IsAdministrator);
            Assert.Equal(0, removedEvents);
        }

        [Fact]
        public async Task Grant_denied_shows_policy_message_without_hiding()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false, AddStatus = ElevationStatus.Denied };
            ElevationViewModel vm = Create(client, new FakeSettings());
            await vm.InitializeAsync();
            bool granted = false;
            vm.AdministratorGranted += (sender, args) => granted = true;

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.False(granted);
            Assert.False(vm.IsAdministrator);
            Assert.True(vm.HasError);
            Assert.Equal(UiStrings.ElevationDenied, vm.ErrorMessage);
        }

        [Fact]
        public async Task Grant_already_admin_does_not_claim_tracked_rights()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false, AddStatus = ElevationStatus.AlreadyAdmin };
            ElevationViewModel vm = Create(client, new FakeSettings());
            await vm.InitializeAsync();
            bool granted = false;
            vm.AdministratorGranted += (sender, args) => granted = true;

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.False(granted);
            Assert.False(vm.IsAdministrator);
            Assert.Equal(UiStrings.AlreadyAdmin, vm.ErrorMessage);
        }

        [Fact]
        public async Task Remove_failed_keeps_administrator_state()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = true, RemoveResult = false };
            ElevationViewModel vm = Create(client, new FakeSettings());
            await vm.InitializeAsync();

            await vm.RemoveCommand.ExecuteAsync(null);

            Assert.True(vm.IsAdministrator);
            Assert.True(vm.HasError);
            Assert.Equal(UiStrings.RemoveFailed, vm.ErrorMessage);
        }

        [Fact]
        public async Task Grant_reason_rejected_by_service_shows_required_message()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false, AddStatus = ElevationStatus.ReasonRequired };
            ElevationViewModel vm = Create(client, new FakeSettings { PromptForReason = ReasonPrompt.None });
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.False(vm.IsAdministrator);
            Assert.Equal(UiStrings.ReasonRequired, vm.ErrorMessage);
        }

        [Fact]
        public async Task Grant_with_pending_launch_launches_after_grant()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false };
            FakeLauncher launcher = new FakeLauncher();
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", QuietArguments);
            ElevationViewModel vm = Create(client, new FakeSettings(), null, launcher, pending);
            await vm.InitializeAsync();
            int launched = 0;
            vm.TargetLaunched += (sender, args) => launched++;

            Assert.Equal(UiStrings.LaunchButton, vm.GrantButtonText);
            Assert.True(vm.HasTarget);
            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal(1, launcher.Calls);
            Assert.Equal(1, launched);
            Assert.True(vm.IsAdministrator);
        }

        [Fact]
        public async Task Already_admin_launch_runs_without_claiming_tracked_rights()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false, AddStatus = ElevationStatus.AlreadyAdmin };
            FakeLauncher launcher = new FakeLauncher();
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", Array.Empty<string>());
            ElevationViewModel vm = Create(client, new FakeSettings(), null, launcher, pending);
            await vm.InitializeAsync();
            int launched = 0;
            vm.TargetLaunched += (sender, args) => launched++;

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal(1, launcher.Calls);
            Assert.Equal(1, launched);
            Assert.False(vm.IsAdministrator);
        }

        [Theory]
        [InlineData(ElevationStatus.Denied)]
        [InlineData(ElevationStatus.Failed)]
        [InlineData(ElevationStatus.ReasonRequired)]
        public async Task Failed_or_denied_grant_never_launches_target(ElevationStatus status)
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false, AddStatus = status };
            FakeLauncher launcher = new FakeLauncher();
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", Array.Empty<string>());
            ElevationViewModel vm = Create(client, new FakeSettings(), null, launcher, pending);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal(0, launcher.Calls);
        }

        [Fact]
        public async Task Cancelled_launch_keeps_grant_and_shows_message()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false };
            FakeLauncher launcher = new FakeLauncher { Result = LaunchResult.Cancelled };
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", Array.Empty<string>());
            ElevationViewModel vm = Create(client, new FakeSettings(), null, launcher, pending);
            await vm.InitializeAsync();
            int launched = 0;
            vm.TargetLaunched += (sender, args) => launched++;

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal(1, launcher.Calls);
            Assert.Equal(0, launched);
            Assert.True(vm.IsAdministrator);
            Assert.Equal(UiStrings.LaunchCancelled, vm.ErrorMessage);
        }

        [Fact]
        public async Task Failed_launch_shows_error()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false };
            FakeLauncher launcher = new FakeLauncher { Result = LaunchResult.Failed };
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", Array.Empty<string>());
            ElevationViewModel vm = Create(client, new FakeSettings(), null, launcher, pending);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal(UiStrings.LaunchFailed, vm.ErrorMessage);
        }

        [Fact]
        public void Target_notice_shows_resolved_command()
        {
            FakeClient client = new FakeClient();
            LaunchRequest pending = new LaunchRequest(@"C:\Scripts\run.cmd", ScriptArguments);
            ElevationViewModel vm = Create(client, new FakeSettings(), null, null, pending);

            Assert.Equal(UiStrings.TargetLabel + "cmd.exe /d /s /c \"C:\\Scripts\\run.cmd\" \"arg 1\"", vm.TargetNotice);
            Assert.False(vm.ShouldAutoStart);
        }

        [Fact]
        public void Should_auto_start_when_reason_prompt_is_configured()
        {
            FakeClient client = new FakeClient();
            FakeSettings settings = new FakeSettings { PromptForReason = ReasonPrompt.Required, AllowFreeTextReason = true };
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", Array.Empty<string>());
            ElevationViewModel vm = Create(client, settings, null, null, pending);

            Assert.True(vm.ShouldAutoStart);
        }

        [Fact]
        public async Task Pending_launch_audits_target_before_requesting_administrator_rights()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false };
            FakeLauncher launcher = new FakeLauncher();
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", SecretArguments);
            ElevationViewModel vm = Create(client, new FakeSettings(), null, launcher, pending);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal(ExpectedTarget, client.AuditTargets);
            Assert.Equal(AuditThenAdd, client.Calls);
            Assert.Equal(1, launcher.Calls);
        }

        [Fact]
        public async Task Plain_elevation_does_not_audit_launch_target()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false };
            ElevationViewModel vm = Create(client, new FakeSettings());
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Empty(client.AuditTargets);
            Assert.Equal(AddOnly, client.Calls);
        }

        [Fact]
        public async Task Already_admin_launch_still_audits_target()
        {
            FakeClient client = new FakeClient { Authorized = true, InList = false, AddStatus = ElevationStatus.AlreadyAdmin };
            FakeLauncher launcher = new FakeLauncher();
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", Array.Empty<string>());
            ElevationViewModel vm = Create(client, new FakeSettings(), null, launcher, pending);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal(ExpectedTarget, client.AuditTargets);
            Assert.Equal(AuditThenAdd, client.Calls);
            Assert.Equal(1, launcher.Calls);
        }

        [Fact]
        public async Task Audit_service_failure_is_best_effort_and_still_grants_and_launches()
        {
            FakeClient client = new FakeClient
            {
                Authorized = true,
                InList = false,
                ThrowOnAudit = new IOException("pipe unavailable"),
            };
            FakeLauncher launcher = new FakeLauncher();
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", Array.Empty<string>());
            ElevationViewModel vm = Create(client, new FakeSettings(), null, launcher, pending);
            await vm.InitializeAsync();
            int launched = 0;
            vm.TargetLaunched += (sender, args) => launched++;

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal(AddOnly, client.Calls);
            Assert.Equal(1, launcher.Calls);
            Assert.Equal(1, launched);
            Assert.True(vm.IsAdministrator);
            Assert.False(vm.HasError);
        }

        [Fact]
        public async Task Rate_limited_audit_is_best_effort_and_still_grants()
        {
            FakeClient client = new FakeClient
            {
                Authorized = true,
                InList = false,
                ThrowOnAudit = new InvalidOperationException("rate_limited"),
            };
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", Array.Empty<string>());
            ElevationViewModel vm = Create(client, new FakeSettings(), null, new FakeLauncher(), pending);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal(AddOnly, client.Calls);
            Assert.True(vm.IsAdministrator);
            Assert.False(vm.HasError);
        }

        [Fact]
        public async Task Audit_cancellation_is_best_effort_and_still_grants()
        {
            FakeClient client = new FakeClient
            {
                Authorized = true,
                InList = false,
                ThrowOnAudit = new OperationCanceledException(),
            };
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", Array.Empty<string>());
            ElevationViewModel vm = Create(client, new FakeSettings(), null, new FakeLauncher(), pending);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null);

            Assert.Equal(AddOnly, client.Calls);
            Assert.True(vm.IsAdministrator);
            Assert.False(vm.HasError);
        }

        [Fact]
        public async Task Hanging_audit_does_not_delay_grant_or_launch()
        {
            FakeClient client = new FakeClient
            {
                Authorized = true,
                InList = false,
                AuditGate = new TaskCompletionSource(),
            };
            FakeLauncher launcher = new FakeLauncher();
            LaunchRequest pending = new LaunchRequest(@"C:\Tools\setup.exe", Array.Empty<string>());
            ElevationViewModel vm = Create(client, new FakeSettings(), null, launcher, pending);
            await vm.InitializeAsync();

            await vm.GrantCommand.ExecuteAsync(null).WaitAsync(TimeSpan.FromSeconds(2));

            Assert.Equal(ExpectedTarget, client.AuditTargets);
            Assert.Equal(CancellationToken.None, client.LastAuditToken);
            Assert.Equal(1, launcher.Calls);
            Assert.True(vm.IsAdministrator);
            Assert.False(vm.HasError);
            Assert.False(vm.IsBusy);
        }

        private static ElevationViewModel Create(
            FakeClient client,
            FakeSettings settings,
            FakePrompts? prompts = null,
            ILauncher? launcher = null,
            LaunchRequest? pendingLaunch = null)
        {
            return new ElevationViewModel(client, settings, prompts ?? new FakePrompts(), launcher, pendingLaunch);
        }

        private sealed class FakeClient : IElevationClient
        {
            public bool Authorized { get; set; }

            public bool InList { get; set; }

            public bool AddCalled { get; private set; }

            public Exception? ThrowOnAdd { get; set; }

            public Exception? ThrowOnAudit { get; set; }

            public TaskCompletionSource? AuditGate { get; set; }

            public CancellationToken LastAuditToken { get; private set; }

            public List<string> AuditTargets { get; } = new List<string>();

            public List<string> Calls { get; } = new List<string>();

            public RemovalReason? LastRemovalReason { get; private set; }

            public Task<bool> UserIsAuthorizedLocallyAsync(CancellationToken cancellationToken = default)
            {
                return Task.FromResult(this.Authorized);
            }

            public Task<bool> UserIsInListAsync(CancellationToken cancellationToken = default)
            {
                return Task.FromResult(this.InList);
            }

            public ElevationStatus AddStatus { get; set; } = ElevationStatus.Granted;

            public string? LastAddReason { get; private set; }

            public bool RemoveResult { get; set; } = true;

            public Task<ElevationStatus> AddUserToAdministratorsGroupAsync(string reason, CancellationToken cancellationToken = default)
            {
                if (this.ThrowOnAdd != null)
                {
                    throw this.ThrowOnAdd;
                }

                this.AddCalled = true;
                this.Calls.Add("add");
                this.LastAddReason = reason;
                if (this.AddStatus == ElevationStatus.Granted)
                {
                    this.InList = true;
                }

                return Task.FromResult(this.AddStatus);
            }

            public Task AuditLaunchTargetAsync(string targetPath, CancellationToken cancellationToken = default)
            {
                this.LastAuditToken = cancellationToken;
                if (this.ThrowOnAudit != null)
                {
                    throw this.ThrowOnAudit;
                }

                this.AuditTargets.Add(targetPath);
                this.Calls.Add("audit");
                return this.AuditGate?.Task ?? Task.CompletedTask;
            }

            public Task<bool> RemoveUserFromAdministratorsGroupAsync(RemovalReason reason, CancellationToken cancellationToken = default)
            {
                this.LastRemovalReason = reason;
                if (this.RemoveResult)
                {
                    this.InList = false;
                }

                return Task.FromResult(this.RemoveResult);
            }
        }

        private sealed class FakeLauncher : ILauncher
        {
            public int Calls { get; private set; }

            public LaunchResult Result { get; set; } = LaunchResult.Launched;

            public Task<LaunchResult> LaunchAsync(LaunchRequest request, CancellationToken cancellationToken = default)
            {
                this.Calls++;
                return Task.FromResult(this.Result);
            }
        }

        private sealed class FakeSettings : IElevationSettings
        {
            public ReasonPrompt PromptForReason { get; set; } = ReasonPrompt.None;

            public bool AllowFreeTextReason { get; set; }

            public string[] CannedReasons { get; set; } = Array.Empty<string>();

            public int MaximumReasonLength { get; set; } = 333;

            public bool RequireAuthenticationForPrivileges { get; set; }
        }

        private sealed class FakePrompts : IElevationPrompts
        {
            public bool Authenticated { get; set; } = true;

            public string? ReasonResult { get; set; } = "Test reason";

            public string? LastReason { get; private set; }

            public IReadOnlyList<string> LastOptions { get; private set; } = Array.Empty<string>();

            public Task<bool> AuthenticateAsync(CancellationToken cancellationToken = default)
            {
                return Task.FromResult(this.Authenticated);
            }

            public Task<string?> RequestReasonAsync(
                ReasonPrompt promptForReason,
                bool allowFreeTextReason,
                IReadOnlyList<string> cannedReasons,
                string otherReasonText,
                int maximumReasonLength,
                CancellationToken cancellationToken = default)
            {
                this.LastOptions = cannedReasons;
                this.LastReason = this.ReasonResult;
                return Task.FromResult(this.ReasonResult);
            }
        }
    }
}
