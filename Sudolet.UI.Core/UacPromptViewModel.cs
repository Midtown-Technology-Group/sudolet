namespace Sudolet.UI.Core
{
    using System;
    using System.IO;
    using System.Windows.Input;
    using CommunityToolkit.Mvvm.ComponentModel;
    using CommunityToolkit.Mvvm.Input;
    using Sudolet.Policy;

    public enum UacPromptOutcome
    {
        None,
        Requested,
        Cancelled,
    }

    public sealed partial class UacPromptViewModel : ObservableObject
    {
        private readonly UacRequestFacts facts;
        private readonly UacRuleEvaluation evaluation;

        [ObservableProperty]
        [NotifyCanExecuteChangedFor(nameof(RequestCommand))]
        private string reasonText = string.Empty;

        [ObservableProperty]
        private string? resultMessage;

        public UacPromptViewModel(UacRequestFacts facts, UacRuleEvaluation evaluation)
        {
            this.facts = facts ?? throw new ArgumentNullException(nameof(facts));
            this.evaluation = evaluation ?? throw new ArgumentNullException(nameof(evaluation));
        }

        public event EventHandler? Requested;

        public event EventHandler? Cancelled;

        public UacPromptOutcome Outcome { get; private set; } = UacPromptOutcome.None;

        public string AppName => string.IsNullOrWhiteSpace(this.facts.TargetPath)
            ? "Unknown application"
            : Path.GetFileName(this.facts.TargetPath);

        public string TargetPath => this.facts.TargetPath;

        public string CommandLine => this.facts.CommandLine;

        public string PublisherText => string.IsNullOrWhiteSpace(this.facts.Publisher)
            ? UiStrings.UacPublisherUnknown
            : UiStrings.UacPublisherPrefix + this.facts.Publisher;

        public string HashText => string.IsNullOrWhiteSpace(this.facts.Sha256)
            ? UiStrings.UacHashUnavailable
            : UiStrings.UacHashPrefix + this.facts.Sha256!.Substring(0, Math.Min(16, this.facts.Sha256!.Length)) + "…";

        public string UserText => UiStrings.UacUserPrefix + (string.IsNullOrWhiteSpace(this.facts.UserName) ? "Current user" : this.facts.UserName);

        public string AuditBanner => UiStrings.UacAuditBanner;

        public string DecisionKey => this.evaluation.Decision switch
        {
            UacRuleAction.Allow => "allow",
            UacRuleAction.Deny => "deny",
            _ => "prompt",
        };

        public string DecisionTitle => this.evaluation.Decision switch
        {
            UacRuleAction.Allow => UiStrings.UacAllowTitle,
            UacRuleAction.Deny => UiStrings.UacDenyTitle,
            _ => UiStrings.UacPromptTitleDecision,
        };

        public string DecisionDetail => this.evaluation.MatchedRuleId == null
            ? (this.evaluation.Decision == UacRuleAction.Prompt ? UiStrings.UacDefaultDecision : UiStrings.UacPromptTitleDecision)
            : (string.IsNullOrWhiteSpace(this.evaluation.MatchedRuleName)
                ? this.evaluation.MatchedRuleId
                : this.evaluation.MatchedRuleName + " (" + this.evaluation.MatchedRuleId + ")");

        public bool CanRequest => !string.IsNullOrWhiteSpace(this.ReasonText);

        [RelayCommand(CanExecute = nameof(CanRequest))]
        private void Request()
        {
            if (string.IsNullOrWhiteSpace(this.ReasonText))
            {
                this.ResultMessage = UiStrings.UacReasonRequired;
                return;
            }

            this.Outcome = UacPromptOutcome.Requested;
            this.ResultMessage = UiStrings.UacSubmitted;
            this.Requested?.Invoke(this, EventArgs.Empty);
        }

        [RelayCommand]
        private void Cancel()
        {
            this.Outcome = UacPromptOutcome.Cancelled;
            this.Cancelled?.Invoke(this, EventArgs.Empty);
        }
    }
}
