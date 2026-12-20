namespace Sudolet.UI.Core.Tests
{
    using System;
    using Sudolet.Policy;
    using Sudolet.UI.Core;
    using Xunit;

    public sealed class UacPromptViewModelTests
    {
        [Fact]
        public void Allow_rule_badge_and_details_are_rendered()
        {
            UacRuleEvaluation evaluation = new UacRuleEvaluation
            {
                Decision = UacRuleAction.Allow,
                MatchedRuleId = "allow-contoso",
                MatchedRuleName = "Allow Contoso installers",
                Mode = "audit",
                Enforced = false,
            };
            UacPromptViewModel vm = Create(evaluation);

            Assert.Equal("allow", vm.DecisionKey);
            Assert.Equal(UiStrings.UacAllowTitle, vm.DecisionTitle);
            Assert.Equal("Allow Contoso installers (allow-contoso)", vm.DecisionDetail);
            Assert.Contains(UiStrings.UacAuditBanner, vm.AuditBanner);
            Assert.Equal("Publisher: Contoso Software Ltd", vm.PublisherText);
            Assert.StartsWith(UiStrings.UacHashPrefix, vm.HashText);
        }

        [Fact]
        public void Deny_and_prompt_decisions_have_distinct_badges()
        {
            Assert.Equal("deny", Create(new UacRuleEvaluation { Decision = UacRuleAction.Deny, MatchedRuleId = "deny-temp" }).DecisionKey);
            UacPromptViewModel prompt = Create(new UacRuleEvaluation { Decision = UacRuleAction.Prompt });
            Assert.Equal("prompt", prompt.DecisionKey);
            Assert.Equal(UiStrings.UacDefaultDecision, prompt.DecisionDetail);
        }

        [Fact]
        public void Request_requires_reason_and_raises_event_when_provided()
        {
            UacPromptViewModel vm = Create(new UacRuleEvaluation { Decision = UacRuleAction.Allow, MatchedRuleId = "allow-contoso" });
            int requested = 0;
            vm.Requested += (sender, args) => requested++;

            Assert.False(vm.RequestCommand.CanExecute(null));
            vm.ReasonText = "Install approved business app";
            Assert.True(vm.RequestCommand.CanExecute(null));
            vm.RequestCommand.Execute(null);

            Assert.Equal(1, requested);
            Assert.Equal(UacPromptOutcome.Requested, vm.Outcome);
            Assert.Equal(UiStrings.UacSubmitted, vm.ResultMessage);
        }

        [Fact]
        public void Cancel_sets_outcome_and_raises_event()
        {
            UacPromptViewModel vm = Create(new UacRuleEvaluation { Decision = UacRuleAction.Prompt });
            int cancelled = 0;
            vm.Cancelled += (sender, args) => cancelled++;

            vm.CancelCommand.Execute(null);

            Assert.Equal(1, cancelled);
            Assert.Equal(UacPromptOutcome.Cancelled, vm.Outcome);
        }

        [Fact]
        public void Display_sanitizes_format_control_and_reports_unknown_user()
        {
            UacRequestFacts facts = new UacRequestFacts
            {
                TargetPath = "C:\\Tools\\evil\u202Efdp.exe",
                CommandLine = "cmd\r\nline",
                Publisher = "Pub\u202Elish",
                UserName = null,
                Sha256 = null,
            };
            UacPromptViewModel vm = new UacPromptViewModel(facts, new UacRuleEvaluation { Decision = UacRuleAction.Allow });

            Assert.DoesNotContain("\u202E", vm.TargetPath, StringComparison.Ordinal);
            Assert.DoesNotContain("\u202E", vm.AppName, StringComparison.Ordinal);
            Assert.DoesNotContain("\r", vm.CommandLine, StringComparison.Ordinal);
            Assert.Equal(UiStrings.UacUserUnknown, vm.UserText);
            Assert.Equal("Default decision: allow", vm.DecisionDetail);
        }

        private static UacPromptViewModel Create(UacRuleEvaluation evaluation)
        {
            UacRequestFacts facts = new UacRequestFacts
            {
                TargetPath = @"C:\Program Files\Contoso\Setup.exe",
                CommandLine = "\"C:\\Program Files\\Contoso\\Setup.exe\" --install /quiet",
                Publisher = "Contoso Software Ltd",
                Sha256 = new string('a', 64),
                UserName = "ACME\\jdoe",
                SessionId = 2,
            };
            return new UacPromptViewModel(facts, evaluation);
        }
    }
}
