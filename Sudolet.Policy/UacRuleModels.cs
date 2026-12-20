namespace Sudolet.Policy
{
    using System;
    using System.Collections.Generic;

    public enum UacControlMode
    {
        Off,
        Audit,
        Rules,
    }

    public enum UacRuleAction
    {
        Allow,
        Deny,
        Prompt,
    }

    public sealed class UacRuleSet
    {
        public int Version { get; set; } = 1;

        public UacControlMode Mode { get; set; } = UacControlMode.Audit;

        public UacRuleAction DefaultDecision { get; set; } = UacRuleAction.Prompt;

        public List<UacRuleDefinition> Rules { get; set; } = new List<UacRuleDefinition>();
    }

    public sealed class UacRuleDefinition
    {
        public string Id { get; set; } = string.Empty;

        public string? Name { get; set; }

        public UacRuleAction Action { get; set; } = UacRuleAction.Prompt;

        public bool Enabled { get; set; } = true;

        public UacRuleMatch Match { get; set; } = new UacRuleMatch();
    }

    public sealed class UacRuleMatch
    {
        /// <summary>Windows path glob where * and ? are wildcards.</summary>
        public string? Path { get; set; }

        public string? Sha256 { get; set; }

        /// <summary>Publisher common name; * and ? wildcards are supported.</summary>
        public string? Publisher { get; set; }

        public string? SignerThumbprint { get; set; }
    }

    public sealed class UacRequestFacts
    {
        public string TargetPath { get; set; } = string.Empty;

        public string CommandLine { get; set; } = string.Empty;

        public string? Sha256 { get; set; }

        public string? Publisher { get; set; }

        public string? SignerThumbprint { get; set; }

        public string? UserName { get; set; }

        public string? UserSid { get; set; }

        public int? SessionId { get; set; }

        public DateTimeOffset ObservedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    }

    public sealed class UacRuleEvaluation
    {
        public UacRuleAction Decision { get; set; } = UacRuleAction.Prompt;

        public string? MatchedRuleId { get; set; }

        public string? MatchedRuleName { get; set; }

        public UacRuleAction? MatchedAction { get; set; }

        public string Mode { get; set; } = "audit";

        public bool Enforced { get; set; }
    }
}
