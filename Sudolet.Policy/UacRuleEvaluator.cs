namespace Sudolet.Policy
{
    using System;
    using System.Collections.Generic;
    using System.Text.RegularExpressions;

    public static class UacRuleEvaluator
    {
        public const int MaximumRules = 500;

        public static UacRuleEvaluation Evaluate(UacRuleSet ruleSet, UacRequestFacts facts)
        {
            if (ruleSet == null)
            {
                throw new ArgumentNullException(nameof(ruleSet));
            }

            if (facts == null)
            {
                throw new ArgumentNullException(nameof(facts));
            }

            UacRuleEvaluation evaluation = new UacRuleEvaluation
            {
                Decision = ruleSet.DefaultDecision,
                Mode = ruleSet.Mode == UacControlMode.Off ? "off" : "audit",
                Enforced = false,
            };

            if (ruleSet.Mode == UacControlMode.Off || ruleSet.Rules == null)
            {
                return evaluation;
            }

            UacRuleDefinition? allowMatch = null;
            UacRuleDefinition? denyMatch = null;
            int count = Math.Min(ruleSet.Rules.Count, MaximumRules);
            for (int index = 0; index < count; index++)
            {
                UacRuleDefinition? rule = ruleSet.Rules[index];
                if (rule == null || !rule.Enabled || rule.Action == UacRuleAction.Prompt)
                {
                    continue;
                }

                if (!IsRuleValid(rule))
                {
                    continue;
                }

                if (!Matches(rule.Match, facts))
                {
                    continue;
                }

                if (rule.Action == UacRuleAction.Deny)
                {
                    denyMatch = rule;
                    break;
                }

                if (allowMatch == null)
                {
                    allowMatch = rule;
                }
            }

            UacRuleDefinition? matched = denyMatch ?? allowMatch;
            if (matched != null)
            {
                evaluation.Decision = matched.Action;
                evaluation.MatchedRuleId = matched.Id;
                evaluation.MatchedRuleName = string.IsNullOrWhiteSpace(matched.Name) ? matched.Id : matched.Name;
                evaluation.MatchedAction = matched.Action;
            }

            return evaluation;
        }

        public static bool IsRuleValid(UacRuleDefinition rule)
        {
            if (rule == null || string.IsNullOrWhiteSpace(rule.Id) || rule.Id.Length > 100)
            {
                return false;
            }

            UacRuleMatch? match = rule.Match;
            if (match == null)
            {
                return false;
            }

            bool hasCriterion = false;
            if (!string.IsNullOrWhiteSpace(match.Path))
            {
                if (match.Path.Length > 512)
                {
                    return false;
                }

                hasCriterion = true;
            }

            if (!string.IsNullOrWhiteSpace(match.Sha256))
            {
                if (!IsHexHash(match.Sha256))
                {
                    return false;
                }

                hasCriterion = true;
            }

            if (!string.IsNullOrWhiteSpace(match.Publisher))
            {
                if (match.Publisher.Length > 256)
                {
                    return false;
                }

                hasCriterion = true;
            }

            if (!string.IsNullOrWhiteSpace(match.SignerThumbprint))
            {
                if (!IsHexThumbprint(match.SignerThumbprint))
                {
                    return false;
                }

                hasCriterion = true;
            }

            return hasCriterion;
        }

        public static bool Matches(UacRuleMatch match, UacRequestFacts facts)
        {
            if (match == null || facts == null)
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(match.Path))
            {
                string target = NormalizePath(facts.TargetPath);
                if (target.Length == 0 || !WildcardMatch(NormalizePath(match.Path), target))
                {
                    return false;
                }
            }

            if (!string.IsNullOrWhiteSpace(match.Sha256))
            {
                if (string.IsNullOrWhiteSpace(facts.Sha256) || !NormalizeHash(match.Sha256).Equals(NormalizeHash(facts.Sha256), StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            if (!string.IsNullOrWhiteSpace(match.Publisher))
            {
                if (string.IsNullOrWhiteSpace(facts.Publisher) || !WildcardMatch(match.Publisher.Trim(), facts.Publisher.Trim()))
                {
                    return false;
                }
            }

            if (!string.IsNullOrWhiteSpace(match.SignerThumbprint))
            {
                if (string.IsNullOrWhiteSpace(facts.SignerThumbprint) || !NormalizeThumbprint(match.SignerThumbprint).Equals(NormalizeThumbprint(facts.SignerThumbprint), StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            return true;
        }

        public static bool WildcardMatch(string pattern, string value)
        {
            if (pattern == null)
            {
                throw new ArgumentNullException(nameof(pattern));
            }

            if (value == null)
            {
                throw new ArgumentNullException(nameof(value));
            }

            string regex = "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
            return Regex.IsMatch(value, regex, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
        }

        public static string NormalizePath(string? path)
        {
            return (path ?? string.Empty).Trim().Replace('/', '\\');
        }

        public static string NormalizeHash(string? value)
        {
            return (value ?? string.Empty).Trim();
        }

        public static string NormalizeThumbprint(string? value)
        {
            return (value ?? string.Empty).Replace(" ", string.Empty).Replace(":", string.Empty).Trim().ToUpperInvariant();
        }

        private static bool IsHexHash(string value)
        {
            string normalized = NormalizeHash(value);
            if (normalized.Length != 64)
            {
                return false;
            }

            return IsHex(normalized);
        }

        private static bool IsHexThumbprint(string value)
        {
            string normalized = NormalizeThumbprint(value);
            if (normalized.Length < 40 || normalized.Length > 128 || (normalized.Length % 2) != 0)
            {
                return false;
            }

            return IsHex(normalized);
        }

        private static bool IsHex(string value)
        {
            foreach (char character in value)
            {
                bool hex = (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') || (character >= 'A' && character <= 'F');
                if (!hex)
                {
                    return false;
                }
            }

            return true;
        }
    }
}
