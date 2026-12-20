namespace Sudolet.Policy.Tests
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Text.Json;
    using Sudolet.Policy;
    using Xunit;

    public sealed class UacRuleEvaluatorTests
    {
        private static readonly string SetupHash = new string('a', 64);

        [Fact]
        public void Default_audit_rule_set_prompts_without_enforcement()
        {
            UacRuleSet rules = UacRuleStore.CreateDefaultRuleSet();
            UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(rules, Facts(@"C:\Tools\setup.exe"));

            Assert.Equal(UacRuleAction.Prompt, evaluation.Decision);
            Assert.Equal("audit", evaluation.Mode);
            Assert.False(evaluation.Enforced);
            Assert.Null(evaluation.MatchedRuleId);
        }

        [Fact]
        public void Deny_beats_allow_even_when_allow_appears_first()
        {
            UacRuleSet rules = RuleSet(
                Allow("allow-tools", @"C:\Tools\*.exe"),
                Deny("deny-temp-tool", @"C:\Tools\bad.exe"));

            UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(rules, Facts(@"c:/tools/BAD.exe"));

            Assert.Equal(UacRuleAction.Deny, evaluation.Decision);
            Assert.Equal("deny-temp-tool", evaluation.MatchedRuleId);
            Assert.Equal("Block temp tool", evaluation.MatchedRuleName);
            Assert.False(evaluation.Enforced);
        }

        [Fact]
        public void Allow_matches_requires_all_specified_criteria()
        {
            UacRuleSet rules = RuleSet(
                new UacRuleDefinition
                {
                    Id = "allow-signed",
                    Name = "Allow signed installer",
                    Action = UacRuleAction.Allow,
                    Match = new UacRuleMatch
                    {
                        Path = @"C:\Installers\*.exe",
                        Sha256 = SetupHash,
                        Publisher = "Contoso*",
                    },
                });

            UacRequestFacts matching = Facts(@"C:\Installers\setup.exe");
            matching.Sha256 = SetupHash.ToUpperInvariant();
            matching.Publisher = "Contoso Ltd";
            Assert.Equal(UacRuleAction.Allow, UacRuleEvaluator.Evaluate(rules, matching).Decision);

            UacRequestFacts wrongHash = Facts(@"C:\Installers\setup.exe");
            wrongHash.Sha256 = new string('b', 64);
            wrongHash.Publisher = "Contoso Ltd";
            Assert.Equal(UacRuleAction.Prompt, UacRuleEvaluator.Evaluate(rules, wrongHash).Decision);

            UacRequestFacts wrongPublisher = Facts(@"C:\Installers\setup.exe");
            wrongPublisher.Sha256 = SetupHash;
            wrongPublisher.Publisher = "Fabrikam";
            Assert.Equal(UacRuleAction.Prompt, UacRuleEvaluator.Evaluate(rules, wrongPublisher).Decision);
        }

        [Fact]
        public void Disabled_and_prompt_rules_are_ignored()
        {
            UacRuleSet rules = RuleSet(
                new UacRuleDefinition
                {
                    Id = "disabled-deny",
                    Action = UacRuleAction.Deny,
                    Enabled = false,
                    Match = new UacRuleMatch { Path = @"C:\Tools\*.exe" },
                },
                new UacRuleDefinition
                {
                    Id = "prompt-rule",
                    Action = UacRuleAction.Prompt,
                    Match = new UacRuleMatch { Path = @"C:\Tools\*.exe" },
                });

            Assert.Equal(UacRuleAction.Prompt, UacRuleEvaluator.Evaluate(rules, Facts(@"C:\Tools\setup.exe")).Decision);
        }

        [Fact]
        public void Rules_mode_is_still_reported_as_unenforced_audit()
        {
            UacRuleSet rules = RuleSet(Allow("allow-tools", @"C:\Tools\*.exe"));
            rules.Mode = UacControlMode.Rules;
            UacRuleEvaluation evaluation = UacRuleEvaluator.Evaluate(rules, Facts(@"C:\Tools\setup.exe"));

            Assert.Equal(UacRuleAction.Allow, evaluation.Decision);
            Assert.Equal("audit", evaluation.Mode);
            Assert.False(evaluation.Enforced);
        }

        [Fact]
        public void Signer_thumbprint_matches_ignoring_spaces_colons_and_case()
        {
            string thumbprint = "0123456789abcdef0123456789abcdef01234567";
            UacRuleSet rules = RuleSet(new UacRuleDefinition
            {
                Id = "pinned",
                Action = UacRuleAction.Allow,
                Match = new UacRuleMatch { SignerThumbprint = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67" },
            });
            UacRequestFacts facts = Facts(@"C:\Tools\setup.exe");
            facts.SignerThumbprint = thumbprint;

            Assert.Equal(UacRuleAction.Allow, UacRuleEvaluator.Evaluate(rules, facts).Decision);
        }

        [Fact]
        public void Wildcard_match_handles_question_and_literal_regex_chars()
        {
            Assert.True(UacRuleEvaluator.WildcardMatch(@"C:\Apps\??-tool.exe", @"C:\Apps\ab-tool.exe"));
            Assert.False(UacRuleEvaluator.WildcardMatch(@"C:\Apps\??-tool.exe", @"C:\Apps\abc-tool.exe"));
            Assert.True(UacRuleEvaluator.WildcardMatch(@"C:\Apps\v1.2\tool.exe", @"c:\apps\v1.2\tool.exe"));
            Assert.False(UacRuleEvaluator.WildcardMatch(@"C:\Apps\tool.exe", @"C:\Apps\tool.exe.bak"));
        }

        [Fact]
        public void Pathological_wildcard_evaluates_without_throwing_or_backtracking_forever()
        {
            string pattern = @"C:\Users\*\AppData\*\*.exe";
            string value = @"C:\Users\" + new string('a', 2000) + @"\AppData\" + new string('b', 2000) + @"\tool.exe";
            Assert.True(UacRuleEvaluator.WildcardMatch(pattern, value));
            Assert.False(UacRuleEvaluator.WildcardMatch(@"C:\Users\*\X\*.exe", value));
        }

        [Fact]
        public void Rule_validation_rejects_undefined_enum_values()
        {
            UacRuleSet badMode = RuleSet();
            badMode.Mode = (UacControlMode)99;
            Assert.Equal("invalid_mode", UacRuleStore.Validate(badMode));

            UacRuleSet badAction = RuleSet();
            badAction.DefaultDecision = (UacRuleAction)99;
            Assert.Equal("invalid_default_decision", UacRuleStore.Validate(badAction));

            UacRuleSet badRuleAction = RuleSet(new UacRuleDefinition
            {
                Id = "bad-action",
                Action = (UacRuleAction)99,
                Match = new UacRuleMatch { Path = "*.exe" },
            });
            Assert.Equal("invalid_rule", UacRuleStore.Validate(badRuleAction));
        }

        [Fact]
        public void Rule_validation_rejects_invalid_hashes_empty_match_duplicate_ids_and_limits()
        {
            Assert.NotNull(UacRuleStore.Validate(new UacRuleSet
            {
                Rules = new List<UacRuleDefinition>
                {
                    new UacRuleDefinition { Id = "bad", Action = UacRuleAction.Allow, Match = new UacRuleMatch { Sha256 = "nope" } },
                },
            }));

            Assert.NotNull(UacRuleStore.Validate(new UacRuleSet
            {
                Rules = new List<UacRuleDefinition>
                {
                    new UacRuleDefinition { Id = "empty", Action = UacRuleAction.Allow, Match = new UacRuleMatch() },
                },
            }));

            Assert.NotNull(UacRuleStore.Validate(new UacRuleSet
            {
                Rules = new List<UacRuleDefinition>
                {
                    new UacRuleDefinition { Id = "dup", Action = UacRuleAction.Allow, Match = new UacRuleMatch { Path = "*.exe" } },
                    new UacRuleDefinition { Id = "DUP", Action = UacRuleAction.Deny, Match = new UacRuleMatch { Path = "*.msi" } },
                },
            }));

            List<UacRuleDefinition> many = new List<UacRuleDefinition>();
            for (int i = 0; i < UacRuleEvaluator.MaximumRules + 1; i++)
            {
                many.Add(new UacRuleDefinition { Id = "r" + i, Action = UacRuleAction.Allow, Match = new UacRuleMatch { Path = "*.exe" } });
            }

            Assert.Equal("too_many_rules", UacRuleStore.Validate(new UacRuleSet { Rules = many }));
        }

        [Fact]
        public void Store_round_trips_json_and_reports_errors_safely()
        {
            string directory = Path.Combine(Path.GetTempPath(), "sudolet-policy-tests-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                string path = Path.Combine(directory, "uac-rules.json");
                UacRuleSet rules = RuleSet(Allow("allow-tools", @"C:\Tools\*.exe"));
                File.WriteAllText(path, UacRuleStore.Serialize(rules));

                UacRuleLoadResult loaded = UacRuleStore.Load(path);
                Assert.True(loaded.Succeeded);
                Assert.True(loaded.FileExists);
                Assert.Single(loaded.Rules.Rules);
                Assert.Equal("Allow tools", loaded.Rules.Rules[0].Name);

                File.WriteAllText(path, "{ not valid json");
                UacRuleLoadResult invalid = UacRuleStore.Load(path);
                Assert.False(invalid.Succeeded);
                Assert.Equal("invalid_json", invalid.Error);
                Assert.Equal(UacRuleAction.Prompt, invalid.Rules.DefaultDecision);
                Assert.Empty(invalid.Rules.Rules);

                UacRuleLoadResult missing = UacRuleStore.Load(Path.Combine(directory, "missing.json"));
                Assert.True(missing.Succeeded);
                Assert.False(missing.FileExists);
                Assert.Equal(UacControlMode.Audit, missing.Rules.Mode);

                File.WriteAllText(path, "{\"version\":1,\"mode\":\"audit\",\"typo\":true,\"rules\":[]}");
                UacRuleLoadResult unknownMember = UacRuleStore.Load(path);
                Assert.False(unknownMember.Succeeded);
                Assert.Equal("invalid_json", unknownMember.Error);
                Assert.Empty(unknownMember.Rules.Rules);
            }
            finally
            {
                Directory.Delete(directory, true);
            }
        }

        [Fact]
        public void Json_uses_string_enums_and_case_insensitive_properties()
        {
            UacRuleSet? rules = JsonSerializer.Deserialize(
                "{\"version\":1,\"mode\":\"audit\",\"defaultDecision\":\"prompt\",\"rules\":[{\"id\":\"a\",\"action\":\"allow\",\"match\":{\"path\":\"*.exe\"}}]}",
                UacRuleJsonContext.Default.UacRuleSet);
            Assert.NotNull(rules);
            Assert.Equal(UacControlMode.Audit, rules!.Mode);
            Assert.Equal(UacRuleAction.Allow, rules.Rules[0].Action);
        }

        private static UacRequestFacts Facts(string path)
        {
            return new UacRequestFacts
            {
                TargetPath = path,
                CommandLine = "\"" + path + "\" /quiet",
                UserName = "TEST\\user",
                SessionId = 2,
            };
        }

        private static UacRuleSet RuleSet(params UacRuleDefinition[] rules)
        {
            return new UacRuleSet { Mode = UacControlMode.Audit, DefaultDecision = UacRuleAction.Prompt, Rules = new List<UacRuleDefinition>(rules) };
        }

        private static UacRuleDefinition Allow(string id, string path)
        {
            return new UacRuleDefinition { Id = id, Name = "Allow tools", Action = UacRuleAction.Allow, Match = new UacRuleMatch { Path = path } };
        }

        private static UacRuleDefinition Deny(string id, string path)
        {
            return new UacRuleDefinition { Id = id, Name = "Block temp tool", Action = UacRuleAction.Deny, Match = new UacRuleMatch { Path = path } };
        }
    }
}
