namespace Sudolet.Policy
{
    using System;
    using System.IO;
    using System.Text;
    using System.Text.Json;
    using System.Text.Json.Serialization;

    [JsonSourceGenerationOptions(
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        UseStringEnumConverter = true,
        WriteIndented = true)]
    [JsonSerializable(typeof(UacRuleSet))]
    public partial class UacRuleJsonContext : JsonSerializerContext
    {
    }

    public sealed class UacRuleLoadResult
    {
        public UacRuleLoadResult(UacRuleSet rules, bool fileExists, string? error)
        {
            this.Rules = rules;
            this.FileExists = fileExists;
            this.Error = error;
        }

        public UacRuleSet Rules { get; }

        public bool FileExists { get; }

        public string? Error { get; }

        public bool Succeeded => this.Error == null;
    }

    public static class UacRuleStore
    {
        public const int MaximumFileBytes = 1024 * 1024;

        public static string DefaultRulesPath
        {
            get
            {
                string directory = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "Sudolet");
                return Path.Combine(directory, "uac-rules.json");
            }
        }

        public static UacRuleLoadResult LoadDefault()
        {
            return Load(DefaultRulesPath);
        }

        public static UacRuleLoadResult Load(string path)
        {
            UacRuleSet safeDefault = CreateDefaultRuleSet();
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                return new UacRuleLoadResult(safeDefault, false, null);
            }

            try
            {
                FileInfo file = new FileInfo(path);
                if (file.Length > MaximumFileBytes)
                {
                    return new UacRuleLoadResult(safeDefault, true, "rules_file_too_large");
                }

                string json = File.ReadAllText(path, Encoding.UTF8);
                UacRuleSet? parsed = JsonSerializer.Deserialize(json, UacRuleJsonContext.Default.UacRuleSet);
                string? error = Validate(parsed);
                if (error != null || parsed == null)
                {
                    return new UacRuleLoadResult(safeDefault, true, error ?? "invalid_rules");
                }

                return new UacRuleLoadResult(parsed, true, null);
            }
            catch (JsonException)
            {
                return new UacRuleLoadResult(safeDefault, true, "invalid_json");
            }
            catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException)
            {
                return new UacRuleLoadResult(safeDefault, true, "rules_unreadable");
            }
        }

        public static string Serialize(UacRuleSet rules)
        {
            if (Validate(rules) != null)
            {
                throw new ArgumentException("The rule set is invalid.", nameof(rules));
            }

            return JsonSerializer.Serialize(rules, UacRuleJsonContext.Default.UacRuleSet);
        }

        public static UacRuleSet CreateDefaultRuleSet()
        {
            return new UacRuleSet
            {
                Version = 1,
                Mode = UacControlMode.Audit,
                DefaultDecision = UacRuleAction.Prompt,
                Rules = new System.Collections.Generic.List<UacRuleDefinition>(),
            };
        }

        public static string? Validate(UacRuleSet? rules)
        {
            if (rules == null)
            {
                return "invalid_rules";
            }

            if (rules.Version != 1)
            {
                return "unsupported_rules_version";
            }

            if (!Enum.IsDefined(typeof(UacControlMode), rules.Mode))
            {
                return "invalid_mode";
            }

            if (!Enum.IsDefined(typeof(UacRuleAction), rules.DefaultDecision))
            {
                return "invalid_default_decision";
            }

            if (rules.Rules == null)
            {
                return "rules_missing";
            }

            if (rules.Rules.Count > UacRuleEvaluator.MaximumRules)
            {
                return "too_many_rules";
            }

            System.Collections.Generic.HashSet<string> ids = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (UacRuleDefinition rule in rules.Rules)
            {
                if (rule == null || !Enum.IsDefined(typeof(UacRuleAction), rule.Action) || !UacRuleEvaluator.IsRuleValid(rule))
                {
                    return "invalid_rule";
                }

                if (!ids.Add(rule.Id.Trim()))
                {
                    return "duplicate_rule_id";
                }
            }

            return null;
        }
    }
}
