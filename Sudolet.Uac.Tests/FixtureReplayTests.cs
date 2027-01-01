namespace Sudolet.Uac.Tests
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Linq;
    using System.Text.Json;
    using Sudolet.Uac;
    using Xunit;

    public sealed class FixtureReplayTests
    {
        private static readonly string FixtureDirectory = Path.Combine(AppContext.BaseDirectory, "Fixtures", "cases");
        private static readonly string[] ParseResults = ["parsed", "unparsed", "no_event"];

        private static IEnumerable<string> FileNames => Directory.EnumerateFiles(FixtureDirectory, "*.json")
            .Select(path => Path.GetFileName(path))
            .Order(StringComparer.Ordinal);

        // Discover only filenames so one malformed fixture cannot prevent other cases from running.
        public static TheoryData<string> FixtureFiles => new(FileNames);

        [Theory]
        [MemberData(nameof(FixtureFiles))]
        public void Sanitized_fixture_replays_to_expected_result(string fileName)
        {
            JsonElement fixture = ReadFixture(fileName);
            Assert.Equal(1, fixture.GetProperty("schemaVersion").GetInt32());
            Assert.Equal(15028, fixture.GetProperty("eventId").GetInt32());
            RequiredText(fixture, "id");
            RequiredText(fixture, "scenario");
            AssertProvenance(fixture.GetProperty("provenance"));

            JsonElement expected = fixture.GetProperty("expected");
            string expectedParse = RequiredText(expected, "parse");
            Assert.Contains(expectedParse, ParseResults);

            byte[]? payload = ReadPayload(fixture, expectedParse);
            UacConsentRequest? request = UacConsentPayloadParser.Parse(payload);
            if (expectedParse == "parsed")
            {
                Assert.NotNull(request);
                Assert.Equal(expected.GetProperty("targetPath").GetString(), request.TargetPath);
                Assert.Equal(expected.GetProperty("commandLine").GetString(), request.CommandLine);
            }
            else
            {
                Assert.Null(request);
            }
        }

        [Fact]
        public void Fixtures_have_unique_ids_and_cover_all_parse_results()
        {
            Dictionary<string, string> filesById = new(StringComparer.OrdinalIgnoreCase);
            HashSet<string> results = new(StringComparer.Ordinal);
            Assert.All(FileNames, fileName =>
            {
                JsonElement fixture = ReadFixture(fileName);
                string id = RequiredText(fixture, "id");
                if (!filesById.TryAdd(id, fileName))
                {
                    Assert.Fail($"Duplicate fixture id '{id}' in '{filesById[id]}' and '{fileName}'.");
                }

                results.Add(RequiredText(fixture.GetProperty("expected"), "parse"));
            });

            Assert.All(ParseResults, result => Assert.Contains(result, results));
        }

        private static JsonElement ReadFixture(string fileName) =>
            JsonElement.Parse(File.ReadAllText(Path.Combine(FixtureDirectory, fileName)));

        private static string RequiredText(JsonElement parent, string name)
        {
            Assert.True(parent.TryGetProperty(name, out JsonElement property) && property.ValueKind == JsonValueKind.String,
                $"Expected a string for '{name}'.");
            string? value = property.GetString();
            Assert.False(string.IsNullOrWhiteSpace(value), $"Expected non-blank '{name}'.");
            return value;
        }

        private static void AssertProvenance(JsonElement provenance)
        {
            string kind = RequiredText(provenance, "kind");
            Assert.True(kind is "synthetic" or "real", "Unsupported provenance kind: " + kind);
            RequiredText(provenance, "source");
            if (kind == "real")
            {
                RequiredText(provenance, "osBuild");
                RequiredText(provenance, "sessionType");
                RequiredText(provenance, "capturedAtUtc");
            }
        }

        private static byte[]? ReadPayload(JsonElement fixture, string expectedParse)
        {
            Assert.True(fixture.TryGetProperty("payloadBase64", out JsonElement value), "Missing payloadBase64.");
            if (expectedParse == "no_event")
            {
                Assert.True(value.ValueKind == JsonValueKind.Null, "A no_event fixture must set payloadBase64 to null.");
                return null;
            }

            Assert.True(value.ValueKind == JsonValueKind.String, "Expected a base64 string for payloadBase64.");
            Assert.True(value.TryGetBytesFromBase64(out byte[]? payload), "Invalid payloadBase64.");
            Assert.NotEmpty(payload);
            return payload;
        }
    }
}
