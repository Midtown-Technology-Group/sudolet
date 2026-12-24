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

        [Fact]
        public void All_sanitized_fixtures_replay_to_expected_result()
        {
            string[] files = Directory.GetFiles(FixtureDirectory, "*.json").OrderBy(path => path, StringComparer.Ordinal).ToArray();
            Assert.NotEmpty(files);

            HashSet<string> ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int parsedCount = 0;
            int unparsedCount = 0;
            int noEventCount = 0;
            foreach (string file in files)
            {
                using JsonDocument document = JsonDocument.Parse(File.ReadAllText(file));
                JsonElement root = document.RootElement;
                Assert.Equal(1, root.GetProperty("schemaVersion").GetInt32());
                Assert.Equal(15028, root.GetProperty("eventId").GetInt32());
                string id = root.GetProperty("id").GetString() ?? string.Empty;
                Assert.False(string.IsNullOrWhiteSpace(id));
                Assert.True(ids.Add(id), "Duplicate fixture id: " + id);
                Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("scenario").GetString()));

                JsonElement provenance = root.GetProperty("provenance");
                string kind = provenance.GetProperty("kind").GetString() ?? string.Empty;
                Assert.True(kind == "synthetic" || kind == "real", "Unsupported provenance kind: " + kind);
                Assert.False(string.IsNullOrWhiteSpace(provenance.GetProperty("source").GetString()));
                if (kind == "real")
                {
                    Assert.False(string.IsNullOrWhiteSpace(provenance.GetProperty("osBuild").GetString()), "Real fixtures must record an OS build.");
                    Assert.False(string.IsNullOrWhiteSpace(provenance.GetProperty("sessionType").GetString()), "Real fixtures must record a session type.");
                    Assert.False(string.IsNullOrWhiteSpace(provenance.GetProperty("capturedAtUtc").GetString()), "Real fixtures must record a UTC capture time.");
                }

                JsonElement expected = root.GetProperty("expected");
                string expectedParse = expected.GetProperty("parse").GetString() ?? string.Empty;
                Assert.True(expectedParse == "parsed" || expectedParse == "unparsed" || expectedParse == "no_event", "Unsupported expected parse value: " + expectedParse);

                byte[]? payload = null;
                if (root.TryGetProperty("payloadBase64", out JsonElement payloadElement) && payloadElement.ValueKind == JsonValueKind.String)
                {
                    payload = Convert.FromBase64String(payloadElement.GetString() ?? string.Empty);
                }

                if (expectedParse == "no_event")
                {
                    Assert.Null(payload);
                    noEventCount++;
                }
                else if (expectedParse == "unparsed")
                {
                    Assert.NotNull(payload);
                    Assert.NotEmpty(payload!);
                    unparsedCount++;
                }

                UacConsentRequest? request = UacConsentPayloadParser.Parse(payload);
                if (expectedParse == "parsed")
                {
                    parsedCount++;
                    Assert.NotNull(request);
                    Assert.Equal(expected.GetProperty("targetPath").GetString(), request!.TargetPath);
                    Assert.Equal(expected.GetProperty("commandLine").GetString(), request.CommandLine);
                }
                else
                {
                    Assert.Null(request);
                }
            }

            Assert.True(parsedCount > 0);
            Assert.True(unparsedCount > 0);
            Assert.True(noEventCount > 0);
        }
    }
}
