namespace Sudolet.Uac.Tests
{
    using System;
    using System.IO;
    using System.Linq;
    using System.Text;
    using Sudolet.Uac;
    using Xunit;

    public sealed class UacConsentPayloadParserTests
    {
        [Fact]
        public void Parses_target_path_and_quoted_command_line_from_event_15028_layout()
        {
            string path = @"C:\Program Files\Contoso\Setup.exe";
            string command = "\"" + path + "\" --install /quiet";
            byte[] payload = BuildPayload(path, command);

            UacConsentRequest? request = UacConsentPayloadParser.Parse(payload);

            Assert.NotNull(request);
            Assert.Equal(path, request!.TargetPath);
            Assert.Equal(command, request.CommandLine);
        }

        [Fact]
        public void Parses_msi_target_and_two_byte_alignment()
        {
            string path = @"D:\Installers\app.msi";
            string command = "\"" + path + "\" /qn";
            byte[] body = Encoding.Unicode.GetBytes(path + "\0" + path + "\0" + command + "\0");
            byte[] payload = new byte[body.Length + 1];
            Buffer.BlockCopy(body, 0, payload, 1, body.Length);

            UacConsentRequest? request = UacConsentPayloadParser.Parse(payload);

            Assert.NotNull(request);
            Assert.Equal(path, request!.TargetPath);
            Assert.Equal(command, request.CommandLine);
        }

        [Fact]
        public void Parses_real_msi_metadata_layout_and_selects_source_package_path()
        {
            string cachedPath = @"C:\Windows\Installer\00000.msi";
            string sourcePath = @"C:\Contoso\Packages\SetupApp.msi";
            byte[] payload = BuildMsiMetadataPayload(
                "Contoso Sample App1",
                "0.0.0",
                "1033",
                "Contoso Ltd",
                cachedPath,
                sourcePath);

            UacConsentRequest? request = UacConsentPayloadParser.Parse(payload);

            Assert.NotNull(request);
            Assert.Equal(sourcePath, request!.TargetPath);
            Assert.Equal("\"" + sourcePath + "\"", request.CommandLine);
            Assert.False(request.CommandLineObserved);

            byte[] incomplete = BuildMsiMetadataPayload("Contoso Sample App1", sourcePath);
            Assert.Null(UacConsentPayloadParser.Parse(incomplete));
        }

        [Fact]
        public void Synthesizes_command_line_when_missing_and_ignores_garbage()
        {
            string path = @"C:\Tools\tool.exe";
            byte[] payload = BuildPayload(path, string.Empty, includeCommandLine: false);

            UacConsentRequest? request = UacConsentPayloadParser.Parse(payload);

            Assert.NotNull(request);
            Assert.Equal(path, request!.TargetPath);
            Assert.Equal("\"" + path + "\"", request.CommandLine);
        }

        [Fact]
        public void Extracts_target_after_junk_prefix_and_accepts_unc_target()
        {
            string prefixedPath = @"EC:\Tools\setup.exe";
            string command = "\"C:\\Tools\\setup.exe\" /quiet";
            byte[] payload = BuildPayload(prefixedPath, command);
            UacConsentRequest? request = UacConsentPayloadParser.Parse(payload);
            Assert.NotNull(request);
            Assert.Equal(@"C:\Tools\setup.exe", request!.TargetPath);
            Assert.Equal(command, request.CommandLine);

            string uncPath = @"\\fileserver\share\installer.exe";
            byte[] uncPayload = BuildPayload(uncPath, "\"" + uncPath + "\" /quiet");
            UacConsentRequest? uncRequest = UacConsentPayloadParser.Parse(uncPayload);
            Assert.NotNull(uncRequest);
            Assert.Equal(uncPath, uncRequest!.TargetPath);
        }

        [Fact]
        public void Ignores_single_unpaired_drive_path_and_requires_repeated_target()
        {
            using MemoryStream stream = new MemoryStream();
            byte[] header = new byte[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
            stream.Write(header, 0, header.Length);
            byte[] single = Encoding.Unicode.GetBytes(@"C:\Windows\System32\notepad.exe\0" + @"C:\Tools\real.exe\0");
            stream.Write(single, 0, single.Length);
            Assert.Null(UacConsentPayloadParser.Parse(stream.ToArray()));
        }

        [Fact]
        public void Rejects_missing_or_out_of_bounds_payloads()
        {
            Assert.Null(UacConsentPayloadParser.Parse(null));
            Assert.Null(UacConsentPayloadParser.Parse(Array.Empty<byte>()));
            Assert.Null(UacConsentPayloadParser.Parse(Encoding.UTF8.GetBytes("no utf16 target here")));
            Assert.Null(UacConsentPayloadParser.Parse(new byte[UacConsentPayloadParser.MaximumPayloadBytes + 1]));

            byte[] relative = BuildPayload(@"not-a-path.exe", "\"not-a-path.exe\"");
            Assert.Null(UacConsentPayloadParser.Parse(relative));
        }

        [Fact]
        public void Rejects_when_target_payload_is_oversized()
        {
            string path = @"C:\Tools\bad.exe";
            byte[] payload = BuildPayload(path, "\"" + path + "\" " + new string('a', UacConsentPayloadParser.MaximumStringLength + 10));
            UacConsentRequest? request = UacConsentPayloadParser.Parse(payload);

            Assert.NotNull(request);
            Assert.Equal(path, request!.TargetPath);
            Assert.Equal("\"" + path + "\"", request.CommandLine);
        }

        private static byte[] BuildMsiMetadataPayload(params string[] strings)
        {
            using MemoryStream stream = new MemoryStream();
            stream.Write(new byte[32], 0, 32);
            foreach (string value in strings)
            {
                byte[] valueBytes = Encoding.Unicode.GetBytes(value + "\0");
                stream.Write(valueBytes, 0, valueBytes.Length);
            }

            return stream.ToArray();
        }

        private static byte[] BuildPayload(string path, string commandLine, bool includeCommandLine = true, string? adjacentPath = null)
        {
            using MemoryStream stream = new MemoryStream();
            byte[] header = new byte[] { 0, 1, 2, 3, 0xE2, 0x01, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00 };
            stream.Write(header, 0, header.Length);
            string repeated = adjacentPath ?? path;
            byte[] pathBytes = Encoding.Unicode.GetBytes(path + "\0" + repeated + "\0");
            stream.Write(pathBytes, 0, pathBytes.Length);
            if (includeCommandLine)
            {
                byte[] commandBytes = Encoding.Unicode.GetBytes(commandLine + "\0");
                stream.Write(commandBytes, 0, commandBytes.Length);
            }

            byte[] trailing = new byte[] { 0, 0, 0, 0 };
            stream.Write(trailing, 0, trailing.Length);
            return stream.ToArray();
        }
    }
}

namespace Sudolet.Uac.Tests
{
    using System;
    using System.Security.Cryptography;
    using System.Text;
    using Sudolet.Uac;
    using Xunit;

    public sealed class UacAuditRecordFormatterTests
    {
        [Fact]
        public void Event_log_summary_never_includes_raw_command_line()
        {
            const string secretArgument = "--password=super-secret-value";
            UacAuditRecord record = new UacAuditRecord
            {
                TargetPath = @"C:\Program Files\Contoso\Setup.exe",
                CommandLine = "\"C:\\Program Files\\Contoso\\Setup.exe\" " + secretArgument,
                CommandLineLength = (("\"C:\\Program Files\\Contoso\\Setup.exe\" " + secretArgument).Length),
                CommandLineHmac = UacAuditRecordFormatter.ComputeHmacSha256("\"C:\\Program Files\\Contoso\\Setup.exe\" " + secretArgument, new byte[32]),
                Sha256 = new string('a', 64),
                ConsoleUserName = "ACME\\jdoe",
                SessionId = 2,
                WouldDecision = "allow",
                MatchedRuleId = "allow-contoso",
                MatchedRuleName = "Allow Contoso installers\nforged line",
                Mode = "audit",
                Enforced = false,
                Reason = "rule_matched",
            };

            string summary = UacAuditRecordFormatter.ToEventLogSummary(record);
            string json = UacAuditRecordFormatter.ToJsonLine(record);

            Assert.DoesNotContain(secretArgument, summary, StringComparison.Ordinal);
            Assert.Contains("commandLineLength=", summary, StringComparison.Ordinal);
            Assert.Contains("commandLineHmac=", summary, StringComparison.Ordinal);
            Assert.Contains("hashStatus=", summary, StringComparison.Ordinal);
            Assert.Contains("canonical=\"unknown\"", summary, StringComparison.Ordinal);
            Assert.Contains("publisherStatus=unknown", summary, StringComparison.Ordinal);
            Assert.Contains("attribution=console_session", summary, StringComparison.Ordinal);
            Assert.Contains("wouldDecision=allow", summary, StringComparison.Ordinal);
            Assert.DoesNotContain("\n", summary, StringComparison.Ordinal);
            Assert.Contains(secretArgument, json, StringComparison.Ordinal);
            Assert.Contains("\"mode\":\"audit\"", json, StringComparison.Ordinal);
            Assert.Contains("\"enforced\":false", json, StringComparison.Ordinal);
        }

        [Fact]
        public void Sanitize_replaces_quotes_control_and_format_characters()
        {
            string sanitized = UacAuditRecordFormatter.Sanitize("a\"b\r\nc\u202Ed", 64);
            Assert.Equal("a b  c d", sanitized);
            Assert.Equal(5, UacAuditRecordFormatter.Sanitize("123456789", 5).Length);
        }
    }
}
