namespace Sudolet.Targeting.Tests
{
    using System;
    using Xunit;

    public sealed class LaunchCommandBuilderTests
    {
        [Fact]
        public void Exe_uses_runas_verb_and_quoted_arguments()
        {
            LaunchRequest request = new LaunchRequest(@"C:\Tools\setup.exe", new[] { "/quiet", "two words", "quote\"x" });
            LaunchCommand command = LaunchCommandBuilder.Build(request);

            Assert.Equal(@"C:\Tools\setup.exe", command.FileName);
            Assert.Equal("runas", command.Verb);
            Assert.Equal("/quiet \"two words\" \"quote\\\"x\"", command.Arguments);
        }

        [Fact]
        public void Msi_uses_msiexec_with_runas()
        {
            LaunchRequest request = new LaunchRequest(@"C:\Setup Files\app.msi", new[] { "/qn" });
            LaunchCommand command = LaunchCommandBuilder.Build(request, @"C:\Windows\System32");

            Assert.Equal(@"C:\Windows\System32\msiexec.exe", command.FileName);
            Assert.Equal("runas", command.Verb);
            Assert.Equal("/i \"C:\\Setup Files\\app.msi\" /qn", command.Arguments);
        }

        [Fact]
        public void Cmd_uses_comspec_with_quoted_command()
        {
            LaunchRequest request = new LaunchRequest(@"C:\Scripts\run.cmd", new[] { "arg 1" });
            LaunchCommand command = LaunchCommandBuilder.Build(request, @"C:\Windows\System32");

            Assert.Equal(@"C:\Windows\System32\cmd.exe", command.FileName);
            Assert.Equal("runas", command.Verb);
            Assert.Equal("/d /s /c \"\"C:\\Scripts\\run.cmd\" \"arg 1\"\"", command.Arguments);
        }

        [Theory]
        [InlineData("x&calc")]
        [InlineData("a\" & calc & \"")]
        [InlineData("%PATH%")]
        [InlineData("!PATH!")]
        [InlineData("a|b")]
        [InlineData("a^b")]
        [InlineData("a(calc)")]
        [InlineData("line1\nline2")]
        public void Batch_arguments_with_cmd_metacharacters_are_rejected(string argument)
        {
            LaunchRequest request = new LaunchRequest(@"C:\Scripts\run.cmd", new[] { argument });

            Assert.False(LaunchCommandBuilder.TryValidate(request, out string error));
            Assert.Equal("unsafe_batch_argument", error);
            Assert.Throws<ArgumentException>(() => LaunchCommandBuilder.Build(request, @"C:\Windows\System32"));
        }

        [Fact]
        public void Batch_path_with_percent_is_rejected()
        {
            LaunchRequest request = new LaunchRequest(@"C:\Scripts\run%PATH%.cmd", Array.Empty<string>());

            Assert.False(LaunchCommandBuilder.TryValidate(request, out string error));
            Assert.Equal("unsafe_batch_path", error);
        }

        [Fact]
        public void Describe_shows_resolved_command()
        {
            Assert.Equal("cmd.exe /d /s /c \"C:\\Scripts\\run.cmd\" \"arg 1\"", LaunchCommandBuilder.Describe(new LaunchRequest(@"C:\Scripts\run.cmd", new[] { "arg 1" })));
            Assert.Equal("msiexec.exe /i \"C:\\Setup Files\\app.msi\" /qn", LaunchCommandBuilder.Describe(new LaunchRequest(@"C:\Setup Files\app.msi", new[] { "/qn" })));
            Assert.Equal("cmd.exe /d /s /c \"C:\\Scripts\\run.cmd\"", LaunchCommandBuilder.Describe(new LaunchRequest(@"C:\Scripts\run.cmd", Array.Empty<string>())));
        }

        [Fact]
        public void QuoteArgument_handles_empty_and_trailing_backslashes()
        {
            Assert.Equal("\"\"", LaunchCommandBuilder.QuoteArgument(string.Empty));
            Assert.Equal("plain", LaunchCommandBuilder.QuoteArgument("plain"));
            Assert.Equal("\"C:\\Program Files\\App\\\\\"", LaunchCommandBuilder.QuoteArgument(@"C:\Program Files\App\"));
        }
    }
}
