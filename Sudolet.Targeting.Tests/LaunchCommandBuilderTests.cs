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
            LaunchCommand command = LaunchCommandBuilder.Build(request, @"C:\Windows");

            Assert.Equal(@"C:\Windows\System32\msiexec.exe", command.FileName);
            Assert.Equal("runas", command.Verb);
            Assert.Equal("/i \"C:\\Setup Files\\app.msi\" /qn", command.Arguments);
        }

        [Fact]
        public void Cmd_uses_comspec_with_quoted_command()
        {
            LaunchRequest request = new LaunchRequest(@"C:\Scripts\run.cmd", new[] { "arg 1" });
            LaunchCommand command = LaunchCommandBuilder.Build(request, @"C:\Windows", @"C:\Windows\System32\cmd.exe");

            Assert.Equal(@"C:\Windows\System32\cmd.exe", command.FileName);
            Assert.Equal("runas", command.Verb);
            Assert.Equal("/c \"\"C:\\Scripts\\run.cmd\" \"arg 1\"\"", command.Arguments);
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
