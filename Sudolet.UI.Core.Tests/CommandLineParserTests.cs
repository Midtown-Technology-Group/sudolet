namespace Sudolet.UI.Core.Tests
{
    using System;
    using Sudolet.UI.Core;
    using Xunit;

    public sealed class CommandLineParserTests
    {
        [Fact]
        public void No_arguments_is_normal_mode()
        {
            CommandLineParseResult result = CommandLineParser.Parse(Array.Empty<string>());

            Assert.True(result.Succeeded);
            Assert.False(result.IsLaunchRequested);
            Assert.Null(result.Request);
        }

        [Fact]
        public void Run_parses_target_and_arguments()
        {
            CommandLineParseResult result = CommandLineParser.Parse(new[] { "--run", "C:/Tools/setup.exe", "/quiet", "two words" });

            Assert.True(result.Succeeded);
            Assert.True(result.IsLaunchRequested);
            Assert.NotNull(result.Request);
            Assert.Equal(@"C:\Tools\setup.exe", result.Request!.TargetPath);
            Assert.Equal(new[] { "/quiet", "two words" }, result.Request.Arguments);
        }

        [Theory]
        [InlineData("--run")]
        [InlineData("--run", @"\\server\share\setup.exe")]
        [InlineData("--run", @"C:\Tools\setup.exe:stream")]
        [InlineData("--run", @"C:\Tools\run.cmd", "x&calc")]
        [InlineData("--run", @"C:\Tools\run%PATH%.cmd")]
        [InlineData("--bogus")]
        public void Invalid_arguments_fail(params string[] args)
        {
            CommandLineParseResult result = CommandLineParser.Parse(args);

            Assert.False(result.Succeeded);
            Assert.False(string.IsNullOrWhiteSpace(result.Error));
        }
    }
}
