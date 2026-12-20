namespace Sudolet.UI.Core.Tests
{
    using System;
    using Sudolet.Policy;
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
            Assert.Equal(UiMode.Main, result.Mode);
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
            Assert.Equal(UiMode.Run, result.Mode);
        }

        [Fact]
        public void Uac_preview_parses_demo_decision()
        {
            CommandLineParseResult defaultResult = CommandLineParser.Parse(new[] { "--uac-preview" });
            Assert.True(defaultResult.Succeeded);
            Assert.Equal(UiMode.UacPreview, defaultResult.Mode);
            Assert.Equal(UacRuleAction.Prompt, defaultResult.UacDemoDecision);

            CommandLineParseResult allow = CommandLineParser.Parse(new[] { "--uac-preview", "--demo", "allow" });
            Assert.True(allow.Succeeded);
            Assert.Equal(UacRuleAction.Allow, allow.UacDemoDecision);

            CommandLineParseResult invalid = CommandLineParser.Parse(new[] { "--uac-preview", "--demo", "bogus" });
            Assert.False(invalid.Succeeded);
        }

        [Fact]
        public void Render_uac_preview_requires_output_path()
        {
            CommandLineParseResult missing = CommandLineParser.Parse(new[] { "--render-uac-preview" });
            Assert.False(missing.Succeeded);
            CommandLineParseResult missingWithDemo = CommandLineParser.Parse(new[] { "--render-uac-preview", "--demo", "allow" });
            Assert.False(missingWithDemo.Succeeded);

            CommandLineParseResult valid = CommandLineParser.Parse(new[] { "--render-uac-preview", "/tmp/opencode/uac.png", "--demo", "deny" });
            Assert.True(valid.Succeeded);
            Assert.Equal(UiMode.RenderUacPreview, valid.Mode);
            Assert.Equal("/tmp/opencode/uac.png", valid.RenderOutputPath);
            Assert.Equal(UacRuleAction.Deny, valid.UacDemoDecision);
        }

        [Theory]
        [InlineData("--run")]
        [InlineData("--run", @"\\server\share\setup.exe")]
        [InlineData("--run", @"C:\Tools\setup.exe:stream")]
        [InlineData("--run", @"C:\Tools\run.cmd", "x&calc")]
        [InlineData("--run", @"C:\Tools\run%PATH%.cmd")]
        [InlineData("--bogus")]
        [InlineData("--uac-preview", "--unknown")]
        [InlineData("--render-uac-preview")]
        public void Invalid_arguments_fail(params string[] args)
        {
            CommandLineParseResult result = CommandLineParser.Parse(args);

            Assert.False(result.Succeeded);
            Assert.False(string.IsNullOrWhiteSpace(result.Error));
        }
    }
}
