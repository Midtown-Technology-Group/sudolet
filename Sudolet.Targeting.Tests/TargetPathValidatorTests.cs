namespace Sudolet.Targeting.Tests
{
    using System;
    using System.IO;
    using System.Text;
    using Xunit;

    public sealed class TargetPathValidatorTests
    {
        [Theory]
        [InlineData(@"C:\Tools\setup.exe", @"C:\Tools\setup.exe")]
        [InlineData("c:/Tools/install.msi", @"c:\Tools\install.msi")]
        [InlineData(@"D:\Scripts\deploy.bat", @"D:\Scripts\deploy.bat")]
        [InlineData(@"C:\Scripts\run.cmd", @"C:\Scripts\run.cmd")]
        public void Accepts_supported_local_targets(string input, string expected)
        {
            Assert.True(TargetPathValidator.TryNormalize(input, out string normalized, out string error), error);
            Assert.Equal(expected, normalized);
        }

        [Theory]
        [InlineData(@"\\server\share\app.exe", "unc_or_device_path")]
        [InlineData(@"\\.\PhysicalDrive0", "unc_or_device_path")]
        [InlineData(@"\\?\C:\app.exe", "unc_or_device_path")]
        [InlineData(@"C:\app.exe:stream", "alternate_data_stream")]
        [InlineData(@"C:\app.exe::$DATA", "alternate_data_stream")]
        [InlineData(@"app.exe", "absolute_local_path_required")]
        [InlineData(@"C:app.exe", "absolute_local_path_required")]
        [InlineData(@"C:\Tools\..\app.exe", "relative_segment")]
        [InlineData(@"C:\Tools\notes.txt", "disallowed_target_type")]
        [InlineData(@"C:\Tools\*.exe", "invalid_path_character")]
        [InlineData("C:\\Tools\u0001\\app.exe", "invalid_path_character")]
        [InlineData(@"C:\Program Files \app.exe", "trailing_dot_or_space")]
        [InlineData(@"C:\Tools.\app.exe", "trailing_dot_or_space")]
        [InlineData("", "path_required")]
        public void Rejects_unsafe_or_disallowed_paths(string input, string expectedError)
        {
            Assert.False(TargetPathValidator.TryNormalize(input, out _, out string error));
            Assert.Equal(expectedError, error);
        }

        [Fact]
        public void Computes_sha256_of_stream()
        {
            using MemoryStream stream = new MemoryStream(Encoding.UTF8.GetBytes("sudolet"));
            string hash = TargetInspector.ComputeSha256(stream);
            Assert.Equal("f9dca4dd2493362ce8819b9e748ddefb91ee0d85dd1f0054c39d2c6697c09781", hash);
        }
    }
}
