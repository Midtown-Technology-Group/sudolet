namespace Sudolet.IntegrationTests
{
    using System;
    using Xunit;

    public sealed class WindowsIntegrationFactAttribute : FactAttribute
    {
        public WindowsIntegrationFactAttribute()
        {
            if (!OperatingSystem.IsWindows())
            {
                this.Skip = "Windows-only integration test.";
            }
            else if (!string.Equals(Environment.GetEnvironmentVariable("SUDOLET_RUN_WINDOWS_INTEGRATION"), "1", StringComparison.Ordinal))
            {
                this.Skip = "Set SUDOLET_RUN_WINDOWS_INTEGRATION=1 to run local Windows integration tests.";
            }
        }
    }
}
