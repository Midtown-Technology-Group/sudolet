namespace Sudolet.IntegrationTests
{
    using System;
    using System.IO;
    using System.IO.Pipes;
    using System.Text;
    using System.Threading.Tasks;
    using Xunit;

    public sealed class PipeProtocolIntegrationTests
    {
        private static readonly PipeAccessRights ClientAccess =
            PipeAccessRights.ReadData |
            PipeAccessRights.WriteData |
            PipeAccessRights.ReadAttributes |
            PipeAccessRights.ReadPermissions |
            PipeAccessRights.Synchronize;

        [WindowsIntegrationFact]
        public async Task Oversized_request_is_rejected()
        {
            string pipeName = "Sudolet.Test." + Guid.NewGuid().ToString("N");
            using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
            server.Start();

            using NamedPipeClientStream pipe = Connect(pipeName);
            await pipe.WriteAsync(new byte[5000], 0, 5000).WaitAsync(TimeSpan.FromSeconds(5));
            await pipe.FlushAsync().WaitAsync(TimeSpan.FromSeconds(5));
            string response = await ReadLineAsync(pipe);

            Assert.Contains("request_too_large", response, StringComparison.Ordinal);
        }

        [WindowsIntegrationFact]
        public async Task Slow_request_times_out()
        {
            string pipeName = "Sudolet.Test." + Guid.NewGuid().ToString("N");
            using AdminGroupPipeServer server = new AdminGroupPipeServer(pipeName);
            server.Start();

            using NamedPipeClientStream pipe = Connect(pipeName);
            string response = await ReadLineAsync(pipe);

            Assert.Contains("request_timeout", response, StringComparison.Ordinal);
        }

        private static NamedPipeClientStream Connect(string pipeName)
        {
            NamedPipeClientStream pipe = new NamedPipeClientStream(
                ".",
                pipeName,
                ClientAccess,
                PipeOptions.Asynchronous,
                System.Security.Principal.TokenImpersonationLevel.Impersonation,
                HandleInheritability.None);
            pipe.Connect(3000);
            return pipe;
        }

        private static async Task<string> ReadLineAsync(Stream stream)
        {
            using MemoryStream collected = new MemoryStream();
            byte[] buffer = new byte[512];
            while (true)
            {
                int read = await stream.ReadAsync(buffer, 0, buffer.Length).WaitAsync(TimeSpan.FromSeconds(6));
                if (read == 0)
                {
                    break;
                }

                int newline = Array.IndexOf(buffer, (byte)'\n', 0, read);
                if (newline >= 0)
                {
                    collected.Write(buffer, 0, newline);
                    break;
                }

                collected.Write(buffer, 0, read);
            }

            return Encoding.UTF8.GetString(collected.ToArray());
        }
    }
}
