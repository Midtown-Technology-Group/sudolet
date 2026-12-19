//
// Copyright © 2010-2025, Sinclair Community College
// Licensed under the GNU General Public License, version 3.
// See the LICENSE file in the project root for full license information.
//
// Fork modifications: Sudolet (2026) — dependency-free syslog transport.
//

namespace Sudolet
{
    using System;
    using System.Globalization;
    using System.Net.Sockets;
    using System.Text;

    public enum SyslogSeverity
    {
        Emergency = 0,
        Alert = 1,
        Critical = 2,
        Error = 3,
        Warning = 4,
        Notice = 5,
        Informational = 6,
        Debug = 7,
    }

    /// <summary>
    /// Minimal RFC 3164/5424 syslog sender. Transport failures are ignored; the
    /// Windows Event Log remains the primary record.
    /// </summary>
    public class Syslog
    {
        private const string AppName = "Sudolet";
        private readonly string hostname;
        private readonly int port;
        private readonly string protocol;
        private readonly string syslogRfc;

        public Syslog(string hostname)
            : this(hostname, "udp")
        {
        }

        public Syslog(string hostname, string protocol)
            : this(hostname, 0, protocol, "3164")
        {
        }

        public Syslog(string hostname, int port, string protocol)
            : this(hostname, port, protocol, "3164")
        {
        }

        public Syslog(string hostname, int port, string protocol, string rfc)
        {
            this.hostname = hostname;
            this.port = port;
            this.protocol = (protocol ?? "udp").ToLowerInvariant();
            this.syslogRfc = rfc ?? "3164";
            if (this.port == 0)
            {
                this.port = this.protocol == "tcp" ? 1468 : 514;
            }
        }

        public void SendMessage(string message, string messageId, SyslogSeverity severity)
        {
            string payload = this.Format(message, messageId, severity);
            byte[] data = Encoding.UTF8.GetBytes(payload);
            try
            {
                if (this.protocol == "tcp")
                {
                    using (TcpClient client = new TcpClient())
                    {
                        IAsyncResult result = client.BeginConnect(this.hostname, this.port, null, null);
                        if (!result.AsyncWaitHandle.WaitOne(TimeSpan.FromSeconds(5)))
                        {
                            return;
                        }

                        client.EndConnect(result);
                        using (NetworkStream stream = client.GetStream())
                        {
                            byte[] framed = Encoding.UTF8.GetBytes(payload.Length + " " + payload);
                            stream.Write(framed, 0, framed.Length);
                        }
                    }
                }
                else
                {
                    using (UdpClient client = new UdpClient())
                    {
                        client.Send(data, data.Length, this.hostname, this.port);
                    }
                }
            }
            catch (Exception)
            {
            }
        }

        private string Format(string message, string messageId, SyslogSeverity severity)
        {
            int severityValue = (int)severity;
            const int facility = 1;
            int priority = (facility * 8) + severityValue;
            string safeMessage = (message ?? string.Empty).Replace("\r", " ").Replace("\n", " ");
            if (this.syslogRfc == "5424")
            {
                return string.Format(
                    CultureInfo.InvariantCulture,
                    "<{0}>1 {1:yyyy-MM-ddTHH:mm:ss.fffZ} {2} {3} - {4} - {5}",
                    priority,
                    DateTime.UtcNow,
                    Settings.FullyQualifiedHostName,
                    AppName,
                    messageId ?? "-",
                    safeMessage);
            }

            return string.Format(
                CultureInfo.InvariantCulture,
                "<{0}>{1:MMM dd HH:mm:ss} {2} {3}: {4}",
                priority,
                DateTime.Now,
                Settings.FullyQualifiedHostName,
                AppName,
                safeMessage);
        }
    }
}
