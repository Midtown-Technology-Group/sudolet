#nullable enable
namespace Sudolet
{
    using System;
    using Sudolet.Uac.Telemetry;

    /// <summary>Writes telemetry health snapshots to the Application log. Best effort.</summary>
    internal static class TelemetryHealthLog
    {
        public static void Write(TelemetryHealthSnapshot snapshot, EventID healthyId, EventID degradedId)
        {
            try
            {
                ApplicationLog.WriteEvent(
                    snapshot.ToSummary(),
                    snapshot.IsDegraded ? degradedId : healthyId,
                    snapshot.IsDegraded ? System.Diagnostics.EventLogEntryType.Warning : System.Diagnostics.EventLogEntryType.Information);
            }
            catch (Exception)
            {
            }
        }
    }
}
