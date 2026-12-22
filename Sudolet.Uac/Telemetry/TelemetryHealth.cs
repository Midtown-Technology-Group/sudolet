namespace Sudolet.Uac.Telemetry
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Text;

    public enum TelemetryState
    {
        NotStarted,
        Running,
        Stopped,
        Failed,
    }

    /// <summary>A named count of events that were lost, rejected, or only partly recorded.</summary>
    public readonly struct TelemetryCounter
    {
        public TelemetryCounter(string name, long value)
        {
            this.Name = name;
            this.Value = value;
        }

        public string Name { get; }

        public long Value { get; }
    }

    /// <summary>
    /// Point-in-time health of one telemetry source. It carries only names and counts, so it is
    /// safe to write to sinks that unprivileged users can read.
    /// </summary>
    public sealed class TelemetryHealthSnapshot
    {
        public TelemetryHealthSnapshot(string source, TelemetryState state, long? etwEventsLost, bool etwLossComplete, params TelemetryCounter[] counters)
        {
            this.Source = source ?? throw new ArgumentNullException(nameof(source));
            this.State = state;
            this.EtwEventsLost = etwEventsLost;
            this.EtwLossComplete = etwLossComplete;
            this.Counters = counters ?? Array.Empty<TelemetryCounter>();
        }

        public string Source { get; }

        public TelemetryState State { get; }

        /// <summary>Events ETW reported as lost. Null means unknown, which is not the same as zero.</summary>
        public long? EtwEventsLost { get; }

        /// <summary>False when a session ended without a final reading, making the count a lower bound.</summary>
        public bool EtwLossComplete { get; }

        public IReadOnlyList<TelemetryCounter> Counters { get; }

        public bool IsDegraded
        {
            get
            {
                if (this.State == TelemetryState.Failed || this.EtwEventsLost > 0 || !this.EtwLossComplete)
                {
                    return true;
                }

                foreach (TelemetryCounter counter in this.Counters)
                {
                    if (counter.Value > 0)
                    {
                        return true;
                    }
                }

                return false;
            }
        }

        public string ToSummary()
        {
            StringBuilder builder = new StringBuilder("telemetry_health=1");
            builder.Append(" source=").Append(this.Source);
            builder.Append(" state=").Append(this.State.ToString().ToLowerInvariant());
            builder.Append(" degraded=").Append(this.IsDegraded ? "true" : "false");
            builder.Append(" etwEventsLost=");
            if (this.EtwEventsLost.HasValue)
            {
                builder.Append(this.EtwLossComplete ? string.Empty : ">=");
                builder.Append(this.EtwEventsLost.Value.ToString(CultureInfo.InvariantCulture));
            }
            else
            {
                builder.Append("unknown");
            }

            foreach (TelemetryCounter counter in this.Counters)
            {
                builder.Append(' ').Append(counter.Name).Append('=').Append(counter.Value.ToString(CultureInfo.InvariantCulture));
            }

            return builder.ToString();
        }
    }

    /// <summary>
    /// Accumulates the ETW lost-event count across sessions. Each session reports a running
    /// total, so readings within a session replace each other and are summed only when it ends.
    /// </summary>
    public sealed class EtwLossTracker
    {
        private readonly object sync = new object();
        private long endedTotal;
        private long? current;
        private bool everRead;
        private bool complete = true;

        public long? Total
        {
            get
            {
                lock (this.sync)
                {
                    return this.everRead ? this.endedTotal + (this.current ?? 0) : (long?)null;
                }
            }
        }

        public bool IsComplete
        {
            get
            {
                lock (this.sync)
                {
                    return this.complete;
                }
            }
        }

        /// <summary>Records a reading for the live session. Null or negative means the read failed.</summary>
        public void Observe(long? sessionTotal)
        {
            lock (this.sync)
            {
                if (sessionTotal >= 0)
                {
                    this.current = Math.Max(this.current ?? 0, sessionTotal.Value);
                    this.everRead = true;
                }
            }
        }

        public void EndSession(long? finalTotal)
        {
            lock (this.sync)
            {
                this.Observe(finalTotal);
                if (!(finalTotal >= 0))
                {
                    this.complete = false;
                }

                this.endedTotal += this.current ?? 0;
                this.current = null;
            }
        }
    }

    /// <summary>
    /// Decides when a snapshot is worth logging: on every state change, and otherwise only when
    /// the counts changed and the minimum interval has passed.
    /// </summary>
    public sealed class TelemetryHealthReporter
    {
        private readonly TimeSpan minimumInterval;
        private TelemetryState lastState = TelemetryState.NotStarted;
        private string? lastSummary;
        private DateTime lastReportUtc = DateTime.MinValue;

        public TelemetryHealthReporter(TimeSpan minimumInterval)
        {
            this.minimumInterval = minimumInterval;
        }

        public bool ShouldReport(TelemetryHealthSnapshot snapshot, DateTime nowUtc)
        {
            if (snapshot == null)
            {
                throw new ArgumentNullException(nameof(snapshot));
            }

            string summary = snapshot.ToSummary();
            bool stateChanged = snapshot.State != this.lastState;
            bool countsChanged = this.lastSummary != null
                && !string.Equals(summary, this.lastSummary, StringComparison.Ordinal)
                && nowUtc - this.lastReportUtc >= this.minimumInterval;
            if (!stateChanged && !countsChanged)
            {
                return false;
            }

            this.lastState = snapshot.State;
            this.lastSummary = summary;
            this.lastReportUtc = nowUtc;
            return true;
        }
    }
}
