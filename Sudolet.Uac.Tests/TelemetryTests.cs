namespace Sudolet.Uac.Tests
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using Sudolet.Uac;
    using Sudolet.Uac.Telemetry;
    using Xunit;

    public sealed class ProcessCorrelationBufferTests
    {
        private static readonly DateTime Now = new DateTime(2026, 1, 1, 12, 0, 0);

        [Fact]
        public void Reports_every_start_matching_process_and_session()
        {
            var buffer = NewBuffer();
            buffer.AddStart(new Entry("first", 10, 1, Now));
            buffer.AddStart(new Entry("second", 10, 1, Now));
            buffer.AddStart(new Entry("other-session", 10, 2, Now));
            buffer.AddElevated(new Entry("elevated", 10, 1, Now));

            Assert.Equal(new[] { "first", "second" }, Flush(buffer));
            Assert.Equal(0, buffer.PendingElevated);
            Assert.Equal(0, buffer.UnmatchedElevated);
        }

        [Fact]
        public void Counts_unmatched_and_expired_events_and_ages_out_old_starts()
        {
            var buffer = NewBuffer();
            buffer.AddStart(new Entry("stale", 20, 1, Now.AddMinutes(-3)));
            buffer.AddElevated(new Entry("expired", 10, 1, Now.AddSeconds(-60)));
            buffer.AddElevated(new Entry("unmatched", 20, 1, Now));

            Assert.Empty(Flush(buffer));
            Assert.Equal(1, buffer.ExpiredElevated);
            Assert.Equal(1, buffer.UnmatchedElevated);
        }

        [Fact]
        public void Counts_overflow_of_both_queues()
        {
            var buffer = NewBuffer(maximumStarts: 1, maximumElevated: 2);
            for (int index = 0; index < 4; index++)
            {
                buffer.AddStart(new Entry("start", index, 1, Now));
                buffer.AddElevated(new Entry("elevated", index, 1, Now));
            }

            Assert.Equal(3, buffer.DroppedStarts);
            Assert.Equal(2, buffer.DroppedElevated);
            Assert.Equal(2, buffer.PendingElevated);
        }

        private static ProcessCorrelationBuffer<Entry, Entry> NewBuffer(int maximumStarts = 8, int maximumElevated = 8)
        {
            return new ProcessCorrelationBuffer<Entry, Entry>(e => e.Key, e => e.Key, maximumStarts, maximumElevated);
        }

        private static List<string> Flush(ProcessCorrelationBuffer<Entry, Entry> buffer)
        {
            var matched = new List<string>();
            buffer.Flush(() => Now, (_, start) => matched.Add(start.Name));
            return matched;
        }

        private sealed class Entry
        {
            public Entry(string name, int processId, int sessionId, DateTime createTime)
            {
                this.Name = name;
                this.Key = new ProcessKey(processId, sessionId, createTime);
            }

            public string Name { get; }

            public ProcessKey Key { get; }
        }
    }

    public sealed class TelemetryHealthTests
    {
        [Fact]
        public void Unread_etw_loss_is_unknown_rather_than_zero()
        {
            var tracker = new EtwLossTracker();
            tracker.Observe(null);
            tracker.Observe(-1);
            Assert.Null(tracker.Total);

            var snapshot = new TelemetryHealthSnapshot("test", TelemetryState.Running, tracker.Total, tracker.IsComplete);
            Assert.Contains("etwEventsLost=unknown", snapshot.ToSummary(), StringComparison.Ordinal);
        }

        [Fact]
        public void Etw_loss_accumulates_across_sessions_without_double_counting()
        {
            var tracker = new EtwLossTracker();
            tracker.Observe(3);
            tracker.Observe(5);
            tracker.EndSession(5);
            tracker.Observe(2);

            Assert.Equal(7, tracker.Total);
            Assert.True(tracker.IsComplete);
        }

        [Fact]
        public void Session_ending_without_a_final_reading_leaves_a_lower_bound()
        {
            var tracker = new EtwLossTracker();
            tracker.Observe(4);
            tracker.EndSession(null);

            var snapshot = new TelemetryHealthSnapshot("test", TelemetryState.Failed, tracker.Total, tracker.IsComplete);
            Assert.False(tracker.IsComplete);
            Assert.Contains("etwEventsLost=>=4", snapshot.ToSummary(), StringComparison.Ordinal);
        }

        [Fact]
        public void Any_loss_or_failure_degrades_health()
        {
            Assert.False(Snapshot(TelemetryState.Running, 0, 0).IsDegraded);
            Assert.True(Snapshot(TelemetryState.Running, 1, 0).IsDegraded);
            Assert.True(Snapshot(TelemetryState.Running, 0, 1).IsDegraded);
            Assert.True(Snapshot(TelemetryState.Failed, 0, 0).IsDegraded);
            Assert.Equal(
                "telemetry_health=1 source=test state=running degraded=true etwEventsLost=0 droppedEvents=2",
                Snapshot(TelemetryState.Running, 0, 2).ToSummary());
        }

        [Fact]
        public void Reports_state_changes_at_once_and_count_changes_after_the_interval()
        {
            var reporter = new TelemetryHealthReporter(TimeSpan.FromMinutes(5));
            DateTime start = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

            Assert.False(reporter.ShouldReport(Snapshot(TelemetryState.NotStarted, 0, 0), start));
            Assert.True(reporter.ShouldReport(Snapshot(TelemetryState.Running, 0, 0), start));
            Assert.False(reporter.ShouldReport(Snapshot(TelemetryState.Running, 0, 0), start.AddHours(1)));
            Assert.True(reporter.ShouldReport(Snapshot(TelemetryState.Running, 0, 1), start.AddHours(1)));
            Assert.False(reporter.ShouldReport(Snapshot(TelemetryState.Running, 0, 2), start.AddHours(1).AddMinutes(1)));
            Assert.True(reporter.ShouldReport(Snapshot(TelemetryState.Failed, 0, 2), start.AddHours(1).AddMinutes(2)));
        }

        private static TelemetryHealthSnapshot Snapshot(TelemetryState state, long etwLost, long dropped)
        {
            return new TelemetryHealthSnapshot("test", state, etwLost, true, new TelemetryCounter("droppedEvents", dropped));
        }
    }

    public sealed class UacAuditUnknownValueTests
    {
        [Fact]
        public void Record_with_no_data_reports_unknown_and_unenforced()
        {
            var record = new UacAuditRecord();

            string summary = UacAuditRecordFormatter.ToEventLogSummary(record);
            string json = UacAuditRecordFormatter.ToJsonLine(record);

            foreach (string expected in new[]
            {
                "enforced=false", "commandLineLength=unknown", "canonical=\"unknown\"", "publisherStatus=unknown",
                "publisher=\"unknown\"", "attribution=unknown", "consoleUser=\"unknown\"", "session=unknown",
                "wouldDecision=unknown", "outcome=unknown",
            })
            {
                Assert.Contains(expected, summary, StringComparison.Ordinal);
            }

            Assert.Contains("\"attribution\":\"unknown\"", json, StringComparison.Ordinal);
            Assert.Contains("\"outcome\":\"unknown\"", json, StringComparison.Ordinal);
        }

        [Fact]
        public void Synthesized_command_line_is_marked_as_not_observed()
        {
            string path = @"C:\Tools\tool.exe";
            byte[] withoutCommand = Encoding.Unicode.GetBytes(path + "\0" + path + "\0");
            byte[] withCommand = Encoding.Unicode.GetBytes(path + "\0" + path + "\0\"" + path + "\"\0");

            Assert.False(UacConsentPayloadParser.Parse(withoutCommand)!.CommandLineObserved);
            Assert.True(UacConsentPayloadParser.Parse(withCommand)!.CommandLineObserved);
        }
    }
}
