#nullable enable
// 
// Copyright © 2010-2025, Sinclair Community College
// Licensed under the GNU General Public License, version 3.
// See the LICENSE file in the project root for full license information.  
//
// This file is part of Make Me Admin.
//
// Make Me Admin is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3.
//
// Make Me Admin is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Make Me Admin. If not, see <http://www.gnu.org/licenses/>.
//

namespace Sudolet
{
    using System;
    using System.Security.Principal;
    using System.Threading;
    using System.Threading.Tasks;
    using Microsoft.Diagnostics.Tracing.Parsers;
    using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
    using Microsoft.Diagnostics.Tracing.Session;
    using Sudolet.Uac.Telemetry;

    /// <summary>
    /// Watches process starts through ETW and logs elevated processes. It only observes.
    /// </summary>
    internal sealed class ProcessWatchMonitor
    {
        public const string SessionName = "Sudolet Process Watch";

        private const string UnknownValue = "unknown";

        private static readonly Guid KernelProcessProviderGuid = new Guid("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");

        private readonly ProcessCorrelationBuffer<ProcessInformation, ElevatedProcessInformation> buffer =
            new ProcessCorrelationBuffer<ProcessInformation, ElevatedProcessInformation>(
                start => new ProcessKey(start.ProcessID, start.SessionID, start.CreateTime),
                elevated => new ProcessKey(elevated.ProcessID, elevated.SessionID, elevated.CreateTime));

        private readonly EtwLossTracker etwLoss = new EtwLossTracker();

        // Keeps a health read from counting a session again after it has been ended.
        private readonly object lossLock = new object();

        private TraceEventSession? session;
        private int state = (int)TelemetryState.NotStarted;
        private long sessionFailures;
        private long incompleteEvents;
        private long discardedOnStop;

        /// <summary>True while a trace session is assigned.</summary>
        public bool IsActive => Volatile.Read(ref this.session) != null;

        /// <summary>Starts the trace session on a background task, if none is assigned.</summary>
        public void Start()
        {
            Task.Factory.StartNew(this.Run, TaskCreationOptions.LongRunning);
        }

        /// <summary>Logs the elevated processes that can be matched to a process start.</summary>
        public void LogProcesses()
        {
            this.buffer.Flush(
                () => DateTime.Now,
                (elevated, start) => LoggingProvider.Log.ElevatedProcessDetected(elevated.ElevationType, start));
        }

        public void Stop()
        {
            TraceEventSession? current = Interlocked.Exchange(ref this.session, null);
            this.SetState(TelemetryState.Stopped);
            this.discardedOnStop += this.buffer.PendingElevated;
            if (current != null)
            {
                lock (this.lossLock)
                {
                    this.etwLoss.EndSession(ReadEventsLost(current));
                }

                try
                {
                    current.Dispose();
                }
                catch (Exception exception)
                {
                    ApplicationLog.WriteEvent(
                        string.Format("{0} exception while stopping process watcher. Message: {1}", exception.GetType().Name, exception.Message),
                        EventID.DebugMessage,
                        System.Diagnostics.EventLogEntryType.Error);
                }
            }
        }

        public TelemetryHealthSnapshot GetHealth()
        {
            lock (this.lossLock)
            {
                TraceEventSession? current = Volatile.Read(ref this.session);
                if (current != null)
                {
                    this.etwLoss.Observe(ReadEventsLost(current));
                }
            }

            return new TelemetryHealthSnapshot(
                "process_watch",
                (TelemetryState)Volatile.Read(ref this.state),
                this.etwLoss.Total,
                this.etwLoss.IsComplete,
                new TelemetryCounter("sessionFailures", Interlocked.Read(ref this.sessionFailures)),
                new TelemetryCounter("droppedProcessStarts", this.buffer.DroppedStarts),
                new TelemetryCounter("droppedElevated", this.buffer.DroppedElevated),
                new TelemetryCounter("expiredElevated", this.buffer.ExpiredElevated),
                new TelemetryCounter("unmatchedElevated", this.buffer.UnmatchedElevated),
                new TelemetryCounter("incompleteEvents", Interlocked.Read(ref this.incompleteEvents)),
                new TelemetryCounter("discardedOnStop", Interlocked.Read(ref this.discardedOnStop)));
        }

        private static long? ReadEventsLost(TraceEventSession traceSession)
        {
            try
            {
                return traceSession.EventsLost;
            }
            catch (Exception)
            {
                return null;
            }
        }

        private void SetState(TelemetryState value)
        {
            Volatile.Write(ref this.state, (int)value);
        }

        private void RecordFailure()
        {
            Interlocked.Increment(ref this.sessionFailures);
            this.SetState(TelemetryState.Failed);
        }

        private void Run()
        {
            if (this.IsActive)
            {
                return;
            }

            TraceEventSession newSession;
            try
            {
                newSession = new TraceEventSession(SessionName)
                {
                    StopOnDispose = true
                };
            }
            catch
            {
                this.RecordFailure();
                throw;
            }

            Volatile.Write(ref this.session, newSession);

            try
            {
                // Turn on the process events (includes starts and stops).
                newSession.EnableKernelProvider(KernelTraceEventParser.Keywords.Process);

                // Enable the Microsoft-Windows-Kernel-Process provider.
                newSession.EnableProvider(KernelProcessProviderGuid);

                // Ask the DynamicTraceEventParser to raise an event for all events that it knows about.
                newSession.Source.Dynamic.All += this.OnDynamicEvent;

                // Raise an event for every process start event that the kernel knows about.
                newSession.Source.Kernel.ProcessStart += this.OnKernelProcessStart;

                this.SetState(TelemetryState.Running);

                // Listen for events.
                newSession.Source.Process();
            }
            catch (Exception exception)
            {
                ApplicationLog.WriteEvent(exception.Message, EventID.DebugMessage, System.Diagnostics.EventLogEntryType.Error);
            }
            finally
            {
                // Stop() takes the session before disposing it, so still owning it here means
                // processing ended on its own.
                lock (this.lossLock)
                {
                    if (Interlocked.CompareExchange(ref this.session, null, newSession) == newSession)
                    {
                        this.etwLoss.EndSession(ReadEventsLost(newSession));
                        this.RecordFailure();
                    }
                }
            }
        }

        private void OnDynamicEvent(Microsoft.Diagnostics.Tracing.TraceEvent obj)
        {
            // TODO: Is this name the same on non-English Windows?
            if ((obj.Opcode != Microsoft.Diagnostics.Tracing.TraceEventOpcode.Start) || (string.Compare(obj.TaskName, "ProcessStart", true) != 0))
            {
                return;
            }

            // TODO: Are these strings the same on non-English Windows?
            int index = obj.PayloadIndex("ProcessTokenIsElevated");
            if (index < 0)
            {
                // Elevation is unknown for this process, so it cannot be logged as elevated.
                Interlocked.Increment(ref this.incompleteEvents);
                return;
            }

            if ((int)obj.PayloadValue(index) != 1)
            {
                return;
            }

            bool incomplete = false;
            ElevatedProcessInformation elevatedProcess = new ElevatedProcessInformation
            {
                ProcessID = int.MinValue
            };

            // TODO: Are these strings the same on non-English Windows?
            index = obj.PayloadIndex("ProcessID");
            if (index >= 0)
            {
                elevatedProcess.ProcessID = (int)obj.PayloadValue(index);
            }
            else
            {
                incomplete = true;
            }

            // TODO: Are these strings the same on non-English Windows?
            index = obj.PayloadIndex("ProcessTokenElevationType");
            if (index >= 0)
            {
                elevatedProcess.ElevationType = (TokenElevationType)(int)obj.PayloadValue(index);
            }
            else
            {
                incomplete = true;
            }

            // TODO: Are these strings the same on non-English Windows?
            index = obj.PayloadIndex("SessionID");
            if (index >= 0)
            {
                elevatedProcess.SessionID = (int)obj.PayloadValue(index);
            }
            else
            {
                incomplete = true;
            }

            // TODO: Are these strings the same on non-English Windows?
            index = obj.PayloadIndex("CreateTime");
            if (index >= 0)
            {
                elevatedProcess.CreateTime = (DateTime)obj.PayloadValue(index);
            }
            else
            {
                incomplete = true;
            }

            if (incomplete)
            {
                Interlocked.Increment(ref this.incompleteEvents);
            }

            // Determine whether the process should be logged. It should be logged if
            // 1. The process logging setting is set to always, or
            // 2. The process logging is set to "Only When Admin" and the user is in the admins group.
            bool processShouldBeLogged = (Settings.LogElevatedProcesses == ElevatedProcessLogging.Always);
            if (Settings.LogElevatedProcesses == ElevatedProcessLogging.OnlyWhenAdmin)
            {
                processShouldBeLogged = new AdminGroupManipulator().UserSessionIsInList(elevatedProcess.SessionID);
            }

            if (processShouldBeLogged)
            {
                this.buffer.AddElevated(elevatedProcess);
            }
        }

        private void OnKernelProcessStart(ProcessTraceData processInfo)
        {
            if (processInfo.Opcode != Microsoft.Diagnostics.Tracing.TraceEventOpcode.Start)
            {
                return;
            }

            ProcessInformation startedProcess = new ProcessInformation()
            {
                CommandLine = processInfo.CommandLine,
                ImageFileName = processInfo.ImageFileName,
                ProcessID = processInfo.ProcessID,
                SessionID = processInfo.SessionID,
                CreateTime = processInfo.TimeStamp,
            };

            SecurityIdentifier sid = LsaLogonSessions.LogonSessions.GetSidForSessionId(startedProcess.SessionID);
            startedProcess.UserSIDString = sid?.Value ?? UnknownValue;

            this.buffer.AddStart(startedProcess);
        }
    }
}
