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

namespace Sudolet.Uac.Telemetry
{
    using System;
    using System.Collections.Generic;
    using System.Threading;

    /// <summary>The fields used to match an elevated-token event to its process start.</summary>
    public readonly struct ProcessKey
    {
        public ProcessKey(int processId, int sessionId, DateTime createTime)
        {
            this.ProcessId = processId;
            this.SessionId = sessionId;
            this.CreateTime = createTime;
        }

        public int ProcessId { get; }

        public int SessionId { get; }

        public DateTime CreateTime { get; }
    }

    /// <summary>
    /// Bounded, thread-safe correlation of process starts with elevated-token events. Everything
    /// discarded without producing a match is counted, except ordinary process starts ageing out.
    /// </summary>
    public sealed class ProcessCorrelationBuffer<TStart, TElevated>
        where TStart : class
        where TElevated : class
    {
        public const int DefaultMaximumStarts = 16384;
        public const int DefaultMaximumElevated = 1024;

        private readonly object sync = new object();
        private readonly List<TStart> starts = new List<TStart>();
        private readonly Queue<TElevated> elevated = new Queue<TElevated>();
        private readonly Func<TStart, ProcessKey> startKey;
        private readonly Func<TElevated, ProcessKey> elevatedKey;
        private readonly int maximumStarts;
        private readonly int maximumElevated;
        private long droppedStarts;
        private long droppedElevated;
        private long expiredElevated;
        private long unmatchedElevated;

        public ProcessCorrelationBuffer(
            Func<TStart, ProcessKey> startKey,
            Func<TElevated, ProcessKey> elevatedKey,
            int maximumStarts = DefaultMaximumStarts,
            int maximumElevated = DefaultMaximumElevated)
        {
            this.startKey = startKey ?? throw new ArgumentNullException(nameof(startKey));
            this.elevatedKey = elevatedKey ?? throw new ArgumentNullException(nameof(elevatedKey));
            this.maximumStarts = maximumStarts;
            this.maximumElevated = maximumElevated;
        }

        /// <summary>Process starts rejected because the buffer was full.</summary>
        public long DroppedStarts => Interlocked.Read(ref this.droppedStarts);

        /// <summary>Elevated events rejected because the queue was full.</summary>
        public long DroppedElevated => Interlocked.Read(ref this.droppedElevated);

        /// <summary>Elevated events that were too old to correlate when flushed.</summary>
        public long ExpiredElevated => Interlocked.Read(ref this.expiredElevated);

        /// <summary>Elevated events flushed with no matching process start.</summary>
        public long UnmatchedElevated => Interlocked.Read(ref this.unmatchedElevated);

        public int PendingElevated
        {
            get
            {
                lock (this.sync)
                {
                    return this.elevated.Count;
                }
            }
        }

        public void AddStart(TStart start)
        {
            lock (this.sync)
            {
                if (this.starts.Count < this.maximumStarts)
                {
                    this.starts.Add(start);
                }
                else
                {
                    Interlocked.Increment(ref this.droppedStarts);
                }
            }
        }

        public void AddElevated(TElevated item)
        {
            lock (this.sync)
            {
                if (this.elevated.Count < this.maximumElevated)
                {
                    this.elevated.Enqueue(item);
                }
                else
                {
                    Interlocked.Increment(ref this.droppedElevated);
                }
            }
        }

        /// <summary>
        /// Drops process starts older than two minutes, then drains the elevated queue. Events
        /// under 60 seconds old are reported to <paramref name="onMatch"/> for each matching start.
        /// </summary>
        public void Flush(Func<DateTime> now, Action<TElevated, TStart> onMatch)
        {
            if (now == null)
            {
                throw new ArgumentNullException(nameof(now));
            }

            if (onMatch == null)
            {
                throw new ArgumentNullException(nameof(onMatch));
            }

            lock (this.sync)
            {
                this.starts.RemoveAll(start => now().Subtract(this.startKey(start).CreateTime).TotalMinutes > 2);

                while (this.elevated.Count > 0)
                {
                    TElevated next = this.elevated.Dequeue();
                    ProcessKey key = this.elevatedKey(next);
                    if (now().Subtract(key.CreateTime).TotalSeconds >= 60)
                    {
                        Interlocked.Increment(ref this.expiredElevated);
                        continue;
                    }

                    List<TStart> matches = this.starts.FindAll(start =>
                    {
                        ProcessKey candidate = this.startKey(start);
                        return candidate.ProcessId == key.ProcessId && candidate.SessionId == key.SessionId;
                    });
                    if (matches.Count == 0)
                    {
                        Interlocked.Increment(ref this.unmatchedElevated);
                        continue;
                    }

                    foreach (TStart match in matches)
                    {
                        onMatch(next, match);
                    }
                }
            }
        }
    }
}
