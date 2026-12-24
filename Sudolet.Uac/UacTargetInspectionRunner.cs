namespace Sudolet.Uac
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Runs UAC target inspection off the event worker with a bounded timeout and
    /// a cap on inspections that outlive their timeout. OS open/verification calls
    /// cannot be force-cancelled, so the cap bounds stuck work; the cancellation
    /// token still stops cooperative hashing and releases the slot when the call
    /// eventually returns.
    /// </summary>
    public sealed class UacTargetInspectionRunner
    {
        public const int MaximumAbandonedInspections = 8;
        public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(5);

        private readonly TimeSpan timeout;
        private readonly Func<string, CancellationToken, UacTargetInspection> inspector;
        private readonly int maximumAbandonedInspections;
        private long abandonedInspections;

        public UacTargetInspectionRunner(
            TimeSpan? timeout = null,
            Func<string, CancellationToken, UacTargetInspection>? inspector = null,
            int maximumAbandonedInspections = MaximumAbandonedInspections)
        {
            TimeSpan value = timeout ?? DefaultTimeout;
            if (value <= TimeSpan.Zero || value.TotalMilliseconds > int.MaxValue)
            {
                throw new ArgumentOutOfRangeException(nameof(timeout));
            }

            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumAbandonedInspections);
            this.timeout = value;
            this.inspector = inspector ?? UacTargetInspector.Inspect;
            this.maximumAbandonedInspections = maximumAbandonedInspections;
        }

        public long AbandonedInspections => Interlocked.Read(ref this.abandonedInspections);

        public async Task<UacTargetInspection> InspectAsync(string targetPath, CancellationToken stopToken)
        {
            if (this.AbandonedInspections >= this.maximumAbandonedInspections)
            {
                return UacTargetInspection.Failure("busy");
            }

            CancellationTokenSource timeoutSource = new CancellationTokenSource(this.timeout);
            CancellationTokenSource linkedSource = CancellationTokenSource.CreateLinkedTokenSource(timeoutSource.Token, stopToken);
            Task<UacTargetInspection> inspectTask = Task.Run(
                () => this.inspector(targetPath, linkedSource.Token),
                CancellationToken.None);
            object abandonmentGate = new object();
            bool countedAbandoned = false;
            bool inspectionFinished = false;
            _ = inspectTask.ContinueWith(
                finishedTask =>
                {
                    _ = finishedTask.Exception;
                    lock (abandonmentGate)
                    {
                        inspectionFinished = true;
                        if (countedAbandoned)
                        {
                            Interlocked.Decrement(ref this.abandonedInspections);
                        }
                    }

                    linkedSource.Dispose();
                    timeoutSource.Dispose();
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);

            try
            {
                return await inspectTask.WaitAsync(this.timeout, stopToken).ConfigureAwait(false)
                    ?? UacTargetInspection.Failure("error");
            }
            catch (TimeoutException)
            {
                lock (abandonmentGate)
                {
                    if (!inspectionFinished)
                    {
                        countedAbandoned = true;
                        Interlocked.Increment(ref this.abandonedInspections);
                    }
                }

                return UacTargetInspection.Failure("timeout");
            }
            catch (OperationCanceledException) when (stopToken.IsCancellationRequested)
            {
                lock (abandonmentGate)
                {
                    if (!inspectionFinished)
                    {
                        countedAbandoned = true;
                        Interlocked.Increment(ref this.abandonedInspections);
                    }
                }

                throw;
            }
            catch (OperationCanceledException)
            {
                return UacTargetInspection.Failure("timeout");
            }
            catch (Exception)
            {
                return UacTargetInspection.Failure("error");
            }
        }
    }
}
