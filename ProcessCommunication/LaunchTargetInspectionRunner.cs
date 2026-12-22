namespace Sudolet
{
    using System;
    using System.IO;
    using System.IO.Pipes;
    using System.Runtime.InteropServices;
    using System.Threading;
    using System.Threading.Tasks;
    using Microsoft.Win32.SafeHandles;
    using Sudolet.Targeting;

    /// <summary>
    /// Runs bounded target inspection on a worker: file open happens under the
    /// captured caller token, then the worker reverts and hashes/verifies the retained
    /// handle as SYSTEM. OS calls that block cannot be force-cancelled; concurrency
    /// and timeout bounds keep them from tying up pipe handlers indefinitely.
    /// </summary>
    internal sealed class LaunchTargetInspectionRunner
    {
        public const int MaximumConcurrentInspections = 4;
        private const uint DuplicateSameAccess = 0x00000002;

        private readonly CancellationToken shutdownToken;
        private readonly TimeSpan timeout;
        private readonly Func<SafePipeHandle, string, CancellationToken, LaunchTargetInspection> workerOverride;
        private int activeInspections;
        private long abandonedInspections;

        internal LaunchTargetInspectionRunner(CancellationToken shutdownToken)
            : this(shutdownToken, LaunchTargetInspector.DefaultTimeout, null)
        {
        }

        internal LaunchTargetInspectionRunner(
            CancellationToken shutdownToken,
            TimeSpan timeout,
            Func<SafePipeHandle, string, CancellationToken, LaunchTargetInspection> workerOverride)
        {
            if (timeout <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(timeout));
            }

            this.shutdownToken = shutdownToken;
            this.timeout = timeout;
            this.workerOverride = workerOverride;
        }

        public long AbandonedInspections => Interlocked.Read(ref this.abandonedInspections);

        public int ActiveInspections => Volatile.Read(ref this.activeInspections);

        public async Task<LaunchTargetInspection> InspectAsync(NamedPipeServerStream pipe, string normalizedPath)
        {
            if (Interlocked.Increment(ref this.activeInspections) > MaximumConcurrentInspections)
            {
                Interlocked.Decrement(ref this.activeInspections);
                return LaunchTargetInspection.Failure(normalizedPath, "busy");
            }

            bool handedOff = false;
            SafePipeHandle pendingHandle = null;
            try
            {
                if (this.shutdownToken.IsCancellationRequested)
                {
                    return LaunchTargetInspection.Failure(normalizedPath, "service_stopping");
                }

                if (!TryDuplicatePipe(pipe.SafePipeHandle, out IntPtr duplicatedHandle))
                {
                    return LaunchTargetInspection.Failure(normalizedPath, "inspection_unavailable");
                }

                pendingHandle = new SafePipeHandle(duplicatedHandle, ownsHandle: true);
                CancellationTokenSource timeoutSource = new CancellationTokenSource(this.timeout);
                CancellationTokenSource linkedSource = CancellationTokenSource.CreateLinkedTokenSource(timeoutSource.Token, this.shutdownToken);
                SafePipeHandle workerHandle = pendingHandle;
                Task<LaunchTargetInspection> worker = Task.Run(
                    () => this.RunWorker(workerHandle, normalizedPath, linkedSource.Token),
                    CancellationToken.None);
                handedOff = true;
                pendingHandle = null;
                _ = worker.ContinueWith(
                    _ =>
                    {
                        linkedSource.Dispose();
                        timeoutSource.Dispose();
                    },
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);

                try
                {
                    return await worker.WaitAsync(this.timeout, this.shutdownToken).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    Interlocked.Increment(ref this.abandonedInspections);
                    return LaunchTargetInspection.Failure(normalizedPath, "timeout");
                }
                catch (OperationCanceledException)
                {
                    return LaunchTargetInspection.Failure(
                        normalizedPath,
                        this.shutdownToken.IsCancellationRequested ? "service_stopping" : "timeout");
                }
                catch (Exception exception)
                {
                    System.Diagnostics.Debug.WriteLine("Launch target inspection worker failed: " + exception.GetType().Name);
                    return LaunchTargetInspection.Failure(normalizedPath, "inspection_failed");
                }
            }
            finally
            {
                pendingHandle?.Dispose();
                if (!handedOff)
                {
                    Interlocked.Decrement(ref this.activeInspections);
                }
            }
        }

        private LaunchTargetInspection RunWorker(SafePipeHandle pipeHandle, string normalizedPath, CancellationToken cancellationToken)
        {
            using (pipeHandle)
            {
                try
                {
                    if (this.workerOverride != null)
                    {
                        return this.workerOverride(pipeHandle, normalizedPath, cancellationToken);
                    }

                    return InspectUnderCallerToken(pipeHandle, normalizedPath, cancellationToken);
                }
                catch (Exception exception)
                {
                    System.Diagnostics.Debug.WriteLine("Launch target inspection failed: " + exception.GetType().Name);
                    return LaunchTargetInspection.Failure(normalizedPath, "inspection_failed");
                }
                finally
                {
                    Interlocked.Decrement(ref this.activeInspections);
                }
            }
        }

        private static LaunchTargetInspection InspectUnderCallerToken(SafePipeHandle pipeHandle, string normalizedPath, CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return LaunchTargetInspection.Failure(normalizedPath, "timeout");
            }

            bool impersonating = false;
            try
            {
                if (!ImpersonateNamedPipeClient(pipeHandle))
                {
                    return LaunchTargetInspection.Failure(normalizedPath, "inspection_unavailable");
                }

                impersonating = true;
                SafeFileHandle fileHandle = OpenTargetFile(normalizedPath, out string openError);
                if (fileHandle == null)
                {
                    return LaunchTargetInspection.Failure(normalizedPath, openError);
                }

                if (!RevertToSelf())
                {
                    Environment.FailFast("Sudolet failed to revert client impersonation.");
                }

                impersonating = false;
                using (fileHandle)
                {
                    return LaunchTargetInspector.InspectOpenedFile(normalizedPath, fileHandle, cancellationToken);
                }
            }
            finally
            {
                if (impersonating && !RevertToSelf())
                {
                    Environment.FailFast("Sudolet failed to revert client impersonation.");
                }
            }
        }

        private static SafeFileHandle OpenTargetFile(string normalizedPath, out string error)
        {
            error = string.Empty;
            try
            {
                return File.OpenHandle(normalizedPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            }
            catch (Exception exception) when (exception is FileNotFoundException || exception is DirectoryNotFoundException)
            {
                error = "not_found";
            }
            catch (Exception exception) when (exception is UnauthorizedAccessException || exception is IOException)
            {
                error = "target_unreadable";
            }
            catch (Exception exception) when (exception is ArgumentException || exception is NotSupportedException)
            {
                error = "unsupported_path";
            }

            return null;
        }

        private static bool TryDuplicatePipe(SafePipeHandle sourceHandle, out IntPtr duplicatedHandle)
        {
            duplicatedHandle = IntPtr.Zero;
            if (sourceHandle == null || sourceHandle.IsInvalid || sourceHandle.IsClosed)
            {
                return false;
            }

            return DuplicateHandle(
                GetCurrentProcess(),
                sourceHandle,
                GetCurrentProcess(),
                out duplicatedHandle,
                0,
                false,
                DuplicateSameAccess);
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool ImpersonateNamedPipeClient(SafePipeHandle hNamedPipe);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool RevertToSelf();

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DuplicateHandle(
            IntPtr hSourceProcessHandle,
            SafePipeHandle hSourceHandle,
            IntPtr hTargetProcessHandle,
            out IntPtr lpTargetHandle,
            uint dwDesiredAccess,
            bool bInheritHandle,
            uint dwOptions);
    }
}
