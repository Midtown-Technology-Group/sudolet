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

        private readonly SemaphoreSlim concurrency = new SemaphoreSlim(MaximumConcurrentInspections, MaximumConcurrentInspections);
        private readonly CancellationToken shutdownToken;
        private long abandonedInspections;

        public LaunchTargetInspectionRunner(CancellationToken shutdownToken)
        {
            this.shutdownToken = shutdownToken;
        }

        public long AbandonedInspections => Interlocked.Read(ref this.abandonedInspections);

        public int ActiveInspections => MaximumConcurrentInspections - this.concurrency.CurrentCount;

        public async Task<LaunchTargetInspection> InspectAsync(NamedPipeServerStream pipe, string normalizedPath)
        {
            if (!this.concurrency.Wait(0))
            {
                return LaunchTargetInspection.Failure(normalizedPath, "busy");
            }

            if (this.shutdownToken.IsCancellationRequested)
            {
                this.concurrency.Release();
                return LaunchTargetInspection.Failure(normalizedPath, "service_stopping");
            }

            if (!TryDuplicatePipe(pipe, out IntPtr duplicatedHandle))
            {
                this.concurrency.Release();
                return LaunchTargetInspection.Failure(normalizedPath, "inspection_unavailable");
            }

            CancellationTokenSource timeoutSource = new CancellationTokenSource(LaunchTargetInspector.DefaultTimeout);
            CancellationTokenSource linkedSource = CancellationTokenSource.CreateLinkedTokenSource(timeoutSource.Token, this.shutdownToken);
            Task<LaunchTargetInspection> worker = Task.Run(() => this.RunWorker(duplicatedHandle, normalizedPath, linkedSource.Token));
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
                return await worker.WaitAsync(LaunchTargetInspector.DefaultTimeout, this.shutdownToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                timeoutSource.Cancel();
                Interlocked.Increment(ref this.abandonedInspections);
                return LaunchTargetInspection.Failure(normalizedPath, "timeout");
            }
            catch (OperationCanceledException)
            {
                timeoutSource.Cancel();
                return LaunchTargetInspection.Failure(
                    normalizedPath,
                    this.shutdownToken.IsCancellationRequested ? "service_stopping" : "timeout");
            }
            catch (Exception exception)
            {
                timeoutSource.Cancel();
                System.Diagnostics.Debug.WriteLine("Launch target inspection worker failed: " + exception.GetType().Name);
                return LaunchTargetInspection.Failure(normalizedPath, "inspection_failed");
            }
        }

        private LaunchTargetInspection RunWorker(IntPtr duplicatedHandle, string normalizedPath, CancellationToken cancellationToken)
        {
            using (SafePipeHandle pipeHandle = new SafePipeHandle(duplicatedHandle, ownsHandle: true))
            {
                try
                {
                    return this.InspectUnderCallerToken(pipeHandle, normalizedPath, cancellationToken);
                }
                catch (Exception exception)
                {
                    System.Diagnostics.Debug.WriteLine("Launch target inspection failed: " + exception.GetType().Name);
                    return LaunchTargetInspection.Failure(normalizedPath, "inspection_failed");
                }
                finally
                {
                    this.concurrency.Release();
                }
            }
        }

        private LaunchTargetInspection InspectUnderCallerToken(SafePipeHandle pipeHandle, string normalizedPath, CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return LaunchTargetInspection.Failure(normalizedPath, "timeout");
            }

            bool impersonating = false;
            try
            {
                if (!ImpersonateNamedPipeClient(pipeHandle.DangerousGetHandle()))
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

        private static bool TryDuplicatePipe(NamedPipeServerStream pipe, out IntPtr duplicatedHandle)
        {
            duplicatedHandle = IntPtr.Zero;
            if (pipe == null || pipe.SafePipeHandle.IsInvalid)
            {
                return false;
            }

            return DuplicateHandle(
                GetCurrentProcess(),
                pipe.SafePipeHandle.DangerousGetHandle(),
                GetCurrentProcess(),
                out duplicatedHandle,
                0,
                false,
                DuplicateSameAccess);
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool ImpersonateNamedPipeClient(IntPtr hNamedPipe);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool RevertToSelf();

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DuplicateHandle(
            IntPtr hSourceProcessHandle,
            IntPtr hSourceHandle,
            IntPtr hTargetProcessHandle,
            out IntPtr lpTargetHandle,
            uint dwDesiredAccess,
            bool bInheritHandle,
            uint dwOptions);
    }
}
