using System;
using System.ComponentModel;
using System.Collections.Concurrent;
using System.Collections.Generic;
using Cda.Core.Engine;
using System.Runtime.InteropServices;

namespace Cda.Core.Process
{
    /// <summary>
    /// Suspends a target process for a short code-patching critical section.
    /// Process suspension is used instead of a one-time thread snapshot so a
    /// concurrently-created thread cannot run through a partially written detour.
    /// </summary>
    public sealed class ThreadSuspender : IDisposable
    {
        private static readonly ConcurrentDictionary<int, ThreadSuspender> Pending = new();
        private readonly int _pid;
        private List<ulong>? _instructionPointers;
        public static bool HasPendingResumes => !Pending.IsEmpty;
        private IntPtr _process;
        private bool _suspended;
        private readonly Func<IntPtr, int> _resume = NativeMethods.NtResumeProcess;
        public bool ResumeFailed { get; private set; }

        public ThreadSuspender(int pid)
        {
            if (Pending.TryGetValue(pid, out var previous)) previous.Dispose();
            _pid = pid;
            _process = NativeMethods.OpenProcess(
                NativeMethods.ProcessAccess.SuspendResume |
                NativeMethods.ProcessAccess.QueryLimitedInformation,
                false, pid);
            if (_process == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    $"Could not open target process {pid} for suspension.");

            int status = NativeMethods.NtSuspendProcess(_process);
            if (status != 0)
            {
                uint error = NativeMethods.RtlNtStatusToDosError(status);
                NativeMethods.CloseHandle(_process);
                _process = IntPtr.Zero;
                throw new Win32Exception(unchecked((int)error),
                    $"Could not suspend target process {pid} (NTSTATUS 0x{status:X8}).");
            }
            _suspended = true;
        }

        internal ThreadSuspender(int pid, Func<IntPtr, int> resume) : this(pid) => _resume = resume;

        // Kept for diagnostic compatibility with the former per-thread
        // implementation. A process-level suspension is one owned operation.
        public int Count => _suspended ? 1 : 0;

        public void Dispose()
        {
            if (_process == IntPtr.Zero) return;
            if (_suspended)
            {
                int status = _resume(_process);
                for (int retry = 0; status != 0 && retry < 3; retry++)
                {
                    System.Threading.Thread.Sleep(5);
                    status = _resume(_process);
                }
                bool exited = NativeMethods.GetExitCodeProcess(_process, out uint exit) && exit != NativeMethods.STILL_ACTIVE;
                ResumeFailed = status != 0 && !exited;
                if (ResumeFailed)
                {
                    Pending[_pid] = this;
                    throw new Win32Exception((int)NativeMethods.RtlNtStatusToDosError(status),
                        $"Could not resume target {_pid}; its suspension is retained for retry.");
                }
                _suspended = false;
            }

            Pending.TryRemove(_pid, out _);
            try { NativeMethods.CloseHandle(_process); } catch { }
            _process = IntPtr.Zero;
            GC.SuppressFinalize(this);
        }

        public static void RetryPendingResumes()
        {
            var errors = new List<Exception>();
            foreach (var owner in Pending.Values)
                try { owner.Dispose(); } catch (Exception ex) { errors.Add(ex); }
            if (errors.Count > 0) throw new AggregateException("Target resume failed; retry Stop.", errors);
        }

        /// <summary>Refuse a splice that would resume a thread inside rewritten bytes.</summary>
        public void EnsurePatchSafe(ulong address, int length, bool is64Bit)
        {
            if (!_suspended) throw new InvalidOperationException("A patch requires a suspended target.");
            _instructionPointers ??= ReadInstructionPointers(is64Bit);
            foreach (ulong ip in _instructionPointers)
                if (ip > address && ip - address < (ulong)length)
                    throw new InvalidOperationException($"A thread is inside the patch at 0x{ip:X}; retry after it leaves the prologue.");
        }

        private List<ulong> ReadInstructionPointers(bool is64Bit)
        {
            var result = new List<ulong>();
            IntPtr snapshot = NativeMethods.CreateToolhelp32Snapshot(NativeMethods.TH32CS_SNAPTHREAD, 0);
            if (snapshot == NativeMethods.INVALID_HANDLE_VALUE) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var entry = new NativeMethods.THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<NativeMethods.THREADENTRY32>() };
                if (!NativeMethods.Thread32First(snapshot, ref entry)) throw new Win32Exception(Marshal.GetLastWin32Error());
                do
                {
                    if (entry.th32OwnerProcessID != (uint)_pid) continue;
                    IntPtr thread = NativeMethods.OpenThread(NativeMethods.THREAD_GET_CONTEXT, false, entry.th32ThreadID);
                    if (thread == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                    try
                    {
                        using var context = ThreadContext.Capture(thread, !is64Bit);
                        if (context == null) throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot verify a suspended instruction pointer.");
                        result.Add(context.InstructionPointer);
                    }
                    finally { NativeMethods.CloseHandle(thread); }
                } while (NativeMethods.Thread32Next(snapshot, ref entry));
                if (Marshal.GetLastWin32Error() != 18) throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            finally { NativeMethods.CloseHandle(snapshot); }
            return result;
        }

        ~ThreadSuspender()
        {
            try { Dispose(); } catch { /* retained by Pending for retry */ }
        }
    }
}
