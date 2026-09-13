using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Cda.Core.Cpu;
using Cda.Core.Engine;
using Cda.Core.Process;
using Xunit;

namespace Cda.Core.Tests;

public sealed class CaptureSafetyTests
{
    [Fact]
    public void PatchCannotReplaceBytesContainingASuspendedInstructionPointer()
    {
        using var target = new FrozenTarget();
        using var process = System.Diagnostics.Process.GetProcessById(target.Pid);
        uint tid = (uint)process.Threads[0].Id;
        IntPtr thread = NativeMethods.OpenThread(NativeMethods.THREAD_GET_CONTEXT, false, tid);
        Assert.NotEqual(IntPtr.Zero, thread);
        try
        {
            using var context = ThreadContextX64.Capture(thread);
            Assert.NotNull(context);
            using var suspension = new ThreadSuspender(target.Pid);
            Assert.Throws<InvalidOperationException>(() => suspension.EnsurePatchSafe(context!.Rip - 1, 8, true));
            suspension.EnsurePatchSafe(context!.Rip, 8, true); // exact entry is a valid boundary
        }
        finally { NativeMethods.CloseHandle(thread); }
    }

    [Fact]
    public void FailedResumeRetainsItsHandleAndCanBeRetried()
    {
        using var target = new FrozenTarget();
        bool allowResume = false;
        var suspension = new ThreadSuspender(target.Pid, handle => allowResume
            ? NativeMethods.NtResumeProcess(handle) : unchecked((int)0xC0000022));
        try
        {
            Assert.Throws<System.ComponentModel.Win32Exception>(suspension.Dispose);
            Assert.True(suspension.ResumeFailed);
            Assert.Equal(1, suspension.Count);
            Assert.True(ThreadSuspender.HasPendingResumes);
            allowResume = true;
            ThreadSuspender.RetryPendingResumes();
            Assert.False(suspension.ResumeFailed);
            Assert.Equal(0, suspension.Count);
            Assert.False(ThreadSuspender.HasPendingResumes);
        }
        finally { allowResume = true; suspension.Dispose(); }
    }

    [Fact]
    public void ChangedIatDestinationIsRejectedWithoutMutatingTheSlot()
    {
        var memory = new TestMemory();
        ulong slot = memory.Allocate(8, false);
        memory.Write(slot, BitConverter.GetBytes(0x4000UL));
        Assert.False(IatHook.TryInstall(memory, slot, 0x5000, true, out var hook, out _, expectedTarget: 0x3000));
        Assert.Null(hook);
        byte[] pointer = new byte[8];
        memory.Read(slot, pointer);
        Assert.Equal(0x4000UL, BitConverter.ToUInt64(pointer));
    }

    [Fact]
    public void FailedHookCleanupIsRetainedUntilRestorationSucceeds()
    {
        using var target = new FrozenTarget();
        using var process = TargetProcess.Attach(target.Pid);
        var memory = new TestMemory();
        var buffer = CaptureBuffer.Create(memory, 256, CaptureStub.RecordSize(4));
        var session = new CaptureSession(process, memory, buffer, 4);
        ulong entry = memory.Allocate(64, true);
        memory.Write(entry, new byte[] { 0xB8, 0x34, 0x12, 0, 0, 0xC3 });
        var hook = InlineHook.Install(CpuArchitectures.For(true), memory, entry, 0x1000000);
        var hooks = (List<InlineHook>)typeof(CaptureSession).GetField("_hooks", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(session)!;
        hooks.Add(hook);
        memory.FailProtectionAt = entry;
        try
        {
            Assert.Throws<AggregateException>(session.Dispose);
            Assert.True(session.IsTargetAlive);
            Assert.True(hook.IsActive);
            Assert.True(CaptureSession.HasFailedCleanup);
            memory.FailProtectionAt = 0;
            CaptureSession.RetryFailedCleanup();
            Assert.False(hook.IsActive);
            Assert.Equal(0, session.HookedCount);
            Assert.False(CaptureSession.HasFailedCleanup);
        }
        finally { memory.FailProtectionAt = 0; session.Dispose(); }
    }

    [Fact]
    public async Task StopWaitsForAnAdmittedWriterAndDrainsItsRecord()
    {
        using var target = new FrozenTarget();
        using var process = TargetProcess.Attach(target.Pid);
        var memory = new TestMemory();
        var buffer = CaptureBuffer.Create(memory, 256, CaptureStub.RecordSize(4));
        using var session = new CaptureSession(process, memory, buffer, 4);
        memory.Write(buffer.ControlAddress + CaptureBuffer.WriterGateOffset, BitConverter.GetBytes(1u));
        var writer = Task.Run(() =>
        {
            Thread.Sleep(75);
            Publish(memory, buffer, 1234);
            memory.Write(buffer.ControlAddress + CaptureBuffer.WriterGateOffset, BitConverter.GetBytes(0u));
        });
        var tail = session.StopAndDrain();
        await writer;
        Assert.Single(tail);
        Assert.Equal(0x1234UL, tail[0].Destination);
        byte[] enabled = new byte[4];
        memory.Read(buffer.ControlAddress + CaptureBuffer.EnabledOffset, enabled);
        Assert.Equal(0u, BitConverter.ToUInt32(enabled));
    }

    [Fact]
    public void RefocusedSessionKeepsTheOriginalTimeOrigin()
    {
        using var target = new FrozenTarget();
        var firstMemory = new TestMemory();
        var firstBuffer = CaptureBuffer.Create(firstMemory, 256, CaptureStub.RecordSize(4));
        using var first = new CaptureSession(TargetProcess.Attach(target.Pid), firstMemory, firstBuffer, 4);
        Publish(firstMemory, firstBuffer, 1000);
        var initial = Assert.Single(first.Poll());
        ulong? origin = first.TimestampOrigin;
        first.Dispose();
        var nextMemory = new TestMemory();
        var nextBuffer = CaptureBuffer.Create(nextMemory, 256, CaptureStub.RecordSize(4));
        using var next = new CaptureSession(TargetProcess.Attach(target.Pid), nextMemory, nextBuffer, 4);
        next.ContinueTimeline(origin);
        Publish(nextMemory, nextBuffer, 2000);
        var later = Assert.Single(next.Poll());
        Assert.Equal(0, initial.Time);
        Assert.True(later.Time > initial.Time);
    }

    private static void Publish(TestMemory memory, CaptureBuffer buffer, ulong timestamp)
    {
        byte[] bytes = new byte[buffer.RecordSize];
        BitConverter.GetBytes(timestamp).CopyTo(bytes, 0);
        BitConverter.GetBytes(0x1234UL).CopyTo(bytes, 16);
        BitConverter.GetBytes(4u).CopyTo(bytes, 32);
        BitConverter.GetBytes(uint.MaxValue).CopyTo(bytes, bytes.Length - 4);
        memory.Write(buffer.DataAddress, bytes);
        memory.Write(buffer.ControlAddress + 8, BitConverter.GetBytes(1u));
    }

    private sealed class FrozenTarget : IDisposable
    {
        private readonly SuspendedProcess _process = SuspendedProcess.Create(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"), hidden: true);
        public int Pid => _process.Pid;
        public void Dispose() { TargetProcess.Kill(Pid); _process.Dispose(); }
    }

    private sealed class TestMemory : ICodeMemory
    {
        private readonly Dictionary<ulong, byte[]> _regions = new();
        private readonly object _gate = new();
        private ulong _next = 0x10000;
        public ulong FailProtectionAt;
        public bool Is64Bit => true;
        public ulong Allocate(int size, bool executable)
        {
            lock (_gate) { ulong address = _next; _next += (ulong)size + 0x100; _regions.Add(address, new byte[size]); return address; }
        }
        public ulong AllocateNear(int size, ulong near) => Allocate(size, true);
        public bool ReleaseNear(ulong address, int size) => false;
        public int Read(ulong address, Span<byte> buffer)
        {
            lock (_gate)
                foreach (var region in _regions)
                {
                    if (address < region.Key || address - region.Key >= (ulong)region.Value.Length) continue;
                    int offset = (int)(address - region.Key), count = Math.Min(buffer.Length, region.Value.Length - offset);
                    region.Value.AsSpan(offset, count).CopyTo(buffer); return count;
                }
            return 0;
        }
        public void Write(ulong address, ReadOnlySpan<byte> bytes)
        {
            lock (_gate)
                foreach (var region in _regions)
                {
                    if (address < region.Key || address - region.Key >= (ulong)region.Value.Length) continue;
                    bytes.CopyTo(region.Value.AsSpan((int)(address - region.Key))); return;
                }
            throw new InvalidOperationException("Unmapped test address.");
        }
        public uint Protect(ulong address, int size, uint protection)
        {
            if (address == FailProtectionAt) throw new InvalidOperationException("Injected protection failure.");
            return 0x40;
        }
        public void Flush(ulong address, int size) { }
    }
}
