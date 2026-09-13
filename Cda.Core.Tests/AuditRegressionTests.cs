using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Cda.Core.Engine;
using Cda.Core.Model;
using Cda.Core.Memory;
using Cda.Core.Pe;
using Cda.Core.Process;
using Iced.Intel;
using Xunit;

namespace Cda.Core.Tests;

public sealed class AuditRegressionTests
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate ulong NativeCall(ulong value, ulong inverse, ulong constant, ulong other);

    [Fact]
    public void ContendedPublishersNeverMixPayloadsAndDisabledCapturePreservesExecution()
    {
        using var memory = new LocalCodeMemory();
        int stride = CaptureStub.RecordSize(4);
        var ring = CaptureBuffer.Create(memory, 256, stride);
        ulong body = memory.Allocate(64, true);
        memory.Write(body, new byte[] { 0x48, 0x89, 0xC8, 0xC3 }); // mov rax, rcx; ret
        memory.Flush(body, 4);
        ulong stub = memory.Allocate(CaptureStub.MaxCodeBytes, true);
        byte[] code = CaptureStub.Build(true, stub, body, ring.ControlAddress, ring.DataAddress, body, 4, ring.SlotCount);
        Assert.True(code.Length <= CaptureStub.MaxCodeBytes);
        memory.Write(stub, code);
        memory.Flush(stub, code.Length);
        var call = Marshal.GetDelegateForFunctionPointer<NativeCall>((IntPtr)(long)stub);
        const int workers = 8, calls = 20000;
        Parallel.For(0, workers, worker =>
        {
            for (int i = 1; i <= calls; i++)
            {
                ulong value = (ulong)(worker * calls + i);
                Assert.Equal(value, call(value, ~value, 0x12345678, value ^ 0xFEEDUL));
            }
        });
        Assert.False(ring.HasActiveWriter(memory));
        uint claims = ring.ReadClaimSeq(memory);
        Assert.Equal((uint)(workers * calls), claims + ring.ReadContentionDrops(memory));
        uint cursor = 0;
        var records = RingBufferReader.Decode(ring.DrainSince(memory, ref cursor, out _), stride, 0, 1);
        Assert.NotEmpty(records);
        foreach (var record in records)
        {
            Assert.Equal(body, record.Destination);
            Assert.Equal(~record.IntegerArgs[0], record.IntegerArgs[1]);
            Assert.Equal(0x12345678UL, record.IntegerArgs[2]);
            Assert.Equal(record.IntegerArgs[0] ^ 0xFEEDUL, record.IntegerArgs[3]);
        }
        ring.Disable(memory);
        Assert.Equal(73UL, call(73, ~73UL, 0x12345678, 73 ^ 0xFEEDUL));
        Assert.Equal(claims, ring.ReadClaimSeq(memory));
        GC.KeepAlive(call);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BothArchitecturesGenerateEntryAndReturnStubsWithinBudget(bool is64)
    {
        Assert.InRange(CaptureStub.Build(is64, 0x100000, 0x200000, 0x300000, 0x400000,
            0x500000, 4, 256, 0x600000, 0x700000).Length, 1, CaptureStub.MaxCodeBytes);
        Assert.InRange(CaptureStub.BuildReturnStub(is64, 0x600000, 0x200000, 0x300000,
            0x400000, 4, 256, 0x700000).Length, 1, CaptureStub.MaxCodeBytes);
    }

    [Fact]
    public void OutstandingReturnStillResumesAndReleasesItsContextAfterAdmissionCloses()
    {
        using var memory = new LocalCodeMemory();
        var ring = CaptureBuffer.Create(memory, 256, CaptureStub.RecordSize(4));
        ulong body = memory.Allocate(64, true);
        var asm = new Assembler(64);
        asm.mov(AssemblerRegisters.rax, ring.ControlAddress);
        asm.mov(AssemblerRegisters.__dword_ptr[AssemblerRegisters.rax + CaptureBuffer.EnabledOffset], 0);
        asm.mov(AssemblerRegisters.eax, 0x1234);
        asm.ret();
        using var bytes = new MemoryStream();
        asm.Assemble(new StreamCodeWriter(bytes), body);
        memory.Write(body, bytes.ToArray()); memory.Flush(body, (int)bytes.Length);
        ulong context = memory.Allocate(CaptureStub.ReturnContextSize, false);
        ulong entry = memory.Allocate(CaptureStub.MaxCodeBytes, true);
        ulong ret = memory.Allocate(CaptureStub.MaxCodeBytes, true);
        byte[] returnCode = CaptureStub.BuildReturnStub(true, ret, body, ring.ControlAddress,
            ring.DataAddress, 4, ring.SlotCount, context);
        byte[] entryCode = CaptureStub.Build(true, entry, body, ring.ControlAddress,
            ring.DataAddress, body, 4, ring.SlotCount, ret, context);
        memory.Write(ret, returnCode); memory.Flush(ret, returnCode.Length);
        memory.Write(entry, entryCode); memory.Flush(entry, entryCode.Length);
        var call = Marshal.GetDelegateForFunctionPointer<NativeCall>((IntPtr)(long)entry);
        Assert.Equal(0x1234UL, call(0, 0, 0, 0));
        Assert.Equal(1u, ring.ReadClaimSeq(memory)); // entry only; late return was not recorded
        byte[] busy = new byte[4]; memory.Read(context, busy);
        Assert.Equal(0u, BitConverter.ToUInt32(busy));
        Assert.False(ring.HasActiveWriter(memory));
        GC.KeepAlive(call);
    }

    [Fact]
    public void SaveLoadReconstructsCountsFromActualRecords()
    {
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".cdatrace");
        try
        {
            var data = new TraceDataset { TimeStart = 0, TimeEnd = 2 };
            data.Functions.Add(new TracedFunction(0x1000, 0, "called") { CallCount = 999 });
            data.Functions.Add(new TracedFunction(0x2000, 0, "uncalled") { CallCount = 999 });
            data.Records.Add(new CallRecord(1, 0x3000, 0x1000));
            data.Records.Add(new CallRecord(2, 0x3000, 0x1000));
            TraceArchive.Save(path, data);
            var loaded = TraceArchive.Load(path);
            Assert.Equal(2, loaded.Functions[0].CallCount);
            Assert.Equal(0, loaded.Functions[1].CallCount);
            Assert.Equal(999, data.Functions[0].CallCount); // no mutation of live UI data
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void OversizedVariablePayloadCannotReplaceExistingArchive()
    {
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".cdatrace");
        try
        {
            File.WriteAllText(path, "original");
            var data = new TraceDataset { TimeStart = 0, TimeEnd = 1 };
            // Shared data keeps the test small; serialization/load would require >512 MB.
            var record = new CallRecord { StackSnapshot = new ulong[4096] };
            for (int i = 0; i < 17000; i++) data.Records.Add(record);
            Assert.Throws<InvalidDataException>(() => TraceArchive.Save(path, data));
            Assert.Equal("original", File.ReadAllText(path));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void DataSectionsAreNotNativeEntryCandidates()
    {
        var bytes = new byte[0x600];
        void U16(int offset, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(offset), value);
        void U32(int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset), value);
        U16(0, 0x5A4D); U32(0x3C, 0x80); U32(0x80, 0x4550);
        U16(0x84, 0x8664); U16(0x86, 2); U16(0x94, 0xF0);
        int opt = 0x98; U16(opt, 0x20B); U32(opt + 56, 0x4000);
        int section = opt + 0xF0;
        U32(section + 8, 0x1000); U32(section + 12, 0x1000); U32(section + 36, 0x60000020);
        section += 40;
        U32(section + 8, 0x1000); U32(section + 12, 0x2000); U32(section + 36, 0xC0000040);
        var pe = PeImage.FromFile(bytes);
        Assert.True(pe.IsExecutableRva(0x1000));
        Assert.False(pe.IsExecutableRva(0x2000));
        Assert.False(pe.IsExecutableRva(0x4000));
        const ulong imageBase = 0x100000;
        var source = new BufferMemorySource(bytes, imageBase, true);
        var modules = new ModuleMap(new[] { new ModuleInfo("test.dll", imageBase, 0x4000) });
        var guard = new EntryPointGuard(source, modules, true, new[] { imageBase + 0x2000 });
        Assert.False(guard.IsHookable(imageBase + 0x2000, out _, out _));
    }

    [Fact]
    public void ExpiredProbeCanBeRegisteredAgain()
    {
        var confirmer = new DialogBranchConfirmer();
        var candidates = new[] { new DialogBranchConfirmer.Candidate(0x1000, Code.Je_rel8_64, BranchRole.EntryGate, "je") };
        Assert.Single(confirmer.Register(0x1100, candidates));
        Assert.Empty(confirmer.Register(0x1100, candidates));
        // The debug worker invokes Forget when its unresolved probe expires.
        confirmer.Forget(0x1100);
        Assert.Single(confirmer.Register(0x1100, candidates));
        Assert.False(confirmer.IsConfirmed(0x1100));
    }

    [Fact]
    public void PtOverflowCannotConfirmAnEarlierCandidate()
    {
        const ulong entry = 0x140001000, api = 0x7FFF001000;
        // je +2 (not taken); call rax; ret
        byte[] code = { 0x74, 0x02, 0xFF, 0xD0, 0xC3 };
        var stream = new List<byte>();
        for (int i = 0; i < 8; i++) { stream.Add(2); stream.Add(0x82); }
        stream.AddRange(new byte[] { 2, 0x23, 0xD1 });
        stream.AddRange(BitConverter.GetBytes(entry));
        stream.Add(4); // single not-taken TNT
        stream.AddRange(new byte[] { 2, 0xF3, 0xCD }); // overflow, then dialog TIP
        stream.AddRange(BitConverter.GetBytes(api));
        var trace = new byte[36 + stream.Count];
        BinaryPrimitives.WriteUInt32LittleEndian(trace.AsSpan(32), (uint)stream.Count);
        stream.CopyTo(trace, 36);
        int Read(ulong address, byte[] buffer)
        {
            if (address < entry || address - entry >= (ulong)code.Length) return 0;
            int offset = (int)(address - entry), count = Math.Min(buffer.Length, code.Length - offset);
            Array.Copy(code, offset, buffer, 0, count); return count;
        }
        var candidate = new DialogBranchConfirmer.Candidate(entry, Code.Je_rel8_64, BranchRole.SkipOver, "je");
        Assert.Null(PtDecoder.TryConfirm(trace, api, entry + 2, new[] { candidate }, true, Read));
    }

    [Theory]
    [InlineData(DebugExceptionInfo.ILLEGAL_INSTRUCTION)]
    [InlineData(DebugExceptionInfo.PRIV_INSTRUCTION)]
    [InlineData(DebugExceptionInfo.STACK_OVERFLOW)]
    public void RecoverableFirstChanceExceptionsAreNotFatal(uint code)
    {
        IntPtr evt = Marshal.AllocHGlobal(4096);
        try
        {
            Marshal.Copy(new byte[4096], 0, evt, 4096);
            Marshal.WriteInt32(evt, 16 + 152, 1);
            Assert.Null(DebugExceptionInfo.Format(evt, 16, code, Environment.ProcessId));
        }
        finally { Marshal.FreeHGlobal(evt); }
    }
}
