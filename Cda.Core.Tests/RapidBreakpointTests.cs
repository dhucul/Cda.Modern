using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Cda.Core.Engine;
using Cda.Core.Pe;
using Iced.Intel;
using Xunit;
using Xunit.Abstractions;
using ChildProcess = System.Diagnostics.Process;

namespace Cda.Core.Tests;

public sealed class RapidBreakpointTests
{
    private readonly ITestOutputHelper _output;

    public RapidBreakpointTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public void RapidBreakpointHandoffConfirmsBothGatesAndExitsCleanly()
    {
        string fixture = Path.Combine(AppContext.BaseDirectory, "Fixtures", "RapidBreakpoints.exe");
        var exports = PeImage.FromFile(File.ReadAllBytes(fixture)).ReadExports()
            .ToDictionary(export => export.Name!, export => export.Rva);
        using var capture = new LaunchApiCapture(fixture, $"\"{fixture}\"", LaunchApiCapture.HookMode.Iat, 1, 256);
        ChildProcess? child = null;
        CaptureSession? session = null;
        ulong imageBase = 0;
        ulong Address(string symbol) => imageBase + exports[symbol];

        var confirmations = new List<DialogBranchConfirmer.Confirmation>();
        capture.Log += _output.WriteLine;
        capture.Aborted += _output.WriteLine;
        capture.BranchConfirmed += confirmations.Add;
        capture.Hooked += hooked =>
        {
            session = hooked.Session;
            child = ChildProcess.GetProcessById(hooked.Pid);
            _ = child.Handle; // Keep the exit status available after the debugger releases the child.
            imageBase = hooked.ModuleMap.Modules.Single(module =>
                string.Equals(module.Name, Path.GetFileName(fixture), StringComparison.OrdinalIgnoreCase)).BaseAddress;

            // Queue both requests before executing the fixture's tight loop.
            capture.RequestGateConfirm(Address("CallA"), Address("MarkerA"),
                new[] { new DialogBranchConfirmer.Candidate(Address("GateA"), Code.Jne_rel8_64, BranchRole.SkipOver, "jne skip") });
            capture.RequestGateConfirm(Address("CallB"), Address("MarkerB"),
                new[] { new DialogBranchConfirmer.Candidate(Address("GateB"), Code.Je_rel8_64, BranchRole.EntryGate, "je enter") });
        };

        try
        {
            capture.Start();
            Assert.True(capture.WaitForExit(15000), "Debugger timed out.");
            Assert.NotNull(child);
            Assert.True(child.WaitForExit(3000), "Fixture timed out.");
            string status = $"Fixture exit 0x{child.ExitCode:X8}, {confirmations.Count}/2 gates confirmed.";
            _output.WriteLine(status);
            Assert.True(child.ExitCode == 0, status);

            Assert.Collection(confirmations,
                first => Assert.Equal((Address("CallA"), Address("GateA"), Code.Jne_rel8_64, false),
                    (first.CallSiteKey, first.BranchAddress, first.Code, first.Taken)),
                second => Assert.Equal((Address("CallB"), Address("GateB"), Code.Je_rel8_64, true),
                    (second.CallSiteKey, second.BranchAddress, second.Code, second.Taken)));
        }
        finally
        {
            capture.Stop();
            if (child != null && !child.HasExited)
                child.Kill();
            capture.WaitForExit(5000);
            try { session?.Dispose(); }
            finally { child?.Dispose(); }
        }
    }
}
