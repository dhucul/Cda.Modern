using System;
using System.Collections.Generic;
using Cda.Core.Cpu;
using Cda.Core.Model;
using Cda.Core.Process;

namespace Cda.Core.Engine
{
    /// <summary>
    /// Active call recording in a live target. Allocates the ring buffer and a
    /// per-function capture stub in the target, installs entry detours on the
    /// requested functions, and drains captured records on demand.
    ///
    /// This is the cross-process counterpart of the in-process self-tests, using
    /// the exact same hook + stub codegen. It opens its own write handle (separate
    /// from the read-only discovery handle).
    ///
    /// First-cut limitations, called out honestly:
    ///   * a bounded number of functions are instrumented (mis-decoded sites are
    ///     skipped rather than risked);
    ///   * install and teardown freeze the target and refuse patches containing
    ///     a suspended thread's instruction pointer;
    ///   * instrumentation memory is intentionally leaked on stop (a thread may
    ///     still be inside a stub), so it is reclaimed only when the target exits;
    ///   * records are drained from a bounded ring with nonblocking, serialized publishers; if it ever does, the oldest records are
    ///     overwritten and counted in <see cref="RecordsLost"/>.
    /// </summary>
    public sealed class CaptureSession : IDisposable
    {
        private static readonly System.Collections.Concurrent.ConcurrentDictionary<CaptureSession, byte> FailedCleanup = new();
        public static bool HasFailedCleanup => !FailedCleanup.IsEmpty;
        public static void RetryFailedCleanup()
        {
            ThreadSuspender.RetryPendingResumes();
            var errors = new List<Exception>();
            foreach (var session in FailedCleanup.Keys)
                try { session.Dispose(); } catch (Exception ex) { errors.Add(ex); }
            if (errors.Count > 0) throw new AggregateException("Capture cleanup is incomplete.", errors);
        }

        private const int StubBytesMax = CaptureStub.MaxCodeBytes;

        private readonly TargetProcess _process;
        private readonly ICodeMemory _code;
        private readonly CaptureBuffer _buffer;
        private readonly List<InlineHook> _hooks = new();
        private readonly List<IatHook> _iatHooks = new();
        private readonly object _hookGate = new();
        private bool _disposed;
        private bool _stopping;
        private ulong _tscBase;
        private readonly double _tscFrequency;
        private bool _haveBase;
        private uint _readSeq;
        private uint _contentionDrops;
        private bool _admissionClosed;
        public int OutstandingReturnsAtStop { get; private set; }
        private readonly List<ulong> _returnContexts = new();
        public ulong? TimestampOrigin => _haveBase ? _tscBase : null;
        public void ContinueTimeline(ulong? origin)
        {
            if (_haveBase) throw new InvalidOperationException("The timeline must be set before polling.");
            if (origin is ulong value) { _tscBase = value; _haveBase = true; }
        }
        private readonly object _drainGate = new();

        // Return-value pairing: a call record is remembered by correlation id until
        // its return record arrives (usually the same poll batch, sometimes a later
        // one), whose value is folded into the call and then dropped. Bounded so a
        // never-returning call (exception/tail-call) can't grow the map unboundedly.
        private readonly bool _captureReturns;
        private readonly Dictionary<uint, CallRecord> _outstanding = new();
        private readonly Queue<uint> _outstandingOrder = new();
        private const int MaxOutstanding = 200_000;

        // x64 exception-safety for return capture: a first-chance VEH in the target that
        // restores a redirected return address before an exception unwinds through it
        // (see CaptureStub.BuildReturnVehX64). _vehRegistry is the target address of the
        // ctx registry the handler iterates (0 when not installed — x86, or on failure).
        private ulong _vehRegistry;
        private int _vehCount;
        private const int MaxVehContexts = 16384;
        private const int VehScanBytes = 0x800000; // legacy builder argument; VEH now uses the owner's StackBase

        /// <summary>Records overwritten before a poll could read them (0 in normal use).</summary>
        public long RecordsLost { get; private set; }

        public bool Is64Bit => _process.Is64Bit;
        public int HookedCount
        {
            get { lock (_hookGate) return _hooks.Count + _iatHooks.Count; }
        }
        public int Pid => _process.Pid;
        public int ArgCount { get; }

        /// <summary>
        /// Addresses of the functions actually given an inline entry detour. Exposed
        /// for diagnostics and for the CDA_HOOK_RANGE bisection aid, so a crash can
        /// be narrowed to the exact culprit function.
        /// </summary>
        public IReadOnlyList<ulong> HookedTargets
        {
            get { lock (_hookGate) return _hooks.ConvertAll(h => h.Target); }
        }

        /// <summary>
        /// Non-null when CDA_HOOK_RANGE restricted which slice of the candidate list
        /// was hooked this run (a human-readable "skip=.. take=.. of .."); null in a
        /// normal full run. A bisection aid only.
        /// </summary>
        public string? HookRange { get; private set; }

        /// <summary>
        /// Always set by <see cref="Start"/>: a human-readable note of every range-file
        /// path that was checked and what it held, plus the env var — so a run makes it
        /// obvious where to drop the bisection file and whether it was picked up. This
        /// also confirms the build actually contains the range logic (if this line is
        /// missing from the log, an old binary is running).
        /// </summary>
        public string? HookRangeProbe { get; private set; }

        /// <summary>False once the target process has exited (so a poll can stop
        /// cleanly instead of silently draining nothing from a dead target).</summary>
        public bool IsTargetAlive => _process.IsAlive;

        /// <summary>The target's exit code once it has exited (false while running);
        /// a 0xCxxxxxxx value is an NTSTATUS crash code, not a normal exit.</summary>
        public bool TryGetTargetExitCode(out uint code) => _process.TryGetExitCode(out code);

        /// <summary>True if this session installs return-value capture (a return
        /// stub + per-hook return slot on every inline hook).</summary>
        private bool ReturnCaptureActive =>
            _captureReturns && (!_process.Is64Bit || _vehRegistry != 0);
        public bool CapturesReturns => ReturnCaptureActive;

        internal CaptureSession(TargetProcess process, ICodeMemory code,
            CaptureBuffer buffer, int argCount, bool captureReturns = false)
        {
            _process = process;
            _code = code;
            _buffer = buffer;
            ArgCount = argCount;
            _captureReturns = captureReturns;
            _tscFrequency = TscClock.FrequencyHz;
        }

        // Candidate locations for the bisection range file, checked in this order.
        // Several are tried so the file can be dropped wherever is convenient and is
        // found regardless of how CDA's TEMP is configured or how it was launched:
        //   1. next to the CDA executable, 2. the user profile root
        //   (C:\Users\<you>\cda_hook_range.txt), 3. %TEMP%.
        private static string[] HookRangeFilePaths()
        {
            var list = new List<string>();
            void Try(Func<string> f) { try { list.Add(f()); } catch { } }
            Try(() => System.IO.Path.Combine(AppContext.BaseDirectory, "cda_hook_range.txt"));
            Try(() => System.IO.Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "cda_hook_range.txt"));
            Try(() => System.IO.Path.Combine(System.IO.Path.GetTempPath(), "cda_hook_range.txt"));
            return list.ToArray();
        }

        public static CaptureSession Start(
            int pid, IEnumerable<ulong> functions, int maxFunctions, int bufferRecords,
            out int instrumented, out int skipped, out string? firstError,
            IReadOnlyList<ModuleInfo>? knownModules = null, bool captureReturns = false)
        {
            RetryFailedCleanup();
            var proc = TargetProcess.Attach(pid, forWrite: true);
            RemoteMemory? memory = null;
            CaptureSession? session = null;
            try
            {
                memory = new RemoteMemory(proc);
                var code = new RemoteCodeMemory(proc, memory);
                var arch = CpuArchitectures.For(proc.Is64Bit);
                int argCount = 4;
                int recordSize = CaptureStub.RecordSize(argCount);

                var buffer = CaptureBuffer.Create(code, bufferRecords, recordSize);
                session = new CaptureSession(proc, code, buffer, argCount, captureReturns);

                // Install the exception-safety VEH before any hook is armed, so it is live
                // before the first return redirect (no-op unless return capture + x64).
                session.TryRegisterReturnVeh();

                // Validate that each candidate is a real function entry before we
                // splice it. Discovery (CallSiteScanner) yields direct-call
                // *targets*, which are not always function entries — PIC
                // "call $+5" thunks, jump-table targets, and mid-function call
                // targets all slip in, and splicing an entry detour into one of
                // those corrupts the target's code and crashes it (the "some
                // programs, not all" failure). EntryPointGuard verifies entries
                // against x64 .pdata when available: known starts and extents are
                // trusted, mid-body targets are rejected, and leaf functions absent
                // from .pdata use the PIC-idiom reject plus conservative bounds.
                // Built here, at the single choke point every capture path uses.
                var funcList = new List<ulong>(functions);

                // The guard's next-entry clamp (its x86 / no-.pdata fallback path)
                // must see EVERY candidate, not just a bisection slice — otherwise a
                // sliced run could compute a larger steal length for a function whose
                // real neighbour was sliced out, and patch it differently than a full
                // run would (distorting the bisection). So the guard is built from the
                // full set; only the iteration list below is sliced. (GetRange returns
                // a new list, so this reference keeps pointing at the full one.)
                var guardCandidates = funcList;

                // Bisection aid: a "skip:take" range restricts hooking to a slice of
                // the candidate list (by index, stable across runs because discovery
                // is deterministic), so a function that corrupts the target even when
                // cleanly hooked can be narrowed down WITHOUT recompiling — set the
                // range, re-run, halve toward the culprit. Read fresh from a file each
                // start (editable between runs, no restart), falling back to the
                // CDA_HOOK_RANGE env var. We ALWAYS record what we probed so the log
                // shows exactly where to drop the file. Accepts ':' '-' or ',' as the
                // separator; values are clamped.
                string? fileSpec = null, fileWhere = null;
                var probed = new List<string>();
                foreach (var p in HookRangeFilePaths())
                {
                    bool exists = false; string content = "";
                    try { exists = System.IO.File.Exists(p); if (exists) content = System.IO.File.ReadAllText(p).Trim(); }
                    catch { }
                    probed.Add($"{p} [{(exists ? (content.Length == 0 ? "blank" : "'" + content + "'") : "absent")}]");
                    if (fileSpec == null && exists && content.Length > 0) { fileSpec = content; fileWhere = p; }
                }
                string? envSpec = Environment.GetEnvironmentVariable("CDA_HOOK_RANGE");
                string? rangeSpec = fileSpec ?? (string.IsNullOrWhiteSpace(envSpec) ? null : envSpec);
                string rangeSource = fileSpec != null ? ("file " + fileWhere) : (rangeSpec != null ? "env" : "none");
                session.HookRangeProbe = "hook-range probe — " + string.Join(" | ", probed) +
                    $" ; env CDA_HOOK_RANGE={(string.IsNullOrWhiteSpace(envSpec) ? "unset" : "'" + envSpec + "'")}";

                if (!string.IsNullOrWhiteSpace(rangeSpec))
                {
                    var parts = rangeSpec.Split(new[] { ':', '-', ',' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length == 2
                        && int.TryParse(parts[0].Trim(), out int rSkip)
                        && int.TryParse(parts[1].Trim(), out int rTake)
                        && rSkip >= 0 && rTake >= 0)
                    {
                        int total = funcList.Count;
                        rSkip = Math.Min(rSkip, total);
                        rTake = Math.Min(rTake, total - rSkip);
                        funcList = funcList.GetRange(rSkip, rTake);
                        session.HookRange = $"skip={rSkip} take={rTake} of {total} (from {rangeSource})";
                    }
                    else
                    {
                        session.HookRange = $"(ignored malformed range '{rangeSpec}' from {rangeSource})";
                    }
                }

                // Build the module view the guard validates against. Live module
                // enumeration is authoritative ONCE the target's loader has run —
                // but in the suspended-launch path Start runs before the first
                // instruction, when the PEB loader list is still empty, so
                // EnumerateModules() returns nothing and every candidate would fall
                // through to the guard's weaker metadata-free checks. Those cannot
                // disprove jump-table or mid-function targets, and splicing one
                // of those is exactly what crashes the target with an int3). The
                // caller passes the already-known main module(s); their .pdata is
                // readable straight from the mapped image even pre-loader, so merging
                // them in restores the strong unwind-metadata checks.
                var guardModules = new List<ModuleInfo>(proc.EnumerateModules());
                if (knownModules != null)
                {
                    var have = new HashSet<ulong>();
                    foreach (var m in guardModules) have.Add(m.BaseAddress);
                    foreach (var m in knownModules)
                        if (have.Add(m.BaseAddress)) guardModules.Add(m);
                }
                var guard = new EntryPointGuard(proc, new ModuleMap(guardModules),
                    proc.TargetMachine == TargetProcess.PeMachineKind.X64, guardCandidates);

                instrumented = 0;
                skipped = 0;
                firstError = null;

                // Freeze and inspect thread instruction pointers before patching entries.
                using (var suspended = new ThreadSuspender(proc.Pid))
                {
                    foreach (ulong func in funcList)
                    {
                        if (instrumented >= maxFunctions) break;
                        try
                        {
                            // Skip anything that isn't a verified function entry —
                            // this is what stops the crashes. maxPatch bounds the
                            // steal length so a hook can't overrun into a neighbour.
                            if (!guard.IsHookable(func, out int maxPatch, out string? entryReason))
                            {
                                skipped++;
                                firstError ??= entryReason;
                                continue;
                            }

                            if (session.InstallHook(func, arch, maxPatch, suspended, out string? skipReason))
                                instrumented++;
                            else { skipped++; firstError ??= skipReason; }
                        }
                        catch (Exception ex)
                        {
                            // An unexpected failure (e.g. a cross-process write or
                            // allocation fault) — contained so one bad site never
                            // aborts the whole sweep.
                            skipped++;
                            firstError ??= ex.Message; // remember why the first one failed
                        }
                    }
                }

                return session;
            }
            catch
            {
                bool restored = session == null;
                try { session?.CloseAdmission(); session?.RestoreAllHooks(); restored = true; }
                catch { if (session != null) FailedCleanup[session] = 0; }
                if (session == null && restored) try { memory?.Dispose(); } catch { }
                if (restored) proc.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Start an IAT (import-address-table) capture: hook the given import slots
        /// by pointing each at a capture stub that records the call and then chains
        /// to the real function. Unlike <see cref="Start"/> this writes ONLY to the
        /// target's import table (data), never to its code — so a binary that
        /// checksums its own .text (anti-tamper) is captured without tripping the
        /// check. <paramref name="imports"/> is (slot VA, resolved target) pairs,
        /// e.g. from <see cref="ApiImportScanner.DiscoverImportSlots"/>.
        /// </summary>
        public static CaptureSession StartIat(
            int pid, IReadOnlyList<(ulong Slot, ulong Target)> imports, int maxFunctions, int bufferRecords,
            out int instrumented, out int skipped, out string? firstError)
        {
            RetryFailedCleanup();
            var proc = TargetProcess.Attach(pid, forWrite: true);
            RemoteMemory? memory = null;
            CaptureSession? session = null;
            try
            {
                memory = new RemoteMemory(proc);
                var code = new RemoteCodeMemory(proc, memory);
                int argCount = 4;
                int recordSize = CaptureStub.RecordSize(argCount);

                var buffer = CaptureBuffer.Create(code, bufferRecords, recordSize);
                session = new CaptureSession(proc, code, buffer, argCount);

                instrumented = 0;
                skipped = 0;
                firstError = null;

                // WriteProcessMemory does not guarantee an atomic cross-process
                // pointer exchange. Freeze the process for all slot swaps and keep
                // one unambiguous owner per aligned IAT slot.
                var seenSlots = new HashSet<ulong>();
                using (var suspended = new ThreadSuspender(proc.Pid))
                {
                    foreach (var (slotVa, target) in imports)
                    {
                        if (instrumented >= maxFunctions) break;
                        int ptr = proc.Is64Bit ? 8 : 4;
                        if (!seenSlots.Add(slotVa) || (slotVa & (ulong)(ptr - 1)) != 0)
                        {
                            skipped++;
                            firstError ??= "Duplicate or unaligned IAT slot.";
                            continue;
                        }

                        IatHook? pendingHook = null;
                        try
                        {
                            byte[] current = new byte[ptr];
                            if (proc.ReadMemory(slotVa, current) != ptr)
                                throw new InvalidOperationException("Cannot validate the IAT destination.");
                            ulong liveTarget = ptr == 8 ? BitConverter.ToUInt64(current) : BitConverter.ToUInt32(current);
                            if (liveTarget != target)
                                throw new InvalidOperationException("IAT destination changed since discovery; rediscover before capturing.");
                            ulong stub = memory.Allocate(StubBytesMax, executable: true);
                            byte[] stubBytes = CaptureStub.Build(proc.Is64Bit, stub, target,
                                buffer.ControlAddress, buffer.DataAddress, target, argCount, buffer.SlotCount);
                            if (stubBytes.Length > StubBytesMax) { skipped++; continue; }
                            code.Write(stub, stubBytes);
                            code.Flush(stub, stubBytes.Length);

                            if (!IatHook.TryInstall(code, slotVa, stub, proc.Is64Bit,
                                    out pendingHook, out string? skipReason, expectedTarget: target))
                            {
                                skipped++;
                                firstError ??= skipReason;
                                continue;
                            }
                            session._iatHooks.Add(pendingHook!);
                            pendingHook = null;
                            instrumented++;
                        }
                        catch (Exception ex)
                        {
                            if (pendingHook?.NeedsCleanup == true)
                                session._iatHooks.Add(pendingHook);
                            skipped++;
                            firstError ??= ex.Message;
                        }
                    }
                }

                return session;
            }
            catch
            {
                bool restored = session == null;
                try { session?.CloseAdmission(); session?.RestoreAllHooks(); restored = true; }
                catch { if (session != null) FailedCleanup[session] = 0; }
                if (session == null && restored) try { memory?.Dispose(); } catch { }
                if (restored) proc.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Install one entry hook + capture stub (and, when return capture is on, a
        /// return stub + per-hook return context) on a function entry, adding it to
        /// <c>_hooks</c>. Shared by <see cref="Start"/> and <see cref="HookMore"/>.
        /// The caller freezes the target's threads and is responsible for validating
        /// that <paramref name="func"/> is a real entry — Start via the
        /// <c>EntryPointGuard</c>; HookMore trusts ClrMD's managed-method entries,
        /// which are authoritative but have no .pdata to validate against.
        /// </summary>
        private bool InstallHook(ulong func, ICpuArchitecture arch, int maxPatch, ThreadSuspender suspended, out string? skipReason)
        {
            skipReason = null;

            // Stub within +/-2GB of the function so the entry jump is the 5-byte form.
            ulong stub = _code.AllocateNear(StubBytesMax, func);

            if (!InlineHook.TryInstall(arch, _code, func, stub, activate: false,
                    out var hook, out skipReason, maxPatch))
            {
                _code.ReleaseNear(stub, StubBytesMax);
                return false;
            }

            try { suspended.EnsurePatchSafe(func, hook!.PatchLength, _process.Is64Bit); }
            catch
            {
                _code.ReleaseNear(hook!.Trampoline, hook.PatchLength * 2 + 64);
                _code.ReleaseNear(stub, StubBytesMax);
                throw;
            }

            // Return-value capture (opt-in): a private return context (zeroed → free)
            // + a shared return stub; on failure, fall back to entry-only for this hook.
            ulong retStub = 0, retCtx = 0;
            if (ReturnCaptureActive)
            {
                try
                {
                    retCtx = _code.Allocate(CaptureStub.ReturnContextSize, executable: false);
                    retStub = _code.Allocate(StubBytesMax, executable: true);
                    byte[] rsb = CaptureStub.BuildReturnStub(_process.Is64Bit, retStub, func,
                        _buffer.ControlAddress, _buffer.DataAddress, ArgCount, _buffer.SlotCount, retCtx);
                    if (rsb.Length > StubBytesMax) { retStub = 0; retCtx = 0; }
                    else { _code.Write(retStub, rsb); _code.Flush(retStub, rsb.Length); }
                }
                catch { retStub = 0; retCtx = 0; }

                // Register this hook's return context with the x64 exception-safety VEH,
                // so a fault unwinding through its redirected return is fixed up (see
                // TryRegisterReturnVeh). Write the address, THEN bump the count, so the
                // in-target handler never reads a half-added entry.
                if (retCtx != 0 && _process.Is64Bit)
                {
                    bool registered = false;
                    try
                    {
                        if (_vehRegistry != 0 && _vehCount < MaxVehContexts)
                        {
                            int index = _vehCount;
                            _code.Write(_vehRegistry + 8 + (ulong)index * 8, BitConverter.GetBytes(retCtx));
                            _code.Write(_vehRegistry, BitConverter.GetBytes((ulong)(index + 1)));
                            _vehCount = index + 1;
                            registered = true;
                        }
                    }
                    catch { }

                    // Never redirect an x64 return unless this exact context is in
                    // the live handler's registry. Entry capture remains usable.
                    if (!registered) { retStub = 0; retCtx = 0; }
                }
            }

            byte[] stubBytes = CaptureStub.Build(_process.Is64Bit, stub, func,
                _buffer.ControlAddress, _buffer.DataAddress, hook!.Trampoline, ArgCount, _buffer.SlotCount,
                retStub, retCtx);
            if (stubBytes.Length > StubBytesMax)
            {
                hook.Remove();
                _code.ReleaseNear(hook.Trampoline, hook.PatchLength * 2 + 64);
                _code.ReleaseNear(stub, StubBytesMax);
                skipReason = "capture stub exceeded size budget";
                return false;
            }

            _code.Write(stub, stubBytes);
            _code.Flush(stub, stubBytes.Length);

            if (retCtx != 0) _returnContexts.Add(retCtx);
            _hooks.Add(hook);
            try
            {
                hook.Activate();      // stub fully written; arm the entry detour
            }
            catch
            {
                // If Activate rolled back completely there is nothing left to own.
                // Otherwise keep it in _hooks so teardown restores the uncertain site.
                if (!hook.IsActive) _hooks.Remove(hook);
                throw;
            }
            return true;
        }

        /// <summary>
        /// Instrument additional function entries on a live session, reusing the same
        /// inline-hook pipeline as <see cref="Start"/>. This is how managed (.NET)
        /// methods are captured: their JIT-compiled native entries (from ClrMD) are
        /// hooked exactly like native functions. Managed JIT code has no .pdata to
        /// validate against, so the <c>EntryPointGuard</c> is bypassed (a JIT entry is
        /// authoritative) — only the codegen safety checks in <c>InlineHook</c> apply,
        /// and a generous fixed steal budget is used. Already-hooked and null addresses
        /// are skipped. Returns the number newly instrumented. Safe to call from the
        /// poll thread between polls (freezes the target's threads for the install).
        /// </summary>
        /// <summary>
        /// Register the x64 first-chance VEH that makes return capture exception-safe:
        /// while a call's return is redirected, its on-stack return address points at the
        /// return stub (no <c>.pdata</c>), so an exception unwinding through that live
        /// frame would mis-unwind and crash. The VEH restores such slots before the
        /// unwind. Idempotent per session; on any registration failure x64 capture
        /// remains entry-only. Call once, before any hook is armed, so the handler is
        /// live before the first redirect.
        /// </summary>
        private void TryRegisterReturnVeh()
        {
            if (!_captureReturns || !_process.Is64Bit || _vehRegistry != 0) return;
            try
            {
                IntPtr k32 = NativeMethods.GetModuleHandleW("kernel32.dll");
                if (k32 == IntPtr.Zero) return;
                ulong addVeh = NativeMethods.ToUInt64(
                    NativeMethods.GetProcAddress(k32, "AddVectoredExceptionHandler"));
                if (addVeh == 0) return;

                ulong registry = _code.Allocate(8 + MaxVehContexts * 8, executable: false); // zeroed → count 0
                ulong veh = _code.Allocate(512, executable: true);
                byte[] vehBytes = CaptureStub.BuildReturnVehX64(veh, registry, VehScanBytes);
                if (vehBytes.Length > 512) return;
                _code.Write(veh, vehBytes); _code.Flush(veh, vehBytes.Length);

                ulong boot = _code.Allocate(64, executable: true);
                byte[] bootBytes = CaptureStub.BuildVehBootstrapX64(boot, veh, addVeh);
                _code.Write(boot, bootBytes); _code.Flush(boot, bootBytes.Length);

                IntPtr th = NativeMethods.CreateRemoteThread(_process.Handle, IntPtr.Zero, IntPtr.Zero,
                NativeMethods.ToIntPtr(boot), IntPtr.Zero, 0, out _);
                if (th == IntPtr.Zero) return; // registry stays 0 → InstallHook skips VEH bookkeeping
                bool registered;
                try
                {
                    uint wait = NativeMethods.WaitForSingleObject(th, 5000);
                    registered = wait == NativeMethods.WAIT_OBJECT_0 &&
                        NativeMethods.GetExitCodeThread(th, out uint exitCode) &&
                        exitCode == 1;
                }
                finally
                {
                    NativeMethods.CloseHandle(th);
                }
                if (!registered) return;
                _vehRegistry = registry; // only now is the handler live and the registry usable
            }
            catch { _vehRegistry = 0; }
        }

        public int HookMore(IEnumerable<ulong> addresses, out int skipped, out string? firstError)
        {
            lock (_hookGate)
            {
                if (_disposed || _stopping || _admissionClosed) throw new ObjectDisposedException(nameof(CaptureSession));
                skipped = 0;
                firstError = null;
                int added = 0;

                var arch = CpuArchitectures.For(_process.Is64Bit);
                var have = new HashSet<ulong>();
                foreach (var h in _hooks) have.Add(h.Target);

                // No .pdata bound for JIT code; allow a generous steal (InlineHook still
                // refuses a site it can't relocate safely, so this can't corrupt code).
                int maxPatch = _process.Is64Bit ? 24 : 16;

                using (var suspended = new ThreadSuspender(_process.Pid))
                {
                    foreach (ulong func in addresses)
                    {
                        if (func == 0 || !have.Add(func)) continue; // skip null / already hooked
                        try
                        {
                            if (InstallHook(func, arch, maxPatch, suspended, out string? skipReason)) added++;
                            else { skipped++; firstError ??= skipReason; }
                        }
                        catch (Exception ex) { skipped++; firstError ??= ex.Message; }
                    }
                }
                return added;
            }
        }

        /// <summary>
        /// Diagnostic: bytes the in-target stubs have written so far (claimed
        /// slots × record size). If this grows, stubs ARE executing — the hooked
        /// functions are being called. If it stays 0, no hook ever fired.
        /// </summary>
        public int PeekWriteCursor()
            => unchecked((int)(_buffer.ReadClaimSeq(_code) * (uint)_buffer.RecordSize));

        /// <summary>
        /// Remove the entry detour from a single hooked function mid-capture,
        /// leaving every other hook in place. Used to stop instrumenting a
        /// "runaway" function — one called so often it floods the ring and forces
        /// record loss, drowning out the rest of the trace. The target's threads
        /// are frozen for the byte-restore (exactly as install/teardown does), so
        /// no thread is mid-instruction in the entry we rewrite. The stub and
        /// trampoline are deliberately NOT freed — a thread may still be executing
        /// inside them — so, like a normal stop, that memory is reclaimed only when
        /// the target exits. Returns true if a hook on <paramref name="functionAddress"/>
        /// was found and removed. Safe to call only from the same thread that polls
        /// (it is not synchronized against a concurrent <see cref="Poll"/>).
        /// </summary>
        public bool UnhookFunction(ulong functionAddress)
        {
            lock (_hookGate)
            {
                if (_disposed) return false;
                bool removed = false;

                int idx = _hooks.FindIndex(h => h.Target == functionAddress);
                if (idx >= 0)
                {
                    using (var suspended = new ThreadSuspender(_process.Pid))
                    {
                        suspended.EnsurePatchSafe(_hooks[idx].Target, _hooks[idx].PatchLength, _process.Is64Bit);
                        _hooks[idx].Remove();
                    }
                    _hooks.RemoveAt(idx);
                    removed = true;
                }

                // IAT: a runaway callee may be reached through several import slots; drop
                // every one (atomic pointer restores, no suspend needed).
                for (int i = _iatHooks.Count - 1; i >= 0; i--)
                {
                    if (_iatHooks[i].Target != functionAddress) continue;
                    using (var suspended = new ThreadSuspender(_process.Pid))
                        _iatHooks[i].Remove();
                    _iatHooks.RemoveAt(i);
                    removed = true;
                }
                return removed;
            }
        }

        /// <summary>
        /// If <paramref name="address"/> lies inside a hooked function's footprint —
        /// its patched entry, its capture stub, or its trampoline — return that
        /// function's entry address; otherwise 0. Read-only; used by the startup crash
        /// watch to attribute a live fault to the hook whose generated code it faulted
        /// in. Call from the poll thread (it reads the same <c>_hooks</c> list
        /// <see cref="UnhookFunction"/> mutates).
        /// </summary>
        public ulong OwningHook(ulong address)
        {
            lock (_hookGate)
            {
                if (_disposed) return 0;
                foreach (var h in _hooks)
                    if (h.OwnsAddress(address, StubBytesMax)) return h.Target;
                return 0;
            }
        }

        /// <summary>
        /// Read up to <paramref name="buffer"/>.Length bytes of the target at
        /// <paramref name="address"/>, returning the count read (0 on a bad pointer).
        /// Exposed so the crash watch can validate a stack word as a real return
        /// address (the bytes just before it should be a CALL) using this session's
        /// live handle, which is available even before the read-only UI session attaches.
        /// </summary>
        public int ReadTarget(ulong address, byte[] buffer) => _process.ReadMemory(address, buffer);

        /// <summary>
        /// Drain and decode records captured since the last poll, without performing
        /// target-memory dereference enrichment or return-record pairing yet. This
        /// split form lets the UI identify and remove a runaway hook immediately after
        /// the ring copy, before thousands of enrichment reads give it more time to
        /// flood. Every successful call must be followed by
        /// <see cref="CompleteDecodedPoll"/> before another drain.
        /// </summary>
        public List<CallRecord> DrainDecoded()
        {
            byte[] data;
            lock (_drainGate)
            {
                data = _buffer.DrainSince(_code, ref _readSeq, out int lost);
                if (lost > 0) RecordsLost += lost;
                if (_process.IsAlive)
                {
                    uint drops = _buffer.ReadContentionDrops(_code);
                    RecordsLost += unchecked(drops - _contentionDrops);
                    _contentionDrops = drops;
                }
            }
            if (data.Length < 8) return new List<CallRecord>();

            if (!_haveBase)
            {
                _tscBase = BitConverter.ToUInt64(data, 0);
                _haveBase = true;
            }

            return RingBufferReader.Decode(data, _buffer.RecordSize, _tscBase, _tscFrequency);
        }

        /// <summary>
        /// Establish a Clear calls boundary while no poll is running. Pending claims
        /// are discarded without copying or decoding their records; claims made after
        /// the cursor snapshot remain visible to the next poll. Pre-clear loss is
        /// folded into the cumulative counter so the caller can baseline it away.
        /// </summary>
        public bool DiscardPendingForClear(bool resetReturnPairing = true)
        {
            bool advanced;
            lock (_drainGate)
            {
                advanced = _buffer.DiscardSince(_code, ref _readSeq, out int lost);
                if (lost > 0) RecordsLost += lost;
                if (_process.IsAlive)
                {
                    uint drops = _buffer.ReadContentionDrops(_code);
                    RecordsLost += unchecked(drops - _contentionDrops);
                    _contentionDrops = drops;
                }
            }
            if (resetReturnPairing)
                ResetReturnPairingForClear();
            return advanced;
        }

        /// <summary>
        /// Drop call/return correlations from the previous clear window. Called
        /// directly by an idle clear and after a poll batch invalidated by a clear.
        /// </summary>
        public void ResetReturnPairingForClear()
        {
            _outstanding.Clear();
            _outstandingOrder.Clear();
        }

        /// <summary>
        /// Finish a batch returned by <see cref="DrainDecoded"/>: enrich captured
        /// pointers and fold return records into their corresponding calls.
        /// </summary>
        public List<CallRecord> CompleteDecodedPoll(List<CallRecord> records)
        {
            EnrichDereferences(records);
            return ReturnCaptureActive ? PairReturns(records) : records;
        }

        /// <summary>Drain, decode, enrich, and finalize records captured since the last poll.</summary>
        public List<CallRecord> Poll()
        {
            return CompleteDecodedPoll(DrainDecoded());
        }

        /// <summary>
        /// Fold each return record into its originating call (by correlation id) and
        /// drop it, so the returned list is calls only — each carrying its return
        /// value once observed. A return usually arrives in the same batch as its
        /// call, but may lag a poll or two, so outstanding calls are remembered
        /// across polls (bounded). A call whose return never arrives (exception /
        /// tail-call) simply keeps <see cref="CallRecord.HasReturned"/> false.
        /// </summary>
        private List<CallRecord> PairReturns(List<CallRecord> records)
        {
            var visible = new List<CallRecord>(records.Count);
            foreach (var r in records)
            {
                if (r.IsReturn)
                {
                    if (_outstanding.TryGetValue(r.CorrelationId, out var call))
                    {
                        lock (call)
                        {
                            call.ReturnValue = r.IntegerArgs.Length > 0 ? r.IntegerArgs[0] : 0;
                            if (r.Dereferences.Length > 0) call.ReturnDereference = r.Dereferences[0];
                            call.HasReturned = true;
                        }
                        _outstanding.Remove(r.CorrelationId);
                    }
                    continue; // return records are never shown as their own row
                }

                _outstanding[r.CorrelationId] = r;
                _outstandingOrder.Enqueue(r.CorrelationId);
                if (_outstandingOrder.Count > MaxOutstanding)
                    _outstanding.Remove(_outstandingOrder.Dequeue()); // no-op if already paired
                visible.Add(r);
            }
            return visible;
        }

        private const int DerefReadLength = 260;
        private const int MaxDerefDepth = 2; // follow up to this many pointer hops to find a string

        /// <summary>
        /// Host-side pointer following: for each captured argument that looks like
        /// a readable address, read a little memory from the target and, if it
        /// holds a string, attach a decoded dereference. If the immediate target
        /// isn't a string but its head looks like another pointer, follow that too
        /// (up to <see cref="MaxDerefDepth"/> hops) — this recovers strings behind a
        /// pointer-to-pointer (e.g. an LPWSTR* out-parameter) or sitting at the
        /// head of a small struct. Safe because every read is host-side via
        /// ReadProcessMemory, which simply returns nothing for a bad pointer — the
        /// target is never touched. A per-poll cache avoids re-reading the same
        /// argument pointer (string pointers recur a lot).
        /// </summary>
        private void EnrichDereferences(List<CallRecord> records)
        {
            int budget = 16000; // bound the ReadProcessMemory calls per poll
            var cache = new Dictionary<ulong, Dereference?>();
            byte[] buf = new byte[DerefReadLength];

            foreach (var rec in records)
            {
                List<Dereference>? derefs = null;

                // (a) the integer args the stub captured directly (x64: RCX/RDX/R8/R9
                // and the leading stack spill; x86: the leading stack slots).
                ulong[] args = rec.IntegerArgs;
                for (int i = 0; i < args.Length; i++)
                    TryDeref(args[i], i, ref derefs, cache, buf, ref budget);

                // (b) every further positional argument read from the captured stack
                // snapshot — NO fixed arg-count cap, so a string passed at arg11, arg20,
                // … still decodes. snapshot[0] is the return address; argument i lives at
                // snapshot[i+1] for both x86 (every argument on the stack) and x64 (the
                // 5th argument onward sits just past the 32-byte shadow space). What
                // bounds this isn't an arbitrary arity but the string's own NUL
                // terminator: a word is only surfaced when it points at a printable,
                // NUL-terminated run (Classify), which rejects return addresses and the
                // non-string words a frame holds. The reach is the snapshot depth
                // (CaptureStub.StackSlots words ⇒ up to that many args).
                // A return record has no meaningful snapshot (it carries only the return
                // value in args[0], already dereferenced by pass (a) above), so skip it.
                if (!rec.IsReturn)
                {
                    ulong[] snap = rec.StackSnapshot;
                    for (int i = Math.Max(args.Length, 4); i + 1 < snap.Length; i++)
                        TryDeref(snap[i + 1], i, ref derefs, cache, buf, ref budget);
                }

                if (derefs != null) rec.Dereferences = derefs.ToArray();
            }
        }

        // Dereference one candidate argument pointer and, if it resolves to a string,
        // append it as argument <argIndex>. Shared by the captured-args and
        // stack-snapshot passes; the per-poll cache makes a recurring pointer cheap.
        private void TryDeref(ulong p, int argIndex, ref List<Dereference>? derefs,
            Dictionary<ulong, Dereference?> cache, byte[] buf, ref int budget)
        {
            if (!LooksLikePointer(p)) return;

            if (!cache.TryGetValue(p, out var proto))
            {
                proto = ResolvePointer(p, MaxDerefDepth, buf, ref budget);
                cache[p] = proto;
            }
            if (proto == null) return;

            (derefs ??= new List<Dereference>()).Add(new Dereference
            {
                ArgumentIndex = argIndex,
                Kind = proto.Kind,
                Pointer = proto.Pointer,
                Data = proto.Data,
            });
        }

        // Follow up to <depth> pointer hops from <ptr> looking for a string. Returns
        // a prototype dereference (ArgumentIndex unset) for the first string found,
        // whose Pointer is the address the string actually lives at (so its Data is
        // self-consistent), else null. Bounded by <depth> and the shared read budget
        // to avoid runaway and to keep struct-head false positives rare (Classify
        // already requires a printable, terminated run).
        private Dereference? ResolvePointer(ulong ptr, int depth, byte[] buf, ref int budget)
        {
            if (budget <= 0 || depth < 0 || !LooksLikePointer(ptr)) return null;
            budget--;
            int n = _process.ReadMemory(ptr, buf);
            if (n <= 0) return null;

            var str = Classify(buf, n, ptr);
            if (str != null) return str;

            if (depth > 0)
            {
                // Read the head as a pointer of the target's width and follow it.
                ulong inner = _process.Is64Bit
                    ? (n >= 8 ? BitConverter.ToUInt64(buf, 0) : 0)
                    : (n >= 4 ? BitConverter.ToUInt32(buf, 0) : 0);
                if (inner != ptr && LooksLikePointer(inner))
                    return ResolvePointer(inner, depth - 1, buf, ref budget);
            }
            return null;
        }

        private bool LooksLikePointer(ulong v) => v >= 0x10000 && v < _process.MaxAddress;

        // Returns a prototype dereference (ArgumentIndex unset) if the bytes look
        // like an ANSI or UTF-16 string; otherwise null.
        private static Dereference? Classify(byte[] b, int n, ulong ptr)
        {
            // UTF-16: alternating printable / zero bytes.
            if (n >= 4 && b[1] == 0 && b[3] == 0 && IsPrint(b[0]) && IsPrint(b[2]))
            {
                int len = 0;
                bool printable = true;
                while (len + 1 < n && !(b[len] == 0 && b[len + 1] == 0))
                {
                    if (b[len + 1] != 0 || !IsStrChar(b[len]))
                    {
                        printable = false;
                        break;
                    }
                    len += 2;
                }
                bool terminated = printable && len + 1 < n && b[len] == 0 && b[len + 1] == 0;
                if (terminated && len >= 4)
                {
                    var data = new byte[len];
                    Array.Copy(b, data, len);
                    return new Dereference { Kind = DereferenceKind.WideString, Pointer = ptr, Data = data };
                }
            }
            // ANSI: a run of printable / whitespace bytes ending in a null. The run
            // starts on a real printable char but may contain tab/newline/CR, so a
            // message or format string ("…%s\n") isn't truncated at its first newline.
            if (IsPrint(b[0]))
            {
                int len = 0;
                while (len < n && b[len] != 0 && IsStrChar(b[len])) len++;
                if (len >= 3 && len < n && b[len] == 0)
                {
                    var data = new byte[len];
                    Array.Copy(b, data, len);
                    return new Dereference { Kind = DereferenceKind.AnsiString, Pointer = ptr, Data = data };
                }
            }
            return null;
        }

        private static bool IsPrint(byte c) => c >= 0x20 && c <= 0x7E;

        // Characters allowed inside a string run: printable ASCII plus the common
        // whitespace controls (tab, LF, CR) that legitimately appear in messages and
        // format strings — excluding them truncated such strings at the first newline.
        private static bool IsStrChar(byte c) => IsPrint(c) || c == 0x09 || c == 0x0A || c == 0x0D;

        /// <summary>
        /// Stop admitting new calls, allow writers that were already inside a stub
        /// to publish, and return every committed tail record before closing the
        /// session. Must not run concurrently with <see cref="Poll"/>.
        /// </summary>
        public List<CallRecord> StopAndDrain()
        {
            lock (_hookGate)
            {
                if (_disposed) return new List<CallRecord>();
                if (_stopping) throw new InvalidOperationException("Capture stop is already in progress.");
                _stopping = true;
                try { CloseAdmission(); RestoreAllHooks(); }
                catch { _stopping = false; throw; }
            }

            var tail = new List<CallRecord>();
            try
            {
                // Admission is closed while the process is suspended. A stub paused
                // before acquiring the publisher gate will skip; an admitted publisher
                // owns the gate until its last payload/context write has completed.
                long deadline = Environment.TickCount64 + 5000;
                while (_process.IsAlive && _buffer.HasActiveWriter(_code))
                {
                    if (Environment.TickCount64 >= deadline)
                        throw new TimeoutException("An admitted capture publisher has not finished; retry Stop.");
                    System.Threading.Thread.Sleep(5);
                }
                tail.AddRange(Poll());
                OutstandingReturnsAtStop = 0;
                if (_process.IsAlive)
                    foreach (ulong context in _returnContexts)
                    {
                        byte[] busy = new byte[4];
                        if (_code.Read(context, busy) == 4 && BitConverter.ToUInt32(busy) != 0)
                            OutstandingReturnsAtStop++;
                    }

                lock (_hookGate)
                {
                    FailedCleanup.TryRemove(this, out _);
                    _disposed = true;
                    _stopping = false;
                    _process.Dispose();
                }
                return tail;
            }
            catch
            {
                lock (_hookGate) _stopping = false;
                throw;
            }
        }

        private void CloseAdmission()
        {
            if (_admissionClosed || !_process.IsAlive) return;
            using var suspended = new ThreadSuspender(_process.Pid);
            _buffer.Disable(_code);
            _admissionClosed = true;
        }

        private void RestoreAllHooks()
        {
            if (!_process.IsAlive)
            {
                _hooks.Clear();
                _iatHooks.Clear();
                return;
            }

            var failures = new List<Exception>();
            if (_hooks.Count > 0 || _iatHooks.Count > 0)
            {
                try
                {
                    using var suspended = new ThreadSuspender(_process.Pid);
                    for (int i = _hooks.Count - 1; i >= 0; i--)
                    {
                        try { suspended.EnsurePatchSafe(_hooks[i].Target, _hooks[i].PatchLength, _process.Is64Bit); _hooks[i].Remove(); _hooks.RemoveAt(i); }
                        catch (Exception ex) { failures.Add(ex); }
                    }
                    for (int i = _iatHooks.Count - 1; i >= 0; i--)
                    {
                        try { _iatHooks[i].Remove(); _iatHooks.RemoveAt(i); }
                        catch (Exception ex) { failures.Add(ex); }
                    }
                }
                catch (Exception ex) { failures.Add(ex); }
            }

            if (failures.Count != 0)
                throw new AggregateException(
                    "One or more target hooks could not be restored.", failures);
        }

        public void Dispose()
        {
            lock (_hookGate)
            {
                if (_disposed) return;
                if (_stopping) return;
                try { CloseAdmission(); RestoreAllHooks(); }
                catch { FailedCleanup[this] = 0; throw; }
                FailedCleanup.TryRemove(this, out _);
                _disposed = true;
                // Deliberately DO NOT free the stubs/trampolines/buffer. A thread may
                // still be executing inside a stub or trampoline, or be poised to
                // return into one; freeing would crash the target. These regions are
                // reclaimed when the target exits. (Bounded leak per capture session.)
                try { _process.Dispose(); } catch { }
            }
        }
    }
}
