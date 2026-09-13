using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Threading;
using Cda.App;
using Cda.Core.Engine;
using Cda.Core.Model;
using Xunit;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Cda.App.Tests;

public sealed class CaptureLifecycleTests
{
    private static readonly BindingFlags Private = BindingFlags.NonPublic | BindingFlags.Instance;
    private static void Set(MainWindow window, string name, object? value) =>
        typeof(MainWindow).GetField(name, Private)!.SetValue(window, value);
    private static T Get<T>(MainWindow window, string name) =>
        (T)typeof(MainWindow).GetField(name, Private)!.GetValue(window)!;
    private static object? Call(MainWindow window, string name, params object[] args) =>
        typeof(MainWindow).GetMethod(name, Private)!.Invoke(window, args);

    [Fact]
    public Task ModeSwitchWaitsForAnAlreadyStoppingPollAndDiscardsItsTail() => OnDispatcher(async window =>
    {
        var completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        // This owner is deliberately never opened or disposed: the UI test exercises
        // only its immutable completion metadata, with no process instrumentation.
        var stopped = (CaptureSession)RuntimeHelpers.GetUninitializedObject(typeof(CaptureSession));
        Set(window, "_polling", true);
        Set(window, "_pollCompletion", completion);
        Set(window, "_stoppingCapture", stopped);
        var records = Get<List<CallRecord>>(window, "_captured");
        records.Add(new CallRecord(1, 0x100, 0x200));
        var transition = (Task<bool>)Call(window, "StopCaptureQuietly")!;
        Assert.False(transition.IsCompleted);
        Call(window, "CompleteExplicitStop", stopped, new List<CallRecord> { new(2, 0x300, 0x400) }, false);
        Set(window, "_polling", false);
        completion.SetResult(true);
        Assert.True(await transition);
        Assert.Single(records);
        Assert.Equal(0x200UL, records[0].Destination);
    });

    [Fact]
    public Task NewerModeRequestSupersedesAnOlderAwaitingRequest() => OnDispatcher(async window =>
    {
        var completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Set(window, "_polling", true);
        Set(window, "_pollCompletion", completion);
        var first = (Task<bool>)Call(window, "StopCaptureQuietly")!;
        var second = (Task<bool>)Call(window, "StopCaptureQuietly")!;
        Assert.False(first.IsCompleted);
        Assert.False(second.IsCompleted);
        Set(window, "_polling", false);
        completion.SetResult(true);
        Assert.False(await first);
        Assert.True(await second);
    });

    [Fact]
    public Task OrdinaryHistoryKeepsMoreThanFiftyThousandCalls() => OnDispatcher(window =>
    {
        var batch = new List<CallRecord>();
        for (int i = 0; i < 50010; i++) batch.Add(new CallRecord(i, 0x100, 0x200));
        Call(window, "AppendCapturedTimeOrdered", batch);
        Call(window, "AppendCapturedTimeOrdered", new List<CallRecord> { new(-1, 0x300, 0x400) });
        var records = Get<List<CallRecord>>(window, "_captured");
        Assert.Equal(50011, records.Count);
        Assert.Equal(-1, records[0].Time);
        Assert.Equal(50009, records[^1].Time);
        return Task.CompletedTask;
    });

    [Fact]
    public Task TargetResetDropsPreviousTraceAndItsClock() => OnDispatcher(window =>
    {
        Get<List<CallRecord>>(window, "_captured").Add(new CallRecord(1, 1, 2));
        Set(window, "_traceTimestampOrigin", (ulong?)1234);
        Call(window, "ResetTargetRecords");
        Assert.Empty(Get<List<CallRecord>>(window, "_captured"));
        Assert.Null(Get<ulong?>(window, "_traceTimestampOrigin"));
        return Task.CompletedTask;
    });

    private static readonly Lazy<Task<Dispatcher>> Ui = new(() =>
    {
        var ready = new TaskCompletionSource<Dispatcher>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                var dispatcher = Dispatcher.CurrentDispatcher;
                SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));
                var app = new Cda.App.App();
                app.InitializeComponent();
                app.ShutdownMode = System.Windows.ShutdownMode.OnExplicitShutdown;
                ready.SetResult(dispatcher);
                Dispatcher.Run();
            }
            catch (Exception ex) { ready.TrySetException(ex); }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return ready.Task;
    });

    private static async Task OnDispatcher(Func<MainWindow, Task> test)
    {
        var dispatcher = await Ui.Value.WaitAsync(TimeSpan.FromSeconds(30));
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _ = dispatcher.BeginInvoke(new Action(async () =>
        {
            MainWindow? window = null;
            try { window = new MainWindow(); await test(window); completion.SetResult(); }
            catch (Exception ex) { completion.SetException(ex); }
            finally { window?.Close(); }
        }));
        await completion.Task.WaitAsync(TimeSpan.FromSeconds(30));
    }
}
