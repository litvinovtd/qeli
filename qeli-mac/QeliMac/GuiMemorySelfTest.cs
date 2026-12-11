using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input.Platform;
using Avalonia.Threading;
using QeliMac.Model;
using Qeli.Shared;
using Qeli.Shared.Model;
using System.Runtime.CompilerServices;

namespace QeliMac;

/// <summary>Build-tools-only tests. No profiles, privileged helpers or VPN are opened.</summary>
internal static class GuiMemorySelfTest
{
    internal static int Run()
    {
        AppBuilder.Configure<App>()
            .UseSkia()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = true })
            .WithInterFont()
            .SetupWithoutStarting();
        int count = 0, failed = 0;
        void Check(string name, bool ok)
        {
            count++;
            Console.WriteLine($"  [{(ok ? "PASS" : "FAIL")}] {name}");
            if (!ok) failed++;
        }

        var logs = new DesktopLogBuffer();
        var text = new TextBox { IsReadOnly = true };
        string key = "a";
        using var view = new BufferedLogView(text, logs, () => key);
        logs.SetTarget(key);
        view.SetActive(true);
        int paints = 0;
        text.PropertyChanged += (_, change) => { if (change.Property == TextBox.TextProperty) paints++; };

        for (int i = 0; i < 10_000; i++) logs.AppendCurrent($"message {i}\n");
        Check("log bursts do not enqueue/perform per-message text updates", paints == 0);
        view.Flush();
        Check("one flush paints the complete latest log", paints == 1 && text.Text!.EndsWith("message 9999\n"));
        for (int i = 0; i < 100; i++) view.Flush();
        Check("unchanged frames do not replace textbox text", paints == 1);
        for (int i = 0; i < 100; i++) { logs.AppendCurrent($"tail {i}\n"); view.Flush(); }
        Check("read-only log never retains undo/redo history", !text.IsUndoEnabled && !text.CanUndo && !text.CanRedo);

        view.SetActive(false);
        int hiddenPaints = paints;
        logs.AppendCurrent("last message while hidden\n");
        view.Flush();
        Check("hidden presentation releases text but collection continues",
            text.Text == "" && paints == hiddenPaints && logs.Read(key).EndsWith("last message while hidden\n"));
        view.SetActive(true);
        Check("show restores the latest diagnostics without losing hidden messages",
            text.Text!.EndsWith("last message while hidden\n") && !text.CanUndo);
        key = "b";
        logs.Append(key, "other profile\n");
        view.Flush();
        Check("profile switch renders only the selected profile", text.Text == "other profile\n");
        logs.Append(key, "not yet painted\n");
        Check("copy source includes messages not yet painted", logs.Read(key).EndsWith("not yet painted\n") && text.Text == "other profile\n");
        logs.Clear(key);
        view.Flush();
        Check("clear also clears the visible text", text.Text == "" && !text.CanUndo);

        // A/B on the actual Avalonia property path, independent of process RSS:
        // the default undo host retains the old string; the optimized host does not.
        var baseline = new TextBox { IsReadOnly = true };
        var optimized = new TextBox { IsReadOnly = true, IsUndoEnabled = false };
        var baselineOld = ReplaceText(baseline);
        var optimizedOld = ReplaceText(optimized);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        Check("undo-disabled textbox releases old full-text snapshots",
            baselineOld.TryGetTarget(out _) && !optimizedOld.TryGetTarget(out _));
        GC.KeepAlive(baseline);
        GC.KeepAlive(optimized);

        CheckDashboard(Check);

        Console.WriteLine($"MAC_GUI_MEMORY_CHECKS={count}; FAILED={failed}");
        return failed == 0 ? 0 : 1;
    }

    private static void CheckDashboard(Action<string, bool> check)
    {
        var stats = new TunnelStats();
        var window = new MainWindow(stats, layoutOnly: true);
        var graph = window.FindControl<TrafficChart>("TrafficGraph")!;
        var legend = window.FindControl<TextBlock>("TrafficLegend")!;
        var scale = window.FindControl<TextBlock>("TrafficScale")!;
        var ip4 = window.FindControl<TextBlock>("IpVal")!;
        var ip6 = window.FindControl<TextBlock>("Ip6Val")!;
        var copy4 = window.FindControl<Button>("CopyIpv4")!;
        var copy6 = window.FindControl<Button>("CopyIpv6")!;

        var since = DateTime.Now;
        var ipv4 = "198.51.100.123";
        var ipv6 = "2001:db8:ffff:ffff:ffff:ffff:ffff:abcd";
        var dual = new DesktopTunnelAddresses(ipv4, ipv6);
        window.RenderStats(stats.ObserveLocal(1000, 0, 0, since, dual));
        check("address tiles render IPv4 and IPv6 independently",
            ip4.Text == ipv4 && ip6.Text == ipv6 && copy4.IsEnabled && copy6.IsEnabled);
        check("address tooltips retain the full values", Equals(ToolTip.GetTip(ip4), ipv4) && Equals(ToolTip.GetTip(ip6), ipv6));
        check("first frame has no fake chart scale", scale.Text == "—" && graph.Maximum == 0);

        window.RenderStats(stats.ObserveLocal(2000, 1024, 8192, since, new DesktopTunnelAddresses(Ipv6: ipv6)));
        check("IPv6-only disables IPv4 copy without hiding IPv6", ip4.Text == "—" && !copy4.IsEnabled && copy6.IsEnabled);
        window.RenderStats(stats.ObserveLocal(3000, 1024L * 1024 * 1024, 8192, since, dual));
        check("chart scale is derived from the peak of both series", graph.Maximum == 1024L * 1024 * 1024 - 1024);
        window.Show();
        foreach (var language in new[] { "en", "ru" })
        {
            Loc.SetLanguage(language);
            window.ApplyTileLabels();
            foreach (var width in new[] { 860, 1440 })
            {
                window.Width = width;
                Dispatcher.UIThread.RunJobs();
                AvaloniaHeadlessPlatform.ForceRenderTimerTick();
                check($"chart and complete one-line legend fit at {width} px ({language})",
                    legend.Text == Loc.T("TrafficLegend") && graph.Bounds.Width > 0
                    && legend.Bounds.Y == scale.Bounds.Y && legend.Bounds.Right <= scale.Bounds.Left
                    && scale.Bounds.Right <= ((Control)scale.Parent!).Bounds.Width + 0.5);
            }
        }

        var clipboard = window.Clipboard!;
        MainWindow.CopyAddressAsync(clipboard, dual, ipv6: false).GetAwaiter().GetResult();
        check("copy IPv4 writes only the full IPv4 address", clipboard.TryGetTextAsync().GetAwaiter().GetResult() == ipv4);
        MainWindow.CopyAddressAsync(clipboard, dual, ipv6: true).GetAwaiter().GetResult();
        check("copy IPv6 writes only the full IPv6 address", clipboard.TryGetTextAsync().GetAwaiter().GetResult() == ipv6);
        MainWindow.CopyAddressAsync(clipboard, DesktopTunnelAddresses.Empty, ipv6: true).GetAwaiter().GetResult();
        check("copying a missing address leaves clipboard unchanged", clipboard.TryGetTextAsync().GetAwaiter().GetResult() == ipv6);

        window.RenderStats(null);
        check("disconnect clears addresses, tooltips and copy actions but preserves chart",
            ip4.Text == "—" && ip6.Text == "—" && ToolTip.GetTip(ip4) is null && ToolTip.GetTip(ip6) is null
            && !copy4.IsEnabled && !copy6.IsEnabled && graph.Maximum > 0);
        window.Close();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference<string> ReplaceText(TextBox box)
    {
        string old = new('x', 4096);
        var weak = new WeakReference<string>(old);
        box.Text = old;
        box.Text = "replacement";
        return weak;
    }
}
