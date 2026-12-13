using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System.IO;
using QeliWin.Vpn;
using Qeli.Shared.Model;
using Qeli.Shared.Vpn;

namespace QeliWin.Service;

/// <summary>Boots the generic host configured as a Windows Service.</summary>
public static class ServiceHostRunner
{
    public static void Run()
    {
        // Headless service never quarantines data or silently loses saved intent.
        using (StorageMigration.EnterGate()) ServiceState.EnsureDir();
        var builder = Host.CreateApplicationBuilder();
        builder.Services.AddWindowsService(o => o.ServiceName = ServiceManager.ServiceName);
        builder.Services.AddHostedService<QeliWorker>();
        builder.Build().Run();
    }
}

/// <summary>
/// The actual VPN, running headless under LocalSystem. Loads the configured profile,
/// brings up the tunnel (Wintun works in session 0), self-reconnects, and mirrors
/// status/log into %ProgramData% files the GUI reads.
/// </summary>
public sealed class QeliWorker : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (ServiceState.PreviousCleanupFailure(ServiceState.ReadExistingStatus()) is { } failure)
        {
            // An idle generation owns no network resources and cannot certify
            // that the previous generation's recovery has completed.
            ServiceState.AppendLog($"Service start refused: {failure}");
            return;
        }
        ServiceState.ResetLog();
        ServiceState.AppendLog("Service starting");
        // Invalidate any predecessor's stop acknowledgment before taking network ownership.
        ServiceState.WriteLifecycleStatus(false, VpnStatus.Connecting);

        var tunnel = new VpnTunnel();
        VpnStatus last = VpnStatus.Disconnected;
        string? lastExtra = null;
        string? activeProfileName = null;
        string? activeProfileId=null;string? activeSessionId=null;
        int cleanupPending = 0;
        tunnel.LogLine += ServiceState.AppendLog;
        tunnel.StatusChanged += (s, extra) =>
        {
            if (Volatile.Read(ref cleanupPending) != 0)
            {
                // StopWithRetry owns the terminal status until cleanup completes.
                // A late transport callback must not replace Error with Connected/Idle.
                return;
            }
            last = s; lastExtra = extra;
            ServiceState.WriteStatus(s, extra, tunnel.BytesUp, tunnel.BytesDown, tunnel.ConnectedSince, tunnel.TunnelAddresses, activeProfileName, activeProfileId, activeSessionId, tunnel.FailureKind);
        };
        tunnel.ConnectionDropped += msg => ServiceState.AppendLog($"Connection lost: {msg}");

        bool started = false;
        bool needsCleanup = false;
        bool startRefused = false;
        bool missingProfileLogged = false;
        bool missingExecutableLogged = false;
        // Keep the heartbeat within the GUI/CLI's existing 10-second freshness limit.
        var idleStatus = new IdleServiceStatusCadence(TimeSpan.FromSeconds(5));
        try
        {
            // SCM intentionally auto-starts this worker at boot, but the worker is idle
            // until the user's persistent intent says Connect. This separates "daemon is
            // available" from "VPN should be connected" and prevents a stopped tunnel from
            // silently returning after reboot.
            while (!stoppingToken.IsCancellationRequested)
            {
                bool desired = ServiceState.DesiredConnected();
                if (desired || started) idleStatus.LeaveIdle();
                if (!desired) startRefused = false;
                string? executable = Environment.ProcessPath;
                if (desired && (string.IsNullOrEmpty(executable) || !File.Exists(executable)))
                {
                    if (!missingExecutableLogged)
                    {
                        ServiceState.AppendLog(
                            "Qeli executable disappeared вЂ” disabling boot connection and cleaning up");
                        missingExecutableLogged = true;
                    }
                    ServiceState.SetDesiredConnected(false);
                    desired = false;
                }

                if (desired && !needsCleanup && !startRefused)
                {
                    Qeli.Shared.Model.VpnConfig? cfg;
                    try { cfg = ServiceState.LoadProfile(); }
                    catch (Exception error)
                    {
                        last = VpnStatus.Error;
                        lastExtra = $"Service profile refused: {error.Message}";
                        ServiceState.AppendLog(lastExtra);
                        ServiceState.WriteStatus(last, lastExtra, profileId:activeProfileId, sessionId:activeSessionId, failureKind:tunnel.FailureKind);
                        startRefused = true;
                        continue;
                    }
                    if (cfg == null)
                    {
                        if (!missingProfileLogged)
                        {
                            ServiceState.AppendLog(
                                "No service profile configured вЂ” staying disconnected");
                            missingProfileLogged = true;
                        }
                        last = VpnStatus.Disconnected;
                        lastExtra = null;
                    }
                    else
                    {
                        missingProfileLogged = false;
                        ServiceState.AppendLog($"Connecting profile '{cfg.DisplayName}'");
                        if (stoppingToken.IsCancellationRequested || !ServiceState.DesiredConnected()) continue;
                        activeProfileName = cfg.DisplayName;
                        activeProfileId=cfg.Id;activeSessionId=Guid.NewGuid().ToString("N");
                        tunnel.LogLevel = cfg.LoggingLevel;
                        // An unsuccessful Start can still own firewall or adapter state.
                        needsCleanup = true;
                        started = tunnel.Start(cfg);
                        startRefused = !started;
                    }
                }
                else if (needsCleanup && (!desired || Volatile.Read(ref cleanupPending) != 0))
                {
                    Volatile.Write(ref cleanupPending, 1);
                    started = false;
                    needsCleanup = !StopWithRetry(tunnel);
                    if (needsCleanup)
                    {
                        last = VpnStatus.Error;
                        lastExtra = CleanupIncomplete;
                    }
                    else
                    {
                        Volatile.Write(ref cleanupPending, 0);
                        last = VpnStatus.Disconnected;
                        lastExtra = null;
                    }
                }

                if (!desired && !needsCleanup)
                    idleStatus.Publish(null, ServiceState.TryWriteIdleStatus);
                else if (started && desired && Volatile.Read(ref cleanupPending) == 0)
                {
                    // In service mode the GUI has no in-process tunnel and its
                    // NetworkAddressChanged/PowerModeChanged handlers cannot reach this instance.
                    try { tunnel.OnNetworkChanged(); }
                    catch (Exception e)
                    {
                        ServiceState.AppendLog($"Network-state poll failed: {e.Message}");
                    }
                    ServiceState.WriteStatus(last, lastExtra, tunnel.BytesUp, tunnel.BytesDown,
                        tunnel.ConnectedSince, tunnel.TunnelAddresses, activeProfileName, activeProfileId, activeSessionId, tunnel.FailureKind);
                }
                else if (last == VpnStatus.Error)
                    ServiceState.WriteStatus(last, lastExtra, profileId:activeProfileId, sessionId:activeSessionId, failureKind:tunnel.FailureKind);
                else ServiceState.WriteStatus(VpnStatus.Disconnected, null);

                try { await Task.Delay(1000, stoppingToken); }
                catch (TaskCanceledException) { break; }
            }
        }
        finally
        {
            ServiceState.AppendLog("Service stopping");
            Volatile.Write(ref cleanupPending, 1);
            bool cleaned = !needsCleanup || StopWithRetry(tunnel);
            ServiceState.WriteLifecycleStatus(cleaned, cleaned ? VpnStatus.Disconnected : VpnStatus.Error,
                cleaned ? null : CleanupIncomplete);
        }
    }

    internal const string CleanupIncomplete =
        "Tunnel cleanup remains incomplete; routes/DNS/firewall may still require recovery";

    private static bool StopWithRetry(VpnTunnel tunnel)
        => TryStop(tunnel.Stop, ServiceState.AppendLog, Thread.Sleep);

    internal static bool TryStop(Action stop, Action<string> log, Action<int> delay)
    {
        for (int attempt = 1; attempt <= 3; attempt++)
        {
            try { stop(); return true; }
            catch (Exception error)
            {
                log(
                    $"Tunnel cleanup attempt {attempt}/3 failed: {error.Message}");
                if (attempt < 3) delay(250);
            }
        }
        log(
            "SECURITY: tunnel cleanup remains incomplete; service stays in Error for retry");
        return false;
    }
}
