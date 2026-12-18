using System.ServiceProcess;
using Qeli.Shared.Vpn;

namespace QeliWin.Service;

internal readonly record struct ServiceObservation(VpnStatus Status, string? Extra, ServiceStatus? Snapshot,
    bool CleanupIncomplete = false)
{
    internal static ServiceObservation Resolve(ServiceControllerStatus state, ServiceStatus? snapshot, DateTime now,
        long? nowMonotonicMs = null)
    {
        // An explicit cleanup failure remains authoritative while SCM finishes stopping.
        if (ServiceState.PreviousCleanupFailure(snapshot) is { } explicitFailure)
            return new(VpnStatus.Error, explicitFailure, snapshot, CleanupIncomplete: true);
        if (state == ServiceControllerStatus.Stopped)
        {
            if (snapshot?.CleanShutdown == false)
                return new(VpnStatus.Error, snapshot.Extra ?? "Windows service did not confirm a clean network shutdown",
                    null, CleanupIncomplete: true);
            if (snapshot?.Status == nameof(VpnStatus.Error))
                return new(VpnStatus.Error, snapshot.Extra, snapshot);
            return new(VpnStatus.Disconnected, null, null);
        }
        if (state == ServiceControllerStatus.StartPending) return new(VpnStatus.Connecting, null, null);
        if (state != ServiceControllerStatus.Running)
            return new(VpnStatus.Error, $"Service state: {state}", null);
        if (snapshot == null) return new(VpnStatus.Error, "Service status is unavailable", null);
        // Read the same boot-relative clock after the caller has read the snapshot.
        if (snapshot.MonotonicTimeMs.HasValue && nowMonotonicMs is null)
            nowMonotonicMs = ServiceMonotonicClock.NowMilliseconds;
        if (!Qeli.Shared.Model.DesktopServiceStatus.Fresh(snapshot, now, TimeSpan.FromSeconds(10), nowMonotonicMs))
            return new(VpnStatus.Error, "Service status is stale; tunnel state is unknown", null);
        if (!Enum.TryParse<VpnStatus>(snapshot.Status, out var status) || !Enum.IsDefined(status)
            || snapshot.Status != status.ToString())
            return new(VpnStatus.Error, "Service status is invalid", null);
        return new(status, snapshot.Extra, snapshot);
    }
}
