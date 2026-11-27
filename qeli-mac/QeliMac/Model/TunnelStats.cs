using Qeli.Shared.Model;
using Qeli.Shared.Vpn;

namespace QeliMac.Model;

internal sealed class TunnelStats
{
    internal static readonly TimeSpan ServiceMaximumAge = TimeSpan.FromSeconds(5);
    internal readonly record struct Frame(long Up, long Down, DateTime? Since,
        DesktopTunnelAddresses Addresses, TrafficHistory.Rate? Rate);

    internal TrafficHistory History { get; } = new();

    internal static DesktopServiceStatus? FreshConnectedService(DesktopServiceStatus? snapshot, DateTime now)
        => snapshot is { Status: nameof(VpnStatus.Connected) }
            && DesktopServiceStatus.Fresh(snapshot, now, ServiceMaximumAge) ? snapshot : null;

    internal Frame ObserveLocal(long tick, long up, long down, DateTime? since, DesktopTunnelAddresses addresses)
        => new(up, down, since, addresses, History.Add(tick, up, down, since, fresh: true));

    internal Frame? ObserveService(DesktopServiceStatus? snapshot, DateTime now)
    {
        if (FreshConnectedService(snapshot, now) is not { } fresh)
        {
            History.Pause();
            return null;
        }
        return new(fresh.BytesUp, fresh.BytesDown, fresh.Since, fresh.Addresses, History.AddService(fresh, fresh: true));
    }
}
