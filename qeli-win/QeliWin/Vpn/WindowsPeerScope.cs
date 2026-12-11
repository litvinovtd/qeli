using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace QeliWin.Vpn;

internal sealed record WindowsPeerScope(
    uint InterfaceIndex, int Protocol, bool Listen,
    IPAddress Local, ushort LocalPort, IPAddress Remote, ushort RemotePort)
{
    private sealed record Request(
        [property: JsonPropertyName("id")] ulong Id,
        [property: JsonPropertyName("add")] bool Add,
        [property: JsonPropertyName("interface_index")] uint InterfaceIndex,
        [property: JsonPropertyName("protocol")] int Protocol,
        [property: JsonPropertyName("listen")] bool Listen,
        [property: JsonPropertyName("local_ip")] string LocalIp,
        [property: JsonPropertyName("local_port")] ushort LocalPort,
        [property: JsonPropertyName("remote_ip")] string RemoteIp,
        [property: JsonPropertyName("remote_port")] ushort RemotePort);

    internal static (ulong Id, bool Add, WindowsPeerScope Scope) Decode(ReadOnlySpan<byte> payload)
    {
        var r = JsonSerializer.Deserialize<Request>(payload)
            ?? throw new InvalidDataException("missing direct peer permit");
        if (r.Id == 0 || !IPAddress.TryParse(r.LocalIp, out var local)
            || !IPAddress.TryParse(r.RemoteIp, out var remote))
            throw new InvalidDataException("invalid direct peer permit");
        var scope = new WindowsPeerScope(r.InterfaceIndex, r.Protocol, r.Listen,
            local, r.LocalPort, remote, r.RemotePort);
        scope.Validate();
        return (r.Id, r.Add, scope);
    }

    private static bool IsEndpoint(IPAddress address) => address.AddressFamily switch
    {
        AddressFamily.InterNetwork => !address.Equals(IPAddress.Any)
            && !address.Equals(IPAddress.Broadcast) && !IPAddress.IsLoopback(address)
            && address.GetAddressBytes()[0] is > 0 and < 224,
        AddressFamily.InterNetworkV6 => !address.Equals(IPAddress.IPv6Any)
            && !address.IsIPv4MappedToIPv6 && !address.IsIPv6Multicast
            && !address.IsIPv6LinkLocal && !IPAddress.IsLoopback(address) && address.ScopeId == 0,
        _ => false,
    };

    private void Validate()
    {
        if (InterfaceIndex == 0 || Protocol is not (6 or 17) || LocalPort < 1024
            || (Listen ? Protocol != 6 || RemotePort != 0 : RemotePort < 1024)
            || !IsEndpoint(Local) || !IsEndpoint(Remote)
            || Local.AddressFamily != Remote.AddressFamily || Local.Equals(Remote))
            throw new InvalidDataException("invalid direct peer network scope");
    }

    internal string OutboundClause()
    {
        Validate();
        string family = Local.AddressFamily == AddressFamily.InterNetwork ? "ip" : "ipv6";
        string layer = Protocol == 6 ? "tcp" : "udp";
        string destination = Listen ? "" : $" and {layer}.DstPort == {RemotePort}";
        return $"(ifIdx == {InterfaceIndex} and {family} and {family}.SrcAddr == {Local}"
            + $" and {family}.DstAddr == {Remote} and {layer} and {layer}.SrcPort == {LocalPort}{destination})";
    }

    internal string ResolveInterface(string tunnelAlias)
    {
        Validate();
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != OperationalStatus.Up
                || adapter.Name.Equals(tunnelAlias, StringComparison.OrdinalIgnoreCase))
                continue;
            var ip = adapter.GetIPProperties();
            int? index = Local.AddressFamily == AddressFamily.InterNetwork
                ? ip.GetIPv4Properties()?.Index : ip.GetIPv6Properties()?.Index;
            if (index == InterfaceIndex && ip.UnicastAddresses.Any(entry => entry.Address.Equals(Local)))
                return adapter.Name;
        }
        throw new InvalidOperationException("direct peer source no longer belongs to the physical interface");
    }

    private static string Quote(string value) => "'" + value.Replace("'", "''") + "'";
    private static string RuleName(ulong id, string direction) =>
        $"qeli_ks_peer_{Environment.ProcessId}_{id.ToString(CultureInfo.InvariantCulture)}_{direction}";

    internal string AddRules(ulong id, string group, string program, string alias)
    {
        Validate();
        if (!Path.IsPathFullyQualified(program)
            || Path.GetFileName(program).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("direct peer firewall requires a dedicated Qeli executable");
        string protocol = Protocol == 6 ? "TCP" : "UDP";
        string scope = $"-Group {Quote(group)} -Program {Quote(program)} -Protocol {protocol}"
            + $" -LocalAddress {Local} -LocalPort {LocalPort} -RemoteAddress {Remote}"
            + $" -InterfaceAlias {Quote(alias)} -Action Allow -Profile Any";
        if (!Listen) scope += $" -RemotePort {RemotePort}";
        var command = new StringBuilder();
        command.AppendLine($"New-NetFirewallRule -Name '{RuleName(id, "out")}'"
            + $" -DisplayName 'Qeli direct peer outbound' -Direction Outbound {scope} | Out-Null");
        if (Listen || Protocol == 17)
            command.AppendLine($"New-NetFirewallRule -Name '{RuleName(id, "in")}'"
                + $" -DisplayName 'Qeli direct peer inbound' -Direction Inbound {scope} | Out-Null");
        return command.ToString();
    }

    internal static string RemoveRules(ulong id, string group)
    {
        // Reading the whole group with Stop distinguishes a failed policy read
        // from the normal case where the exact names have already disappeared.
        return $"Get-NetFirewallRule -ErrorAction Stop | Where-Object {{ $_.Group -eq {Quote(group)}"
            + $" -and ($_.Name -eq '{RuleName(id, "out")}' -or $_.Name -eq '{RuleName(id, "in")}') }}"
            + " | Remove-NetFirewallRule -ErrorAction Stop";
    }
}
