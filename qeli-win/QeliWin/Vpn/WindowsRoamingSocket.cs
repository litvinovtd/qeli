using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace QeliWin.Vpn;

/// <summary>Applies the Windows half of roaming BIND_SOCKET to a borrowed Rust socket.
/// The socket remains owned by Rust; managed code changes only its egress interface and
/// exact local source before Rust connects it.</summary>
internal static class WindowsRoamingSocket
{
    private const int SocketError = -1;
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int IpProtoIp = 0;
    private const int IpProtoIpv6 = 41;
    private const int IpUnicastIf = 31;
    private const int Ipv6UnicastIf = 31;

    private const int SolSocket = 0xffff;
    private const int SoProtocolInfoW = 0x2005;
    private const int SoExclusiveAddrUse = -5;

    // The WDK's WSAPROTOCOL_INFOW is 628 bytes on both Win32 and Win64.
    // The address family follows WSAPROTOCOLCHAIN and iVersion.
    [StructLayout(LayoutKind.Explicit, Size = 628)]
    private struct ProtocolInfoW
    {
        [FieldOffset(76)] internal int AddressFamily;
    }

    [DllImport("Ws2_32.dll", SetLastError = true)]
    private static extern int getsockopt(UIntPtr socket, int level, int name,
        out ProtocolInfoW value, ref int length);

    [DllImport("Ws2_32.dll", SetLastError = true)]
    private static extern int getsockname(UIntPtr socket, byte[] name, ref int nameLength);

    [DllImport("Ws2_32.dll", SetLastError = true)]
    private static extern int setsockopt(UIntPtr socket, int level, int optionName,
        byte[] optionValue, int optionLength);

    [DllImport("Ws2_32.dll", SetLastError = true)]
    private static extern int bind(UIntPtr socket, byte[] name, int nameLength);

    [DllImport("Ws2_32.dll")]
    private static extern int WSAGetLastError();

    internal static void Bind(long socketHandle, uint interfaceIndex, IPAddress localAddress,
        ushort localPort = 0)
    {
        UIntPtr socket = ToSocket(socketHandle);
        int socketFamily = SocketFamily(socket);
        Bind(socket, socketFamily, interfaceIndex, localAddress, localPort);
    }

    internal static void Bind(long socketHandle, uint interfaceIndex,
        IReadOnlyList<IPAddress> localAddresses)
    {
        UIntPtr socket = ToSocket(socketHandle);
        int socketFamily = SocketFamily(socket);
        AddressFamily family = socketFamily == AfInet
            ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
        IPAddress localAddress = localAddresses.FirstOrDefault(address =>
                address.AddressFamily == family)
            ?? throw new InvalidOperationException(
                $"roaming path has no local address for socket family {socketFamily}");
        Bind(socket, socketFamily, interfaceIndex, localAddress, 0);
    }

    private static void Bind(UIntPtr socket, int socketFamily,
        uint interfaceIndex, IPAddress localAddress, ushort localPort)
    {
        if (interfaceIndex == 0)
            throw new ArgumentOutOfRangeException(nameof(interfaceIndex));
        if (localAddress.AddressFamily is not (AddressFamily.InterNetwork
            or AddressFamily.InterNetworkV6))
            throw new ArgumentException("roaming source must be IPv4 or IPv6", nameof(localAddress));
        if (!AddressBelongsToInterface(interfaceIndex, localAddress))
            throw new InvalidOperationException(
                $"roaming source {localAddress} is no longer assigned to interface {interfaceIndex}");

        int expectedFamily = localAddress.AddressFamily == AddressFamily.InterNetwork
            ? AfInet : AfInet6;
        if (socketFamily != expectedFamily)
            throw new InvalidOperationException(
                $"roaming socket family {socketFamily} does not match source {localAddress}");

        var option = BuildInterfaceOption(localAddress.AddressFamily, interfaceIndex);
        if (setsockopt(socket, option.level, option.name, option.value, option.value.Length)
            == SocketError)
            throw new SocketException(WSAGetLastError());

        if (localPort != 0)
        {
            // A published peer receive port must have one owner. TCP dials
            // use an ephemeral port, separately from the exclusive listener.
            byte[] exclusive = BitConverter.GetBytes(1);
            if (setsockopt(socket, SolSocket, SoExclusiveAddrUse, exclusive, exclusive.Length) == SocketError)
                throw new SocketException(WSAGetLastError());
        }
        byte[] address = BuildSockaddr(localAddress, localPort);
        if (bind(socket, address, address.Length) == SocketError)
            throw new SocketException(WSAGetLastError());
    }

    private static int SocketFamily(UIntPtr socket)
    {
        // BIND_SOCKET is called on a fresh Rust socket. Winsock rejects
        // getsockname until the socket has a local address.
        int length = Marshal.SizeOf<ProtocolInfoW>();
        if (getsockopt(socket, SolSocket, SoProtocolInfoW, out ProtocolInfoW info, ref length)
            == SocketError)
            throw new SocketException(WSAGetLastError());
        if (length != Marshal.SizeOf<ProtocolInfoW>())
            throw new InvalidOperationException("getsockopt returned incomplete protocol information");
        int family = info.AddressFamily;
        if (family is not (AfInet or AfInet6))
            throw new InvalidOperationException($"unsupported roaming socket family {family}");
        return family;
    }

    private static bool AddressBelongsToInterface(uint interfaceIndex, IPAddress localAddress)
    {
        foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != OperationalStatus.Up) continue;
            IPInterfaceProperties properties;
            try { properties = adapter.GetIPProperties(); }
            catch { continue; }
            uint index;
            try
            {
                index = localAddress.AddressFamily == AddressFamily.InterNetwork
                    ? unchecked((uint)(properties.GetIPv4Properties()?.Index ?? -1))
                    : unchecked((uint)(properties.GetIPv6Properties()?.Index ?? -1));
            }
            catch { continue; }
            if (index != interfaceIndex) continue;
            return properties.UnicastAddresses.Any(item =>
                Normalize(item.Address).Equals(Normalize(localAddress)));
        }
        return false;
    }

    private static IPAddress Normalize(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static UIntPtr ToSocket(long socketHandle)
    {
        if (socketHandle < 0)
            throw new ArgumentOutOfRangeException(nameof(socketHandle));
        ulong value = unchecked((ulong)socketHandle);
        if (UIntPtr.Size == 4 && value > uint.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(socketHandle));
        return UIntPtr.Size == 8 ? new UIntPtr(value) : new UIntPtr((uint)value);
    }

    private static (int level, int name, byte[] value) BuildInterfaceOption(
        AddressFamily family, uint interfaceIndex)
    {
        var value = new byte[sizeof(uint)];
        if (family == AddressFamily.InterNetwork)
        {
            // IP_UNICAST_IF is the unusual Winsock exception: its DWORD interface index
            // is passed in network byte order.
            BinaryPrimitives.WriteUInt32BigEndian(value, interfaceIndex);
            return (IpProtoIp, IpUnicastIf, value);
        }
        if (family == AddressFamily.InterNetworkV6)
        {
            // IPV6_UNICAST_IF consumes a host-order DWORD.
            if (BitConverter.IsLittleEndian)
                BinaryPrimitives.WriteUInt32LittleEndian(value, interfaceIndex);
            else
                BinaryPrimitives.WriteUInt32BigEndian(value, interfaceIndex);
            return (IpProtoIpv6, Ipv6UnicastIf, value);
        }
        throw new ArgumentException("interface option family must be IPv4 or IPv6", nameof(family));
    }

    private static byte[] BuildSockaddr(IPAddress address, ushort port = 0)
    {
        bool ipv6 = address.AddressFamily == AddressFamily.InterNetworkV6;
        if (!ipv6 && address.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("sockaddr family must be IPv4 or IPv6", nameof(address));
        var sockaddr = new byte[ipv6 ? 28 : 16];
        BinaryPrimitives.WriteUInt16LittleEndian(sockaddr, ipv6 ? (ushort)AfInet6 : (ushort)AfInet);
        BinaryPrimitives.WriteUInt16BigEndian(sockaddr.AsSpan(2), port);
        address.GetAddressBytes().CopyTo(sockaddr, ipv6 ? 8 : 4);
        if (ipv6)
            BinaryPrimitives.WriteUInt32LittleEndian(sockaddr.AsSpan(24), checked((uint)address.ScopeId));
        return sockaddr;
    }

    private static void VerifyExclusivePort(Action<string, bool> check, IPAddress address,
        uint index, SocketType type, ProtocolType protocol)
    {
        ushort port;
        using (var probe = new Socket(address.AddressFamily, type, protocol))
        {
            probe.Bind(new IPEndPoint(address, 0));
            port = checked((ushort)((IPEndPoint)probe.LocalEndPoint!).Port);
        }
        using var owner = new Socket(address.AddressFamily, type, protocol);
        Bind(owner.Handle.ToInt64(), index, address, port);
        var name = new byte[28];
        int length = name.Length;
        bool exact = getsockname(ToSocket(owner.Handle.ToInt64()), name, ref length) != SocketError
            && BinaryPrimitives.ReadUInt16BigEndian(name.AsSpan(2)) == port;
        if (protocol == ProtocolType.Tcp) owner.Listen(1);
        check($"peer socket: reserve exact {address.AddressFamily} {type} port", exact);

        using var competing = new Socket(address.AddressFamily, type, protocol);
        competing.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        bool blocked = false;
        try { competing.Bind(new IPEndPoint(address, port)); }
        catch (SocketException error) when (error.SocketErrorCode is System.Net.Sockets.SocketError.AddressAlreadyInUse
            or System.Net.Sockets.SocketError.AccessDenied) { blocked = true; }
        check($"peer socket: another {address.AddressFamily} {type} socket cannot share the port", blocked);
    }

    internal static void RunSelfTest(Action<string, bool> check)
    {
        foreach (var (address, index) in new[]
        {
            (IPAddress.Loopback, NetworkInterface.LoopbackInterfaceIndex),
            (IPAddress.IPv6Loopback, NetworkInterface.IPv6LoopbackInterfaceIndex),
        })
        {
            if (address.AddressFamily == AddressFamily.InterNetworkV6 && !Socket.OSSupportsIPv6)
                continue;
            foreach (var (type, protocol) in new[]
            {
                (SocketType.Stream, ProtocolType.Tcp),
                (SocketType.Dgram, ProtocolType.Udp),
            })
            {
                using var socket = new Socket(address.AddressFamily, type, protocol);
                Bind(socket.Handle.ToInt64(), checked((uint)index), address);
                // Native bind does not update the managed Socket's endpoint cache.
                var name = new byte[28];
                int length = name.Length;
                bool bound = getsockname(ToSocket(socket.Handle.ToInt64()), name, ref length)
                    != SocketError;
                int expectedFamily = address.AddressFamily == AddressFamily.InterNetwork ? AfInet : AfInet6;
                check($"roaming socket: bind fresh {address.AddressFamily} {type} to the loopback interface",
                    bound && BinaryPrimitives.ReadUInt16LittleEndian(name) == expectedFamily
                    && BinaryPrimitives.ReadUInt16BigEndian(name.AsSpan(2)) != 0
                    && name.AsSpan(expectedFamily == AfInet ? 4 : 8, address.GetAddressBytes().Length)
                        .SequenceEqual(address.GetAddressBytes()));
                VerifyExclusivePort(check, address, checked((uint)index), type, protocol);
            }
        }

        var ipv4 = BuildInterfaceOption(AddressFamily.InterNetwork, 0x01020304);
        check("roaming socket: IPv4 interface index uses network byte order",
            ipv4 == (IpProtoIp, IpUnicastIf, ipv4.value)
            && ipv4.value.SequenceEqual(new byte[] { 1, 2, 3, 4 }));
        var ipv6 = BuildInterfaceOption(AddressFamily.InterNetworkV6, 0x01020304);
        byte[] hostOrder = BitConverter.IsLittleEndian
            ? new byte[] { 4, 3, 2, 1 } : new byte[] { 1, 2, 3, 4 };
        check("roaming socket: IPv6 interface index uses host byte order",
            ipv6.level == IpProtoIpv6 && ipv6.name == Ipv6UnicastIf
            && ipv6.value.SequenceEqual(hostOrder));

        byte[] sockaddr4 = BuildSockaddr(IPAddress.Parse("192.0.2.44"));
        check("roaming socket: IPv4 sockaddr binds the exact source with port zero",
            sockaddr4.Length == 16
            && BinaryPrimitives.ReadUInt16LittleEndian(sockaddr4) == AfInet
            && sockaddr4.AsSpan(2, 2).SequenceEqual(new byte[2])
            && sockaddr4.AsSpan(4, 4).SequenceEqual(new byte[] { 192, 0, 2, 44 }));
        byte[] sockaddr6 = BuildSockaddr(IPAddress.Parse("2001:db8::44"));
        check("roaming socket: IPv6 sockaddr binds the exact source with port zero",
            sockaddr6.Length == 28
            && BinaryPrimitives.ReadUInt16LittleEndian(sockaddr6) == AfInet6
            && sockaddr6.AsSpan(8, 16).SequenceEqual(IPAddress.Parse("2001:db8::44").GetAddressBytes()));

        bool rejected = false;
        try { _ = ToSocket(-1); }
        catch (ArgumentOutOfRangeException) { rejected = true; }
        check("roaming socket: negative native handle is rejected before Winsock", rejected);
        if (UIntPtr.Size == 8)
            check("roaming socket: 64-bit SOCKET is preserved without truncation",
                ToSocket(0x0000000100000001).ToUInt64() == 0x0000000100000001);
    }
}
