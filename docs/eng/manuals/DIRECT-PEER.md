# Direct connections within one profile

[Русская версия](../../ru/manuals/DIRECT-PEER.md)

Qeli clients on the same profile can exchange packets directly using their assigned VPN addresses. The server resolves the destination address to a live session and authorizes pairs on demand. Server forwarding remains available throughout. The feature is experimental and disabled by default.

Use this feature between trusted devices, including local network gateways, to reduce forwarding through the server. Direct paths use their own encrypted traffic format, without the masking configured for the tunnel to the server. A network that filters traffic may block the direct path separately. Only bytes forwarded by the server appear in its traffic totals.

## Availability

| Component | 0.8.6 build support | Verified runtime scope |
|---|---|---|
| Server | Linux amd64/arm64 and Docker build recipes. Custom builds require `experimental-peer-control`. | The network scenarios below ran on Linux x86_64. |
| Linux and Android | Stock Linux amd64/arm64 and Android builds. | Path changes with kill switch were tested on Linux x86_64 and an Android 14 emulator. |
| macOS | Native recipe includes the core. With the Qeli kill switch, peer traffic uses server forwarding. | The universal2 library built and passed ABI checks. Network testing on macOS is pending. |
| iOS | Native recipe includes the core. | Build and network qualification require the iPhone SDK and an iOS test device or simulator. |
| OpenWrt and Keenetic | OpenWrt x86_64, ARM64 and ARMv7 and Keenetic ARM64 can be built with direct paths. | The x86_64 router binary passed a Linux lab network test. ARM builds were checked. On-device router testing is pending. |
| Windows x64 | Both GUI EXEs and both CLI ZIPs include the stock DLL with Direct Peer. With the full-tunnel kill switch, Qeli opens scoped permits for its own peer sockets. | DLL inclusion was verified in all four packages. Automated tests covered both switches, callback registration and UDP/TCP rules. Direct paths and server fallback were tested with a simulated network plan. An end-to-end Wintun and WinDivert run with the kill switch enabled is still pending. |
| MIPS | Router binaries use server forwarding. Omit the Direct Peer keys from their INI. | Direct Peer is unavailable. |

Windows packages expose both profile switches when their DLL includes Direct Peer. In full-tunnel Wintun mode, the application registers a firewall callback before connecting. It scopes Windows Firewall permits to the Qeli executable, the physical interface and the endpoints of exclusive Qeli sockets. The WinDivert drop gate permits the corresponding tuples. If the callback is missing or denies a permit, the pair uses server forwarding. Profiles using the per-application filter with a kill switch also use server forwarding.

Clients must connect to the **same active TUN profile** with the pinned server key (`key`) and `bind_static = true`. Both dynamic and static VPN addresses work. Dual-stack clients can establish separate IPv4 and IPv6 pairs. For a direct path, update the server and both clients to builds that support Direct Peer without ALPN. If any participant uses the previous protocol, traffic uses the main tunnel through the server. With a compatible direct protocol, peers can exchange traffic even when one version lacks telemetry. The panel shows the path for each direction that supplies reports.

## Enable the feature

1. Add these settings to the existing server profile. Replace `main` with your
   profile name and keep its addresses, pool and transport settings.

   ```ini
   [profile:main]
   tun.device_type = tun
   routing.client_to_client = true
   routing.peer_direct = true
   ```

   `routing.client_to_client` enables ordinary forwarding within the whole profile,
   subject to its ACLs. This also affects clients with direct connections disabled.
   The server withholds direct grants if either account has destination restrictions
   (`allowed_networks`), a rate limit, a quota, an expiry or `peer_direct_disabled`.
   Group destination and rate limits also apply. Use a profile with trusted participants.

   In the panel, open **Config → profile → Routing**. Enable **Client-to-client routing**
   and **Allow direct connections between consenting peers**. Save and restart the VPN
   worker. With systemd, use **Apply & Restart** or validate the INI and restart the service:

   ```sh
   sudo qeli check-config --config /etc/qeli/server.conf
   sudo systemctl restart qeli
   ```

2. On both devices, edit the connection to the same server TUN profile and enable
   **Allow direct peer connections**. The INI equivalent is `peer_direct = true`
   under `[qeli]`. Keep `bind_static = true` and the pinned public key for that profile
   in `key`. Compare it with the key shown by
   `qeli show-identity --config /etc/qeli/server.conf` on the server.
   `bind_static` binds the key to the session. The VPN address may be dynamic.

   | Client | Where to edit the profile |
   |---|---|
   | Android and iOS | Open the profile editor from **Profiles**. |
   | Windows and macOS | Open the saved profile editor. Windows CLI reads the INI passed to `--config`. |
   | Outbound connection in the panel | **Client → Edit profile → Form**. |
   | Headless Linux and Keenetic ARM64 | Edit the INI used by the client service. |
   | OpenWrt | **LuCI → Services → qeli VPN → Allow direct peer connections**, or use UCI as shown below. |

   The switch appears when the installed core supports the option. After importing
   a `qeli://` link or QR code, enable it separately on each device. On OpenWrt,
   `qeli-client --print-peer-support` must return `true`. The LuCI switch is equivalent to:

   ```sh
   uci set qeli.main.peer_direct='1'
   uci commit qeli
   /etc/init.d/qeli restart
   ```

3. Save and reconnect both devices. Find their assigned VPN addresses in connection
   properties or the server's client list. With split tunneling, verify that the
   route to the peer's VPN address goes through the TUN. If the route is missing,
   add the VPN pool subnet to `include` in the client profile. Send traffic to this address,
   for example a ping if the destination allows ICMP. For TCP, use a service reachable
   on the VPN address. Initial packets may use the server. In **Status → profile →
   Direct peers**, look for a fresh **Direct UDP** or **Direct TCP** report and an
   increase in the direct counters during the transfer. A successful ping establishes
   reachability. Verify the path using the report or [client counters](#check-the-path-and-disable-the-feature).

## Direct routing between IPv4 networks behind Linux gateways

Two Linux clients route traffic between their local subnets through one Qeli
profile. For example, `192.168.10.0/24` is behind gateway A and `192.168.20.0/24`
is behind B. Use a separate account for each gateway. The subnets must be private
IPv4 and must not overlap each other, the VPN pool or assigned VPN addresses.

1. On the server, keep `tun.ip_mode = ipv4` or `tun.ip_mode = dual` in the existing
   profile. Add `routing.peer_direct_lan = true` to the Direct Peer settings.
   The panel switch is **Allow direct access to IPv4 subnets behind gateways**.
   Save and restart the VPN worker.

   ```ini
   [profile:main]
   tun.device_type = tun
   routing.client_to_client = true
   routing.peer_direct = true
   routing.peer_direct_lan = true
   ```

2. Extend the existing gateway accounts in the users file configured in
   `auth.users_file`. Keep their credentials. `client_subnet` registers the subnet
   behind this gateway. `route` pushes the route to the remote subnet through VPN.

   ```ini
   [user:gateway-a]
   profiles = main
   client_subnet = 192.168.10.0/24
   route = 192.168.20.0/24

   [user:gateway-b]
   profiles = main
   client_subnet = 192.168.20.0/24
   route = 192.168.10.0/24
   ```

   In the panel, enter each gateway's own networks under **Client subnets**, assign
   both accounts to this profile only, and prepare the reciprocal routes in
   **Status → profile → Direct peers → Subnet routes**.
   [Preview and apply the plan](PANEL.md#subnet-routes).
   When editing manually, carry over any needed profile routes into the account:
   a nonempty per-user `route` list replaces the profile's advertised routes.
   Validate the configuration and reload the users, for example with
   `systemctl reload qeli` on a systemd installation. Reconnect the gateways
   to apply the newly pushed routes.

3. Keep the pinned `key` and set the following under `[qeli]` in both Linux
   gateway profiles:

   ```ini
   [qeli]
   device_type = tun
   bind_static = true
   peer_direct = true
   gateway = false
   pull_routes = true
   forward = true
   gateway_nat = false
   exit_node = false
   ```

   `forward = true` enables layer-3 forwarding without NAT. `pull_routes = true`
   accepts the routes from step 2 and `gateway = false` keeps ordinary Internet
   traffic on the local uplink. The core requires `forward` with `gateway_nat`
   and `exit_node` off to negotiate a LAN grant. Verified LAN pairs renew while
   idle with the standard settings, regardless of `peer_direct_idle`.

4. Route the remote subnet through the local Qeli gateway on the hosts or on
   their main LAN router. If the Qeli gateway is already the hosts' default
   gateway, no separate host route is needed. For example, gateway A has LAN
   address `192.168.10.2` and B has `192.168.20.2`, with another device as the
   default gateway on each side. Add the following routes to the main LAN routers:

   ```sh
   # On LAN router A
   sudo ip route add 192.168.20.0/24 via 192.168.10.2
   # On LAN router B
   sudo ip route add 192.168.10.0/24 via 192.168.20.2
   ```

   These examples are for Linux routers. Persist the routes using your system's
   own configuration. Allow the required traffic between LAN and TUN in both
   directions in the gateway and endpoint firewalls. Preserve LAN source addresses
   on the path from the host to the TUN and back. On router packages, check the
   effective `forward` setting and firewall after applying the router configuration.
   The LuCI switch controls consent for Direct Peer. It does not configure LAN
   forwarding. The `forward = true` recipe is for Linux with its own TUN.
   Keenetic OpkgTun with `dev_attach = true` disallows this setting. The stock
   OpenWrt package uses NAT in its full-tunnel zone by default, so LAN paths in
   those router configurations need separate verification.

5. Reconnect both gateways. From each, verify that the route to a host in the
   remote subnet uses the TUN, for example `ip route get 192.168.20.10` on A.
   From host `192.168.10.10`, access a service on `192.168.20.10`, then test in
   the opposite direction. The receiver should see the original source address
   from the other LAN. In **Status → profile → Direct peers**, verify that
   **Worker LAN routing** is enabled and that the pair lists both subnets. While
   the hosts are exchanging traffic, look for a fresh direct UDP or TCP report
   and increasing direct counters for that direction. Check LAN traffic separately
   from a ping to the gateway's VPN address. A VPN-address ping may go direct even
   when the pair has no LAN grant.

If packets cannot reach the other LAN through the server, first check registered
`client_subnet` entries, received routes, return paths, firewalls and NAT.
If server forwarding works but the grant has no subnets, check LAN support on
both gateways, the settings from step 3 and overlaps with other accounts' subnets
on the profile. If the grant lists both subnets but the path uses the server,
check direct UDP/TCP reachability and refusal reasons in the panel.

For several subnets, repeat `client_subnet` for your own prefixes and `route` for
the remote subnets you need to reach. The server accepts up to 16 KiB of `client_subnet`
entries per account. The direct grant has a separate budget.
[Account routing](CONFIG.md#1-client_subnet-per-user-server--a-subnet-behind-a-client-openvpn-iroute).

Traffic starts on the relay. In `auto` mode, the client then prefers verified UDP, followed by verified TCP and server forwarding. Failover uses the same TUN routes. Both endpoints validate the granted LANs on send and receive. The server uses `PEER_LAN_V1` for a compatible gateway pair when each gateway has at most eight eligible IPv4 prefixes. Larger lists require `PEER_LAN_V2` support on the server and both gateways. The complete grant has a 4 KiB budget, including control fields, and can carry up to 792 eligible IPv4 prefixes across the two gateways combined. Qeli sends it in authenticated parts that may arrive out of order. A gateway checks the entire grant before using any of its prefixes. A pair that requires V2 uses server forwarding between its subnets if V2 is unavailable or the complete grant exceeds the budget. Overlapping ranges, public IPv4 prefixes, IPv6 LANs and default routes are excluded from direct grants. Server forwarding still requires working routes and the applicable profile policy.

After starting a profile, the server waits 30 seconds before issuing LAN grants. This lets any grants still held by gateways from the previous profile instance expire. After a revocation, the server waits for the old grant to expire before assigning a conflicting prefix to a different gateway. Unrelated pairs can negotiate during that interval. A successful reload can disable LAN grants. Enabling them requires a worker restart.

In a LAN-enabled profile, the server spaces new IPv4 invitations at least 250 ms apart when both gateways advertise `PEER_LAN_V2` or both peers support mixed grants. This spreads out direct socket and kill-switch setup and also applies when the pair can use a short V1 grant. Existing grants renew on their own schedule. Traffic uses the server while a pair waits. The server reports this delay as `lan_proposal_pacing`.

### A VPN client and a subnet behind one gateway

The server, regular client, and gateway must support a mixed Direct Peer grant. This grant uses the `PEER_LAN_V2` format even for a single subnet. Both participants need an IPv4 VPN address. On the server, use `routing.client_to_client = true`, `routing.peer_direct = true`, and `routing.peer_direct_lan = true`. Set `peer_direct = true` on both clients.

1. Set `client_subnet = 192.168.3.0/24` on the OpenWrt account. Set `forward = true` on the gateway, and allow forwarding between the VPN and LAN in its firewall. The direct path requires forwarding to the LAN without NAT.
2. Give the regular client a route to `192.168.3.0/24`, for example with `route = 192.168.3.0/24` on its account and `pull_routes` enabled. Only the gateway needs a `client_subnet` entry. If OpenWrt is not the LAN's default router, add a return route to the VPN pool via OpenWrt on that router.
3. Reconnect and contact a LAN host. Traffic uses server forwarding while Qeli verifies the direct path. Once verified, the selected transport policy applies. After a cold start, the VPN addresses can connect directly during the LAN safety hold. When the hold ends or an overlapping prefix is removed, the server renegotiates an eligible VPN pair with the routed grant. Server forwarding carries traffic during renegotiation. Clients using the previous Direct Peer protocol reach the subnet through the server. Once the direct path is verified, the LAN grant renews automatically while idle. To keep a verified VPN-address pair renewing while idle before the LAN grant is negotiated, set `peer_direct_idle = true` on both clients.

The grant binds the regular client's current VPN address to the private IPv4 prefixes that the gateway owns unambiguously. Both clients check these addresses on send and receive. The **Subnet routes** planner prepares reciprocal routes for two or more gateways. For a single gateway, add the regular client's route in its account settings.

The end-to-end test uses two independent NATs and the kill switch. At cold start the VPN addresses switched to direct UDP in 4.40 seconds, before the routed grant was issued. Removing a conflicting route enabled direct forwarding to the subnet. With both TCP and UDP main tunnels, the test retained the TUN interfaces and an open TCP connection through path changes, 39 seconds of idle time, and grant revocation. [Lab results](../../../release/lab-results/direct-peer-host-lan-review-20261210.json).

### Idle renewal and path recovery

After the first successful bidirectional check over UDP or TCP, both gateways request LAN grant renewals even without application traffic. Each grant lasts up to 30 seconds. The server renews it while both sessions remain active and the profile policy permits direct forwarding. The `peer_direct_idle` option applies to pairs between VPN addresses. Control messages keep the main tunnel active, and probes check direct reachability and help maintain NAT mappings.

Renewal requests take precedence over optional NAT observation. When both peers support the new control messages, a ready lane moves to three-second probes after five seconds without payload. Active or recovering lanes probe about once per second. A pair with mixed versions retains one-second probes. Server grant renewal uses a separate timer.

If a direct path fails, traffic moves to the next path allowed by the policy. If no direct path is available, traffic uses the server through the same TUN. The gateways keep the valid LAN grant, continue retrying, and move traffic back automatically after a bidirectional path check. In `auto` mode, TCP can recover first while UDP is still unavailable. During UDP recovery, the responding gateway tracks several handshake attempts within one timeout. It handles a delayed `ClientHello` separately so that the current attempt can complete mutual authentication.

Receiving a revocation stops direct forwarding. When one gateway session ends, the server retries revocation to the remaining gateway until acknowledged, subject to the retry limit and the grant deadline. If a gateway drops without notice, probes mark the direct path unavailable and the server revokes the grant when it detects the loss of that gateway's main session. If the server becomes unreachable, the direct path can work until the last confirmed grant expires while the client keeps its session. Once the session ends or the grant expires, direct forwarding requires a new negotiation.

In a separate two-gateway Linux test, after one gateway stopped, its new TUN appeared at 5.35 seconds, the first reply via the server arrived at 7.40 seconds and the first reply over a new direct UDP path arrived at 32.14 seconds. These timings are based on the first observed ICMP replies. [Reconnect measurement](../../../release/lab-results/direct-peer-0.8.6.json).

### Five or more gateways

For five gateways, assign different networks such as `192.168.10.0/24` through `192.168.50.0/24` in steps of ten. Each gateway has its own `client_subnet`. For all-to-all connectivity, add a separate `route` to every remote subnet in each account. Hosts need a route to those networks through their own Qeli gateway. Update the remote routes when adding a gateway. Peer addresses and external ports are discovered automatically.

The gateways themselves can use dynamic VPN addresses. If they need fixed addresses, reserve them in the profile with `pool.reservation.<user>`. The pool excludes those addresses from dynamic assignment.

Simultaneous traffic creates ten pairs for five gateways and fifteen for six. Each pair verifies its path independently. If two gateways cannot communicate directly, their packets use the server while other pairs keep their healthy paths. The Android report shows up to 64 peer rows and the total count to fit its size budget.

In the lab, all 10 pairs across five gateways and all 15 across six carried traffic over direct UDP. A dual-stack profile also carried direct IPv6 traffic between the gateways' VPN addresses. When both direct paths failed for one pair, the other pairs stayed direct and a new pair negotiated while the affected pair used the server.

With five independent NATs that allowed inbound TCP to the negotiated ports and with the kill switch enabled, all 10 pairs persisted through 70 seconds without application traffic. With UDP unavailable, the first packets after idle used direct TCP. After blocking both direct paths, the test verified server forwarding, then direct TCP recovery, then UDP recovery. All ten pairs returned to UDP within 3.8–10.0 seconds in this eight-cycle Linux lab run. The previous run of the same topology took 4.1–9.9 seconds. [Cycle timings](../../../release/lab-results/direct-peer-0.8.6.json). Open application TCP connections and the TUN interfaces survived. The lab tested the main tunnel over TCP and UDP separately.

Additional Linux runs with a UDP main tunnel and kill switch covered 31 gateways with 30 pairs and 180 seconds of idle time, and 33 gateways with 32 pairs and 96 seconds of idle time. Both runs retained the grants and sent the first packets after idle directly. [Lab results](../../../release/lab-results/direct-peer-0.8.6.json).

A separate one-hour Linux run covered 31 gateways and 30 grants, including path changes, one gateway reconnect and grant revocation. [Renewal and resource measurements](../../../release/lab-results/direct-peer-0.8.6.json).

### Simultaneous startup across 33 gateways

The two-vCPU Linux lab used a separate NAT for every gateway, a UDP main tunnel and an enabled kill switch. All 33 gateways started within 0.93 seconds, with 24 private IPv4 subnets per gateway. The server installed 792 routes. Each pair exchanged application traffic between the 24th subnets behind the two gateways, and the server confirmed the full prefix lists in their `PEER_LAN_V2` grants.

The first 24-subnet run reached 100 of 528 direct UDP pairs within 600 seconds. The server now checks subnet ownership against ranges built from current routes and account settings. Spacing new invitations reduced the burst of socket and firewall operations. In the final repeat, all 528 pairs verified direct UDP in 225.11 seconds from the first gateway start. Traffic continued through the server while pairs negotiated.

All 528 application TCP connections and 33 TUN interfaces survived 120.98 seconds of idle time and the UDP → direct TCP → server → UDP cycle. The three transitions took 17.91, 16.59 and 35.33 seconds respectively. UDP socket buffer drops were zero. All 34 Qeli processes exited cleanly and the fixture removed all 101 test network namespaces. The mesh run measures connectivity and recovery. Sustained throughput across all pairs needs a separate load test. [Final and earlier lab runs](../../../release/lab-results/direct-peer-0.8.6.json).

## What happens after connection

1. The first eligible packets go through the server. The server checks the two current VPN lease owners, their consent and the profile policy. It then tells the sender it can request a direct path for this pair. Both clients automatically reserve local ports.
2. With mutual consent, the server grants the pair up to 30 seconds and supplies key fingerprints and the pair's external addresses and ports. Ordinary pairs renew on traffic by default. Verified LAN pairs and ordinary pairs with `peer_direct_idle = true` on both clients also renew while idle. Short authenticated messages on the main channel keep the server session active. The client creates pairs on demand. New negotiations are rate-limited. Traffic uses the server while a pair is pending, or when sockets or other resources are unavailable.
3. If the policy allows UDP and TCP, the clients attempt them in parallel. TCP uses mutual TLS 1.3. On UDP, mutual TLS 1.3 establishes separate keys for encrypted datagrams. Each path verifies both directions with short messages. A direct path uses its own framing and datagram budget. Larger delivery checks run independently of path health.
4. Qeli chooses a verified path using the sender's policy and waits for the receiver to be ready. It samples TUN queue delivery separately for each packet-size band. If confirmation is missed, the failed size and larger packets in the same band use a fallback. Smaller packets in that band can stay direct. Recovery checks the failed size and then confirms delivery of an application packet of that size or larger. On revocation or path change, Qeli returns untouched packets to the server through a bounded queue owned by the active VPN session. Packets already sent may be lost. An application with a short timeout can close its connection even while the TUN and VPN addresses stay in place.

Clients renew grants through the server. During a temporary loss of server reachability, direct forwarding depends on a valid grant and a retained main session. If the main and direct paths both become unavailable, traffic resumes when a path recovers.

### Idle Direct Peer for VPN addresses

In a supported profile editor, first enable **Allow direct peer connections**, then select **Keep direct connections while idle**. Set it on both clients and reconnect. Turning direct connections off preserves the idle preference for the next time direct connections are enabled.

If configuring via INI, add the following under `[qeli]` on both clients:

```ini
[qeli]
peer_direct = true
peer_direct_idle = true
```

The default is `peer_direct_idle = false`. After applying the profile, application
traffic starts negotiation. Once both directions of a direct UDP or TCP path
are verified, both clients request renewal of the same grant even without
traffic. The server checks both sessions and policy at each renewal. The
setting stays local and is omitted from `qeli://` links. Verified LAN grants
retain their existing idle renewal behavior.

While both direct transports are unavailable, traffic uses the main tunnel.
The clients keep probing and can resume direct traffic on the same grant.
After 90 seconds of continuous direct-path unavailability, an ordinary VPN
pair releases its slot. Subsequent traffic starts a new negotiation.
Session disconnect, server revocation or grant expiry stops direct forwarding
regardless of `peer_direct_idle`.

### Direct transport selection

`peer_direct = true` enables direct connections. Set `peer_direct_transport` in the `[qeli]` section to choose a policy for that device.

Direct UDP starts by verifying that the path can carry a 1280-byte **inner
IP packet** in one datagram. The test includes Qeli's record overhead, so it
uses a 1323-byte UDP payload at the usual TUN MTU. After the baseline check,
each sender automatically probes for the largest useful payload up to its
TUN packet size plus framing and the peer's receive limit. A new or older
peer uses a 1200-byte UDP payload until larger datagrams are confirmed.

Set `peer_direct_udp_pmtu = false` in the `[qeli]` section to stop searching
above the 1280-byte inner baseline. Direct UDP still verifies that baseline.
The TUN MTU and main server connection use their existing settings.

| Value | Preference order |
|---|---|
| `auto` (default) | Verified UDP → verified TCP → server |
| `prefer_tcp` | Verified TCP → verified UDP → server |
| `udp_only` | Verified UDP → server |
| `tcp_only` | Verified TCP → server |

The preference applies in the sending direction, so a gateway using `auto` and a gateway using `prefer_tcp` can choose different direct transports in each direction. A strict policy prevents the peer handshake on the excluded transport. If the two policies have no direct transport in common, both directions use the server. Link export keeps the policy local to the INI. The client settings `proto` and `mode` configure the main connection to the server.

If the preferred path's queue is full, an individual packet can use the next eligible path. Use the byte counters to verify where packets actually went.

### Encryption and trust

Direct TCP and UDP omit the ALPN extension. Peers confirm the protocol version and cipher policy inside TLS. Direct UDP and endpoint-observation probes keep their fixed headers.

Both direct transports use mutual TLS 1.3 authentication. Each gateway checks the other gateway's public key against the SHA-256 fingerprint in its grant and verifies an ECDSA P-256 signature with SHA-256. Both gateways also confirm the grant identifier. Each endpoint validates the assigned VPN addresses and authorized LAN prefixes when sending and receiving packets.

- **TCP.** Application data travels in TLS 1.3 records. `rustls` negotiates AES-256-GCM, AES-128-GCM or ChaCha20-Poly1305. [rustls cipher suites](https://github.com/rustls/rustls/blob/v/0.23.46/rustls/src/crypto/ring/mod.rs).
- **UDP.** The TLS 1.3 exporter derives independent keys for each direction for the selected AEAD. The receive window rejects duplicate and excessively old packets. Renewing a grant keeps the active UDP channel. A new handshake establishes new keys. [TLS 1.3 exporters](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5).

In normal operation, direct data is encrypted between gateways and bypasses the server. The server remains a trusted party because it supplies the public-key fingerprints and external addresses to both gateways. Peers learn each other's external addresses, and an on-path observer can see addresses, traffic volume and timing. Server forwarding uses the main tunnel's encryption settings. [Threat model](../reference/THREAT-MODEL.md).

### Selecting the cipher

In the panel, open **Configuration → profile → Routing → Direct connection encryption**. The setting takes effect after restarting the profile's worker. The equivalent setting in the server INI profile section is:

```ini
routing.peer_direct_cipher = aes_256_gcm
```

The choices are `auto`, `aes_128_gcm`, `aes_256_gcm`, and `chacha20_poly1305`. With `auto`, direct TCP negotiates its TLS 1.3 cipher suite and UDP uses ChaCha20-Poly1305. An explicit selection requires that algorithm for both TCP and UDP. Both clients must support the selection for a direct path to open. Otherwise, traffic uses the server.

| Profile policy | Client settings | Direct path |
|---|---|---|
| `auto` | Both `auto` | Legacy behavior. TCP negotiates its suite and UDP uses ChaCha20-Poly1305. |
| `auto` | Both select the same explicit cipher | The selected algorithm. |
| `auto` | Different selections | Server forwarding. |
| Explicit cipher | Both support cipher selection and use `auto` or the same cipher | The profile algorithm. |
| Explicit cipher | A client lacks support or selects a different explicit cipher | Server forwarding. |

Clients use `peer_direct_cipher` in `[qeli]`. On OpenWrt the equivalent is `qeli.main.peer_direct_cipher`. The client setting stays in the INI when exporting `qeli://`. The panel identifies mismatches when the clients report their preferences to the server. Current reports from upgraded clients show the cipher of each verified lane.

### Recovering the main TCP carrier

With `peer_direct` enabled on Linux, the client can replace a TCP socket to the server when the kernel keeps retransmitting without acknowledgement progress. This requires `roaming.enabled = true` on the server profile, TCP recovery support on both sides, and an automatically selected client source port. Qeli first confirms a bidirectional data exchange on a fresh authenticated socket. If the check fails or acknowledgements resume on the previous socket, the current carrier stays active. A successful replacement keeps the session, TUN and addresses. Leave `lport = 0` to select the source port automatically. The server waits for the client to confirm receipt of the commit acknowledgement before retiring the old socket. Forwarding still depends on an available network path.

## NAT, firewall and kill switch

- **UDP.** The client attempts the advertised port and, when available, the translated UDP port learned from two one-time probes sent from the direct socket to the server. For a TCP profile, the observer listens on the same address and port over UDP if available. To use discovery in a container with mapped ports, publish that port for UDP too. The optional observer on a TCP profile drops unmatched UDP requests silently. Valid observations are reported through the authenticated primary session. A server UDP profile uses its existing listener. Clients can try the advertised port when there is no observer.
- **TCP.** The client attempts the peer's advertised TCP port. There is no separate discovery of a rewritten inbound TCP port. Automatic mode selects a port per pair. If inbound TCP requires a fixed port forward, the direct TCP path may remain unavailable. Qeli then continues to forward through the server.
- **Two NATs or CGNAT.** When mappings depend on the destination, the port seen by the server may differ from the port a peer can reach. TCP is available as a fallback if reachable, followed by server forwarding. Two clients behind one public IPv4 need NAT loopback to reach each other through that address. A local address can work if the server sees it on the primary session. There is no separate LAN-address exchange.
- **Linux.** In a full tunnel with `kill_switch = true`, Qeli scopes its physical network exception to marked sockets of the pair on the selected interface. With `gateway_nat = true`, it applies to local OUTPUT. Forwarded LAN traffic remains subject to the ordinary FORWARD policy. Strict IPv4 `rp_filter` requires `nft` from `nftables`. The DEB package and Docker recipe include the dependency. Install it separately for the standalone binary.
- **macOS and iOS.** Qeli binds its direct sockets to the active interface of the primary server connection. When the interface cannot be verified or the system blocks the direct path, forwarding continues through the server. With the macOS Qeli kill switch enabled, Qeli leaves the pf rules in force and uses the server for peers. iOS keeps the profile’s NetworkExtension routing and VPN enforcement settings. A direct TCP path requires that at least one peer can receive the incoming connection.
- **Android.** Keep **Always-on VPN** and **Block connections without VPN** enabled when you need the kill switch. Qeli protects its own outer sockets on the same network as the primary tunnel. App exclusions do not grant an app access to the direct path.

The VPN server knows which clients form the pair. Each participant learns the other's external address as seen by the server. Use this mode with a trusted peer and server. Direct paths depend on a working server connection. Each pair uses its own direct path or the server. The standard mode carries TUN unicast between the two VPN addresses. The separate IPv4 LAN option extends that exchange to eligible subnets behind Linux gateways.

Behind CGNAT, keep `auto` to try the available paths. UDP depends on compatible NAT mappings. Direct TCP needs at least one gateway reachable over TCP. If a direct path cannot be established, traffic uses server forwarding.

### Testing automatic direct paths behind NAT

In the Linux lab, four clients obtained dynamic VPN addresses through four independent IPv4 NAT gateways. With no port forwards and the kill switch enabled, two pairs used direct paths concurrently and one switched **UDP → TCP → server → UDP**. The test passed with both TCP and UDP as the primary server transport. The other direct pair stayed on UDP.

Reachability depends on both gateways' mappings and filters. In the verified setup, gateways dropped packets to their own ports when there was no matching translation. In the setup that accepted those packets, the direct paths could not be verified and traffic continued through the server. Joining the profile with `peer_direct` enabled permits a request for a direct path. A path is selected after delivery has been verified.

In the mixed test, Android 14 behind emulator NAT opened two direct UDP paths to Linux clients behind separate NATs. For the TCP stage, one Linux gateway admitted inbound TCP from the emulator and preserved the negotiated port. Blocking the paths switched one pair **UDP → TCP → server → UDP** while the other stayed on UDP. Both existing application TCP connections and all three TUN interfaces survived. The Android kill switch blocked the excluded app's test request before and after the transitions.

The Linux lab also checked control IPv4/TCP and IPv4/UDP egress on one gateway WAN during switching and revocation. No packets with the control destination port were captured. The result covers the tested protocols, interface and stages. [Test scope](../../../release/lab-results/direct-peer-0.8.6.json).

A follow-up Linux matrix also blocked every path for one pair. Its traffic stalled while another pair kept exchanging packets. Existing TCP connections resumed after server forwarding was restored. The WAN capture saw zero IPv4/TCP and IPv4/UDP control packets throughout the tested stages. [Measurements](../../../release/lab-results/direct-peer-0.8.6.json).

A follow-up Android 14 matrix checked the excluded app on direct UDP, direct TCP, server forwarding and a complete outage for one pair. Under lockdown, no IPv4/TCP or IPv4/UDP control packets reached the external AVD observation point. The existing TCP connection resumed after the block was removed. [Measurements](../../../release/lab-results/direct-peer-0.8.6.json).

## Check the path and disable the feature

The panel shows live grants and, for compatible clients, the reported path in each direction and direct counters. **Recent direct-peer refusals by pair** shows the accounts, VPN addresses and reason for a recent rejection involving two live leases. Entries expire after two minutes or clear when negotiation proceeds. A pair waiting for the LAN invitation slot continues using the server. An operator can temporarily pause direct exchange between two accounts on one profile. Each profile supports up to 128 simultaneous pauses. For an account-wide ban, configure persistent server forwarding. [Panel controls and monitoring](PANEL.md#status).

On Linux, use the client log at `info` level or run the client with `QELI_CLIENT_STATUS` pointing to a status file in a private directory. `stats.peer_direct_peers` contains `vpn_address`, `path`, `reason` and counters. On Android, open **Log**. A `peer payload path=…` entry appears when the preferred path or its reason changes. The app samples about once per second for profiles with direct paths enabled. In the exported report, `carrier_metrics.peer_direct_peers` contains the counters. Export while connected or turn off **Clear log after disconnect** to retain the final sample. The report omits peer addresses and keys. A transition between samples can be missed.

| Log entry or counter | What to check |
|---|---|
| `peer consent granted` | The server authorized the pair. Path verification still has to complete. |
| `peer payload path=udp` or `path=tcp` | The preferred verified path. Compare `*_tx_bytes` on the sender with `*_rx_bytes` on the receiver. They count direct socket sends and TUN queue admission, without an application acknowledgement. |
| `peer payload path=server reason=no_live_grant` | Check consent on both sides, the VPN addresses, the pin, build support and both account policies. |
| `peer payload path=server reason=no_verified_direct_path` | Check the peer port, firewalls, NAT, TCP reachability and outer IP family on the physical network. For cipher conflicts compare the two clients' policies with the worker's active policy. |
| `last_routed_path` | The latest direct queue to accept a packet, or `server` when a packet was handed to the ordinary path. |
| `last_direct_tx_path` | The direct UDP or TCP socket that most recently completed a local payload send. |
| `relay_admitted_bytes` | Bytes handed to the ordinary path, including packets accepted by the queue that recovers unsent direct traffic. |
| `recovery_queue_full_drops` | Unsent direct packets dropped because the queue feeding the ordinary path was full. |

On Android and iOS, open **Connection properties**. **Direct Peer** appears
when the connected profile has `peer_direct = true`. It shows recent direct
traffic over UDP, TCP, or both. An idle direct path can remain ready while its
counters are unchanged. If peer counters are missing or incomplete, the app
shows **no path data**.

If there is no `stats.peer_direct_peers` and no path message, check build support and negotiation, the local VPN address family and traffic to the selected peer.

To check fallback, block only direct UDP and then direct TCP in an isolated test with separate management access. Keep the main server path available. Restore the direct paths and check that each path's counters increase as it is selected. Verify that an open connection continues transferring data after each switch. To check renewal, pause application traffic for longer than a single grant and use the counters to verify the path of the first packets. CI tests automatic discovery with four clients and separately tests idle renewal, gateway loss and revocation with five gateways. The LAN V2 scenario uses 24 prefixes per NAT gateway, checks the complete grant and follows one TCP connection across path changes with the kill switch enabled.

To disable direct paths only for subnets, set `routing.peer_direct_lan = false` and reload the server configuration. A successful reload revokes the LAN grants. Reciprocal routes continue through the server and ordinary direct connections between VPN addresses can still be negotiated.

To disable the feature on one device, set `peer_direct = false` and reconnect. To disable it for the profile, set `routing.peer_direct = false` and apply the valid configuration. A successful reload revokes outstanding grants without a restart. If a revoke is lost, the grant expires on its own. Leave `routing.client_to_client = true` if both clients should still be able to communicate through the server. Restart the worker to enable direct connections again. A successful reload releases the optional UDP observer socket of a TCP profile. The main TCP and UDP listeners stay available.

When an `nft` readback is incomplete during shutdown, Qeli retries it within the cleanup deadline. Qeli removes only rules whose live state matches its saved ownership record. After an abrupt exit, the Linux 0.8.6 client checks surviving temporary rules against its ownership journal at startup and removes matching rules, including in builds without direct peer support. For recovery, start it in the same network namespace and with the same `STATE_DIRECTORY`. Stop the 0.8.6 client cleanly before downgrading.

[Configuration reference](CONFIG.md#direct-peer) · [Threat model](../reference/THREAT-MODEL.md)
