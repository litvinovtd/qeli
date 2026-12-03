# Direct connections within one profile

[Русская версия](../../ru/manuals/DIRECT-PEER.md)

Qeli clients on the same profile can exchange packets directly using their assigned VPN addresses. The server resolves the destination address to a live session and authorizes pairs on demand. Server forwarding remains available throughout. The feature is experimental and disabled by default.

## Availability

| Component | 0.8.6 support |
|---|---|
| Server | Stock Linux amd64/arm64 and the Docker build recipe. Custom builds require `experimental-peer-control`. |
| Client | Stock Linux amd64/arm64 and Android. Custom builds require `experimental-peer-client` and Linux or Android platform integration. |
| Other clients | Windows GUI, CLI and service, macOS, iOS and stock OpenWrt and Keenetic use the server path. Builds without direct peer support require an INI without `peer_direct` and `peer_direct_transport`. |

Clients must connect to the **same active TUN profile** with the pinned server key (`key`) and `bind_static = true`. Both dynamic and static VPN addresses work. Dual-stack clients can establish separate IPv4 and IPv6 pairs. For a direct path, update the server and both clients to builds with a compatible protocol version. With mixed versions, the main tunnel stays available and the pair uses server forwarding.

Both accounts must allow forwarding within the profile. A destination ACL, bandwidth limit, traffic quota or account expiration setting makes the account ineligible for a direct grant. Group settings count for destination ACLs and bandwidth limits. Server traffic statistics cover packets forwarded by the server. They exclude direct payload.

## Enable the feature

1. Add these settings to the existing server profile. Keep the rest of the profile and its address allocation settings.

   ```ini
   [profile:office]
   tun.device_type = tun
   routing.client_to_client = true
   routing.peer_direct = true
   ```

   `routing.client_to_client` enables ordinary forwarding within the whole profile, subject to its ACLs. This also affects clients with direct connections disabled.

   In the web panel, open the profile configuration and go to **Routing**. Enable **Client-to-client routing**, then **Allow direct connections between consenting peers**. The second switch is available for TUN on a supported build. Use **Apply & Restart** to apply the changes. On a standard systemd installation, you can validate the configuration and restart the service.

   ```sh
   sudo qeli check-config --config /etc/qeli/server.conf
   sudo systemctl restart qeli
   ```

2. Add the following line to the existing `[qeli]` section of each consenting client.

   ```ini
   peer_direct = true
   ```

   On Linux, edit the INI used by `qeli client --config` or the service. On Android, add the key to the INI in **Edit profile** or import a complete INI. Consent remains on the device. It is omitted from `qeli://` links and QR codes.
3. Reconnect the clients. Access services at the VPN addresses assigned by the server. For example, `ping 10.77.0.3` checks reachability if the destination allows ICMP. Send payload and read the counters to identify the path.

With split tunneling, make sure the route to the peer's VPN address goes through the TUN. Direct peer configuration does not add that route. The service on the receiving device needs to listen on its VPN address and be allowed by the local firewall.

## Direct routing between IPv4 networks behind Linux gateways

Give each office its own account and non-overlapping LAN. On the server TUN profile, enable `routing.client_to_client = true`, `routing.peer_direct = true`, and `routing.peer_direct_lan = true`. The third option is **Allow direct routing between client IPv4 LANs** in the panel. It is off by default.

Add each LAN as a `client_subnet` in the users file, and push the remote LAN as a `route`:

```ini
[user:office-a]
client_subnet = 192.168.10.0/24
route = 192.168.20.0/24

[user:office-b]
client_subnet = 192.168.20.0/24
route = 192.168.10.0/24
```

Keep the existing account credentials. On both gateways, keep the pinned key, enable `forward = true`, and set `peer_direct = true`. Keep `gateway_nat = false` and `exit_node = false`. LAN hosts need a route to the other office through their local gateway. Host IPs are preserved. Qeli discovers the WAN endpoints and ports automatically.

Traffic starts on the relay. In `auto` mode, the client then prefers verified UDP, followed by verified TCP and server forwarding. Failover uses the same TUN routes. Both endpoints validate the granted LANs on send and receive. Up to eight private IPv4 prefixes per gateway can use a direct grant. Overlapping ranges, public IPv4 prefixes, IPv6 LANs and default routes use ordinary server routing.

A server worker waits 30 seconds before issuing LAN grants after startup. After a revocation, the server waits for the old grant to expire before assigning a conflicting prefix to a different gateway. Unrelated pairs can negotiate during that interval. A successful reload can disable LAN grants. Enabling them requires a worker restart.

### Idle renewal and path recovery

After the first successful bidirectional check over UDP or TCP, both office gateways request LAN grant renewals even without application traffic. Each grant lasts up to 30 seconds. The server renews it while both sessions remain active and the profile policy permits direct forwarding. Both gateways need idle renewal support. The existing direct-peer settings cover it. Control messages keep the main tunnel active, and probes check direct reachability and help maintain NAT mappings.

Gateways request renewal as the grant approaches its deadline. The main UDP tunnel drains due requests in small groups and prioritizes grant renewal over optional NAT observation. Direct-path probes check socket liveness on a separate schedule.

If a direct path fails, traffic moves to the next path allowed by the policy. If no direct path is available, traffic uses the server through the same TUN. The gateways keep the valid LAN grant, continue retrying, and move traffic back automatically after a bidirectional path check. In `auto` mode, TCP can recover first while UDP is still unavailable. During UDP recovery, the responding gateway tracks several handshake attempts within one timeout. It handles a delayed `ClientHello` separately so that the current attempt can complete mutual authentication.

Receiving a revocation stops direct forwarding. If a gateway drops without notice, probes mark the direct path unavailable and the server revokes the grant when it detects the loss of that gateway's main session. If the server becomes unreachable, the direct path can work until the last confirmed grant expires while the client keeps its session. Once the session ends or the grant expires, direct forwarding requires a new negotiation.

### Five or more offices

For five offices, assign different networks such as `192.168.10.0/24` through `192.168.50.0/24` in steps of ten. Each office has its own `client_subnet`. For all-to-all connectivity, add a separate `route` to every remote office subnet in each account. Hosts need a route to those networks through their own Qeli gateway. Update the remote routes when adding an office. Peer addresses and external ports are discovered automatically.

The gateways themselves can use dynamic VPN addresses. If they need fixed addresses, reserve them in the profile with `pool.reservation.<user>`. The pool excludes those addresses from dynamic assignment.

Simultaneous traffic creates ten pairs for five offices and fifteen for six. Each pair verifies its path independently. If two offices cannot communicate directly, their packets use the server while other pairs keep their healthy paths. The Android report shows up to 64 peer rows and the total count to fit its size budget.

In the lab, all 10 pairs across five offices and all 15 across six carried traffic over direct UDP. A dual-stack profile also carried direct IPv6 traffic between the gateways' VPN addresses. When both direct paths failed for one pair, the other pairs stayed direct and a new pair negotiated while the affected pair used the server.

With five independent NATs that allowed inbound TCP to the negotiated ports and with the kill switch enabled, all 10 pairs persisted through 70 seconds without application traffic. With UDP unavailable, the first packets after idle used direct TCP. After blocking both direct paths, the test verified server forwarding, then direct TCP recovery, then UDP recovery. All pairs returned to UDP within 3.8–10.0 seconds in all eight lab cycles. Open application TCP connections and the TUN interfaces survived. The lab tested the main tunnel over TCP and UDP separately.

## What happens after connection

1. The first eligible packets go through the server. The server checks the two current VPN lease owners, their consent and the profile policy. It then tells the sender it can request a direct path for this pair. Both clients automatically reserve local ports.
2. With mutual consent, the server grants the pair up to 30 seconds and supplies key fingerprints and the pair's external addresses and ports. Ordinary pairs renew while carrying traffic. Verified LAN pairs also renew while idle. Short authenticated messages on the main channel keep the server session active. The client creates pairs on demand. New negotiations are rate-limited. Traffic uses the server while a pair is pending, or when sockets or other resources are unavailable.
3. If the policy allows UDP and TCP, the clients attempt them in parallel. TCP uses mutual TLS 1.3. On UDP, mutual TLS 1.3 establishes separate keys for encrypted datagrams. Each path must prove delivery both ways. A direct path uses its own framing and datagram budget.
4. Qeli selects a verified path according to the sender's policy. The sender waits for the receiver to confirm readiness. Qeli samples packets of different sizes and checks admission to the receiving TUN queue. A missed acknowledgment takes that path out of rotation for new packets. Recovery verifies the size that failed and waits for one real packet to reach the remote TUN queue. Qeli tries to return queued, unsent packets to the server through a bounded queue. Packets already sent over a failed path may be lost. Apps with short timeouts can still close a connection while the TUN and VPN addresses remain in place.

Clients renew grants through the server. During a temporary loss of server reachability, direct forwarding depends on a valid grant and a retained main session. If the main and direct paths both become unavailable, traffic resumes when a path recovers.

### Direct transport selection

`peer_direct = true` enables direct connections. Set `peer_direct_transport` in the `[qeli]` section to choose a policy for that device.

| Value | Preference order |
|---|---|
| `auto` (default) | Verified UDP → verified TCP → server |
| `prefer_tcp` | Verified TCP → verified UDP → server |
| `udp_only` | Verified UDP → server |
| `tcp_only` | Verified TCP → server |

The preference applies in the sending direction, so a gateway using `auto` and a gateway using `prefer_tcp` can choose different direct transports in each direction. A strict policy prevents the peer handshake on the excluded transport. If the two policies have no direct transport in common, both directions use the server. Link export keeps the policy local to the INI. The client settings `proto` and `mode` configure the main connection to the server.

If the preferred path's queue is full, an individual packet can use the next eligible path. Use the byte counters to verify where packets actually went.

### Encryption and trust

Both direct transports use mutual TLS 1.3 authentication. Each gateway checks the other gateway's public key against the SHA-256 fingerprint in its grant and verifies an ECDSA P-256 signature with SHA-256. Both gateways also confirm the grant identifier. Each endpoint validates the assigned VPN addresses and authorized LAN prefixes when sending and receiving packets.

- **TCP.** Application data travels in TLS 1.3 records. `rustls` negotiates AES-256-GCM, AES-128-GCM or ChaCha20-Poly1305. [rustls cipher suites](https://github.com/rustls/rustls/blob/v/0.23.46/rustls/src/crypto/ring/mod.rs).
- **UDP.** Qeli derives a separate 256-bit key for each direction from the TLS 1.3 handshake. ChaCha20-Poly1305 encrypts and authenticates datagrams. The receive window rejects duplicate and excessively old packets. Renewing a grant keeps the active UDP channel. A new handshake establishes new keys. [TLS 1.3 exporters](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5).

In normal operation, direct data is encrypted between gateways and bypasses the server. The server remains a trusted party because it supplies the public-key fingerprints and external addresses to both gateways. Peers learn each other's external addresses, and an on-path observer can see addresses, traffic volume and timing. Server forwarding uses the main tunnel's encryption settings. [Threat model](../reference/THREAT-MODEL.md).

### Recovering the main TCP carrier

With `peer_direct` enabled on Linux, the client can replace a TCP socket to the server when the kernel keeps retransmitting without acknowledgement progress. This requires `roaming.enabled = true` on the server profile, TCP recovery support on both sides, and an automatically selected client source port. Qeli first confirms a bidirectional data exchange on a fresh authenticated socket. If the check fails or acknowledgements resume on the previous socket, the current carrier stays active. A successful replacement keeps the session, TUN and addresses. Leave `lport = 0` to select the source port automatically. The server waits for the client to confirm receipt of the commit acknowledgement before retiring the old socket. Forwarding still depends on an available network path.

## NAT, firewall and kill switch

- **UDP.** The client attempts the advertised port and, when available, the translated UDP port learned from two one-time probes sent from the direct socket to the server. For a TCP profile, the observer listens on the same address and port over UDP if available. To use discovery in a container with mapped ports, publish that port for UDP too. A server UDP profile uses its existing listener. Clients can try the advertised port when there is no observer.
- **TCP.** The client attempts the peer's advertised TCP port. There is no separate discovery of a rewritten inbound TCP port. Automatic mode selects a port per pair. If inbound TCP requires a fixed port forward, the direct TCP path may remain unavailable. Qeli then continues to forward through the server.
- **Two NATs or CGNAT.** When mappings depend on the destination, the port seen by the server may differ from the port a peer can reach. TCP is available as a fallback if reachable, followed by server forwarding. Two clients behind one public IPv4 need NAT loopback to reach each other through that address. A local address can work if the server sees it on the primary session. There is no separate LAN-address exchange.
- **Linux.** In a full tunnel with `kill_switch = true`, Qeli scopes its physical network exception to marked sockets of the pair on the selected interface. With `gateway_nat = true`, it applies to local OUTPUT. Forwarded LAN traffic remains subject to the ordinary FORWARD policy. Strict IPv4 `rp_filter` requires `nft` from `nftables`. The DEB package and Docker recipe include the dependency. Install it separately for the standalone binary.
- **Android.** Keep **Always-on VPN** and **Block connections without VPN** enabled when you need the kill switch. Qeli protects its own outer sockets on the same network as the primary tunnel. App exclusions do not grant an app access to the direct path.

The VPN server knows which clients form the pair. Each participant learns the other's external address as seen by the server. Use this mode with a trusted peer and server. Direct paths depend on a working server connection. The standard mode covers the two VPN addresses. Direct routing behind Linux gateways is available with the separate IPv4 profile option above. Mesh routing, group addresses, and TAP remain outside these modes.

### Testing automatic direct paths behind NAT

In the Linux lab, four clients obtained dynamic VPN addresses through four independent IPv4 NAT gateways. With no port forwards and the kill switch enabled, two pairs used direct paths concurrently and one switched **UDP → TCP → server → UDP**. The test passed with both TCP and UDP as the primary server transport. The other direct pair stayed on UDP.

Reachability depends on both gateways' mappings and filters. In the verified setup, gateways dropped packets to their own ports when there was no matching translation. In the setup that accepted those packets, the direct paths could not be verified and traffic continued through the server. Joining the profile with `peer_direct` enabled permits a request for a direct path. A path is selected after delivery has been verified.

In the mixed test, Android 14 behind emulator NAT opened two direct UDP paths to Linux clients behind separate NATs. For the TCP stage, one Linux gateway admitted inbound TCP from the emulator and preserved the negotiated port. Blocking the paths switched one pair **UDP → TCP → server → UDP** while the other stayed on UDP. Both existing application TCP connections and all three TUN interfaces survived. The Android kill switch blocked the excluded app's test request before and after the transitions.

## Check the path and disable the feature

On Linux, use the client log at `info` level or run the client with `QELI_CLIENT_STATUS` pointing to a status file in a private directory. `stats.peer_direct_peers` contains `vpn_address`, `path`, `reason` and counters. On Android, open **Log**. A `peer payload path=…` entry appears when the preferred path or its reason changes. The app samples about once per second for profiles with direct paths enabled. In the exported report, `carrier_metrics.peer_direct_peers` contains the counters. Export while connected or turn off **Clear log after disconnect** to retain the final sample. The report omits peer addresses and keys. A transition between samples can be missed.

| Log entry or counter | What to check |
|---|---|
| `peer consent granted` | The server authorized the pair. Path verification still has to complete. |
| `peer payload path=udp` or `path=tcp` | The preferred verified path. Compare `*_tx_bytes` on the sender with `*_rx_bytes` on the receiver. They count direct socket sends and TUN queue admission, without an application acknowledgement. |
| `peer payload path=server reason=no_live_grant` | Check consent on both sides, the VPN addresses, the pin, build support and both account policies. |
| `peer payload path=server reason=no_verified_direct_path` | Check the peer port, firewalls, NAT, TCP reachability and outer IP family on the physical network. |
| `relay_admitted_bytes` | Eligible bytes handed to the ordinary path. This does not confirm delivery at the server or peer. |

If there is no `stats.peer_direct_peers` and no path message, check build support and negotiation, the local VPN address family and traffic to the selected peer.

To check fallback, block only direct UDP and then direct TCP in an isolated test with separate management access. Keep the main server path available. Remove the blocks in reverse order and check that each path's counters increase. Verify that an open connection continues transferring data after each switch. To check renewal, pause application traffic for longer than a single grant and use the counters to verify the path of the first packets. CI tests automatic discovery with four clients and separately tests idle renewal, gateway loss and revocation with five offices.

To disable the feature on one device, set `peer_direct = false` and reconnect. To disable it for the profile, set `routing.peer_direct = false` and apply the valid configuration. A successful reload revokes outstanding grants without a restart. If a revoke is lost, the grant expires on its own. Leave `routing.client_to_client = true` if both clients should still be able to communicate through the server. Restart the worker to enable direct connections again. On a TCP profile, the optional UDP observer socket can remain bound until a restart, with probe handling disabled in the meantime.

After an abrupt exit, the Linux 0.8.6 client checks surviving temporary rules against its ownership journal at startup and removes matching rules, including in builds without direct peer support. For recovery, start it in the same network namespace and with the same `STATE_DIRECTORY`. Stop the 0.8.6 client cleanly before downgrading.

[Configuration reference](CONFIG.md#direct-peer) · [Threat model](../reference/THREAT-MODEL.md)
