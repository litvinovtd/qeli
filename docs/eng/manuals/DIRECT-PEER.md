# Direct connections within one profile

[Русская версия](../../ru/manuals/DIRECT-PEER.md)

Two Qeli clients can exchange packets directly using their VPN addresses. The server still authenticates both clients, authorizes the pair and forwards their traffic whenever the direct path is unavailable. Internet traffic and traffic to other clients or subnets follow their usual routes. This feature is experimental and disabled by default.

## Availability

| Component | 0.8.6 support |
|---|---|
| Server | Stock Linux amd64/arm64 and the Docker build recipe. Custom builds require `experimental-peer-control`. |
| Client | Stock Linux amd64/arm64 and Android. Custom builds require `experimental-peer-client` and Linux or Android platform integration. |
| Other clients | Windows GUI, CLI and service, macOS, iOS and stock OpenWrt and Keenetic use the server path. Remove both `experimental_peer*` keys from the INI before running it on a build without direct peer support. |

Both clients must be connected to the **same active TUN profile**. Configure one peer VPN address, the pinned server public key (`key`) and `bind_static = true`. The client needs exactly one assigned local VPN address in the selected peer's address family. A dual-stack client can select one IPv4 or IPv6 pair. For a stable configuration, the administrator can assign unique VPN addresses with `static_ip` or `static_ipv6` in the corresponding user records.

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

2. Find the assigned VPN addresses of both clients. For example, client A has `10.77.0.2` and B has `10.77.0.3`. Add each client's settings to its existing `[qeli]` section. Keep the server address, credentials, correct `key` and profile camouflage settings.

   | Client A | Client B |
   |---|---|
   | `bind_static = true` | `bind_static = true` |
   | `experimental_peer = 10.77.0.3` | `experimental_peer = 10.77.0.2` |
   | `experimental_peer_port = 45444` | `experimental_peer_port = 45444` |

   `experimental_peer_port` is optional. It selects the local UDP and TCP listening port, from `1024` to `65535`. The two devices can use different ports. Assign different free ports to profiles sharing the same physical address.

3. On Linux, edit the INI used by `qeli client --config` or by your service. On Android, open **Edit profile** and add the keys to the INI text, or use **Import config file** to load a complete INI. A `qeli://` link and its QR code carry the ordinary connection settings. Configure peer consent and the port locally after importing a link.
4. Reconnect both clients. Access the chosen service at the peer's **VPN address**. As a basic check, run `ping 10.77.0.3` from A if B accepts ICMP. Open a TCP connection or transfer a file to test application traffic. A successful ping establishes reachability over the VPN. The log and counters identify the path.

With split tunneling, make sure the route to the peer's VPN address goes through the TUN. Direct peer configuration does not add that route. The service on the receiving device needs to listen on its VPN address and be allowed by the local firewall.

## What happens after connection

1. The first eligible packets go through the server. Traffic to the selected peer starts negotiation. The server checks both current sessions, their addresses and restrictions. The second client consents if its INI selects the first.
2. The server issues a grant valid for up to 30 seconds. It gives the clients the pair's public-key fingerprints, the external addresses it sees on their primary sessions and the advertised ports. Both clients renew the grant while carrying traffic. During idle periods the grant expires and the sockets close. The next exchange starts via the server.
3. The clients attempt UDP and TCP in parallel. TCP uses mutual TLS 1.3. On UDP, mutual TLS 1.3 establishes separate keys for encrypted datagrams. Each path must prove delivery both ways. A direct path uses its own framing and datagram budget independently of the primary connection's camouflage and PMTU settings.
4. The preference is **verified UDP → verified TCP → server**, for packets between the two authorized VPN addresses. A packet can use a fallback if a queue is full. The TUN and inner addresses stay in place while the main session is running. Packets already sent via a failing path may be lost. Inner TCP can resume via retransmission, and applications with short timeouts can still close the connection.

## NAT, firewall and kill switch

- **UDP.** The client attempts the advertised port and, when available, the translated UDP port learned from two one-time probes sent from the direct socket to the server. For a TCP profile, the observer listens on the same address and port over UDP if available. To use discovery in a container with mapped ports, publish that port for UDP too. A server UDP profile uses its existing listener. Clients can try the advertised port when there is no observer.
- **TCP.** The client attempts the peer's advertised TCP port. There is no separate discovery of a rewritten inbound TCP port. If you need a port forward, keep the same external and internal TCP port number as advertised. Allow inbound access where needed for the pair.
- **Two NATs or CGNAT.** When mappings depend on the destination, the port seen by the server may differ from the port a peer can reach. TCP is available as a fallback if reachable, followed by server forwarding. Two clients behind one public IPv4 need NAT loopback to reach each other through that address. A local address can work if the server sees it on the primary session. There is no separate LAN-address exchange.
- **Linux.** In a full tunnel with `kill_switch = true`, Qeli scopes its physical network exception to marked sockets of the pair on the selected interface. With `gateway_nat = true`, it applies to local OUTPUT. Forwarded LAN traffic remains subject to the ordinary FORWARD policy. Strict IPv4 `rp_filter` requires `nft` from `nftables`. The DEB package and Docker recipe include the dependency. Install it separately for the standalone binary.
- **Android.** Keep **Always-on VPN** and **Block connections without VPN** enabled when you need the kill switch. Qeli protects its own outer sockets on the same network as the primary tunnel. App exclusions do not grant an app access to the direct path.

The VPN server knows which clients form the pair. Each participant learns the other's external address as seen by the server. Use this mode with a trusted peer and server. Direct paths depend on a working server connection. This is a pair of VPN addresses, with no mesh routing, group addresses, TAP, or direct routing to networks behind a client.

## Check the path and disable the feature

On Linux, use the client log at `info` level or run the client with `QELI_CLIENT_STATUS` pointing to a status file in a private directory. `stats.peer_direct` contains `vpn_address`, `path`, `reason` and counters. On Android, open **Log**. A `peer payload path=…` entry appears when the preferred path or its reason changes. The app samples about once per second for profiles with a configured peer. In the exported report, `carrier_metrics.peer_direct` contains the counters. Export while connected or turn off **Clear log after disconnect** to retain the final sample. The report omits peer addresses and keys. A transition between samples can be missed.

| Log entry or counter | What to check |
|---|---|
| `peer consent granted` | The server authorized the pair. Path verification still has to complete. |
| `peer payload path=udp` or `path=tcp` | The preferred verified path. Compare `*_tx_bytes` on the sender with `*_rx_bytes` on the receiver. They count direct socket sends and TUN queue admission, without an application acknowledgement. |
| `peer payload path=server reason=no_live_grant` | Check consent on both sides, the VPN addresses, the pin, build support and both account policies. |
| `peer payload path=server reason=no_verified_direct_path` | Check the peer port, firewalls, NAT, TCP reachability and outer IP family on the physical network. |
| `relay_admitted_bytes` | Eligible bytes handed to the ordinary path. This does not confirm delivery at the server or peer. |

If there is no `stats.peer_direct` and no path message, check build support and negotiation, the local VPN address family and traffic to the selected peer.

To check fallback, block only direct UDP and then direct TCP in an isolated test with separate management access. Keep the main server path available. Check counters and the state of one already-open connection throughout the test. CI runs this check on Linux behind two NATs with the kill switch enabled.

To disable the feature on one device, remove `experimental_peer` and `experimental_peer_port` and reconnect. To disable it for the profile, set `routing.peer_direct = false` and apply the valid configuration. A successful reload revokes outstanding grants without a restart. If a revoke is lost, the grant expires on its own. Leave `routing.client_to_client = true` if both clients should still be able to communicate through the server. Restart the worker to enable direct connections again. On a TCP profile, the optional UDP observer socket can remain bound until a restart, with probe handling disabled in the meantime.

After an abrupt exit, the Linux 0.8.6 client checks surviving temporary rules against its ownership journal at startup and removes matching rules, including in builds without direct peer support. For recovery, start it in the same network namespace and with the same `STATE_DIRECTORY`. Stop the 0.8.6 client cleanly before downgrading.

[Configuration reference](CONFIG.md#direct-peer) · [Threat model](../reference/THREAT-MODEL.md)
