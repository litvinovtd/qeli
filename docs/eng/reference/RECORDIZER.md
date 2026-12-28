# Recordizer and Qeli record organization

Recordizer is a transport-independent layer between inner IP packets and Qeli
encryption. It changes the one-packet-to-one-record relationship: several packets
may share a record, and one packet may span multiple records. Its purposes are
changing observable traffic structure and grouping processing; it is not a separate
VPN protocol, H2 or another cipher.

Current settings and defaults belong in the
[obfuscation manual](../manuals/OBFUSCATION.md) and
[configuration reference](../manuals/CONFIG.md). This page describes the mechanism;
specific results belong in the [20 October required/off throughput measurements](../reports/benchmarks/recordizer_required_off_2026-10-20.md)
and [26–29 October latency/low latency report with charts](../reports/benchmarks/recordizer_latency_2026-10-29.md).

[Qeli 0.8.8: ping, UDP RTT and Recordizer CPU](../reports/benchmarks/recordizer_latency_0.8.8_1a2d1782_2026-12-29.md) — UDP-QUIC and UDP-FakeTLS: off and opportunistic at idle and at 500 Mbit/s.

## Data path

```text
inner IPv4 or IPv6 packet
  → Recordizer queue and record formation
  → padding and size normalization
  → PacketCodec AEAD
  → selected carrier
  → outer carrier/path fragmentation when required
```

On reception, after removal of the outer carrier and AEAD verification, the
reassembler restores original packets for TUN delivery. Mux headers are encrypted.
Splitting an inner packet across mux records and externally fragmenting an encrypted
record over UDP are separate mechanisms.

## Policy negotiation

The server sets `obf.recordizer.policy` in its profile; effective settings reach the
client after authentication. There is no separate client `obf.recordizer.policy` key.

Since 0.8.4 omitted keys mean `prefer` + `batch.mode=opportunistic`, consistently in
the parser, new panel profiles and shipped templates. Upgrades do not rewrite
explicit `off`, `required` or `timed`; reconnect sessions to change their mode.

| Policy | Behavior |
| --- | --- |
| `off` | Legacy data plane: one encrypted record per inner packet |
| `prefer` | Enable with a `PACKET_MUX_V1` client; otherwise use legacy |
| `required` | Reject an incompatible client before allocating an address |

`required` and `prefer` are not different forwarding algorithms: when Recordizer is
negotiated, the mechanism is `PACKET_MUX_V1`. Policy controls admission and fallback.
The wire mechanism described here is V1; a policy name does not imply PACKET_MUX_V2.

In `reality-tls`, both required and off retain genuine TLS/H2. A
`legacy packet-per-record` message refers to Recordizer, not disabling H2, TLS or
encryption. Check `PACKET_MUX_V1 active`, not just the INI setting.

## Legacy TCP FakeTLS socket batching (0.8.7)

[TCP FakeTLS socket batching: 0.8.7 A/B](../reports/benchmarks/faketls_legacy_socket_batch_2026-12-13.md): TCP/UDP, CPU, RTT and drops; why the default is limited to Linux with `Recordizer off`.

With an explicit `obf.recordizer.policy = off`, Linux can send up to four ready
encrypted legacy records in one socket write operation. Record format and order
stay the same: Recordizer is still off. The writer does not wait for more packets
and sends a partial group immediately. Short packets (including typical TCP ACKs)
and control messages are not grouped.

This applies to TCP FakeTLS without AWG, traffic shaping or normalization, including
padding, fragmentation and legacy Reality over FakeTLS (`tcp-reality`, not
`tcp-reality-tls`). Genuine Reality-TLS/H2, UDP, other transports, `required` and
`prefer` (even when it falls back to legacy) are unchanged. Grouping applies on the
Linux sending side; the client enables it only after an authenticated server offer.
An older server does not advertise it.

To disable this on both ends for new connections, set `QELI_LEGACY_SOCKET_BATCH=0`
in the server environment and restart it. Setting it only in the Linux client
environment and restarting that client disables grouping only for its writes. This is not an
INI key. The `info` log entry `FakeTLS legacy socket batching enabled` confirms
that the write path was selected, not the size of any particular group.

Fewer write operations can lower CPU usage and improve throughput. Sends can become
burstier: TUN drops and tail RTT can rise at saturation. There is no accumulation
timer, but this does not guarantee unchanged p99 or TCP segment timing.

TCP carrier diagnostics count each complete record accepted by the local socket,
even if a later record in the same group stalls. The counters describe local
I/O. They cannot establish peer delivery.

### Opt-in TCP OBFS and OBFS-AWG socket batching

In builds that support it, **`QELI_OBFS_SOCKET_BATCH=1`** enables batching for
Linux TCP OBFS with `obf.obfs_fronting = websocket`, including OBFS-AWG. The server
profile must explicitly set `obf.recordizer.policy = off`. The path is not
enabled for `prefer` (including legacy fallback) or `required`. UDP, genuine
Reality-TLS/H2, and profiles with traffic shaping or normalization are unchanged.
If the variable is omitted or set to `0`, OBFS batching is off; the FakeTLS
default is unchanged.

Set the variable in the **server process environment**, not in the INI. For a
manual launch:

```bash
QELI_OBFS_SOCKET_BATCH=1 qeli server --config /etc/qeli/server.conf
```

For `systemd`, add this via `systemctl edit qeli.service`:

```ini
[Service]
Environment="QELI_OBFS_SOCKET_BATCH=1"
```

Restart the server (`systemctl restart qeli.service`) and reconnect clients.
A compatible client receives permission in the authenticated server reply; it
does not need a separate opt-in. If the server also has
`QELI_LEGACY_SOCKET_BATCH=0`, that switch takes precedence and disables batching
at both ends for new sessions. Setting it only on a client disables only that
client's grouped writes. To disable **only OBFS**, remove `QELI_OBFS_SOCKET_BATCH`
from the server environment or set it to `0`, then restart. Check the log for
`OBFS legacy socket batching enabled` or `OBFS-AWG legacy socket batching enabled`.

For both legacy and opportunistic Recordizer writes over WebSocket, diagnostics
count complete Qeli records carried in fully written data frames. WebSocket
headers, masking and control frames do not count as tunnel payload. If a later
frame stalls, previously completed records remain in the local completion count.

### Socket batching of ready Recordizer records (opportunistic)

`QELI_RECORDIZER_SOCKET_BATCH=1` in the **server environment** enables separate
socket batching for Linux TCP FakeTLS, OBFS, and OBFS-AWG. OBFS requires WebSocket
fronting, and traffic shaping and normalization must be off. The session must
actually negotiate `PACKET_MUX_V1` in `opportunistic` mode: both `required` and
`prefer` work when negotiation succeeds. Legacy fallback, `off`, `timed`, genuine
Reality-TLS/H2 and UDP are unchanged.

The writer sends up to four ready encrypted mux records from the current drain
in one write operation and immediately flushes any remainder. It adds no timer
and changes neither record format nor IP packet aggregation. A control record or
server bandwidth cap breaks grouping in the current drain. Burstier writes at
saturation can affect p99 and TUN drops.

The option is off by default. With `systemd`, add
`Environment="QELI_RECORDIZER_SOCKET_BATCH=1"` to the `qeli.service` override,
restart the server, and reconnect clients. The server advertises the permission
in an authenticated reply; compatible clients need no separate opt-in. Removing
the variable or setting `QELI_RECORDIZER_SOCKET_BATCH=0` on the server disables
grouping at both ends for new sessions. Setting `0` on the client alone disables
only that client's grouped writes. This is not an INI key and is independent
of `QELI_LEGACY_SOCKET_BATCH` and `QELI_OBFS_SOCKET_BATCH`. The log entry
`Recordizer opportunistic socket batching enabled` confirms path selection;
`Recordizer socket batching wrote multiple ready records` confirms an actual
write with multiple records.

## Aggregation and limits

In `timed`, the first packet starts a flush deadline. A record may also become ready when its
target size or batch limits are reached. The target stays within the carrier/path
budget; it is a send threshold, not a promise to pad every record to that size.
Queues, fragment counts, incomplete packets and reassembly memory are bounded.

Larger records can amortize record processing and carrier operations. Trade-offs
include accumulation delay with sparse traffic and several inner packets depending
on one lost outer datagram. Additional fragments cost CPU, headers and reassembly
state. Increasing batching or limits for throughput alone requires checking latency
and loss as well.

Recordizer does not resize the TUN queue, eliminate CPU limits or replace outer TCP
or H2 flow control. Recordizer aggregation, H2 carrier batching and producer-side
handoff of ready packets are separate stages.

## Two batching strategies

Policy `off/prefer/required` controls negotiation. Separate
`obf.recordizer.batch.mode` controls waiting **after Recordizer is enabled**:

| Mode | Algorithm | Trade-off |
| --- | --- | --- |
| `timed` | First packet starts a random `delay_min_ms..delay_max_ms` deadline (2..8 ms); flush earlier at target/limits | Existing temporal morphology and better sparse ACK coalescing, with accumulation delay |
| `opportunistic` (default since 0.8.4) | Writer drains bounded already-ready packets without waiting for future input; sends ready records and explicitly flushes the partial tail at batch completion | Almost removes accumulation delay; smaller batches increase processing/send costs |

This is not ACK suppression, wire V2 or unbounded accumulation. Opportunistic has
no Recordizer deadline: callers must complete ready batches with `finish_ready_batch`.
Current TCP/UDP pumps do so at both ends. Ready drains are bounded by `MAX_BATCH`;
individual records still obey `max_packets`/payload budgets. Limits are not enlarged.

For Reality-TLS, the new strategy also switches H2 DATA accumulation to ready-only
reads: `Pending` ends the batch. H2 flow control, backpressure, deadlines, AEAD and
reassembly remain. Pre-authentication H2 keeps the old strategy. With `policy=off`,
the field is dormant and does not independently switch H2 batching.

### Enable and roll back

In the server's **existing** profile section:

```ini
[profile:interactive]
obf.recordizer.policy = required
obf.recordizer.batch.mode = opportunistic
```

This is a fragment, not a complete profile. Preserve listener/identity/TUN/obfuscation
fields. In the panel: profile → obfuscation → PACKET_MUX recordizer → Batch mode.
Delay inputs are disabled in opportunistic but their values are preserved.
No client INI or qeli-link edits are needed.

Both cores must contain the implementation. An older client can advertise
`PACKET_MUX_V1` yet ignore the new field. Update both sides, apply configuration
through the normal lifecycle and reconnect. Verify `PACKET_MUX_V1 active` **and**
`Recordizer batching: opportunistic`, then measure latency. Set `timed` and reconnect
to roll back.

`delay_min_ms`/`delay_max_ms` no longer wait in opportunistic but must remain valid
(`min <= max`) and are retained for rollback. `timed` with `0/0` flushes every push;
it is **not** opportunistic ready draining. `max_packets` counts mux frames including
fragments; it, `max_queue_bytes`, `record.*` and `fragment.*` remain active. MTU,
TUN queues, padding, shaping, stealth and bandwidth settings are unchanged; the
latter can independently add delays. This is not a hard delivery-time guarantee.

### Gain and cost

In the [measured A/B](../reports/benchmarks/recordizer_latency_2026-10-29.md), sparse
VoIP p50 fell from 13.3–13.4 ms (25.7–25.9 ms with Reality/H2) to 0.82–0.95 ms;
p99 jitter fell from roughly 10–16 ms to 1.5–3.3 ms. **Artificial accumulation delay
is almost removed at around 8–9% peak TCP P4 upload cost for FakeTLS.** Reality-TLS
throughput increased; other directions differ, so there is no universal 8% penalty.
These are experimental SHA-specific Linux LAN results, not final dist qualification.
Temporal camouflage changes; equal DPI resistance was not established. The new
strategy is explicit opt-in, not a replacement default.

### Measuring timing and distinguishability

The [29 October Reality-TLS pilot with charts](../reports/benchmarks/recordizer_masking_pilot_2026-10-29.md)
used one binary, required, `timed/opportunistic` and a synthetic TLS/H2 control:
ten independent sessions per arm. Inner/outer timing correlation rose from 0.113
to 0.796 for voice and 0.033 to 0.782 for games: temporal blurring really decreased.
Control correlation was higher still (0.965/0.972), so rhythm is not a VPN fingerprint.

Sizes and timing separated both modes from this small control (AUROC 1.00);
timing alone separated the new mode less well (1.00 → 0.93). This is not a “stealth
percentage” or industrial-DPI/browser-corpus qualification. A 0/10 result at threshold
0.5 is not invisibility: predeclared maximum-window aggregation detected the new
mode in 10/10 with 0/10 false positives in this control. All threshold/aggregation
results, limitations, overhead and restoration are retained in the report.

## What the measurements established

[Final 0.8.4 timed/opportunistic comparison, 1 November](../reports/RELEASE-084-TIMED-COMPARISON-2026-11-01.md):
one SHA, required, 12 profiles, TCP P4/UDP600 IPv4/IPv6 up/down. Timed has a higher
four-direction mean for 11 profiles by 1.85–6.83%, but Reality-TLS/H2 is 23.69% lower.
UDP600 has 0% loss and 0 TUN drops in both modes; TCP retransmits/drops remain.
This is n=1 with an infrastructure interruption and continuation after VM startup;
full raw, config delta, counters and limitations are retained. Not a universal
low-latency cost or a new IRTT/VoIP/game-latency measurement.

The [single-pass required/off comparison of one 0.8.2 build](../reports/benchmarks/recordizer_required_off_2026-10-20.md)
recorded higher mean TCP P4 throughput with required across all 12 profiles. The
difference was about 6% for Reality-TLS and larger for the other profiles. In ordinary
TCP carriers, off increased CPU cost per useful traffic and inner TCP delay; UDP600
upload was accompanied by client TUN TX drops.

These are measurements on a Linux lab with 2 vCPU / 2048 MiB, not universal speedup
factors. Required still had large UDP600 losses on UDP carriers. The experiment did
not identify a specific CPU hot-path function or test DPI detectability.

## Implementation and related documents

- [Recordizer and Reassembler](../../../qeli/src/protocol/recordizer.rs).
- [Client data path](../../../qeli/src/client/mod.rs),
  [TCP server](../../../qeli/src/server/handler.rs),
  [UDP server](../../../qeli/src/server/udp_handler.rs).
- [Settings and compatibility](../manuals/OBFUSCATION.md).
- [Technologies and measurements](TECHNOLOGIES.md).

Source links describe the current repository implementation. A dated report is tied
to its own binary SHA and does not establish that subsequent source changes were
verified by that experiment.
