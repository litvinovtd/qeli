# Modular Qeli mesh routing: three-server implementation plan

[Русский](../../ru/plans/MESH-ROUTING-IMPLEMENTATION-PLAN.md)

<!-- normative-sync: mesh-routing-2026-12-18-r3 -->

**Status:** architecture proposal; implementation, interoperability and lab results
under this plan have not been verified. **Date:** 2026-12-18.
Reviewed source baseline: `4090f264ad5b65ebe66eda4d260266541d861b88`, branch `dev`.
New component and message names below are proposals, not existing commands or
supported INI keys. Saving this plan does not start implementation.

## 1. Objective and first-delivery boundaries

Connect Qeli servers S1, S2 and S3 with bidirectional tunnels forming a triangle.
Provide traffic exchange between LANs behind their gateways, primary/backup path
selection, direct channels between gateways attached to different servers, and
automatic fallback through servers. External-network integration must use standard
BGP and remain independent of the equipment or software vendor.

| First delivery | Separate extension |
|---|---|
| Three servers, three inter-server tunnels; no hard-coded node count | Qualification of larger topologies and other scales |
| Linux servers and Linux/OpenWrt gateways | Direct LAN access on other platforms |
| IPv4 and IPv6 server routing, including transit through another server | Cross-server IPv6 LAN Direct Peer; initial direct LAN mode is IPv4 |
| One routing domain, non-overlapping LANs; explicit redundancy groups for the same real LAN | Full VRFs with overlapping addresses, route leaking, additional tables and policy rules |
| One selected path, priorities, reachability checks and controlled recovery | ECMP and load distribution |
| BGP-4 through FRR, standard IPv4/IPv6 unicast peering | OSPF, EVPN, MPLS/VPN address families, full Internet tables |
| A known allowed LAN set; dynamic reachability and path selection | Arbitrary route additions to already-established client sessions |
| Separate logical modules and an installable control service | Arbitrary `.so/.dll` loading and a general plugin SDK |

Support both one physical gateway with multiple connections to different profiles/
servers and multiple physical gateways serving one LAN. Identical CIDRs belonging
to unrelated networks are not backup paths. Bidirectional reachability requires LAN
return routes to follow the working gateway. LAN gateway redundancy, NAT and
connection-state continuity do not appear automatically when BGP is installed.

The mode is explicit opt-in. Ordinary VPN operation and existing single-profile
Direct Peer must retain their behavior with mesh disabled. The new mesh architecture
does not automatically make Direct Peer inherit every server-profile obfuscation
mode; that requires its own design and verification.

## 2. Topology and independent path decisions

```mermaid
flowchart LR
    S1["S1"] <--> S2["S2"]
    S2 <--> S3["S3"]
    S3 <--> S1
    GA["Gateway A"] <--> S1
    GA <-->|"backup connection"| S3
    S2 <--> GB["Gateway B"]
    S3 <--> GC["Gateway C"]
    LA["LAN A"] --- GA
    GB --- LB["LAN B"]
    GC --- LC["LAN C"]
    GA <-->|"authorized Direct Peer"| GB
```

| Gateway and network | Primary server | Backup server |
|---|---|---|
| Gateway A / LAN A | S1 | S3 |
| Gateway B / LAN B | S2 | S1 |
| Gateway C / LAN C | S3 | S2 |

This is a role model, not an installable config. Approve CIDRs, tunnel addresses
and ASNs in P0. The drawing shows one direct channel for readability; test all
three gateway pairs A—B, B—C and A—C in both directions.

The S1—S2, S2—S3 and S3—S1 links are sufficient to test detouring around one failed
edge through the third server. If S1 itself fails, gateway A remains reachable only
when its S3 connection is already live or its client can reestablish that connection.

Separate three decisions:

1. **Network owner:** which logical gateway serves the LAN.
2. **Server route:** which servers provide a path to that gateway.
3. **Delivery method:** a verified Direct Peer channel to the same gateway or the server path.

A direct-channel failure alone must not change the LAN owner. Recovery of the primary
gateway follows its own hold-down and return policy. Establish direct channels on
demand; a permanent full mesh of all client gateways is not required.

## 3. Module boundaries and mandatory core integration

| Component | Responsibility and boundary |
|---|---|
| Qeli core | Sessions, TUN, basic forwarding, ACLs, selected-session freshness checks, confirmed-plan application and safe failure |
| `qeli-direct` | Separate Rust library: direct TCP/UDP, Direct Peer cryptography, fragmentation, PMTU, direct-path state and relay fallback |
| `qeli-meshd` | Optional service: candidate registry, LAN checks, route coordination, server federation and remote-pair negotiation |
| FRR | Separate package: BGP, Zebra and optional BFD; OSPF later |
| Panel/CLI | Configuration, preview, diagnostics and audit through the confirmed contract; no competing path-selection implementation |

Initially implement routing and Direct Peer coordination as separate internal modules
of one `qeli-meshd`. Split them into processes only if a demonstrated need arises.
Data packets are not sent to the control service for a decision on every packet:
the core reads a published forwarding snapshot.

`qeli-direct` is a separate code/test library, but its packet-processing path runs
inside Qeli. A standard build can include it and a minimal build can exclude it.
Updating an embedded library requires rebuilding the binary/application. This is
not a promise to install a new packet engine without replacing Qeli.

After the initial compatible core API is added, the control service can be installed
and updated separately. A loadable `.so/.dll` remains a separate task requiring
a stable C ABI, memory-ownership rules, versions and failure tests. The native Rust
ABI has no stability guarantee. Mobile applications must not be described as
supporting an arbitrary downloadable Linux plugin.

Do not embed FRR into the Qeli binary or require it for ordinary VPN installation.
Support both a managed FRR instance and attachment to an existing compatible FRR
with explicitly agreed tables and policies.

## 4. Existing constraints that must change

At the source baseline:

- [SessionMap/ClientRoute](../../../qeli/src/server/mod.rs): exact VPN-IP lookup,
  then longest-prefix `client_subnet` lookup; each record is bound to an owner.
- [Subnet registration and cleanup](../../../qeli/src/server/handler.rs): another
  owner's identical prefix is skipped; session teardown retires its routes.
- [Host routes](../../../qeli/src/server/client_subnet_routes.rs): the `main` table
  and ownership checks are used; arbitrary foreign-route replacement is rejected.
- [Profile isolation](../../../qeli/src/server/inter_profile.rs): grants identify
  exact profiles/accounts and ambiguous foreign owners are blocked.
- [Direct Peer negotiation](../../../qeli/src/server/peer_control.rs) and
  [client state](../../../qeli/src/client/peer_control.rs): pairs are scoped to one
  profile, not arbitrary servers.
- [TUN/relay processing](../../../qeli/src/server/mod.rs): some packets move directly
  between sessions, bypassing Linux route selection. A shared L3 TUN also does not
  deliver Linux's selected next-hop metadata alongside the IP packet.
- The [client network plan](../../../qeli/src/transport_core/mod.rs) is limited to
  256 routes. Updating all routing capabilities of established clients is not an
  already-implemented contract of this subsystem.
- The [router adapter](../../../qeli/src/router/policy.rs) already includes probes
  bound to an interface/mark, health thresholds and system-object ownership.
  Reuse reviewed approaches; do not present it as a complete server mesh.

Start the prototype with per-neighbor point-to-point interfaces and verify whether
Linux can forward managed prefixes while preserving Qeli ACLs. Use a shared TUN
with a next-hop adapter if Qeli must select the session. Verify both designs
from LAN to LAN. Test concurrent gateway attachments separately because
[client route installation](../../../qeli/src/client/route.rs) checks ownership
and can reject a conflict with an existing route.

## 5. Contracts and invariants

### 5.1. Identities and route model

The route key is domain, table, address family and canonical CIDR. Even with one
initial domain, transport-profile names must not substitute for routing context.

Separate configured candidates from live next hops. A candidate identifies a stable
gateway/account; a next hop identifies a server, profile, current session, worker
generation and announcement generation. A VPN IP or username is not a globally
unique identity. Recreating an account must not inherit its former LAN grant merely
because its name matches.

Represent local-gateway, inter-server-neighbor, explicitly permitted external-next-hop
and unreachable actions. Direct Peer is a delivery method to the selected gateway,
not an independent right to claim a prefix. Keep candidate priority, client OS route
metric and policy-rule order separate.

### 5.2. Source permissions and destination selection

Multiple owners require an explicit redundancy group. Ordinary duplicates and
isolated identically addressed networks must not be merged automatically. An external
BGP announcement alone does not authorize a peer to source that network's packets.

During S1→S3→S2 transit, an allowed neighbor can carry approved delegated prefixes,
not only its own LAN. This is a separate source permission with origin verification.
It cannot be derived only from the selected reverse route: permitted asymmetry
must not be mistaken for an ownership violation.

Enforce ACLs, profile isolation and routing domain on relay and Direct Peer paths.
Failover must not widen access. Standby probes have a restricted contract, not a
general exemption from ingress rules.

### 5.3. Module API and table ownership

Provide version/capability negotiation, an initial snapshot, sequenced events,
resynchronization after gaps, plan validation, conditional application, confirmation
of observed state, diagnostics and controlled shutdown. Bind the snapshot to config
revision, worker instance, route generation and live sessions. The existing
request/response control socket is a starting point, not an implemented subscription API.

Assign ownership per object class: Qeli manages local LAN-to-session bindings and
FRR manages BGP-learned routes. Sharing a table requires verified priority and
exact ownership. The core leaves Zebra objects to Zebra. Session teardown removes
only objects belonging to that session. Reject competing writers for one route.

With per-neighbor interfaces, forwarding may work without FPM. For a shared TUN,
P1 selects an adapter for the confirmed next hop, such as FPM with additional
readback. FPM carries selected FIB entries and resends its table on reconnect.
Receiving an update does not confirm Linux installation, and the feed cannot
replace the candidate registry. On resync, establish a verifiable snapshot
boundary, remove absent entries and ignore stale generations.
[Zebra documentation](https://docs.frrouting.org/en/latest/zebra.html#zebra-fib-push-interface).

Qeli's internal table and the Linux FIB cannot be published in one atomic operation.
Use generations, installed-state verification and a bounded transition with rollback
or unreachable state. Late responses and old-session cleanup must not alter the new
path. No FRR, shell or IPC call is performed for each forwarded packet.

### 5.4. Probes, route distribution and module shutdown

Track the Qeli session, LAN/service behind the gateway, direct channel and server
route separately. Bind a probe to a candidate, generation and response. An answer
obtained over the primary path must not make a backup healthy. Implement ICMP first
and TCP/service probes next. Configure multiple targets, failure/success thresholds,
freshness, jitter and return hold-down explicitly. BFD does not replace checking a
required host inside the LAN.

Changing a path to an already-known LAN does not change the client CIDR. The initial
release uses an allowed pre-distributed list or aggregate. Changing established
clients' route sets requires a separate capability with revision/ack and application
through their network backend; legacy clients need reconnection. Do not silently
bypass the 256-route limit.

Qeli must survive control-module shutdown. Define confirmed-state retention,
dynamic-entry/grant expiry, behavior when a live next hop disappears and usable
server fallback. Once the last permitted path expires, the managed LAN becomes
unreachable instead of falling through an arbitrary physical default route.
Package removal requires a managed-object decommissioning procedure.

Qeli configuration remains flat INI. Structured service DTOs/IPC do not become
user-facing JSON config files. The external FRR native config retains its own
format. Approve the concrete INI schema after P1 without examples of nonexistent
keys that the current parser could ignore.

### 5.5. Origination, redundancy and lifetimes

A local advertisement requires current authorization, confirmed forwarding to the
bound gateway and a fresh result under that LAN's health policy. A backup path also
requires verification. A route learned from another server or installed to prevent
WAN fallback does not prove local reachability. FRR can check RIB presence for a
`network` statement, so P1 must verify origination separately. Transit of approved
announcements preserves origin and does not become local origination. Loss of local
eligibility withdraws the announcement without waiting for the entire BGP session.

Each candidate has a stable ID, preference and state. Local selection uses local
priority and hold-down. With a LAN attached to two servers, agreed BGP policy must
provide the intended preference between origins. Verify it from all three nodes,
including a shorter backup path. A Qeli `distance` is not automatically a BGP
attribute. Do not promise globally synchronized sticky behavior during partitions.
For exclusive ownership on migration, define who may change the owner and what
happens if revocation cannot be confirmed. Ordinary forwarding can temporarily be
asymmetric. Direct uses a confirmed pair and the selected LAN.

Renew a direct grant only with both sides confirmed. After revocation, granting a
conflicting scope waits for confirmation that the old pair stopped or for its
permission to expire. Loss of control connectivity places a measurable upper bound
on stale grants. Test a partition where the direct data channel still carries packets.
For BGP Graceful Restart, retain routes only after verifying that the corresponding
forwarding actually survives the restart.

### 5.6. Client route budget

The network plan allows up to **256** entries in each of `routes` and
`pushed_routes`. A `PEER_LAN_V2` grant can hold up to **792** eligible IPv4
prefixes across both gateways within its 4 KiB message. The grant defines
which networks the pair may use. Application reachability also depends on the
routes installed on the client.
[Network plan validation](../../../qeli/src/transport_core/mod.rs),
[Direct Peer format](../manuals/DIRECT-PEER.md).

In P0, compute per-client counts after deduplication, including service routes
and both address families. With 24 non-overlapping LANs per gateway, access to every
remote LAN and no aggregation, three gateways require **48** remote routes each.
Thirty-three gateways require **768** each, before other routes.

In P1, verify actual application on a supported client backend at the **256/257**
boundary for each list. Apply a valid plan in full. Reject an unsupported plan
explicitly, without truncation or partial installation. If the backend already
supports plan updates, verify that a failed update preserves the prior valid plan.
Test legacy clients at connect and reconnect. Before
P6, fix the supported scale and route distribution method. If the required
scale exceeds the cap, narrow scope, verify that aggregation preserves ACLs
and owner selection, or implement a negotiated capability first. At the selected
scale, measure CPU, PPS, lookup latency, memory and table-replacement cost on
typical and maximum-sized sets, including overlapping prefixes and misses. Use
those measurements to choose the lookup structure.

## 6. Implementation sequence and exit criteria

Sequence: **validate architecture and BGP → three-server relay → gateway failover →
cross-server Direct Peer → release**. Each stage completes a testable scenario. Expand
the public API, UI and packaging as verified scenarios clarify the contract. The
server relay pilot can ship to the lab before cross-server Direct Peer is ready.

**P0–P1 is a standalone lab experiment.** Cap combined effort at 1–2 person-weeks.
Regular Qeli fixes and releases keep their schedule. Release work takes priority
and can pause the experiment. Record results and limitations when the time budget
is exhausted. Starting P2 requires a separate decision based on the results, lab
availability and developer capacity.

### P0. Topology, lab budget and failure criteria

Record S1/S2/S3 roles, LANs and gateways, tunnel initiators, peering addresses,
trust boundaries, table owners, return routes and transit-neighbor permissions.
Distinguish a physical gateway failure from a failure of its attachment. Check
the lab budget in section 8. Agree offered rates, load profile, probe intervals,
loss and recovery limits, failback hold-down and maximum stale-path lifetime
after loss of control. Set budgets separately for a working backup and for
the case with no eligible path.

**Exit.** An address plan with expected paths in both directions, a table of
thresholds and measurement conditions under section 7, a lab resource baseline,
route counts per client and recorded versions of Qeli, FRR and the independent
BGP stack. Three nodes are a configuration choice.

### P1. Forwarding and BGP interoperability experiment

Start with two nodes and one static LAN, then add the third. First test
per-neighbor point-to-point interfaces. Linux must select the interface and
Qeli must identify its session unambiguously. If this design requires
disproportionate changes or fails verification, test a shared TUN with a FIB adapter.
Record the choice, origination method and owner of each route class. Verify LAN-to-LAN
forwarding for either design under test.

1. With two nodes, test exchange with an independent BGP stack. BIRD on VM301 is
   the default fixture within the lab budget. For IPv4 and IPv6, test import,
   export, traffic in both directions, withdrawal and rejection of a prefix
   outside the allowlist. Record actual versions and applied policies.
2. In the triangle, demonstrate third-node transit with traffic in both directions.
   Verify authorized transit, MTU/PMTUD and TTL/Hop Limit. Compare TCP over one and
   two inter-server segments as described in section 7.1.
3. Measure recovery under load for link and FRR failures under section 7.2. Verify
   switchover with a working backup and cessation of forwarding to the managed
   LAN once no eligible path remains.

**Exit.** A short report records the selected forwarding path, verified detour,
external BGP exchange with real traffic, recovery times and remaining risks.
Meeting agreed thresholds allows a separate decision on P2. If results miss
thresholds or the lab distorts measurements, record whether to change the design,
narrow the pilot or stop the experiment.

### P2. Minimal core contract and static relay

Depends on P1 and a separate decision to proceed. Add a bounded versioned IPC contract for snapshots, events and
confirmed plan application, bound to the worker instance. Start with one static
path through two servers and verify a third transit hop. Separate source permissions
from destination selection. Enforce ACLs and live next-hop checks on all forwarding
paths. Linux forwarding and Qeli's internal forwarding must agree, or managed
packets must use a single verified path.

Add CLI diagnostics, counters and tests for restarts, event gaps and stale snapshots.
Keep the existing Direct Peer component in place during this stage.

**Exit.** Static IPv4/IPv6 relay passes end-to-end testing. A service restart restores
state, and ordinary VPN operation continues with the feature disabled.

### P3. Dynamic three-server relay through FRR

Depends on P2. Bring up S1—S2, S2—S3 and S3—S1 with eBGP and one private AS per
server for the pilot. Start with one gateway per LAN. Define import, export and
transit per neighbor. Originate a LAN only with working local ownership and confirmed
forwarding. FRR selects the inter-server path. The core applies it within its
permissions. Check a failed next hop independently of potential BGP delay.

**Exit.** S1→S2 switches to S1→S3→S2. A lost LAN is withdrawn without restarting
peerings. IPv4/IPv6, asymmetric replies, simultaneous changes in both directions,
FRR failure and resync under section 7.2, and the P1 interoperability scenario
pass on the chosen path. Repeat the TCP measurement in section 7.1.

### P4. Gateway failover and LAN health

Depends on P3 and passing the TCP thresholds for the selected profiles. Test one gateway with two attachments, followed by two physical
gateways serving the same LAN. Candidates belong to an explicit group with their own
priorities and probes pinned to a specific session. Implement ICMP first, followed
by TCP service probes. Test simultaneous tunnels on the gateway, where client routes
and egress selection can conflict. Use separate tables or interfaces if needed.
Treat cold reconnect as a separate operating mode with its own recovery budget.

**Exit.** Both backup modes work. For a live tunnel with failed LAN, switch to a
verified standby. Late probe results and cleanup cannot undo the decision. Measure
both directions, failback and open TCP session behavior.

### P5. Extract the Direct Peer library

Depends on P3. Can proceed alongside P4 once the forwarding boundary is stable.
Extract the direct path behind explicit policy, delivery and lifecycle interfaces.
Preserve wire behavior and compatibility for existing single-profile pairs. Keep
cryptography and PMTU in one packet engine.

**Exit.** Existing Direct Peer and feature-off regressions pass independently of
the cross-server feature. Measure CPU, RSS, binary size and delay. Data packets stay
outside the control service's IPC.

### P6. Gateway directory and cross-server grants

Depends on P4, the identity contract from P2 and the verified route budget in
section 5.6. Exchange authoritative local
attachment records: stable gateway ID, account, server, live session, LAN, domain,
endpoints, capabilities, lifetime and generation. Associate the selected owner
with the actual route while distinguishing the LAN owner from the immediate BGP
neighbor. Define which servers can issue and renew grants for each other.

**Exit.** Gateway migration, account recreation and federation partition have
testable behavior. A disagreement over ownership or policy prevents new direct
grants until resolved. A verified server path follows its own retention policy.

### P7. Cross-server Direct Peer and server fallback

Depends on P5 and P6. Enable the new mode with capabilities agreed by both endpoints.
Start with IPv4 LAN and UDP, then qualify direct TCP against the same scenarios.
Verify the direct channel before switching and limit it to permitted prefixes. Test
one-way loss, unreachable NAT paths, relay fallback, stale-grant revocation and
gateway migration to its backup server.

**Exit.** All three gateway pairs pass in both directions. A Direct failure preserves
access through relay to the same gateway without changing the client CIDR. A stale
grant cannot bypass ownership changes or access revocation. Legacy clients use relay,
and existing single-profile pairs retain their behavior.

### P8. Panel, CLI, packages and lifecycle

Depends on P3 for relay and P7 for the complete mode. CLI work starts at P2. The
panel uses the verified contract. Show the full selected path, LAN health per
candidate, Direct/relay, switch reasons, freshness, generations and discrepancies
between saved and applied state. Provide preview, conditional application, manual
switching and a journal. Preserve both themes and compact 32 px controls, and check
mobile layout.

**Exit.** The optional package passes start/stop/upgrade/uninstall, version errors
and event-loss tests. Measure session impact when disabling Direct or replacing
the module. Verify managed-object removal and actual applied state.

### P9. Qualification and evidence-based release

Depends on P0–P8. Repeat the matrix after Direct integration and packaging. Qualify
the external BGP neighbor through actual data transfer, withdrawals and failures.
Test mixed versions, sustained operation, p95/p99 loss and recovery interruption,
CPU/RSS, reconnection counts and rollback. Enable in order: observation, relay, Direct.

**Exit.** A report records the exact source revision, binaries, secret-free configs,
reproducible conditions and open limitations. Report verified families, transports
and versions separately, with separate lab and real-network confidence.

## 7. Minimum fault matrix

| Scenario | Required observable behavior |
|---|---|
| S1—S2 failure | Detour S1—S3—S2 without a persistent loop; verify TTL/Hop Limit |
| S1 shutdown | S2/S3 continue; S1's gateway uses its own backup connection |
| Direct UDP/TCP blocked | The same logical gateway is reachable through servers |
| VPN live, LAN/service down | The appropriate LAN/service policy triggers, not heartbeat alone |
| Backup probe traversed the primary | Do not accept the result as backup health |
| Primary recovery | Return follows hold-down/preempt/sticky without flapping |
| Old disconnect/probe/IPC after promotion | Preserve the new path and its kernel objects |
| Installation error/timeout, including an already-applied operation | Readback/reconciliation; no unconfirmed success |
| `bgpd` or Zebra failure, or orderly FRR restart | Verified backup or stop forwarding within the limit. Reconcile RIB, FIB and traffic under section 7.2 |
| FPM disconnect with FRR running, where FPM is used | Enforce plan expiry and next-hop health. Recover after full-snapshot reconciliation |
| Module or worker restart | Generation-aware resync, bounded state lifetime and ownership-aware cleanup |
| Federation partition | Grants/announcements last only under the defined lifetime policy |
| LAN/account/access revocation | Old direct/server paths do not retain revoked permission |
| No permitted path | Managed LAN is explicitly unreachable; no accidental WAN fallback |
| Asymmetric routing | Approved transit is not confused with source impersonation |
| IPv4, IPv6 and mixed versions | Active families/capabilities are negotiated; legacy works |
| External BGP system | Standard-contract IPv4/IPv6 import/export/withdrawal and backup |
| LAN lost with an alternate BGP route to the same CIDR | Withdraw local origination; the transit route cannot revive it |
| Multiple servers serve one LAN | Consistent origin preference on every node, including a shorter backup path |
| Concurrent tunnels on one gateway | Confirm gateway egress selection without replacing foreign routes |
| Missed FIB update or incomplete feed recovery | Reconcile a confirmed snapshot, remove absent entries and reject stale next hops |
| Direct revoked during a federation partition with the data channel still live | Old grant ends within a measured bound before a conflicting grant takes effect |

Also test concurrent AuthOK/disconnect/switching, unknown system routes/rules,
administrative changes during rollback, large route sets and lookup cost under
section 5.6. Any change in lookup structure preserves longest-prefix selection and
current-session checks.

### 7.1. TCP asymmetry under load

Attempt to reproduce the open Q36 symptoms on the selected revision. Compare
S1→S2 and S1→S3→S2 with the same profile, MTU, rate caps, stream counts,
TUN and queue settings, and offered load. Alternate one- and two-segment repeats.
Test upload, download, bidirectional load and a cap in one direction only.
Record goodput, RTT and ACK latency, retransmits, TUN/qdisc drops, CPU and queue
load by direction and segment. Record where drops first occur.
[Q36 status](AUDIT-DEBT.md).

P1 needs reproducible evidence on a validated lab. Repeat the measurement on the
integrated P3 path before expanding the relay pilot into P4. A profile that
exceeds the agreed budget requires a fix before expansion or exclusion from the
pilot scope. Keep the Q36 root cause open until independently verified.

### 7.2. FRR failures with Qeli still running

Test a `bgpd` crash, a Zebra crash, an orderly FRR restart, and an isolated FPM
disconnect with both daemons running on designs that use FPM. Record the
supervisor's actual reaction. During the fault, add and withdraw a test prefix
or disable its next hop. For each fault, test with a verified backup and with
no eligible backup. Compare the BGP RIB, installed Linux FIB, applied Qeli plan
and real traffic forwarding.

A retained route is eligible within its agreed lifetime while its next hop,
authorization and forwarding stay verified. Pin old-path probes to that next hop.
On expiry, loss of authorization or next-hop failure, use a verified backup or explicitly stop
forwarding to the managed LAN. For Zebra-owned tables, verify the selected datapath
stops using leftover entries even while their owner is down. Check orderly and
crash exits with the pinned Zebra and BGP Graceful Restart settings, including
`--retain` if selected. Disable Graceful Restart for the baseline. Restore dynamic
forwarding after reconciling the current generation and installed FIB, including
stale-entry removal under the ownership rules. [Zebra](https://docs.frrouting.org/en/latest/zebra.html),
[BGP Graceful Restart](https://docs.frrouting.org/en/latest/bgp.html#bgp-graceful-restart).

Measure recovery with continuous probes and application flows in both directions.
Count the interruption from the last successful probe before disruption to the
start of sustained bidirectional traffic. Fix the probe interval and stability
window in P0. Record failure detection, switchover, stale-path use, packet loss
and failback separately. If no eligible route remains, measure time to block
traffic and check for WAN leakage. Record repeats at idle and at target load.
Report the maximum and p95/p99 when the sample supports them. Report individual
results for small samples.

## 8. Laboratory and evidence boundaries

| VM | Use |
|---|---|
| VM302 `qeli-build`, `root@192.168.50.81` | Builds, unit/contract and isolated build-time checks |
| VM300 `lab1`, `root@192.168.50.84` | S1/S2/S3 in separate network namespaces after resource checks; separate configs, control sockets, interfaces and state |
| VM301 `lab2`, `root@192.168.50.83` | Gateways, LAN hosts, consumers, iperf3, NAT/fault fixtures and the external BGP neighbor |

Follow the current access instructions: the user's SSH key, host-key verification
and current VM300–302. Proxmox is management-only; changing it is outside this plan.
Do not alter production networks or neighboring builds. Preserve VM302's pinned
toolchain and check available space under repository build requirements.

The external BGP neighbor is an additional routing instance, not a fourth Qeli
server. Isolated processes on one VM establish functional behavior, not physical
failure independence, real WAN delay or all NAT behavior. Final verification needs
target gateways and several real networks. Do not add secrets or actual production
configs to documentation/the repository.

### 8.1. Resource preflight for P1

VM300/VM301 previously had 2 vCPUs and 2 GiB each. In P0, check current capacity
and measure the baseline on both VMs. Then run one and three isolated Qeli + FRR
instances in turn on VM300, and run the gateways, BIRD and traffic generator on
VM301. Use comparable load on ordinary tunnels until the experimental datapath is
available. Measure at idle, under target bidirectional load and at peaks during route
changes or restart. Repeat with the selected path in P1.
[Reference lab configuration](../reports/RELEASE-086-TCP12-2026-12-10.md).

| Resource | Initial budget for comparable measurements |
|---|---|
| Memory | Keep at least 25% of actual RAM as `MemAvailable` on each VM (about 512 MiB at 2 GiB). Record aggregate peak usage, process PSS and kernel memory. OOM or active swap-in/swap-out invalidates the run |
| CPU | Aim for at most 80% average VM utilization under target load. Check individual vCPUs and threads, steal, throttling and scheduling delays. If one bottleneck saturates, reduce load or move the measurement |
| Storage | Record available space before the run and budget logs and captures. Bound their growth. Build separately on VM302 under the build recipe's requirements |

Approve thresholds and target load in P0. If the VMs exceed the budget, keep
namespaces for functional checks at lower load. Move performance and convergence
measurements at target load to suitably resourced dedicated nodes. Record any
resource shortfall in the P1 decision.

### 8.2. Qualification beyond a shared VM

In P0, identify available independent nodes, network sites and target gateways
for P9. Namespace results establish functionality. For release, test physical
node loss, real WAN delay and loss, material NAT scenarios and performance on
target hardware. If those facilities are unavailable, limit P9's stated coverage
to the scenarios actually exercised. The P0–P1 Linux experiment uses the lab
available to it.

## 9. External-system interoperability

The mandatory contract is standard BGP-4 IPv4/IPv6 unicast with agreed ASNs,
addresses and routing policy. Optional BFD, route refresh, graceful restart and
other extensions require support and separate verification on both sides. The
basic scenario must work with any implementation satisfying the contract.
Configure explicit prefix import and export lists, prefix limits and reachable
next-hop checks for each neighbor. The pilot does not export a default route,
VPN pools or management addresses. Define a separate policy for inter-server transit.
[RFC 8212](https://www.rfc-editor.org/rfc/rfc8212.html).

Qeli+FRR can interoperate with any implementation satisfying this contract; record
tested products and versions in the interoperability matrix. The external system
needs IP connectivity for BGP and a reachable data next hop. BGP peering does not
create a VPN, traverse NAT or replace the Qeli client required for native Direct Peer.

The management API must let external automation describe nodes, LANs and policy,
perform preview/conditional apply and receive events. Integrate with an existing
system without overwriting its settings. Public peering/Internet transit and
arbitrary full-table ingestion are not first-version deliverables.

## 10. Packaging, application and reversibility

Define capabilities separately for the control API, supported core plan, packet
Direct Peer and cross-server negotiation. A parser alone is not an implemented
capability. Legacy clients must not receive unsupported plans.

The external service does not move packet cryptography into IPC. Failure of an
in-process Direct component is not isolated like failure of a separate daemon;
boundaries and tests must reflect that distinction. Measure minimal, ordinary and
mesh builds instead of promising zero binary/RSS growth.

Bind application to the checked revision and worker confirmation. On failure retain
the ability to disable Direct and restore the last verified relay mode. Rollback
changes only owned objects when the expected generation matches; external admin
changes are not overwritten. Creating/moving VRF/TUN devices must not be assumed to
be a disruption-free hot operation; define a separate application procedure.

Build distributable Linux artifacts and copy them into release/dist only under
repository release policy after implementation/qualification. This document does
not authorize a release, lab deployment, commit or push.

## 11. Effort forecast and implementation choice

This is a preliminary engineering estimate for one experienced full-time Rust/
networking developer, reusing Direct Peer and FRR, excluding all extensions in
section 1. Revisit it after P1. Calendar time depends on capacity available
after regular release work.

| Milestone | Cumulative effort from the start |
|---|---|
| Standalone P0–P1 experiment | 1–2 person-weeks |
| Three-server relay pilot with primary/backup paths | 7–12 person-weeks |
| Pilot including cross-server Direct Peer | 14–22 person-weeks |
| Release-ready version with recovery, panel and interoperability | 18–30 person-weeks, approximately 4–7 months |

Reducing five servers to three reduces mesh links from ten to three and simplifies
the lab, but barely changes identity, source authorization, API, lifecycle and
cross-server Direct Peer work. Do not divide estimates proportionally by node count.
Two or three developers can parallelize core, service, UI and tests, but not every
dependency.

| Approach | Decision |
|---|---|
| Implement BGP/OSPF inside Qeli | Not selected; large standards and maintenance scope |
| FRR without Qeli adaptation | Useful for prototypes/some topologies; does not solve native session routing or Direct Peer federation |
| Separate `qeli-meshd`, Direct Peer library and FRR | Recommended; the Qeli API and packet path still need changes |
| Runtime `.so/.dll` for everything | Possible later; separate stable-ABI/platform-support cost |
| Another ready-made mesh system | Faster access to a networking feature, but a separate transport/client/control system rather than a Qeli module |

A ready-made solution can cost less for a one-off three-node deployment. Native
integration is justified as Qeli product development preserving its transport,
profiles, access policy and integrated management. Design a general module SDK
after validating routing/Direct Peer boundaries in a working vertical scenario.

## 12. Open decisions and primary references

Before implementation decide: P1 packet path and FPM API; multi-homed gateway
identity; lease/partition behavior; LAN return path; recovery budgets; system-table
ownership; first supported FRR version; available independent BGP implementations;
module resource limits and upgrade order.

- [FRR BGP](https://docs.frrouting.org/en/latest/bgp.html): standard peerings,
  filtering, iBGP and route reflection.
- [FRR Zebra / FIB push](https://docs.frrouting.org/en/latest/zebra.html#zebra-fib-push-interface)
  and [FPM](https://docs.frrouting.org/projects/dev-guide/en/latest/fpm.html): selected
  FIB synchronization with an external forwarding plane, not a ready-made Qeli integration.
- [BIRD BGP](https://bird.nic.cz/doc/bird-3.1.0.html#bgp): documentation for the experiment's independent stack.
- [BGP-4, RFC 4271](https://www.rfc-editor.org/rfc/rfc4271.html) and
  [private ASNs, RFC 6996](https://www.rfc-editor.org/rfc/rfc6996.html).
- [Linux TUN/TAP](https://docs.kernel.org/networking/tuntap.html) and
  [VRF](https://docs.kernel.org/networking/vrf.html): packet-interface semantics and
  the separate later routing-domain stage.
- [Rust ABI](https://doc.rust-lang.org/reference/items/external-blocks.html#abi): why
  library modularity is distinct from a runtime plugin-compatibility promise.
- [Qeli Direct Peer](../manuals/DIRECT-PEER.md), [configuration](../manuals/CONFIG.md)
  and [current roaming](ROAMING.md): constraints that must not change silently.

External references were checked while preparing the plan on 2026-12-18. This plan
does not replace version pins, lab evidence or a separate review of final contracts.
