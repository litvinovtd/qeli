# Qeli documentation — map

[0.8.8 — in development](../../release/RELEASE_NOTES_0.8.8.md) · [Published 0.8.7 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.7).

> Preliminary development performance measurements for 0.8.2 have been withdrawn from publication. Complete original data and reports are retained locally for internal audit. They are not a public release benchmark or a basis for comparing version performance.

The documentation is organized by **document type**. The same directory layout is used for
English and Russian, and every active page is linked from this map.

> New here? Start with **[Getting started](manuals/GETTING-STARTED.md)**, then
> **[Configuration](manuals/CONFIG.md)**. If something does not work, open
> **[Troubleshooting](manuals/TROUBLESHOOTING.md)**.

**Русская версия → [../ru/index.md](../ru/index.md)**

## Overview

| Document | What it covers |
|---|---|
| [README.md](README.md) | Project overview: purpose, wire modes, crypto stack and repository layout |

## Manuals (`manuals/`)

Practical installation, configuration and operations guides.

[Short release test](manuals/RELEASE-SHORT-TEST.md) — fixed Linux transport and performance checks.

[16 October 2026 pilot](reports/RELEASE-SHORT-PILOT-2026-10-16.md) — publication status and qualification limits.

| Document | What it covers |
|---|---|
| [GETTING-STARTED.md](manuals/GETTING-STARTED.md) | Installation and first run, step by step |
| [CONFIG.md](manuals/CONFIG.md) | Complete flat-INI server and client configuration reference |
| [DIRECT-PEER.md](manuals/DIRECT-PEER.md) | Direct connections within one profile, setup and verification |
| [OPERATIONS.md](manuals/OPERATIONS.md) | Compatibility, upgrades, rollback, backup and firewall operations |
| [PANEL.md](manuals/PANEL.md) | Web panel installation and use |
| [API.md](manuals/API.md) | Qeli HTTP API, endpoints, authorization and examples. Interactive reference: [English](https://litvinovtd.github.io/qeli/api/) · [Русский](https://litvinovtd.github.io/qeli/api/ru/) |
| [IPV6.md](manuals/IPV6.md) | IPv4/IPv6/dual-stack setup, `off/manual/route/nat66`, NDP proxy and diagnostics |
| [OBFUSCATION.md](manuals/OBFUSCATION.md) | Recordizer setup, masking-layer compatibility and tuning profiles |
| [TROUBLESHOOTING.md](manuals/TROUBLESHOOTING.md) | Connection diagnostics and error reference |
| [KEENETIC-DEPLOY.md](manuals/KEENETIC-DEPLOY.md) | Step-by-step client deployment on Keenetic |
| [WINDOWS-CLI.md](manuals/WINDOWS-CLI.md) | Windows console client: CMD, batch, PowerShell, service and exit codes |
| [OPENWRT-INSTALL.md](manuals/OPENWRT-INSTALL.md) | OpenWrt installation, UCI/LuCI, SDK and router qualification limits |
| [ROUTER-INTEGRATION.md](manuals/ROUTER-INTEGRATION.md) | OpenWrt/Keenetic modes: scripts or client, UCI/JSON, WAN, rollback and credentials |

## Use cases (`scenarios/`)

Complete deployments with required inputs, configs, verification and recovery steps.

| Document | What it covers |
| --- | --- |
| [Use-case catalog](scenarios/README.md) | Available scenarios, requirements and qualification reports |
| [Full tunnel through a VPS](scenarios/FULL-TUNNEL.md) | NAT, DNS, IPv6 and blocking-without-VPN checks |
| [IPv4 and IPv6 through one VPN](scenarios/DUAL-STACK.md) | Dual-stack address plan, NAT66/route, DNS and both-family failure checks |
| [Home LAN access only](scenarios/HOME-LAN.md) | LAN access without replacing the Internet gateway; return routing |
| [Multiple profiles](scenarios/MULTI-PROFILE.md) | Distinct listeners, TUNs, pools, keys and permissions |
| [Primary and backup transport](scenarios/PRIMARY-BACKUP.md) | Reality TLS and UDP QUIC with manual switching |
| [Split routing by destination](scenarios/SPLIT-ROUTING.md) | include/exclude, server push and desktop route_file |
| [Mobile and unstable networks](scenarios/MOBILE-ROAMING.md) | Wi-Fi/LTE changes, reconnect, roaming and MTU |
| [Two local networks](scenarios/SITE-TO-SITE.md) | Linux gateways, client_subnet and site-to-site without NAT |
| [Home exit node](scenarios/EXIT-NODE.md) | Other clients use a Linux client's WAN for Internet egress |
| [Selected applications](scenarios/PER-APP.md) | apps_mode/apps, platform requirements and separation tests |
| [External TUN or TAP](scenarios/EXTERNAL-TUN.md) | dev_attach and external interface ownership |
| [Personal, home and guest access](scenarios/ACCESS-PROFILES.md) | Users, groups, ACLs, limits and revocation |
| [Client → A → B → Internet](scenarios/CHAINED-SERVERS.md) | Two servers, built-in A → B client, INI hooks, root/non-root and autostart |

## Reference (`reference/`)

Technical contracts and architecture that describe the current implementation.

| Document | What it covers |
|---|---|
| [CLIENT-CONFIG-MATRIX.md](reference/CLIENT-CONFIG-MATRIX.md) | Current client-key contract by platform and migration history |
| [THREAT-MODEL.md](reference/THREAT-MODEL.md) | Threat model, trust boundaries and assurance status |
| [TRANSPORT-CORE.md](reference/TRANSPORT-CORE.md) | Shared Rust transport core, source/ABI contract and release gates |
| [DIRECT-PEER.md](manuals/DIRECT-PEER.md) | How peers negotiate a direct connection, select UDP or TCP, and fall back to the server path |
| [REALITY-INNER-PQ.md](reference/REALITY-INNER-PQ.md) | Compact REALITY and INNER_PQ_V1: implementation and verification limits |
| [IOS-ANDROID-PARITY.md](reference/IOS-ANDROID-PARITY.md) | Android/iOS feature parity and Apple runtime boundaries |
| [KEENETIC-PORT.md](reference/KEENETIC-PORT.md) | Keenetic port architecture and dual-arch build rationale |

## Plans (`plans/`)

Active development direction and implementation plans. These are not end-user instructions.

| Document | What it covers |
|---|---|
| [ROADMAP.md](plans/ROADMAP.md) | Product and engineering roadmap |
| [ROAMING.md](plans/ROAMING.md) | Normative client-roaming implementation plan |
| [IPV6-IMPLEMENTATION-PLAN.md](plans/IPV6-IMPLEMENTATION-PLAN.md) | IPv6 architecture, stages and release gates |
| [CLIENT-CONFIG-CORE.md](plans/CLIENT-CONFIG-CORE.md) | Shared Rust INI/URI APIs, removed client duplicates and remaining checks |
| [MESH-ROUTING-IMPLEMENTATION-PLAN.md](plans/MESH-ROUTING-IMPLEMENTATION-PLAN.md) | Modular three-server routing, vendor-neutral BGP/FRR, primary/backup paths and cross-server Direct Peer |

## Audits

Engineering-audit material is organized in separate versioned catalogs.
The complete Q01–Q37 list and individual verification results belong inside the audit
catalog rather than the general report list.

| Document | About |
|---|---|
| [0.8.2 audit: Q01–Q37 catalog](reports/audit-0.8.2/README.md) | All reports grouped by audit-plan stage |
| [0.8.2 documentation review](reports/audit-0.8.2/DOCUMENTATION-REVIEW.md) | Final post-audit documentation review |
| [Full system-audit plan](plans/FULL-SYSTEM-AUDIT.md) | Scope, criteria, environments and execution history |
| [Audit debt register](plans/AUDIT-DEBT.md) | Required fixes, verification and accepted limitations |

## Reports (`reports/`)

General analysis, the security model and published benchmarks. Detailed release-audit material is available in the Audits section above.

| Document | What it covers |
|---|---|
| [OpenWrt SDK — October 2026](reports/OPENWRT-SDK-2026-10.md) | OpenWrt SDK and standalone builds, including LLVM, source archive and 32-bit ELF checks |
| [AUDIT.md](reports/AUDIT.md) | Current security model and audit status |
| [0.8.6: TCP P1/P4 across 12 profiles, 10 December 2026](reports/RELEASE-086-TCP12-2026-12-10.md) | 96 TCP windows over IPv4/IPv6 in both directions, comparison with 0.8.5 and measurement limits |
| [0.8.5: throughput across 12 profiles, 25 November 2026](reports/RELEASE-085-SPEED12-2026-11-25.md) | 96 TCP windows, 48 confirmed UDP cells, and a separate UDP-QUIC IPv6 download A/B; lab limits |
| [Android: app exclusions, issue #161](reports/ANDROID-APP-EXCLUSION-ISSUE-161-2026-11-25.md) | Passive TUN visibility, HTTPS and socket checks, and Android 14 lockdown behavior |
| [0.8.4: all 12 profiles, 1 November 2026](reports/RELEASE-084-SPEED12-2026-11-01.md) | Earlier amd64 candidate SHA2a527ccd, required/opportunistic: TCP P4 and UDP600 IPv4/IPv6 up/down, n=1; raw, loss, retransmits and VM restoration |
| [0.8.4: timed versus opportunistic, 1 November 2026](reports/RELEASE-084-TIMED-COMPARISON-2026-11-01.md) | Same SHA, required, 12 profiles; speed, loss, retransmits/TUN drops and limits of continuation after VM shutdown |
| [Three buffer-aware repeats, 31 October 2026](reports/RELEASE-SHORT-BUFFERS-REFERENCE-2026-10-31.md) | 120 windows; complete-matrix reference not accepted |
| [Socket buffer pilot, 31 October 2026](reports/RELEASE-SHORT-BUFFERS-PILOT-2026-10-31.md) | 40 windows; harness verification, not release admission |
| [Android/iOS parity, 28 October 2026](reports/IOS-ANDROID-PARITY-2026-10-28.md) | Feature matrix, fixes, portable/native tests and Apple NOT_RUN |
| [DPI-AUDIT.md](reports/DPI-AUDIT.md) | DPI detectability analysis and mitigations |
| [BENCHMARK.md](reports/BENCHMARK.md) | Load-testing method and per-mode measurements |
| [C → A → B chain, 30 October 2026](reports/CHAINED-SERVERS-2026-10-30.md) | Independent C/T, faults, real A/B reboots and qualification limits |
| [INI-hook chain, 30 October 2026](reports/CHAINED-SERVERS-HOOKS-2026-10-30.md) | 17 scenarios: repeat application without duplicates, restarts, transport loss and A/B reboots |
| [0.8.4 chain: reconnect and panel autostart](reports/CHAINED-SERVERS-084-2026-10-30.md) | Repeated post_up, one client process, 9 scenarios and A/B reboots without a separate client service |
| [Qeli 0.8.0: 34 VPN modes](reports/benchmarks/vpn_protocol_benchmark_repeat_2026-09-01.md) | Full dated cross-protocol run, CPU/RSS, and interpretation limits |
| [Qeli 0.8.6 vs FPTN 0.4.6](reports/benchmarks/qeli_086_vs_fptn_046_2026-12-13.md) | TCP P1/P4, UDP ceilings and CPU on one testbed |
| [Qeli 0.8.7 Beta: Linux amd64 throughput](reports/benchmarks/qeli_0.8.7_linux_amd64_throughput_68e200b1_2026-12-18.md) | 12 profiles, TCP P1/P4, UDP ceilings, IPv4/IPv6, and tested SHA `68e200b1` |
| [Qeli dev: Linux amd64 core optimizations](reports/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.md) | Mixed load, UDP ceiling and latency at commit `355321ba`, not a release benchmark |
| [Qeli 0.8.8: Linux amd64 throughput](reports/benchmarks/qeli_0.8.8_linux_amd64_throughput_1a2d1782_2026-12-27.md) | 12 profiles, TCP P1/P4, UDP ceilings, loss and SHA `1a2d1782` |
| [Qeli 0.8.8 vs 0.8.7: comparison](reports/benchmarks/qeli_0.8.8_vs_0.8.7_linux_amd64_2026-12-27.md) | Throughput changes, drops per Gbit and comparison limits |
| [COMPARISON.md](reports/COMPARISON.md) | Comparison with WireGuard, OpenVPN and V2Ray |

## Technologies and measurements

Mechanism design, interactions and dated engineering verification.

| Section | Contents |
| --- | --- |
| [Technologies and measurements](reference/TECHNOLOGIES.md) | Mechanism catalog and placement rules |
| [Recordizer](reference/RECORDIZER.md) | PACKET_MUX_V1, data path, negotiation and limits |
| [TCP FakeTLS socket batching: 0.8.7 A/B](reports/benchmarks/faketls_legacy_socket_batch_2026-12-13.md) | TCP/UDP, CPU, RTT and drops; why the default is limited to Linux with `Recordizer off` |
| [Linux UDP buffers](manuals/UDP-BUFFERS.md) | Auto and actual sizes: [readiness](reports/UDP-BUFFERS-READY-2026-10-31.md), [installation and defaults](reports/UDP-INSTALL-DEFAULTS-2026-10-31.md), [.deb and reboot](reports/DEB-AUTO-REBOOT-2026-10-31.md) |
| [Recordizer: latency and low latency strategy, 26–29 October](reports/benchmarks/recordizer_latency_2026-10-29.md) | Off/required and timed/opportunistic A/B, RTT/jitter/throughput charts, around 8–9% FakeTLS upload trade-off |
| [Qeli 0.8.8: ping, UDP RTT and Recordizer CPU](reports/benchmarks/recordizer_latency_0.8.8_1a2d1782_2026-12-29.md) | UDP-QUIC and UDP-FakeTLS: off and opportunistic at idle and at 500 Mbit/s |
| [Recordizer: timing and distinguishability, 29 October](reports/benchmarks/recordizer_masking_pilot_2026-10-29.md) | Timed/opportunistic and H2-control pilot, correlation/ROC charts; not industrial DPI qualification |
| [Required versus off on 12 profiles on 20 October 2026](reports/benchmarks/recordizer_required_off_2026-10-20.md) | Engineering n=1 comparison of one 0.8.2 build, not a public release benchmark |

## Archive (`archive/`)

Frozen historical documents are preserved for traceability and are not maintained as current
guidance. Start with the **[archive map](archive/README.md)**.

### Completed plans and design logs

| Document | Frozen context |
|---|---|
| [ROADMAP-HISTORY.md](archive/plans/ROADMAP-HISTORY.md) | Historical priorities and results |
| [REFACTOR-PLAN.md](archive/plans/REFACTOR-PLAN.md) | Completed production-duplicate removal plan and log |
| [DESIGN-remaining.md](archive/plans/DESIGN-remaining.md) | June 2026 REALITY development snapshot |
| [RELEASE-FIXES.md](archive/plans/RELEASE-FIXES.md) | Historical stabilization plan for early pre-1.0 releases |

### Historical audits

| Document | Date |
|---|---|
| [AUDIT-2026-06-10.md](archive/audits/AUDIT-2026-06-10.md) | 2026-06-10 — security and reliability audit |
| [AUDIT-2026-06-11.md](archive/audits/AUDIT-2026-06-11.md) | 2026-06-11 — external audit review and fixes |
| [AUDIT-2026-06-11-external2.md](archive/audits/AUDIT-2026-06-11-external2.md) | 2026-06-11 — second external audit review |
| [AUDIT-2026-06-12.md](archive/audits/AUDIT-2026-06-12.md) | 2026-06-12 — audit and fixes for 0.7.1 |

## Client documentation (next to client code)

| Client | Document |
|---|---|
| Windows GUI / CLI | [GUI](../../qeli-win/README.md) · [CMD / PowerShell](manuals/WINDOWS-CLI.md) |
| macOS | [qeli-mac/README.md](../../qeli-mac/README.md) |
| iOS ⚠️ | [qeli-ios/README.md](../../qeli-ios/README.md) · [MDM templates](../../qeli-ios/MDM/README.md#en) — feature-complete but **never run on a device**, and nothing ships from it |
| Routers (OpenWrt) | [qeli-openwrt/README.md](../../qeli-openwrt/README.md) · Keenetic: [KEENETIC-DEPLOY.md](manuals/KEENETIC-DEPLOY.md) |
| Android | [qeli-android/README.md](../../qeli-android/README.md) (in Russian) |
| Linux CLI | [GETTING-STARTED §8.2](manuals/GETTING-STARTED.md) |

## Outside this directory

- **[../../CHANGELOG.md](../../CHANGELOG.md)** — all changes by version.
- **[../../release/RELEASE_NOTES_0.8.1.md](../../release/RELEASE_NOTES_0.8.1.md)** — bilingual
  0.8 architecture consolidation, user-visible outcomes, upgrade order, artifacts and release
  validation.
- **[../../release/RELEASE_NOTES_0.8.0.md](../../release/RELEASE_NOTES_0.8.0.md)** — development
  Reality/H2 migration, defaults, upgrade order and verification.
- **[../../release/dpi_audit_dev_0.8.0_h2_2026-08-26/REPORT.md](../../release/dpi_audit_dev_0.8.0_h2_2026-08-26/REPORT.md)** — dated H2 PCAP/DPI result and limitations.
- **[../../release/RELEASE_NOTES_0.7.16.md](../../release/RELEASE_NOTES_0.7.16.md)** — bilingual
  `0.7.16` release notes and upgrade impact.
- **[../../SECURITY.md](../../SECURITY.md)** — security policy and reporting.
- **[../../CONTRIBUTING.md](../../CONTRIBUTING.md)** — how to contribute.
- **[../../release/docker/README.md](../../release/docker/README.md)** — running the server in Docker.

- [Linux client TUN queue size](reports/TUN-QUEUE-SIZE-2026-10-16.md) — 16 October 2026.
- [Linux 0.8.2: TCP/UDP on an identified binary](reports/LINUX-LAB-0.8.2-2026-10-17.md) — lab setup, settings and measurement limits, 17 October.
- [Remaining TUN-drop diagnosis](reports/TUN-READER-0.8.2-2026-10-18.md) — 18 October; the cause is not claimed to be established.
- [N04: TUN-drop cause and Linux UDP reader fix](reports/TUN-N04-0.8.2-2026-10-19.md) — 19 October; A/B, queues 1000/2000 and remaining limits.
