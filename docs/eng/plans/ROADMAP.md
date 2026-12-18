# Qeli roadmap

[Русский](../../ru/plans/ROADMAP.md)

[0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6) was published on 11 December 2026.
[0.8.7](../../../release/RELEASE_NOTES_0.8.7.md) is in development.

## Near-term verification

| What to verify | Acceptance criterion |
|---|---|
| Published 0.8.6 performance | Repeat paired IPv6 download measurements with the published 0.8.5 and 0.8.6 binaries over `udp-faketls-awg`. [Original benchmark and its limits](../reports/RELEASE-086-TCP12-2026-12-10.md). |
| Direct Peer on Windows | Use the shipped DLL to test direct UDP and TCP, server fallback, open-connection continuity, and no leaks on the physical interface with the kill switch in Wintun and WinDivert. [Direct Peer lab results](../../../release/lab-results/direct-peer-0.8.6.json). |
| Physical IPv6 qualification | Run the outstanding checks on the corresponding devices and firmware. [0.8.6 matrix](../../../release/certification/0.8.6.json) · [IPv6 plan](IPV6-IMPLEMENTATION-PLAN.md). |

The [documentation map](../index.md) lists active engineering plans and test results.
Earlier priorities, completed work and results are available in the [roadmap archive](../archive/plans/ROADMAP-HISTORY.md).
