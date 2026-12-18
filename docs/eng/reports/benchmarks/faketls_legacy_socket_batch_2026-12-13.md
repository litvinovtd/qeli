# TCP FakeTLS socket batching: A/B results and the Qeli 0.8.7 default

[Русский](../../../ru/reports/benchmarks/faketls_legacy_socket_batch_2026-12-13.md) · [Technologies and measurements](../../reference/TECHNOLOGIES.md) · [Recordizer](../../reference/RECORDIZER.md)

13 December 2026. Engineering report on lab candidates, **not** a published release benchmark.

**Decision.** Enable socket batching by default for eligible Linux TCP FakeTLS profiles only with explicit `obf.recordizer.policy = off`. In the full uncapped FakeTLS A/B, TCP goodput improved by **38–98%**. At the same **650 Mbps** load, the final `tcp-frag` candidate completed all six windows without TUN drops or TCP retransmits; median p99 RTT fell from **46.308 to 8.190 ms**. Some saturated download windows did show more drops. The code and reference changes are in `b2088c25`; the lab ELF is not a release artifact.

## What changed

In the ordinary legacy path, the sender encrypts each IP packet separately and writes each resulting record to the stream separately. The new path takes up to four packets immediately available in the queue, still encrypts them separately, and sends their records in one write-and-flush operation. Record order and format are unchanged; TCP still decides actual segmentation and delivery. The sender neither waits for the next packet nor starts an accumulation timer. Packets shorter than 256 bytes (including typical TCP ACKs) and control messages bypass grouping. This is not a TCP-flag classifier. A server-side bandwidth limit bypasses grouped writes in the affected session. TUN queue size is unchanged.

Recordizer operates **before** encryption and can change record boundaries. This optimization groups data **after** individual records have been formed. Fewer write operations save CPU, but burst patterns at saturation can change. These measurements do not establish unchanged p99, TCP segment timing or DPI resistance.

The verified profiles were `tcp-faketls`, `tcp-padding`, `tcp-frag` and legacy `tcp-reality` over FakeTLS, not `tcp-reality-tls` with genuine TLS/H2. The code checks Linux TCP FakeTLS with legacy TLS framing, explicit `off` and no AWG, shaping or normalization; it does not match profile names. A client requires an authenticated server offer. Absence of `PACKET_MUX_V1` alone, for example after `prefer` fallback, does not enable batching. `required`, `prefer`, genuine TLS/H2, UDP and other transports are unchanged.

Set `QELI_LEGACY_SOCKET_BATCH=0` in the server environment and restart to disable grouping at both ends for new sessions. Setting it only for the client and restarting the client disables batching only for its own writes. This is not an INI key. See the [writer implementation](../../../../qeli/src/protocol/stream_io.rs) and [eligibility and opt-out](../../reference/RECORDIZER.md#legacy-tcp-faketls-socket-batching-087).

## Lab, methodology and binaries

- Build on VM302; server VM300 and client VM301: Linux `6.12.111+deb13-amd64`, 2 vCPUs and 2 GiB RAM each (guest `MemTotal` 2,020,904 KiB); iperf 3.18, TUN TX queue `1000`. The four stock `net.core.rmem_max`, `rmem_default`, `wmem_max`, `wmem_default` values were 212,992 bytes. Tests ran in an isolated lab network, without tuning between A/B arms beyond switching the write path under test.
- `A → B` means **socket batching off → on**, not `Recordizer off → required`. Each pair uses one binary and one Recordizer policy. `required` negotiated `opportunistic` in these tests. TUN drops are the sum of RX/TX on both VMs per window. CPU is Qeli process/group CPU as a percentage of one vCPU, shown separately for server and client. RTT uses 400 short UDP probes (64 bytes, 20 ms apart), not inner TCP RTT; `idle` rows have no background load.
- Full baseline A/B: TCP P1/P4, IPv4/IPv6 both ways, three 15 s windows with 3 s warm-up. UDP search on a 125 Mbps grid: 6 s scout, two 12 s confirmations, 2 s warm-up. A rate is confirmed only when loss is ≤1% and actual sender rate is ≥95% of the offered load in both windows. Offered load is not goodput. Direct network checks before/after were around 34–36 Gbps for TCP and about 1994–1999 Mbps of 2000 offered for UDP; these are not tunnel rates.
- Follow-ups and broad screening generally used 12 s windows with a 2 s warm-up; the baseline TCP650 download used 15+3 s, and the final functional matrix used 4+1 s. Matched load was verified using observed rates, not just iperf arguments. Final Frag order: A→B, B→A, A→B. The following five binaries are distinct; experimental results must not be attributed to the final ELF.

| Source cut | SHA-256 | Purpose |
| --- | --- | --- |
| r01 | `a43b724cc62696f055fa6518d2d678515337d457e75eef55da071915bb90f0cf` | Early legacy candidate reproduced the final-group defect |
| r02 | `7b7c056fc4cbc47b40d26933b1d41c49b3dde906e9b68ce32cbb2f45b0281998` | Corrected legacy candidate, primary throughput A/B |
| r03 | `5d61918ed6d9b8c4a6ee92390359329c7589a8ca34d3a938b94c9fd902743a55` | Separate experiment over Recordizer, 12 × 2 × A/B matrix |
| r04 | `c28328566664ab8b1906e853cf038d034a746e6d6cae4c05db54bdf0773e8a8f` | Other TCP carriers and separate UDP syscall experiment |
| 0.8.7, `b510d275` + verified patch | `00c710bba5c845324421143451aa90adaadb4456e521d0f1d9be7a5d9ea6a909` | Final amd64 lab candidate, scoped default and Frag650 |

## Final group: defect and regression verification

In r01, a `continue` in the write loop bypassed the final flush. Records remained buffered on the sender even though drop counters did not move. The fix flushes after the loop, so a partial tail does not need another packet to wake the writer. The 0.8.7 candidate also passed a Rust regression test for a short final group.

| Source cut | Quiet synthetic datagram burst | Result |
| --- | --- | --- |
| r01 | 32 download | 0 of 32 arrived in the observation window; drop counters unchanged |
| r02, `off` | 32 / 63 / 64 / 95 in both directions | All received |
| r03, `required/opportunistic` experiment | 32 / 63 / 64 / 95 in both directions | All received; separate from the default |
| Final 0.8.7, `off` | 32 download, 63 upload | 32/32 and 63/63; no follow-up traffic needed to flush |

## Decisive 0.8.7 check: tcp-frag, IPv4 download P4, 650 Mbps

Four streams at 162.5 Mbps each. All six windows had **zero TUN drops, zero TCP retransmits and zero lost RTT probes out of 400**. Median CPU fell by about 45% on the server and 32% on the client; p99 RTT fell by 82%. These are matched-load lab results, not a guarantee for other links.

| № | Goodput, Mbps | p50, ms | p95, ms | p99, ms | Server CPU, % | Client CPU, % |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 650.29 → 650.12 | 5.186 → 1.578 | 13.756 → 5.133 | 17.862 → 8.762 | 137.4 → 75.1 | 134.2 → 90.6 |
| 2 | 650.12 → 650.12 | 5.201 → 1.593 | 35.342 → 4.768 | 46.636 → 5.702 | 136.1 → 73.9 | 133.5 → 88.5 |
| 3 | 650.03 → 650.38 | 5.736 → 2.335 | 39.012 → 5.968 | 46.308 → 8.190 | 133.1 → 78.9 | 132.0 → 99.6 |
| Median | 650.12 → 650.12 | 5.201 → 1.593 | 35.342 → 5.133 | 46.308 → 8.190 | 136.1 → 75.1 | 133.5 → 90.6 |

## Baseline FakeTLS: full A/B with Recordizer off (r02)

TCP: medians of three uncapped windows. IPv4 download P4 went **725.1 → 1436.1 Mbps**, with TUN drops **13 → 863** and retransmits **204 → 742**. Different goodput levels show a saturation trade-off, not a regression at equal load.

| TCP | Goodput, Mbps | Server CPU, % | Client CPU, % | TUN drops | Retransmits | Δ |
| --- | --- | --- | --- | --- | --- | --- |
| IPv4 upload P1 | 595.9 → 837.4 | 138.4 → 142.3 | 113.6 → 103.2 | 1176.0 → 217.0 | 51.0 → 39.0 | +40.5% |
| IPv4 upload P4 | 610.3 → 966.2 | 137.2 → 145.6 | 114.6 → 104.7 | 2376.0 → 1022.0 | 1234.0 → 687.0 | +58.3% |
| IPv4 download P1 | 720.5 → 1080.9 | 155.7 → 127.5 | 144.7 → 144.4 | 663.0 → 983.0 | 0.0 → 360.0 | +50.0% |
| IPv4 download P4 | 725.1 → 1436.1 | 156.4 → 136.7 | 143.9 → 151.3 | 13.0 → 863.0 | 204.0 → 742.0 | +98.1% |
| IPv6 upload P1 | 608.3 → 838.3 | 143.9 → 146.0 | 119.7 → 104.0 | 1229.0 → 1369.0 | 45.0 → 84.0 | +37.8% |
| IPv6 upload P4 | 604.0 → 861.2 | 139.5 → 143.8 | 116.5 → 99.7 | 1768.0 → 976.0 | 538.0 → 397.0 | +42.6% |
| IPv6 download P1 | 708.6 → 1098.2 | 156.5 → 133.5 | 144.3 → 147.4 | 1316.0 → 1320.0 | 0.0 → 326.0 | +55.0% |
| IPv6 download P4 | 707.9 → 1375.1 | 158.9 → 139.5 | 143.7 → 152.2 | 651.0 → 1799.0 | 651.0 → 488.0 | +94.3% |

UDP inside the TCP tunnel: confirmed offered step and both goodput, loss, CPU and drop samples. Without batching, IPv4 upload at 500 did not confirm (1.428% / 1.365% loss); IPv4 download at 750 passed only its first confirmation (0.807% / 1.705%). The supported steps reported for these rows are therefore 375 and 625.

| UDP | Offered, Mbps | Goodput, Mbps | Loss, % | Server CPU, % | Client CPU, % | TUN drops |
| --- | --- | --- | --- | --- | --- | --- |
| IPv4 upload | 375 → 625 | 374.99 / 374.93 → 620.68 / 620.56 | 0.0000 / 0.0171 → 0.6783 / 0.7085 | 80.9 / 80.9 → 98.5 / 98.9 | 73.1 / 72.9 → 76.5 / 77.4 | 0 / 0 → 0 / 0 |
| IPv4 download | 625 → 625 | 621.06 / 622.58 → 623.70 / 624.30 | 0.6306 / 0.3855 → 0.2080 / 0.1107 | 117.7 / 111.6 → 89.0 / 89.3 | 121.9 / 116.2 → 92.3 / 94.2 | 0 / 0 → 0 / 0 |
| IPv6 upload | 375 → 500 | 375.00 / 374.97 → 499.68 / 499.73 | 0.0000 / 0.0081 → 0.0605 / 0.0531 | 80.5 / 80.1 → 82.9 / 83.2 | 70.5 / 70.2 → 64.8 / 65.0 | 0 / 0 → 0 / 0 |
| IPv6 download | 500 → 625 | 499.10 / 499.16 → 623.56 / 624.29 | 0.1778 / 0.1668 → 0.2299 / 0.1136 | 99.4 / 98.4 → 89.6 / 90.0 | 100.0 / 100.7 → 94.1 / 93.9 | 0 / 0 → 0 / 0 |

Original RTT series: one window per cell; loaded windows carried 250 Mbps UDP. A separate three-pair IPv6 recheck follows below.

| UDP RTT | p50, ms | p95, ms | p99, ms | Probe loss |
| --- | --- | --- | --- | --- |
| IPv4 idle | 1.007 → 1.003 | 1.110 → 1.076 | 1.147 → 1.108 | 0 → 0 |
| IPv4 up | 0.341 → 0.317 | 0.436 → 0.411 | 0.652 → 0.597 | 0 → 0 |
| IPv4 down | 0.340 → 0.309 | 0.485 → 0.391 | 0.867 → 0.511 | 0 → 0 |
| IPv6 idle | 0.980 → 1.055 | 1.053 → 1.126 | 1.094 → 1.166 | 0 → 0 |
| IPv6 up | 0.338 → 0.317 | 0.416 → 0.440 | 0.578 → 1.115 | 0 → 0 |
| IPv6 down | 0.345 → 0.319 | 0.499 → 0.404 | 0.716 → 1.510 | 0 → 0 |

## Matched-load FakeTLS follow-ups

IPv4 download P4 at 650 Mbps (`off`, r02). All three valid pairs are shown; this particular follow-up did not measure p99.

| № | Batch | Goodput, Mbps | Server CPU, % | Client CPU, % | TUN drops | Retransmits |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | off | 649.839 | 134.9 | 137.1 | 0 | 0 |
| 1 | on | 649.838 | 73.3 | 88.5 | 0 | 0 |
| 2 | on | 650.117 | 75.4 | 91.9 | 0 | 0 |
| 2 | off | 649.977 | 138.4 | 135.7 | 0 | 0 |
| 3 | off | 649.560 | 132.7 | 133.6 | 0 | 0 |
| 3 | on | 649.840 | 74.3 | 87.9 | 0 | 0 |

IPv6 UDP 250 Mbps (`off`, r02), three pairs per direction. The initial p99 changes did not repeat in one direction.

| № | UDP | Goodput, Mbps | Loss, % | p99, ms | TUN drops | Probe loss |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | IPv6 upload | 249.95 → 250.00 | 0.0195 → 0.0013 | 0.608 → 1.491 | 0 → 0 | 0 → 0 |
| 1 | IPv6 download | 249.92 → 249.98 | 0.0298 → 0.0093 | 1.771 → 0.597 | 0 → 0 | 0 → 0 |
| 2 | IPv6 upload | 250.00 → 249.99 | 0.0000 → 0.0016 | 1.143 → 0.487 | 0 → 0 | 0 → 0 |
| 2 | IPv6 download | 249.97 → 250.00 | 0.0112 → 0.0000 | 0.821 → 0.880 | 0 → 0 | 0 → 0 |
| 3 | IPv6 upload | 250.00 → 249.95 | 0.0000 → 0.0163 | 0.971 → 0.595 | 0 → 0 | 0 → 0 |
| 3 | IPv6 download | 250.00 → 249.99 | 0.0000 → 0.0042 | 1.257 → 1.945 | 0 → 0 | 0 → 0 |

IPv6 upload P4 used 500 Mbps for `off` (r02) and 1500 Mbps for experimental `required/opportunistic` (r03). The loads differ by policy; compare only within each pair.

| Recordizer | № | Goodput, Mbps | p99, ms | Server CPU, % | Client CPU, % | TUN drops | Retransmits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| off | 1 | 500.23 → 500.21 | 21.564 → 7.397 | 119.5 → 94.5 | 101.9 → 70.6 | 0 → 0 | 0 → 0 |
| off | 2 | 500.24 → 500.10 | 10.305 → 7.107 | 124.0 → 94.7 | 101.9 → 70.1 | 0 → 0 | 0 → 0 |
| off | 3 | 500.45 → 500.03 | 35.052 → 6.771 | 118.9 → 94.6 | 101.8 → 70.6 | 0 → 0 | 0 → 0 |
| required/opportunistic | 1 | 1500.02 → 1500.09 | 4.498 → 3.927 | 115.8 → 112.2 | 94.4 → 83.0 | 318 → 0 | 240 → 0 |
| required/opportunistic | 2 | 1500.25 → 1500.22 | 4.413 → 4.063 | 111.3 → 109.3 | 92.0 → 82.3 | 0 → 0 | 0 → 0 |
| required/opportunistic | 3 | 1500.16 → 1499.83 | 3.821 → 4.108 | 113.1 → 104.4 | 92.9 → 80.2 | 0 → 0 | 0 → 0 |

## Padding, Frag and legacy Reality (Recordizer off, r02)

Two valid pairs per profile. Padding's first repeat had overlapping loads, was excluded from the aggregate and was replaced by a clean pair; the original windows were retained. No TCP cap unless marked `(650)`. At 650 Mbps both arms had zero TUN drops in all pairs. Retransmits for the two repeats: Padding `0 / 393 → 0 / 0`, Frag `0 / 0 → 0 / 0`, legacy Reality `149 / 0 → 0 / 0`.

| Profile | TCP P4 | Goodput, Mbps | Server CPU, % | Client CPU, % | TUN drops | Retransmits |
| --- | --- | --- | --- | --- | --- | --- |
| `tcp-padding` | IPv4 upload | 610.6 → 948.9 | 140.9 → 145.7 | 114.8 → 103.0 | 1962.5 → 1560.5 | 1404.5 → 363.0 |
| `tcp-padding` | IPv4 download | 701.1 → 1427.0 | 153.3 → 142.2 | 140.6 → 150.9 | 275.0 → 1738.0 | 37.5 → 1337.5 |
| `tcp-padding` | IPv6 upload | 616.0 → 901.7 | 145.3 → 143.1 | 119.8 → 100.6 | 3281.0 → 861.0 | 1196.0 → 330.5 |
| `tcp-padding` | IPv6 download | 702.2 → 1374.5 | 152.1 → 140.9 | 140.2 → 151.5 | 0.0 → 852.5 | 1977.5 → 941.5 |
| `tcp-padding` | IPv4 download (650) | 649.8 → 650.1 | 140.0 → 72.3 | 135.5 → 83.4 | 0.0 → 0.0 | 196.5 → 0.0 |
| `tcp-frag` | IPv4 upload | 626.2 → 966.9 | 141.9 → 146.7 | 116.6 → 104.5 | 2127.0 → 1153.0 | 1676.0 → 96.5 |
| `tcp-frag` | IPv4 download | 708.1 → 1422.0 | 153.7 → 139.4 | 140.7 → 151.2 | 0.0 → 1276.5 | 584.5 → 1276.5 |
| `tcp-frag` | IPv6 upload | 612.5 → 925.1 | 141.3 → 145.4 | 119.3 → 102.7 | 1544.5 → 487.0 | 1201.0 → 196.5 |
| `tcp-frag` | IPv6 download | 716.3 → 1259.5 | 149.0 → 140.6 | 137.6 → 151.7 | 973.0 → 3802.0 | 1515.0 → 1628.0 |
| `tcp-frag` | IPv4 download (650) | 650.0 → 650.1 | 139.6 → 72.5 | 136.0 → 84.9 | 0.0 → 0.0 | 0.0 → 0.0 |
| `tcp-reality` | IPv4 upload | 625.8 → 888.1 | 140.3 → 144.5 | 115.8 → 108.2 | 1415.5 → 420.0 | 860.0 → 179.5 |
| `tcp-reality` | IPv4 download | 739.6 → 1409.7 | 157.6 → 136.3 | 143.3 → 150.0 | 549.0 → 832.5 | 551.5 → 606.5 |
| `tcp-reality` | IPv6 upload | 606.1 → 868.5 | 139.6 → 144.4 | 114.5 → 103.6 | 2637.0 → 1217.5 | 2185.5 → 577.0 |
| `tcp-reality` | IPv6 download | 712.1 → 1330.4 | 156.3 → 136.9 | 142.5 → 150.3 | 467.5 → 2091.0 | 402.0 → 1382.0 |
| `tcp-reality` | IPv4 download (650) | 649.7 → 650.2 | 138.1 → 72.8 | 134.0 → 86.6 | 0.0 → 0.0 | 74.5 → 0.0 |

IPv6 UDP 250: medians for goodput and CPU; loss, p99 and RTT probe losses are shown for both repeats.

| Profile | UDP250 | Goodput, Mbps | Loss, % | p99, ms | Server CPU, % | Client CPU, % | TUN drops | Probe loss |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `tcp-padding` | IPv6 upload | 249.99 → 249.99 | 0.0000 / 0.0000 → 0.0000 / 0.0000 | 0.651 / 2.433 → 0.506 / 0.472 | 58.5 → 51.6 | 57.0 → 51.3 | 0 → 0 | 0 / 0 → 0 / 0 |
| `tcp-padding` | IPv6 download | 249.98 → 250.00 | 0.0000 / 0.0173 → 0.0000 / 0.0000 | 0.554 / 0.539 → 0.582 / 0.500 | 60.1 → 55.8 | 53.6 → 46.3 | 0 → 0 | 0 / 0 → 0 / 0 |
| `tcp-frag` | IPv6 upload | 249.95 → 249.95 | 0.0058 / 0.0000 → 0.0000 / 0.0000 | 0.970 / 0.859 → 0.502 / 1.730 | 58.7 → 50.6 | 57.6 → 51.7 | 0 → 0 | 0 / 0 → 0 / 0 |
| `tcp-frag` | IPv6 download | 250.00 → 249.98 | 0.0000 / 0.0000 → 0.0016 / 0.0150 | 0.887 / 1.617 → 0.570 / 0.508 | 60.4 → 55.5 | 53.7 → 46.6 | 0 → 0 | 0 / 0 → 0 / 0 |
| `tcp-reality` | IPv6 upload | 250.00 → 249.99 | 0.0000 / 0.0000 → 0.0000 / 0.0054 | 0.969 / 0.582 → 0.460 / 0.505 | 56.4 → 51.2 | 54.2 → 51.4 | 0 → 0 | 0 / 0 → 0 / 0 |
| `tcp-reality` | IPv6 download | 249.98 → 250.00 | 0.0000 / 0.0192 → 0.0000 / 0.0000 | 0.642 / 2.009 → 1.052 / 0.510 | 58.9 → 55.4 | 53.0 → 46.9 | 0 → 0 | 0 / 0 → 0 / 0 |

## Experiment over Recordizer required/opportunistic (r03)

Experimental counters confirmed groups containing multiple already-ready records at both ends. Two A/B pairs put peak baseline FakeTLS TCP P4 about 8–11% ahead, but drops and retransmits rose on both saturated upload directions. At matched 650/1500 Mbps the gains were smaller and the p99 advantage was not consistent. The r03 functional screen (48 blocks: 12 profiles × two policies × A/B) confirmed that this particular FakeTLS experiment did not activate on the eight other profiles. The final change does not enable this path over Recordizer.

| Profile | TCP P4 | Goodput, Mbps | Server CPU, % | Client CPU, % | TUN drops | Retransmits |
| --- | --- | --- | --- | --- | --- | --- |
| `tcp-faketls` | IPv4 upload | 1771.3 → 1965.3 | 135.3 → 133.4 | 121.7 → 118.5 | 1448.0 → 2055.0 | 988.5 → 1284.0 |
| `tcp-faketls` | IPv4 download | 2020.6 → 2194.7 | 123.8 → 118.5 | 133.3 → 129.1 | 2859.5 → 2676.0 | 1683.5 → 1744.5 |
| `tcp-faketls` | IPv6 upload | 1767.3 → 1940.2 | 137.5 → 134.1 | 123.1 → 118.9 | 1413.5 → 1927.5 | 1096.0 → 1253.5 |
| `tcp-faketls` | IPv6 download | 2009.6 → 2174.6 | 124.8 → 118.2 | 134.0 → 129.4 | 3036.0 → 2630.0 | 1964.0 → 1767.0 |
| `tcp-faketls` | IPv4 download (650) | 650.1 → 650.1 | 38.4 → 35.4 | 45.3 → 42.5 | 0.0 → 0.0 | 0.0 → 0.0 |

| Profile | UDP250 | Goodput, Mbps | Loss, % | p99, ms | Server CPU, % | Client CPU, % | TUN drops | Probe loss |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `tcp-faketls` | IPv6 upload | 249.94 → 249.95 | 0.0000 / 0.0000 → 0.0000 / 0.0032 | 0.478 / 0.521 → 0.695 / 0.578 | 45.6 → 45.5 | 49.3 → 49.7 | 0 → 0 | 0 / 0 → 0 / 0 |
| `tcp-faketls` | IPv6 download | 249.99 → 250.00 | 0.0099 / 0.0000 → 0.0000 / 0.0000 | 1.894 / 1.936 → 0.707 / 0.485 | 54.2 → 53.6 | 43.0 → 42.8 | 0 → 0 | 0 / 0 → 0 / 0 |

## Eight other profiles: separate r04 experiment

This is not the code enabled in 0.8.7. For the four TCP carriers, B grouped ready stream records. For the four UDP profiles, A passed one datagram per `sendmmsg` call and B used normal kernel batching of the array. Thus the UDP experiment mainly contrasts the normal path with an artificially narrowed one, not a new improvement over the existing default. With `off`, multi-datagram sends in B were seen on the server but not proven on the client in these windows. With `required`, they were observed on both ends. Multi-record TCP writes in B were observed on both ends.

One paired window per cell: uncapped TCP P4 IPv4 download and IPv6 upload, plus IPv6 UDP 250 Mbps in both directions. The missing UDP‑FakeTLS‑AWG windows were recovered with a separate short run; the first timeout is retained and its specific cause was not established. This screen was not a new UDP-ceiling search.

| Profile | Recordizer | TCP P4 | Goodput, Mbps | Server CPU, % | Client CPU, % | TUN drops | Retransmits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `tcp-plain-raw` | off | IPv4 download | 732.78 → 1443.20 | 151.3 → 139.2 | 138.2 → 152.9 | 400 → 1677 | 870 → 2449 |
| `tcp-plain-raw` | off | IPv6 upload | 620.38 → 917.99 | 145.5 → 145.6 | 120.1 → 103.0 | 3204 → 1052 | 829 → 206 |
| `tcp-plain-raw` | required | IPv4 download | 2048.48 → 2156.45 | 125.8 → 116.2 | 135.0 → 129.3 | 2023 → 3328 | 1396 → 1687 |
| `tcp-plain-raw` | required | IPv6 upload | 1763.99 → 1955.07 | 135.8 → 134.4 | 121.8 → 119.8 | 1174 → 1842 | 915 → 1656 |
| `tcp-obfs` | off | IPv4 download | 837.85 → 1236.01 | 127.7 → 124.4 | 129.7 → 148.7 | 2356 → 1506 | 5599 → 0 |
| `tcp-obfs` | off | IPv6 upload | 585.32 → 965.09 | 138.3 → 151.3 | 137.8 → 128.5 | 261 → 853 | 194 → 310 |
| `tcp-obfs` | required | IPv4 download | 1509.99 → 1598.56 | 104.9 → 100.3 | 135.5 → 134.3 | 1908 → 2528 | 1389 → 1644 |
| `tcp-obfs` | required | IPv6 upload | 1206.97 → 1358.89 | 144.4 → 148.8 | 109.1 → 108.6 | 1272 → 2649 | 842 → 2393 |
| `tcp-obfs-awg` | off | IPv4 download | 700.02 → 1234.96 | 130.4 → 122.6 | 136.9 → 146.6 | 0 → 0 | 0 → 87 |
| `tcp-obfs-awg` | off | IPv6 upload | 593.52 → 954.53 | 141.6 → 154.1 | 137.6 → 128.3 | 285 → 1234 | 215 → 430 |
| `tcp-obfs-awg` | required | IPv4 download | 1541.79 → 1612.53 | 106.7 → 100.5 | 138.0 → 134.6 | 2603 → 1798 | 1670 → 1328 |
| `tcp-obfs-awg` | required | IPv6 upload | 1391.86 → 1443.94 | 155.6 → 153.9 | 119.6 → 114.2 | 3730 → 4392 | 2753 → 1562 |
| `tcp-reality-tls` | off | IPv4 download | 1214.70 → 1207.44 | 130.9 → 126.4 | 122.6 → 123.3 | 1752 → 1798 | 1073 → 1175 |
| `tcp-reality-tls` | off | IPv6 upload | 1123.42 → 1144.60 | 123.3 → 125.2 | 134.4 → 134.5 | 931 → 784 | 465 → 546 |
| `tcp-reality-tls` | required | IPv4 download | 1677.37 → 1670.90 | 142.1 → 142.5 | 139.3 → 137.6 | 2053 → 2776 | 1625 → 1793 |
| `tcp-reality-tls` | required | IPv6 upload | 1648.81 → 1662.89 | 147.9 → 149.9 | 132.6 → 132.3 | 2661 → 2218 | 1917 → 1591 |
| `udp-faketls` | off | IPv4 download | 1101.45 → 1250.60 | 156.7 → 149.9 | 124.5 → 128.7 | 2187 → 1859 | 2022 → 1648 |
| `udp-faketls` | off | IPv6 upload | 708.19 → 700.19 | 143.6 → 139.6 | 110.9 → 110.4 | 0 → 0 | 2080 → 3070 |
| `udp-faketls` | required | IPv4 download | 1032.58 → 1170.73 | 147.7 → 143.9 | 122.0 → 124.8 | 1458 → 3002 | 1468 → 2447 |
| `udp-faketls` | required | IPv6 upload | 485.26 → 425.48 | 78.8 → 65.9 | 59.1 → 46.5 | 17 → 0 | 7944 → 3323 |
| `udp-padding` | off | IPv4 download | 1050.44 → 1293.51 | 150.0 → 151.3 | 121.5 → 131.5 | 2643 → 1669 | 2517 → 954 |
| `udp-padding` | off | IPv6 upload | 715.76 → 707.72 | 146.6 → 140.3 | 111.6 → 111.3 | 175 → 694 | 1399 → 1468 |
| `udp-padding` | required | IPv4 download | 962.51 → 1219.67 | 145.9 → 149.2 | 118.3 → 129.7 | 1192 → 1918 | 1192 → 1277 |
| `udp-padding` | required | IPv6 upload | 409.37 → 394.31 | 69.3 → 65.5 | 53.7 → 46.4 | 421 → 0 | 5897 → 7014 |
| `udp-quic` | off | IPv4 download | 1090.96 → 1240.82 | 154.0 → 148.1 | 122.5 → 128.0 | 2217 → 2170 | 2127 → 2079 |
| `udp-quic` | off | IPv6 upload | 706.34 → 707.65 | 144.0 → 137.9 | 111.5 → 111.5 | 216 → 0 | 639 → 1457 |
| `udp-quic` | required | IPv4 download | 930.53 → 1144.78 | 140.3 → 144.1 | 116.4 → 123.3 | 2465 → 3372 | 2465 → 3372 |
| `udp-quic` | required | IPv6 upload | 598.63 → 545.42 | 94.7 → 80.3 | 74.1 → 56.8 | 655 → 0 | 5866 → 7467 |
| `udp-faketls-awg` | off | IPv4 download | 1081.93 → 1231.30 | 153.9 → 148.9 | 123.9 → 126.4 | 1243 → 2563 | 812 → 1721 |
| `udp-faketls-awg` | off | IPv6 upload | 702.30 → 713.89 | 142.8 → 141.4 | 111.0 → 109.9 | 0 → 136 | 2316 → 2121 |
| `udp-faketls-awg` | required | IPv4 download | 923.53 → 1114.74 | 137.9 → 142.2 | 115.9 → 122.9 | 996 → 1198 | 986 → 454 |
| `udp-faketls-awg` | required | IPv6 upload | 498.93 → 349.18 | 78.0 → 62.6 | 57.6 → 43.9 | 125 → 0 | 3781 → 7780 |

| Profile | Recordizer | UDP250 | Goodput, Mbps | Server CPU, % | Client CPU, % | TUN drops | Loss, % | p99, ms | Probe loss |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `tcp-plain-raw` | off | IPv6 upload | 249.99 → 249.99 | 56.7 → 50.9 | 54.4 → 51.1 | 0 → 0 | 0.0006 → 0.0000 | 0.640 → 0.504 | 0 → 0 |
| `tcp-plain-raw` | off | IPv6 download | 249.98 → 249.99 | 58.9 → 56.1 | 53.3 → 46.5 | 0 → 0 | 0.0106 → 0.0035 | 1.467 → 0.561 | 0 → 0 |
| `tcp-plain-raw` | required | IPv6 upload | 249.98 → 249.98 | 45.2 → 45.3 | 49.9 → 49.8 | 0 → 0 | 0.0064 → 0.0061 | 0.491 → 2.149 | 0 → 0 |
| `tcp-plain-raw` | required | IPv6 download | 249.99 → 250.00 | 53.7 → 54.0 | 42.8 → 42.9 | 0 → 0 | 0.0038 → 0.0000 | 0.528 → 0.524 | 0 → 0 |
| `tcp-obfs` | off | IPv6 upload | 250.00 → 250.00 | 67.3 → 55.6 | 73.6 → 60.5 | 0 → 0 | 0.0000 → 0.0000 | 0.844 → 0.476 | 0 → 0 |
| `tcp-obfs` | off | IPv6 download | 249.99 → 249.99 | 71.2 → 61.9 | 61.8 → 54.6 | 0 → 0 | 0.0048 → 0.0038 | 0.710 → 0.548 | 0 → 0 |
| `tcp-obfs` | required | IPv6 upload | 250.00 → 249.97 | 53.3 → 53.2 | 55.1 → 55.8 | 0 → 0 | 0.0000 → 0.0115 | 0.541 → 0.487 | 0 → 0 |
| `tcp-obfs` | required | IPv6 download | 249.98 → 250.00 | 55.8 → 55.8 | 50.0 → 49.9 | 0 → 0 | 0.0090 → 0.0000 | 0.527 → 0.476 | 0 → 0 |
| `tcp-obfs-awg` | off | IPv6 upload | 249.99 → 249.90 | 66.9 → 55.4 | 72.0 → 58.8 | 0 → 0 | 0.0000 → 0.0000 | 0.730 → 0.489 | 0 → 0 |
| `tcp-obfs-awg` | off | IPv6 download | 250.00 → 249.99 | 69.1 → 59.7 | 61.0 → 53.7 | 0 → 0 | 0.0000 → 0.0022 | 0.526 → 0.521 | 0 → 0 |
| `tcp-obfs-awg` | required | IPv6 upload | 250.00 → 249.94 | 52.6 → 52.9 | 54.3 → 55.5 | 0 → 0 | 0.0000 → 0.0237 | 0.504 → 1.755 | 0 → 0 |
| `tcp-obfs-awg` | required | IPv6 download | 249.96 → 249.99 | 55.6 → 55.3 | 50.1 → 50.5 | 0 → 0 | 0.0147 → 0.0045 | 0.524 → 0.581 | 0 → 0 |
| `tcp-reality-tls` | off | IPv6 upload | 249.85 → 249.85 | 30.0 → 30.1 | 51.5 → 52.0 | 0 → 0 | 0.0000 → 0.0000 | 9.354 → 9.877 | 0 → 0 |
| `tcp-reality-tls` | off | IPv6 download | 250.00 → 250.01 | 60.2 → 60.4 | 27.9 → 28.2 | 0 → 0 | 0.0000 → 0.0019 | 9.856 → 9.237 | 0 → 0 |
| `tcp-reality-tls` | required | IPv6 upload | 249.99 → 250.00 | 63.2 → 62.4 | 77.8 → 77.4 | 0 → 0 | 0.0000 → 0.0000 | 0.900 → 0.659 | 0 → 0 |
| `tcp-reality-tls` | required | IPv6 download | 249.98 → 249.98 | 85.3 → 85.7 | 61.2 → 62.1 | 0 → 0 | 0.0080 → 0.0077 | 0.623 → 2.367 | 0 → 0 |
| `udp-faketls` | off | IPv6 upload | 250.00 → 250.00 | 51.9 → 52.2 | 48.4 → 48.6 | 0 → 0 | 0.0000 → 0.0000 | 0.521 → 0.491 | 0 → 0 |
| `udp-faketls` | off | IPv6 download | 249.91 → 250.00 | 70.9 → 64.6 | 48.4 → 46.9 | 0 → 0 | 0.0346 → 0.0003 | 1.503 → 0.571 | 0 → 0 |
| `udp-faketls` | required | IPv6 upload | 249.99 → 249.99 | 51.5 → 50.6 | 46.8 → 44.2 | 0 → 0 | 0.0000 → 0.0000 | 0.526 → 0.593 | 0 → 0 |
| `udp-faketls` | required | IPv6 download | 250.00 → 249.97 | 76.1 → 72.1 | 51.8 → 50.8 | 0 → 0 | 0.0000 → 0.0141 | 1.185 → 0.654 | 0 → 0 |
| `udp-padding` | off | IPv6 upload | 249.91 → 249.99 | 52.3 → 51.5 | 47.9 → 48.0 | 0 → 0 | 0.0000 → 0.0000 | 0.597 → 0.735 | 0 → 0 |
| `udp-padding` | off | IPv6 download | 250.00 → 250.00 | 69.8 → 64.7 | 48.4 → 48.1 | 0 → 0 | 0.0000 → 0.0006 | 0.515 → 1.313 | 0 → 0 |
| `udp-padding` | required | IPv6 upload | 249.95 → 250.00 | 51.4 → 51.3 | 47.5 → 44.9 | 0 → 0 | 0.0179 → 0.0000 | 1.383 → 0.539 | 0 → 0 |
| `udp-padding` | required | IPv6 download | 250.00 → 249.91 | 75.8 → 72.8 | 52.1 → 51.6 | 0 → 0 | 0.0000 → 0.0336 | 0.797 → 0.605 | 0 → 0 |
| `udp-quic` | off | IPv6 upload | 250.00 → 249.99 | 51.5 → 51.3 | 48.2 → 48.9 | 0 → 0 | 0.0000 → 0.0000 | 0.622 → 0.656 | 0 → 0 |
| `udp-quic` | off | IPv6 download | 250.00 → 249.97 | 69.1 → 64.7 | 48.4 → 47.7 | 0 → 0 | 0.0000 → 0.0138 | 0.591 → 0.472 | 0 → 0 |
| `udp-quic` | required | IPv6 upload | 249.99 → 249.99 | 50.1 → 51.1 | 47.0 → 44.7 | 0 → 0 | 0.0003 → 0.0000 | 0.644 → 0.726 | 0 → 0 |
| `udp-quic` | required | IPv6 download | 250.00 → 249.98 | 76.6 → 73.7 | 52.3 → 51.0 | 0 → 0 | 0.0000 → 0.0083 | 0.786 → 0.503 | 0 → 0 |
| `udp-faketls-awg` | off | IPv6 upload | 249.99 → 249.99 | 52.5 → 52.6 | 48.1 → 47.4 | 0 → 0 | 0.0000 → 0.0000 | 0.812 → 0.862 | 0 → 0 |
| `udp-faketls-awg` | off | IPv6 download | 250.00 → 250.00 | 69.4 → 65.7 | 48.4 → 47.8 | 0 → 0 | 0.0000 → 0.0000 | 0.476 → 0.515 | 0 → 0 |
| `udp-faketls-awg` | required | IPv6 upload | 249.99 → 249.98 | 51.3 → 50.9 | 46.7 → 44.7 | 0 → 0 | 0.0000 → 0.0035 | 1.751 → 1.630 | 0 → 0 |
| `udp-faketls-awg` | required | IPv6 download | 249.97 → 249.97 | 75.6 → 71.7 | 52.0 → 51.1 | 0 → 0 | 0.0115 → 0.0115 | 0.506 → 0.510 | 0 → 0 |

Three matched-load repeats at 250 Mbps in `required/opportunistic` after the initial excursions. p99 below is in ms, from the final lab checkpoint (18 windows).

| Profile and direction | Repeat 1 | Repeat 2 | Repeat 3 | Observation |
| --- | ---: | ---: | ---: | --- |
| `tcp-plain-raw`, IPv6 upload | 0.470 → 0.980 | 0.476 → 1.306 | 0.500 → 2.479 | Higher in all three pairs |
| `tcp-obfs-awg`, IPv6 upload | 2.098 → 0.541 | 0.542 → 0.745 | 0.638 → 0.514 | No consistent increase |
| `tcp-reality-tls`, IPv6 download | 0.638 → 1.712 | 1.936 → 0.704 | 0.756 → 0.702 | No consistent increase |

**Why not a universal default?** The gains were not universal: genuine Reality‑TLS/H2 had no convincing speedup (the four TCP cells ranged from about −0.6% to +1.9%). With `required`, IPv6 TCP upload over UDP‑FakeTLS, UDP‑Padding, QUIC and UDP‑FakeTLS‑AWG fell by about 12%, 4%, 9% and 30%, respectively, despite higher IPv4 download. Plain's TCP gains came with a repeatable matched-load p99 increase. The OBFS/AWG throughput results are promising, but one screen window per cell cannot qualify drops or tail latency. These optimizations are not ruled out: further default changes need a separate, repeated carrier-specific A/B at matched goodput and at saturation. For UDP, the comparator should be the **normal shipping path**, not only forced single-datagram sends.

## Final scope: 12 profiles, 19 scenarios (0.8.7)

38 short windows: uncapped IPv4 TCP P4 download and IPv6 UDP upload at 250 Mbps. TCP cells show Mbps / TUN drops / retransmits; UDP cells show goodput / loss % / TUN drops. CPU and p99 were not measured in this screen. The `required` and `prefer` controls confirmed `PACKET_MUX_V1 active`, and `off` confirmed legacy. This is a functional gate, not another full throughput A/B.

| Profile | Recordizer | Switch | Batch: server/client | TCP Mbps/drops/retr | UDP Mbps/loss %/drops |
| --- | --- | --- | --- | --- | --- |
| `tcp-faketls` | off | default | yes / yes | 1429.2 / 0 / 403 | 249.99 / 0.0000 / 0 |
| `tcp-faketls` | off | disabled on server | no / no | 757.6 / 0 / 874 | 249.99 / 0.0000 / 0 |
| `tcp-padding` | off | default | yes / yes | 1392.6 / 48 / 365 | 249.80 / 0.0000 / 0 |
| `tcp-padding` | off | disabled on server | no / no | 736.6 / 0 / 0 | 249.99 / 0.0000 / 0 |
| `tcp-frag` | off | default | yes / yes | 1366.1 / 2885 / 3112 | 249.99 / 0.0000 / 0 |
| `tcp-frag` | off | disabled on server | no / no | 767.5 / 14 / 762 | 249.99 / 0.0000 / 0 |
| `tcp-reality` | off | default | yes / yes | 1458.3 / 683 / 350 | 249.99 / 0.0000 / 0 |
| `tcp-reality` | off | disabled on server | no / no | 734.0 / 590 / 631 | 249.96 / 0.0134 / 0 |
| `tcp-faketls` | off | disabled on client | yes / no | 1431.1 / 1368 / 1016 | 249.99 / 0.0000 / 0 |
| `tcp-faketls` | required | default | no / no | 2027.5 / 1257 / 563 | 249.74 / 0.0000 / 0 |
| `tcp-faketls` | prefer | default | no / no | 1996.5 / 2071 / 607 | 249.99 / 0.0000 / 0 |
| `tcp-plain-raw` | off | default | no / no | 952.0 / 0 / 22 | 249.99 / 0.0000 / 0 |
| `tcp-obfs` | off | default | no / no | 713.3 / 507 / 1246 | 250.00 / 0.0000 / 0 |
| `tcp-reality-tls` | off | default | no / no | 1291.1 / 766 / 355 | 249.55 / 0.0000 / 0 |
| `udp-faketls` | off | default | no / no | 1244.4 / 972 / 908 | 249.99 / 0.0000 / 0 |
| `udp-padding` | off | default | no / no | 1282.4 / 1172 / 1048 | 249.99 / 0.0000 / 0 |
| `udp-quic` | off | default | no / no | 1266.4 / 1832 / 1743 | 249.96 / 0.0106 / 0 |
| `tcp-obfs-awg` | off | default | no / no | 722.5 / 0 / 0 | 249.99 / 0.0000 / 0 |
| `udp-faketls-awg` | off | default | no / no | 1221.0 / 1073 / 603 | 249.99 / 0.0000 / 0 |

### Separate OBFS setting

Follow-up validation did not expand the FakeTLS default. In the current code,
Linux TCP OBFS and OBFS-AWG with WebSocket fronting and explicit `off` require
the server environment opt-in `QELI_OBFS_SOCKET_BATCH=1`. `QELI_LEGACY_SOCKET_BATCH=0` takes
precedence. The tables above describe the named historical binaries; renaming
the switch does not change their settings or results. See the
[current instructions](../../reference/RECORDIZER.md#opt-in-tcp-obfs-and-obfs-awg-socket-batching).

## Ready Recordizer socket batching A/B (0.8.7)

Separate run on 13 December 2026, **20:29–20:43 Moscow time**. Lab amd64 candidate 0.8.7, SHA-256 `cbbe1a24c67b7ab32a0dc4fb42565712d1c59c213460c77616d82964f2d470d1`: `5a83f5d6` plus the candidate patches. The binary also contained a separate OBFS legacy opt-in, but it was off for this series; the logs confirmed that legacy grouping was inactive. This is not a benchmark of a published artifact.

**Decision: [`QELI_RECORDIZER_SOCKET_BATCH`](../../reference/RECORDIZER.md#socket-batching-of-ready-recordizer-records-opportunistic) remains off by default.** The server opt-in was exercised with TCP FakeTLS, OBFS and OBFS-AWG after successful `opportunistic` negotiation. `timed` and `off` did not activate mux grouping even with the opt-in set; the `prefer` control activated it only after negotiating `opportunistic`. Every measured B block showed actual multi-record writes at both ends.

VM300/301: 2 vCPUs and 2 GiB each, Linux `6.12.111+deb13-amd64`, iperf 3.18, TUN TX queue `1000`. Same SHA and `required/opportunistic`, TCP P4: IPv4 download and IPv6 upload at 1200/1000 Mbps respectively, then uncapped. Two repeats with reversed A/B order, 12 s after 2 s of warm-up. 48 measurement windows plus three functional controls. All 12 matched-load pairs passed: observed sender and receiver rates within ±5% of target, and A/B goodput difference ≤2%.

`A → B` means mux socket batching **off → on**, not a change of Recordizer policy. Goodput, CPU and p99 are medians of both windows; drops, retransmits and missed RTT probes are sums over both. CPU is a percentage of one vCPU. p99 is measured with 400 short UDP probes per window, not TCP socket RTT. TUN drops are summed across both VMs.

### Matched goodput

| Profile | Direction | Offered, Mbps | Goodput, Mbps | Server CPU, % | Client CPU, % | p99, ms | TUN drops | Retransmits | Probe losses |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `tcp-faketls` | IPv4 download | 1200 | 1200.10 → 1199.92 | 67.3 → 60.2 | 81.2 → 74.1 | 3.716 → 3.905 | 0 → 0 | 0 → 0 | 0 → 0 |
| `tcp-faketls` | IPv6 upload | 1000 | 999.78 → 1000.01 | 82.3 → 75.2 | 65.6 → 57.3 | 3.703 → 3.386 | 0 → 0 | 0 → 0 | 0 → 0 |
| `tcp-obfs` | IPv4 download | 1200 | 1200.23 → 1200.14 | 78.4 → 72.2 | 114.0 → 108.8 | 6.630 → 5.702 | 0 → 0 | 0 → 0 | 0 → 0 |
| `tcp-obfs` | IPv6 upload | 1000 | 999.93 → 999.71 | 112.3 → 107.8 | 86.3 → 77.6 | 5.584 → 5.317 | 0 → 0 | 0 → 0 | 0 → 0 |
| `tcp-obfs-awg` | IPv4 download | 1200 | 1200.27 → 1199.96 | 77.0 → 72.5 | 111.0 → 110.3 | 14.963 → 6.256 | 437 → 0 | 222 → 0 | 1 → 0 |
| `tcp-obfs-awg` | IPv6 upload | 1000 | 1000.11 → 1000.02 | 112.7 → 110.2 | 86.0 → 78.3 | 5.815 → 4.971 | 0 → 0 | 0 → 0 | 0 → 0 |

All batching-on windows had zero TUN drops, TCP retransmits or missed RTT probes. The only A loss episode was the first OBFS-AWG download: 437 TUN drops, 222 retransmits and one missed probe. Its p99 was 23.218 ms versus 6.708 ms in the second repeat, explaining the high A median; this does not establish a repeatable 8.7 ms OBFS-AWG gain. FakeTLS download p99 rose slightly in both pairs, even as CPU fell.

### Saturation

| Profile | Direction | Goodput, Mbps | Δ | Server CPU, % | Client CPU, % | p99, ms | TUN drops | Retransmits | Probe losses |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `tcp-faketls` | IPv4 download | 2029.4 → 2181.0 | +7.5% | 124.4 → 118.6 | 134.8 → 131.4 | 9.173 → 8.373 | 5631 → 6763 | 3896 → 4087 | 2 → 1 |
| `tcp-faketls` | IPv6 upload | 1756.3 → 1930.1 | +9.9% | 136.2 → 133.5 | 123.0 → 119.6 | 10.405 → 8.699 | 3270 → 3423 | 2105 → 2435 | 0 → 0 |
| `tcp-obfs` | IPv4 download | 1509.3 → 1607.9 | +6.5% | 105.9 → 102.2 | 135.9 → 136.0 | 12.358 → 11.808 | 3750 → 3443 | 2480 → 2338 | 4 → 1 |
| `tcp-obfs` | IPv6 upload | 1313.9 → 1373.8 | +4.6% | 152.1 → 152.2 | 116.2 → 112.9 | 13.436 → 11.977 | 4830 → 4978 | 2946 → 2608 | 0 → 0 |
| `tcp-obfs-awg` | IPv4 download | 1518.2 → 1573.9 | +3.7% | 104.7 → 100.3 | 134.5 → 133.7 | 11.810 → 12.253 | 3297 → 3755 | 1836 → 2610 | 0 → 2 |
| `tcp-obfs-awg` | IPv6 upload | 1384.9 → 1424.0 | +2.8% | 154.9 → 154.5 | 119.4 → 114.7 | 12.859 → 12.961 | 4958 → 5285 | 3065 → 3065 | 0 → 0 |

At saturation, median FakeTLS goodput improved about 7.5% download and 9.9% upload, OBFS by 6.5% and 4.6%, and OBFS-AWG by 3.7% and 2.8%. OBFS-AWG was less consistent: its first upload repeat lost goodput and had more drops. The higher FakeTLS peaks came with more TUN drops; do not treat different rates as a matched-load regression. This A/B does not justify a universal default for latency-sensitive or variable links.

### Repeat-level p99 and peak goodput

| Profile | Direction | Repeat | Matched-load p99, ms | Saturated goodput, Mbps | Saturated p99, ms |
| --- | --- | --- | --- | --- | --- |
| `tcp-faketls` | IPv4 download | 1 | 3.473 → 3.675 | 2022.5 → 2177.5 | 8.909 → 8.754 |
| `tcp-faketls` | IPv4 download | 2 | 3.960 → 4.134 | 2036.2 → 2184.5 | 9.438 → 7.992 |
| `tcp-faketls` | IPv6 upload | 1 | 3.660 → 3.300 | 1754.0 → 1938.9 | 10.908 → 8.764 |
| `tcp-faketls` | IPv6 upload | 2 | 3.747 → 3.472 | 1758.7 → 1921.3 | 9.901 → 8.635 |
| `tcp-obfs` | IPv4 download | 1 | 6.763 → 5.673 | 1498.4 → 1619.9 | 12.481 → 11.182 |
| `tcp-obfs` | IPv4 download | 2 | 6.496 → 5.731 | 1520.3 → 1595.9 | 12.234 → 12.433 |
| `tcp-obfs` | IPv6 upload | 1 | 5.574 → 4.813 | 1295.5 → 1323.4 | 14.167 → 11.659 |
| `tcp-obfs` | IPv6 upload | 2 | 5.595 → 5.822 | 1332.4 → 1424.3 | 12.704 → 12.295 |
| `tcp-obfs-awg` | IPv4 download | 1 | 23.218 → 6.408 | 1548.7 → 1644.7 | 11.322 → 12.205 |
| `tcp-obfs-awg` | IPv4 download | 2 | 6.708 → 6.104 | 1487.7 → 1503.1 | 12.297 → 12.302 |
| `tcp-obfs-awg` | IPv6 upload | 1 | 6.170 → 5.086 | 1431.3 → 1425.0 | 11.549 → 13.663 |
| `tcp-obfs-awg` | IPv6 upload | 2 | 5.461 → 4.857 | 1338.5 → 1422.9 | 14.170 → 12.259 |

The full summary is `recordizer-socket-ab-087.json`. Original windows and the checkpoint remain separate in the lab (`lab-qeli-recordizer-socket-087-20261213-r01-*`, `results.json` on VM301). The candidate SHA was checked after every block; both VMs matched their previous state on 12 restoration checks per end. ARM64, WAN behavior and other carriers were not qualified by this run.

## Sources and limitations

These tables use lab summaries `results.json`, `ipv4-p4-matched-650-r02.json`, `ipv4-p4-matched-650-r03.json`, `ipv6-rtt-ab-250.json`, `faketls-uplink-matched-r01.json`, `profiles-off-ab.json`, `profiles-off-resumed-ab.json`, `profiles-off-padding-recheck.json`, `faketls-required-opportunistic-ab.json`, `all-profile-batch-smoke-r01.json`, `carrier-batch-ab-r04.json`, `carrier-awg-resume-r04.json`, `faketls-tail-group-r01.json`, `faketls-default-087-lab.json`, `frag-ipv4-p4-matched-650-087.json` and the final r04 `results.json` checkpoint. Full raw data and initial failed runs remain separate in the lab; private configurations, management addresses and dumps are not published in the repository.

The final candidate SHA was checked after all 19 functional blocks and six targeted windows. VM300/301 matched the pre-run state on 12 restoration checks per end. WAN behavior, non-Linux platforms and separate ARM64 qualification are outside this report. Distinguish single-window peaks from confirmed UDP steps and matched-load comparisons. [Mechanism and configuration](../../reference/RECORDIZER.md).
