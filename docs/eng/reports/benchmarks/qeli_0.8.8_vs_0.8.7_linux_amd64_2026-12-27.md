# Qeli 0.8.8 vs 0.8.7 — Linux amd64 comparison

[Русский](../../../ru/reports/benchmarks/qeli_0.8.8_vs_0.8.7_linux_amd64_2026-12-27.md) · [0.8.7 `68e200b1`](qeli_0.8.7_linux_amd64_throughput_68e200b1_2026-12-18.md) · [0.8.8 `1a2d1782`](qeli_0.8.8_linux_amd64_throughput_1a2d1782_2026-12-27.md)

TCP throughput increased in 84 of 96 measurements. Across the four UDP transports, all 32 TCP measurements and all 16 UDP ceilings improved. For TCP carried over UDP, the median change across matched cells was +84.6% for P1 and +79.9% for P4. Across the eight TCP transports it was +2.8% and +5.2%, respectively.

These were sequential runs on one testbed, not a paired A/B. Both used Linux amd64, 2 vCPUs and 2 GiB per VM, Recordizer `required/opportunistic`, 12 profiles tested individually and outer IPv4. The 0.8.8 configuration omitted `full_probability` and USO was off; the 0.8.7 archive does not record USO status. There was one window per TCP cell. This comparison does not isolate individual core changes or measure mixed traffic.

## TCP

Change in goodput from 0.8.7 to 0.8.8, P1 / P4. Arrows mark upload / download. Median change over 48 matched cells per stream count: +15.2% for P1 and +13.1% for P4.

| Profile | IPv4 ↑ | IPv4 ↓ | IPv6 ↑ | IPv6 ↓ |
|---|---|---|---:|---:|
| tcp-plain-raw | +0.9% / +2.4% | +3.4% / +5.8% | +0.5% / +4.0% | +0.5% / +6.2% |
| tcp-faketls | +0.9% / +5.9% | +2.8% / +5.7% | +2.4% / +1.9% | -0.1% / +6.5% |
| tcp-padding | +2.8% / +2.8% | +2.1% / +5.0% | +4.9% / +3.9% | +2.8% / +1.6% |
| tcp-frag | +6.2% / +6.9% | +6.2% / +6.6% | +4.8% / +3.6% | +5.1% / +5.4% |
| tcp-obfs | +30.0% / +26.3% | +24.2% / +22.5% | +34.3% / +25.4% | +26.3% / +24.8% |
| tcp-reality | +1.8% / +3.9% | -0.6% / -0.1% | +2.5% / -5.2% | +0.8% / -4.1% |
| tcp-reality-tls | -13.3% / +1.8% | -4.0% / -5.6% | -3.7% / -3.3% | -7.2% / -6.5% |
| udp-faketls | +73.6% / +65.2% | +63.3% / +84.0% | +67.9% / +76.3% | +66.0% / +84.0% |
| udp-padding | +101.3% / +71.4% | +86.3% / +94.6% | +92.5% / +90.0% | +79.2% / +82.3% |
| udp-quic | +96.7% / +86.7% | +77.9% / +81.9% | +101.5% / +77.9% | +75.4% / +73.8% |
| tcp-obfs-awg | +25.8% / +22.1% | +24.8% / +23.7% | +35.2% / +20.1% | +25.9% / +19.4% |
| udp-faketls-awg | +93.0% / +63.4% | +89.6% / +82.2% | +82.9% / +74.4% | +89.7% / +73.3% |

Throughput fell in 7 of 8 `tcp-reality-tls` measurements, most notably on IPv4 upload P1: 1621.5 → 1406.5 Mbit/s (−13.3%). This warrants a repeat test, but does not establish a persistent regression.

| Events per Gbit delivered | 0.8.7 | 0.8.8 |
|---|---|---|
| P1 RTX | 4.33 | 2.20 |
| P1 TUN drops | 26.23 | 14.93 |
| P4 RTX | 73.96 | 68.38 |
| P4 TUN drops | 129.95 | 125.20 |

Counts are divided by delivered volume across all 48 windows for each stream count. These are not packet loss percentages. For UDP transports alone, both normalized P4 counts rose by about 8% despite falling across the full matrix.

## UDP: confirmed ceilings

Offered load, 0.8.7 → 0.8.8, Mbit/s. Both runs had ≤1% loss, sender rate ≥95% of target and no observed iperf3 receiver socket drops.

| Profile | IPv4 ↑ | IPv4 ↓ | IPv6 ↑ | IPv6 ↓ |
|---|---|---|---:|---:|
| tcp-plain-raw | 1500 → 1500 | 1875 → 2000 | 1500 → 1500 | 1750 → 2000 |
| tcp-faketls | 1500 → 1500 | 1750 → 1750 | 1500 → 1500 | 1750 → 1625 |
| tcp-padding | 1500 → 1500 | 1750 → 1875 | 1500 → 1500 | 1750 → 1875 |
| tcp-frag | 1500 → 1500 | 1875 → 1875 | 1500 → 1500 | 1750 → 1875 |
| tcp-obfs | 1000 → 1125 | 1500 → 1875 | 1000 → 1125 | 1375 → 1750 |
| tcp-reality | 1500 → 1500 | 1875 → 2000 | 1500 → 1500 | 1750 → 2000 |
| tcp-reality-tls | 875 → 875 | 1250 → 1625 | 875 → 875 | 1125 → 1625 |
| udp-faketls | 1125 → 1875 | 1000 → 1875 | 1125 → 1875 | 1000 → 1875 |
| udp-padding | 1125 → 1750 | 1000 → 1500 | 1000 → 1750 | 1000 → 1500 |
| udp-quic | 1125 → 1750 | 1125 → 1875 | 1125 → 1875 | 1000 → 1875 |
| tcp-obfs-awg | 1000 → 1125 | 1500 → 1875 | 875 → 1125 | 1500 → 1875 |
| udp-faketls-awg | 1000 → 1750 | 1000 → 2000 | 1125 → 1875 | 1000 → 1875 |

The ceiling increased in 33 of 48 combinations, stayed unchanged in 14 and fell in one: `tcp-faketls`, IPv6 download. For `udp-faketls-awg` IPv4 download, mean goodput over the two confirmation windows rose from 999.5 to 1985.4 Mbit/s.

Across the 14 equal load steps, aggregate datagram loss fell from 0.315% to 0.250% (total lost divided by total sent), and TUN drops per Gbit fell from 409.7 to 301.9. All 14 used TCP tunnels. The confirmed loads differed for every UDP transport, so these windows cannot establish a change in loss at equal rates for those transports.

At the end of the 0.8.8 run, direct upload without a tunnel exceeded 1% loss at 2500 Mbit/s. This testbed limitation matters when interpreting stability near the ceiling.
