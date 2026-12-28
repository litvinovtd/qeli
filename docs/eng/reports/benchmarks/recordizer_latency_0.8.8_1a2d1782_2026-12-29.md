# Qeli 0.8.8: ping, UDP RTT and CPU with Recordizer off and opportunistic

29 December 2026 · Linux amd64 · IPv4 · UDP-QUIC and UDP-FakeTLS.

**At idle, opportunistic changed median ICMP ping by +0.020 ms on QUIC and −0.005 ms on FakeTLS.** At 500 Mbit/s upload, FakeTLS UDP p99 fell from 10.971 to 1.957 ms. The reduction appeared in all three windows: 11.507 / 10.293 / 8.663 ms with off versus 3.628 / 1.224 / 1.416 ms with opportunistic.

On QUIC download, UDP p95 rose from 0.531 to 0.636 ms while p99 barely changed. On upload both p95 and p99 fell. These are short LAN measurements. Modes ran in consecutive blocks, so changes in VM load may have affected the results.

**Qeli CPU:** in a separate series with alternating mode order, opportunistic reduced median CPU use on both ends for both profiles at 500 Mbit/s upload. Download showed no comparable saving. These CPU results belong to the follow-up, not to the original 45 windows.

## Method

VM301 was the client, VM300 the server. Each had 2 vCPUs and 2 GiB RAM, Linux 6.12.111, TUN MTU 1400 and TX queue 1000. Binary SHA-256 on both VMs:

`1a2d1782adf96ef05eb3c0a3b4f42f218a795c5f7275082f79ff3452d724b362`

We compared the direct test network with two UDP profiles. Server policy was off or required with batch.mode = opportunistic. Client logs confirmed legacy packet-per-record or PACKET_MUX_V1 with opportunistic batching. No full_probability override was present.

Each row covers three windows. ICMP: 56-byte payload, 200 probes every 20 ms at idle or 150 every 40 ms under load. IRTT 0.9.0: 96-byte UDP probes every 20 ms for 6 s, 300 per window. ICMP and IRTT ran sequentially at idle and concurrently after the first second of the iperf3 stream (UDP 500 Mbit/s, 1200 bytes, 9 s). Upload is client to server; download is the reverse.

RTT is round-trip time. For each metric we pooled successful replies from the three windows and used rank ⌈p × N⌉ in sorted order. Losses are reported separately. The [October report](recordizer_latency_2026-10-29.md) used the median of window percentiles and a bidirectional 100 + 100 Mbit/s load, so its values are not directly comparable.

## Latency and probe loss

Each triplet is p50 / p95 / p99 in ms. Loss is the number of unanswered ICMP / UDP probes out of 600 / 900 at idle or 450 / 900 under load.

| Path | Load | Mode | ICMP | UDP RTT | Lost |
| --- | --- | --- | --- | --- | --- |
| Direct | Idle | — | 0.298 / 0.347 / 0.372 | 0.371 / 0.479 / 0.793 | 0 / 0 |
| Direct | Upload | — | 0.086 / 0.160 / 0.248 | 0.148 / 0.237 / 0.360 | 0 / 0 |
| Direct | Download | — | 0.093 / 0.182 / 0.228 | 0.160 / 0.254 / 0.769 | 0 / 0 |
| UDP-QUIC | Idle | off | 0.789 / 0.896 / 0.980 | 0.744 / 0.907 / 2.062 | 0 / 0 |
| UDP-QUIC | Idle | opportunistic | 0.809 / 0.922 / 1.010 | 0.779 / 0.899 / 0.936 | 0 / 0 |
| UDP-QUIC | Upload | off | 0.316 / 1.310 / 4.190 | 0.405 / 1.595 / 4.217 | 0 / 0 |
| UDP-QUIC | Upload | opportunistic | 0.304 / 0.647 / 2.120 | 0.391 / 0.859 / 1.882 | 0 / 0 |
| UDP-QUIC | Download | off | 0.246 / 0.382 / 0.818 | 0.343 / 0.531 / 1.253 | 0 / 0 |
| UDP-QUIC | Download | opportunistic | 0.263 / 0.468 / 1.110 | 0.367 / 0.636 / 1.204 | 0 / 0 |
| UDP-FakeTLS | Idle | off | 0.804 / 0.897 / 1.000 | 0.772 / 0.919 / 0.970 | 0 / 0 |
| UDP-FakeTLS | Idle | opportunistic | 0.799 / 0.937 / 1.210 | 0.768 / 0.899 / 0.976 | 0 / 0 |
| UDP-FakeTLS | Upload | off | 0.478 / 5.940 / 10.600 | 0.692 / 6.210 / 10.971 | 1 / 1 |
| UDP-FakeTLS | Upload | opportunistic | 0.316 / 0.702 / 1.830 | 0.415 / 0.881 / 1.957 | 0 / 0 |
| UDP-FakeTLS | Download | off | 0.340 / 3.130 / 10.600 | 0.460 / 2.681 / 11.832 | 2 / 4 |
| UDP-FakeTLS | Download | opportunistic | 0.292 / 1.100 / 4.290 | 0.404 / 1.148 / 3.714 | 0 / 1 |

![ICMP ping: p50, p95 and p99](../../../data/benchmarks/recordizer_latency_0.8.8_1a2d1782_2026-12-29_icmp.svg)

![UDP RTT: p50, p95 and p99](../../../data/benchmarks/recordizer_latency_0.8.8_1a2d1782_2026-12-29_udp.svg)

## Background stream and iperf3 CPU

Medians of three windows. CPU is the percentage of one vCPU used by the iperf3 processes on client and server, not by Qeli. Loss refers to background datagrams. No iperf3 process ran at idle.

| Path | Load | Mode | Goodput, Mbit/s | Loss, % | CPU client / server, % |
| --- | --- | --- | --- | --- | --- |
| Direct | Upload | — | 499.9 | 0.020 | 25.6 / 11.7 |
| Direct | Download | — | 499.9 | 0.020 | 12.2 / 27.4 |
| UDP-QUIC | Upload | off | 499.6 | 0.066 | 21.4 / 16.1 |
| UDP-QUIC | Upload | opportunistic | 498.9 | 0.205 | 23.1 / 12.5 |
| UDP-QUIC | Download | off | 499.8 | 0.046 | 12.6 / 26.0 |
| UDP-QUIC | Download | opportunistic | 499.5 | 0.108 | 12.7 / 26.2 |
| UDP-FakeTLS | Upload | off | 495.7 | 0.853 | 23.6 / 17.4 |
| UDP-FakeTLS | Upload | opportunistic | 499.4 | 0.115 | 22.4 / 12.7 |
| UDP-FakeTLS | Download | off | 497.4 | 0.527 | 14.2 / 26.7 |
| UDP-FakeTLS | Download | opportunistic | 497.5 | 0.513 | 13.9 / 26.6 |

![iperf3 process CPU](../../../data/benchmarks/recordizer_latency_0.8.8_1a2d1782_2026-12-29_cpu.svg)

## Qeli CPU: follow-up with alternating modes

The first follow-up stopped after one FakeTLS opportunistic run when VM300 became unreachable on retry. After the reboot and lab cleanup, we repeated the full matrix from scratch. The incomplete series is preserved separately and excluded from the comparison.

Three repetitions per combination, reversing off and opportunistic order between repetitions. ICMP and IRTT ran concurrently both at idle and at 500 Mbit/s. Each window had 150 ICMP probes at 40 ms and 300 UDP probes at 20 ms. CPU, goodput and stream loss are medians of three windows. Latencies here are medians of per-window percentiles, not percentiles of pooled replies.

We sampled user + system ticks from /proc/PID/stat every 100 ms and summed supervisor and worker on the server. CPU is process time over the probe interval divided by elapsed time, with 100% equal to one vCPU. Server windows were aligned using the median clock offset estimated from IRTT timestamps. These numbers exclude iperf3 CPU.

| Profile | Load | Mode | Client CPU, % | Server CPU, % | Mbit/s | Loss, % |
| --- | --- | --- | --- | --- | --- | --- |
| UDP-QUIC | Idle | off | 1.2 | 1.5 | — | — |
| UDP-QUIC | Idle | opportunistic | 1.5 | 1.4 | — | — |
| UDP-QUIC | Upload | off | 73.0 | 81.0 | 499.8 | 0.033 |
| UDP-QUIC | Upload | opportunistic | 45.1 | 54.5 | 499.9 | 0.011 |
| UDP-QUIC | Download | off | 54.0 | 67.2 | 499.9 | 0.032 |
| UDP-QUIC | Download | opportunistic | 55.4 | 66.9 | 499.7 | 0.059 |
| UDP-FakeTLS | Idle | off | 1.7 | 1.4 | — | — |
| UDP-FakeTLS | Idle | opportunistic | 1.7 | 1.4 | — | — |
| UDP-FakeTLS | Upload | off | 73.6 | 82.5 | 499.9 | 0.019 |
| UDP-FakeTLS | Upload | opportunistic | 49.2 | 55.5 | 499.8 | 0.021 |
| UDP-FakeTLS | Download | off | 57.5 | 77.4 | 499.7 | 0.071 |
| UDP-FakeTLS | Download | opportunistic | 57.5 | 77.0 | 499.9 | 0.018 |

![Qeli CPU: medians of three runs](../../../data/benchmarks/recordizer_latency_0.8.8_1a2d1782_2026-12-29_qeli.svg)

### Follow-up latency

Each triplet is p50 / p95 / p99 in ms. Loss is the number of unanswered ICMP / UDP probes out of 450 / 900.

| Profile | Load | Mode | ICMP | UDP RTT | Lost |
| --- | --- | --- | --- | --- | --- |
| UDP-QUIC | Idle | off | 0.797 / 0.892 / 1.040 | 0.770 / 0.932 / 1.009 | 0 / 0 |
| UDP-QUIC | Idle | opportunistic | 0.803 / 0.901 / 0.982 | 0.788 / 0.935 / 1.024 | 0 / 0 |
| UDP-QUIC | Upload | off | 0.303 / 0.615 / 1.860 | 0.372 / 0.648 / 1.960 | 0 / 0 |
| UDP-QUIC | Upload | opportunistic | 0.272 / 0.514 / 0.859 | 0.374 / 0.528 / 0.700 | 0 / 0 |
| UDP-QUIC | Download | off | 0.239 / 0.444 / 0.963 | 0.344 / 0.516 / 0.818 | 0 / 0 |
| UDP-QUIC | Download | opportunistic | 0.236 / 0.383 / 0.665 | 0.343 / 0.555 / 1.131 | 0 / 0 |
| UDP-FakeTLS | Idle | off | 0.758 / 0.892 / 1.110 | 0.784 / 0.930 / 1.073 | 0 / 0 |
| UDP-FakeTLS | Idle | opportunistic | 0.800 / 0.907 / 1.100 | 0.810 / 0.938 / 1.029 | 0 / 0 |
| UDP-FakeTLS | Upload | off | 0.297 / 0.467 / 1.090 | 0.376 / 0.690 / 1.100 | 0 / 0 |
| UDP-FakeTLS | Upload | opportunistic | 0.297 / 0.413 / 0.758 | 0.387 / 0.517 / 0.822 | 0 / 0 |
| UDP-FakeTLS | Download | off | 0.266 / 0.475 / 1.750 | 0.408 / 0.836 / 1.576 | 1 / 1 |
| UDP-FakeTLS | Download | opportunistic | 0.263 / 0.373 / 0.560 | 0.370 / 0.541 / 0.913 | 0 / 0 |

In the follow-up, median FakeTLS upload UDP p99 was 1.100 ms with off and 0.822 ms with opportunistic. The two series show how much tail latency can vary on the same lab. Compare CPU only within the follow-up.

[Per-window data and summary](../../../data/benchmarks/recordizer_latency_0.8.8_1a2d1782_2026-12-29.json) · [Throughput test of the same build](qeli_0.8.8_linux_amd64_throughput_1a2d1782_2026-12-27.md)
