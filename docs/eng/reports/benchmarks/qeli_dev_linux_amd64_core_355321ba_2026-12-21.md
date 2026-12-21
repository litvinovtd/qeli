# Qeli dev: Linux amd64 core optimization benchmark

[Full report in Russian](../../../ru/reports/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.md) · [Measured windows (JSON)](../../../data/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.json)

21 December 2026. This is a lab comparison of the published [0.8.7 Beta binary](qeli_0.8.7_linux_amd64_throughput_68e200b1_2026-12-18.md) with development commit `355321ba`. The two later panel changes at `30d16451` were not in the measured binary. These are **not measurements of the final 0.8.8 release**.

- 0.8.7 binary SHA-256: `68e200b1ce48e10fa4e72ad7e7327cf9c7b35c003f81865f620a22f24c90ef95`.
- Dev binary SHA-256: `fab98975d6c9adb66efde039943f4bf7a1b70c929db3451abaa6b0158810d25d`.

The Linux amd64 dev binary was built with glibc 2.28 and jemalloc. Each pair used the same build at both ends, IPv4 over TUN, required opportunistic recordization, 1200-byte iperf3 UDP datagrams, and Virtio USO on the traffic sender.

## Mixed workload

Four UDP and eight TCP profiles ran concurrently. At a total offered load of 1080 Mbit/s, each UDP profile had 150 Mbit/s and each TCP profile 60 Mbit/s. At 2000 Mbit/s those targets were 300 and 100 Mbit/s, respectively. Three pairs of 12-second windows were measured for each load and direction after two seconds of warm-up. The table shows window medians; 24 windows were accepted and seven were excluded by the host background counters.

| Direction | Offered, Mbit/s | Total delivered, Mbit/s | UDP loss, % | UDP p95 RTT, ms | TCP p95 RTT, ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Upload | 1080 | 1080.0 → 1080.1 | 0.000 → 0.000 | 14.30 → 3.21 | 4.98 → 4.16 |
| Upload | 2000 | 1545.1 → 1998.4 | 37.684 → 0.349 | 317.00 → 98.65 | 11.35 → 11.00 |
| Download | 1080 | 1080.0 → 1080.2 | 0.000 → 0.000 | 6.66 → 3.02 | 5.75 → 3.51 |
| Download | 2000 | 1379.8 → 1994.8 | 51.718 → 0.373 | 165.50 → 60.00 | 46.60 → 13.20 |

Values compare 0.8.7 → dev. At 2000 Mbit/s, the eight TCP profiles still delivered about 800 Mbit/s in total. The separate dev-only run with four UDP profiles offered 2000 Mbit/s and delivered 1999.9 on upload and 1997.8 on download.

## Single UDP QUIC profile

The acceptance criterion was at most 1% loss and at least 99% of the offered send rate, confirmed in two 12-second windows. The step size was 125 Mbit/s.

| Direction | Confirmed offered rate, Mbit/s | Delivered, Mbit/s | Maximum loss in repeats, % | p95 RTT, ms |
| --- | ---: | ---: | ---: | ---: |
| Upload | 1875 | 1862.93 | 0.678 | 12.35 |
| Download | 2125 | 2111.60 | 0.646 | 11.30 |

One 2250 Mbit/s download window had 0.831% loss and 12.60 ms p95 RTT, but the repeat reached 1.225% loss and did not qualify. Buffer and reply-socket-cache candidates were not accepted: some improved upload loss but regressed loss or tail latency under the mixed download workload.

The [full report](../../../ru/reports/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.md) includes process CPU, per-profile windows, accepted changes, and the controlled loss investigation. The results are specific to this lab and source commit.
