# Qeli 0.8.8 — Linux amd64 throughput

[Русский](../../../ru/reports/benchmarks/qeli_0.8.8_linux_amd64_throughput_1a2d1782_2026-12-27.md) · [Comparison with 0.8.7](qeli_0.8.8_vs_0.8.7_linux_amd64_2026-12-27.md)

Date: 27 December 2026 (UTC). Tested the packaged 0.8.8 `qeli-linux-amd64`, SHA-256 `1a2d1782adf96ef05eb3c0a3b4f42f218a795c5f7275082f79ff3452d724b362`. The binary inside the amd64 `.deb` has the same SHA-256.

All 96 TCP windows completed and all 48 UDP ceilings were confirmed. Peak TCP goodput was 2190.4 Mbit/s on P1 (`udp-faketls-awg`) and 2186.1 Mbit/s on P4 (`udp-padding`). The highest confirmed UDP load was 2000 Mbit/s. All three peaks were on IPv4 download.

We tested 12 profiles one at a time on two Linux VMs, each with 2 vCPUs and 2 GiB RAM (Intel Core i5-8500, Debian `6.12.111+deb13-amd64`). Outer transport used IPv4. The tables show the inner IP family. Upload is client to server. Recordizer was set to `required/opportunistic`, with `obf.recordizer.record.full_probability` omitted. TUN MTU was 1400, TX queue 1000. Virtio USO was off on both test interfaces.

- TCP: iperf3 3.18, one (P1) or four (P4) streams. One 10 s window per combination after a 2 s warm-up. Goodput is the receiver rate in Mbit/s.
- UDP: 1200-byte datagrams, 125 Mbit/s refinement step. Each of two 12 s windows after a 2 s warm-up had to sustain ≥95% of the target at the sender, with ≤1% loss and no observed iperf3 receiver socket drops. The ceiling is the highest confirmed step, not a physical limit. The final column shows the first failed search probe, not necessarily the nearest step above the ceiling.
- C/S means client/server. CPU is a percentage of one vCPU; RTX is the iperf3 retransmission count. UDP CPU and jitter are averaged over both runs, and TUN TX drops are summed. TUN and iperf3 counters cover different intervals.

## TCP

| Profile | IP | Direction | P1 goodput | P1 RTX | P1 TUN C/S | P1 CPU C/S | P4 goodput | P4 RTX | P4 TUN C/S | P4 CPU C/S |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| tcp-plain-raw | IPv4 | upload | 1890.1 | 28 | 63/0 | 112.5/124.9 | 1772.9 | 786 | 1173/0 | 119.2/133.4 |
| tcp-plain-raw | IPv4 | download | 2047.6 | 46 | 0/472 | 117.1/102.1 | 2072.6 | 708 | 373/3218 | 136.9/118.1 |
| tcp-plain-raw | IPv6 | upload | 1875.8 | 4 | 139/0 | 113.8/126.7 | 1784.4 | 1055 | 1313/0 | 119.8/133.0 |
| tcp-plain-raw | IPv6 | download | 1977.0 | 31 | 0/324 | 116.1/100.1 | 2065.2 | 483 | 0/1595 | 135.5/118.7 |
| tcp-faketls | IPv4 | upload | 1889.3 | 15 | 105/0 | 116.1/127.8 | 1823.2 | 920 | 1602/0 | 120.5/133.7 |
| tcp-faketls | IPv4 | download | 2072.0 | 32 | 0/532 | 122.0/104.5 | 2078.1 | 742 | 0/1587 | 135.8/117.2 |
| tcp-faketls | IPv6 | upload | 1912.8 | 8 | 52/0 | 116.6/128.7 | 1764.3 | 969 | 1826/0 | 120.1/134.1 |
| tcp-faketls | IPv6 | download | 2044.2 | 23 | 0/124 | 120.9/104.1 | 2050.9 | 560 | 0/1772 | 136.2/118.3 |
| tcp-padding | IPv4 | upload | 1898.1 | 19 | 144/0 | 115.2/128.6 | 1771.8 | 1051 | 1264/0 | 120.1/134.7 |
| tcp-padding | IPv4 | download | 2104.7 | 32 | 0/219 | 123.7/106.5 | 2062.2 | 327 | 228/1476 | 137.9/118.7 |
| tcp-padding | IPv6 | upload | 1931.9 | 23 | 86/0 | 119.3/132.4 | 1759.4 | 995 | 1937/0 | 119.8/135.9 |
| tcp-padding | IPv6 | download | 2094.6 | 18 | 0/803 | 124.2/107.0 | 1965.9 | 1298 | 0/2667 | 131.3/111.4 |
| tcp-frag | IPv4 | upload | 1970.2 | 21 | 62/0 | 120.0/132.8 | 1809.9 | 917 | 1147/0 | 119.8/132.5 |
| tcp-frag | IPv4 | download | 2138.6 | 24 | 0/439 | 125.7/108.2 | 2082.2 | 435 | 0/1095 | 139.7/119.3 |
| tcp-frag | IPv6 | upload | 1929.8 | 12 | 57/0 | 121.7/134.1 | 1780.5 | 766 | 1009/0 | 119.8/135.2 |
| tcp-frag | IPv6 | download | 2083.2 | 46 | 0/363 | 125.4/107.6 | 2072.8 | 624 | 0/1346 | 137.3/119.9 |
| tcp-obfs | IPv4 | upload | 1665.9 | 30 | 94/0 | 124.8/139.9 | 1569.2 | 972 | 1270/0 | 121.8/138.0 |
| tcp-obfs | IPv4 | download | 1885.8 | 28 | 0/112 | 131.0/114.3 | 1836.9 | 536 | 122/1802 | 134.0/122.4 |
| tcp-obfs | IPv6 | upload | 1660.0 | 10 | 1849/0 | 125.8/142.3 | 1529.6 | 628 | 905/0 | 121.3/135.1 |
| tcp-obfs | IPv6 | download | 1858.7 | 19 | 0/55 | 128.7/114.7 | 1815.9 | 418 | 0/956 | 135.2/122.1 |
| tcp-reality | IPv4 | upload | 1902.7 | 21 | 60/0 | 116.5/128.1 | 1798.4 | 815 | 1053/0 | 119.1/131.8 |
| tcp-reality | IPv4 | download | 2032.2 | 48 | 0/390 | 120.3/103.1 | 1983.9 | 1511 | 196/3384 | 130.0/109.9 |
| tcp-reality | IPv6 | upload | 1909.4 | 23 | 210/0 | 117.9/130.0 | 1600.7 | 945 | 2198/0 | 118.1/126.9 |
| tcp-reality | IPv6 | download | 2046.2 | 29 | 0/683 | 120.7/104.6 | 1889.2 | 415 | 98/1595 | 130.9/121.0 |
| tcp-reality-tls | IPv4 | upload | 1406.5 | 71 | 510/0 | 123.4/130.8 | 1591.0 | 1028 | 1831/0 | 128.4/125.3 |
| tcp-reality-tls | IPv4 | download | 1582.2 | 59 | 0/232 | 129.5/122.8 | 1574.4 | 840 | 629/3410 | 134.1/130.5 |
| tcp-reality-tls | IPv6 | upload | 1544.2 | 85 | 218/0 | 127.1/137.9 | 1480.3 | 1404 | 1827/0 | 125.2/135.2 |
| tcp-reality-tls | IPv6 | download | 1514.4 | 29 | 0/859 | 131.7/123.2 | 1511.1 | 412 | 0/1139 | 135.3/129.5 |
| udp-faketls | IPv4 | upload | 1956.2 | 232 | 245/0 | 94.5/138.7 | 1751.3 | 1851 | 3304/0 | 96.0/138.7 |
| udp-faketls | IPv4 | download | 1941.9 | 45 | 0/406 | 117.3/120.2 | 2073.0 | 3123 | 0/4372 | 128.6/130.1 |
| udp-faketls | IPv6 | upload | 1795.8 | 27 | 117/0 | 68.9/99.0 | 1795.2 | 2273 | 3628/0 | 94.4/143.6 |
| udp-faketls | IPv6 | download | 1885.4 | 24 | 0/68 | 117.7/124.2 | 2062.0 | 2554 | 0/2902 | 130.7/130.8 |
| udp-padding | IPv4 | upload | 2102.8 | 55 | 460/0 | 103.3/143.6 | 1851.8 | 1720 | 2533/0 | 100.3/146.4 |
| udp-padding | IPv4 | download | 2101.1 | 38 | 0/156 | 122.1/120.1 | 2186.1 | 2773 | 0/4016 | 132.4/132.1 |
| udp-padding | IPv6 | upload | 2053.8 | 174 | 295/0 | 102.6/146.3 | 1835.2 | 2096 | 2791/0 | 100.2/147.5 |
| udp-padding | IPv6 | download | 2094.7 | 21 | 0/125 | 123.2/121.9 | 2063.3 | 2855 | 0/4087 | 130.3/130.8 |
| udp-quic | IPv4 | upload | 2176.8 | 53 | 255/0 | 103.4/147.9 | 1878.9 | 1586 | 3451/0 | 98.0/145.3 |
| udp-quic | IPv4 | download | 2106.8 | 34 | 0/892 | 124.0/122.9 | 2080.0 | 2717 | 0/3519 | 132.5/131.5 |
| udp-quic | IPv6 | upload | 2180.4 | 70 | 129/0 | 104.6/151.2 | 1862.4 | 1447 | 3090/0 | 97.4/143.5 |
| udp-quic | IPv6 | download | 2055.9 | 28 | 0/70 | 122.0/121.5 | 2046.4 | 2186 | 0/4317 | 128.9/129.7 |
| tcp-obfs-awg | IPv4 | upload | 1643.2 | 9 | 243/0 | 120.6/136.5 | 1542.3 | 823 | 1370/0 | 118.9/135.4 |
| tcp-obfs-awg | IPv4 | download | 1862.6 | 25 | 0/104 | 129.6/114.6 | 1802.6 | 1122 | 0/2012 | 133.2/116.1 |
| tcp-obfs-awg | IPv6 | upload | 1687.6 | 25 | 51/0 | 124.8/144.3 | 1554.6 | 821 | 992/0 | 120.1/137.1 |
| tcp-obfs-awg | IPv6 | download | 1825.8 | 10 | 0/171 | 127.3/113.0 | 1758.8 | 1159 | 0/2083 | 132.0/115.7 |
| udp-faketls-awg | IPv4 | upload | 2148.5 | 82 | 278/0 | 98.6/142.2 | 1796.3 | 1818 | 3230/0 | 93.1/138.9 |
| udp-faketls-awg | IPv4 | download | 2190.4 | 20 | 0/35 | 125.4/125.6 | 2125.3 | 2298 | 0/3303 | 130.4/132.0 |
| udp-faketls-awg | IPv6 | upload | 2008.6 | 210 | 380/0 | 93.9/139.0 | 1783.1 | 1055 | 2600/0 | 93.3/141.9 |
| udp-faketls-awg | IPv6 | download | 2131.5 | 29 | 0/125 | 126.3/126.0 | 2094.8 | 1933 | 0/4618 | 132.0/133.3 |

## UDP: confirmed ceilings

| Profile | IP | Direction | Offered | Goodput 1 / 2 | Loss 1 / 2 | Jitter, ms | TUN C/S | CPU C/S | First failed scout |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| tcp-plain-raw | IPv4 | upload | 1500 | 1497.9 / 1497.6 | 0.140% / 0.118% | 0.003 | 5275/0 | 99.5/99.0 | 1625 |
| tcp-plain-raw | IPv4 | download | 2000 | 1980.4 / 1988.9 | 0.992% / 0.408% | 0.003 | 0/43670 | 100.4/96.9 | 2125 |
| tcp-plain-raw | IPv6 | upload | 1500 | 1496.3 / 1497.3 | 0.248% / 0.176% | 0.012 | 9338/0 | 101.1/100.4 | 1625 |
| tcp-plain-raw | IPv6 | download | 2000 | 1988.7 / 1988.6 | 0.563% / 0.571% | 0.004 | 0/32458 | 101.1/97.5 | 2125 |
| tcp-faketls | IPv4 | upload | 1500 | 1496.3 / 1498.3 | 0.243% / 0.110% | 0.008 | 7772/0 | 96.0/98.0 | 1625 |
| tcp-faketls | IPv4 | download | 1750 | 1742.1 / 1744.8 | 0.456% / 0.290% | 0.006 | 0/23444 | 95.1/96.4 | 2125 |
| tcp-faketls | IPv6 | upload | 1500 | 1494.1 / 1497.5 | 0.389% / 0.170% | 0.008 | 10395/0 | 98.7/99.0 | 1625 |
| tcp-faketls | IPv6 | download | 1625 | 1609.8 / 1618.3 | 0.934% / 0.417% | 0.008 | 0/37917 | 91.6/94.7 | 2000 |
| tcp-padding | IPv4 | upload | 1500 | 1495.8 / 1497.9 | 0.276% / 0.139% | 0.007 | 8424/0 | 100.0/98.0 | 1625 |
| tcp-padding | IPv4 | download | 1875 | 1866.7 / 1867.8 | 0.441% / 0.382% | 0.007 | 0/23155 | 98.9/98.8 | 2125 |
| tcp-padding | IPv6 | upload | 1500 | 1496.3 / 1495.3 | 0.246% / 0.329% | 0.013 | 12196/0 | 98.0/99.3 | 1625 |
| tcp-padding | IPv6 | download | 1875 | 1863.8 / 1863.1 | 0.597% / 0.633% | 0.004 | 0/32294 | 99.8/98.4 | 2000 |
| tcp-frag | IPv4 | upload | 1500 | 1495.6 / 1497.7 | 0.291% / 0.150% | 0.006 | 9644/0 | 100.2/98.4 | 1625 |
| tcp-frag | IPv4 | download | 1875 | 1864.4 / 1866.7 | 0.568% / 0.442% | 0.006 | 0/25695 | 97.4/98.4 | 2125 |
| tcp-frag | IPv6 | upload | 1500 | 1495.9 / 1492.9 | 0.264% / 0.425% | 0.004 | 13191/0 | 99.1/98.6 | 1625 |
| tcp-frag | IPv6 | download | 1875 | 1865.4 / 1858.0 | 0.501% / 0.906% | 0.004 | 0/43393 | 97.6/96.9 | 2000 |
| tcp-obfs | IPv4 | upload | 1125 | 1124.9 / 1123.9 | 0.010% / 0.092% | 0.010 | 1859/0 | 90.9/92.5 | 1250 |
| tcp-obfs | IPv4 | download | 1875 | 1863.4 / 1857.5 | 0.653% / 0.900% | 0.004 | 0/31942 | 110.4/110.0 | 2000 |
| tcp-obfs | IPv6 | upload | 1125 | 1124.9 / 1124.7 | 0.001% / 0.000% | 0.052 | 303/0 | 91.4/93.6 | 1250 |
| tcp-obfs | IPv6 | download | 1750 | 1742.1 / 1741.1 | 0.456% / 0.514% | 0.008 | 0/22295 | 107.2/106.1 | 1875 |
| tcp-reality | IPv4 | upload | 1500 | 1495.9 / 1498.2 | 0.270% / 0.117% | 0.010 | 8620/0 | 99.0/98.4 | 1625 |
| tcp-reality | IPv4 | download | 2000 | 1987.7 / 1993.0 | 0.617% / 0.325% | 0.005 | 0/27274 | 102.1/98.8 | 2250 |
| tcp-reality | IPv6 | upload | 1500 | 1496.5 / 1495.4 | 0.227% / 0.316% | 0.005 | 13253/0 | 101.2/101.3 | 1750 |
| tcp-reality | IPv6 | download | 2000 | 1986.8 / 1988.5 | 0.671% / 0.583% | 0.007 | 0/34643 | 101.9/96.8 | 2125 |
| tcp-reality-tls | IPv4 | upload | 875 | 875.0 / 875.0 | 0.000% / 0.000% | 0.009 | 0/0 | 97.8/94.9 | 1000 |
| tcp-reality-tls | IPv4 | download | 1625 | 1618.0 / 1618.8 | 0.420% / 0.378% | 0.013 | 0/24317 | 111.2/120.9 | 1875 |
| tcp-reality-tls | IPv6 | upload | 875 | 875.0 / 875.0 | 0.005% / 0.000% | 0.012 | 28/0 | 99.1/91.3 | 1000 |
| tcp-reality-tls | IPv6 | download | 1625 | 1621.3 / 1620.4 | 0.231% / 0.278% | 0.004 | 0/13725 | 113.9/121.7 | 1750 |
| udp-faketls | IPv4 | upload | 1875 | 1864.0 / 1858.4 | 0.539% / 0.883% | 0.006 | 21328/0 | 86.9/116.7 | 2000 |
| udp-faketls | IPv4 | download | 1875 | 1867.9 / 1869.0 | 0.401% / 0.326% | 0.005 | 0/14341 | 107.5/116.7 | 2000 |
| udp-faketls | IPv6 | upload | 1875 | 1860.3 / 1860.4 | 0.782% / 0.775% | 0.004 | 31408/0 | 86.6/116.5 | 2000 |
| udp-faketls | IPv6 | download | 1875 | 1864.1 / 1863.3 | 0.582% / 0.619% | 0.007 | 0/20718 | 105.1/109.9 | 2000 |
| udp-padding | IPv4 | upload | 1750 | 1737.5 / 1738.5 | 0.687% / 0.653% | 0.049 | 28090/0 | 92.4/116.8 | 1875 |
| udp-padding | IPv4 | download | 1500 | 1498.2 / 1498.5 | 0.120% / 0.104% | 0.005 | 0/5393 | 104.4/125.6 | 1625 |
| udp-padding | IPv6 | upload | 1750 | 1736.3 / 1740.4 | 0.778% / 0.524% | 0.006 | 34275/0 | 92.6/116.9 | 1875 |
| udp-padding | IPv6 | download | 1500 | 1498.7 / 1496.0 | 0.083% / 0.204% | 0.010 | 0/5813 | 103.8/125.3 | 1750 |
| udp-quic | IPv4 | upload | 1750 | 1741.3 / 1744.0 | 0.494% / 0.357% | 0.005 | 16102/0 | 85.4/111.1 | 1875 |
| udp-quic | IPv4 | download | 1875 | 1868.9 / 1867.1 | 0.374% / 0.423% | 0.005 | 0/16250 | 105.6/115.8 | 2000 |
| udp-quic | IPv6 | upload | 1875 | 1867.7 / 1863.3 | 0.412% / 0.622% | 0.004 | 24998/0 | 88.6/117.0 | 2000 |
| udp-quic | IPv6 | download | 1875 | 1864.1 / 1869.3 | 0.574% / 0.304% | 0.007 | 0/12506 | 104.3/113.7 | 2000 |
| tcp-obfs-awg | IPv4 | upload | 1125 | 1124.4 / 1124.9 | 0.049% / 0.004% | 0.011 | 847/0 | 87.9/92.0 | 1250 |
| tcp-obfs-awg | IPv4 | download | 1875 | 1861.7 / 1864.4 | 0.706% / 0.561% | 0.017 | 0/31718 | 110.5/108.3 | 2125 |
| tcp-obfs-awg | IPv6 | upload | 1125 | 1124.6 / 1124.8 | 0.036% / 0.015% | 0.016 | 1109/0 | 88.1/92.7 | 1250 |
| tcp-obfs-awg | IPv6 | download | 1875 | 1863.1 / 1858.7 | 0.644% / 0.878% | 0.016 | 0/41964 | 111.0/107.4 | 2000 |
| udp-faketls-awg | IPv4 | upload | 1750 | 1745.9 / 1745.5 | 0.232% / 0.255% | 0.004 | 10139/0 | 81.9/112.1 | 1875 |
| udp-faketls-awg | IPv4 | download | 2000 | 1985.5 / 1985.2 | 0.764% / 0.748% | 0.007 | 0/25998 | 111.3/117.4 | 2125 |
| udp-faketls-awg | IPv6 | upload | 1875 | 1866.2 / 1858.6 | 0.469% / 0.871% | 0.010 | 28591/0 | 85.3/113.5 | 2000 |
| udp-faketls-awg | IPv6 | download | 1875 | 1866.2 / 1866.7 | 0.497% / 0.424% | 0.006 | 0/13476 | 108.3/116.1 | 2000 |

## Testbed checks

Four of 272 UDP windows showed iperf3 socket drops. The iperf3 receive buffer was 8 MiB; Qeli requested 4 MiB for UDP RX. Direct calibration before the run (IPv4 upload/download, IPv6 upload/download): 2500 / 2375 / 2500 / 2375 Mbit/s. After the run, direct upload at 2500 Mbit/s lost 1.979% over IPv4 and 2.204% over IPv6, with iperf3 socket drops on IPv6. Direct download at 2375 Mbit/s passed for both families. All 17 restoration checks passed on each VM.
