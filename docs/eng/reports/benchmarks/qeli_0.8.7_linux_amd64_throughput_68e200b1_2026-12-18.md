# Qeli 0.8.7 Beta — Linux amd64 throughput

[Русский](../../../ru/reports/benchmarks/qeli_0.8.7_linux_amd64_throughput_68e200b1_2026-12-18.md)

Date: 18 December 2026. Tested the packaged Qeli 0.8.7 `qeli-linux-amd64` binary, SHA-256 `68e200b1ce48e10fa4e72ad7e7327cf9c7b35c003f81865f620a22f24c90ef95`. Build source: `d022ff41bb2f06143494a37384ac7866baf73ea3`.

One testbed: two Linux VMs, each with 2 vCPUs and 2 GiB RAM, one server and one client. The run covered 12 profiles, inner IPv4/IPv6, and both directions; the outer transport used IPv4. Recordizer `required/opportunistic`, TUN MTU 1400, TX queue 1000. These results are not a guarantee for other devices or networks and do not measure an improvement over 0.8.6.

- **TCP:** one and four parallel iperf3 streams (P1/P4), 10 s of measurement after a 2 s warm-up.
- **UDP:** 1200-byte payload; rate search refined to a 125 Mbit/s step, followed by two 12 s confirmation windows. A pass requires sender load ≥95% of target, receiver loss ≤1%, and no observed iperf3 socket drops.
- Rates are in Mbit/s, CPU is a percentage of one vCPU, and `C/S` means client/server. For a UDP window pair, CPU, goodput and jitter are summarized by the median (the mean of two observations); the table also shows each window's goodput and loss separately. TUN TX drops are summed across the windows; TCP RTX is the iperf3 retransmission count. The TUN and iperf3 counters use different measurement intervals.

## TCP

| Profile | IP | Direction | P1 goodput | P1 RTX | P1 TUN C/S | P1 CPU C/S | P4 goodput | P4 RTX | P4 TUN C/S | P4 CPU C/S |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| tcp-plain-raw | IPv4 | upload | 1873.9 | 15 | 34/0 | 114.8/126.0 | 1731.2 | 631 | 1045/0 | 118.6/131.6 |
| tcp-plain-raw | IPv4 | download | 1979.4 | 26 | 0/114 | 119.6/114.2 | 1959.2 | 1402 | 0/2712 | 127.4/120.2 |
| tcp-plain-raw | IPv6 | upload | 1867.0 | 9 | 105/0 | 116.6/129.1 | 1716.0 | 749 | 1330/0 | 119.3/131.2 |
| tcp-plain-raw | IPv6 | download | 1967.6 | 25 | 0/611 | 119.9/115.1 | 1945.3 | 1504 | 0/3197 | 130.1/120.8 |
| tcp-faketls | IPv4 | upload | 1871.6 | 8 | 186/0 | 114.9/129.0 | 1721.8 | 777 | 1298/0 | 119.3/131.9 |
| tcp-faketls | IPv4 | download | 2015.2 | 29 | 0/119 | 122.3/117.3 | 1966.7 | 1484 | 0/2684 | 130.1/122.1 |
| tcp-faketls | IPv6 | upload | 1867.7 | 34 | 76/0 | 115.4/129.2 | 1730.5 | 1071 | 1442/0 | 118.0/133.0 |
| tcp-faketls | IPv6 | download | 2046.6 | 34 | 0/296 | 122.5/119.4 | 1925.5 | 1268 | 0/2669 | 126.4/120.6 |
| tcp-padding | IPv4 | upload | 1845.8 | 34 | 114/0 | 114.9/126.7 | 1724.2 | 1215 | 1576/0 | 119.8/131.4 |
| tcp-padding | IPv4 | download | 2062.1 | 35 | 0/151 | 123.6/120.0 | 1964.5 | 1101 | 0/2751 | 129.9/122.9 |
| tcp-padding | IPv6 | upload | 1841.4 | 32 | 107/0 | 114.7/127.3 | 1693.6 | 802 | 1750/0 | 120.3/132.0 |
| tcp-padding | IPv6 | download | 2036.7 | 34 | 0/68 | 121.8/118.6 | 1934.2 | 1412 | 70/2434 | 130.0/121.6 |
| tcp-frag | IPv4 | upload | 1855.9 | 4 | 61/0 | 114.3/125.3 | 1693.4 | 684 | 1163/0 | 119.1/130.5 |
| tcp-frag | IPv4 | download | 2013.1 | 60 | 0/152 | 123.0/117.5 | 1953.2 | 1532 | 0/2860 | 129.8/121.5 |
| tcp-frag | IPv6 | upload | 1841.1 | 15 | 16/0 | 114.8/127.5 | 1718.7 | 818 | 1326/0 | 120.1/132.8 |
| tcp-frag | IPv6 | download | 1982.6 | 25 | 0/251 | 122.6/117.8 | 1967.4 | 1433 | 0/1914 | 131.7/123.2 |
| tcp-obfs | IPv4 | upload | 1281.5 | 69 | 668/0 | 113.0/148.1 | 1242.4 | 777 | 2093/0 | 111.8/144.3 |
| tcp-obfs | IPv4 | download | 1518.8 | 60 | 0/280 | 133.5/102.5 | 1498.9 | 888 | 0/1791 | 133.8/104.4 |
| tcp-obfs | IPv6 | upload | 1236.1 | 58 | 473/0 | 111.8/148.2 | 1219.3 | 783 | 1625/0 | 111.4/143.9 |
| tcp-obfs | IPv6 | download | 1471.6 | 23 | 0/41 | 132.6/101.6 | 1454.6 | 950 | 0/1925 | 132.7/103.3 |
| tcp-reality | IPv4 | upload | 1869.7 | 15 | 36/0 | 117.4/132.1 | 1731.3 | 786 | 1016/0 | 120.7/132.8 |
| tcp-reality | IPv4 | download | 2043.6 | 27 | 0/631 | 127.7/123.4 | 1986.2 | 1296 | 0/1878 | 130.8/123.0 |
| tcp-reality | IPv6 | upload | 1862.0 | 13 | 16/0 | 119.8/131.6 | 1688.0 | 739 | 1186/0 | 119.8/132.0 |
| tcp-reality | IPv6 | download | 2029.7 | 31 | 0/423 | 122.6/119.8 | 1969.4 | 1857 | 0/3291 | 130.9/123.4 |
| tcp-reality-tls | IPv4 | upload | 1621.5 | 45 | 211/0 | 131.1/143.6 | 1562.3 | 1045 | 1787/0 | 126.2/139.1 |
| tcp-reality-tls | IPv4 | download | 1648.5 | 27 | 0/252 | 132.3/138.1 | 1668.7 | 1701 | 0/2478 | 137.1/142.5 |
| tcp-reality-tls | IPv6 | upload | 1603.8 | 30 | 227/0 | 129.2/143.4 | 1530.6 | 1235 | 2450/0 | 127.6/138.5 |
| tcp-reality-tls | IPv6 | download | 1632.4 | 93 | 0/634 | 135.1/140.8 | 1616.0 | 1661 | 0/2398 | 136.1/139.6 |
| udp-faketls | IPv4 | upload | 1126.7 | 13 | 111/0 | 100.2/148.2 | 1060.0 | 452 | 2002/0 | 98.2/145.0 |
| udp-faketls | IPv4 | download | 1189.0 | 109 | 0/680 | 121.8/137.6 | 1126.6 | 1072 | 0/1719 | 117.1/135.6 |
| udp-faketls | IPv6 | upload | 1069.6 | 57 | 88/0 | 99.1/148.1 | 1018.0 | 1323 | 2019/0 | 95.6/142.8 |
| udp-faketls | IPv6 | download | 1135.8 | 299 | 0/835 | 122.1/137.6 | 1120.4 | 1238 | 0/2385 | 119.3/136.8 |
| udp-padding | IPv4 | upload | 1044.4 | 18 | 569/0 | 96.8/144.9 | 1080.4 | 859 | 1198/0 | 97.8/144.4 |
| udp-padding | IPv4 | download | 1127.7 | 176 | 0/772 | 117.6/133.6 | 1123.7 | 1134 | 0/1848 | 118.7/138.2 |
| udp-padding | IPv6 | upload | 1066.7 | 67 | 707/0 | 96.6/144.6 | 965.9 | 722 | 1365/0 | 95.0/142.1 |
| udp-padding | IPv6 | download | 1169.1 | 214 | 0/560 | 122.9/140.0 | 1131.6 | 1370 | 0/1747 | 118.4/137.4 |
| udp-quic | IPv4 | upload | 1106.9 | 64 | 646/0 | 100.3/145.4 | 1006.3 | 1157 | 2189/0 | 95.5/142.0 |
| udp-quic | IPv4 | download | 1184.5 | 241 | 0/667 | 123.0/141.1 | 1143.5 | 1179 | 0/2150 | 120.8/140.2 |
| udp-quic | IPv6 | upload | 1082.1 | 37 | 316/0 | 97.6/144.1 | 1047.0 | 615 | 1250/0 | 97.8/144.0 |
| udp-quic | IPv6 | download | 1172.0 | 156 | 0/1256 | 120.6/137.5 | 1177.7 | 1529 | 0/1826 | 123.2/143.1 |
| tcp-obfs-awg | IPv4 | upload | 1306.4 | 10 | 726/0 | 113.4/148.0 | 1262.8 | 740 | 2239/0 | 111.3/143.5 |
| tcp-obfs-awg | IPv4 | download | 1492.2 | 18 | 0/185 | 131.8/101.5 | 1457.0 | 1121 | 0/1622 | 131.6/103.4 |
| tcp-obfs-awg | IPv6 | upload | 1248.4 | 58 | 2141/0 | 110.2/142.1 | 1294.1 | 1036 | 2379/0 | 115.2/146.9 |
| tcp-obfs-awg | IPv6 | download | 1450.7 | 25 | 0/155 | 131.9/101.8 | 1473.5 | 729 | 0/1534 | 134.2/104.9 |
| udp-faketls-awg | IPv4 | upload | 1113.1 | 30 | 93/0 | 100.4/150.2 | 1099.4 | 1551 | 1925/0 | 99.3/147.9 |
| udp-faketls-awg | IPv4 | download | 1155.1 | 41 | 0/1677 | 120.3/134.6 | 1166.8 | 1081 | 0/1488 | 121.4/139.3 |
| udp-faketls-awg | IPv6 | upload | 1098.0 | 162 | 383/0 | 100.6/149.7 | 1022.4 | 1027 | 1692/0 | 97.7/145.7 |
| udp-faketls-awg | IPv6 | download | 1123.9 | 514 | 0/565 | 119.6/135.8 | 1208.5 | 1370 | 0/2237 | 124.7/142.9 |

## Confirmed UDP ceilings

| Profile | IP | Direction | Target | Goodput #1 / #2 | Loss #1 / #2 | Jitter, ms | TUN C/S | CPU C/S | First failed scouting rate |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| tcp-plain-raw | IPv4 | upload | 1500 | 1496.9 / 1495.5 | 0.190% / 0.278% | 0.208 | 9936/0 | 101.3/97.6 | 1625 |
| tcp-plain-raw | IPv4 | download | 1875 | 1861.5 / 1859.7 | 0.727% / 0.815% | 0.006 | 0/44137 | 98.9/103.6 | 2000 |
| tcp-plain-raw | IPv6 | upload | 1500 | 1496.6 / 1496.6 | 0.230% / 0.227% | 0.009 | 10081/0 | 102.3/99.4 | 1625 |
| tcp-plain-raw | IPv6 | download | 1750 | 1741.3 / 1741.1 | 0.497% / 0.506% | 0.006 | 0/25597 | 97.6/104.2 | 1875 |
| tcp-faketls | IPv4 | upload | 1500 | 1496.9 / 1495.9 | 0.206% / 0.272% | 0.005 | 11425/0 | 100.0/97.4 | 1625 |
| tcp-faketls | IPv4 | download | 1750 | 1744.0 / 1743.7 | 0.383% / 0.363% | 0.005 | 0/22798 | 97.6/106.2 | 1875 |
| tcp-faketls | IPv6 | upload | 1500 | 1496.8 / 1494.2 | 0.205% / 0.363% | 0.061 | 14255/0 | 100.0/98.1 | 1625 |
| tcp-faketls | IPv6 | download | 1750 | 1742.8 / 1737.8 | 0.417% / 0.695% | 0.007 | 0/23213 | 97.3/104.1 | 2000 |
| tcp-padding | IPv4 | upload | 1500 | 1496.0 / 1494.6 | 0.264% / 0.357% | 0.008 | 14679/0 | 98.6/98.9 | 1625 |
| tcp-padding | IPv4 | download | 1750 | 1739.0 / 1740.4 | 0.628% / 0.575% | 0.007 | 0/31384 | 97.1/105.9 | 1875 |
| tcp-padding | IPv6 | upload | 1500 | 1495.9 / 1495.6 | 0.273% / 0.295% | 0.008 | 13643/0 | 102.9/101.1 | 1625 |
| tcp-padding | IPv6 | download | 1750 | 1742.4 / 1743.6 | 0.445% / 0.366% | 0.005 | 0/20021 | 98.0/103.4 | 1875 |
| tcp-frag | IPv4 | upload | 1500 | 1497.1 / 1496.1 | 0.195% / 0.263% | 0.009 | 11384/0 | 100.0/98.9 | 1625 |
| tcp-frag | IPv4 | download | 1875 | 1857.2 / 1860.6 | 0.946% / 0.770% | 0.005 | 0/46881 | 98.1/103.2 | 2000 |
| tcp-frag | IPv6 | upload | 1500 | 1495.7 / 1497.7 | 0.285% / 0.187% | 0.008 | 10785/0 | 97.4/98.0 | 1625 |
| tcp-frag | IPv6 | download | 1750 | 1740.0 / 1745.0 | 0.570% / 0.302% | 0.008 | 0/22985 | 96.6/104.4 | 1875 |
| tcp-obfs | IPv4 | upload | 1000 | 999.7 / 998.2 | 0.000% / 0.184% | 0.020 | 2351/0 | 95.0/95.1 | 1125 |
| tcp-obfs | IPv4 | download | 1500 | 1484.6 / 1487.3 | 0.999% / 0.778% | 0.005 | 0/38073 | 124.0/112.6 | 1625 |
| tcp-obfs | IPv6 | upload | 1000 | 990.2 / 991.5 | 0.876% / 0.919% | 0.030 | 22499/0 | 98.0/89.7 | 1125 |
| tcp-obfs | IPv6 | download | 1375 | 1367.5 / 1368.5 | 0.535% / 0.391% | 0.003 | 0/19115 | 117.8/111.2 | 1500 |
| tcp-reality | IPv4 | upload | 1500 | 1494.6 / 1494.5 | 0.330% / 0.349% | 0.009 | 15190/0 | 98.0/97.2 | 1625 |
| tcp-reality | IPv4 | download | 1875 | 1860.7 / 1863.2 | 0.763% / 0.632% | 0.004 | 0/36800 | 99.0/104.1 | 2000 |
| tcp-reality | IPv6 | upload | 1500 | 1493.5 / 1494.1 | 0.399% / 0.382% | 0.017 | 18683/0 | 100.4/100.2 | 1625 |
| tcp-reality | IPv6 | download | 1750 | 1743.1 / 1744.5 | 0.394% / 0.325% | 0.004 | 0/20874 | 96.8/103.9 | 1875 |
| tcp-reality-tls | IPv4 | upload | 875 | 875.0 / 875.0 | 0.000% / 0.000% | 0.014 | 0/0 | 98.1/94.6 | 1000 |
| tcp-reality-tls | IPv4 | download | 1250 | 1242.7 / 1246.0 | 0.564% / 0.322% | 0.016 | 0/21046 | 96.7/116.8 | 1375 |
| tcp-reality-tls | IPv6 | upload | 875 | 875.0 / 875.0 | 0.000% / 0.000% | 0.006 | 0/0 | 99.5/95.2 | 1000 |
| tcp-reality-tls | IPv6 | download | 1125 | 1125.0 / 1125.0 | 0.000% / 0.003% | 0.011 | 0/226 | 96.2/116.1 | 1375 |
| udp-faketls | IPv4 | upload | 1125 | 1121.8 / 1122.3 | 0.287% / 0.198% | 0.013 | 1848/0 | 93.3/126.1 | 1250 |
| udp-faketls | IPv4 | download | 1000 | 999.3 / 999.5 | 0.145% / 0.024% | 0.012 | 0/1995 | 104.6/117.3 | 1250 |
| udp-faketls | IPv6 | upload | 1125 | 1118.8 / 1123.6 | 0.552% / 0.085% | 0.080 | 2826/0 | 93.6/127.8 | 1250 |
| udp-faketls | IPv6 | download | 1000 | 999.9 / 999.8 | 0.073% / 0.032% | 0.010 | 0/2882 | 104.2/117.4 | 1125 |
| udp-padding | IPv4 | upload | 1125 | 1125.3 / 1124.2 | 0.135% / 0.064% | 0.009 | 2262/0 | 93.3/126.5 | 1250 |
| udp-padding | IPv4 | download | 1000 | 997.9 / 1000.4 | 0.210% / 0.037% | 0.010 | 0/479 | 104.5/118.2 | 1250 |
| udp-padding | IPv6 | upload | 1000 | 999.0 / 998.7 | 0.092% / 0.118% | 0.039 | 934/0 | 88.7/114.6 | 1250 |
| udp-padding | IPv6 | download | 1000 | 997.9 / 994.3 | 0.262% / 0.567% | 0.007 | 0/10590 | 102.4/115.2 | 1125 |
| udp-quic | IPv4 | upload | 1125 | 1116.7 / 1121.7 | 0.732% / 0.296% | 0.013 | 585/0 | 93.6/126.9 | 1250 |
| udp-quic | IPv4 | download | 1125 | 1121.1 / 1122.4 | 0.345% / 0.219% | 0.007 | 0/10664 | 106.6/119.8 | 1250 |
| udp-quic | IPv6 | upload | 1125 | 1120.4 / 1123.5 | 0.545% / 0.119% | 0.068 | 3030/0 | 94.3/128.3 | 1250 |
| udp-quic | IPv6 | download | 1000 | 998.4 / 1000.1 | 0.192% / 0.005% | 0.016 | 0/3514 | 103.2/117.1 | 1125 |
| tcp-obfs-awg | IPv4 | upload | 1000 | 999.5 / 999.3 | 0.021% / 0.068% | 0.012 | 1111/0 | 95.1/96.1 | 1125 |
| tcp-obfs-awg | IPv4 | download | 1500 | 1488.1 / 1487.9 | 0.794% / 0.858% | 0.004 | 0/35843 | 123.7/111.3 | 1625 |
| tcp-obfs-awg | IPv6 | upload | 875 | 875.0 / 874.7 | 0.000% / 0.000% | 0.088 | 0/0 | 85.5/96.5 | 1125 |
| tcp-obfs-awg | IPv6 | download | 1500 | 1492.3 / 1491.3 | 0.508% / 0.764% | 0.009 | 0/29170 | 124.1/110.1 | 1625 |
| udp-faketls-awg | IPv4 | upload | 1000 | 1000.0 / 996.4 | 0.000% / 0.363% | 0.007 | 0/0 | 87.6/112.3 | 1125 |
| udp-faketls-awg | IPv4 | download | 1000 | 1000.0 / 999.0 | 0.140% / 0.016% | 0.011 | 0/2467 | 104.4/118.7 | 1125 |
| udp-faketls-awg | IPv6 | upload | 1125 | 1118.6 / 1122.2 | 0.564% / 0.231% | 0.060 | 735/0 | 93.6/127.1 | 1250 |
| udp-faketls-awg | IPv6 | download | 1000 | 1000.0 / 998.8 | 0.010% / 0.113% | 0.014 | 0/1562 | 103.2/114.9 | 1125 |

## Testbed checks

267 UDP windows; actual iperf3 receive buffer (`ss rb`) was 8,388,608 bytes. iperf3 socket drops were observed in 7 windows.

Direct UDP calibration (Mbit/s): IPv4 upload 2375, download 2500; IPv6 upload 2500, download 2375. If a profile reached the direct-test boundary or the configured cap without loss, the result is a lower bound, not a physical maximum.

Host state restoration checks passed on both nodes. The published data is summarized; raw logs and testbed configurations are not included.
