#!/usr/bin/env python3
"""Observe real IPv4 UDP carrier packets on the private release-fixture router."""
import argparse, ipaddress, json, socket, struct, time
from pathlib import Path


# Linux AF_PACKET and virtio-net UAPI. PACKET_VNET_HDR adds the host-byte-order
# virtio_net_hdr (not virtio_net_hdr_v1) ahead of each received Ethernet frame.
SOL_PACKET = 263
PACKET_VNET_HDR = 15
VNET_HDR = struct.Struct("=BBHHHH")
VIRTIO_NET_HDR_GSO_NONE = 0
VIRTIO_NET_HDR_GSO_UDP_L4 = 5
ETHERNET_HEADER = 14
UDP_HEADER = 8


def largest_segment_ip_length(ip_length, ip_header_length, fragmented,
                              gso_type, gso_header_length, gso_size):
    """Use kernel metadata only for validated, non-fragmented UDP L4 GSO.

    UDP L4 segmentation creates complete UDP datagrams, each with its own
    IPv4 and UDP headers. UFO and unknown or inconsistent metadata must not
    make an oversized capture pass. None flags such metadata as invalid.
    """
    if gso_type == VIRTIO_NET_HDR_GSO_NONE:
        return ip_length
    headers = ip_header_length + UDP_HEADER
    if (gso_type != VIRTIO_NET_HDR_GSO_UDP_L4 or fragmented
            or gso_header_length != ETHERNET_HEADER + headers
            or not 0 < gso_size < ip_length - headers):
        return None
    return headers + gso_size


def budget_fits_ipv4_path(udp_payload_budget, ip_mtu=1280):
    """A certified UDP *payload* may exactly fill the carrier's IPv4 MTU.

    This fixture has ordinary 20-byte IPv4 and 8-byte UDP headers. The QUIC/obfs
    wrapper is already included in qeli's reported UDP payload budget; it must
    not be subtracted again. Keep the existing strictly-probed (>548) floor.
    """
    return (type(udp_payload_budget) is int and type(ip_mtu) is int
            and 548 < udp_payload_budget and udp_payload_budget + 20 + 8 <= ip_mtu)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--validate-budget", type=int,
                   help="check a probed UDP payload against this fixture's 1280-byte IPv4 carrier")
    p.add_argument("interface", nargs="?")
    p.add_argument("output", type=Path, nargs="?")
    args = p.parse_args()
    if args.validate_budget is not None:
        if args.interface is not None or args.output is not None:
            p.error("budget validation cannot be combined with packet capture")
        return 0 if budget_fits_ipv4_path(args.validate_budget) else 1
    if args.interface is None or args.output is None:
        p.error("packet capture requires interface and output")
    peers = {ipaddress.IPv4Address(x).packed for x in ("10.46.1.2", "10.46.2.2")}
    counts = {"packets": 0, "fragmented": 0, "over_1280": 0, "uplink": 0, "downlink": 0,
              "max_ip_length": 0, "max_capture_ip_length": 0, "udp_gso_aggregates": 0,
              "invalid_frames": 0}
    ready, stop = Path(str(args.output)+".ready"), Path(str(args.output)+".stop")
    with Path(str(args.output)+".pcap").open("wb") as pcap, socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
        sock.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        pcap.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        sock.bind((args.interface, 0)); sock.settimeout(0.1)
        ready.touch()
        deadline = time.monotonic()+120
        while not stop.exists():
            if time.monotonic() >= deadline:
                raise SystemExit("capture exceeded its private fixture deadline")
            try:
                capture = sock.recv(VNET_HDR.size + ETHERNET_HEADER + 65535)
            except socket.timeout:
                continue
            if len(capture) < VNET_HDR.size:
                counts["invalid_frames"] += 1
                continue
            _, gso_type, gso_header_length, gso_size, _, _ = VNET_HDR.unpack_from(capture)
            frame = capture[VNET_HDR.size:]
            if len(frame) < 34 or frame[12:14] != b"\x08\x00": continue
            packet = frame[14:]
            if packet[0] >> 4 != 4 or packet[9] != 17 or {packet[12:16], packet[16:20]} != peers: continue
            length, flags = struct.unpack_from("!H", packet, 2)[0], struct.unpack_from("!H", packet, 6)[0]
            stamp = time.time_ns()
            pcap.write(struct.pack("<IIII", stamp//1_000_000_000, stamp%1_000_000_000//1000, len(frame), len(frame)))
            pcap.write(frame)
            counts["packets"] += 1
            fragmented = bool(flags & 0x3fff)
            counts["fragmented"] += fragmented
            counts["max_capture_ip_length"] = max(counts["max_capture_ip_length"], length)
            ip_header_length = (packet[0] & 15) * 4
            largest = None
            if 20 <= ip_header_length <= length <= len(packet):
                largest = largest_segment_ip_length(length, ip_header_length, fragmented,
                                                    gso_type, gso_header_length, gso_size)
            if largest is None:
                counts["invalid_frames"] += 1
            else:
                counts["udp_gso_aggregates"] += gso_type == VIRTIO_NET_HDR_GSO_UDP_L4
                counts["over_1280"] += largest > 1280
                counts["max_ip_length"] = max(counts["max_ip_length"], largest)
            counts["uplink" if packet[12:16] == ipaddress.IPv4Address("10.46.1.2").packed else "downlink"] += 1
    passed = (counts["uplink"] > 0 and counts["downlink"] > 0 and not counts["fragmented"]
              and not counts["over_1280"] and not counts["invalid_frames"])
    args.output.write_text(json.dumps(dict(status="PASS" if passed else "FAIL", **counts))+"\n")
    print(args.output.read_text(), end="", flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
