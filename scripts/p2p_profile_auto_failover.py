#!/usr/bin/env python3
"""Verify fallback when ordinary UDP probes survive but direct payload is lost."""
import json
from pathlib import Path
import sys
import tempfile
import time

from p2p_profile_auto_netns import ECHO, ECHO_PORT, FLOW, Fixture, IPS, TUN, run, wait

UDP_ECHO = """
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((sys.argv[1], 29612))
    print('READY', flush=True)
    while True:
        body, sender = sock.recvfrom(2048)
        sock.sendto(body, sender)
"""
UDP_SAMPLE = """
import json, select, socket, struct, sys, time
from pathlib import Path
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.connect((sys.argv[1], 29612))
    sock.setblocking(False)
    counts = dict(small=0, large=0, small_sent=0, large_sent=0, small_expired=0, large_expired=0)
    seq = 0
    pending = {}
    next_send = time.monotonic()
    next_report = next_send
    while True:
        now = time.monotonic()
        if now >= next_send:
            try:
                mode = Path(sys.argv[2]).read_text().strip()
            except FileNotFoundError:
                mode = ''
            sizes = [('small', 800), ('large', 900)]
            if mode:
                sizes = [item for item in sizes if item[0] == mode]
            for kind, size in sizes:
                seq += 1
                body = struct.pack('!I',seq) + bytes([seq % 251]) * (size - 4)
                try:
                    sock.send(body)
                except OSError:
                    continue
                counts[kind + '_sent'] += 1
                pending[seq] = (kind, body, now + 0.6)
            next_send = now + 0.08
        if select.select([sock], [], [], 0.025)[0]:
            try:
                body = sock.recv(2048)
            except OSError:
                body = b''
            if len(body) >= 4:
                match = pending.pop(struct.unpack('!I', body[:4])[0], None)
                if match is not None:
                    kind, expected, _ = match
                    if body != expected:
                        raise RuntimeError('incorrect echo payload')
                    counts[kind] += 1
        for key, (kind, _, expiry) in list(pending.items()):
            if now > expiry:
                counts[kind + '_expired'] += 1
                del pending[key]
        if now >= next_report:
            print(json.dumps(counts), flush=True)
            next_report = now + 0.15
"""


class Audit(Fixture):
    def filter_links(self, name, matches):
        body = "\n".join(f"{rule} counter name lost drop;" for rule in matches)
        run(*self.ns("r", "nft", "-f", "-"), input=f"""
table ip {name} {{
    counter lost {{ }}
    chain select_traffic {{ type filter hook forward priority -100; policy accept;
        {body}
    }}
}}
""")

    def remove_filter(self, name):
        run(*self.ns("r", "nft", "delete", "table", "ip", name))

    def dropped(self, name):
        rows = json.loads(run(*self.ns("r", "nft", "-j", "list", "table", "ip", name)).stdout)
        return next(row["counter"]["packets"] for row in rows["nftables"] if "counter" in row)

    def sample(self):
        try:
            return json.loads((self.work / "sample.log").read_text().splitlines()[-1])
        except (OSError, ValueError, IndexError):
            return {}

    def verify(self):
        self.setup()
        self.configure()
        ids = wait(lambda: current if all((current := {name: self.identity(name) for name in "abcd"}).values()) else None,
                   25, "all dynamic leases")
        for name in "abc":
            run(*self.ns(name, "iptables", "-C", "OUTPUT", "-j", "QELI_KS_" + TUN))
        for name in "bc":
            self.start(name, f"echo-{name}", sys.executable, "-u", "-c", ECHO, ids[name][0], str(ECHO_PORT))
            wait(lambda: "READY" in (self.work / f"echo-{name}.log").read_text(), 6, "TCP echo listener")
            flow = FLOW.replace(".digest() * 128", ".digest() * 16") if name == "b" else FLOW
            self.start("a", f"flow-{name}", sys.executable, "-u", "-c", flow, ids[name][0], str(ECHO_PORT))
        self.start("b", "udp", sys.executable, "-u", "-c", UDP_ECHO, ids["b"][0])
        wait(lambda: "READY" in (self.work / "udp.log").read_text(), 6, "UDP echo listener")
        small_only = self.work / "small-only"
        self.start("a", "sample", sys.executable, "-u", "-c", UDP_SAMPLE, ids["b"][0], str(small_only))
        first = {name: wait(lambda: self.flow(name), 20, "TCP flow") for name in "bc"}

        def direct(name):
            return self.peers("a").get(ids[name][0], {}).get("path")

        def useful(route, seconds=25):
            before = self.sample()
            started = time.monotonic()
            wait(lambda: direct("b") == route and direct("c") == "udp"
                 and self.sample().get("large", 0) > before.get("large", 0) + 10, seconds, route)
            return round(time.monotonic() - started, 3)

        def same_flows():
            return all(self.flow(name).get("port") == first[name]["port"] for name in "bc")

        def same_interfaces():
            return all(self.identity(name) == ids[name] for name in ids)

        useful("udp")
        a_to_b = f'ip saddr {IPS["a"]} ip daddr {IPS["b"]}'
        b_to_a = f'ip saddr {IPS["b"]} ip daddr {IPS["a"]}'
        self.filter_links("blackhole_size", [f"{a_to_b} meta l4proto udp ip length > 940"])
        started = time.monotonic()
        def counts_b():
            return self.peers("a").get(ids["b"][0], {})
        before = self.sample()
        initial_peer = counts_b()
        wait(lambda: self.sample().get("large", 0) > before.get("large", 0) + 10
             and counts_b().get("tcp_tx_bytes", 0) > initial_peer.get("tcp_tx_bytes", 0)
             and counts_b().get("udp_tx_bytes", 0) > initial_peer.get("udp_tx_bytes", 0)
             and direct("c") == "udp", 25, "small UDP and large fallback both make progress")
        selective = round(time.monotonic() - started, 3)
        small_only.write_text("small")
        try:
            before = self.sample()
            wait(lambda: direct("b") == "udp" and self.sample().get("small", 0) > before.get("small", 0) + 18,
                 8, "smaller packets in the failed band use UDP after the last large send drains")
            before = self.sample()
            udp_before = counts_b().get("udp_tx_bytes", 0)
            tcp_before = counts_b().get("tcp_tx_bytes", 0)
            # Run beyond the old ten-probe cycle. A size failure must not retire the lane.
            short_until = time.monotonic() + 14
            while time.monotonic() < short_until:
                assert direct("b") == "udp", counts_b()
                time.sleep(0.2)
            assert self.sample().get("small", 0) > before.get("small", 0) + 25
            assert counts_b().get("udp_tx_bytes", 0) > udp_before + 25 * 800
            assert counts_b().get("tcp_tx_bytes", 0) == tcp_before
            after = self.sample()
            delta = {key: after[key] - before[key] for key in after}
            assert delta["large_sent"] <= 1, delta
        finally:
            small_only.unlink()
        wire_drops = self.dropped("blackhole_size")
        assert wire_drops > 0
        self.remove_filter("blackhole_size")
        small_only.write_text("large")
        try:
            before = counts_b().get("udp_tx_bytes", 0)
            first_recovery = useful("udp")
            wait(lambda: counts_b().get("udp_tx_bytes", 0) > before + 9000,
                 12, "large application packets return to UDP")
        finally:
            small_only.unlink()
        self.filter_links("loss_peer_udp", [f"{a_to_b} meta l4proto udp"])
        tcp = useful("tcp")
        self.filter_links("loss_peer_tcp", [f"{b_to_a} meta l4proto tcp"])
        relay = useful("server")
        assert self.dropped("loss_peer_udp") > 0 and self.dropped("loss_peer_tcp") > 0
        for name in ("loss_peer_udp", "loss_peer_tcp"):
            self.remove_filter(name)
        restored = useful("udp")
        assert same_flows() and same_interfaces()
        print(json.dumps({
            "selective_loss": {"fallback_to_tcp_seconds": selective,
                               "returned_to_udp_seconds": first_recovery,
                               "echoes_during_filter": delta, "wire_drops": wire_drops},
            "asymmetric_loss": {"tcp_seconds": tcp, "server_seconds": relay,
                                "udp_recovery_seconds": restored, "same_tcp_and_tun": True},
        }), flush=True)

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="qeli-peer-switch-audit-") as directory:
        fixture = Audit(Path(directory), Path(sys.argv[1]).resolve(), "tcp")
        try:
            fixture.verify()
        except Exception:
            for path in sorted(Path(directory).glob("*.log")):
                print(path.name, path.read_text().splitlines()[-8:], file=sys.stderr)
            raise
        finally:
            fixture.close()
