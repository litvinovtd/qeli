#!/usr/bin/env python3
"""Verify Direct Peer UDP observation and data after Linux WAN handovers."""

import json
from pathlib import Path
import re
import socket
import sys
import tempfile
import time

from p2p_profile_auto_nat import NatFixture
from p2p_profile_auto_netns import ECHO, ECHO_PORT, FLOW, RELAY_PORT, TUN, run, wait


WAN2 = "198.18.30.2"
REMAPPED_PORT = 62132


class WanHandover(NatFixture):
    client_names = ("a", "b")
    peer_disabled = set()

    def __init__(self, work, binary, router_binary):
        super().__init__(work, binary, "udp", False)
        for node in ("c", "d"):
            del self.ips[node], self.private[node], self.names[node], self.names[f"n{node}"]
        self.names["n2"] = self.names["r"] + "2"
        self.router_binary = router_binary

    def setup(self):
        super().setup()
        self.link("n2", "wan", WAN2, "r", "to_n2", "198.18.30.1")
        self.link("a", "wan2", "192.168.39.2", "n2", "lan", "192.168.39.1")
        run("ip", "-n", self.names["n2"], "route", "add", "default", "via", "198.18.30.1")
        run(*self.ns("n2", "sysctl", "-qw", "net.ipv4.ip_forward=1"))
        run(*self.ns("n2", "nft", "-f", "-"), input=f"""
table ip peer_nat {{
    chain to_wan {{ type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" ip saddr 192.168.39.2 snat to {WAN2};
    }}
    chain allow_flows {{ type filter hook forward priority filter; policy drop;
        ct state established,related accept;
        iifname "lan" oifname "wan" accept;
    }}
    chain protect_gateway {{ type filter hook input priority filter; policy accept;
        iifname "wan" ip daddr {WAN2} udp dport 1024-65535 drop;
        iifname "wan" ip daddr {WAN2} tcp dport 1024-65535 drop;
    }}
}}
""")
        run("ip", "-n", self.names["a"], "route", "add", "default",
            "via", "192.168.39.1", "dev", "wan2", "metric", "200")
        for dev in ("all", "wan", "wan2"):
            run(*self.ns("a", "sysctl", "-qw", f"net.ipv4.conf.{dev}.rp_filter=0"))

    def start(self, node, label, *args, **env):
        if label == "server":
            config = self.work / "server.conf"
            config.write_text(config.read_text().replace("bind.transport = udp", "bind.transport = udp\nroaming.enabled = true"))
        if label in self.client_names:
            config = self.work / f"{label}.conf"
            text = config.read_text().replace("[logging]", "peer_direct_idle = true\n[logging]")
            if node == "a":
                text = text.replace("proto = udp", "proto = udp\nroaming = required")
                if self.router_binary:
                    args = (self.router_binary, *args[2:])
            config.write_text(text)
            config.chmod(0o600)
        return super().start(node, label, *args, **env)

    def committed(self, interface):
        log = (self.work / "a.log").read_text()
        return len(re.findall(rf"UDP make-before-break committed candidate \d+ \(linux-if{interface}\)", log))

    def move(self, old, new, old_gateway, new_gateway):
        ip = ("ip", "-n", self.names["a"])
        interface = json.loads(run(*ip, "-j", "link", "show", new).stdout)[0]["ifindex"]
        previous_commits = self.committed(interface)
        run(*ip, "link", "set", new, "up")
        run(*ip, "route", "replace", "default", "via", new_gateway, "dev", new, "metric", "50")
        run(*ip, "route", "del", "default", "via", old_gateway, "dev", old, check=False)
        wait(lambda: self.committed(interface) > previous_commits, 35, f"main tunnel did not commit on {new}")
        run(*ip, "link", "set", old, "down")

    def remap_wan1(self):
        # Routed marks used by OpenWrt policies must not match Qeli's socket mark.
        # Leave the low byte available, and scope the conflicting default to WAN1.
        ip = ("ip", "-n", self.names["a"], "-4")
        run(*ip, "link", "set", "wan", "up")
        run(*ip, "route", "add", "table", "206", "default", "dev", "wan")
        for bit in range(8, 32):
            mask = f"{1 << bit:#x}"
            run(*ip, "rule", "add", "pref", str(904 + bit), "oif", "wan",
                "fwmark", f"{mask}/{mask}", "lookup", "206")
        # The same public port is visible to the observer and the peer.
        # Match the observation header so the main UDP session stays untouched.
        run(*self.ns("na", "nft", "-f", "-"), input=f"""
table ip peer_port_rewrite {{
    chain to_peer_and_observer {{ type nat hook postrouting priority 95; policy accept;
        oifname "wan" ip daddr {self.ips['b']} meta l4proto udp snat to {self.ips['a']}:{REMAPPED_PORT};
        oifname "wan" ip daddr {self.ips['s']} udp dport {RELAY_PORT} @th,64,32 0x51504f31 snat to {self.ips['a']}:{REMAPPED_PORT};
    }}
}}
""")

    def server_pair(self):
        with socket.socket(socket.AF_UNIX) as control:
            control.settimeout(4)
            control.connect(str(self.work / "control.sock"))
            control.sendall(b'{"cmd":"peer-stats","profile":"pair","peer_offset":0}\n')
            with control.makefile("rb") as stream:
                reply = json.loads(stream.readline(262144))
        assert reply["ok"], reply
        return next((pair for pair in json.loads(reply["message"])["pairs"] if pair["status"] == "authorized"), {})

    def direct_udp(self, identities, outer, remapped=False):
        start = time.monotonic()
        before_seq = self.flow("pair").get("seq", 0)
        baseline = {}

        def check():
            pair = self.server_pair()
            endpoint = next((end for end in pair.get("endpoints", ()) if end["user"] == "a"), {})
            announced = endpoint.get("announced_endpoint") or ""
            observed = endpoint.get("observed_udp_endpoint")
            if not announced.startswith(f"{outer}:"):
                return None
            if remapped and (observed != f"{outer}:{REMAPPED_PORT}" or announced == observed):
                return None
            a = self.peers("a").get(identities["b"][0], {})
            b = self.peers("b").get(identities["a"][0], {})
            if a.get("path") != "udp" or b.get("path") != "udp":
                return None
            counters = (a["udp_tx_bytes"], b["udp_tx_bytes"])
            old = baseline.setdefault((pair["id"], a["peer_id"], b["peer_id"]), counters)
            if min(x - y for x, y in zip(counters, old, strict=True)) >= 4096:
                flow = self.flow("pair")
                if flow.get("seq", 0) > before_seq + 2:
                    return {"seconds": round(time.monotonic() - start, 3), "announced": announced,
                            "observed": observed, "tcp_probe": flow, "udp_tx_bytes": counters}
            return None

        try:
            return wait(check, 55, f"direct UDP did not carry traffic on {outer}")
        except RuntimeError as error:
            raise RuntimeError(f"{error}; server pair: {self.server_pair()}") from error

    def verify(self):
        self.setup()
        self.configure()
        clients = self.processes[-2:]
        identities = {n: wait(lambda: self.identity(n), 25, f"{n} tunnel did not come up") for n in self.client_names}
        self.start("b", "echo", sys.executable, "-u", "-c", ECHO, identities["b"][0], str(ECHO_PORT))
        wait(lambda: "READY" in (self.work / "echo.log").read_text(), 6, "echo listener did not start")
        flow = self.start("a", "flow-pair", sys.executable, "-u", "-c", FLOW, identities["b"][0], str(ECHO_PORT))
        initial = self.direct_udp(identities, self.ips["a"])
        self.move("wan", "wan2", "192.168.31.1", "192.168.39.1")
        secondary = self.direct_udp(identities, WAN2)
        self.remap_wan1()
        self.move("wan2", "wan", "192.168.39.1", "192.168.31.1")
        restored = self.direct_udp(identities, self.ips["a"], remapped=True)
        assert flow.poll() is None and all(client.poll() is None for client in clients)
        assert initial["tcp_probe"]["port"] == secondary["tcp_probe"]["port"] == restored["tcp_probe"]["port"]
        assert all(self.identity(name) == identities[name] for name in identities)
        for name in identities:
            run(*self.ns(name, "iptables", "-C", "OUTPUT", "-j", "QELI_KS_" + TUN))
        return {"initial_wan": initial, "secondary_wan": secondary, "restored_wan": restored,
                "same_tcp_connection": True, "same_tuns": True, "kill_switch": True}


def main():
    binary = Path(sys.argv[1]).resolve()
    router_binary = str(Path(sys.argv[2]).resolve()) if len(sys.argv) > 2 else None
    with tempfile.TemporaryDirectory(prefix="qeli-direct-wan-") as directory:
        fixture = WanHandover(Path(directory), binary, router_binary)
        try:
            print(json.dumps(fixture.verify(), sort_keys=True), flush=True)
        except Exception:
            for name in ("a", "b", "server"):
                log = fixture.work / f"{name}.log"
                if log.is_file():
                    print(f"{name}:\n" + "\n".join(log.read_text().splitlines()[-12:]), file=sys.stderr)
            raise
        finally:
            fixture.close()


if __name__ == "__main__":
    main()
