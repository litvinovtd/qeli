#!/usr/bin/env python3
"""Verify routed Linux LANs across direct UDP, direct TCP and the server."""
import json
import os
from pathlib import Path
import re
import signal
import sys
import tempfile
import time

import p2p_profile_auto_netns as base
from p2p_profile_auto_netns import ECHO, ECHO_PORT, FLOW, Fixture, IPS, TUN, run, wait
from p2p_profile_auto_nat import NatFixture

NETWORKS = {"a": "192.168.10.0/24", "b": "192.168.20.0/24"}
HOSTS = {"a": "192.168.10.10", "b": "192.168.20.10"}


class LanFixture(Fixture):
    def __init__(self, work, binary, primary, overlap):
        super().__init__(work, binary, primary)
        self.overlap = overlap
        self.names.update({f"h{name}": f"{self.names[name]}h" for name in "ab"})

    def setup(self):
        hosts = {self.names.pop("h" + name): name for name in "ab"}
        try:
            self.setup_wan()
        finally:
            self.names.update({"h" + name: ns for ns, name in hosts.items()})
        for namespace, gateway in hosts.items():
            run("ip", "netns", "add", namespace)
            self.created.append(namespace)
            run("ip", "-n", namespace, "link", "set", "lo", "up")
            run("ip", "link", "add", "lan", "netns", self.names[gateway], "type", "veth",
                "peer", "name", "eth0", "netns", namespace)
            router = HOSTS[gateway].rsplit(".", 1)[0] + ".1"
            for ns, dev, address in [(namespace, "eth0", HOSTS[gateway]),
                                     (self.names[gateway], "lan", router)]:
                run("ip", "-n", ns, "addr", "add", f"{address}/24", "dev", dev)
                run("ip", "-n", ns, "link", "set", dev, "up")
            run("ip", "-n", namespace, "route", "add", "default", "via", router)

    def setup_wan(self):
        super().setup()

    def configure(self):
        def fixed_address(*args, **kwargs):
            if args[:2] == (self.binary, "add-client") and args[2] in NETWORKS:
                address = "10.77.0.41" if args[2] == "a" else "10.77.0.42"
                args = (*args, "--static-ip", address)
            return run(*args, **kwargs)

        base.run = fixed_address
        try:
            super().configure()
        finally:
            base.run = run

    def start(self, node, label, *args, **env):
        if label == "server":
            server = self.work / "server.conf"
            with server.open("a") as profile:
                profile.write("routing.peer_direct_lan = true\n")
            users = self.work / "users.conf"
            content = users.read_text()
            for name, peer in (("a", "b"), ("b", "a")):
                marker = f"[user:{name}]"
                assert marker in content
                content = content.replace(marker, f"{marker}\nclient_subnet = {NETWORKS[name]}\n"
                                          f"route = {NETWORKS[peer]}", 1)
            if self.overlap:
                content = content.replace("[user:c]", "[user:c]\nclient_subnet = 192.168.10.128/25", 1)
            users.write_text(content)
        elif label in NETWORKS:
            client = self.work / f"{label}.conf"
            content = client.read_text()
            client.write_text(content.replace("[logging]", "forward = true\n[logging]"))
        result = super().start(node, label, *args, **env)
        if label == "server":
            self.server = result
        return result

    def counters(self):
        data = json.loads(run(*self.ns("r", "nft", "-j", "list", "table", "ip", "office")).stdout)
        return {entry["counter"]["name"]: entry["counter"]["bytes"]
                for entry in data["nftables"] if "counter" in entry}

    def configure_counters(self):
        a, b, server = (IPS[name] for name in "abs")
        run(*self.ns("r", "nft", "-f", "-"), input=f"""
table ip office {{
    counter udp_direct {{ }}
    counter tcp_direct {{ }}
    counter relay {{ }}
    chain forward {{ type filter hook forward priority -110; policy accept;
        ip saddr {a} ip daddr {b} meta l4proto udp counter name udp_direct;
        ip saddr {a} ip daddr {b} meta l4proto tcp counter name tcp_direct;
        ip saddr {a} ip daddr {server} counter name relay;
    }}
}}
""")

    def verify_lan(self):
        self.setup()
        self.configure()
        self.configure_counters()
        identities = {name: wait(lambda: self.identity(name), 20, "gateway has no VPN IP") for name in "ab"}
        for name in identities:
            run(*self.ns(name, "iptables", "-C", "OUTPUT", "-j", "QELI_KS_" + TUN))
        checked_echo = ECHO.replace("sock, _ = listener.accept()", "sock, addr = listener.accept()\n"
                                    "        print('ACCEPT', addr[0], flush=True)")
        self.start("hb", "lan-echo", sys.executable, "-u", "-c", checked_echo, HOSTS["b"], str(ECHO_PORT))
        log = self.work / "lan-echo.log"
        wait(lambda: "READY" in log.read_text(), 6, "LAN echo listener")
        self.start("ha", "flow-lan", sys.executable, "-u", "-c", FLOW, HOSTS["b"], str(ECHO_PORT))
        flow = wait(lambda: self.flow("lan"), 20, "LAN flow via relay")
        assert f"ACCEPT {HOSTS['a']}" in log.read_text()
        addr = identities["b"][0]

        def sample(label, route, timeout=48):
            begin = time.monotonic()
            before = self.flow("lan")["seq"]
            if route != "relay":
                protocol = route.split("_")[0]
                wait(lambda: self.peers("a").get(addr, {}).get("path") == protocol, timeout, label)
            counters = self.counters()
            wait(lambda: self.flow("lan")["seq"] > before + 15 and
                 self.counters()[route] - counters[route] > 32768, timeout, label + " payload")
            now = self.counters()
            assert self.flow("lan")["port"] == flow["port"]
            assert all(self.identity(name) == identities[name] for name in identities)
            print(json.dumps({"case": label, "path": route,
                              "seconds": round(time.monotonic() - begin, 3),
                              "bytes": {key: now[key] - counters[key] for key in now},
                              "lan_source_retained": True, "app_tcp_retained": True,
                              "tun_retained": True}), flush=True)

        if self.overlap:
            # Wait out the startup hold before requiring that the overlap stays on relay.
            time.sleep(34)
            sample("overlapping_prefix", "relay", 15)
            assert self.counters()["udp_direct"] == 0 and self.counters()["tcp_direct"] == 0
            return

        sample("direct_udp", "udp_direct")
        self.cut("udp", True)
        sample("udp_blocked", "tcp_direct", 18)
        self.cut("tcp", True)
        wait(lambda: self.peers("a").get(addr, {}).get("path") == "server", 12, "relay after both blocks")
        sample("both_blocked", "relay", 15)
        self.cut("udp", False)
        self.cut("tcp", False)
        sample("udp_restored", "udp_direct", 20)
        config = self.work / "server.conf"
        config.write_text(config.read_text().replace("routing.peer_direct_lan = true",
                                                     "routing.peer_direct_lan = false"))
        self.server.send_signal(signal.SIGHUP)
        wait(lambda: self.peers("a").get(addr, {}).get("path") != "udp", 32, "LAN revoke")
        sample("revoked_lan", "relay", 15)
        assert re.findall(r"^ACCEPT.+", log.read_text(), re.M) == [f"ACCEPT {HOSTS['a']}"]


class NatLanFixture(LanFixture):
    link = NatFixture.link

    def setup_wan(self):
        self.forward_tcp = True
        self.private = {"a": "192.168.31.2", "b": "192.168.32.2"}
        self.names.update({f"n{name}": f"qp{os.getpid():x}n{name}" for name in self.private})
        NatFixture.setup(self)


if __name__ == "__main__":
    primary = sys.argv[2] if len(sys.argv) > 2 else "tcp"
    assert primary in ("tcp", "udp")
    variant = sys.argv[3:]
    assert variant in ([], ["overlap"], ["nat"])
    fixture_class = NatLanFixture if variant == ["nat"] else LanFixture
    with tempfile.TemporaryDirectory(prefix="qeli-direct-lan-") as directory:
        fixture = fixture_class(Path(directory), Path(sys.argv[1]).resolve(), primary, variant == ["overlap"])
        try:
            fixture.verify_lan()
        except Exception:
            for log in sorted(Path(directory).glob("*.log")):
                print(log.name, log.read_text().splitlines()[-8:], file=sys.stderr)
            raise
        finally:
            fixture.close()
