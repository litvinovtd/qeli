#!/usr/bin/env python3
"""Verify routed Linux LANs across direct UDP, direct TCP and the server."""
import json
from itertools import combinations
import os
from pathlib import Path
import re
import signal
import sys
import tempfile
import time

from p2p_profile_auto_netns import ECHO, ECHO_PORT, FLOW, Fixture, IPS, TUN, run, wait
from p2p_profile_auto_nat import NatFixture

NETWORKS = {"a": "192.168.10.0/24", "b": "192.168.20.0/24"}
HOSTS = {"a": "192.168.10.10", "b": "192.168.20.10"}


class LanFixture(Fixture):
    def __init__(self, work, binary, primary, overlap, offices="ab"):
        super().__init__(work, binary, primary)
        self.overlap = overlap
        self.networks = {name: f"192.168.{10 * index}.0/24" for index, name in enumerate(offices, 1)}
        self.hosts = {name: network.replace(".0/24", ".10") for name, network in self.networks.items()}
        self.names.update({f"h{name}": f"{self.names[name]}h" for name in offices})

    def setup(self):
        hosts = {self.names.pop("h" + name): name for name in self.hosts}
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
            router = self.hosts[gateway].rsplit(".", 1)[0] + ".1"
            for ns, dev, address in [(namespace, "eth0", self.hosts[gateway]),
                                     (self.names[gateway], "lan", router)]:
                run("ip", "-n", ns, "addr", "add", f"{address}/24", "dev", dev)
                run("ip", "-n", ns, "link", "set", dev, "up")
            run("ip", "-n", namespace, "route", "add", "default", "via", router)

    def setup_wan(self):
        super().setup()

    def start(self, node, label, *args, **env):
        if label == "server":
            server = self.work / "server.conf"
            with server.open("a") as profile:
                profile.write("routing.peer_direct_lan = true\n")
                # The pool must reserve the office IPs before dynamic clients log in.
                for index, name in enumerate(self.networks, 41):
                    profile.write(f"pool.reservation.{name} = 10.77.0.{index}\n")
            users = self.work / "users.conf"
            content = users.read_text()
            for name, network in self.networks.items():
                marker = f"[user:{name}]"
                assert marker in content
                routes = "\n".join(f"route = {cidr}" for peer, cidr in self.networks.items() if peer != name)
                content = content.replace(marker, f"{marker}\nclient_subnet = {network}\n{routes}", 1)
            if self.overlap:
                content = content.replace("[user:c]", "[user:c]\nclient_subnet = 192.168.10.128/25", 1)
            users.write_text(content)
        elif label in self.networks:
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


class OfficeMesh(LanFixture):
    peer_disabled = set()

    def __init__(self, work, binary, primary, size, dual):
        self.client_names = tuple("abcdef"[:size])
        self.dual = dual
        super().__init__(work, binary, primary, False, self.client_names)

    def start(self, node, label, *args, **env):
        if self.dual and label == "server":
            with (self.work / "server.conf").open("a") as profile:
                profile.write("tun.ip_mode = dual\ntun.ipv6_address = fd77::1\n"
                              "pool.ipv6.cidr = fd77::/120\nrouting.ipv6.mode = manual\n")
        if self.dual and label in self.client_names:
            profile = self.work / f"{label}.conf"
            profile.write_text(profile.read_text().replace("ipv6 = off", "ipv6 = required"))
        return super().start(node, label, *args, **env)

    def verify_mesh(self):
        self.setup()
        self.configure()
        names = self.client_names
        pairs = tuple(combinations(names, 2))
        identities = {name: wait(lambda: self.identity(name), 20, f"VPN IP for {name}") for name in names}
        for name in names:
            run(*self.ns(name, "iptables", "-C", "OUTPUT", "-j", "QELI_KS_" + TUN))
        flows = {}
        checked_echo = ECHO.replace("sock, _ = listener.accept()", "sock, addr = listener.accept()\n"
                                    "        print('ACCEPT', addr[0], flush=True)")
        for name in names[1:]:
            self.start("h" + name, "echo-" + name, sys.executable, "-u", "-c", checked_echo,
                       self.hosts[name], str(ECHO_PORT))
            wait(lambda: "READY" in (self.work / f"echo-{name}.log").read_text(), 6, "LAN listener")

        # Add one pair later to exercise discovery while the other offices stay connected.
        late = pairs[-1]

        def start_flow(a, b):
            self.start("h" + a, f"flow-{a}{b}", sys.executable, "-u", "-c", FLOW,
                       self.hosts[b], str(ECHO_PORT))
            flows[a, b] = wait(lambda: self.flow(a + b), 20, f"relayed flow {a}{b}")
            assert f"ACCEPT {self.hosts[a]}" in (self.work / f"echo-{b}.log").read_text()

        def path(a, b, mode):
            counter = f"{mode}_tx_bytes" if mode != "server" else "relay_admitted_bytes"
            results = [self.peers(src).get(identities[dst][0], {}) for src, dst in ((a, b), (b, a))]
            return all(row.get("path") == mode and row.get(counter, 0) > 32768 for row in results)

        for a, b in pairs[:-1]:
            start_flow(a, b)
        wait(lambda: all(path(a, b, "udp") for a, b in pairs[:-1]), 85, "initial office mesh UDP")
        print(json.dumps({"offices": len(names), "initial_direct_udp_pairs": len(pairs) - 1}), flush=True)

        self.cut("udp", True)
        wait(lambda: path("a", "b", "tcp"), 22, "only pair ab uses TCP")
        self.cut("tcp", True)
        wait(lambda: path("a", "b", "server"), 15, "only pair ab uses relay")
        if isinstance(self, NatOfficeMesh):
            wait(lambda: identities["b"][0] not in self.peers("a"), 24, "ab retires its unavailable grant")
        assert all(path(a, b, "udp") for a, b in pairs[:-1] if (a, b) != ("a", "b"))
        start_flow(*late)
        wait(lambda: path(*late, "udp"), 20, "new pair while ab relies on relay")
        self.cut("udp", False)
        self.cut("tcp", False)
        wait(lambda: all(path(a, b, "udp") for a, b in pairs), 40, "complete office mesh UDP")
        assert all(self.identity(name) == identities[name] for name in names)
        for (a, b), initial in flows.items():
            current = self.flow(a + b)
            assert current["port"] == initial["port"] and current["seq"] > initial["seq"] + 10
            accepted = re.findall(r"^ACCEPT (.+)$", (self.work / f"echo-{b}.log").read_text(), re.M)
            assert accepted.count(self.hosts[a]) == 1

        if self.dual:
            def ipv6_lease(name):
                links = json.loads(run("ip", "-n", self.names[name], "-j", "-6", "addr", "show", "dev", TUN).stdout)
                return next(row["local"] for row in links[0]["addr_info"] if row["local"].startswith("fd77:"))

            a6, b6 = (ipv6_lease(name) for name in "ab")
            self.start("a", "ipv6", "ping", "-6", "-i", "0.2", "-c", "150", b6)
            wait(lambda: self.peers("a").get(b6, {}).get("udp_tx_bytes", 0) > 512 and
                 self.peers("b").get(a6, {}).get("udp_rx_bytes", 0) > 512,
                 28, "IPv6 addresses stay direct with IPv4 LAN grants")
            assert path("a", "b", "udp")

        print(json.dumps({"offices": len(names), "direct_udp_pairs": len(pairs),
                          "neighbors_per_office": len(names) - 1, "pair_ab_failover": ["udp", "tcp", "server", "udp"],
                          "other_offices_retained_paths": True, "same_app_tcp": True,
                          "source_addresses_preserved": True, "ipv6_peer_direct": self.dual,
                          "nat_gateways": len(getattr(self, "private", ()))}), flush=True)


class NatOfficeMesh(OfficeMesh):
    link = NatFixture.link

    def setup_wan(self):
        self.forward_tcp = True
        self.private = {name: f"172.30.{index}.2" for index, name in enumerate(self.client_names, 31)}
        self.names.update({f"n{name}": f"qp{os.getpid():x}n{name}" for name in self.private})
        NatFixture.setup(self)


if __name__ == "__main__":
    primary = sys.argv[2] if len(sys.argv) > 2 else "tcp"
    assert primary in ("tcp", "udp")
    variant = sys.argv[3:]
    assert variant in ([], ["overlap"], ["nat"], ["five"], ["five-nat"], ["six-dual"])
    fixture_class = NatLanFixture if variant == ["nat"] else LanFixture
    with tempfile.TemporaryDirectory(prefix="qeli-direct-lan-") as directory:
        args = (Path(directory), Path(sys.argv[1]).resolve(), primary)
        if variant in (["five"], ["five-nat"], ["six-dual"]):
            dual = variant == ["six-dual"]
            for name, address in (("e", "198.18.26.2"), ("f", "198.18.27.2")):
                if name != "f" or dual:
                    IPS[name] = address
            mesh = NatOfficeMesh if variant == ["five-nat"] else OfficeMesh
            fixture = mesh(*args, 6 if dual else 5, dual)
            verify = fixture.verify_mesh
        else:
            fixture = fixture_class(*args, variant == ["overlap"])
            verify = fixture.verify_lan
        try:
            verify()
        except Exception:
            for log in sorted(Path(directory).glob("*.log")):
                print(log.name, log.read_text().splitlines()[-8:], file=sys.stderr)
            raise
        finally:
            fixture.close()
