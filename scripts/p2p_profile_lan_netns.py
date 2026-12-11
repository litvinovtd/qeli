#!/usr/bin/env python3
"""Verify routed Linux LANs across direct UDP, direct TCP and the server."""
import json
from itertools import combinations
import os
from pathlib import Path
import re
import signal
import socket
import sys
import tempfile
import time

from p2p_profile_auto_netns import ECHO, ECHO_PORT, FLOW, Fixture, IPS, TUN, run, wait
from p2p_profile_auto_nat import NatFixture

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
                # The pool must reserve the gateway IPs before dynamic clients log in.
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

    def verify_direct_scope(self):
        pass

    def verify_lan(self):
        self.setup()
        self.configure()
        self.configure_counters()
        identities = {name: wait(lambda: self.identity(name), 20, "gateway has no VPN IP") for name in "ab"}
        for name in identities:
            run(*self.ns(name, "iptables", "-C", "OUTPUT", "-j", "QELI_KS_" + TUN))
        checked_echo = ECHO.replace("sock, _ = listener.accept()", "sock, addr = listener.accept()\n"
                                    "        print('ACCEPT', addr[0], flush=True)")
        self.start("hb", "lan-echo", sys.executable, "-u", "-c", checked_echo, self.hosts["b"], str(ECHO_PORT))
        log = self.work / "lan-echo.log"
        wait(lambda: "READY" in log.read_text(), 6, "LAN echo listener")
        self.start("ha", "flow-lan", sys.executable, "-u", "-c", FLOW, self.hosts["b"], str(ECHO_PORT))
        flow = wait(lambda: self.flow("lan"), 20, "LAN flow via relay")
        assert f"ACCEPT {self.hosts['a']}" in log.read_text()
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
        self.verify_direct_scope()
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
        assert re.findall(r"^ACCEPT.+", log.read_text(), re.M) == [f"ACCEPT {self.hosts['a']}"]


class NatLanFixture(LanFixture):
    link = NatFixture.link

    def setup_wan(self):
        self.forward_tcp = True
        self.private = {"a": "192.168.31.2", "b": "192.168.32.2"}
        self.names.update({f"n{name}": f"qp{os.getpid():x}n{name}" for name in self.private})
        NatFixture.setup(self)


class LargeLanFixture(NatLanFixture):
    """Two NAT gateways and a routed flow whose source and destination need V2."""

    def __init__(self, work, binary, primary, overlap):
        self.client_names = tuple("ab")
        self.peer_disabled = set()
        super().__init__(work, binary, primary, overlap)
        self.prefixes = {
            name: [f"10.{site}.{subnet}.0/24" for subnet in range(24)]
            for site, name in enumerate("ab", 101)
        }
        self.networks = {name: prefixes[-1] for name, prefixes in self.prefixes.items()}
        self.hosts = {name: network.replace(".0/24", ".10") for name, network in self.networks.items()}

    def setup(self):
        super().setup()
        for name, prefixes in self.prefixes.items():
            lines = [f"addr add {prefix.replace('.0/24', '.1/24')} dev lan" for prefix in prefixes[:-1]]
            run("ip", "-n", self.names[name], "-batch", "-", input="\n".join(lines) + "\n")

    def start(self, node, label, *args, **env):
        if label == "server":
            # The UDP session reaper must retire the stopped gateway within
            # the fixture deadline. Use the same short idle policy as IdleOfficeMesh.
            with (self.work / "server.conf").open("a") as profile:
                profile.write("perf.connection.idle_timeout_secs = 12\nobf.heartbeat.enabled = false\n")
            users = self.work / "users.conf"
            content = users.read_text()
            for name, prefixes in self.prefixes.items():
                lines = "\n".join(f"client_subnet = {prefix}" for prefix in prefixes[:-1])
                marker = f"[user:{name}]"
                content = content.replace(marker, f"{marker}\n{lines}", 1)
            users.write_text(content)
        process = super().start(node, label, *args, **env)
        if label == "b":
            self.gateway_b = process
        return process

    def verify_direct_scope(self):
        expected = {net for prefixes in self.prefixes.values() for net in prefixes}
        routes = json.loads(run(*self.ns("s", "ip", "-j", "-4", "route", "show", "table", "main")).stdout)
        installed = {route["dst"] for route in routes if route.get("dev") == "psrv0" and route.get("metric") == 42760}
        assert installed == expected, {"missing": sorted(expected - installed), "extra": sorted(installed - expected)}

        def exact_grant():
            with socket.socket(socket.AF_UNIX) as control:
                control.settimeout(4)
                control.connect(str(self.work / "control.sock"))
                control.sendall(b'{"cmd":"peer-stats","profile":"pair","peer_offset":0}\n')
                with control.makefile("rb") as reply:
                    result = json.loads(reply.readline(262144))
            assert result["ok"], result
            for row in json.loads(result["message"])["pairs"]:
                names = [entry["user"] for entry in row["endpoints"]]
                if set(names) == set(self.prefixes) and row["status"] == "authorized":
                    return row["lan"] is not None and all(
                        set(prefixes) == set(self.prefixes[name])
                        for name, prefixes in zip(names, row["lan"], strict=True)
                    )
            return False

        wait(exact_grant, 12, "server did not authorize the complete 24-prefix LAN V2 scope")
        print(json.dumps({"case": "peer_lan_v2", "prefixes_per_gateway": 24, "kernel_routes": len(installed),
                          "source_and_destination_prefix": 24}), flush=True)

    def verify_lan(self):
        super().verify_lan()
        # Model an independent route manager replacing one of the former
        # gateway routes while the lease is still live.
        foreign = self.prefixes["b"][0]
        ip = self.ns("s", "ip", "-4", "route")
        run(*ip, "del", foreign, "dev", "psrv0", "proto", "boot", "metric", "42760")
        run(*ip, "add", foreign, "dev", "psrv0", "proto", "static", "metric", "42760")
        self.gateway_b.terminate()
        self.gateway_b.wait(timeout=20)

        def remaining():
            routes = run(*self.ns("s", "ip", "-4", "-j", "route", "show", "table", "main")).stdout
            return {row["dst"]: row for row in json.loads(routes)
                    if row.get("dst") in self.prefixes["b"]}

        try:
            wait(lambda: set(remaining()) == {foreign}, 50, "unexpected routes after UDP session expiry")
        except RuntimeError as error:
            raise RuntimeError(f"{error}: {remaining()}") from error
        assert remaining()[foreign].get("protocol") == "static"
        print(json.dumps({"case": "lan_route_cleanup", "owned_removed": 23, "foreign_preserved": True}), flush=True)


class OfficeMesh(LanFixture):
    peer_disabled = set()

    def __init__(self, work, binary, primary, size, dual):
        self.client_names = tuple("abcdef"[:size])
        self.dual = dual
        super().__init__(work, binary, primary, False, self.client_names)

    def xtables_lock(self, node):
        # iptables defaults to a host-wide lock even for separate network namespaces.
        return self.work / f"{node}.xtables.lock"

    def wait_kill_switch(self, name):
        check = self.ns(name, "env", f"XTABLES_LOCKFILE={self.xtables_lock(name)}",
                        "iptables", "-w", "2", "-C", "OUTPUT", "-j", "QELI_KS_" + TUN)
        wait(lambda: run(*check, check=False).returncode == 0, 8, f"kill switch for {name}")

    def start(self, node, label, *args, **env):
        if self.dual and label == "server":
            with (self.work / "server.conf").open("a") as profile:
                profile.write("tun.ip_mode = dual\ntun.ipv6_address = fd77::1\n"
                              "pool.ipv6.cidr = fd77::/120\nrouting.ipv6.mode = manual\n")
        if self.dual and label in self.client_names:
            profile = self.work / f"{label}.conf"
            profile.write_text(profile.read_text().replace("ipv6 = off", "ipv6 = required"))
        env["XTABLES_LOCKFILE"] = str(self.xtables_lock(node))
        return super().start(node, label, *args, **env)

    def verify_mesh(self):
        self.setup()
        self.configure()
        names = self.client_names
        pairs = tuple(combinations(names, 2))
        identities = {name: wait(lambda: self.identity(name), 20, f"VPN IP for {name}") for name in names}
        for name in names:
            self.wait_kill_switch(name)
        flows = {}
        checked_echo = ECHO.replace("sock, _ = listener.accept()", "sock, addr = listener.accept()\n"
                                    "        print('ACCEPT', addr[0], flush=True)")
        for name in names[1:]:
            self.start("h" + name, "echo-" + name, sys.executable, "-u", "-c", checked_echo,
                       self.hosts[name], str(ECHO_PORT))
            wait(lambda: "READY" in (self.work / f"echo-{name}.log").read_text(), 6, "LAN listener")

        # Add one pair later to exercise discovery while the other gateways stay connected.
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
        wait(lambda: all(path(a, b, "udp") for a, b in pairs[:-1]), 85, "initial direct UDP between gateways")
        print(json.dumps({"offices": len(names), "initial_direct_udp_pairs": len(pairs) - 1}), flush=True)

        def ab_ids():
            return tuple(self.peers(src).get(identities[dst][0], {}).get("peer_id")
                         for src, dst in (("a", "b"), ("b", "a")))

        initial_ab_ids = ab_ids()
        assert all(initial_ab_ids)

        self.cut("udp", True)
        wait(lambda: path("a", "b", "tcp"), 22, "only pair ab uses TCP")
        self.cut("tcp", True)
        wait(lambda: path("a", "b", "server"), 15, "only pair ab uses relay")
        assert all(path(a, b, "udp") for a, b in pairs[:-1] if (a, b) != ("a", "b"))
        start_flow(*late)
        wait(lambda: path(*late, "udp"), 20, "new pair while ab relies on relay")
        # A previously verified subnet grant keeps its identity during fallback.
        assert ab_ids() == initial_ab_ids
        self.cut("udp", False)
        self.cut("tcp", False)
        wait(lambda: all(path(a, b, "udp") for a, b in pairs), 40, "direct UDP for all gateway pairs")
        assert ab_ids() == initial_ab_ids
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


class IdleOfficeMesh(NatOfficeMesh):
    def __init__(self, work, binary, primary):
        super().__init__(work, binary, primary, 5, False)
        self.gateways = {}

    def start(self, node, label, *args, **env):
        if label == "server":
            with (self.work / "server.conf").open("a") as profile:
                # Shorter than the 18-second LAN grant renewal interval. Idle
                # peers keep the server session active through peer control alone.
                profile.write("perf.connection.idle_timeout_secs = 12\nobf.heartbeat.enabled = false\n")
        process = super().start(node, label, *args, **env)
        if node == label and label in self.client_names:
            self.gateways[label] = process
        return process

    def verify_idle(self):
        self.setup()
        self.configure()
        names = self.client_names
        pairs = tuple(combinations(names, 2))
        addresses = {name: wait(lambda: self.identity(name), 20, f"VPN IP for {name}")[0] for name in names}
        for name in names:
            self.wait_kill_switch(name)
        for name in names[1:]:
            self.start("h" + name, "idle-echo-" + name, sys.executable, "-u", "-c", ECHO,
                       self.hosts[name], str(ECHO_PORT))
        for name in names[1:]:
            wait(lambda: "READY" in (self.work / f"idle-echo-{name}.log").read_text(), 6, "LAN listener")
        flows = [self.start("h" + a, f"flow-{a}{b}", sys.executable, "-u", "-c", FLOW,
                            self.hosts[b], str(ECHO_PORT)) for a, b in pairs]

        def direct_rows(links):
            reports = {name: self.peers(name) for name in names}
            return {(src, dst): reports[src].get(addresses[dst], {})
                    for a, b in links for src, dst in ((a, b), (b, a))}

        def all_udp(links):
            rows = direct_rows(links)
            return rows if all(row.get("path") == "udp" and row.get("udp_tx_bytes", 0) > 32768
                               for row in rows.values()) else None

        wait(lambda: all_udp(pairs), 80, "all ten LAN pairs reach direct UDP")
        for flow in flows:
            flow.terminate()
        for flow in flows:
            flow.wait(timeout=5)
        # TCP can still send FIN/RST and ACKs as the application flows close.
        time.sleep(3)
        before = wait(lambda: all_udp(pairs), 5, "stable paths before idle")
        # A session can reconnect during startup, before any direct ports
        # have been verified. Pin each TUN at the start of the idle interval.
        identities = {name: self.identity(name) for name in names}
        assert all(identities[name] and identities[name][0] == addresses[name] for name in names), identities
        payload_keys = ("udp_tx_bytes", "udp_rx_bytes", "tcp_tx_bytes", "tcp_rx_bytes", "relay_admitted_bytes")
        idle_start = time.monotonic()
        while time.monotonic() - idle_start < 70:
            current = direct_rows(pairs)
            for link, baseline in before.items():
                row = current[link]
                assert row.get("peer_id") == baseline["peer_id"] and row.get("path") == "udp", (link, row)
                assert all(row[k] == baseline[k] for k in payload_keys), (link, baseline, row)
            for name in names:
                identity = self.identity(name)
                assert identity == identities[name], (name, identities[name], identity)
            time.sleep(1)

        for a, b in pairs:
            run(*self.ns("h" + a, "ping", "-n", "-c", "1", "-W", "2", self.hosts[b]))
        def first_packets_direct():
            return all(row.get("peer_id") == before[link]["peer_id"]
                       and row.get("udp_tx_bytes", 0) > before[link]["udp_tx_bytes"]
                       and row.get("udp_rx_bytes", 0) > before[link]["udp_rx_bytes"]
                       and row.get("relay_admitted_bytes") == before[link]["relay_admitted_bytes"]
                       for link, row in direct_rows(pairs).items())
        wait(first_packets_direct, 8, "the first packet of every pair uses direct UDP after idle")
        print(json.dumps({"case": "idle", "primary": self.primary, "direct_pairs": len(pairs),
                          "idle_seconds": 70, "payload_during_idle": False,
                          "same_pairs": True, "first_packets_direct": True}), flush=True)

        # Abrupt loss exercises server-side retirement even without an explicit peer Release.
        disconnect_start = time.monotonic()
        self.gateways["b"].kill()
        self.gateways["b"].wait(timeout=5)
        survivors = tuple(name for name in names if name != "b")
        remaining = tuple(combinations(survivors, 2))
        # A dead UDP session has no EOF. With heartbeat off, allow the 12-second
        # inactivity threshold, the 30-second reaper cadence and status propagation.
        disconnect_limit = 48 if self.primary == "udp" else 23
        wait(lambda: all(addresses["b"] not in self.peers(name) for name in survivors),
             disconnect_limit, "all surviving gateways drop their pair with the disconnected gateway")
        assert all(row["peer_id"] == before[link]["peer_id"] for link, row in all_udp(remaining).items())
        print(json.dumps({"case": "peer_disconnected", "seconds": round(time.monotonic() - disconnect_start, 1),
                          "removed_pairs": 4,
                          "remaining_direct_pairs": len(remaining)}), flush=True)

        config = self.work / "server.conf"
        config.write_text(config.read_text().replace("routing.peer_direct_lan = true",
                                                     "routing.peer_direct_lan = false"))
        self.server.send_signal(signal.SIGHUP)
        wait(lambda: all(not row for row in direct_rows(remaining).values()),
             20, "server revokes the six remaining gateway pairs")
        for a, b in remaining:
            run(*self.ns("h" + a, "ping", "-n", "-c", "1", "-W", "2", self.hosts[b]))
        assert all(not row for row in direct_rows(remaining).values())
        assert all(self.identity(name) == identities[name] for name in survivors)
        print(json.dumps({"case": "server_revoked", "removed_pairs": len(remaining),
                          "relay_reachable": True, "same_tun": True}), flush=True)


if __name__ == "__main__":
    primary = sys.argv[2] if len(sys.argv) > 2 else "tcp"
    assert primary in ("tcp", "udp")
    variant = sys.argv[3:]
    assert variant in ([], ["overlap"], ["nat"], ["v2"], ["five"], ["five-nat"], ["six-dual"], ["five-idle"])
    fixture_class = {"nat": NatLanFixture, "v2": LargeLanFixture}.get(next(iter(variant), ""), LanFixture)
    with tempfile.TemporaryDirectory(prefix="qeli-direct-lan-") as directory:
        args = (Path(directory), Path(sys.argv[1]).resolve(), primary)
        if variant in (["five"], ["five-nat"], ["six-dual"], ["five-idle"]):
            dual = variant == ["six-dual"]
            for name, address in (("e", "198.18.26.2"), ("f", "198.18.27.2")):
                if name != "f" or dual:
                    IPS[name] = address
            if variant == ["five-idle"]:
                fixture = IdleOfficeMesh(*args)
                verify = fixture.verify_idle
            else:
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
