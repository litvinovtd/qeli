#!/usr/bin/env python3
"""Verify an idle TCP mesh with five gateways and automatic recovery behind NAT."""
from itertools import combinations
import json
from pathlib import Path
import sys
import tempfile
import time

from p2p_profile_auto_netns import ECHO, ECHO_PORT, FLOW, IPS, TUN, run, wait
from p2p_profile_lan_netns import IdleOfficeMesh


PAUSABLE_FLOW = FLOW.replace(
    "import hashlib, json, os, socket, sys, time",
    "import hashlib, json, os, socket, sys, time\nfrom pathlib import Path",
).replace(
    "    for seq in range(1, 2001):",
    """    pause, paused = map(Path, sys.argv[3:5])
    for seq in range(1, 2001):
        while pause.exists():
            paused.touch()
            time.sleep(0.05)
        paused.unlink(missing_ok=True)""",
)

PAYLOAD = ("udp_tx_bytes", "udp_rx_bytes", "tcp_tx_bytes",
           "tcp_rx_bytes", "relay_admitted_bytes")
WIRE = ("direct_udp", "direct_tcp", "server", "dropped_udp", "dropped_tcp")


class TcpIdleMesh(IdleOfficeMesh):
    def filter(self, tcp=False, udp=True, *, create=False):
        router = self.ns("r", "nft")
        blocks = ""
        for transport, blocked in (("udp", udp), ("tcp", tcp)):
            if blocked:
                blocks += f"ip saddr @offices ip daddr @offices meta l4proto {transport} counter name dropped_{transport} drop;\n"
        rules = blocks + f"""
        ip saddr @offices ip daddr @offices meta l4proto udp counter name direct_udp;
        ip saddr @offices ip daddr @offices meta l4proto tcp counter name direct_tcp;
        ip saddr @offices ip daddr {self.ips['s']} counter name server;
        ip saddr {self.ips['s']} ip daddr @offices counter name server;
"""
        if create:
            offices = ", ".join(self.ips[name] for name in self.client_names)
            counters = "\n".join(f"counter {name} {{ }}" for name in WIRE)
            config = f"""
table ip idle_tcp {{
    set offices {{ type ipv4_addr; elements = {{ {offices} }}; }}
    {counters}
    chain forward {{ type filter hook forward priority -110; policy accept;
        {rules}
    }}
}}
"""
        else:
            config = "flush chain ip idle_tcp forward\n"
            for rule in rules.splitlines():
                if rule.strip():
                    config += f"add rule ip idle_tcp forward {rule.strip()}\n"
        run(*router, "-f", "-", input=config)

    def wire(self):
        table = json.loads(run(*self.ns("r", "nft", "-j", "list", "table", "ip", "idle_tcp")).stdout)
        return {entry["counter"]["name"]: entry["counter"]["bytes"]
                for entry in table["nftables"] if "counter" in entry}

    def verify_tcp(self, extended):
        self.setup()
        self.filter(create=True)
        self.configure()
        names = self.client_names
        pairs = tuple(combinations(names, 2))
        directions = [(src, dst) for a, b in pairs for src, dst in ((a, b), (b, a))]
        addresses = {name: wait(lambda: self.identity(name), 20, f"VPN IP for {name}")[0] for name in names}
        for name in names:
            self.wait_kill_switch(name)
        for name in names[1:]:
            self.start("h" + name, "echo-" + name, sys.executable, "-u", "-c", ECHO,
                       self.hosts[name], str(ECHO_PORT))
        for name in names[1:]:
            wait(lambda: "READY" in (self.work / f"echo-{name}.log").read_text(), 6, "LAN listener")

        pause = self.work / "pause"
        paused = {(a, b): self.work / f"paused-{a}{b}" for a, b in pairs}
        for a, b in pairs:
            self.start("h" + a, f"flow-{a}{b}", sys.executable, "-u", "-c", PAUSABLE_FLOW,
                       self.hosts[b], str(ECHO_PORT), str(pause), str(paused[a, b]))

        def stats():
            reports = {name: self.peers(name) for name in names}
            return {(a, b): reports[a].get(addresses[b], {}) for a, b in directions}

        def flows():
            return {(a, b): self.flow(a + b) for a, b in pairs}

        def path(mode, counter, minimum, before=None):
            current = stats()
            if all(row.get("path") == mode and
                   row.get(counter, 0) - (before or {}).get(link, {}).get(counter, 0) > minimum
                   for link, row in current.items()):
                return current
            return None

        def check_pairs(baseline, current):
            assert all(row.get("peer_id") == baseline[link]["peer_id"] for link, row in current.items()), current

        def check_tun(identities):
            actual = {name: self.identity(name) for name in names}
            assert actual == identities, (identities, actual)

        def report(case, **fields):
            print(json.dumps({"case": case, "primary": self.primary, "pairs": len(pairs), **fields}), flush=True)

        wait(lambda: path("tcp", "tcp_tx_bytes", 32768), 95, "all ten pairs use direct TCP with UDP blocked")
        pause.touch()
        wait(lambda: all(marker.exists() for marker in paused.values()), 12, "all LAN application sockets paused")
        time.sleep(2)  # Drain the final TCP ACKs before starting the idle clock.
        before = wait(lambda: path("tcp", "tcp_tx_bytes", 32768), 5, "TCP mesh ready before idle")
        identities = {name: self.identity(name) for name in names}
        assert all(identities[name] and identities[name][0] == addresses[name] for name in names), identities
        idle_flows = flows()
        assert all(idle_flows.values()), idle_flows
        idle_wire = self.wire()
        assert idle_wire["dropped_udp"] > 0 and idle_wire["direct_udp"] == 0, idle_wire
        report("tcp_mesh_ready", nat_gateways=len(self.private), kill_switch=True)

        start = time.monotonic()
        while time.monotonic() - start < 70:
            current = stats()
            check_pairs(before, current)
            for link, row in current.items():
                assert row["path"] == "tcp" and all(row[k] == before[link][k] for k in PAYLOAD), (link, row)
            check_tun(identities)
            assert flows() == idle_flows
            time.sleep(1)
        assert self.wire()["direct_udp"] == 0
        for a, b in pairs:
            run(*self.ns("h" + a, "ping", "-n", "-c", "1", "-W", "2", self.hosts[b]))

        def first_packets_tcp():
            current = stats()
            check_pairs(before, current)
            return all(row["tcp_tx_bytes"] > before[link]["tcp_tx_bytes"]
                       and row["tcp_rx_bytes"] > before[link]["tcp_rx_bytes"]
                       and row["relay_admitted_bytes"] == before[link]["relay_admitted_bytes"]
                       for link, row in current.items())

        wait(first_packets_tcp, 8, "one ping per pair goes directly over TCP after idle")
        report("idle_tcp", idle_seconds=70, same_pairs=True, same_tun=True, first_packets_direct_tcp=True,
               payload_during_idle=False)
        pause.unlink()
        wait(lambda: all(row.get("seq", 0) > idle_flows[link]["seq"] + 5 for link, row in flows().items()),
             12, "all existing application connections resume")

        offset = stats()
        self.filter(tcp=True)
        blackout = time.monotonic()
        relay = wait(lambda: path("server", "relay_admitted_bytes", 32768, offset), 22, "all ten pairs use server relay")
        relay_seconds = time.monotonic() - blackout
        check_pairs(before, relay)
        black_wire = self.wire()
        while time.monotonic() - blackout < 22:
            check_tun(identities)
            check_pairs(before, stats())
            time.sleep(0.5)
        now = self.wire()
        assert now["direct_udp"] == 0 and now["direct_tcp"] == black_wire["direct_tcp"], (black_wire, now)
        assert now["dropped_tcp"] > black_wire["dropped_tcp"] and now["dropped_udp"] > black_wire["dropped_udp"], (black_wire, now)
        assert now["server"] > black_wire["server"], (black_wire, now)
        report("relay", seconds=round(relay_seconds, 1), blocked_seconds=22, same_pairs=True, same_tun=True,
               server_wire_bytes=now["server"] - black_wire["server"])

        offset = stats()
        self.filter()
        reopened = time.monotonic()
        recovered = wait(lambda: path("tcp", "tcp_tx_bytes", 32768, offset), 35, "all ten pairs recover TCP with UDP still blocked")
        check_pairs(before, recovered)
        check_tun(identities)
        assert self.wire()["direct_udp"] == 0
        report("tcp_restored", seconds=round(time.monotonic() - reopened, 1), same_pairs=True, same_tun=True,
               direct_udp_still_blocked=True)

        def verify_udp(cycle):
            old = stats()
            self.filter(udp=False)
            reopened = time.monotonic()
            current = wait(lambda: path("udp", "udp_tx_bytes", 32768, old), 40, "all ten pairs prefer direct UDP")
            check_pairs(before, current)
            check_tun(identities)
            for link, row in flows().items():
                assert row["port"] == idle_flows[link]["port"] and row["seq"] > idle_flows[link]["seq"] + 20, (link, row)
            report("udp_reopen", cycle=cycle, seconds=round(time.monotonic() - reopened, 1),
                   same_pairs=True, same_tun=True, same_application_tcp_connections=True)

        verify_udp(0)
        for cycle, blackout in enumerate((16, 20, 23) if extended else (), 1):
            before_cut = stats()
            self.filter()
            wait(lambda: path("tcp", "tcp_tx_bytes", 32768, before_cut), 15, "TCP carries all traffic while UDP is closed")
            time.sleep(blackout)
            verify_udp(cycle)


class TransportPolicyMesh(IdleOfficeMesh):
    policies = {"a": "auto", "b": "prefer_tcp", "c": "tcp_only", "d": "udp_only", "e": "auto"}

    def start(self, node, label, *args, **env):
        if label in self.policies:
            profile = self.work / f"{label}.conf"
            profile.write_text(profile.read_text().replace(
                "[logging]", f"peer_direct_transport = {self.policies[label]}\n[logging]"))
        return super().start(node, label, *args, **env)

    def verify_policies(self):
        self.setup()
        self.configure()
        names = self.client_names
        addresses = {name: wait(lambda: self.identity(name), 20, f"VPN IP for {name}")[0] for name in names}
        for name in names:
            self.wait_kill_switch(name)
        for name in "bcde":
            label = f"policy-echo-{name}"
            self.start("h" + name, label, sys.executable, "-u", "-c", ECHO, self.hosts[name], str(ECHO_PORT))
            wait(lambda: "READY" in (self.work / f"{label}.log").read_text(), 6, "LAN listener")
        # Preference is local. Strict choices constrain both directions
        # because a disabled carrier never completes the peer handshake.
        expected = {"ab": "udp", "ba": "tcp", "ac": "tcp", "ca": "tcp",
                    "ad": "udp", "da": "udp", "be": "tcp", "eb": "udp"}
        pairs = ("ab", "ac", "ad", "be", "cd")
        for a, b in pairs:
            self.start("h" + a, f"flow-{a}{b}", sys.executable, "-u", "-c", FLOW,
                       self.hosts[b], str(ECHO_PORT))

        def direct_ready():
            for (a, b), mode in expected.items():
                row = self.peers(a).get(addresses[b], {})
                if row.get("path") != mode or row.get(f"{mode}_tx_bytes", 0) <= 32768:
                    return False
            return True

        wait(direct_ready, 95, "direct traffic follows the selected policies")
        for a, b, forbidden in (("c", "a", "udp"), ("a", "c", "udp"),
                                ("d", "a", "tcp"), ("a", "d", "tcp")):
            row = self.peers(a)[addresses[b]]
            assert row[f"{forbidden}_tx_bytes"] == row[f"{forbidden}_rx_bytes"] == 0, (a, b, row)
        incompatible = wait(lambda: self.flow("cd"), 15, "incompatible policies use the relay")
        wait(lambda: self.flow("cd").get("seq", 0) > incompatible["seq"] + 15, 15, "relay application flow")
        assert self.flow("cd")["port"] == incompatible["port"]
        for a, b in ("cd", "dc"):
            row = self.peers(a).get(addresses[b], {})
            assert not any(row.get(key) for key in PAYLOAD if key != "relay_admitted_bytes"), (a, b, row)
        for link in pairs:
            assert self.flow(link)["seq"] > 10, link
        print(json.dumps({"case": "transport_policies", "primary": self.primary,
                          "directions": expected, "incompatible": "server"}), flush=True)


if __name__ == "__main__":
    IPS["e"] = "198.18.26.2"
    scenario = sys.argv[3] if len(sys.argv) > 3 else "recovery"
    assert scenario in ("recovery", "extended", "policies")
    with tempfile.TemporaryDirectory(prefix="qeli-direct-lan-tcp-idle-") as directory:
        fixture_type = TransportPolicyMesh if scenario == "policies" else TcpIdleMesh
        fixture = fixture_type(Path(directory), Path(sys.argv[1]).resolve(), sys.argv[2])
        try:
            if scenario == "policies":
                fixture.verify_policies()
            else:
                fixture.verify_tcp(scenario == "extended")
        except Exception:
            for log in sorted(Path(directory).glob("*.log")):
                print(log.name, log.read_text().splitlines()[-8:], file=sys.stderr)
            raise
        finally:
            fixture.close()
