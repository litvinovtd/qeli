#!/usr/bin/env python3
"""Check direct forwarding between a VPN lease and a subnet behind one gateway."""
import json
from pathlib import Path
import re
import signal
import socket
import sys
import tempfile
import time

from p2p_profile_auto_netns import ECHO, ECHO_PORT, FLOW, TUN, run, wait
from p2p_profile_lan_netns import NatLanFixture


class HostLanFixture(NatLanFixture):
    client_names = tuple("abc")

    def __init__(self, work, binary, primary):
        super().__init__(work, binary, primary, False, offices="b")
        # TCP covers a clean cold start. UDP adds an overlapping configured
        # prefix on an offline account, then removes it without reconnecting.
        self.conflict = primary == "udp"

    def start(self, node, label, *args, **env):
        if label == "server":
            users = self.work / "users.conf"
            content = users.read_text()
            content = content.replace("[user:a]", f"[user:a]\nroute = {self.networks['b']}", 1)
            if self.conflict:
                self.conflicting_route = f"client_subnet = {self.hosts['b']}/32\n"
                content = content.replace("[user:c]", "[user:c]\n" + self.conflicting_route, 1)
            users.write_text(content)
            self.started = time.monotonic()
        elif label in ("a", "b"):
            path = self.work / f"{label}.conf"
            path.write_text(path.read_text().replace("[logging]", "peer_direct_idle = true\n[logging]"))
        elif label == "c":
            return None
        return super().start(node, label, *args, **env)

    def authorized(self):
        with socket.socket(socket.AF_UNIX) as control:
            control.settimeout(4)
            control.connect(str(self.work / "control.sock"))
            control.sendall(b'{"cmd":"peer-stats","profile":"pair","peer_offset":0}\n')
            with control.makefile("rb") as reply:
                result = json.loads(reply.readline(262144))
        assert result["ok"], result
        for row in json.loads(result["message"])["pairs"]:
            peers = [entry["user"] for entry in row["endpoints"]]
            if set(peers) == {"a", "b"} and row["status"] == "authorized":
                scope = None if row["lan"] is None else dict(zip(peers, row["lan"], strict=True))
                return row, scope
        return None

    def wait_scope(self, scope, timeout):
        def match():
            pair = self.authorized()
            return pair[0] if pair is not None and pair[1] == scope else None
        return wait(match, timeout, f"authorized scope {scope!r}")

    def verify_host_lan(self):
        self.setup()
        self.configure()
        self.configure_counters()
        identities = {name: wait(lambda: self.identity(name), 18, f"{name} VPN lease") for name in "ab"}
        b_addr = identities["b"][0]
        for name in identities:
            run(*self.ns(name, "iptables", "-C", "OUTPUT", "-j", "QELI_KS_" + TUN))
        assert self.route(self.hosts["b"]) == TUN

        self.start("b", "vpn-echo", sys.executable, "-u", "-c", ECHO, b_addr, str(ECHO_PORT))
        wait(lambda: "READY" in (self.work / "vpn-echo.log").read_text(), 6, "VPN echo listener")
        vpn = self.start("a", "flow-vpn", sys.executable, "-u", "-c", FLOW, b_addr, str(ECHO_PORT))
        plain = self.wait_scope(None, 18)
        wait(lambda: self.peers("a").get(b_addr, {}).get("udp_tx_bytes", 0) > 32768,
             16, "VPN payload uses direct UDP during the LAN startup hold")
        initial = time.monotonic() - self.started
        if not self.conflict:
            assert initial < 30, initial
        vpn.terminate()
        vpn.wait(timeout=6)
        print(json.dumps({"case": "vpn_first", "primary": self.primary,
                          "scope": None, "direct_udp_seconds": round(initial, 3)}), flush=True)

        checked_echo = ECHO.replace("sock, _ = listener.accept()", "sock, addr = listener.accept()\n"
                                    "        print('ACCEPT', addr[0], addr[1], flush=True)")
        self.start("hb", "lan-echo", sys.executable, "-u", "-c", checked_echo, self.hosts["b"], str(ECHO_PORT))
        echo_log = self.work / "lan-echo.log"
        wait(lambda: "READY" in echo_log.read_text(), 6, "LAN echo listener")
        echo = self.start("a", "flow-lan", sys.executable, "-u", "-c", FLOW, self.hosts["b"], str(ECHO_PORT))
        flow = wait(lambda: self.flow("lan"), 20, "LAN flow via relay")
        source = f"ACCEPT {identities['a'][0]} {flow['port']}"

        def sample(label, route, timeout=30):
            started = time.monotonic()
            sequence = self.flow("lan")["seq"]
            before = self.counters()
            wait(lambda: self.flow("lan")["seq"] > sequence + 15
                 and self.counters()[route] - before[route] > 32768, timeout, label)
            after = self.counters()
            assert self.flow("lan")["port"] == flow["port"]
            assert all(self.identity(name) == identities[name] for name in identities)
            assert re.findall(r"^ACCEPT .+", echo_log.read_text(), re.M) == [source]
            print(json.dumps({"case": label, "primary": self.primary, "path": route,
                              "seconds": round(time.monotonic() - started, 3),
                              "app_tcp_retained": True, "tun_retained": True,
                              "bytes": {key: after[key] - before[key] for key in after}}), flush=True)

        if self.conflict:
            # Stay on the same live VPN grant beyond the startup guard while the
            # offline account still has a conflicting route.
            time.sleep(max(0, self.started + 32 - time.monotonic()))
            self.wait_scope(None, 5)
            sample("conflict_relay", "relay", 10)
            users = self.work / "users.conf"
            users.write_text(users.read_text().replace(self.conflicting_route, "", 1))
            self.server.send_signal(signal.SIGHUP)
        else:
            assert self.counters()["relay"] > 0

        expected = {"a": [], "b": [self.networks["b"]]}
        mixed = self.wait_scope(expected, 65)
        assert mixed["id"] != plain["id"]
        sample("mixed_udp", "udp_direct")
        self.cut("udp", True)
        sample("udp_blocked", "tcp_direct")
        self.cut("tcp", True)
        sample("both_blocked", "relay")
        assert self.drop_count("udp") > 0 and self.drop_count("tcp") > 0
        self.cut("tcp", False)
        self.cut("udp", False)
        sample("udp_restored", "udp_direct")

        # Stop writing without closing the existing TCP stream. Check the same
        # grant during idle and resume on the verified direct path.
        echo.send_signal(signal.SIGSTOP)
        try:
            time.sleep(2)
            before = self.wait_scope(expected, 6)
            time.sleep(39)
            after = self.wait_scope(expected, 6)
            assert after["id"] == before["id"] and after["renewals"] > before["renewals"]
            assert all(self.identity(name) == identities[name] for name in identities)
        finally:
            echo.send_signal(signal.SIGCONT)
        sample("udp_after_idle", "udp_direct", 7)
        print(json.dumps({"case": "idle_renewal", "primary": self.primary,
                          "idle_seconds": 39, "renewals": after["renewals"] - before["renewals"]}), flush=True)

        config = self.work / "server.conf"
        config.write_text(config.read_text().replace("routing.peer_direct_lan = true",
                                                     "routing.peer_direct_lan = false"))
        self.server.send_signal(signal.SIGHUP)
        wait(lambda: (pair := self.authorized()) is None or pair[1] is None, 18, "mixed scope revoked")
        sample("revoked_lan", "relay", 12)


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve()
    primary = sys.argv[2]
    assert primary in ("tcp", "udp")
    with tempfile.TemporaryDirectory(prefix="qeli-direct-host-lan-") as directory:
        fixture = HostLanFixture(Path(directory), binary, primary)
        try:
            fixture.verify_host_lan()
        except Exception:
            for log in sorted(Path(directory).glob("*.log")):
                print(log.name, log.read_text().splitlines()[-8:], file=sys.stderr)
            raise
        finally:
            fixture.close()
