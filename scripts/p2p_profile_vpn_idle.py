#!/usr/bin/env python3
"""Verify opt-in idle renewal for ordinary VPN pairs behind NAT with kill switch."""
import json
from pathlib import Path
import sys
import tempfile
import time

from p2p_peer_panel_netns import PanelFixture
from p2p_profile_auto_netns import TUN, run, wait


class IdleVpnPairs(PanelFixture):
    peer_disabled = set()
    persistent = {("a", "b"): "udp", ("a", "c"): "tcp"}
    unilateral = ("c", "d")

    def start(self, node, label, *args, **env):
        if label == node and label in self.client_names:
            profile = self.work / f"{label}.conf"
            flags = "" if label == "d" else "peer_direct_idle = true\n"
            if label == "c":
                flags += "peer_direct_transport = tcp_only\n"
            profile.write_text(profile.read_text().replace("[logging]", flags + "[logging]"))
        return super().start(node, label, *args, **env)

    def grants(self):
        return {tuple(sorted(endpoint["user"] for endpoint in pair["endpoints"])): pair
                for pair in self.get()["pairs"]}

    def reports(self, pair):
        return tuple(self.peers(src).get(self.addresses[dst], {})
                     for src, dst in (pair, pair[::-1]))

    def counters(self, pair):
        return tuple(tuple(report.get(key, 0) for key in
                           ("udp_tx_bytes", "tcp_tx_bytes", "relay_admitted_bytes"))
                     for report in self.reports(pair))

    def ready(self, pair, path, grants=None):
        grants = self.grants() if grants is None else grants
        row = grants.get(pair)
        return row and all((report := endpoint["report"]) and report["path"] == path
                           and not report["stale"] for endpoint in row["endpoints"])

    def one_packet(self, pair, path):
        before = self.counters(pair)
        index = {"udp": 0, "tcp": 1, "server": 2}[path]
        run(*self.ns(pair[0], "ping", "-n", "-c", "1", "-W", "3", self.addresses[pair[1]]))

        def matching():
            after = self.counters(pair)
            return all(new[index] > old[index] and
                       all(new[i] == old[i] for i in range(3) if i != index)
                       for old, new in zip(before, after))

        wait(matching, 10, f"first exchange on {pair} did not use only {path}")

    def verify_idle(self):
        self.setup()
        self.configure()
        identities = {name: wait(lambda: self.identity(name), 30, f"TUN of {name}")
                      for name in self.client_names}
        self.addresses = {name: identity[0] for name, identity in identities.items()}
        for name in self.client_names:
            run(*self.ns(name, "iptables", "-C", "OUTPUT", "-j", "QELI_KS_" + TUN))
        self.cookie = ""
        _, reply, self.cookie = self.request("/api/login", "POST",
            {"username": "admin", "password": self.password}, auth=False)
        assert reply["ok"] and self.cookie, reply

        expected = {**self.persistent, self.unilateral: "tcp"}
        traffic = [
            self.start(src, f"ping-{src}{dst}", "ping", "-n", "-i", "0.2", self.addresses[dst])
            for src, dst in expected
        ]

        def all_established():
            grants = self.grants()
            return all(pair in grants and grants[pair]["status"] == "authorized" and
                       self.ready(pair, path, grants) and
                       all(row[0 if path == "udp" else 1] > 0 for row in self.counters(pair))
                       for pair, path in expected.items())

        wait(all_established, 40, "ordinary VPN pairs did not verify both direct directions")
        for sender in traffic:
            sender.terminate()
            sender.wait(timeout=5)
        # Allow outstanding echo responses and publication of counters to drain.
        time.sleep(2)
        initial = self.grants()
        payload = {pair: self.counters(pair) for pair in self.persistent}
        assert all(initial[pair]["lan"] is None for pair in expected), initial
        started = time.monotonic()
        while time.monotonic() - started < 180:
            snapshot = self.grants()
            for pair, path in self.persistent.items():
                assert (snapshot.get(pair) or {}).get("id") == initial[pair]["id"], (pair, snapshot)
                assert self.ready(pair, path, snapshot), snapshot[pair]
                assert self.counters(pair) == payload[pair], self.counters(pair)
            if time.monotonic() - started > 50:
                assert self.unilateral not in snapshot, snapshot
            time.sleep(3)
        snapshot = self.grants()
        for pair, path in self.persistent.items():
            assert snapshot[pair]["renewals"] - initial[pair]["renewals"] >= 5, snapshot
            self.one_packet(pair, path)

        pair = ("a", "b")
        self.cut("udp", True)
        self.cut("tcp", True)
        try:
            wait(lambda: self.ready(pair, "server"), 20, "direct outage did not select relay")
            self.one_packet(pair, "server")
            assert self.grants()[pair]["id"] == initial[pair]["id"]
        finally:
            self.cut("udp", False)
            self.cut("tcp", False)
        wait(lambda: self.ready(pair, "udp"), 35, "direct UDP did not recover")
        assert self.grants()[pair]["id"] == initial[pair]["id"]
        self.one_packet(pair, "udp")

        command = {"profile": "pair", "first": "a", "second": "b", "seconds": 60}
        assert self.request("/api/transport/peers", "POST", command)[1]["ok"]
        wait(lambda: pair not in self.grants() and all(
            not report or report.get("path") in ("shutdown", "server") for report in self.reports(pair)
        ), 20, "grant not revoked")
        assert run(*self.ns("a", "ping", "-n", "-c", "1", "-W", "3", self.addresses["b"])).returncode == 0
        assert pair not in self.grants()
        assert {name: self.identity(name) for name in self.client_names} == identities
        return {"idle_seconds": 180, "paths": list(self.persistent.values()), "unilateral_expired": True,
                "same_grants_after_idle": True, "fallback_recovery": True, "revocation": True}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="qeli-direct-vpn-idle-") as directory:
        fixture = IdleVpnPairs(Path(directory), Path(sys.argv[1]).resolve(), "udp")
        try:
            print(json.dumps(fixture.verify_idle()), flush=True)
        except Exception:
            for path in sorted(Path(directory).glob("*.log")):
                print(path.name, path.read_text().splitlines()[-8:], file=sys.stderr)
            raise
        finally:
            fixture.close()
