#!/usr/bin/env python3
"""Verify that a stalled Linux relay socket is replaced only after a fresh path works."""
import json
from pathlib import Path
import re
import sys
import tempfile
import time

import p2p_profile_auto_netns as base
from p2p_profile_auto_netns import ECHO, ECHO_PORT, FLOW, Fixture, IPS, RELAY_PORT, TUN, run, wait


class RecoveryFixture(Fixture):
    def __init__(self, work, binary, mode, reject):
        super().__init__(work, binary, "tcp")
        self.mode = mode
        self.reject = reject
        self.clients = {}

    def configure(self):
        def resume_enabled(*args, **kwargs):
            if args[:2] == (self.binary, "show-identity"):
                profile = Path(args[3])
                with profile.open("a") as out:
                    out.write("roaming.enabled = true\n")
                    if self.mode == "reality-tls":
                        out.write('obf.tls.server_name = qeli-fixture.example\n'
                                  'obf.tls.reality_proxy.enabled = true\n'
                                  'obf.tls.reality_proxy.target = 198.18.25.1\n'
                                  'obf.tls.reality_proxy.target_port = 9443\n'
                                  'obf.tls.reality_proxy.short_ids = 0123456789abcdef\n'
                                  'obf.tls.reality_proxy.real_tls = true\n'
                                  'obf.tls.reality_proxy.handrolled = true\n')
            return run(*args, **kwargs)

        base.run = resume_enabled
        try:
            super().configure()
        finally:
            base.run = run

    def setup(self):
        super().setup()
        if self.mode == "reality-tls":
            cert, key = self.work / "tls.crt", self.work / "tls.key"
            run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=qeli-fixture.example", "-addext", "subjectAltName=DNS:qeli-fixture.example",
                "-keyout", str(key), "-out", str(cert))
            self.start("r", "decoy", "openssl", "s_server", "-4", "-accept", "198.18.25.1:9443",
                       "-key", str(key), "-cert", str(cert), "-tls1_3", "-www")
            wait(lambda: ":9443" in run(*self.ns("r", "ss", "-Hlnt")).stdout, 5, "fixture TLS listener")

    def start(self, node, label, *args, **env):
        if label == "server":
            # Isolate the client-side ACK detector from the separate downlink optimizer.
            env["QELI_EXPERIMENTAL_TCP_SLOT_PROBE"] = "0"
        elif label in ("a", "b", "c", "d") and self.mode == "reality-tls":
            path = self.work / f"{label}.conf"
            path.write_text(path.read_text().replace("mode = fake-tls",
                "mode = reality-tls\nsni = qeli-fixture.example\nreality_sid = 0123456789abcdef"))
        proc = super().start(node, label, *args, **env)
        if node == label:
            self.clients[node] = proc
        return proc

    def socket_id(self):
        result = run(*self.ns("b", "ss", "-tneH", "state", "established",
                             "dst", IPS["s"], "dport", "=", f":{RELAY_PORT}")).stdout
        for line in result.splitlines():
            fields = line.split()
            local = next((field for field in fields if field.startswith(IPS["b"] + ":")), None)
            inode = re.search(r"\bino:(\d+)", line)
            if local and inode:
                return int(local.rsplit(":", 1)[1]), int(inode[1])
        return None

    def control_path(self, mode, old_port):
        a, b = IPS["b"], IPS["s"]
        if mode == "open":
            rules = ""
        else:
            change = "" if mode == "cut" else f"tcp sport != {old_port}"
            reverse = "" if mode == "cut" else f"tcp dport != {old_port}"
            rules = (f"ip saddr {a} ip daddr {b} meta l4proto tcp {change} counter drop;\n"
                     f"ip saddr {b} ip daddr {a} meta l4proto tcp {reverse} counter drop;")
        commands = ("delete table ip control_test\n" if mode != "cut" else "")
        commands += f"""
table ip control_test {{
  chain hold {{ type filter hook forward priority -100; policy accept;
    {rules}
  }}
}}
"""
        run(*self.ns("r", "nft", "-f", "-"), input=commands)

    def verify_recovery(self):
        self.setup()
        self.configure()
        identities = {name: wait(lambda: self.identity(name), 25, "missing VPN IP") for name in "ab"}
        for name in identities:
            run(*self.ns(name, "iptables", "-C", "OUTPUT", "-j", "QELI_KS_" + TUN))
        logs = lambda: (self.work / "b.log").read_text()
        assert "TCP hard-resume negotiated" in logs()
        a_addr, b_addr = (identities[name][0] for name in "ab")
        self.start("b", "echo-b", sys.executable, "-u", "-c", ECHO, b_addr, str(ECHO_PORT))
        wait(lambda: "READY" in (self.work / "echo-b.log").read_text(), 6, "echo listener")
        flow_code = FLOW.replace("timeout=25", "timeout=105")
        self.start("a", "flow-b", sys.executable, "-u", "-c", flow_code, b_addr, str(ECHO_PORT))

        def direct():
            return self.peers("a").get(b_addr, {}).get("path") == "udp" and self.peers("b").get(
                a_addr, {}).get("path") == "udp"
        wait(direct, 30, "confirm direct UDP before testing relay")
        first_flow = self.flow("b")
        original = wait(self.socket_id, 5, "old relay socket")
        time.sleep(3)
        assert "TCP ACK recovery committed" not in logs()
        self.control_path("cut", original[0])
        # Exercise candidate rejection before the independent HTTP/2 liveness
        # budget can terminate the old carrier after a much longer outage.
        outage = 16 if self.reject else 34
        time.sleep(outage)
        before = self.flow("b")["seq"]
        assert self.clients["b"].poll() is None
        self.control_path("reject" if self.reject else "open", original[0])
        if self.reject:
            # Prove delivery through the surviving relay socket, even while the
            # existing direct grant can still be valid.
            self.cut("udp", True)
            self.cut("tcp", True)
        began = time.monotonic()
        self.start("a", "new-ping", "ping", "-n", "-c", "80", "-i", "0.5", "-W", "1", b_addr)
        wait(lambda: "bytes from" in (self.work / "new-ping.log").read_text(), 65, "fresh traffic failed")
        fresh = round(time.monotonic() - began, 3)
        wait(lambda: self.flow("b")["seq"] > before + 3, 60, "existing TCP flow did not resume")
        assert self.flow("b")["port"] == first_flow["port"]
        assert all(self.identity(name) == identity for name, identity in identities.items())

        match = "TCP ACK recovery committed verified replacement for slot 0"
        if self.reject:
            assert match not in logs()
            assert "TCP recovery preparation timed out" in logs()
            assert self.socket_id() == original
        else:
            wait(lambda: match in logs(), 10, "new TCP carrier not committed")
            wait(lambda: (current := self.socket_id()) and current != original, 9, "old socket did not retire")
            assert fresh < 15, fresh
        server_log = (self.work / "server.log").read_text().splitlines()
        auth = {name: sum(f"AUTH OK TCP {IPS[name]}:" in line for line in server_log) for name in "ab"}
        assert auth == {"a": 1, "b": 1} and all(self.clients[name].poll() is None for name in auth)
        print(json.dumps({"mode": self.mode, "candidate": "blocked" if self.reject else "reachable",
                          "outage_seconds": outage,
                          "fresh_traffic_seconds": fresh, "same_existing_tcp": True,
                          "same_tun": True, "old_relay_socket_retained": self.reject,
                          "auth": auth}), flush=True)


if __name__ == "__main__":
    mode, outcome = sys.argv[2:]
    assert mode in ("fake-tls", "reality-tls") and outcome in ("good", "blocked")
    with tempfile.TemporaryDirectory(prefix="qeli-tcp-ack-recovery-") as directory:
        fixture = RecoveryFixture(Path(directory), Path(sys.argv[1]).resolve(), mode, outcome == "blocked")
        try:
            fixture.verify_recovery()
        except Exception:
            for path in sorted(Path(directory).glob("*.log")):
                print(path.name, path.read_text().splitlines()[-12:], file=sys.stderr)
            raise
        finally:
            fixture.close()
