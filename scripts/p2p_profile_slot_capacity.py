#!/usr/bin/env python3
"""Verify the documented four-pair budget under sustained traffic through the relay."""
import json
from pathlib import Path
import re
import secrets
import signal
import sys
import tempfile
import time

import p2p_profile_auto_netns as base
from p2p_profile_auto_netns import ECHO, ECHO_PORT, FLOW, Fixture, IPS, run, wait

base.NODES += ("e", "f")
IPS.update(e="198.18.26.2", f="198.18.27.2")


class Capacity(Fixture):
    def configure(self):
        super().configure()
        for name in "ef":
            profile = self.work / f"{name}.conf"
            self.start_client(name, profile)

    def create_extra_users(self):
        template = (self.work / "b.conf").read_text()
        for name in "ef":
            password = secrets.token_hex(18)
            run(self.binary, "add-client", name, "--password-stdin", "--profiles", "pair",
                "-c", str(self.work / "server.conf"), input=password + "\n")
            profile = self.work / f"{name}.conf"
            profile.write_text(re.sub(r"(?m)^pass = .*", f"pass = {password}",
                                      template.replace("user = b\n", f"user = {name}\n")))

    def start_client(self, name, profile):
        return self.start(name, name, self.binary, "client", "-c", str(profile),
                          QELI_DEVICE_ID_FILE=str(self.work / f"{name}.device"),
                          QELI_CLIENT_STATUS=str(self.work / f"{name}.status"))

    def start(self, node, label, *args, **env):
        if label == "server":
            self.create_extra_users()
        if label == "d":
            profile = self.work / "d.conf"
            profile.write_text(profile.read_text().replace("peer_direct = false", "peer_direct = true"))
        return super().start(node, label, *args, **env)

    def verify_capacity(self):
        self.setup()
        self.configure()
        need_relay = ("b", "c", "d", "e")
        wan = ", ".join(IPS[name] for name in need_relay)
        run(*self.ns("r", "nft", "-f", "-"), input=f"""
table ip unavailable_direct {{
  chain forward {{ type filter hook forward priority -100; policy accept;
    ip saddr {IPS["a"]} ip daddr {{ {wan} }} counter drop;
    ip saddr {{ {wan} }} ip daddr {IPS["a"]} counter drop;
  }}
}}
""")
        addresses = {name: wait(lambda: self.identity(name), 20, f"IP for {name}")[0] for name in "abcdef"}
        processes = {}
        for name in (*need_relay, "f"):
            self.start(name, f"echo-{name}", sys.executable, "-u", "-c", ECHO, addresses[name], str(ECHO_PORT))
            wait(lambda: "READY" in (self.work / f"echo-{name}.log").read_text(), 6, "echo listener")
            if name == "f":
                wait(lambda: all(self.peers("a").get(addresses[peer], {}).get("reason") ==
                                 "no_verified_direct_path" for peer in need_relay), 35, "all four grants")
            processes[name] = self.start("a", f"flow-{name}", sys.executable, "-u", "-c",
                                         FLOW, addresses[name], str(ECHO_PORT))
        flow = wait(lambda: self.flow("f"), 10, "fifth connection on relay")
        start = time.monotonic()
        wait(lambda: self.peers("a").get(addresses["f"], {}).get("path") == "udp",
             35, "fifth pair did not acquire a slot while unreachable pairs had active relay traffic")
        for name in need_relay:
            assert processes[name].poll() is None
            assert self.flow(name)["seq"] > 25
        assert self.flow("f")["port"] == flow["port"]
        print(json.dumps({"case": "unreachable_slots_released", "fifth_selected_udp": True,
                          "seconds_after_fifth_started": round(time.monotonic() - start, 3),
                          "other_relay_flows_alive": 4, "same_app_tcp": True}), flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="qeli-direct-capacity-") as directory:
        fixture = Capacity(Path(directory), Path(sys.argv[1]).resolve(), "tcp")
        try:
            fixture.verify_capacity()
        except Exception:
            for log in sorted(Path(directory).glob("*.log")):
                print(log.name, log.read_text().splitlines()[-8:], file=sys.stderr)
            raise
        finally:
            fixture.close()
