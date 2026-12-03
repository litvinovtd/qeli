#!/usr/bin/env python3
"""Use the four-client path fixture with a separate IPv4 NAT per client."""
import json
import os
from pathlib import Path
import sys
import tempfile

from p2p_profile_auto_netns import Fixture, IPS, NODES, run


class NatFixture(Fixture):
    def __init__(self, work, binary, primary, forward_tcp):
        super().__init__(work, binary, primary)
        self.forward_tcp = forward_tcp
        self.private = {name: f"192.168.{index}.2" for index, name in enumerate("abcd", 31)}
        self.names.update({f"n{name}": f"qp{os.getpid():x}n{name}" for name in self.private})

    def link(self, first, first_dev, first_ip, second, second_dev, second_ip):
        run("ip", "link", "add", first_dev, "netns", self.names[first], "type", "veth",
            "peer", "name", second_dev, "netns", self.names[second])
        for node, device, address in [(first, first_dev, first_ip), (second, second_dev, second_ip)]:
            run("ip", "-n", self.names[node], "addr", "add", address + "/30", "dev", device)
            run("ip", "-n", self.names[node], "link", "set", device, "up")

    def setup(self):
        for namespace in self.names.values():
            run("ip", "netns", "add", namespace)
            self.created.append(namespace)
            run("ip", "-n", namespace, "link", "set", "lo", "up")
        for node in NODES:
            address = IPS[node]
            gateway = address.removesuffix("2") + "1"
            outside = f"n{node}" if node in self.private else node
            self.link(outside, "wan", address, "r", f"to_{node}", gateway)
            run("ip", "-n", self.names[outside], "route", "add", "default", "via", gateway)
            if outside == node:
                continue
            local = self.private[node]
            lan_gw = local.removesuffix("2") + "1"
            self.link(node, "wan", local, outside, "lan", lan_gw)
            run("ip", "-n", self.names[node], "route", "add", "default", "via", lan_gw)
            run(*self.ns(outside, "sysctl", "-qw", "net.ipv4.ip_forward=1"))
            inbound = ""
            if self.forward_tcp:
                peers = ", ".join(IPS[n] for n in self.private if n != node)
                inbound = f'iifname "wan" ip saddr {{ {peers} }} ip daddr {address} tcp dport 1024-65535 counter name forwarded dnat to {local};'
            run(*self.ns(outside, "nft", "-f", "-"), input=f"""
table ip peer_nat {{
    counter snat_flows {{ }}
    counter forwarded {{ }}
    counter unmatched_wan {{ }}
    chain to_lan {{ type nat hook prerouting priority dstnat; policy accept;
        {inbound}
    }}
    chain to_wan {{ type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" ip saddr {local} counter name snat_flows snat to {address};
    }}
    chain allow_flows {{ type filter hook forward priority filter; policy drop;
        ct state established,related accept;
        iifname "lan" oifname "wan" ip saddr {local} accept;
        iifname "wan" oifname "lan" ip daddr {local} ct status dnat accept;
    }}
    chain protect_gateway {{ type filter hook input priority filter; policy accept;
        iifname "wan" ip daddr {address} udp dport 1024-65535 counter name unmatched_wan drop;
        iifname "wan" ip daddr {address} tcp dport 1024-65535 counter name unmatched_wan drop;
    }}
}}
""")
        run(*self.ns("r", "sysctl", "-qw", "net.ipv4.ip_forward=1"))
        for node in self.private:
            assert run(*self.ns(node, "ping", "-I", "wan", "-c", "1", "-W", "1", IPS["s"]),
                       check=False).returncode == 0

    def verify(self):
        result = super().verify()
        observed = {}
        for node in self.private:
            records = json.loads(run(*self.ns(f"n{node}", "nft", "-j", "list", "table", "ip", "peer_nat")).stdout)
            observed[node] = {row["counter"]["name"]: row["counter"]["packets"]
                              for row in records["nftables"] if "counter" in row}
            assert observed[node]["snat_flows"] > 0
        result["nat"] = "source_nat_and_inbound_tcp" if self.forward_tcp else "outbound_only"
        result["nat_gateways"] = observed
        return result


def main():
    binary = Path(sys.argv[1]).resolve()
    failed = []
    for primary, inbound_tcp in (("tcp", False), ("udp", False), ("tcp", True)):
        with tempfile.TemporaryDirectory(prefix="qeli-peer-auto-nat-") as directory:
            fixture = NatFixture(Path(directory), binary, primary, inbound_tcp)
            try:
                print(json.dumps(fixture.verify(), sort_keys=True), flush=True)
            except Exception as error:
                failures = {
                    "primary": primary, "forward_tcp": inbound_tcp, "error": str(error),
                    "last_peer_paths": {name: fixture.peers(name) for name in "abcd"},
                    "logs": {path.name: path.read_text().splitlines()[-6:]
                             for path in sorted(Path(directory).glob("*.log"))},
                }
                print(json.dumps(failures), flush=True)
                failed.append((primary, inbound_tcp))
            finally:
                fixture.close()
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
