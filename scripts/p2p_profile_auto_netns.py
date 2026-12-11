#!/usr/bin/env python3
"""Verify server-discovered peers, concurrent paths and scoped fallback on Linux."""
import argparse
from contextlib import suppress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time


NODES = ("a", "b", "c", "d", "s")
IPS = {name: f"198.18.{index}.2" for index, name in enumerate(NODES, 21)}
RELAY_PORT = 45443
ECHO_PORT = 29611
TUN = "qeli0"
TEARDOWN_TERM_SECONDS = 55
TEARDOWN_KILL_SECONDS = 15
ECHO = """
import socket, sys, threading
def echo(sock):
    with sock:
        while data := sock.recv(16384):
            sock.sendall(data)
with socket.create_server((sys.argv[1], int(sys.argv[2]))) as listener:
    print('READY', flush=True)
    while True:
        sock, _ = listener.accept()
        threading.Thread(target=echo, args=(sock,), daemon=True).start()
"""
FLOW = """
import hashlib, json, os, socket, sys, time
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=25) as sock:
    port = sock.getsockname()[1]
    for seq in range(1, 2001):
        body = hashlib.sha256(f'{port}-{seq}'.encode()).digest() * 128
        sock.sendall(body)
        reply = bytearray()
        while len(reply) < len(body):
            part = sock.recv(len(body) - len(reply))
            if not part:
                raise RuntimeError('existing connection closed')
            reply.extend(part)
        if reply != body:
            raise RuntimeError('payload differed')
        print(json.dumps({'port': port, 'seq': seq}), flush=True)
        time.sleep(0.1)
"""


def run(*args, input=None, check=True):
    result = subprocess.run(args, input=input, text=True, capture_output=True, timeout=12)
    if check and result.returncode:
        raise RuntimeError(f"{args!r}: {result.stderr.strip()}")
    return result


def wait(predicate, seconds, failure):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if value := predicate():
            return value
        time.sleep(0.15)
    raise RuntimeError(failure)


class Fixture:
    client_names = tuple("abcd")
    peer_disabled = {"d"}

    def __init__(self, work, binary, primary):
        self.work = work
        self.binary = str(binary)
        self.primary = primary
        self.ips = IPS.copy()
        self.names = {name: f"qp{os.getpid():x}{name}" for name in (*self.ips, "r")}
        self.created = []
        self.processes = []

    def ns(self, name, *args):
        return ("ip", "netns", "exec", self.names[name], *args)

    def start(self, node, label, *args, **env):
        state = self.work / f"state-{node}"
        state.mkdir(mode=0o700, exist_ok=True)
        with (self.work / f"{label}.log").open("w") as log:
            process = subprocess.Popen(self.ns(node, *args), stdout=log, stderr=log,
                                       stdin=subprocess.DEVNULL,
                                       env={**os.environ, "STATE_DIRECTORY": str(state), **env})
        self.processes.append(process)
        return process

    def setup(self):
        for namespace in self.names.values():
            run("ip", "netns", "add", namespace)
            self.created.append(namespace)
            run("ip", "-n", namespace, "link", "set", "lo", "up")
        for node, address in self.ips.items():
            route_if = f"to_{node}"
            router = address.removesuffix("2") + "1"
            run("ip", "link", "add", "wan", "netns", self.names[node], "type", "veth",
                "peer", "name", route_if, "netns", self.names["r"])
            for name, dev, ip in [(node, "wan", address), ("r", route_if, router)]:
                run("ip", "-n", self.names[name], "addr", "add", ip + "/30", "dev", dev)
                run("ip", "-n", self.names[name], "link", "set", dev, "up")
            run("ip", "-n", self.names[node], "route", "add", "default", "via", router)
        run(*self.ns("r", "sysctl", "-q", "-w", "net.ipv4.ip_forward=1"))

    def configure(self):
        config = self.work / "server.conf"
        (self.work / "users.conf").touch(mode=0o600)
        config.write_text(f"""[auth]
users_file = {self.work}/users.conf
require_client_key_proof = true
bind_static_to_session = true
[web]
enabled = false
[logging]
level = info
[profile:pair]
identity_key = {self.work}/identity.key
bind.address = {self.ips['s']}
bind.port = {RELAY_PORT}
bind.transport = {self.primary}
tun.name = psrv0
tun.address = 10.77.0.1
tun.mtu = 1280
pool.cidr = 10.77.0.0/24
pool.exclude = 10.77.0.1
routing.client_to_client = true
routing.peer_direct = true
dns.enabled = false
obf.mode = fake-tls
""")
        output = run(self.binary, "show-identity", "-c", str(config)).stdout
        key, = re.findall(r"(?m)^pair\s+\S+\s+([0-9a-f]{64})\s*$", output)
        for name in self.client_names:
            password = secrets.token_hex(18)
            run(self.binary, "add-client", name, "--password-stdin", "--profiles", "pair",
                "-c", str(config), input=password + "\n")
            (self.work / f"{name}.conf").write_text(f"""[qeli]
server = {self.ips['s']}:{RELAY_PORT}
proto = {self.primary}
user = {name}
pass = {password}
key = {key}
bind_static = true
mode = fake-tls
dev = {TUN}
gateway = true
kill_switch = true
ipv6 = off
dns = off
peer_direct = {"false" if name in self.peer_disabled else "true"}
[logging]
level = info
""")
        self.start("s", "server", self.binary, "server", "-c", str(config),
                   QELI_CONTROL_SOCKET=str(self.work / "control.sock"))
        wait(lambda: f":{RELAY_PORT}" in run(*self.ns("s", "ss", "-Hlnt" if self.primary == "tcp" else "-Hlnu")).stdout,
             12, "server did not start")
        for name in self.client_names:
            self.start(name, name, self.binary, "client", "-c", str(self.work / f"{name}.conf"),
                       QELI_DEVICE_ID_FILE=str(self.work / f"{name}.device"),
                       QELI_CLIENT_STATUS=str(self.work / f"{name}.status"),
                       RUST_LOG="info,qeli_core::client::peer_direct=debug,qeli_core::client::peer_socket=debug")

    def identity(self, name):
        result = run("ip", "-n", self.names[name], "-j", "-4", "addr", "show", "dev", TUN, check=False)
        if result.returncode:
            return None
        links = json.loads(result.stdout)
        if len(links) != 1:
            return None
        link = links[0]
        for addr in link.get("addr_info", []):
            if addr["local"].startswith("10.77.0."):
                return addr["local"], link["ifindex"]
        return None

    def route(self, address):
        row, = json.loads(run(*self.ns("a", "ip", "-j", "route", "get", address)).stdout)
        return row["dev"]

    def peers(self, client):
        with suppress(OSError, ValueError):
            status = json.loads((self.work / f"{client}.status").read_text())
            return {row["vpn_address"]: row for row in status.get("stats", {}).get("peer_direct_peers", [])}
        return {}

    def flow(self, name):
        with suppress(OSError, ValueError, IndexError):
            return json.loads((self.work / f"flow-{name}.log").read_text().splitlines()[-1])
        return {}

    def cut(self, protocol, enabled):
        table = "block_" + protocol
        if enabled:
            run(*self.ns("r", "nft", "-f", "-"), input=f"""
table ip {table} {{
    chain cut_pair {{ type filter hook forward priority -100; policy accept;
        ip saddr {IPS["a"]} ip daddr {IPS["b"]} meta l4proto {protocol} counter drop;
        ip saddr {IPS["b"]} ip daddr {IPS["a"]} meta l4proto {protocol} counter drop;
    }}
}}
""")
        else:
            run(*self.ns("r", "nft", "delete", "table", "ip", table))

    def drop_count(self, protocol):
        records = json.loads(run(*self.ns("r", "nft", "-j", "list", "table", "ip", "block_" + protocol)).stdout)
        return sum(expr.get("counter", {}).get("packets", 0) for record in records["nftables"]
                   for expr in record.get("rule", {}).get("expr", []))

    def verify(self):
        self.setup()
        self.configure()
        identities = wait(lambda: facts if all((facts := {n: self.identity(n) for n in "abcd"}).values()) else None,
                          25, "all four dynamic leases did not arrive")
        addresses = {name: info[0] for name, info in identities.items()}
        assert len(set(addresses.values())) == 4
        for name in "abcd":
            run(*self.ns(name, "iptables", "-C", "OUTPUT", "-j", "QELI_KS_" + TUN))
        for name in "bcd":
            assert self.route(addresses[name]) == TUN
            self.start(name, f"echo-{name}", sys.executable, "-u", "-c", ECHO, addresses[name], str(ECHO_PORT))
            wait(lambda: "READY" in (self.work / f"echo-{name}.log").read_text(), 6, "echo listener did not start")
            self.start("a", f"flow-{name}", sys.executable, "-u", "-c", FLOW, addresses[name], str(ECHO_PORT))
        initial = {n: wait(lambda: self.flow(n), 25, f"TCP exchange with {n} did not start") for n in "bcd"}
        metrics = {}

        def stage(label, path):
            prior = {n: self.flow(n) for n in "bcd"}
            before = self.peers("a")
            counts = {"udp": "udp_tx_bytes", "tcp": "tcp_tx_bytes", "server": "relay_admitted_bytes"}

            def progress():
                peers = self.peers("a")
                for name, desired in (("b", path), ("c", "udp")):
                    old = before.get(addresses[name], {})
                    current = peers.get(addresses[name], {})
                    field = counts[desired]
                    if current.get("path") != desired or current.get(field, 0) < old.get(field, 0) + 4096:
                        return None
                flows = {n: self.flow(n) for n in "bcd"}
                if not all(flows[n].get("seq", 0) > prior[n].get("seq", 0) + 2 for n in flows):
                    return None
                assert all(flows[n]["port"] == initial[n]["port"] for n in flows)
                assert addresses["d"] not in peers
                assert not self.peers("d")
                assert all(self.identity(n) == identities[n] for n in identities)
                assert all(self.route(addresses[n]) == TUN for n in "bcd")
                return peers

            start = time.monotonic()
            peers = wait(progress, 32, f"{label}: paths failed to progress {self.peers('a')}")
            metrics[label] = {
                "path_b": path, "path_c": "udp", "path_d": "server",
                "seconds": round(time.monotonic() - start, 3),
                "delta_b": peers[addresses["b"]][counts[path]] - before.get(addresses["b"], {}).get(counts[path], 0),
                "delta_c": peers[addresses["c"]]["udp_tx_bytes"] - before.get(addresses["c"], {}).get("udp_tx_bytes", 0),
            }

        stage("both_direct", "udp")
        # Explicitly bypass normal tunnel routing on a test socket. The kill switch
        # must block it while the scoped Qeli peer allowances remain effective.
        assert run(*self.ns("a", "ping", "-I", "wan", "-c", "1", "-W", "1", IPS["b"]),
                   check=False).returncode != 0, "unmarked WAN traffic escaped the kill switch"
        self.cut("udp", True)
        stage("udp_blocked", "tcp")
        self.cut("tcp", True)
        stage("both_blocked", "server")
        drops = {protocol: self.drop_count(protocol) for protocol in ("udp", "tcp")}
        assert all(drops.values()), drops
        self.cut("udp", False)
        self.cut("tcp", False)
        stage("restored", "udp")
        return {"primary": self.primary, "stages": metrics, "drops": drops,
                "tcp_flows_retained": 3, "tun_interfaces_retained": 4,
                "dynamic_leases": len(set(addresses.values())), "kill_switch": True}

    def close(self):
        started = time.monotonic()
        processes = [process for process in reversed(self.processes) if process.poll() is None]
        # Peer socket and firewall cleanup runs during Qeli's graceful exit.
        # Drain one process at a time because one gateway can close dozens of
        # peer sockets. Leave room for the server's 45-second shutdown budget.
        forced, errors, process_seconds = [], [], []
        for process in processes:
            begin = time.monotonic()
            process.terminate()
            try:
                process.wait(timeout=TEARDOWN_TERM_SECONDS)
            except subprocess.TimeoutExpired:
                forced.append(process.pid)
                process.kill()
                try:
                    process.wait(timeout=TEARDOWN_KILL_SECONDS)
                except subprocess.TimeoutExpired:
                    errors.append(f"process {process.pid} did not exit after SIGKILL")
            process_seconds.append(round(time.monotonic() - begin, 3))

        namespaces = list(self.created)
        for namespace in reversed(namespaces):
            try:
                occupants = run("ip", "netns", "pids", namespace).stdout.split()
                if occupants:
                    errors.append(f"namespace {namespace} still has processes: {', '.join(occupants)}")
                else:
                    run("ip", "netns", "del", namespace)
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                errors.append(f"namespace {namespace}: {error}")
        listed = {line.split()[0] for line in run("ip", "netns", "list").stdout.splitlines() if line.strip()}
        self.created = [namespace for namespace in namespaces if namespace in listed]
        if self.created:
            errors.append(f"namespaces still present: {', '.join(self.created)}")
        if errors:
            raise RuntimeError("fixture teardown failed: " + "; ".join(errors))
        return {"seconds": round(time.monotonic() - started, 3), "signalled_processes": len(processes),
                "forced_pids": forced, "parallel_exits": 1,
                "max_process_seconds": max(process_seconds, default=0.0),
                "removed_namespaces": len(namespaces), "remaining_namespaces": len(self.created)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    for primary in ("tcp", "udp"):
        with tempfile.TemporaryDirectory(prefix="qeli-peer-auto-") as tmp:
            fixture = Fixture(Path(tmp), args.binary.resolve(), primary)
            try:
                print(json.dumps(fixture.verify(), sort_keys=True), flush=True)
            except Exception:
                for log in sorted(Path(tmp).glob("*.log")):
                    print(log.name, log.read_text().splitlines()[-14:], file=sys.stderr)
                raise
            finally:
                fixture.close()


if __name__ == "__main__":
    main()
