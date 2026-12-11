#!/usr/bin/env python3
"""Historical test for one explicitly provisioned peer pair in Linux namespaces.

Use p2p_profile_auto_netns.py and p2p_profile_lan_netns.py for the distributed
server-managed Direct Peer feature and its release regression tests.
"""

import argparse
import hashlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time

CLIENTS = ('qa', 'qb')
LEASE = {'qa': '10.77.0.2', 'qb': '10.77.0.3'}
LEASE6 = {'qa': 'fd77::2', 'qb': 'fd77::3'}
PROBE = {'qa': '198.18.14.1', 'qb': '198.18.14.2'}
DIRECT = {'qa': '198.18.13.1', 'qb': '198.18.13.2'}
TCP_DIRECT = {'qa': '198.18.15.1', 'qb': '198.18.15.2'}
TCP_PROBE = {'qa': '198.18.16.1', 'qb': '198.18.16.2'}
SERVER = {'qa': '198.18.11.2', 'qb': '198.18.12.2'}
OVERLAY = 'p2pwg0'
SSH_TUN_UNIT = '11'
TCP_OVERLAY = 'tun' + SSH_TUN_UNIT
QELI_TUN = 'qeli0'
WG_PORT = 50442
SSH_PORT = 50443
RELAY = 'server'
DEVICES = {'udp': OVERLAY, 'tcp': TCP_OVERLAY, RELAY: QELI_TUN}
PAYLOAD = 256 * 1024
LOAD_TCP_BYTES = 4 * 1024 * 1024
UDP_SIZE = 1000
UDP_COUNT = 12
QUIET_LIMIT = 24 * 1024
NAT_NAMES = {'qa': 'qna', 'qb': 'qnb'}
NAT_PRIVATE = {'qa': '192.168.11.2', 'qb': '192.168.12.2'}
NAT_GATEWAY = {'qa': '192.168.11.1', 'qb': '192.168.12.1'}
NAT_PUBLIC = {'qa': '198.18.11.1', 'qb': '198.18.12.1'}
NAT_TRANSIT = {'qa': '198.18.11.2', 'qb': '198.18.12.2'}
NAT_SERVER = '198.18.10.2'
CANARY = '198.18.10.1'
KS_CHAIN = 'QELI_KS_' + QELI_TUN
PEER_PORT = 45444
UNMARKED_PORT = 45445
TRANSLATED = {'qa': 47821, 'qb': 48637}
ROTATED_QA_PORT = 49383
PAYLOAD_MARKER = 'Qeli-peer-lab-inner-payload-7d51a8'

# Both interfaces are inside the test client's private namespace. Keep counters only.
COUNT_PLAINTEXT = r'''
import json, select, socket, struct, sys
marker = sys.argv[1].encode('ascii')
counts = {dev: {'frames': 0, 'marked': 0} for dev in ('qeli0', 'wan')}
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as frames:
    frames.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
    print('READY', flush=True)
    while True:
        ready, _, _ = select.select([frames, sys.stdin], [], [])
        if frames in ready:
            data, addr = frames.recvfrom(65535)
            if addr[0] in counts:
                row = counts[addr[0]]
                row['frames'] += 1
                row['marked'] += marker in data
        elif sys.stdin in ready:
            break
    _, drops = struct.unpack('=II', frames.getsockopt(263, 6, 8))
print(json.dumps({'interfaces': counts, 'capture_drops': drops}), flush=True)
'''

ECHO = r'''
import socket, sys, threading
address, port = sys.argv[1], int(sys.argv[2])
family = socket.AF_INET6 if ':' in address else socket.AF_INET
udp = socket.socket(family, socket.SOCK_DGRAM)
udp.bind((address, port))
def datagrams():
    while True:
        value, peer = udp.recvfrom(1280)
        udp.sendto(value, peer)
threading.Thread(target=datagrams, daemon=True).start()
with socket.socket(family, socket.SOCK_STREAM) as listener:
    listener.bind((address, port))
    listener.listen(1)
    print('READY', flush=True)
    conn, peer = listener.accept()
    print(f'ACCEPT {peer[0]}:{peer[1]}', flush=True)
    with conn:
        while value := conn.recv(65536):
            conn.sendall(value)
'''

EXCHANGE = r'''
import os, socket, sys
local, remote, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
marker = os.environ.get('QELI_LAB_INNER_MARKER', '').encode('ascii')
def payload(size):
    head = marker[:size]
    return head + os.urandom(size - len(head))
tcp = socket.create_connection((remote, port), timeout=12, source_address=(local, 0))
udp = socket.socket(socket.AF_INET6 if ':' in remote else socket.AF_INET, socket.SOCK_DGRAM)
udp.bind((local, 0))
udp.connect((remote, port))
udp.settimeout(4)
print(tcp.getsockname()[1], flush=True)
with tcp, udp, tcp.makefile('rb') as stream:
    for line in sys.stdin:
        tcp_size, udp_size, count = map(int, line.split())
        for _ in range(tcp_size // 16384):
            value = payload(16384)
            tcp.sendall(value)
            if stream.read(len(value)) != value:
                raise RuntimeError('TCP echo mismatch')
        for _ in range(count):
            value = payload(udp_size)
            udp.send(value)
            if udp.recv(1280) != value:
                raise RuntimeError('UDP echo mismatch')
        print('OK', flush=True)
'''


def run(*args, text_in=None, check=True):
    return subprocess.run(args, input=text_in, capture_output=True, text=True, timeout=30, check=check)


def ns(name, *args):
    return ('ip', 'netns', 'exec', name, *args)


def ip(name, *args, check=True):
    return run('ip', '-n', name, *args, check=check)


def private_file(path, contents):
    with path.open('x', encoding='utf-8') as handle:
        handle.write(contents)
    path.chmod(0o600)


def peer(name):
    return CLIENTS[1] if name == CLIENTS[0] else CLIENTS[0]


def link(first, first_if, first_ip, second, second_if, second_ip):
    ip(first, 'link', 'add', first_if, 'type', 'veth', 'peer', 'name', second_if, 'netns', second)
    for name, interface, address in ((first, first_if, first_ip), (second, second_if, second_ip)):
        ip(name, 'addr', 'add', address + '/30', 'dev', interface)
        ip(name, 'link', 'set', interface, 'up')


def nft_records(name, *selector):
    result = run(*ns(name, 'nft', '-j', 'list', *selector))
    return json.loads(result.stdout)['nftables']


def nft_rule_drops(records):
    return sum(expression['counter']['packets'] for item in records
               for expression in item.get('rule', {}).get('expr', []) if 'counter' in expression)


def ping(name, interface, address):
    return run(*ns(name, 'ping', '-n', '-q', '-I', interface, '-c', '1', '-W', '0.35',
                   address), check=False).returncode == 0


class LabUnderlay:
    """Two independent SNAT gateways, or the original isolated direct links."""

    def __init__(self, nat, *, consent_only=False, native_direct=False, port_forward=False, inner_ipv6=False,
                 remap_udp=False, block_observation=False, topology='nat'):
        self.nat = nat
        self.consent_only = consent_only
        self.native_direct = native_direct
        self.port_forward = port_forward
        self.remap_udp = remap_udp
        self.block_observation = block_observation
        self.topology = topology
        self.ip_family = 'ip6' if topology == 'public_ipv6' else 'ip'
        self.observer_family = 'bridge' if topology == 'lan' else self.ip_family
        self.monitors = ('qm', *NAT_NAMES.values()) if topology == 'nat' else ('qm', *CLIENTS)
        self.local = NAT_PRIVATE
        self.public = NAT_PUBLIC
        self.canary = CANARY
        self.leases = LEASE6 if inner_ipv6 else LEASE
        self.server = dict.fromkeys(CLIENTS, NAT_SERVER) if nat else SERVER
        self.udp_endpoint = NAT_PUBLIC if nat else DIRECT
        self.tcp_endpoint = NAT_PUBLIC if nat else TCP_DIRECT
        self.tcp_listener = NAT_PRIVATE['qb'] if nat else TCP_DIRECT['qb']
        self.server_links = ('sw',) if nat else ('sa', 'sb')
        if topology == 'public_ipv6':
            self.public = self.local = {'qa': '2001:db8:61::2', 'qb':'2001:db8:62::2'}
            self.server = dict.fromkeys(CLIENTS, '2001:db8:60::2')
            self.canary = '2001:db8:60::1'
        elif topology == 'lan':
            self.public = self.local = {'qa':'192.168.65.2', 'qb':'192.168.65.3'}
            self.server = dict.fromkeys(CLIENTS, '198.18.35.2')
            self.canary = '198.18.35.1'

    def setup_routed(self):
        for name in ('qm', 'qs', *CLIENTS):
            run('ip', 'netns', 'add', name)
            ip(name, 'link', 'set', 'lo', 'up')
        is_v6 = self.ip_family == 'ip6'
        prefix = 64 if is_v6 else 24
        stable = ('nodad',) if is_v6 else ()
        family = '-6' if is_v6 else '-4'
        def segment(client, client_dev, client_addr, router_dev, router_addr):
            ip(client, 'link', 'add', client_dev, 'type', 'veth', 'peer', 'name', router_dev, 'netns', 'qm')
            for name, dev, address in [(client, client_dev, client_addr), ('qm', router_dev, router_addr)]:
                ip(name, 'link', 'set', dev, 'up')
                if address:
                    ip(name, family, 'addr', 'add', f'{address}/{prefix}', 'dev', dev, *stable)
        segment('qs','sw',self.server['qa'],'sw',self.canary)
        ip('qs', family, 'route', 'add', 'default', 'via', self.canary)
        forwarding = 'net.ipv6.conf.all.forwarding=1' if is_v6 else 'net.ipv4.ip_forward=1'
        run(*ns('qm','sysctl','-qw',forwarding))
        if not is_v6:
            ip('qm', 'link', 'add', 'lanbr', 'type', 'bridge')
            ip('qm', 'link', 'set', 'lanbr', 'up')
            ip('qm', 'addr', 'add', '192.168.65.1/24', 'dev', 'lanbr')
        for name in CLIENTS:
            address, remote = self.local[name], self.public[peer(name)]
            gateway = address.rsplit(':', 1)[0] + ':1' if is_v6 else '192.168.65.1'
            segment(name,'wan',address,name,gateway if is_v6 else None)
            if not is_v6:
                ip('qm','link','set',name,'master','lanbr')
            ip(name, family, 'route', 'add', 'default', 'via', gateway)
            ip(name, family, 'route', 'add', self.canary, 'via', gateway, 'dev', 'wan')
            # Per-client and transit counts are independent. TC/UDP at the far
            # end must carry payload even when the primary tunnel stays available.
            f = self.ip_family
            run(*ns(name, 'nft', '-f', '-'), text_in=f'''table {f} qeli_native_pair {{
              counter peer_udp {{ }}
              counter peer_tcp {{ }}
              chain ingress {{ type filter hook input priority 50; policy accept;
                iifname "wan" {f} saddr {remote} {f} daddr {address} meta l4proto udp counter name peer_udp;
                iifname "wan" {f} saddr {remote} {f} daddr {address} meta l4proto tcp counter name peer_tcp; }}
              chain egress {{ type filter hook output priority 50; policy accept;
                oifname "wan" {f} saddr {address} {f} daddr {remote} meta l4proto udp counter name peer_udp;
                oifname "wan" {f} saddr {address} {f} daddr {remote} meta l4proto tcp counter name peer_tcp; }}
            }}
            table {f} qeli_unmarked_check {{
              counter escaped {{ }}
              chain egress {{ type filter hook output priority 51; policy accept;
                oifname "wan" {f} saddr {address} {f} daddr {remote} udp sport {UNMARKED_PORT} udp dport {PEER_PORT} counter name escaped;
                oifname "wan" {f} saddr {address} {f} daddr {remote} tcp sport {UNMARKED_PORT} tcp dport {PEER_PORT} counter name escaped; }}
            }}''')
            wait_for(lambda: ping(name, 'wan', self.canary), 5, f'{name} physical canary unreachable before Qeli')
            wait_for(lambda: ping(name, 'wan', self.server[name]), 5, f'{name} cannot reach the relay before Qeli')
        self.observe_pair('qm', self.public['qa'], self.public['qb'], self.observer_family, self.ip_family)

    def setup(self):
        if self.topology != 'nat':
            return self.setup_routed()
        names = ('qs', *CLIENTS, 'qm', *NAT_NAMES.values()) if self.nat else ('qs', *CLIENTS)
        for name in names:
            run('ip', 'netns', 'add', name)
            ip(name, 'link', 'set', 'lo', 'up')
        if not self.nat:
            link('qa', 'as', '198.18.11.1', 'qs', 'sa', SERVER['qa'])
            link('qb', 'bs', '198.18.12.1', 'qs', 'sb', SERVER['qb'])
            link('qa', 'ab', DIRECT['qa'], 'qb', 'ab', DIRECT['qb'])
            link('qa', 'abtcp', TCP_DIRECT['qa'], 'qb', 'abtcp', TCP_DIRECT['qb'])
            return

        link('qm', 'sw', CANARY, 'qs', 'sw', NAT_SERVER)
        ip('qs', 'route', 'add', 'default', 'via', CANARY)
        run(*ns('qm', 'sysctl', '-qw', 'net.ipv4.ip_forward=1'))
        for name in CLIENTS:
            router = NAT_NAMES[name]
            link(name, 'wan', NAT_PRIVATE[name], router, 'lan', NAT_GATEWAY[name])
            link(router, 'wan', NAT_PUBLIC[name], 'qm', name, NAT_TRANSIT[name])
            ip(router, 'route', 'add', 'default', 'via', NAT_TRANSIT[name])
            ip(name, 'route', 'add', 'default', 'via', NAT_GATEWAY[name])
            # Pin the peer and canary routes to the physical NIC so the probes
            # exercise the kill-switch policy for both addresses.
            for address in ((CANARY,) if self.native_direct else (CANARY, NAT_PUBLIC[peer(name)])):
                ip(name, 'route', 'add', address + '/32', 'via', NAT_GATEWAY[name], 'dev', 'wan')
            run(*ns(router, 'sysctl', '-qw', 'net.ipv4.ip_forward=1'))
            self.configure_nat(name, router)
            if self.native_direct:
                # Both directions on the independently translating gateway; unrelated
                # relay and canary traffic cannot increment these counters.
                self.observe_pair(router, NAT_PRIVATE[name], NAT_PUBLIC[peer(name)])
                # Count test sockets that get past the stock OUTPUT firewall, even
                # when the far end would discard an unauthenticated connection.
                run(*ns(name, 'nft', '-f', '-'), text_in=f'''table ip qeli_unmarked_check {{
                  counter escaped {{ }}
                  counter udp_prerouting {{ }}
                  counter tcp_prerouting {{ }}
                  counter udp_input {{ }}
                  counter tcp_input {{ }}
                  chain incoming_wire {{ type filter hook prerouting priority -200; policy accept;
                    iifname "wan" ip saddr {NAT_PUBLIC[peer(name)]} ip daddr {NAT_PRIVATE[name]} udp dport {PEER_PORT} counter name udp_prerouting;
                    iifname "wan" ip saddr {NAT_PUBLIC[peer(name)]} ip daddr {NAT_PRIVATE[name]} tcp dport {PEER_PORT} counter name tcp_prerouting;
                    iifname "wan" ip saddr {NAT_PUBLIC[peer(name)]} ip daddr {NAT_PRIVATE[name]} tcp sport {PEER_PORT} tcp dport != {PEER_PORT} counter name tcp_prerouting; }}
                  chain socket_delivery {{ type filter hook input priority 50; policy accept;
                    iifname "wan" ip saddr {NAT_PUBLIC[peer(name)]} ip daddr {NAT_PRIVATE[name]} udp dport {PEER_PORT} counter name udp_input;
                    iifname "wan" ip saddr {NAT_PUBLIC[peer(name)]} ip daddr {NAT_PRIVATE[name]} tcp dport {PEER_PORT} counter name tcp_input;
                    iifname "wan" ip saddr {NAT_PUBLIC[peer(name)]} ip daddr {NAT_PRIVATE[name]} tcp sport {PEER_PORT} tcp dport != {PEER_PORT} counter name tcp_input; }}
                  chain output {{ type filter hook output priority 50; policy accept;
                    oifname "wan" ip saddr {NAT_PRIVATE[name]} ip daddr {NAT_PUBLIC[peer(name)]} udp sport {UNMARKED_PORT} udp dport {f'{{ {PEER_PORT}, {TRANSLATED[peer(name)]} }}' if self.remap_udp else PEER_PORT} counter name escaped;
                    oifname "wan" ip saddr {NAT_PRIVATE[name]} ip daddr {NAT_PUBLIC[peer(name)]} tcp sport {UNMARKED_PORT} tcp dport {PEER_PORT} counter name escaped; }}
                }}''')
            elif self.consent_only:
                # Exercise the control plane with the physical direct route unavailable.
                run(*ns(router, 'nft', '-f', '-'), text_in=f'''table ip qeli_consent_only {{
                  chain forward {{ type filter hook forward priority -100; policy accept;
                    iifname "lan" ip daddr {NAT_PUBLIC[peer(name)]} counter drop; }}
                }}''')
        # Observe the direct TCP underlay independently of the Qeli server port
        # and of the SSH tunnel's inner interface.
        a, b = (NAT_PUBLIC[name] for name in CLIENTS)
        if self.native_direct:
            self.observe_pair('qm', a, b)
        if self.remap_udp:
            action = 'drop' if self.block_observation else 'accept'
            run(*ns('qm', 'nft', '-f', '-'), text_in=f'''table ip qeli_port_remap {{
              counter seen_qa {{ }}
              counter seen_qb {{ }}
              counter mapped_ab {{ }}
              counter mapped_ba {{ }}
              chain forward {{ type filter hook forward priority -110; policy accept;
                ip saddr {a} ip daddr {NAT_SERVER} udp sport {TRANSLATED['qa']} udp dport 45443 @th,64,32 0x51504f31 counter name seen_qa {action};
                ip saddr {b} ip daddr {NAT_SERVER} udp sport {TRANSLATED['qb']} udp dport 45443 @th,64,32 0x51504f31 counter name seen_qb {action};
                ip saddr {a} ip daddr {b} udp sport {TRANSLATED['qa']} udp dport {TRANSLATED['qb']} counter name mapped_ab;
                ip saddr {b} ip daddr {a} udp sport {TRANSLATED['qb']} udp dport {TRANSLATED['qa']} counter name mapped_ba; }}
            }}''')
        run(*ns('qm', 'nft', '-f', '-'), text_in=f'''table ip qeli_p2p_observe {{
          counter direct_tcp {{ }}
          counter peer_to_peer {{ }}
          chain forward {{ type filter hook forward priority -50; policy accept;
            ip saddr {a} ip daddr {b} counter name peer_to_peer;
            ip saddr {b} ip daddr {a} counter name peer_to_peer;
            ip saddr {a} ip daddr {b} tcp dport {SSH_PORT} counter name direct_tcp;
            ip saddr {b} ip daddr {a} tcp sport {SSH_PORT} counter name direct_tcp; }}
        }}''')
        for name in CLIENTS:
            try:
                wait_for(lambda: ping(name, 'wan', CANARY), 3,
                         f'{name}: clear-WAN probe is unreachable before Qeli')
            except RuntimeError:
                for namespace in (name, NAT_NAMES[name], 'qm'):
                    print(namespace, ip(namespace, 'route', 'show').stdout, file=sys.stderr)
                attempt = run(*ns(name, 'ping', '-n', '-I', 'wan', '-c', '1', '-W', '1', CANARY), check=False)
                print(attempt.stdout, attempt.stderr, self.nat_translation(), file=sys.stderr)
                raise

    def configure_nat(self, name, router):
        local, outside, remote = NAT_PRIVATE[name], NAT_PUBLIC[name], NAT_PUBLIC[peer(name)]
        # Static DNAT is deliberately peer-scoped. Only B is a TCP listener.
        tcp = (f'iifname "wan" ip saddr {remote} ip daddr {outside} tcp dport {SSH_PORT} '
               f'counter name tcp_dnat dnat to {local};') if name == 'qb' else ''
        udp = (f'iifname "wan" ip saddr {remote} ip daddr {outside} udp dport {WG_PORT} '
               f'counter name udp_dnat dnat to {local};')
        if self.consent_only or self.native_direct:
            tcp = udp = ''
        if self.port_forward:
            tcp = (f'iifname "wan" ip saddr {remote} ip daddr {outside} tcp dport {PEER_PORT} '
                   f'counter name tcp_dnat dnat to {local};')
            udp = (f'iifname "wan" ip saddr {remote} ip daddr {outside} udp dport {PEER_PORT} '
                   f'counter name udp_dnat dnat to {local};')
        remap = (f'oifname "wan" ip saddr {local} udp sport {PEER_PORT} '
                 f'counter name outbound_snat snat to {outside}:{TRANSLATED[name]};') if self.remap_udp else ''
        run(*ns(router, 'nft', '-f', '-'), text_in=f'''table ip qeli_p2p_nat {{
          counter udp_dnat {{ }}
          counter tcp_dnat {{ }}
          counter outbound_snat {{ }}
          chain inbound {{ type nat hook prerouting priority dstnat; policy accept;
            {udp}
            {tcp} }}
          chain outbound {{ type nat hook postrouting priority srcnat; policy accept;
            {remap}
            oifname "wan" ip saddr {local} counter name outbound_snat snat to {outside}; }}
          chain forward {{ type filter hook forward priority filter; policy drop;
            ct state established,related accept;
            iifname "lan" oifname "wan" ip saddr {local} accept;
            iifname "wan" oifname "lan" ip saddr {remote} ip daddr {local} ct status dnat accept; }}
        }}''')
        if self.remap_udp:
            # A NAT gateway has no peer service. Discard new traffic for its
            # own unbound ports before INPUT conntrack confirmation. Return
            # traffic recognized by a peer-created SNAT mapping uses FORWARD.
            mapped_local, mapped_remote = TRANSLATED[name], TRANSLATED[peer(name)]
            run(*ns(router, 'nft', '-f', '-'), text_in=f'''table ip qeli_mapping_evidence {{
              counter inbound_wire {{ }}
              counter outbound_wire {{ }}
              counter translated_lan {{ }}
              counter unclaimed_wan {{ }}
              chain before_translation {{ type filter hook prerouting priority -200; policy accept;
                iifname "wan" ip saddr {remote} ip daddr {outside} udp sport {mapped_remote} udp dport {mapped_local} counter name inbound_wire; }}
              chain after_translation {{ type filter hook postrouting priority 110; policy accept;
                oifname "wan" ip saddr {outside} ip daddr {remote} udp sport {mapped_local} udp dport {mapped_remote} counter name outbound_wire;
                oifname "lan" ip saddr {remote} ip daddr {local} udp sport {mapped_remote} udp dport {PEER_PORT} counter name translated_lan; }}
              chain local_in {{ type filter hook input priority filter; policy accept;
                iifname "wan" ip saddr {remote} ip daddr {outside} udp dport {{ {PEER_PORT}, {mapped_local} }} counter name unclaimed_wan drop; }}
            }}''')

    @staticmethod
    def observe_pair(namespace, first, second, family='ip', address_family='ip'):
        run(*ns(namespace, 'nft', '-f', '-'), text_in=f'''table {family} qeli_native_pair {{
          counter peer_udp {{ }}
          counter peer_tcp {{ }}
          chain forward {{ type filter hook forward priority -50; policy accept;
            {address_family} saddr {first} {address_family} daddr {second} meta l4proto udp counter name peer_udp;
            {address_family} saddr {second} {address_family} daddr {first} meta l4proto udp counter name peer_udp;
            {address_family} saddr {first} {address_family} daddr {second} meta l4proto tcp counter name peer_tcp;
            {address_family} saddr {second} {address_family} daddr {first} meta l4proto tcp counter name peer_tcp; }}
        }}''')

    def tcp_bytes(self):
        if not self.nat:
            return sum(link_bytes(name, 'abtcp') for name in CLIENTS)
        records = nft_records('qm', 'counter', 'ip', 'qeli_p2p_observe', 'direct_tcp')
        return next(item['counter']['bytes'] for item in records if 'counter' in item)

    def nat_translation(self):
        return {name: {item['counter']['name']: item['counter']['packets']
                       for item in nft_records(router, 'table', 'ip', 'qeli_p2p_nat') if 'counter' in item}
                for name, router in NAT_NAMES.items()}


def iptables(name, *args, ipv6=False):
    return run(*ns(name, 'ip6tables' if ipv6 else 'iptables', '-w', '2', *args)).stdout


def kill_switch_drops(name, ipv6=False):
    iptables(name, '-C', 'OUTPUT', '-j', KS_CHAIN, ipv6=ipv6)
    rows = iptables(name, '-nvx', '-L', KS_CHAIN, ipv6=ipv6).splitlines()
    rule = rows[-1].split()
    if len(rule) < 3 or rule[2] != 'DROP':
        raise RuntimeError(f'{name}: the Qeli kill-switch terminal DROP is missing')
    return int(rule[0])


def assert_clear_wan_blocked(canary=CANARY):
    drops = {}
    for name in CLIENTS:
        before = kill_switch_drops(name, ':' in canary)
        if ping(name, 'wan', canary):
            raise RuntimeError(f'{name}: clear-WAN canary passed with the kill switch armed')
        drops[name] = kill_switch_drops(name, ':' in canary) - before
        if drops[name] < 1:
            raise RuntimeError(f'{name}: canary did not hit the Qeli DROP rule')
    return drops


def gateway_peer_drop(underlay):
    remote = underlay.public['qb']
    route = json.loads(ip('qa', '-j', 'route', 'get', remote, 'from', '192.0.2.2', 'iif', 'lan').stdout)
    if route[0].get('dev') != 'wan':
        raise RuntimeError('LAN policy fixture does not exercise the physical FORWARD path')
    probe = '''import socket, sys
with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
    udp.sendto(b"LAN", (sys.argv[1], int(sys.argv[2])))
    tcp.settimeout(.22)
    try:
        tcp.connect((sys.argv[1], int(sys.argv[2])))
    except TimeoutError:
        pass
    else:
        raise RuntimeError("unencrypted forwarded TCP escaped")
'''
    before = kill_switch_drops('qa')
    run(*ns('ql', sys.executable, '-c', probe, remote, str(PEER_PORT)))
    dropped = kill_switch_drops('qa') - before
    record = next(item['counter'] for item in nft_records('qa', 'counter', 'ip', 'qeli_lan_check', 'escaped') if 'counter' in item)
    if dropped < 2 or record['packets']:
        raise RuntimeError(f'plain LAN peer TCP/UDP egress: {record}; FORWARD drops {dropped}')
    return dropped


def allow_lab_peer_pair():
    # This fixture represents future authorization of the encrypted peer transport.
    # The stock jump and terminal DROP remain armed throughout the run.
    for name in CLIENTS:
        other = peer(name)
        name_tcp_port = '--dport' if name == 'qa' else '--sport'
        for rule in (
            ('-o', 'wan', '-s', NAT_PRIVATE[name], '-d', NAT_PUBLIC[other],
             '-p', 'udp', '--sport', str(WG_PORT), '--dport', str(WG_PORT)),
            ('-o', 'wan', '-s', NAT_PRIVATE[name], '-d', NAT_PUBLIC[other],
             '-p', 'tcp', name_tcp_port, str(SSH_PORT)),
            ('-o', OVERLAY, '-s', LEASE[name], '-d', LEASE[other]),
            ('-o', OVERLAY, '-s', PROBE[name], '-d', PROBE[other]),
            ('-o', TCP_OVERLAY, '-s', LEASE[name], '-d', LEASE[other]),
            ('-o', TCP_OVERLAY, '-s', TCP_PROBE[name], '-d', TCP_PROBE[other]),
        ):
            iptables(name, '-I', KS_CHAIN, '1', *rule, '-m', 'comment', '--comment', 'p2p-lab-pair', '-j', 'ACCEPT')


def route_dev(name, leases=LEASE):
    family = '-6' if ':' in leases[name] else '-4'
    route = ip(name, '-json', family, 'route', 'get', leases[peer(name)], 'from', leases[name], check=False)
    return json.loads(route.stdout)[0].get('dev') if route.returncode == 0 else None


def ifindex(name, leases=LEASE):
    status = ip(name, '-json', 'addr', 'show', 'dev', QELI_TUN, check=False)
    if status.returncode == 0:
        info, = json.loads(status.stdout)
        if any(address['local'] == leases[name] for address in info['addr_info']):
            return info['ifindex']
    return None


def wait_for(predicate, seconds, failure):
    deadline = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() >= deadline:
            raise RuntimeError(failure)
        time.sleep(0.1)


class DirectPair:
    """The lab provisioner grants only the two exact client leases of one profile."""

    def __init__(self, work, tunnel_indexes, underlay):
        self.tunnel_indexes = tunnel_indexes
        self.active = RELAY
        keys = {}
        for name in CLIENTS:
            key = run('wg', 'genkey').stdout
            filename = work / (name + '.key')
            private_file(filename, key)
            keys[name] = (filename, run('wg', 'pubkey', text_in=key).stdout.strip())
        for name in CLIENTS:
            other = peer(name)
            ip(name, 'link', 'add', OVERLAY, 'type', 'wireguard')
            run(*ns(name, 'wg', 'set', OVERLAY, 'listen-port', str(WG_PORT),
                    'private-key', str(keys[name][0]), 'peer', keys[other][1],
                    'allowed-ips', f'{LEASE[other]}/32,{PROBE[other]}/32',
                    'endpoint', f'{underlay.udp_endpoint[other]}:{WG_PORT}'))
            ip(name, 'addr', 'add', PROBE[name] + '/30', 'dev', OVERLAY)
            ip(name, 'link', 'set', OVERLAY, 'mtu', '1280', 'up')
            if ip(name, 'route', 'show', 'exact', LEASE[other] + '/32').stdout.strip():
                raise RuntimeError('peer host route is already owned')

    def preferred_path(self):
        if any(ifindex(name) != self.tunnel_indexes[name] for name in CLIENTS):
            return RELAY
        # A reply proves both directions. Keep one initiator to avoid synchronizing
        # competing first handshakes across the two ends of the lab link.
        for transport, address in (('udp', PROBE['qb']), ('tcp', TCP_PROBE['qb'])):
            if ping('qa', DEVICES[transport], address):
                return transport
        return RELAY

    def route(self, name, previous, next_path):
        common = (LEASE[peer(name)] + '/32', 'metric', '97')
        if next_path == RELAY:
            # A vanished tunnel has already lost its routes. Delete only our own route.
            current = ip(name, '-json', 'route', 'show', 'exact', common[0]).stdout
            if any(row.get('dev') == DEVICES[previous] and row.get('metric') == 97
                   for row in json.loads(current)):
                ip(name, 'route', 'del', *common, 'dev', DEVICES[previous])
        else:
            operation = 'add' if previous == RELAY else 'replace'
            ip(name, 'route', operation, *common, 'dev', DEVICES[next_path], 'src', LEASE[name])

    def switch(self, next_path):
        previous = self.active
        if next_path == previous:
            return
        if previous == RELAY and not all(route_dev(name) == QELI_TUN for name in CLIENTS):
            raise RuntimeError('Qeli relay route is not available for both leases')
        changed = []
        try:
            for name in CLIENTS:
                self.route(name, previous, next_path)
                changed.append(name)
        except Exception:
            if next_path != RELAY:
                for name in changed:
                    self.route(name, next_path, previous)
            raise
        self.active = next_path

    def monitor(self, stop):
        previous = None
        consecutive = 0
        while not stop.is_set():
            preferred = self.preferred_path()
            consecutive = consecutive + 1 if preferred == previous else 1
            previous = preferred
            if consecutive >= 2:
                self.switch(preferred)
            stop.wait(0.2)


def stock_kill_switch_checks(underlay):
    before = kill_switch_drops('qa')
    if ping('qa', OVERLAY, PROBE['qb']):
        raise RuntimeError('stock kill switch unexpectedly authorized the independent UDP tunnel')
    send_udp = "import socket, sys; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'lab-probe', (sys.argv[1], int(sys.argv[2])))"
    run(*ns('qa', sys.executable, '-c', send_udp, underlay.udp_endpoint['qb'], str(WG_PORT)), check=False)
    udp = kill_switch_drops('qa') - before
    before = kill_switch_drops('qa')
    check = '''
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.5):
    pass
'''
    if run(*ns('qa', sys.executable, '-c', check, underlay.tcp_endpoint['qb'], str(SSH_PORT)),
           check=False).returncode == 0:
        raise RuntimeError('stock kill switch unexpectedly authorized a TCP connection to the peer')
    tcp = kill_switch_drops('qa') - before
    if min(udp, tcp) < 1:
        raise RuntimeError('stock firewall denial did not produce both kill-switch DROP counter increases')
    return {'udp_drop_packets': udp, 'tcp_drop_packets': tcp, 'clear_wan': assert_clear_wan_blocked()}


def start_direct_tcp(work, start, underlay):
    """Use an authenticated OpenSSH point-to-point TUN as a lab TCP transport."""
    host_key, client_key = work / 'tcp-host', work / 'tcp-client'
    for key in (host_key, client_key):
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key))
    authorized = work / 'authorized_keys'
    private_file(authorized, f'tunnel="{SSH_TUN_UNIT}" ' + client_key.with_suffix('.pub').read_text())
    known_hosts = work / 'known_hosts'
    private_file(known_hosts, f'[{underlay.tcp_endpoint["qb"]}]:{SSH_PORT} ' + host_key.with_suffix('.pub').read_text())
    server_conf = work / 'sshd.conf'
    private_file(server_conf, f'''Port {SSH_PORT}
ListenAddress {underlay.tcp_listener}
PidFile {work}/sshd.pid
HostKey {host_key}
AuthorizedKeysFile {authorized}
AllowUsers root
PermitRootLogin prohibit-password
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowAgentForwarding no
AllowTcpForwarding no
AllowStreamLocalForwarding no
X11Forwarding no
PermitTTY no
PermitTunnel point-to-point
MaxSessions 0
''')
    privilege_dir = Path('/run/sshd')
    privilege_dir.mkdir(exist_ok=True)
    privilege_dir.chmod(0o755)
    # sshd requires an absolute self path for re-exec on this Debian lab.
    start('qb', 'direct-sshd', '/usr/sbin/sshd', '-D', '-e', '-f', str(server_conf))
    wait_for(lambda: f':{SSH_PORT}' in run(*ns('qb', 'ss', '-Hlnt')).stdout,
             6, 'direct TCP listener did not start')
    policy = None
    if underlay.nat:
        policy = stock_kill_switch_checks(underlay)
        allow_lab_peer_pair()
    start('qa', 'direct-ssh', 'ssh', '-F', '/dev/null', '-N', '-T', '-i', str(client_key),
          '-p', str(SSH_PORT), '-w', f'{SSH_TUN_UNIT}:{SSH_TUN_UNIT}',
          '-o', 'IdentityAgent=none', '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
          '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={known_hosts}',
          '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ExitOnForwardFailure=yes',
          '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=3', f'root@{underlay.tcp_endpoint["qb"]}')
    wait_for(lambda: all(ip(name, 'link', 'show', TCP_OVERLAY, check=False).returncode == 0 for name in CLIENTS),
             8, 'direct TCP tunnel did not establish')
    for name in CLIENTS:
        other = peer(name)
        # SSH authenticates the peer. Confine its inner traffic to the two granted
        # IPv4 addresses and the dedicated probe pair, as WireGuard AllowedIPs does.
        rules = f'''table inet qeli_p2p_tcp_scope {{
          chain ingress {{ type filter hook prerouting priority filter; policy accept;
            iifname "{TCP_OVERLAY}" ip saddr {LEASE[other]} ip daddr {LEASE[name]} accept;
            iifname "{TCP_OVERLAY}" ip saddr {TCP_PROBE[other]} ip daddr {TCP_PROBE[name]} accept;
            iifname "{TCP_OVERLAY}" drop; }}
        }}'''
        run(*ns(name, 'nft', '-f', '-'), text_in=rules)
        ip(name, 'addr', 'add', TCP_PROBE[name] + '/30', 'dev', TCP_OVERLAY)
        ip(name, 'link', 'set', TCP_OVERLAY, 'mtu', '1280', 'up')
    wait_for(lambda: ping('qa', TCP_OVERLAY, TCP_PROBE['qb']), 3,
             'direct TCP tunnel did not pass its initial round trip')
    return policy


def link_bytes(name, interface):
    row, = json.loads(ip(name, '-json', '-stats', 'link', 'show', 'dev', interface).stdout)
    stats = row['stats64']
    return stats['rx']['bytes'] + stats['tx']['bytes']


def counters(underlay):
    udp = 0
    for name in CLIENTS:
        transfer = run(*ns(name, 'wg', 'show', OVERLAY, 'transfer')).stdout.split()
        udp += int(transfer[1]) + int(transfer[2])
    return {RELAY: sum(link_bytes('qs', interface) for interface in underlay.server_links),
            'udp': udp, 'tcp': underlay.tcp_bytes()}


def exchange(client, tcp_size=PAYLOAD, udp_count=UDP_COUNT):
    client.stdin.write(f'{tcp_size} {UDP_SIZE} {udp_count}\n')
    client.stdin.flush()
    if client.stdout.readline().strip() != 'OK':
        raise RuntimeError('the original TCP socket or UDP echo failed')


def measure(stage, client, path, underlay):
    expected = DEVICES[path]
    paths = {name: route_dev(name) for name in CLIENTS}
    if set(paths.values()) != {expected}:
        raise RuntimeError(f'{stage}: wrong routes {paths}')
    before = counters(underlay)
    exchange(client)
    delta = {name: after - before[name] for name, after in counters(underlay).items()}
    copies = 2 if underlay.nat and path == 'tcp' else 4
    if delta[path] < copies * (PAYLOAD + UDP_SIZE * UDP_COUNT) or any(
        amount > QUIET_LIMIT for name, amount in delta.items() if name != path
    ):
        raise RuntimeError(f'{stage}: unexpected byte counters {delta}')
    return {'stage': stage, 'path': path, 'route': expected,
            'server_link_bytes': delta[RELAY], 'direct_wireguard_bytes': delta['udp'],
            'direct_tcp_link_bytes': delta['tcp'],
            'tcp_echo_bytes_each_way': PAYLOAD, 'udp_echoes': UDP_COUNT}


def fault(transport, enabled, underlay):
    table = 'qeli_p2p_fault_' + transport
    if underlay.nat:
        if enabled:
            a, b = (underlay.public[name] for name in CLIENTS)
            # Native peers can initiate from either side. Match the complete pair
            # and transport on the isolated transit router, including TCP retries.
            if underlay.native_direct:
                f = underlay.ip_family
                run(*ns('qm', 'nft', '-f', '-'), text_in=f'''table {underlay.observer_family} {table} {{
                  chain forward {{ type filter hook forward priority -100; policy accept;
                    {f} saddr {a} {f} daddr {b} meta l4proto {transport} counter drop;
                    {f} saddr {b} {f} daddr {a} meta l4proto {transport} counter drop; }}
                }}''')
                return
            port = WG_PORT if transport == 'udp' else SSH_PORT
            inbound = 'dport' if transport == 'udp' else 'sport'
            run(*ns('qm', 'nft', '-f', '-'), text_in=f'''table ip {table} {{
              chain forward {{ type filter hook forward priority -100; policy accept;
                ip saddr {a} ip daddr {b} {transport} dport {port} counter drop;
                ip saddr {b} ip daddr {a} {transport} {inbound} {port} counter drop; }}
            }}''')
        else:
            run(*ns('qm', 'nft', 'delete', 'table', underlay.observer_family, table))
        return
    interface, port, inbound = ('ab', WG_PORT, 'dport') if transport == 'udp' else ('abtcp', SSH_PORT, 'sport')
    if enabled:
        rules = f'''table ip {table} {{
          chain ingress {{ type filter hook input priority -100; policy accept;
            iifname "{interface}" {transport} {inbound} {port} counter drop; }}
          chain egress {{ type filter hook output priority -100; policy accept;
            oifname "{interface}" {transport} dport {port} counter drop; }}
        }}'''
        run(*ns('qa', 'nft', '-f', '-'), text_in=rules)
    else:
        run(*ns('qa', 'nft', 'delete', 'table', 'ip', table))


def fault_drops(transport, underlay):
    return nft_rule_drops(nft_records('qm' if underlay.nat else 'qa', 'table', underlay.observer_family, 'qeli_p2p_fault_' + transport))


def check_native_consent(binary, transport, work, underlay, clients, start_client, echo_socket, port, indexes, opt_in):
    """Observe only native Qeli consent. The fixture never opens a direct carrier or firewall exception."""
    leases = underlay.leases

    def events(name, marker):
        return (work / (name + '.log')).read_text(errors='replace').count(marker)

    def measure_relay(expected_indexes):
        if any(ifindex(n, leases) != expected_indexes[n] or route_dev(n, leases) != QELI_TUN for n in CLIENTS):
            raise RuntimeError('Qeli changed the TUN or relay route during consent')
        before = link_bytes('qs', 'sw')
        exchange(echo_socket)
        transferred = link_bytes('qs', 'sw') - before
        if transferred < 4 * (PAYLOAD + UDP_SIZE * UDP_COUNT):
            raise RuntimeError(f'insufficient echo traffic on the relay interface: {transferred} bytes')
        return transferred

    def verify_single_accept():
        accepts = [line for line in (work / 'echo.log').read_text().splitlines() if line.startswith('ACCEPT ')]
        if accepts != [f'ACCEPT {leases["qa"]}:{port}']:
            raise RuntimeError('the echo listener did not retain exactly one original TCP connection')

    echoes = [measure_relay(indexes)]
    grant = 'peer consent granted'
    if opt_in != 'both':
        # Cover the full eight-second invitation window from connected clients.
        time.sleep(9)
    else:
        wait_for(lambda: all(events(name, grant) for name in CLIENTS), 15,
                 'bilateral peer grants missing from authenticated client sessions')
    grants = {name: events(name, grant) for name in CLIENTS}
    if set(grants.values()) != {1 if opt_in == 'both' else 0}:
        raise RuntimeError(f'unexpected number of grant transitions: {grants}')
    echoes.append(measure_relay(indexes))
    verify_single_accept()
    stock_drops = assert_clear_wan_blocked()
    translated = underlay.nat_translation()
    if any(row['outbound_snat'] == 0 or row['tcp_dnat'] or row['udp_dnat'] for row in translated.values()):
        raise RuntimeError(f'expected outbound NAT only: {translated}')
    evidence = {'status': 'PASS', 'qeli_carrier': transport, 'qeli_version': run(str(binary), '--version').stdout.strip(),
                'opt_in': opt_in, 'grant_transitions': grants,
                'server_interface_bytes_per_exchange': echoes,
                'tcp_echo_bytes_each_way_per_exchange': PAYLOAD, 'udp_echoes_per_exchange': UDP_COUNT,
                'retained_tcp_connection': True, 'retained_tun_ifindexes': indexes,
                'clear_wan_drop_packets': stock_drops, 'nat_translation_packets': translated}
    if opt_in == 'both':
        if events('qa', 'peer consent revoked') or clients['qb'].poll() is not None:
            raise RuntimeError('authorization was revoked or peer exited before the retirement stimulus')
        started = time.monotonic()
        if transport == 'tcp':
            clients['qb'].terminate()
            clients['qb'].wait(timeout=8)
            method = 'client_SIGTERM'
        else:
            # Datagram sessions have an idle reaper. An explicit administrative removal
            # makes the server retire this lease while its thirty-second grant is live.
            run(*ns('qs', str(binary), 'kick', 'qb', '--socket', str(work / 'control.sock')))
            method = 'server_kick'
        wait_for(lambda: events('qa', 'peer consent revoked') == 1, 6, 'survivor did not receive revocation')
        if clients['qa'].poll() is not None or ifindex('qa', leases) != indexes['qa']:
            raise RuntimeError('surviving client lost its original TUN')
        evidence.update(revocation_trigger=method,
                        survivor_revoke_ms=round((time.monotonic() - started) * 1000))
        # The echo listener and both ends of the application connection outlive the Qeli
        # process. Rejoin using the same lease, with consent disabled on the returning peer.
        if clients['qb'].poll() is None:
            clients['qb'].terminate()
        clients['qb'].wait(timeout=8)
        config = (work / 'qb.conf').read_text()
        option = f'experimental_peer = {leases["qa"]}\n'
        if config.count(option) != 1:
            raise RuntimeError('cannot identify the single native consent option on qb')
        private_file(work / 'qb-relay.conf', config.replace(option, ''))
        restarted = start_client('qb', 'qb-relay')
        wait_for(lambda: ifindex('qb', leases) and route_dev('qb', leases) == QELI_TUN
                 and ping('qa', QELI_TUN, leases['qb']),
                 15, 'returning peer could not exchange traffic through the relay')
        if restarted.poll() is not None or events('qb-relay', grant) or events('qa', grant) != 1:
            raise RuntimeError('the returning peer exited or obtained a fresh grant without consent')
        evidence.update(after_revoke_server_link_bytes=measure_relay({'qa': indexes['qa'], 'qb': ifindex('qb', leases)}),
                        after_revoke_clear_wan_drop_packets=assert_clear_wan_blocked(),
                        returning_peer_tun_ifindex=ifindex('qb', leases))
        verify_single_accept()
    record = next(item['counter'] for item in nft_records(
        'qm', 'counter', 'ip', 'qeli_p2p_observe', 'peer_to_peer') if 'counter' in item)
    if record['packets'] != 0:
        raise RuntimeError(f'native consent sent traffic directly between the gateways: {record}')
    evidence['peer_to_peer_packets'] = record['packets']
    if opt_in != 'both':
        # Check before the intentionally blocking gateway rules as well as on
        # the transit router. Dropped direct attempts must not count as silence.
        attempted = {name: nft_rule_drops(nft_records(router, 'table', 'ip', 'qeli_consent_only'))
                     for name, router in NAT_NAMES.items()}
        if any(attempted.values()):
            raise RuntimeError(f'unilateral consent attempted direct egress: {attempted}')
        evidence['direct_attempts_at_nat_gateways'] = attempted
    return evidence


def check_native_direct(binary, transport, work, underlay, clients, echo_socket, port, indexes,
                        crash_restart=None, reload_peer_policy=None):
    """Measure native authenticated traffic on the relay link and both independent gateways."""
    namespaces = underlay.monitors
    leases = underlay.leases

    def paths():
        return {name: re.findall(r'peer payload path=(udp|tcp|server)\b',
                                 (work / (name + '.log')).read_text(errors='replace')) for name in CLIENTS}

    def poll_path(expected):
        if any(proc.poll() is not None for proc in clients.values()):
            raise RuntimeError('a primary Qeli process exited during a path change')
        # A small ordinary application packet drives demand and path visibility.
        if not ping('qa', QELI_TUN, leases['qb']):
            return False
        return all(history and history[-1] == expected for history in paths().values())

    def wait_path(expected):
        wait_for(lambda: poll_path(expected), 24, f'both clients did not select {expected}')

    def snapshot():
        wire = {}
        for namespace in namespaces:
            family = underlay.observer_family if namespace == 'qm' else underlay.ip_family
            for entry in nft_records(namespace, 'table', family, 'qeli_native_pair'):
                if 'counter' in entry:
                    counter = entry['counter']
                    wire[namespace + '_' + counter['name']] = counter['bytes']
        wire['server'] = link_bytes('qs', 'sw')
        return wire

    original_gateway_generation = True
    def marked_rules(name):
        ipv6 = underlay.ip_family == 'ip6'
        chain = KS_CHAIN
        if underlay.gateway_nat and name == 'qa':
            rows = iptables(name, '-S', ipv6=ipv6).splitlines()
            admin = next(i for i, row in enumerate(rows) if row.startswith('-A OUTPUT ') and 'qeli-fixture-admin' in row)
            stock = rows.index('-A OUTPUT -j ' + KS_CHAIN)
            refs = [(i, m.group(1)) for i, row in enumerate(rows)
                    if (m := re.search(r' -j (QELI_PL_[0-9a-f]{16})$', row))]
            if (original_gateway_generation and admin >= stock) or len(refs) > 1:
                raise RuntimeError('gateway peer permissions reordered administrator policy or gained extra references')
            if not refs:
                if any(row.startswith('-N QELI_PL_') for row in rows):
                    return ['gateway peer chain is still being retired']
                return []
            pos, chain = refs[0]
            if pos + 1 != stock or not rows[pos].startswith('-A OUTPUT ') or admin >= pos:
                raise RuntimeError('gateway peer permissions are not immediately before the stock OUTPUT jump')
        return [line for line in iptables(name, '-S', chain, ipv6=ipv6).splitlines()
                if f'-d {underlay.public[peer(name)]}/{128 if ipv6 else 32}' in line and '-m mark' in line
                and '-o wan' in line and str(PEER_PORT) in line and '-j ACCEPT' in line]

    def unmarked_sockets(mapped_ports=TRANSLATED):
        probe = '''
import errno, socket, sys
proto, local, remote, sport, dport = sys.argv[1:]
with socket.socket(socket.AF_INET6 if ":" in local else socket.AF_INET, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wan")
    assert s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == 0
    s.bind((local, int(sport)))
    s.settimeout(0.35)
    try:
        if proto == "udp":
            s.sendto(b"", (remote, int(dport)))
        else:
            s.connect((remote, int(dport)))
            raise RuntimeError("unmarked TCP connect succeeded")
    except TimeoutError:
        pass
    except OSError as error:
        # An OUTPUT DROP can synchronously reach the sender as EPERM.
        if error.errno not in (errno.EPERM, errno.EACCES):
            raise
'''
        observations = {}
        for name in CLIENTS:
            rules = marked_rules(name)
            expected = [('udp', PEER_PORT, PEER_PORT), ('tcp', PEER_PORT, None), ('tcp', None, PEER_PORT)]
            if underlay.remap_udp:
                # The same bound UDP socket authenticates its announced and separately
                # observed candidate; TCP still has only its original listening port.
                expected.append(('udp', PEER_PORT, mapped_ports[peer(name)]))
            actual = []
            marks = set()
            for rule in rules:
                words = rule.split()
                def argument(flag):
                    return words[words.index(flag) + 1] if flag in words else None
                if argument('-s') != f'{underlay.local[name]}/{128 if underlay.ip_family == "ip6" else 32}' or '--socket-exists' not in words:
                    raise RuntimeError(f'{name}: peer allowance lacks a local socket or exact source')
                marks.add(argument('--mark'))
                actual.append((argument('-p'), argument('--sport'), argument('--dport')))
            expected = [(proto, str(sport) if sport else None, str(dport) if dport else None)
                        for proto, sport, dport in expected]
            if len(marks) != 1 or None in marks or set(actual) != set(expected) or len(actual) != len(expected):
                raise RuntimeError(f'{name}: incorrect peer allowance scopes: {actual}')
            probes = [('udp', PEER_PORT, 'udp'), ('tcp', PEER_PORT, 'tcp')]
            if underlay.remap_udp:
                probes.append(('udp', mapped_ports[peer(name)], 'udp_observed'))
            for proto, remote_port, label in probes:
                ipv6 = underlay.ip_family == 'ip6'
                before = kill_switch_drops(name, ipv6)
                sent = run(*ns(name, sys.executable, '-c', probe, proto, underlay.local[name], underlay.public[peer(name)],
                               str(UNMARKED_PORT), str(remote_port)), check=False)
                if sent.returncode:
                    raise RuntimeError(f'{name}: unmarked {proto} probe failed: {sent.stderr.strip()}')
                dropped = kill_switch_drops(name, ipv6) - before
                if dropped < 1:
                    raise RuntimeError(f'{name}: unmarked {proto} did not hit terminal DROP')
                observations[name + '_' + label] = dropped
            records = nft_records(name, 'counter', underlay.ip_family, 'qeli_unmarked_check', 'escaped')
            if next(item['counter']['packets'] for item in records if 'counter' in item):
                raise RuntimeError(f'{name}: unmarked socket reached physical egress')
        return observations

    def measure_native(stage, path):
        if any(ifindex(n, leases) != indexes[n] or route_dev(n, leases) != QELI_TUN for n in CLIENTS):
            raise RuntimeError(f'{stage}: Qeli replaced its TUN or the application route')
        load_phase = underlay.verify_status and stage in ('initial_relay', 'direct_udp', 'blocked_udp')
        tcp_size = LOAD_TCP_BYTES if load_phase else PAYLOAD
        proc_dirs = {}
        if load_phase:
            for name, process in clients.items():
                proc_dir = Path('/proc') / str(process.pid)
                if process.poll() is not None or not (proc_dir / 'exe').samefile(binary):
                    raise RuntimeError(f'{name}: cannot identify the live Qeli client for RSS measurement')
                # clear_refs=5 resets only this disposable client's high-water
                # mark to its current RSS. Each phase gets its own kernel peak.
                (proc_dir / 'clear_refs').write_text('5\n')
                proc_dirs[name] = proc_dir
        before = snapshot()
        started = time.monotonic_ns()
        exchange(echo_socket, tcp_size)
        elapsed_ns = time.monotonic_ns() - started
        delta = {key: value - before[key] for key, value in snapshot().items()}
        load = {}
        if load_phase:
            peaks = {}
            for name, proc_dir in proc_dirs.items():
                match = re.search(r'(?m)^VmHWM:\s+(\d+) kB$', (proc_dir / 'status').read_text())
                if not match or int(match[1]) <= 0:
                    raise RuntimeError(f'{name}: kernel did not provide the phase peak RSS')
                peaks[name] = int(match[1])
            load = {'elapsed_echo_ms': round(elapsed_ns / 1e6, 3), 'client_peak_rss_kib': peaks,
                    'tcp_streams': 1, 'tcp_echo_chunk_bytes': 16384, 'udp_echo_size_bytes': UDP_SIZE}
        reported = {}
        if underlay.verify_status:
            for name in CLIENTS:
                def current_status():
                    try:
                        status = json.loads((work / (name + '.status')).read_text())
                    except (FileNotFoundError, json.JSONDecodeError):
                        return False
                    metrics = status.get('stats', {}).get('peer_direct', {})
                    if metrics.get('vpn_address') != leases[peer(name)] or metrics.get('path') != path:
                        return False
                    if path != RELAY and (not metrics.get(path + '_tx_bytes') or not metrics.get(path + '_rx_bytes')):
                        return False
                    reported[name] = metrics['reason']
                    return True
                wait_for(current_status, 6, f'{name}: status failed to report the verified {path} payload path')
        useful = tcp_size + UDP_SIZE * UDP_COUNT
        carrying = {'server': 4 * useful} if path == RELAY else {
            nsname + '_peer_' + path: 2 * useful for nsname in namespaces}
        if (any(delta[key] < threshold for key, threshold in carrying.items()) or
                any(value > QUIET_LIMIT for key, value in delta.items() if key not in carrying)):
            raise RuntimeError(f'{stage}: expected {path}; observed wire byte deltas {delta}')
        gateway_evidence = {}
        if underlay.gateway_nat:
            before_drop = kill_switch_drops('qa')
            if ping('ql', 'client', underlay.canary) or kill_switch_drops('qa') <= before_drop:
                raise RuntimeError(f'{stage}: clear LAN traffic did not hit the Qeli FORWARD kill switch')
            if not ping('ql', 'client', leases['qb']):
                raise RuntimeError(f'{stage}: LAN routing via Qeli failed')
            gateway_evidence['lan_wan_blocked_and_peer_reachable'] = True
            gateway_evidence['plain_lan_peer_drops'] = gateway_peer_drop(underlay)
        return {'stage': stage, 'path': path, 'wire_byte_deltas': delta, **gateway_evidence,
                'tcp_echo_bytes_each_way': tcp_size, 'udp_echoes_each_way': UDP_COUNT,
                'clear_wan_drop_packets': assert_clear_wan_blocked(underlay.canary),
                **({'load': load} if load else {}),
                **({'reported_reasons': reported} if reported else {})}

    # Both direct protocols are blocked before clients start, including authentication.
    wait_path(RELAY)
    phases = [measure_native('initial_relay', RELAY)]
    def remap_stats():
        return {r['counter']['name']: [r['counter']['packets'], r['counter']['bytes']]
                for r in nft_records('qm', 'table', 'ip', 'qeli_port_remap') if 'counter' in r}

    if underlay.block_observation:
        # Await both attempts. The real primary stays available; only the locator
        # datagrams are discarded. The UDP peer ports are otherwise reachable.
        fault('udp', False, underlay)
        wait_for(lambda: all(remap_stats()['seen_' + n][0] > 0 for n in CLIENTS),
                 20, 'both clients must try to register an observed port')
        time.sleep(8)
        wait_path(RELAY)
        phases.append(measure_native('observation_blocked', RELAY))
        observed = remap_stats()
        if any(observed[key][0] for key in ('mapped_ab', 'mapped_ba')):
            raise RuntimeError(f'unconfirmed mapped endpoints received direct probes: {observed}')
        return {'status': 'PASS', 'primary': transport, 'mode': 'blocked_udp_observation',
                'translated_udp_ports': TRANSLATED, 'observation_counters': observed,
                'phases': phases, 'retained_tcp_connection': True, 'retained_tun_ifindexes': indexes}
    for channel in ('tcp', 'udp'):
        if not (underlay.rotate_mapping and channel == 'tcp'):
            fault(channel, False, underlay)
    wait_path('udp')
    before_mapped = remap_stats() if underlay.remap_udp else {}
    phases.append(measure_native('direct_udp', 'udp'))
    if underlay.remap_udp:
        observed = remap_stats()
        if (any(observed[key][0] < 1 for key in ('seen_qa', 'seen_qb')) or
                any(observed[key][1] - before_mapped[key][1] < PAYLOAD for key in ('mapped_ab', 'mapped_ba'))):
            raise RuntimeError(f'payload did not use both independently remapped UDP ports: {observed}')
        phases[-1].update(translated_udp_ports=TRANSLATED, observation_counters=observed)
    if underlay.rotate_mapping:
        # Keep primary TCP and its conntrack entry intact. Translate the native
        # UDP port on the WAN side of the existing NAT. Inbound port translation
        # precedes conntrack; outbound translation follows ordinary SNAT.
        original, moved = TRANSLATED['qa'], ROTATED_QA_PORT
        public = underlay.public['qa']
        before_drops = unmarked_sockets()
        run(*ns('qm', 'nft', '-f', '-'), text_in=f'''table ip qeli_rotated_pair {{
          counter new_ab {{ }}
          counter new_ba {{ }}
          counter new_locator {{ }}
          chain wire {{ type filter hook forward priority -110; policy accept;
            ip saddr {public} ip daddr {NAT_PUBLIC['qb']} udp sport {moved} udp dport {TRANSLATED['qb']} counter name new_ab;
            ip saddr {NAT_PUBLIC['qb']} ip daddr {public} udp sport {TRANSLATED['qb']} udp dport {moved} counter name new_ba;
            ip saddr {public} ip daddr {NAT_SERVER} udp sport {moved} udp dport 45443 @th,64,32 0x51504f31 counter name new_locator; }}
        }}''')
        run(*ns('qb','nft','add','rule','ip','qeli_unmarked_check','output','oifname','wan','ip','daddr',public,
                'udp','sport',str(UNMARKED_PORT),'udp','dport',str(moved),'counter','name','escaped'))
        run(*ns('qna', 'nft', '-f', '-'), text_in=f'''table ip qeli_live_mapping {{
          chain inbound {{ type filter hook prerouting priority -305; policy accept;
            iifname "wan" ip daddr {public} udp dport {original} drop;
            iifname "wan" ip daddr {public} udp dport {moved} udp dport set {original}; }}
          chain outbound {{ type filter hook postrouting priority 120; policy accept;
            oifname "wan" ip saddr {public} udp sport {original} udp sport set {moved}; }}
        }}''')
        def rotation_wire():
            return {r['counter']['name']:r['counter']['bytes']
                    for r in nft_records('qm','table','ip','qeli_rotated_pair') if 'counter' in r}
        with ThreadPoolExecutor(max_workers=1) as pool:
            inflight = pool.submit(exchange, echo_socket, 16 * 1024, 0)
            wait_path(RELAY)
            inflight.result(timeout=12)
        phases.append(measure_native('mapping_changed_relay', RELAY))
        wait_for(lambda: poll_path('udp') and all(rotation_wire().values()), 65,
                 'clients failed to regain UDP with a newly authenticated NAT mapping')
        before = rotation_wire()
        phases.append(measure_native('direct_udp_on_new_mapping','udp'))
        after = rotation_wire()
        if any(after[k]-before[k] < PAYLOAD for k in ('new_ab','new_ba')):
            raise RuntimeError(f'not enough payload bytes on the changed mapping: {before}, {after}')
        unmarked = unmarked_sockets({**TRANSLATED,'qa':moved})
        accepts = [line for line in (work/'echo.log').read_text().splitlines() if line.startswith('ACCEPT ')]
        if accepts != [f'ACCEPT {leases["qa"]}:{port}']:
            raise RuntimeError('application TCP connection changed during NAT port rotation')
        return {'status':'PASS','mode':'live_nat_mapping_change','primary':transport,'phases':phases,
                'qa_public_udp_ports':[original,moved],'wire_bytes':after,'retained_tcp_connection':True,
                'retained_tun_ifindexes':indexes,'initial_unmarked_wan_drops':before_drops,'unmarked_wan_drops':unmarked}
    if crash_restart is not None:
        # Record the resources owned by the active grant before killing its
        # process. A restarted client has the same state directory and no peer
        # opt-in, so none of these resources should be created again.
        journal_dir = work / 'state-qa' / 'peer-reverse-v1-0'
        receipts = {file: json.loads(file.read_text())['pair']
                    for file in journal_dir.glob('peer-*.json')}
        if not underlay.gateway_nat and not any(pair['peer'] == underlay.public['qb'] for pair in receipts.values()):
            raise RuntimeError('strict reverse-path scope is missing on the active IPv4 client')
        table_ids = {str(pair['table']) for pair in receipts.values()}
        nft_names = {pair['name'] for pair in receipts.values()}

        def remnants():
            rules = json.loads(ip('qa', '-j', '-N', '-4', 'rule', 'show').stdout)
            routes = json.loads(ip('qa', '-j', '-N', '-4', 'route', 'show', 'table', 'all').stdout)
            tables = nft_records('qa', 'tables')
            return {'policy_rules': sum(str(rule.get('table')) in table_ids for rule in rules),
                    'peer_routes': sum(str(route.get('table')) in table_ids for route in routes),
                    'nft_tables': sum(item.get('table', {}).get('name') in nft_names for item in tables),
                    'receipts': sum(file.is_file() for file in receipts),
                    'marked_peer_allowances': len(marked_rules('qa'))}

        before_crash = remnants()
        if not before_crash['marked_peer_allowances'] or ((receipts or not underlay.gateway_nat) and not all(before_crash.values())):
            raise RuntimeError(f'incomplete pre-crash kernel / receipt evidence: {before_crash}')
        clients['qa'].kill()
        if clients['qa'].wait(timeout=5) != -signal.SIGKILL:
            raise RuntimeError('test client did not exit from SIGKILL')
        crash_drops = assert_clear_wan_blocked(underlay.canary)
        crash_lan_drops = gateway_peer_drop(underlay) if underlay.gateway_nat else None
        after_crash = remnants()
        name = 'qa-recovered'
        conf = (work / 'qa.conf').read_text()
        private_file(work / (name + '.conf'), re.sub(r'(?m)^experimental_peer\s*=.*\n', '', conf))
        original_gateway_generation = False
        clients['qa'] = crash_restart('qa', name)
        wait_for(lambda: clients['qa'].poll() is None and ifindex('qa', leases)
                 and route_dev('qa', leases) == QELI_TUN and ping('qa', QELI_TUN, leases['qb']),
                 45, 'client did not recover its relay connectivity after SIGKILL')
        wait_for(lambda: not any(remnants().values()), 12, 'orphaned direct-peer resources survived restart')
        after_restart = remnants()
        before = snapshot()
        checks = run(*ns('qa', 'env', 'LC_ALL=C', 'ping', '-n', '-q', '-c', '16', '-i', '.04',
                         '-W', '1', '-s', '960', '-I', leases['qa'], leases['qb']))
        wire = {key: value - before[key] for key, value in snapshot().items()}
        if ('16 packets transmitted, 16 received' not in checks.stdout or wire['server'] < 4*16*960
                or any(value > QUIET_LIMIT for key, value in wire.items() if key != 'server')):
            raise RuntimeError(f'client failed to return via the relay: {wire}')
        return {'status': 'PASS', 'primary': transport, 'mode': 'crash_and_restart', 'phases': phases,
                'before_crash': before_crash, 'after_sigkill': after_crash, 'after_restart': after_restart,
                'post_crash_clear_wan_drops': crash_drops, 'restarted_relay_wire_bytes': wire,
                **({'post_crash_plain_lan_peer_drops':crash_lan_drops} if crash_lan_drops is not None else {})}
    other_family = None
    if leases == LEASE6:
        # The same two dual-stack clients also own IPv4 leases. The IPv6 pair
        # grant can never move their IPv4 traffic onto the direct path.
        before = snapshot()
        observed = run(*ns('qa', 'env', 'LC_ALL=C', 'ping', '-4', '-n', '-q', '-c', '48',
                           '-i', '0.03', '-W', '1', '-s', '960', '-I', LEASE['qa'], LEASE['qb']))
        if '48 packets transmitted, 48 received' not in observed.stdout:
            raise RuntimeError(f'unselected IPv4 pair lost relay traffic: {observed.stdout}')
        other_family = {key: value - before[key] for key, value in snapshot().items()}
        if (other_family['server'] < 4 * 48 * 960 or
                any(value > QUIET_LIMIT for key, value in other_family.items() if key != 'server')):
            raise RuntimeError(f'unselected IPv4 pair used an unexpected path: {other_family}')
    unmarked = unmarked_sockets()
    # A single bilateral grant is valid at most 30 seconds; continued work past
    # that interval checks renewal even when only one application sends.
    fields = ('udp_tx_bytes', 'udp_rx_bytes', 'tcp_tx_bytes', 'tcp_rx_bytes', 'relay_admitted_bytes')

    def payload_sample(quiet=False):
        # Clients sample every two seconds. Use the sample time inside each
        # atomic status file, so a delayed write cannot supply an old boundary.
        since = time.time_ns() // 1_000_000
        previous = None
        settled = {}

        def fresh():
            nonlocal since, previous
            current = {}
            for name in CLIENTS:
                status = json.loads((work / (name + '.status')).read_text())
                metrics = status.get('stats', {}).get('peer_direct', {})
                if (status['updated_at_ms'] <= since or metrics.get('vpn_address') != leases[peer(name)]
                        or metrics.get('path') != 'udp'):
                    return False
                current[name] = {field: metrics[field] for field in fields}
            if quiet and current != previous:
                # Let any final ping or delayed ACK from the preceding phases
                # drain before starting the one-way receiver and its timeout.
                previous = current
                since = time.time_ns() // 1_000_000
                return False
            settled.update(current)
            return True

        wait_for(fresh, 10, 'could not get fresh UDP payload counters for both clients')
        return settled

    count, size = 96, 1000
    expected_bytes = count * (size + 8 + (40 if ':' in leases['qa'] else 20))
    payload_before = payload_sample(quiet=True)
    one_way = '''
import socket, sys, time
role, sender, receiver, count, size = sys.argv[1:]
with socket.socket(socket.AF_INET6 if ":" in sender else socket.AF_INET, socket.SOCK_DGRAM) as s:
    if role == "receive":
        s.bind((receiver, 29612)); s.settimeout(4)
        print("READY",flush=True)
    else:
        s.bind((sender, 0))
    for i in range(int(count)):
        body = i.to_bytes(4,"big") + bytes(int(size) - 4)
        if role == "send":
            s.sendto(body,(receiver,29612)); time.sleep(.34)
        else:
            data, source = s.recvfrom(1024)
            if source[0] != sender or data != body:
                raise RuntimeError("one-way datagram missing, reordered or invalid")
    print("OK",flush=True)
'''
    args = (leases['qa'], leases['qb'], str(count), str(size))
    command = (sys.executable, '-u', '-c', one_way)
    with subprocess.Popen(ns('qb', *command, 'receive', *args),
                          stdout=subprocess.PIPE, text=True) as receiver:
        try:
            if receiver.stdout.readline().strip() != 'READY':
                raise RuntimeError('one-way receiver failed')
            before = snapshot()
            started = time.monotonic()
            subprocess.run(ns('qa', *command, 'send', *args),
                           stdout=subprocess.PIPE, timeout=40, check=True)
            if receiver.stdout.readline().strip() != 'OK' or receiver.wait(timeout=3):
                raise RuntimeError('one-way UDP traffic stopped during renewal')
            elapsed = time.monotonic() - started
            wire = {key: value - before[key] for key, value in snapshot().items()}
            payload_after = payload_sample()
            payload = {n: {f: payload_after[n][f] - payload_before[n][f] for f in fields} for n in CLIENTS}
            expected = {n: dict.fromkeys(fields, 0) for n in CLIENTS}
            expected['qa']['udp_tx_bytes'] = expected['qb']['udp_rx_bytes'] = expected_bytes
            # Raw WAN and relay bytes also include proof traffic, renewals and
            # TCP ACKs. Only the application counters must be zero on idle paths.
            if payload != expected or any(wire[n + '_peer_udp'] < count * size for n in namespaces):
                raise RuntimeError(f'one-way direct UDP mismatch: expected {expected}, observed {payload}, wire {wire}')
            phases.append({'stage': 'one_way_across_grant_expiry', 'elapsed_s': round(elapsed, 2),
                           'received_datagrams': count, 'receiver_application_replies': 0, 'wire_byte_deltas': wire,
                           'expected_inner_bytes': expected_bytes, 'peer_payload_byte_deltas': payload})
        finally:
            if receiver.poll() is None:
                receiver.terminate()
    for name in CLIENTS:
        log = (work / (name + '.log')).read_text(errors='replace')
        if log.count('peer consent granted') != 1 or 'peer consent revoked' in log:
            raise RuntimeError(f'{name} replaced the active grant during renewal')
    phases.append(measure_native('after_bilateral_renewal', 'udp'))
    transitions = []
    with ThreadPoolExecutor(max_workers=1) as pool:
        for blocked, next_path in [('udp', 'tcp'), ('tcp', RELAY)]:
            fault(blocked, True, underlay)
            started = time.monotonic()
            inflight = pool.submit(exchange, echo_socket, 16 * 1024, 0)
            wait_path(next_path)
            inflight.result(timeout=12)
            dropped = fault_drops(blocked, underlay)
            if not dropped:
                raise RuntimeError(f'{blocked} failure failed to drop packets')
            transitions.append({'blocked': blocked, 'selected': next_path, 'fault_drop_packets': dropped,
                                'confirmed_ms': round((time.monotonic() - started) * 1000)})
            phases.append(measure_native('blocked_' + blocked, next_path))
    for channel in ('tcp', 'udp'):
        fault(channel, False, underlay)
    wait_path('udp')
    phases.append(measure_native('restored_direct_udp', 'udp'))
    idle_evidence = {}
    if underlay.idle_recovery:
        start_idle = time.monotonic()
        wait_for(lambda: not any(marked_rules(n) for n in CLIENTS), 65,
                 'idle pair kept its direct socket allowances')
        idle_evidence['retired_after_ms'] = round((time.monotonic() - start_idle) * 1000)
        time.sleep(2)  # let the final TCP FIN/ACK clear the wire
        before = snapshot()
        time.sleep(5)
        idle_wire = {k: v - before[k] for k, v in snapshot().items() if k != 'server'}
        if any(idle_wire.values()):
            raise RuntimeError(f'idle pair still sent direct packets: {idle_wire}')
        idle_evidence['five_second_idle_direct_wire_bytes'] = idle_wire
        exchange(echo_socket, 16 * 1024, 0)
        wait_path('udp')
        phases.append(measure_native('restored_after_idle', 'udp'))
    def revocations():
        return {name: (work / (name + '.log')).read_text().count('peer consent revoked') for name in CLIENTS}
    live = revocations()
    if reload_peer_policy is not None:
        reload_peer_policy('invalid-boolean')
        wait_for(lambda: re.search(r'SIGHUP: (?:refusing to apply|failed to re-read|invalid server configuration)',
                                   (work / 'server.log').read_text()), 8,
                 'server failed to reject an invalid profile reload')
        phases.append(measure_native('rejected_invalid_profile_reload', 'udp'))
        if revocations() != live:
            raise RuntimeError('invalid profile reload revoked an existing grant')
        reload_peer_policy('false')
        trigger = 'profile_reload'
    else:
        run(*ns('qs', str(binary), 'set-bandwidth', 'qb', '100', '--socket', str(work / 'control.sock')))
        trigger = 'bandwidth_limit'
    wait_for(lambda: all(value > live[name] for name, value in revocations().items()),
             7, 'live server policy did not revoke both direct grants')
    wait_path(RELAY)
    phases.append(measure_native('revoked_by_live_policy', RELAY))
    wait_for(lambda: not any(marked_rules(n) for n in CLIENTS), 6, 'peer allow rules survived revocation')
    accepts = [line for line in (work / 'echo.log').read_text().splitlines() if line.startswith('ACCEPT ')]
    if accepts != [f'ACCEPT {leases["qa"]}:{port}']:
        raise RuntimeError('more than one application TCP connection was accepted')
    translated = underlay.nat_translation() if underlay.topology == 'nat' else {}
    if any(row['outbound_snat'] < 1 for row in translated.values()):
        raise RuntimeError(f'missing outbound NAT on one of the gateways: {translated}')
    if not underlay.port_forward and any(row['tcp_dnat'] or row['udp_dnat'] for row in translated.values()):
        raise RuntimeError('unexpected static port forwarding in the outbound-only case')
    return {'status': 'PASS', 'primary': transport, 'qeli_version': run(str(binary), '--version').stdout.strip(),
            'mode': 'native_direct', 'topology': underlay.topology,
            'nat': ('peer_port_forwarded' if underlay.port_forward else 'outbound_only') if translated else 'none',
            'retained_tcp_connection': True, 'retained_tun_ifindexes': indexes, 'nat_translation_packets': translated,
            'transitions': transitions, 'phases': phases, 'unmarked_wan_drops': unmarked,
            'scoped_rules_removed_after_revoke': True, 'revocation_trigger': trigger,
            **({'idle': idle_evidence} if idle_evidence else {}),
            **({'unselected_ipv4_relay_deltas': other_family} if other_family is not None else {})}


def test(binary, transport, work, processes, logs, *, nat_kill_switch=False, consent_only=False,
         one_sided=False, udp_cid=False, native_direct=False, port_forward=False, inner_ipv6=False,
         remap_udp=False, block_observation=False, topology='nat', idle_recovery=False, crash_peer=False,
         reload_policy=False, no_client_opt_in=False, gateway_nat=False, verify_status=False, rotate_mapping=False,
         recovery_binary=None):
    def start(name, label, *args, pipes=False, extra_env=None):
        path = work / (label + '.log')
        logs.append(path)
        state = work / ('state-' + name)
        state.mkdir(mode=0o700, exist_ok=True)
        env = dict(os.environ, STATE_DIRECTORY=str(state))
        env.update(extra_env or {})
        if native_direct and label == 'exchange':
            env['QELI_LAB_INNER_MARKER'] = PAYLOAD_MARKER
        if native_direct and label in ('server', *CLIENTS):
            env['RUST_LOG'] = ('info,qeli_core::client::peer_direct=debug,qeli_core::client::peer_socket=debug,'
                               'qeli_core::client::peer_control=debug,qeli_core::server::peer_control=debug')
        with path.open('w') as log:
            proc = subprocess.Popen(ns(name, *args), stdin=subprocess.PIPE if pipes else subprocess.DEVNULL,
                                    stdout=subprocess.PIPE if pipes else log, stderr=log,
                                    text=True, start_new_session=True, env=env)
        processes.append(proc)
        return proc

    underlay = LabUnderlay(nat_kill_switch, consent_only=consent_only, native_direct=native_direct,
                           port_forward=port_forward, inner_ipv6=inner_ipv6,
                           remap_udp=remap_udp, block_observation=block_observation, topology=topology)
    leases = underlay.leases
    underlay.idle_recovery = idle_recovery
    underlay.verify_status = verify_status
    underlay.rotate_mapping = rotate_mapping
    underlay.gateway_nat = gateway_nat
    underlay.setup()
    if gateway_nat:
        run('ip', 'netns', 'add', 'ql')
        ip('ql', 'link', 'set', 'lo', 'up')
        link('ql', 'client', '192.0.2.2', 'qa', 'lan', '192.0.2.1')
        ip('ql', 'route', 'add', 'default', 'via', '192.0.2.1')
        # Restrict the fixture's forced physical peer route to FORWARDED LAN
        # traffic. Locally generated Qeli sockets still use the real full tunnel.
        remote = underlay.public['qb']
        via = json.loads(ip('qa', '-j', 'route', 'get', remote).stdout)[0].get('gateway')
        ip('qa', '-4', 'route', 'add', 'table', '47333', remote + '/32', *(['via',via] if via else []), 'dev', 'wan')
        ip('qa', '-4', 'rule', 'add', 'pref', '420', 'iif', 'lan', 'from', '192.0.2.2/32', 'to', remote + '/32', 'lookup', '47333')
        run(*ns('qa','nft','-f','-'), text_in=f'''table ip qeli_lan_check {{
          counter escaped {{ }}
          chain clear_wan {{ type filter hook forward priority 55; policy accept;
            iifname "lan" oifname "wan" ip saddr 192.0.2.2 ip daddr {remote} meta l4proto {{ udp,tcp }} counter name escaped; }}
        }}''')
    if native_direct:
        for channel in ('udp', 'tcp'):
            fault(channel, True, underlay)

    config = work / 'server.conf'
    private_file(work / 'users.conf', '')
    dual_config = ('tun.ip_mode = dual\ntun.ipv6_address = fd77::1\npool.ipv6.cidr = fd77::/120\n'
                   'routing.ipv6.mode = manual\n') if inner_ipv6 else ''
    peer_config = 'routing.peer_direct = true\n' if native_direct or consent_only else ''
    private_file(config, f'''[auth]
users_file = {work}/users.conf
require_client_key_proof = true
bind_static_to_session = true
[web]
enabled = false
[logging]
level = info
[profile:pair]
enabled = true
identity_key = {work}/identity.key
bind.address = {'::' if topology == 'public_ipv6' else '0.0.0.0'}
bind.port = 45443
bind.transport = {transport}
tun.name = qsrv0
tun.address = 10.77.0.1
tun.mtu = 1280
pool.cidr = 10.77.0.0/24
pool.exclude = 10.77.0.1
{dual_config}routing.client_to_client = true
{peer_config}dns.enabled = false
obf.mode = fake-tls
roaming.enabled = {str(udp_cid).lower()}
''')
    key_info = run(str(binary), 'show-identity', '-c', str(config)).stdout
    key, = re.findall(r'(?m)^pair\s+\S+\s+([0-9a-f]{64})\s*$', key_info)
    for name in CLIENTS:
        password = secrets.token_hex(18)
        run(str(binary), 'add-client', name, '--password-stdin', '--profiles', 'pair',
            '--static-ip', LEASE[name], *(['--static-ipv6', leases[name]] if inner_ipv6 else []),
            '-c', str(config), text_in=password + '\n')
        peer_option = (f'experimental_peer = {leases[peer(name)]}\n'
                       if native_direct or (consent_only and not no_client_opt_in and (name == 'qa' or not one_sided)) else '')
        gateway_options = 'gateway_nat = true\nlan_subnet = 192.0.2.0/30\n' if gateway_nat and name == 'qa' else ''
        private_file(work / (name + '.conf'), f'''[qeli]
server = {'[' + underlay.server[name] + ']' if topology == 'public_ipv6' else underlay.server[name]}:45443
proto = {transport}
roaming = {'required' if udp_cid else 'auto'}
user = {name}
pass = {password}
key = {key}
mode = fake-tls
dev = {QELI_TUN}
gateway = {str(nat_kill_switch).lower()}
kill_switch = {str(nat_kill_switch).lower()}
{gateway_options}ipv6 = {'required' if inner_ipv6 else 'off'}
dns = off
{peer_option}[logging]
level = info
''')
    server = start('qs', 'server', str(binary), 'server', '-c', str(config),
                   extra_env={'QELI_CONTROL_SOCKET': str(work / 'control.sock')})
    def reload_peer_policy(value):
        edited, count = re.subn(r'(?m)^routing\.peer_direct = [^\n]+$', 'routing.peer_direct = ' + value, config.read_text())
        if count != 1:
            raise RuntimeError('server profile did not contain exactly one routing.peer_direct setting')
        candidate = config.with_suffix('.next')
        private_file(candidate, edited)
        candidate.replace(config)
        server.send_signal(signal.SIGHUP)
    wait_for(lambda: ':45443' in run(*ns('qs', 'ss', '-Hln' + ('t' if transport == 'tcp' else 'u'))).stdout,
             12, 'server did not start')
    def start_client(name, config_name, *, program=binary):
        return start(name, config_name, str(program), 'client', '-c', str(work / (config_name + '.conf')),
                     extra_env={'QELI_DEVICE_ID_FILE': str(work / (name + '.device')),
                                'QELI_CLIENT_STATUS': str(work / (name + '.status'))})

    clients = {name: start_client(name, name) for name in CLIENTS}
    wait_for(lambda: all(ifindex(name, leases) and route_dev(name, leases) == QELI_TUN
                         and (not inner_ipv6 or ifindex(name, LEASE) == ifindex(name, leases)) for name in CLIENTS),
             18, 'both pinned Qeli sessions must have their granted leases and relay routes')
    indexes = {name: ifindex(name, leases) for name in CLIENTS}
    if gateway_nat:
        iptables('qa', '-C', 'FORWARD', '-j', KS_CHAIN)
        iptables('qa', '-I', 'OUTPUT', '1', '-m', 'comment', '--comment', 'qeli-fixture-admin')
        wait_for(lambda: ping('ql', 'client', leases['qb']), 8, 'LAN failed to reach remote lease via gateway NAT')
    if not (consent_only or native_direct):
        pair = DirectPair(work, indexes, underlay)

    start('qb', 'echo', sys.executable, '-u', '-c', ECHO, leases['qb'], '29611')
    wait_for(lambda: 'READY' in (work / 'echo.log').read_text(), 6, 'echo listener did not start')
    client = start('qa', 'exchange', sys.executable, '-u', '-c', EXCHANGE, leases['qa'], leases['qb'], '29611', pipes=True)
    port = client.stdout.readline().strip()
    if not port.isdecimal():
        raise RuntimeError('TCP baseline did not connect through Qeli')
    if consent_only or native_direct:
        negotiated = all('UDP make-before-break negotiated' in (work / (name + '.log')).read_text()
                         for name in CLIENTS)
        if negotiated != udp_cid:
            raise RuntimeError('client log disagrees with requested UDP CID framing')
        if native_direct:
            sniffers = {n: start(n, n + '-capture', sys.executable, '-u', '-c', COUNT_PLAINTEXT,
                                 PAYLOAD_MARKER, pipes=True) for n in CLIENTS}
            for worker in sniffers.values():
                if worker.stdout.readline().strip() != 'READY':
                    raise RuntimeError('client interface capture could not start')
            def restart_client(name, config_name):
                return start_client(name, config_name, program=recovery_binary or binary)
            result = check_native_direct(binary, transport, work, underlay, clients, client, port, indexes,
                                         crash_restart=restart_client if crash_peer else None,
                                         reload_peer_policy=reload_peer_policy if reload_policy else None)
            if recovery_binary:
                running = Path('/proc') / str(clients['qa'].pid) / 'exe'
                if clients['qa'].poll() is not None or not running.samefile(recovery_binary):
                    raise RuntimeError('recovered session did not use the requested executable')
                def digest(path):
                    with path.open('rb') as stream:
                        return hashlib.file_digest(stream,'sha256').hexdigest()
                result['binary_sha256'] = {'original':digest(binary), 'recovered':digest(running)}
                if result['binary_sha256']['original'] == result['binary_sha256']['recovered']:
                    raise RuntimeError('cross-build crash recovery requires two distinct executables')
            captures = {}
            for name, worker in sniffers.items():
                output, _ = worker.communicate('stop\n', timeout=6)
                capture = json.loads(output)
                by_dev = capture['interfaces']
                if worker.returncode or capture['capture_drops'] or not by_dev['qeli0']['marked'] or not by_dev['wan']['frames'] or by_dev['wan']['marked']:
                    raise RuntimeError(f'{name}: inconclusive or clear payload on WAN: {capture}')
                captures[name] = capture
            result['plaintext_marker'] = captures
        else:
            result = check_native_consent(binary, transport, work, underlay, clients, start_client, client, port,
                                          indexes, 'neither' if no_client_opt_in else 'initiator_only' if one_sided else 'both')
        result['udp_cid'] = negotiated
        result['inner_family'] = 'ipv6' if inner_ipv6 else 'ipv4'
        result['outer_family'] = 'ipv6' if topology == 'public_ipv6' else 'ipv4'
        if gateway_nat:
            before = kill_switch_drops('qa')
            if ping('ql', 'client', underlay.canary) or kill_switch_drops('qa') <= before:
                raise RuntimeError('gateway allowed LAN clear-WAN traffic or did not hit its protected FORWARD chain')
            if not ping('ql', 'client', leases['qb']):
                raise RuntimeError('LAN lost legitimate Qeli forwarding')
            result['gateway_nat_forward'] = {'stock_jump': True, 'clear_wan_blocked': True, 'relay_reachable': True,
                                             'plain_lan_peer_drops':gateway_peer_drop(underlay)}
        return result

    if underlay.nat:
        stock_relay = measure('stock_kill_switch_relay', client, RELAY, underlay)
    stock_policy = start_direct_tcp(work, start, underlay)
    if underlay.nat:
        stock_policy['relay_phase'] = stock_relay

    fault('udp', True, underlay)
    fault('tcp', True, underlay)
    stop = threading.Event()
    with ThreadPoolExecutor(max_workers=2) as pool:
        monitor = pool.submit(pair.monitor, stop)

        def wait_routes(path):
            expected = DEVICES[path]

            def observed():
                if monitor.done():
                    monitor.result()
                return all(route_dev(name) == expected for name in CLIENTS)

            try:
                # WireGuard can delay initial/recovery handshakes after a dropped flight.
                timeout = 15 if path == 'udp' else 5
                wait_for(observed, timeout, f'the monitor did not select {expected}')
            except RuntimeError:
                for name in CLIENTS:
                    for command in (('ip', '-4', 'route', 'show', 'table', 'all'),
                                    ('wg', 'show', OVERLAY, 'latest-handshakes'),
                                    ('wg', 'show', OVERLAY, 'transfer'),
                                    ('ss', '-Htn'),
                                    ('ping', '-n', '-I', TCP_OVERLAY, '-c', '1', '-W', '1', TCP_PROBE[peer(name)])):
                        detail = run(*ns(name, *command), check=False)
                        print(name, command, detail.returncode, detail.stdout, detail.stderr, file=sys.stderr)
                raise

        def block_and_resume(blocked, next_path):
            fault(blocked, True, underlay)
            started = time.monotonic()
            inflight = pool.submit(exchange, client, 16 * 1024, 0)
            wait_routes(next_path)
            route_ms = round((time.monotonic() - started) * 1000)
            inflight.result(timeout=12)
            confirmed_ms = round((time.monotonic() - started) * 1000)
            blocked_packets = fault_drops(blocked, underlay)
            if not blocked_packets:
                raise RuntimeError(f'{blocked} fault did not block any packets')
            return {'blocked': blocked, 'selected': next_path, 'route_ms': route_ms,
                    'inflight_tcp_confirmed_ms': confirmed_ms, 'fault_dropped_packets': blocked_packets}

        def measure_phase(stage, path):
            result = measure(stage, client, path, underlay)
            if underlay.nat:
                result['clear_wan_drop_packets'] = assert_clear_wan_blocked()
            return result

        try:
            results = [measure_phase('server_when_direct_initially_unavailable', RELAY)]
            fault('tcp', False, underlay)
            fault('udp', False, underlay)
            wait_routes('udp')
            results.append(measure_phase('direct_udp', 'udp'))
            transitions = [block_and_resume('udp', 'tcp')]
            results.append(measure_phase('direct_tcp_after_udp_loss', 'tcp'))
            transitions.append(block_and_resume('tcp', RELAY))
            results.append(measure_phase('server_after_both_direct_paths_lost', RELAY))
            fault('udp', False, underlay)
            restored_at = time.monotonic()
            wait_routes('udp')
            restore_direct_ms = round((time.monotonic() - restored_at) * 1000)
            results.append(measure_phase('direct_udp_restored_with_tcp_blocked', 'udp'))
            fault('tcp', False, underlay)
        finally:
            stop.set()
            monitor.result(timeout=3)
    if any(ifindex(name) != indexes[name] for name in CLIENTS):
        raise RuntimeError('a Qeli TUN was replaced')
    accepts = [line for line in (work / 'echo.log').read_text().splitlines() if line.startswith('ACCEPT ')]
    if accepts != [f'ACCEPT {LEASE["qa"]}:{port}']:
        raise RuntimeError('the original TCP connection was not retained')
    evidence = {'status': 'PASS', 'qeli_carrier': transport, 'qeli_version': run(str(binary), '--version').stdout.strip(),
                'transitions': transitions, 'restore_udp_ms': restore_direct_ms,
                'retained_tcp_connection': True, 'retained_tun_ifindexes': indexes, 'phases': results}
    if underlay.nat:
        translated = underlay.nat_translation()
        if (any(row['outbound_snat'] == 0 for row in translated.values()) or
                not translated['qb']['tcp_dnat'] or not sum(row['udp_dnat'] for row in translated.values())):
            raise RuntimeError(f'missing NAT translation evidence: {translated}')
        evidence.update(nat_translation_packets=translated, stock_kill_switch=stock_policy,
                        peer_scoped_lab_policy=True)
    return evidence


def native_diagnostics(work, topology='nat'):
    """Keep only peer decisions, socket states, and numeric wire counters on failure."""
    underlay = LabUnderlay(True, native_direct=True, topology=topology)
    is_v6 = underlay.ip_family == 'ip6'
    events = re.compile(r'peer (?:payload path=|consent (?:granted|revoked)|underlay unavailable|'
                        r'transport identity unavailable|(?:udp|tcp) (?:channel retired|handshake unavailable))')
    port_match = re.compile(r':(?:45443|45444|47821|48637)(?:\s|$)')
    for name in CLIENTS:
        log = work / (name + '.log')
        if log.exists():
            lines = [line for line in log.read_text(errors='replace').splitlines() if events.search(line)]
            print(f'{name} recent peer events:', *lines[-24:], sep='\n', file=sys.stderr)
        sockets = run(*ns(name, 'ss', '-Hantu'), check=False)
        if sockets.returncode == 0:
            rows = [line for line in sockets.stdout.splitlines() if port_match.search(line)]
            print(f'{name} Qeli/peer sockets:', *rows[:20], sep='\n', file=sys.stderr)
        local, outside = underlay.local[name], underlay.public[peer(name)]
        for label, lookup in (
                ('peer, physical interface', (outside, 'from', local, 'oif', 'wan')),
                ('peer, default lookup', (outside, 'from', local)),
                ('peer inbound, physical interface', (local, 'from', outside, 'iif', 'wan'))):
            route = ip(name, '-6' if is_v6 else '-4', 'route', 'get', *lookup, check=False)
            print(f'{name} {label}: {(route.stdout or route.stderr).strip()}', file=sys.stderr)
        settings = run(*ns(name, 'sysctl', 'net.ipv4.conf.all.rp_filter', 'net.ipv4.conf.wan.rp_filter',
                           'net.ipv4.conf.all.src_valid_mark', 'net.ipv4.conf.wan.src_valid_mark'), check=False)
        if not is_v6 and settings.returncode == 0:
            print(name, settings.stdout.strip(), file=sys.stderr)
        net_stats = run(*ns(name, 'nstat', '-asz'), check=False)
        if net_stats.returncode == 0:
            rows = [line for line in net_stats.stdout.splitlines()
                    if re.search(r'ReversePathFilter|InNoRoutes|InAddrErrors', line)]
            print(f'{name} input validation:', *rows, sep='\n', file=sys.stderr)
        links = ip(name, '-json', '-stats', 'link', 'show', 'dev', 'wan', check=False)
        if links.returncode == 0:
            link, = json.loads(links.stdout)
            print(f'{name} wan RX/TX: {link.get("stats64", {})}', file=sys.stderr)
        counters = run(*ns(name, 'ip6tables' if is_v6 else 'iptables', '-w', '2', '-nvx', '-L', KS_CHAIN), check=False)
        if counters.returncode == 0:
            relevant = [line for line in counters.stdout.splitlines()
                        if outside in line or re.match(r'^\s*\d+\s+\d+\s+DROP\b', line)]
            print(f'{name} peer allowance / terminal DROP:', *relevant, sep='\n', file=sys.stderr)
    if topology == 'nat':
        for router in NAT_NAMES.values():
            conntrack = run(*ns(router, 'conntrack', '-L', '-p', 'udp'), check=False)
            if conntrack.returncode:
                conntrack = run(*ns(router, 'cat', '/proc/net/nf_conntrack'), check=False)
            rows = [line for line in conntrack.stdout.splitlines()
                    if re.search(r'(?:sport|dport)=(?:45444|47821|48637)\b', line)]
            print(f'{router} peer UDP conntrack:', *rows[:16], sep='\n', file=sys.stderr)
    for name, table in [*[(n, 'qeli_native_pair') for n in underlay.monitors], ('qm', 'qeli_port_remap'),
                        *[(r, 'qeli_mapping_evidence') for r in NAT_NAMES.values() if topology == 'nat'],
                        *[(c, 'qeli_unmarked_check') for c in CLIENTS]]:
        family = underlay.observer_family if name == 'qm' and table == 'qeli_native_pair' else underlay.ip_family
        result = run(*ns(name, 'nft', '-j', 'list', 'table', family, table), check=False)
        if result.returncode == 0:
            counters = {c['name']: [c['packets'], c['bytes']]
                        for item in json.loads(result.stdout)['nftables'] if (c := item.get('counter'))}
            print(f'{name} {table} [packets,bytes]: {counters}', file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--transport', choices=('tcp', 'udp'), default='tcp')
    parser.add_argument('--nat-kill-switch', action='store_true',
                        help='exercise two IPv4 NAT gateways and the armed Linux Qeli kill switch')
    parser.add_argument('--consent-only', action='store_true',
                        help='test native Qeli pair authorization with outbound NAT and stock kill switches')
    consent_modes = parser.add_mutually_exclusive_group()
    consent_modes.add_argument('--one-sided', action='store_true', help='enable peer consent on the first client only')
    consent_modes.add_argument('--no-client-opt-in', action='store_true', help='use two normal relay-only clients')
    parser.add_argument('--udp-cid', action='store_true', help='require UDP roaming on both consent clients')
    parser.add_argument('--native-direct', action='store_true', help='historical qualification of binaries with a manually selected peer')
    parser.add_argument('--port-forward', action='store_true', help='forward the native peer port on both NATs')
    parser.add_argument('--remap-udp', action='store_true', help='require two distinct translated native UDP ports')
    parser.add_argument('--block-observation', action='store_true', help='drop only the UDP locator datagrams')
    parser.add_argument('--rotate-mapping', action='store_true', help='change a live external UDP port while the primary TCP session continues')
    parser.add_argument('--crash-peer', action='store_true', help='SIGKILL one active IPv4 client and check startup cleanup')
    parser.add_argument('--recovery-binary', type=Path, help='restart the killed client with this separately built stock Qeli executable')
    parser.add_argument('--reload-policy', action='store_true', help='exercise invalid and valid peer policy changes on SIGHUP')
    parser.add_argument('--gateway-nat', action='store_true', help='route a LAN host through an IPv4 client with the stock FORWARD kill switch')
    networks = parser.add_mutually_exclusive_group()
    networks.add_argument('--public-ipv6', action='store_true', help='routed IPv6 underlay without NAT using private lab links')
    networks.add_argument('--lan', action='store_true', help='two native clients on the same Ethernet subnet')
    parser.add_argument('--inner-ipv6', action='store_true',
                        help='select the exact IPv6 peer leases on dual-stack TUNs over IPv4 NAT underlay')
    parser.add_argument('--idle-recovery', action='store_true', help='check idle peer retirement and reuse the inner connection')
    parser.add_argument('--verify-status', action='store_true', help='check live status and measure a 4 MiB echo over each available path')
    args = parser.parse_args()
    if args.idle_recovery and not args.native_direct:
        parser.error('--idle-recovery requires --native-direct')
    if args.consent_only and not args.nat_kill_switch:
        parser.error('--consent-only requires --nat-kill-switch')
    if (args.one_sided or args.no_client_opt_in) and not args.consent_only:
        parser.error('client consent variations require --consent-only')
    if args.native_direct and (not args.nat_kill_switch or args.consent_only):
        parser.error('--native-direct requires --nat-kill-switch and conflicts with --consent-only')
    if args.port_forward and not args.native_direct:
        parser.error('--port-forward requires --native-direct')
    if args.remap_udp and (not args.native_direct or args.port_forward):
        parser.error('--remap-udp requires native outbound-only NAT')
    if args.block_observation and not args.remap_udp:
        parser.error('--block-observation requires --remap-udp')
    if args.rotate_mapping and (not args.remap_udp or args.transport != 'tcp' or args.block_observation or
                                args.crash_peer or args.idle_recovery or args.reload_policy):
        parser.error('--rotate-mapping requires a live --remap-udp pair over a TCP primary')
    if args.crash_peer and (not args.native_direct or args.public_ipv6 or args.block_observation or args.idle_recovery):
        parser.error('--crash-peer requires a native IPv4 direct path with its own separate client restart')
    if args.recovery_binary and not args.crash_peer:
        parser.error('--recovery-binary requires --crash-peer')
    if args.reload_policy and (not args.native_direct or args.crash_peer or args.block_observation):
        parser.error('--reload-policy requires a working native pair')
    if args.gateway_nat and (not (args.native_direct or args.consent_only) or args.inner_ipv6 or args.public_ipv6):
        parser.error('--gateway-nat requires an IPv4 native client')
    if (args.lan or args.public_ipv6) and (not args.native_direct or args.port_forward or args.remap_udp):
        parser.error('LAN and routed IPv6 require native direct mode without NAT flags')
    if args.public_ipv6:
        args.inner_ipv6 = True
    if args.inner_ipv6 and not (args.consent_only or args.native_direct):
        parser.error('--inner-ipv6 requires a native test')
    if args.udp_cid and not ((args.consent_only or args.native_direct) and args.transport == 'udp'):
        parser.error('--udp-cid requires a native test and --transport udp')
    # Refuse direct execution outside the launcher: its private /run has this marker.
    if not Path('/run/qeli-roaming-control').is_dir() or os.getpid() != 1:
        parser.error('run the private namespace .sh launcher as root')
    processes, logs = [], []
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='p2p-', dir='/run') as work:
        try:
            print(json.dumps(test(args.binary.resolve(strict=True), args.transport, Path(work), processes, logs,
                                  nat_kill_switch=args.nat_kill_switch, consent_only=args.consent_only,
                                  one_sided=args.one_sided, udp_cid=args.udp_cid, native_direct=args.native_direct,
                                  port_forward=args.port_forward, inner_ipv6=args.inner_ipv6,
                                  remap_udp=args.remap_udp, block_observation=args.block_observation,
                                  topology='lan' if args.lan else 'public_ipv6' if args.public_ipv6 else 'nat',
                                  idle_recovery=args.idle_recovery, crash_peer=args.crash_peer,
                                  reload_policy=args.reload_policy, no_client_opt_in=args.no_client_opt_in, verify_status=args.verify_status,
                                  gateway_nat=args.gateway_nat, rotate_mapping=args.rotate_mapping,
                                  recovery_binary=args.recovery_binary.resolve(strict=True) if args.recovery_binary else None)))
        except Exception:
            if args.native_direct:
                try:
                    native_diagnostics(Path(work), 'lan' if args.lan else 'public_ipv6' if args.public_ipv6 else 'nat')
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    print(f'native diagnostics unavailable: {error}', file=sys.stderr)
            else:
                for path in logs:
                    print(f'--- {path.name} ---\n' + '\n'.join(path.read_text(errors='replace').splitlines()[-12:]), file=sys.stderr)
            raise
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    with suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGTERM)
            for process in reversed(processes):
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    with suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=3)


if __name__ == '__main__':
    main()
