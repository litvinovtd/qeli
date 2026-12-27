#!/usr/bin/env python3
"""Generate the server codec fixture, or verify its key coverage with --check.

Coverage here proves that the fixture names every statically read key and dynamic
key family. Rust verifies parse -> serialize -> parse equality. Neither check
proves every field is non-default, runtime-valid, or applied by the server.
"""
import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "qeli/src/config/server_ini.rs"
# This legacy key is consumed only to warn; it must not be serialized again.
EXEMPT = {"tun.netmask"}


def read_keys():
    src = SRC.read_text(encoding="utf-8").split("#[cfg(test)]\nmod tests", 1)[0]
    keys = set(re.findall(
        r'\.(?:bool_or|parse_or|str_or|get|get_or|list|all|contains_key)\(\s*"([a-z_.0-9]+)"', src))
    keys.update(re.findall(r'opt_parse\(s,\s*"([a-z_.0-9]+)"', src))
    prefixes = set(re.findall(r'entries_with_prefix\(\s*"([a-z_.0-9]+)"', src))
    return keys, prefixes


def compiled_fixture():
    # The current complete fixture is compiled by a cargo integration test. Keep
    # generated test data out of production src/: updating coverage must not
    # change the native-core build inputs. The older inline unit fixture remains
    # an additional regression test, not the current all-key coverage authority.
    test = (ROOT / "qeli/tests/server_roundtrip_fixture.rs").read_text(encoding="utf-8")
    include = 'include_str!("../../test/fixtures/roundtrip_fixture_server.ini")'
    if include not in test:
        raise RuntimeError("the complete fixture must be compiled into the integration test")
    return (ROOT / "test/fixtures/roundtrip_fixture_server.ini").read_text(encoding="utf-8").strip()


# ---- the fixture -----------------------------------------------------------
# Shared profile keys for both transports. Exercise direct routing on TUN and relay on TAP.
SHARED_PROFILE = """\
enabled = false
roaming.enabled = true
roaming.grace_secs = 51
roaming.max_orphaned = 77
roaming.max_orphan_bytes = 8388608
identity_key = /tmp/id-{tag}.key
acl.previous_name = archived-{tag}
bind.address = 192.168.5.5
bind.port = {port}
bind.transport = {tp}
listen = 192.168.5.6:{port} {tp}
tun.name = tuna{tag}
tun.address = 10.{n}.0.1
tun.ip_mode = dual
tun.ipv6_address = fd42:{n}::1
tun.mtu = 1380
tun.tx_queue_len = 2000
tun.device_type = {device_type}
tun.queues = 2
pool.cidr = 10.{n}.0.0/16
pool.ipv6.cidr = fd42:{n}::/64
pool.ipv6.exclude = fd42:{n}::2
pool.exclude = 10.{n}.0.2
pool.reservation.alice = 10.{n}.0.50
pool.ipv6.reservation.alice = fd42:{n}::50
routing.client_to_client = true
routing.peer_direct = {peer_direct}
routing.peer_direct_lan = {peer_direct}
routing.peer_direct_cipher = {peer_cipher}
routing.forward_private = false
routing.nat.enabled = true
routing.nat.interface = eth7
routing.ipv6.mode = route
routing.ipv6.interface = eth7
routing.ipv6.ndp_proxy = required
routing.ipv6.ndp_proxy_interface = eth7
routing.ipv6.ndp_proxy_source = fe80::1234
routing.ipv6.ndp_proxy_router = true
routing.ipv6.ndp_proxy_override = true
routing.ipv6.ndp_proxy_announce_interval_secs = 45
routing.post_up = echo up
routing.post_down = echo down
route = 10.{n}.9.0/24 gateway=10.{n}.0.1 metric=42 desc=lan seg
dns.enabled = false
dns.listen = 10.{n}.0.1
dns.listen_ipv6 = fd42:{n}::1
dns.port = 5353
dns.upstream = 9.9.9.9
dns.upstream_protocol = tcp
dns.cache_size = 256
dns.timeout_secs = 7
dns.blocklist = ads.example
dns.push_servers = 1.0.0.1
dhcp.enabled = true
dhcp.listen = 10.{n}.0.1
dhcp.pool_start = 10.{n}.0.100
dhcp.pool_end = 10.{n}.0.200
dhcp.lease_time_secs = 7200
dhcp.domain_name = lan.local
obf.mode = obfs
obf.obfs_key = shared-secret-{tag}
obf.obfs_fronting = none
obf.ws.host = front.example
obf.tls.server_name = www.bing.com
obf.tls.reality_proxy.enabled = true
obf.tls.reality_proxy.target = www.apple.com
obf.tls.reality_proxy.target_port = 8443
obf.tls.reality_proxy.short_ids = deadbeef
obf.tls.reality_proxy.real_tls = true
obf.tls.reality_proxy.handrolled = false
obf.tls.reality_proxy.peek_timeout_ms = 900
obf.padding.enabled = false
obf.padding.min_bytes = 48
obf.padding.max_bytes = 900
obf.padding.randomize = false
obf.padding.probability = 0.5
obf.fragmentation.enabled = false
obf.fragmentation.min_chunk_size = 100
obf.fragmentation.max_chunk_size = 900
obf.fragmentation.max_fragments_per_packet = 8
obf.heartbeat.enabled = false
obf.heartbeat.interval_ms = 9000
obf.heartbeat.data_size_bytes = 24
obf.heartbeat.jitter_ms = 300
obf.traffic_normalization.enabled = true
obf.traffic_normalization.round_sizes = 100,200
obf.traffic_shaping.enabled = true
obf.traffic_shaping.idle_gap_mean_ms = 500
obf.traffic_shaping.idle_gap_min_ms = 30
obf.traffic_shaping.idle_gap_max_ms = 5000
obf.traffic_shaping.budget_bytes_per_sec = 8192
obf.traffic_shaping.min_size = 50
obf.traffic_shaping.max_size = 900
obf.traffic_shaping.stealth = true
obf.traffic_shaping.stealth_rate_mbps = 5
obf.recordizer.policy = {recordizer_policy}
obf.recordizer.batch.mode = opportunistic
obf.recordizer.batch.delay_min_ms = 3
obf.recordizer.batch.delay_max_ms = 11
obf.recordizer.batch.max_packets = 7
obf.recordizer.batch.max_queue_bytes = 123456
obf.recordizer.record.max_payload_bytes = 1200
obf.recordizer.record.small_min_ratio = 0.2
obf.recordizer.record.small_max_ratio = 0.7
obf.recordizer.record.full_probability = 0.33
obf.recordizer.fragment.enabled = false
obf.recordizer.fragment.reassembly_timeout_ms = 4321
obf.recordizer.fragment.max_inflight_packets = 23
obf.recordizer.fragment.max_reassembly_bytes = 765432
obf.recordizer.fragment.max_fragments_per_packet = 17
obf.anti_fingerprinting.enabled = true
obf.anti_fingerprinting.add_jitter_to_handshake = false
obf.awg.enabled = true
obf.awg.jc = 5
obf.awg.jmin = 30
obf.awg.jmax = 150
"""

TCP_ONLY = """\
obf.multipath.enabled = true
obf.multipath.max_streams = 6
obf.multipath.adaptive = true
perf.tcp.nodelay = false
perf.tcp.keepalive_secs = 45
perf.tcp.send_buffer_size = 131072
perf.tcp.recv_buffer_size = 131072
perf.udp.send_buffer_size = 131072
perf.udp.recv_buffer_size = 2097152
perf.tun.read_buffer_size = 32768
perf.connection.max_clients = 64
perf.connection.handshake_timeout_secs = 8
perf.connection.idle_timeout_secs = 300
perf.connection.new_session_rate_max = 20
perf.connection.new_session_rate_window_secs = 11
"""

UDP_ONLY = """\
obf.quic.enabled = true
perf.tun.read_buffer_size = 32768
perf.connection.max_clients = 64
perf.connection.handshake_timeout_secs = 8
perf.connection.idle_timeout_secs = 300
perf.connection.new_session_rate_max = 20
perf.connection.new_session_rate_window_secs = 11
"""

OTHER_SECTIONS = """\
[server]
firewall = external
isolate_profiles = true
inter_profile_allow = tcpx/alice <-> udpx/bob

[auth]
users_file = /tmp/qeli-roundtrip-users.conf
require_client_key_proof = true
bind_static_to_session = false
brute_force.enabled = false
brute_force.max_attempts = 9
brute_force.window_secs = 120
brute_force.lockout_secs = 600

[logging]
level = debug
file = /tmp/qeli-rt.log
format = json
time_format = rfc3339

[web]
enabled = true
bind = 0.0.0.0
port = 9091
username = root2
password_hash = $argon2id$v=19$m=16384,t=2,p=1$c2FsdHNhbHQ$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
insecure_no_auth = true
secure_cookie = true
persist_session_key = false
tls = true
tls_cert = /tmp/c.pem
tls_key = /tmp/k.pem
allowed_ips = 10.0.0.0/8
public_host = vpn.example.com
allowed_origins = https://a.example
trusted_proxies = 10.1.1.1
base_path = /panel
csrf = false
update_check = true
session_ttl_secs = 3600
brute_force.enabled = true
brute_force.max_attempts = 4
brute_force.window_secs = 90
brute_force.lockout_secs = 300

[user:carol]
password_hash = $argon2id$v=19$m=16384,t=2,p=1$c2FsdHNhbHQ$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
password_enc = ENCVAL123
metadata.note = roundtrip annotation
static_ip = 10.5.0.77
static_ipv6 = fd42:5::77
enabled = false
peer_direct_disabled = true
access_schedule = {"mode":"allow","utc_offset_minutes":180,"windows":[{"days":[1,2,3,4,5],"start_minute":540,"end_minute":1080}],"disconnect_active":false}
allowed_networks = 10.0.0.0/8,172.16.0.0/12
group = staff
max_sessions = 3
data_limit_gb = 50
created_at = 1793531495
usage_id = 0123456789abcdef0123456789abcdef
expire_at = 4102444800
profiles = tcpx,udpx
bandwidth.limit_mbps = 100
bandwidth.burst_mbps = 150
client_subnet = 192.168.88.0/24
route = 10.77.0.0/16 gateway=10.5.0.1 metric=7

[group:staff]
bandwidth_limit_mbps = 200
max_sessions = 10
allowed_networks = 10.0.0.0/8
"""


def build():
    tcp = "[profile:tcpx]\n" + SHARED_PROFILE.format(
        tag="t", port=8501, tp="tcp", n=5, recordizer_policy="prefer",
        device_type="tun", peer_direct="true", peer_cipher="aes_256_gcm",
    ) + TCP_ONLY
    udp = "[profile:udpx]\n" + SHARED_PROFILE.format(
        tag="u", port=8502, tp="udp", n=6, recordizer_policy="required",
        device_type="tap", peer_direct="false", peer_cipher="auto",
    ) + UDP_ONLY
    return OTHER_SECTIONS + "\n" + tcp + "\n" + udp


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check coverage and compiled integration-fixture parity without writing files")
    args = parser.parse_args()
    fixture = build()
    present = set(re.findall(r'^\s*([a-z_][a-z_.0-9]*)\s*=', fixture, re.M))
    keys, prefixes = read_keys()
    missing = sorted(keys - present - EXEMPT)
    missing += sorted(prefix + "<name>" for prefix in prefixes
                      if not any(k.startswith(prefix) and k != prefix for k in present))
    print(f"parser key names: {len(keys)} | dynamic families: {len(prefixes)} | fixture key names: {len(present)}")
    if missing:
        print("MISSING from fixture: " + ", ".join(missing))
        raise SystemExit(1)
    if args.check:
        if compiled_fixture() != fixture.strip():
            print("Compiled roundtrip fixture is stale; regenerate it before trusting coverage")
            raise SystemExit(1)
        print("PASS: all key names/families covered; compiled Rust integration fixture matches generator")
        return
    out = ROOT / "test/fixtures/roundtrip_fixture_server.ini"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(fixture, encoding="utf-8", newline="\n")
    print(f"fixture written -> {out}")


if __name__ == "__main__":
    main()
