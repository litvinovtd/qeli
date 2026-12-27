#!/usr/bin/env bash
# Linux UDP make-before-break integration tests. QELI_ROAMING_UDP_WIRE_MODE selects quic,
# fake-tls, obfs, or obfs-awg; all use the same authenticated CID migration after AuthOK.
# Everything runs in three isolated network namespaces; no host route or production process is
# changed. The success case commits path B;
# QELI_ROAMING_DEVICE_TYPE selects a Linux tun or tap endpoint on both sides (default: tun).
# rollback blackholes B; supersede replaces that in-flight candidate with reachable path C;
# commit-race changes to C while the platform is still committing B; loss-replay drops the first
# PATH_CHALLENGE and PATH_COMMIT and requires fresh encrypted retries to finish the handover;
# pmtu moves to a narrower B and returns to A. pmtu-asym and pmtu-asym-uplink narrow one direction.
# pmtu-recovery verifies an EMSGSIZE ceiling on path A and reprobes after switching to B.
# pmtu-server-recovery verifies the same sticky policy on the reverse path and a new WAN.
# pmtu-probe-loss and pmtu-probe-loss-uplink simulate a size-selective black hole during live confirmation.
# Both verify independent PMTU and DATA_FRAG without replacing the session.
# drain-reorder keeps authenticated fragments queued on old path A across commit, then verifies
# deterministic reordering, bounded bidirectional receive drain, and duplicate DATA_FRAG on B.
# family-switch moves one session IPv4 -> IPv6 -> IPv4 across distinct listeners, re-probes the
# family-specific PMTU, and proves that active bypass routes remain exact.
# frag-loss drops exactly one full-size DATA_FRAG in each direction before handover, then proves
# that incomplete records expire without blocking later fragmented records on the committed path.
# nat-rebind uses stateless tc address translation to change only the observed external mapping;
# interface, local addresses, default route, carrier route, process and TUN all remain unchanged.
# RX-liveness must request one bounded SameNetworkNatFailure candidate before full reconnect.
set -u
set -o pipefail
export LC_ALL=C

BIN=${1:-${BIN:-/opt/qeli-src/target/release/qeli}}
CASE=${2:-${CASE:-success}}
WIRE_MODE=${QELI_ROAMING_UDP_WIRE_MODE:-quic}
DEVICE_TYPE=${QELI_ROAMING_DEVICE_TYPE:-tun}
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || exit 2
if [ "$CASE" = soak ]; then
  if [ ! -r "$SCRIPT_DIR/roaming_soak_parameters.sh" ]; then
    echo "required roaming soak parameter helper is missing" >&2
    exit 2
  fi
  source "$SCRIPT_DIR/roaming_soak_parameters.sh" || exit 2
  roaming_soak_counts "${QELI_ROAMING_SOAK_ITERATIONS:-10000}" "${QELI_ROAMING_SOAK_SAMPLE_EVERY:-100}" || exit 2
fi
# Isolation must succeed before initial cleanup can touch fixed namespace names.
if [ ! -r "$SCRIPT_DIR/roaming_netns_isolation.sh" ]; then
  echo "required roaming namespace isolation helper is missing" >&2
  exit 2
fi
source "$SCRIPT_DIR/roaming_netns_isolation.sh" || exit 2
roaming_netns_isolate "${BASH_SOURCE[0]}" "$@" || exit 2
WORK=$(mktemp -d "${TMPDIR:-/tmp}/qeli-roaming-udp-netns-XXXXXX") || exit 2
# Each test creates new namespaces; never reuse the host or another case's journal.
export STATE_DIRECTORY="$WORK/state"
mkdir -m 700 "$STATE_DIRECTORY" || exit 2
CLI_NS=qru-cli
RTR_NS=qru-rtr
SRV_NS=qru-srv
PASS=0
FAIL=0
SERVER_JOB_PID=
CLIENT_JOB_PID=
PING_PID=
DRAIN_UP_PID=
DRAIN_DOWN_PID=
NETNS_ETC=

case "$CASE" in
  success|rollback|supersede|commit-race|loss-replay|pmtu|pmtu-asym|pmtu-asym-uplink|pmtu-recovery|pmtu-server-recovery|pmtu-probe-loss|pmtu-probe-loss-uplink|drain-reorder|family-switch|frag-loss|nat-rebind|soak) ;;
  *)
    echo "usage: $0 [qeli-binary] [success|rollback|supersede|commit-race|loss-replay|pmtu|pmtu-asym|pmtu-asym-uplink|pmtu-recovery|pmtu-server-recovery|pmtu-probe-loss|pmtu-probe-loss-uplink|drain-reorder|family-switch|frag-loss|nat-rebind|soak]" >&2
    exit 2
    ;;
esac
case "$DEVICE_TYPE" in
  tun)
    EXPECTED_DEVICE_KIND=1
    ;;
  tap)
    EXPECTED_DEVICE_KIND=2
    ;;
  *)
    echo "QELI_ROAMING_DEVICE_TYPE must be tun or tap" >&2
    exit 2
    ;;
esac

SERVER_OBF_MODE=fake-tls
CLIENT_OBF_MODE=fake-tls
QUIC_ENABLED=false
SERVER_OBF_EXTRA=
CLIENT_OBF_EXTRA=
case "$WIRE_MODE" in
  quic)
    QUIC_ENABLED=true
    ;;
  fake-tls)
    ;;
  obfs)
    SERVER_OBF_MODE=obfs
    CLIENT_OBF_MODE=obfs
    SERVER_OBF_EXTRA='obf.obfs_key = roam-obfs-key-1234'
    CLIENT_OBF_EXTRA='obfs_key = roam-obfs-key-1234'
    ;;
  obfs-awg)
    SERVER_OBF_MODE=obfs
    CLIENT_OBF_MODE=obfs
    SERVER_OBF_EXTRA='obf.obfs_key = roam-obfs-key-1234'
    CLIENT_OBF_EXTRA=$'obfs_key = roam-obfs-key-1234\nawg = true\njc = 4\njmin = 48\njmax = 160'
    ;;
  *)
    echo "QELI_ROAMING_UDP_WIRE_MODE must be quic, fake-tls, obfs, or obfs-awg" >&2
    exit 2
    ;;
esac

ok() { echo "  PASS  $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL  $1"; FAIL=$((FAIL + 1)); }
check() {
  if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi
}
wait_for() { # $1=attempts, $2=command
  local attempts=$1 command=$2 i=0
  while [ "$i" -lt "$attempts" ]; do
    if eval "$command" >/dev/null 2>&1; then return 0; fi
    i=$((i + 1))
    sleep 0.2
  done
  return 1
}
rule_packets() { # $1=namespace, $2=port matcher, $3=length range
  ip netns exec "$1" iptables-save -c | awk -v port="$2" -v range="$3" '
    index($0, port) && index($0, "--length " range) {
      value=$1
      gsub(/^\[/, "", value)
      split(value, counter, ":")
      print counter[1]
      exit
    }'
}
run_case_helper() {
  local helper=$1 entry=$2
  if [ ! -r "$helper" ]; then
    echo "required UDP roaming case helper is missing: $helper" >&2
    return 2
  fi
  # The validated case-specific helper is selected at runtime.
  # shellcheck disable=SC1090
  if ! . "$helper"; then
    echo "failed to load UDP roaming case helper: $helper" >&2
    return 2
  fi
  if ! type "$entry" >/dev/null 2>&1; then
    echo "UDP roaming case helper does not define $entry: $helper" >&2
    return 2
  fi
  "$entry"
}


cleanup() {
  ip netns pids "$CLI_NS" 2>/dev/null | xargs -r kill 2>/dev/null
  ip netns pids "$SRV_NS" 2>/dev/null | xargs -r kill 2>/dev/null
  sleep 1
  ip netns pids "$CLI_NS" 2>/dev/null | xargs -r kill -9 2>/dev/null
  ip netns pids "$SRV_NS" 2>/dev/null | xargs -r kill -9 2>/dev/null
  for job_pid in "$DRAIN_UP_PID" "$DRAIN_DOWN_PID" "$PING_PID" "$CLIENT_JOB_PID" "$SERVER_JOB_PID"; do
    if [ -n "$job_pid" ]; then wait "$job_pid" 2>/dev/null || true; fi
  done
  for ns in "$CLI_NS" "$RTR_NS" "$SRV_NS"; do ip netns del "$ns" 2>/dev/null; done
  if [ -n "$NETNS_ETC" ]; then
    rm -f "$NETNS_ETC/hosts"
    rmdir "$NETNS_ETC" 2>/dev/null || true
  fi
  sleep 0.2
}
trap cleanup EXIT
cleanup
rm -f "$WORK"/*.log "$WORK"/*.conf
: "${WORK:?UDP roaming work directory must be set}"
rm -rf -- "${WORK:?}/bin" "${WORK:?}"/commit-race-*

for ns in "$CLI_NS" "$RTR_NS" "$SRV_NS"; do ip netns add "$ns"; done
ip link add qru-a type veth peer name qru-ar
ip link add qru-b type veth peer name qru-br
ip link add qru-c type veth peer name qru-cr
ip link add qru-s type veth peer name qru-sr
ip link set qru-a netns "$CLI_NS"
ip link set qru-b netns "$CLI_NS"
ip link set qru-c netns "$CLI_NS"
ip link set qru-ar netns "$RTR_NS"
ip link set qru-br netns "$RTR_NS"
ip link set qru-cr netns "$RTR_NS"
ip link set qru-s netns "$SRV_NS"
ip link set qru-sr netns "$RTR_NS"

ip netns exec "$CLI_NS" ip addr add 10.41.1.2/24 dev qru-a
ip netns exec "$CLI_NS" ip addr add 10.41.2.2/24 dev qru-b
ip netns exec "$CLI_NS" ip addr add 10.41.4.2/24 dev qru-c
ip netns exec "$RTR_NS" ip addr add 10.41.1.1/24 dev qru-ar
ip netns exec "$RTR_NS" ip addr add 10.41.2.1/24 dev qru-br
ip netns exec "$RTR_NS" ip addr add 10.41.4.1/24 dev qru-cr
ip netns exec "$RTR_NS" ip addr add 10.41.3.1/24 dev qru-sr
ip netns exec "$SRV_NS" ip addr add 10.41.3.2/24 dev qru-s
for ns in "$CLI_NS" "$RTR_NS" "$SRV_NS"; do ip netns exec "$ns" ip link set lo up; done
ip netns exec "$CLI_NS" ip link set qru-a up
ip netns exec "$CLI_NS" ip link set qru-b up
ip netns exec "$CLI_NS" ip link set qru-c up
ip netns exec "$RTR_NS" ip link set qru-ar up
ip netns exec "$RTR_NS" ip link set qru-br up
ip netns exec "$RTR_NS" ip link set qru-cr up
ip netns exec "$RTR_NS" ip link set qru-sr up
ip netns exec "$SRV_NS" ip link set qru-s up
ip netns exec "$RTR_NS" sysctl -qw net.ipv4.ip_forward=1

ip netns exec "$CLI_NS" ip route add default via 10.41.1.1 dev qru-a metric 100
ip netns exec "$CLI_NS" ip route add default via 10.41.2.1 dev qru-b metric 200
ip netns exec "$CLI_NS" ip route add default via 10.41.4.1 dev qru-c metric 300
ip netns exec "$SRV_NS" ip route add default via 10.41.3.1 dev qru-s

check "path A reaches the server" \
  "ip netns exec $CLI_NS ping -I 10.41.1.2 -c1 -W2 10.41.3.2"
# A remains the initial physical default. Strict rp_filter can discard a B reply
# even when B works; test B with a temporary candidate-compatible filter, then
# restore it before Qeli starts so the product must manage its own handover.
ORIGINAL_RPF_A=$(ip netns exec "$CLI_NS" sysctl -n net.ipv4.conf.qru-a.rp_filter)
ORIGINAL_RPF_B=$(ip netns exec "$CLI_NS" sysctl -n net.ipv4.conf.qru-b.rp_filter)
ip netns exec "$CLI_NS" sysctl -qw net.ipv4.conf.qru-b.rp_filter=2
check "path B reaches the server with a candidate-compatible reverse-path filter" \
  "ip netns exec $CLI_NS ping -I qru-b -c1 -W2 10.41.3.2"
ip netns exec "$CLI_NS" sysctl -qw "net.ipv4.conf.qru-b.rp_filter=$ORIGINAL_RPF_B"
check "path B reverse-path filter was restored before Qeli starts" \
  "test \"\$(ip netns exec $CLI_NS sysctl -n net.ipv4.conf.qru-b.rp_filter)\" = '$ORIGINAL_RPF_B'"

if [ "$CASE" = supersede ] || [ "$CASE" = commit-race ]; then
  # Probe the physical C link before Qeli installs its endpoint bypass on A.
  # Bind the device and restore rp_filter so the actor still owns its handover.
  ORIGINAL_RPF_C=$(ip netns exec "$CLI_NS" sysctl -n net.ipv4.conf.qru-c.rp_filter)
  ip netns exec "$CLI_NS" sysctl -qw net.ipv4.conf.qru-c.rp_filter=2
  check "path C reaches the server with a candidate-compatible reverse-path filter" \
    "ip netns exec $CLI_NS ping -I qru-c -c1 -W2 10.41.3.2"
  ip netns exec "$CLI_NS" sysctl -qw "net.ipv4.conf.qru-c.rp_filter=$ORIGINAL_RPF_C"
  check "path C reverse-path filter was restored before Qeli starts" \
    "test \"\$(ip netns exec $CLI_NS sysctl -n net.ipv4.conf.qru-c.rp_filter)\" = '$ORIGINAL_RPF_C'"
fi

if [ "$CASE" = nat-rebind ]; then
  # Stateless one-to-one translation keeps the client's local socket/interface untouched while
  # making the server observe a replaceable external address. Return traffic is rewritten before
  # routing, and UDP ports remain unchanged so a freshly bound candidate socket works as-is.
  ip netns exec "$RTR_NS" ip addr add 10.41.3.254/24 dev qru-sr
  ip netns exec "$RTR_NS" tc qdisc add dev qru-sr clsact
  ip netns exec "$RTR_NS" tc filter add dev qru-sr egress protocol ip pref 10 flower \
    src_ip 10.41.1.2 dst_ip 10.41.3.2 ip_proto udp dst_port 4444 \
    action pedit ex munge ip src set 10.41.3.1 pipe action csum ip and udp
  ip netns exec "$RTR_NS" tc filter add dev qru-sr ingress protocol ip pref 20 flower \
    src_ip 10.41.3.2 dst_ip 10.41.3.1 ip_proto udp src_port 4444 \
    action pedit ex munge ip dst set 10.41.1.2 pipe action csum ip and udp
  check "stateless NAT translation filters are installed on path A" \
    "test -n \"\$(ip netns exec $RTR_NS tc filter show dev qru-sr egress)\" && test -n \"\$(ip netns exec $RTR_NS tc filter show dev qru-sr ingress)\""
  check "alternate external mapping is on-link" \
    "ip netns exec $SRV_NS ping -c1 -W2 10.41.3.254"
fi

if [ "$CASE" = family-switch ]; then
  ip netns exec "$CLI_NS" ip -6 addr add fd41:2::2/64 dev qru-b
  ip netns exec "$RTR_NS" ip -6 addr add fd41:2::1/64 dev qru-br
  ip netns exec "$RTR_NS" ip -6 addr add fd41:3::1/64 dev qru-sr
  ip netns exec "$SRV_NS" ip -6 addr add fd41:3::2/64 dev qru-s
  ip netns exec "$CLI_NS" ip link set qru-b mtu 1400
  ip netns exec "$RTR_NS" ip link set qru-br mtu 1400
  ip netns exec "$RTR_NS" sysctl -qw net.ipv6.conf.all.forwarding=1
  # This case must have no alternative IPv4 default after A is withdrawn; otherwise the
  # observer correctly selects the first A record on B instead of exercising another family.
  ip netns exec "$CLI_NS" ip route del default via 10.41.2.1 dev qru-b metric 200
  ip netns exec "$CLI_NS" ip route del default via 10.41.4.1 dev qru-c metric 300
  ip netns exec "$SRV_NS" ip -6 route add default via fd41:3::1 dev qru-s
  wait_for 50 "! ip netns exec $CLI_NS ip -6 -o addr show dev qru-b tentative | grep -q inet6 && ! ip netns exec $RTR_NS ip -6 -o addr show dev qru-br tentative | grep -q inet6 && ! ip netns exec $RTR_NS ip -6 -o addr show dev qru-sr tentative | grep -q inet6 && ! ip netns exec $SRV_NS ip -6 -o addr show dev qru-s tentative | grep -q inet6"
  check "IPv6 candidate link reaches its router" \
    "ip netns exec $CLI_NS ping -6 -I fd41:2::2 -c1 -W2 fd41:2::1"
  check "IPv6 server link reaches the dual-stack listener address" \
    "ip netns exec $RTR_NS ping -6 -I fd41:3::1 -c1 -W2 fd41:3::2"
  check "IPv6 path B uses a narrower 1400-byte outer MTU" \
    "test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru-b/mtu)\" = 1400 && test \"\$(ip netns exec $RTR_NS cat /sys/class/net/qru-br/mtu)\" = 1400"
fi

if [ "$CASE" = drain-reorder ] || [ "$CASE" = frag-loss ]; then
  ip netns exec "$CLI_NS" ip link set qru-a mtu 1280
  ip netns exec "$RTR_NS" ip link set qru-ar mtu 1280
  ip netns exec "$CLI_NS" ip link set qru-b mtu 1280
  ip netns exec "$RTR_NS" ip link set qru-br mtu 1280
  check "paths A and B use a 1280-byte outer MTU for deterministic DATA_FRAG" \
    "test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru-a/mtu)\" = 1280 && test \"\$(ip netns exec $RTR_NS cat /sys/class/net/qru-ar/mtu)\" = 1280 && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru-b/mtu)\" = 1280 && test \"\$(ip netns exec $RTR_NS cat /sys/class/net/qru-br/mtu)\" = 1280"
fi

HEARTBEAT_ENABLED=true
if [ "$CASE" = drain-reorder ] || [ "$CASE" = frag-loss ]; then HEARTBEAT_ENABLED=false; fi
RECORDIZER_OVERRIDE=
CLIENT_MTU_OVERRIDE=
if [ "$CASE" = drain-reorder ]; then
  # This case needs a deliberately oversized inner packet on the narrow startup
  # path to exercise reassembly and draining across handover.
  CLIENT_MTU_OVERRIDE='mtu = 1400'
fi
if [ "$CASE" = frag-loss ]; then
  # Put fragmentation at the DATA_FRAG layer so the deterministic length rule
  # targets a full-size fragment of one encrypted record.
  RECORDIZER_OVERRIDE='obf.recordizer.policy = off'
fi

SERVER_HOST=10.41.3.2
EXTRA_LISTENER=
if [ "$CASE" = family-switch ]; then
  SERVER_HOST=roam-family.qeli.test
  EXTRA_LISTENER='listen = [fd41:3::2]:4444'
  NETNS_ETC="/etc/netns/$CLI_NS"
  mkdir -p "$NETNS_ETC"
  cp /etc/hosts "$NETNS_ETC/hosts"
  {
    echo '10.41.3.2 roam-family.qeli.test'
    echo 'fd41:3::2 roam-family.qeli.test'
  } >>"$NETNS_ETC/hosts"
fi

cat >"$WORK/server.conf" <<EOF
[auth]
users_file = $WORK/users.conf
require_client_key_proof = false
bind_static_to_session = false
[web]
enabled = false
[logging]
level = info
[profile:roam]
enabled = true
bind.address = 0.0.0.0
bind.port = 4444
bind.transport = udp
roaming.enabled = true
$EXTRA_LISTENER
tun.name = qrus0
tun.device_type = $DEVICE_TYPE
tun.address = 10.89.0.1
tun.mtu = 1400
pool.cidr = 10.89.0.0/24
pool.exclude = 10.89.0.1
dns.enabled = false
obf.mode = $SERVER_OBF_MODE
obf.quic.enabled = $QUIC_ENABLED
obf.quic.cid_length = 4
obf.quic.version = 1
$SERVER_OBF_EXTRA
$RECORDIZER_OVERRIDE
obf.heartbeat.enabled = $HEARTBEAT_ENABLED
obf.heartbeat.interval_ms = 1000
obf.heartbeat.jitter_ms = 100
perf.connection.max_clients = 8
perf.connection.handshake_timeout_secs = 10
perf.connection.new_session_rate_max = 100
perf.connection.new_session_rate_window_secs = 60
EOF
: >"$WORK/users.conf"
"$BIN" add-client roam-user -p roam-pass-1234 -c "$WORK/server.conf" >/dev/null 2>&1
ip netns exec "$SRV_NS" env QELI_CONTROL_SOCKET="$ROAMING_CONTROL_SOCKET" "$BIN" server -c "$WORK/server.conf" >"$WORK/server.log" 2>&1 &
SERVER_JOB_PID=$!
wait_for 50 "ip netns exec $SRV_NS ss -lnu | grep -q ':4444'" || bad "server did not listen"
wait_for 50 "ip netns exec $SRV_NS ip link show qrus0" || bad "server tunnel device did not come up"
check "server $DEVICE_TYPE device has the requested kernel kind" \
  "flags=\$(ip netns exec $SRV_NS cat /sys/class/net/qrus0/tun_flags); \
   test \$((flags & 3)) -eq $EXPECTED_DEVICE_KIND"

if [ "$CASE" = family-switch ]; then
  check "server owns distinct IPv4 and IPv6 UDP listeners" \
    "ip netns exec $SRV_NS ss -4 -lnu | grep -q '0.0.0.0:4444' && ip netns exec $SRV_NS ss -6 -lnu | grep -q '\[fd41:3::2\]:4444'"
fi
cat >"$WORK/client.conf" <<EOF
[qeli]
server = $SERVER_HOST:4444
proto = udp
roaming = required
user = roam-user
pass = roam-pass-1234
mode = $CLIENT_OBF_MODE
quic = $QUIC_ENABLED
$CLIENT_OBF_EXTRA
dev = qru0
$CLIENT_MTU_OVERRIDE
device_type = $DEVICE_TYPE
bind_static = false
gateway = true
dns = off
allow_ipv6_leak = true
timeout = 5
[logging]
level = info
EOF
# Each namespace creates a fresh server identity at the same endpoint.
CLIENT_ENV=("QELI_KNOWN_HOSTS=$WORK/client-known-hosts" "QELI_DEVICE_ID_FILE=$WORK/client-device-id")
if [ "$CASE" = commit-race ]; then
  REAL_IP=$(command -v ip)
  mkdir -p "$WORK/bin"
  cat >"$WORK/bin/ip" <<'EOF'
#!/bin/sh
REAL_IP=${QELI_TEST_REAL_IP:-/usr/sbin/ip}
if [ "${QELI_TEST_COMMIT_DELAY_INTERFACE:-}" != "" ] \
    && [ "$1" = route ] \
    && { [ "$2" = add ] || [ "$2" = replace ]; } \
    && [ "$3" = "${QELI_TEST_COMMIT_DELAY_REMOTE:-}" ]; then
  case " $* " in
    *" dev ${QELI_TEST_COMMIT_DELAY_INTERFACE} "*)
      if [ ! -e "${QELI_TEST_COMMIT_DELAY_DONE}" ]; then
        : >"${QELI_TEST_COMMIT_DELAY_WAITING}"
        wait_step=0
        while [ ! -e "${QELI_TEST_COMMIT_DELAY_RELEASE}" ] && [ "$wait_step" -lt 500 ]; do
          wait_step=$((wait_step + 1))
          sleep 0.02
        done
        : >"${QELI_TEST_COMMIT_DELAY_DONE}"
      fi
      ;;
  esac
fi
exec "$REAL_IP" "$@"
EOF
  chmod 755 "$WORK/bin/ip"
  CLIENT_ENV+=("PATH=$WORK/bin:$PATH" "QELI_TEST_REAL_IP=$REAL_IP" \
    "QELI_TEST_COMMIT_DELAY_INTERFACE=qru-b" "QELI_TEST_COMMIT_DELAY_REMOTE=10.41.3.2" \
    "QELI_TEST_COMMIT_DELAY_WAITING=$WORK/commit-race-waiting" \
    "QELI_TEST_COMMIT_DELAY_RELEASE=$WORK/commit-race-release" \
    "QELI_TEST_COMMIT_DELAY_DONE=$WORK/commit-race-done")
fi
ip netns exec "$CLI_NS" env "${CLIENT_ENV[@]}" "$BIN" client -c "$WORK/client.conf" >"$WORK/client.log" 2>&1 &
CLIENT_JOB_PID=$!
wait_for 100 "ip netns exec $CLI_NS ip link show qru0" || bad "client tunnel device did not come up"
check "client $DEVICE_TYPE device has the requested kernel kind" \
  "flags=\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/tun_flags); \
   test \$((flags & 3)) -eq $EXPECTED_DEVICE_KIND"

CLIENT_PID=$(ip netns pids "$CLI_NS" 2>/dev/null | head -n1)
TUN_IFINDEX=$(ip netns exec "$CLI_NS" cat /sys/class/net/qru0/ifindex 2>/dev/null || true)
INITIAL_TUN_MTU=$(ip netns exec "$CLI_NS" cat /sys/class/net/qru0/mtu 2>/dev/null || true)
check "UDP roaming capability was negotiated" \
  "grep -q 'UDP make-before-break negotiated' $WORK/client.log"
# The TUN exists before the client finishes installing its carrier bypass.
if wait_for 25 "ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -q '^10.41.3.2 via 10.41.1.1 dev qru-a'"; then
  ok "initial carrier bypass uses path A"
else
  bad "initial carrier bypass uses path A"
fi
check "tunnel works before route change" \
  "ip netns exec $CLI_NS ping -c3 -W1 10.89.0.1"

if [ "$CASE" = drain-reorder ]; then
  # shellcheck source=roaming_udp_netns_drain_case.sh
  run_case_helper "$SCRIPT_DIR/roaming_udp_netns_drain_case.sh" run_drain_reorder_case || exit $?
elif [ "$CASE" = family-switch ]; then
  # shellcheck source=roaming_udp_netns_family_case.sh
  run_case_helper "$SCRIPT_DIR/roaming_udp_netns_family_case.sh" run_family_switch_case || exit $?
elif [ "$CASE" = frag-loss ]; then
  # shellcheck source=roaming_udp_netns_frag_loss_case.sh
  run_case_helper "$SCRIPT_DIR/roaming_udp_netns_frag_loss_case.sh" run_frag_loss_case || exit $?
elif [ "$CASE" = nat-rebind ]; then
  # shellcheck source=roaming_udp_netns_nat_rebind_case.sh
  run_case_helper "$SCRIPT_DIR/roaming_udp_netns_nat_rebind_case.sh" run_nat_rebind_case || exit $?
elif [ "$CASE" = soak ]; then
  # shellcheck source=roaming_udp_netns_soak_case.sh
  run_case_helper "$SCRIPT_DIR/roaming_udp_netns_soak_case.sh" run_udp_soak_case || exit $?
elif [[ "$CASE" == pmtu-probe-loss* ]]; then
  if [ "$CASE" = pmtu-probe-loss-uplink ]; then
    pmtu_log="$WORK/client.log"
    startup_pattern='UDP path probe:.*uplink UDP payload budget 1472 '
    lower_pattern='UDP live PMTU changed uplink payload budget to 1252 bytes'
    restore_pattern='UDP live PMTU changed uplink payload budget to 1472 bytes'
    port_match=--dport
    source_link=qru-ar
    destination_link=qru-sr
  else
    pmtu_log="$WORK/server.log"
    startup_pattern='reverse-probe certified UDP downlink budget 1472 bytes'
    lower_pattern='downlink budget 1252 bytes (was 1472)'
    restore_pattern='downlink budget 1472 bytes (was 1252)'
    port_match=--sport
    source_link=qru-sr
    destination_link=qru-ar
  fi
  check "startup certified 1472 bytes before confirmation loss" \
    "wait_for 100 \"grep -q '$startup_pattern' $pmtu_log\""
  filter=(-i "$source_link" -o "$destination_link" -p udp "$port_match" 4444 -m length --length 1281:65535 -j DROP)
  ip netns exec "$RTR_NS" iptables -I FORWARD 1 "${filter[@]}"
  ip netns exec "$CLI_NS" ping -n -i 0.2 -w 65 10.89.0.1 >"$WORK/pmtu-probe-loss-ping.log" 2>&1 &
  PING_PID=$!
  check "intermediate probes certified 1252 after losing the 1472-byte probes" \
    "wait_for 500 \"grep -q '$lower_pattern' $pmtu_log\""
  check "the router dropped large UDP datagrams during confirmation" \
    "test \"\$(rule_packets $RTR_NS '$port_match 4444' '1281:65535')\" -gt 0"
  resume_line=$(( $(wc -l <"$pmtu_log") + 1 ))
  ip netns exec "$RTR_NS" iptables -D FORWARD "${filter[@]}"
  check "exact probes restored 1472 after removing the temporary loss" \
    "wait_for 140 \"tail -n +$resume_line $pmtu_log | grep -q '$restore_pattern'\""
  check "same route and authenticated tunnel survived the downgrade" \
    "ip netns pids $CLI_NS | grep -qx '$CLIENT_PID' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX' && ! grep -Eq 'committed candidate|Connection error|Reconnecting in' $WORK/client.log"
  kill "$PING_PID" 2>/dev/null || true
  wait "$PING_PID" 2>/dev/null || true
  PING_PID=
elif [ "$CASE" = pmtu-server-recovery ]; then
  check "server certified 1472 before the directional MTU reduction" \
    "wait_for 100 \"grep -q 'reverse-probe certified UDP downlink budget 1472 bytes' $WORK/server.log\""
  reverse_route=(10.41.1.2/32 via 10.41.3.1 dev qru-s)
  ip netns exec "$SRV_NS" ip route replace "${reverse_route[@]}" mtu 1280 || exit 2
  ip netns exec "$SRV_NS" ping -n -i 0.2 -c 700 -W1 -M do -s 1372 10.89.0.2 \
    >"$WORK/server-recovery-ping.log" 2>&1 &
  PING_PID=$!
  check "server certified 1252 after the directional MTU reduction" \
    "wait_for 250 \"grep -q 'reverse-probe certified UDP downlink budget 1252 bytes' $WORK/server.log\""
  check "reverse-probe kernel evidence retained the 1280-byte ceiling" \
    "grep -q 'direction=downlink event=probe_size_error .*kernel_mtu_ceiling=Some(1280)' $WORK/server.log"
  RESTORE_START=$(( $(wc -l <"$WORK/server.log") + 1 ))
  ip netns exec "$SRV_NS" ip route replace "${reverse_route[@]}" mtu 1500 || exit 2
  ip netns exec "$SRV_NS" ip route flush cache || exit 2
  check "kernel route exposes 1500 while the authenticated path keeps its ceiling" \
    "ip netns exec $SRV_NS ip route get 10.41.1.2 | grep -q 'mtu 1500'"
  # One full confirmation interval must not lift a ceiling proved by EMSGSIZE.
  sleep 35
  check "same path retains the smaller downlink budget and carries large packets" \
    "ip netns exec $SRV_NS ping -M do -s 1372 -c5 -W2 10.89.0.2 && ! tail -n +$RESTORE_START $WORK/server.log | grep -q 'reverse-probe certified UDP downlink budget 1472 bytes'"
  check "same path preserved the process and tunnel before roaming" \
    "ip netns pids $CLI_NS | grep -qx '$CLIENT_PID' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX' && ! grep -Eq 'Connection error|Reconnecting in|committed candidate' $WORK/client.log"
  SWITCH_START=$(( $(wc -l <"$WORK/server.log") + 1 ))
  ip netns exec "$CLI_NS" ip route replace default via 10.41.2.1 dev qru-b metric 50
  check "different WAN path independently certifies the 1472-byte downlink budget" \
    "wait_for 250 \"tail -n +$SWITCH_START $WORK/server.log | grep -q 'client at 10.41.2.2:.*reverse-probe certified UDP downlink budget 1472 bytes'\" && grep -q 'UDP make-before-break committed candidate' $WORK/client.log"
  check "roaming preserved the process, TUN and authenticated session" \
    "ip netns pids $CLI_NS | grep -qx '$CLIENT_PID' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX' && test \"\$(grep -c 'UDP client .* authenticated on profile' $WORK/server.log)\" -eq 1 && ! grep -Eq 'Connection error|Reconnecting in' $WORK/client.log"
  kill -INT "$PING_PID" 2>/dev/null || true
  wait "$PING_PID" 2>/dev/null || true
elif [ "$CASE" = pmtu-recovery ]; then
  check "startup certified a 1472-byte uplink before the route MTU changed" \
    "grep -q 'UDP path probe:.*uplink UDP payload budget 1472 ' $WORK/client.log"
  carrier_route=(10.41.3.2/32 via 10.41.1.1 dev qru-a)
  ip netns exec "$CLI_NS" ip route replace "${carrier_route[@]}" mtu 1480
  ip netns exec "$CLI_NS" ping -n -i 0.2 -c 175 -W1 -M do -s 1372 10.89.0.1 \
    >"$WORK/pmtu-recovery-ping.log" 2>&1 &
  PING_PID=$!
  check "real EMSGSIZE lowered uplink budget on the existing socket" \
    "wait_for 60 \"grep -q 'send budget synchronized 1472 -> 1452 bytes after EMSGSIZE' $WORK/client.log\""
  RESTORE_START=$(( $(wc -l <"$WORK/client.log") + 1 ))
  ip netns exec "$CLI_NS" ip route replace "${carrier_route[@]}" mtu 1500 || exit 2
  ip netns exec "$CLI_NS" ip route flush cache || exit 2
  check "the restored route exposes MTU 1500 before the sticky-ceiling check" \
    "ip netns exec $CLI_NS ip route get 10.41.3.2 | grep -q 'mtu 1500'"
  check "the active path retains 1452 despite the higher socket MTU" \
    "wait_for 160 \"tail -n +$RESTORE_START $WORK/client.log | grep -q 'keeping 1452-byte payload (socket MTU Some(1500), path MTU ceiling Some(1480))'\""
  check "the socket kept its ceiling and carried an MTU-sized inner packet" \
    "ip netns exec $CLI_NS ping -M do -s 1372 -c 3 -W 2 10.89.0.1 && ! tail -n +$RESTORE_START $WORK/client.log | grep -Eq 'budget to 1472 bytes|committed candidate|Reconnecting in'"
  ip netns exec "$CLI_NS" ip route replace "${carrier_route[@]}" || exit 2
  SWITCH_START=$(( $(wc -l <"$WORK/client.log") + 1 ))
  ip netns exec "$CLI_NS" ip route replace default via 10.41.2.1 dev qru-b metric 50
  check "a different WAN committed and re-probed its own larger budget" \
    "wait_for 250 \"tail -n +$SWITCH_START $WORK/client.log | grep -q 'UDP make-before-break committed candidate' && tail -n +$SWITCH_START $WORK/client.log | grep -q 'UDP live PMTU changed uplink payload budget to 1472 bytes'\""
  check "WAN change preserved the tunnel and authenticated session" \
    "ip netns pids $CLI_NS | grep -qx '$CLIENT_PID' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX' && ! grep -Eq 'Connection error|Reconnecting in' $WORK/client.log"
  wait "$PING_PID" 2>/dev/null || true
elif [[ "$CASE" == pmtu || "$CASE" == pmtu-asym* ]]; then
  if wait_for 100 "grep -q 'UDP path probe: inner MTU .* uplink UDP payload budget' $WORK/client.log"; then
    ok "epoch-zero roaming framing carried the startup uplink PMTU probe"
  else
    bad "startup uplink PMTU probe did not cross epoch-zero roaming framing"
  fi
  if wait_for 100 "grep -q 'client at 10.41.1.2:.*reverse-probe certified UDP downlink budget.*(was 548)' $WORK/server.log"; then
    ok "server certified the initial downlink budget on path A"
  else
    bad "initial reverse PMTU probe did not complete on path A"
  fi
  INITIAL_UPLINK=$(sed -n \
    's/.*UDP path probe: inner MTU [0-9][0-9]*, uplink UDP payload budget \([0-9][0-9]*\).*/\1/p' \
    "$WORK/client.log" | head -n1)

  # A veth pair cannot model independent directional MTUs reliably: the smaller peer can also
  # constrain reverse xmit. Keep both ends at 1500 and blackhole only oversized S2C UDP packets.
  if [ "$CASE" = pmtu-asym ]; then
    ip netns exec "$CLI_NS" ip link set qru-b mtu 1500
    ip netns exec "$RTR_NS" ip link set qru-br mtu 1500
    ip netns exec "$RTR_NS" iptables -I FORWARD 1 -i qru-sr -o qru-br \
      -p udp --sport 4444 -m length --length 1281:65535 -j DROP
    check "candidate path B has C2S 1500 and a directional S2C 1280 blackhole" \
      "test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru-b/mtu)\" = 1500 && test \"\$(ip netns exec $RTR_NS cat /sys/class/net/qru-br/mtu)\" = 1500 && ip netns exec $RTR_NS iptables -C FORWARD -i qru-sr -o qru-br -p udp --sport 4444 -m length --length 1281:65535 -j DROP"
  elif [ "$CASE" = pmtu-asym-uplink ]; then
    ip netns exec "$CLI_NS" ip link set qru-b mtu 1500
    ip netns exec "$RTR_NS" ip link set qru-br mtu 1500
    # Apply the MTU to individual wire packets. A length filter can drop an
    # entire GSO aggregate even when each constituent datagram fits.
    ip netns exec "$RTR_NS" ip route replace 10.41.3.2/32 dev qru-sr mtu 1280 || exit 2
    check "candidate path B has a directional C2S MTU 1280 and S2C 1500" \
      "ip netns exec $RTR_NS ip route show 10.41.3.2 | grep -q 'mtu 1280'"
  else
    ip netns exec "$CLI_NS" ip link set qru-b mtu 1280
    ip netns exec "$RTR_NS" ip link set qru-br mtu 1280
    check "candidate path B has a 1280-byte bidirectional outer MTU" \
      "test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru-b/mtu)\" = 1280 && test \"\$(ip netns exec $RTR_NS cat /sys/class/net/qru-br/mtu)\" = 1280"
  fi

  ip netns exec "$CLI_NS" ping -n -i 0.2 -c 180 -W1 10.89.0.1 >"$WORK/ping.log" 2>&1 &
  PING_PID=$!
  ip netns exec "$CLI_NS" ip route replace default via 10.41.2.1 dev qru-b metric 50
  if wait_for 150 "grep -q 'UDP make-before-break committed candidate' $WORK/client.log"; then
    ok "narrow path B committed without replacing the session"
  else
    bad "narrow path B did not commit"
  fi
  if wait_for 150 "grep -q 'UDP live PMTU changed uplink payload budget' $WORK/client.log"; then
    ok "client re-probed uplink immediately after PATH_COMMIT"
  else
    bad "client did not complete the post-commit uplink PMTU probe"
  fi
  if wait_for 250 "grep -q 'client at 10.41.2.2:.*reverse-probe certified UDP downlink budget.*(was 548)' $WORK/server.log"; then
    ok "server independently re-probed downlink on committed path B"
  else
    bad "server did not complete the post-commit reverse PMTU probe"
  fi
  ROAMED_UPLINK=$(sed -n \
    's/.*UDP live PMTU changed uplink payload budget to \([0-9][0-9]*\) bytes.*/\1/p' \
    "$WORK/client.log" | tail -n1)
  ROAMED_DOWNLINK=$(sed -n \
    's/.*client at 10\.41\.2\.2:[0-9][0-9]* reverse-probe certified UDP downlink budget \([0-9][0-9]*\) bytes.*/\1/p' \
    "$WORK/server.log" | tail -n1)
  printf '  PMTU  UDP payload bytes: path A uplink=%s; path B uplink=%s downlink=%s\n' \
    "$INITIAL_UPLINK" "$ROAMED_UPLINK" "$ROAMED_DOWNLINK"
  if [ "$CASE" = pmtu-asym ]; then
    check "wide C2S retained its original certified uplink budget" \
      "test -n '$INITIAL_UPLINK' && test -n '$ROAMED_UPLINK' && test '$ROAMED_UPLINK' = '$INITIAL_UPLINK'"
    check "narrow S2C independently certified below the uplink budget" \
      "test -n '$ROAMED_DOWNLINK' && test '$ROAMED_DOWNLINK' -lt '$ROAMED_UPLINK' && test '$ROAMED_DOWNLINK' -gt 548"
    check "large S2C inner packet survives through DATA_FRAG on the narrow direction" \
      "ip netns exec $SRV_NS ping -M do -s 1350 -c5 -W2 10.89.0.2"
  elif [ "$CASE" = pmtu-asym-uplink ]; then
    check "narrow C2S certified below the independent wide S2C budget" \
      "test -n '$ROAMED_UPLINK' && test '$ROAMED_UPLINK' -eq 1252 && test '$ROAMED_DOWNLINK' = '$INITIAL_UPLINK'"
    check "large C2S inner packet survives through DATA_FRAG on the narrow direction" \
      "ip netns exec $CLI_NS ping -M do -s 1350 -c5 -W2 10.89.0.1"
  else
    check "narrow path reduced the certified uplink budget" \
      "test -n '$INITIAL_UPLINK' && test -n '$ROAMED_UPLINK' && test '$ROAMED_UPLINK' -lt '$INITIAL_UPLINK' && test '$ROAMED_UPLINK' -gt 548"
    check "both PMTU directions certified a 1252-byte UDP payload at IP MTU 1280" \
      "test '$ROAMED_UPLINK' = 1252 && test '$ROAMED_DOWNLINK' = 1252"
    check "large inner packet survives through DATA_FRAG on narrow path" \
      "ip netns exec $CLI_NS ping -M do -s 1350 -c5 -W2 10.89.0.1"
  fi
  check "selected inner TUN MTU remains stable after outer PMTU reset" \
    "test -n '$INITIAL_TUN_MTU' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/mtu)\" = '$INITIAL_TUN_MTU'"
  check "carrier bypass ends on narrow path B" \
    "ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -q '^10.41.3.2 via 10.41.2.1 dev qru-b'"
  check "PMTU handover preserves process and TUN" \
    "test -n '$CLIENT_PID' && ip netns pids $CLI_NS | grep -qx '$CLIENT_PID' && test -n '$TUN_IFINDEX' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX'"
  check "PMTU handover does not enter the top-level reconnect loop" \
    "! grep -Eq 'Connection error|Reconnecting in' $WORK/client.log"

  wait "$PING_PID" 2>/dev/null || true
  PING_RX=$(awk -F, '/packets transmitted/ { value=$2; gsub(/[^0-9]/, "", value); print value }' \
    "$WORK/ping.log" | tail -n1)
  check "continuous probe retained at least 165 of 180 packets during PMTU handover" \
    "test -n '$PING_RX' && test '$PING_RX' -ge 165"

  if [ "$CASE" = pmtu ]; then
    # Return to the wider WAN without restarting either endpoint. Limit the
    # assertions to events after the return so startup results cannot satisfy them.
    CLIENT_RETURN_START=$(( $(wc -l <"$WORK/client.log") + 1 ))
    SERVER_RETURN_START=$(( $(wc -l <"$WORK/server.log") + 1 ))
    ip netns exec "$CLI_NS" ping -n -i 0.2 -c 240 -W1 -M do -s 1350 10.89.0.1 \
      >"$WORK/pmtu-return-ping.log" 2>&1 &
    PING_PID=$!
    ip netns exec "$CLI_NS" ip route replace default via 10.41.1.1 dev qru-a metric 25
    if wait_for 150 "tail -n +$CLIENT_RETURN_START $WORK/client.log | grep -q 'UDP make-before-break committed candidate'"; then
      ok "return to the wider WAN committed a new UDP path"
    else
      bad "the return to the wider WAN did not commit"
    fi
    if [ -n "$INITIAL_UPLINK" ] && wait_for 250 \
        "tail -n +$CLIENT_RETURN_START $WORK/client.log | grep -q 'UDP live PMTU changed uplink payload budget to $INITIAL_UPLINK bytes'"; then
      ok "uplink recovered its original UDP payload budget"
    else
      bad "uplink did not recover its original UDP payload budget"
    fi
    if [ -n "$INITIAL_UPLINK" ] && wait_for 250 \
        "tail -n +$SERVER_RETURN_START $WORK/server.log | grep -q 'client at 10.41.1.2:.*reverse-probe certified UDP downlink budget $INITIAL_UPLINK bytes'"; then
      ok "downlink recovered its original UDP payload budget independently"
    else
      bad "downlink did not recover its original UDP payload budget"
    fi
    check "return to the wider WAN preserves the same process, TUN and authenticated session" \
      "ip netns pids $CLI_NS | grep -qx '$CLIENT_PID' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX' && test \"\$(grep -c 'UDP client .* authenticated on profile' $WORK/server.log)\" -eq 1"
    check "large inner packets cross the restored path" \
      "ip netns exec $CLI_NS ping -M do -s 1350 -c5 -W2 10.89.0.1"
    wait "$PING_PID" 2>/dev/null || true
    PING_PID=
  fi
elif [ "$CASE" = loss-replay ]; then
  sleep 3
  # In fake-tls mode these authenticated controls have fixed IPv4 lengths (outer datagram
  # sealing is exclusive to obfs mode): CHALLENGE = 20 IP + 8 UDP + 13 roaming + 5 TLS +
  # 12 nonce + 8 counter + 15 CONTROL_V2 + 24 body + 2 trailer + 16 tag = 123 bytes;
  # COMMIT has the same framing with a 16-byte body = 115 bytes.
  # Before validation, B can carry only PATH_* control, so the first matching server packet is
  # unambiguously the control under test. A huge nth period makes each rule a deterministic
  # one-shot without probabilistic netem loss.
  ip netns exec "$RTR_NS" iptables -I FORWARD 1 -i qru-sr -o qru-br \
    -p udp --sport 4444 -m length --length 123:123 \
    -m statistic --mode nth --every 100000 --packet 0 -j DROP
  ip netns exec "$RTR_NS" iptables -I FORWARD 1 -i qru-sr -o qru-br \
    -p udp --sport 4444 -m length --length 115:115 \
    -m statistic --mode nth --every 100000 --packet 0 -j DROP
  check "one-shot PATH_CHALLENGE loss rule is active" \
    "ip netns exec $RTR_NS iptables -C FORWARD -i qru-sr -o qru-br -p udp --sport 4444 -m length --length 123:123 -m statistic --mode nth --every 100000 --packet 0 -j DROP"
  check "one-shot PATH_COMMIT loss rule is active" \
    "ip netns exec $RTR_NS iptables -C FORWARD -i qru-sr -o qru-br -p udp --sport 4444 -m length --length 115:115 -m statistic --mode nth --every 100000 --packet 0 -j DROP"

  ip netns exec "$CLI_NS" ping -n -i 0.2 -c 180 -W1 10.89.0.1 >"$WORK/ping.log" 2>&1 &
  PING_PID=$!
  ip netns exec "$CLI_NS" ip route replace default via 10.41.2.1 dev qru-b metric 50

  if wait_for 200 "grep -q 'UDP make-before-break committed candidate' $WORK/client.log"; then
    ok "candidate committed after losing both server control flights"
  else
    bad "candidate did not recover from deterministic control loss"
  fi
  CHALLENGE_DROPS=$(ip netns exec "$RTR_NS" iptables-save -c | awk \
    '$0 ~ /--sport 4444/ && $0 ~ /--length 123/ && $0 ~ /-j DROP/ { gsub(/^\[/, "", $1); split($1, a, ":"); print a[1] }')
  COMMIT_DROPS=$(ip netns exec "$RTR_NS" iptables-save -c | awk \
    '$0 ~ /--sport 4444/ && $0 ~ /--length 115/ && $0 ~ /-j DROP/ { gsub(/^\[/, "", $1); split($1, a, ":"); print a[1] }')
  check "exactly one PATH_CHALLENGE datagram was dropped" \
    "test '$CHALLENGE_DROPS' = 1"
  check "exactly one PATH_COMMIT datagram was dropped" \
    "test '$COMMIT_DROPS' = 1"
  check "lost challenge caused a fresh PATH_INIT and challenge" \
    "test \"\$(grep -c 'UDP PATH_CHALLENGE sent' $WORK/server.log)\" -eq 2"
  check "lost commit caused an exact server commit replay" \
    "test \"\$(grep -c 'UDP PATH_COMMIT' $WORK/server.log)\" -eq 2 && grep -q 'UDP PATH_COMMIT sent' $WORK/server.log && grep -q 'UDP PATH_COMMIT replayed' $WORK/server.log"
  check "client published the candidate exactly once" \
    "test \"\$(grep -c 'UDP make-before-break committed candidate' $WORK/client.log)\" -eq 1"
  check "carrier bypass moved to path B after the retries" \
    "ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -q '^10.41.3.2 via 10.41.2.1 dev qru-b'"
  check "client process survives control loss without reconnect" \
    "test -n '$CLIENT_PID' && ip netns pids $CLI_NS | grep -qx '$CLIENT_PID'"
  check "the same TUN survives control loss" \
    "test -n '$TUN_IFINDEX' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX'"
  check "control loss does not enter the top-level reconnect loop" \
    "! grep -Eq 'Connection error|Reconnecting in' $WORK/client.log"

  wait "$PING_PID" 2>/dev/null || true
  PING_RX=$(awk -F, '/packets transmitted/ { value=$2; gsub(/[^0-9]/, "", value); print value }' \
    "$WORK/ping.log" | tail -n1)
  check "continuous probe retained at least 165 of 180 packets during both retries" \
    "test -n '$PING_RX' && test '$PING_RX' -ge 165"
elif [ "$CASE" = rollback ]; then
  sleep 3
  ip netns exec "$RTR_NS" iptables -I FORWARD 1 -i qru-br -o qru-sr \
    -p udp --dport 4444 -j DROP
  check "candidate path B blackhole is active" \
    "ip netns exec $RTR_NS iptables -C FORWARD -i qru-br -o qru-sr -p udp --dport 4444 -j DROP"

  ip netns exec "$CLI_NS" ping -n -i 0.2 -c 150 -W1 10.89.0.1 >"$WORK/ping.log" 2>&1 &
  PING_PID=$!
  ip netns exec "$CLI_NS" ip route replace default via 10.41.2.1 dev qru-b metric 50

  if wait_for 100 "grep -q 'UDP path candidate .* expired' $WORK/client.log"; then
    ok "candidate validation failed within the bounded retry budget"
  else
    bad "candidate validation did not expire"
  fi
  check "Linux observer prepared blackholed path B" \
    "grep -q 'Linux roaming prepared candidate .* on qru-b' $WORK/client.log"
  check "client sent PATH_INIT only on the candidate" \
    "grep -q 'UDP PATH_INIT sent for candidate' $WORK/client.log"
  check "platform acknowledged exact candidate rollback" \
    "grep -q 'UDP candidate .* rollback completed' $WORK/client.log"
  check "blackholed candidate received no PATH_CHALLENGE" \
    "! grep -q 'UDP PATH_CHALLENGE sent' $WORK/server.log"
  check "server published no PATH_COMMIT" \
    "! grep -q 'UDP PATH_COMMIT' $WORK/server.log"
  check "client published no candidate commit" \
    "! grep -q 'UDP make-before-break committed candidate' $WORK/client.log"
  check "active carrier bypass remains on path A" \
    "ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -q '^10.41.3.2 via 10.41.1.1 dev qru-a'"
  check "rollback leaves no carrier bypass on path B" \
    "! ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -q 'dev qru-b'"
  check "tunnel remains usable after candidate rollback" \
    "ip netns exec $CLI_NS ping -c5 -W1 10.89.0.1"
  check "client process survives candidate rollback" \
    "test -n '$CLIENT_PID' && ip netns pids $CLI_NS | grep -qx '$CLIENT_PID'"
  check "the same TUN survives candidate rollback" \
    "test -n '$TUN_IFINDEX' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX'"
  check "rollback does not enter the top-level reconnect loop" \
    "! grep -Eq 'Connection error|Reconnecting in' $WORK/client.log"

  wait "$PING_PID" 2>/dev/null || true
  PING_RX=$(awk -F, '/packets transmitted/ { value=$2; gsub(/[^0-9]/, "", value); print value }' \
    "$WORK/ping.log" | tail -n1)
  check "continuous probe retained at least 140 of 150 packets during rollback" \
    "test -n '$PING_RX' && test '$PING_RX' -ge 140"
elif [ "$CASE" = supersede ]; then
  sleep 3
  ip netns exec "$RTR_NS" iptables -I FORWARD 1 -i qru-br -o qru-sr \
    -p udp --dport 4444 -j DROP
  check "candidate path B blackhole is active" \
    "ip netns exec $RTR_NS iptables -C FORWARD -i qru-br -o qru-sr -p udp --dport 4444 -j DROP"

  ip netns exec "$CLI_NS" ping -n -i 0.2 -c 180 -W1 10.89.0.1 >"$WORK/ping.log" 2>&1 &
  PING_PID=$!
  ip netns exec "$CLI_NS" ip route replace default via 10.41.2.1 dev qru-b metric 50
  if wait_for 100 "grep -q 'Linux roaming prepared candidate .* on qru-b' $WORK/client.log"; then
    ok "Linux observer prepared blackholed path B"
  else
    bad "Linux observer did not prepare path B"
  fi

  # Start observing C as soon as B crosses PREPARE; the UDP actor still binds and emits B's
  # PATH_INIT independently through SO_BINDTODEVICE, so this deterministically overlaps both.
  ip netns exec "$CLI_NS" ip route replace default via 10.41.4.1 dev qru-c metric 25
  if wait_for 25 "grep -q 'UDP PATH_INIT sent for candidate' $WORK/client.log"; then
    ok "client started validation on superseded path B"
  else
    bad "client did not start validation on path B"
  fi
  if wait_for 100 "grep -q 'Linux roaming prepared candidate .* on qru-c' $WORK/client.log"; then
    ok "Linux observer prepared replacement path C"
  else
    bad "Linux observer did not prepare path C"
  fi
  if wait_for 150 "grep -q 'UDP make-before-break committed candidate' $WORK/client.log"; then
    ok "replacement path C committed after superseding B"
  else
    bad "replacement path C did not commit"
  fi

  check "platform rolled back B before preparing C" \
    "grep -q 'Linux roaming rolled back superseded candidate' $WORK/client.log"
  check "UDP actor discarded the superseded live candidate" \
    "grep -q 'UDP candidate .* superseded before validation completed' $WORK/client.log"
  check "supersede completed before B exhausted its retry budget" \
    "! grep -q 'UDP path candidate .* expired' $WORK/client.log"
  check "server challenged only reachable path C" \
    "grep -q 'UDP PATH_CHALLENGE sent.*to 10.41.4.2:' $WORK/server.log && ! grep -q 'UDP PATH_CHALLENGE sent.*to 10.41.2.2:' $WORK/server.log"
  check "server committed only reachable path C" \
    "grep -q 'UDP PATH_COMMIT.*to 10.41.4.2:' $WORK/server.log && ! grep -q 'UDP PATH_COMMIT.*to 10.41.2.2:' $WORK/server.log"
  check "client published exactly one candidate commit" \
    "test \"\$(grep -c 'UDP make-before-break committed candidate' $WORK/client.log)\" -eq 1"
  check "carrier bypass moved directly from A to C" \
    "ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -q '^10.41.3.2 via 10.41.4.1 dev qru-c'"
  check "no stale carrier bypass remains on A or B" \
    "! ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -Eq 'dev qru-(a|b)'"

  ip netns exec "$CLI_NS" ip link set qru-a down
  ip netns exec "$CLI_NS" ip link set qru-b down
  sleep 2
  check "tunnel survives removal of superseded paths A and B" \
    "ip netns exec $CLI_NS ping -c5 -W1 10.89.0.1"
  check "client process survives supersede without reconnect" \
    "test -n '$CLIENT_PID' && ip netns pids $CLI_NS | grep -qx '$CLIENT_PID'"
  check "the same TUN survives supersede" \
    "test -n '$TUN_IFINDEX' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX'"
  check "supersede does not enter the top-level reconnect loop" \
    "! grep -Eq 'Connection error|Reconnecting in' $WORK/client.log"

  wait "$PING_PID" 2>/dev/null || true
  PING_RX=$(awk -F, '/packets transmitted/ { value=$2; gsub(/[^0-9]/, "", value); print value }' \
    "$WORK/ping.log" | tail -n1)
  check "continuous probe retained at least 170 of 180 packets during supersede" \
    "test -n '$PING_RX' && test '$PING_RX' -ge 170"
elif [ "$CASE" = commit-race ]; then
  sleep 3
  ip netns exec "$CLI_NS" ping -n -i 0.2 -c 240 -W1 10.89.0.1 >"$WORK/ping.log" 2>&1 &
  PING_PID=$!

  ip netns exec "$CLI_NS" ip route replace default via 10.41.2.1 dev qru-b metric 50
  if wait_for 150 "test -e $WORK/commit-race-waiting"; then
    ok "platform COMMIT for path B entered the deterministic delay"
  else
    bad "platform COMMIT for path B did not reach the deterministic delay"
  fi
  check "server authenticated path B before local platform COMMIT" \
    "grep -q 'UDP PATH_COMMIT.*to 10.41.2.2:' $WORK/server.log"
  check "client has not published B before platform ACK" \
    "! grep -q 'UDP make-before-break committed candidate' $WORK/client.log"

  # The route detector observes C while Linux COMMIT(B) owns the serialized platform executor.
  # It must not steal/cancel COMMIT(B); after B linearizes it may prepare and commit only C.
  ip netns exec "$CLI_NS" ip route replace default via 10.41.4.1 dev qru-c metric 25
  sleep 2
  check "replacement C cannot overtake the in-flight platform COMMIT" \
    "! grep -q 'Linux roaming prepared candidate .* on qru-c' $WORK/client.log"
  : >"$WORK/commit-race-release"

  if wait_for 100 "grep -q 'Linux roaming prepared candidate .* on qru-c' $WORK/client.log"; then
    ok "Linux observer prepared C after COMMIT(B) completed"
  else
    bad "Linux observer did not prepare C after COMMIT(B)"
  fi
  if wait_for 200 "test \"\$(grep -c 'UDP make-before-break committed candidate' $WORK/client.log)\" -ge 2"; then
    ok "client committed B and then C"
  else
    bad "client did not complete both ordered commits"
  fi

  B_ID=$(sed -n 's/.*Linux roaming prepared candidate \([0-9][0-9]*\) on qru-b.*/\1/p' \
    "$WORK/client.log" | head -n1)
  C_ID=$(sed -n 's/.*Linux roaming prepared candidate \([0-9][0-9]*\) on qru-c.*/\1/p' \
    "$WORK/client.log" | head -n1)
  check "candidate ids for B and C are distinct" \
    "test -n '$B_ID' && test -n '$C_ID' && test '$B_ID' != '$C_ID'"
  check "client published both exact candidates once" \
    "test \"\$(grep -c \"UDP make-before-break committed candidate $B_ID\" $WORK/client.log)\" -eq 1 && test \"\$(grep -c \"UDP make-before-break committed candidate $C_ID\" $WORK/client.log)\" -eq 1"
  B_COMMIT_LINE=$(grep -n "UDP make-before-break committed candidate $B_ID" "$WORK/client.log" \
    | head -n1 | cut -d: -f1)
  C_PREPARE_LINE=$(grep -n "Linux roaming prepared candidate $C_ID on qru-c" "$WORK/client.log" \
    | head -n1 | cut -d: -f1)
  check "B commit is published before C prepare" \
    "test -n '$B_COMMIT_LINE' && test -n '$C_PREPARE_LINE' && test '$B_COMMIT_LINE' -lt '$C_PREPARE_LINE'"
  check "server committed exactly B then C" \
    "test \"\$(grep -c 'UDP PATH_COMMIT' $WORK/server.log)\" -eq 2 && grep -q 'UDP PATH_COMMIT.*to 10.41.2.2:' $WORK/server.log && grep -q 'UDP PATH_COMMIT.*to 10.41.4.2:' $WORK/server.log"
  check "no candidate rollback occurred during commit linearization" \
    "! grep -Eq 'rollback completed|rolled back superseded candidate|superseded before platform commit' $WORK/client.log"
  check "carrier bypass ends on path C" \
    "ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -q '^10.41.3.2 via 10.41.4.1 dev qru-c'"
  check "no stale carrier bypass remains on A or B" \
    "! ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -Eq 'dev qru-(a|b)'"

  ip netns exec "$CLI_NS" ip link set qru-a down
  ip netns exec "$CLI_NS" ip link set qru-b down
  sleep 2
  check "tunnel survives removal of both older paths" \
    "ip netns exec $CLI_NS ping -c5 -W1 10.89.0.1"
  check "client process survives ordered commits without reconnect" \
    "test -n '$CLIENT_PID' && ip netns pids $CLI_NS | grep -qx '$CLIENT_PID'"
  check "the same TUN survives the commit race" \
    "test -n '$TUN_IFINDEX' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX'"
  check "commit race does not enter the top-level reconnect loop" \
    "! grep -Eq 'Connection error|Reconnecting in' $WORK/client.log"

  wait "$PING_PID" 2>/dev/null || true
  PING_RX=$(awk -F, '/packets transmitted/ { value=$2; gsub(/[^0-9]/, "", value); print value }' \
    "$WORK/ping.log" | tail -n1)
  check "continuous probe retained at least 220 of 240 packets during the commit race" \
    "test -n '$PING_RX' && test '$PING_RX' -ge 220"
else
sleep 3
ip netns exec "$CLI_NS" ping -n -i 0.2 -c 150 -W1 10.89.0.1 >"$WORK/ping.log" 2>&1 &
PING_PID=$!
ip netns exec "$CLI_NS" ip route replace default via 10.41.2.1 dev qru-b metric 50

if wait_for 150 "grep -q 'UDP make-before-break committed candidate' $WORK/client.log"; then
  ok "route change committed an authenticated UDP candidate"
else
  bad "route change did not commit an authenticated UDP candidate"
fi
check "Linux observer prepared path B" \
  "grep -q 'Linux roaming prepared candidate .* on qru-b' $WORK/client.log"
check "client sent PATH_INIT on candidate path" \
  "grep -q 'UDP PATH_INIT sent for candidate' $WORK/client.log"
check "server sent PATH_CHALLENGE" \
  "grep -q 'UDP PATH_CHALLENGE sent' $WORK/server.log"
check "server committed PATH_RESPONSE" \
  "grep -q 'UDP PATH_COMMIT' $WORK/server.log"
check "carrier bypass moved to path B" \
  "ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -q '^10.41.3.2 via 10.41.2.1 dev qru-b'"
check "no stale carrier bypass remains on path A" \
  "! ip netns exec $CLI_NS ip route show 10.41.3.2 | grep -q 'dev qru-a'"

ip netns exec "$CLI_NS" ip link set qru-a down
sleep 2
check "tunnel survives removal of old path A" \
  "ip netns exec $CLI_NS ping -c5 -W1 10.89.0.1"
check "client process survived without reconnect" \
  "test -n '$CLIENT_PID' && ip netns pids $CLI_NS | grep -qx '$CLIENT_PID'"
check "the same tunnel device instance survived handover" \
  "test -n '$TUN_IFINDEX' && test \"\$(ip netns exec $CLI_NS cat /sys/class/net/qru0/ifindex)\" = '$TUN_IFINDEX'"
check "handover did not enter the top-level reconnect loop" \
  "! grep -Eq 'Connection error|Reconnecting in' $WORK/client.log"

wait "$PING_PID" 2>/dev/null || true
PING_RX=$(awk -F, '/packets transmitted/ { value=$2; gsub(/[^0-9]/, "", value); print value }' \
  "$WORK/ping.log" | tail -n1)
check "continuous probe retained at least 140 of 150 packets" \
  "test -n '$PING_RX' && test '$PING_RX' -ge 140"
fi

echo
echo "=== RESULT ($WIRE_MODE/$CASE/$DEVICE_TYPE): $PASS passed, $FAIL failed ==="
if [ "$FAIL" -ne 0 ]; then
  echo "--- client.log (tail) ---"
  tail -n 160 "$WORK/client.log"
  echo "--- server.log (tail) ---"
  tail -n 160 "$WORK/server.log"
  echo "--- route state ---"
  ip netns exec "$CLI_NS" ip route show 2>/dev/null || true
  exit 1
fi
