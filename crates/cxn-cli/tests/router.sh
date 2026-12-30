#!/usr/bin/env bash
# `cxn new --open-port` behind a real router: miniupnpd, which many home routers
# run, with NAT and a firewall, in a network made up on this machine.
#
#   bob 192.168.77.2 -- 192.168.77.1 router 93.184.216.1 -- 93.184.216.2 alice
#
# Linux only, as root: needs ip, nft and miniupnpd. Usage: router.sh path/to/cxn
set -euo pipefail

cxn=$(realpath "$1")
tmp=$(mktemp -d)
router_pid=

in_net() { ip netns exec "cxn-$1" "${@:2}"; }
as() { in_net "$1" env CXN_DIR="$tmp/$1" CXN_NAME="$1" "$cxn" "${@:2}"; }

stop_router() {
  [ -z "$router_pid" ] || { kill "$router_pid" && wait "$router_pid"; } 2>/dev/null || true
  router_pid=
}
clean_up() {
  as bob stop 2>/dev/null || true
  as alice stop 2>/dev/null || true
  stop_router
  for n in bob router alice; do ip netns del "cxn-$n" 2>/dev/null || true; done
  rm -rf "$tmp"
}
trap clean_up EXIT
fail() {
  echo "FAILED: $*" >&2
  in_net router nft list ruleset >&2 || true
  cat "$tmp"/*.log >&2 || true
  exit 1
}

for n in bob router alice; do
  ip netns add "cxn-$n"
  in_net "$n" ip link set lo up
done
ip link add lan netns cxn-router type veth peer name eth0 netns cxn-bob
ip link add wan netns cxn-router type veth peer name eth0 netns cxn-alice
in_net router ip addr add 192.168.77.1/24 dev lan
in_net router ip addr add 93.184.216.1/24 dev wan
in_net bob ip addr add 192.168.77.2/24 dev eth0
in_net alice ip addr add 93.184.216.2/24 dev eth0
in_net router ip link set lan up
in_net router ip link set wan up
in_net bob ip link set eth0 up
in_net alice ip link set eth0 up
in_net bob ip route add default via 192.168.77.1
in_net router sysctl -qw net.ipv4.ip_forward=1

# What a home router does: out is fine, in is not, unless miniupnpd says so.
rules() {
  in_net router nft -f - <<'NFT'
flush ruleset
table inet filter {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "lan" accept
    jump miniupnpd
  }
  chain miniupnpd { }
  chain prerouting { type nat hook prerouting priority -100; jump prerouting_miniupnpd; }
  chain prerouting_miniupnpd { }
  chain postrouting { type nat hook postrouting priority 100; oifname "wan" masquerade; }
  chain postrouting_miniupnpd { }
}
NFT
}

# $1: does it speak NAT-PMP and PCP, or only UPnP?
start_router() {
  rules
  cat > "$tmp/upnpd.conf" <<CONF
ext_ifname=wan
listening_ip=lan
http_port=0
enable_natpmp=$1
enable_pcp_pmp=$1
enable_upnp=yes
secure_mode=yes
lease_file=$tmp/leases
uuid=00000000-0000-0000-0000-000000000001
allow 1024-65535 192.168.77.0/24 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
CONF
  # Not with in_net: that's a shell of its own, and killing it isn't enough.
  rm -f "$tmp/upnpd.pid"
  ip netns exec cxn-router miniupnpd -d -f "$tmp/upnpd.conf" -P "$tmp/upnpd.pid" \
    > "$tmp/upnpd.log" 2>&1 &
  router_pid=$!
  sleep 1
  kill -0 "$router_pid" || fail "miniupnpd didn't start"
}

opened() { in_net router nft list ruleset | grep -c "dnat" || true; }

try() {
  echo "== NAT-PMP and PCP: $1"
  start_router "$1"
  # Without asking, nobody gets in.
  as bob start --listen 0.0.0.0:4790 > "$tmp/start.log" 2>&1 || fail "bob's node"
  [ "$(opened)" = 0 ] || fail "opened without being asked"
  ! in_net alice timeout 2 bash -c '</dev/tcp/93.184.216.1/4790' 2>/dev/null || fail "open already"

  invite=$(as bob new lounge --open-port 2> "$tmp/new.log") || fail "new"
  grep -q "open to the internet at 93.184.216.1:4790" "$tmp/new.log" || fail "no open port"
  [ "$(opened)" = 2 ] || fail "should be one port for TCP and one for UDP"

  as alice start --listen 0.0.0.0:4790 > /dev/null 2>&1 || fail "alice's node"
  as alice join "$invite" > "$tmp/join.log" 2>&1 || fail "alice can't join"
  as bob ls | grep -q alice.lounge || fail "bob doesn't see alice"

  as bob stop
  [ "$(opened)" = 0 ] || fail "left open"
  ! in_net alice timeout 2 bash -c '</dev/tcp/93.184.216.1/4790' 2>/dev/null || fail "still open"
  as alice stop
  stop_router
  echo ok
}

try no
try yes
