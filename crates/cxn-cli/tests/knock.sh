#!/usr/bin/env bash
# Two members behind routers that let nothing in, with a host on the internet:
# do they get a direct link? In a network made up on this machine.
#
#   bob -- router --+-- internet --+-- router -- carol
#                   +--- alice ----+
#
# Linux only, as root: needs ip and nft. Usage: knock.sh path/to/cxn
set -euo pipefail

cxn=$(realpath "$1")
tmp=$(mktemp -d)
nets="inet alice bobsrouter carolsrouter bob carol"

in_net() { ip netns exec "cxn-$1" "${@:2}"; }
as() { in_net "$1" env CXN_DIR="$tmp/$1" CXN_NAME="$1" "$cxn" "${@:2}"; }

clean_up() {
  for n in alice bob carol; do as "$n" stop 2>/dev/null || true; done
  for n in $nets; do ip netns del "cxn-$n" 2>/dev/null || true; done
}
stun=
trap 'kill $stun 2>/dev/null || true; clean_up; rm -rf "$tmp"' EXIT
fail() {
  echo "FAILED: $*" >&2
  for n in alice bob carol; do as "$n" ls >&2 || true; done
  for n in inet bobsrouter carolsrouter; do in_net "$n" nft list ruleset >&2 || true; done
  exit 1
}

# wire NET ADDRESS NET ADDRESS: a cable, and the default route of the first
# goes through it.
wire() {
  local a="to-$3" b="to-$1"
  ip link add "${a:0:15}" netns "cxn-$1" type veth peer name "${b:0:15}" netns "cxn-$3"
  in_net "$1" ip addr add "$2" dev "${a:0:15}" ${nodad:-}
  in_net "$3" ip addr add "$4" dev "${b:0:15}" ${nodad:-}
  in_net "$1" ip link set "${a:0:15}" up
  in_net "$3" ip link set "${b:0:15}" up
  in_net "$1" ip route add default via "${4%/*}"
}

start() {
  for n in $nets; do
    ip netns add "cxn-$n"
    in_net "$n" ip link set lo up
  done
  for n in inet bobsrouter carolsrouter; do
    in_net "$n" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  done
}

# Out is fine, in is not. $2: anything else the router does.
router() {
  in_net "$1" nft -f - <<NFT
table inet home {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "to-${1%srouter}" accept
  }
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iifname "to-${1%srouter}" accept
    meta l4proto ipv6-icmp accept
  }
  chain postrouting { type nat hook postrouting priority 100; ${2:-} }
}
NFT
}

# UDP packets on their way from carol to bob.
count() {
  in_net inet nft -f - <<'NFT'
table inet count {
  chain forward {
    type filter hook forward priority 0;
    iifname "to-carolsrouter" oifname "to-bobsrouter" meta l4proto udp counter
  }
}
NFT
}

# What a mobile provider lets through between the two: UDP.
no_tcp() {
  in_net inet nft -f - <<'NFT'
table inet strict {
  chain forward {
    type filter hook forward priority 0;
    iifname "to-carolsrouter" oifname "to-bobsrouter" meta l4proto tcp drop
    iifname "to-bobsrouter" oifname "to-carolsrouter" meta l4proto tcp drop
  }
}
NFT
}

# Tells people where it sees them, at alice's.
stun() {
  ip netns exec cxn-alice python3 - <<'PY' &
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 3478))
while True:
    q, (ip, port) = s.recvfrom(100)
    magic = q[4:8]
    at = bytes(a ^ b for a, b in zip(socket.inet_aton(ip), magic))
    seen = struct.pack("!HHBBH", 0x20, 8, 0, 1, port ^ 0x2112) + at
    s.sendto(struct.pack("!HH", 0x101, len(seen)) + q[4:20] + seen, (ip, port))
PY
  stun=$!
}

# $1: alice's address. $2: a STUN server for bob and carol
meet() {
  count
  if [ -n "${2:-}" ]; then
    for n in bob carol; do as "$n" start --stun "$2" > /dev/null 2>&1 || fail "$n's node"; done
  fi
  as alice start --listen "[::]:4790" --advertise "$1:4790" > /dev/null 2>&1 || fail "alice's node"
  as alice new lounge > "$tmp/invite" 2> /dev/null || fail "new"
  as bob join "$(cat "$tmp/invite")" --direct > /dev/null 2>&1 || fail "bob can't join"
  as carol join "$(as alice invite 2> /dev/null)" --direct > /dev/null 2>&1 || fail "carol can't join"
  # Something to talk about: that's when they ask for a direct link.
  # Not with in_net and as: those are shells of their own, and killing them
  # isn't enough.
  ip netns exec cxn-carol python3 -m http.server --bind 127.0.0.1 8000 > /dev/null 2>&1 &
  local web=$!
  as carol expose 8000 > /dev/null 2>&1 || fail "expose"
  ip netns exec cxn-bob env CXN_DIR="$tmp/bob" "$cxn" map carol.lounge:8000 --local 9000 \
    > "$tmp/map" 2>&1 &
  local map=$!
  for _ in $(seq 100); do
    grep -q "^127.0.0.1:9000 " "$tmp/map" && break
    sleep 0.1
  done
  local ok=
  for _ in $(seq 30); do
    in_net bob curl -s -m 5 -o /dev/null http://127.0.0.1:9000/ || true
    if as bob ls | grep -q "direct link" && as carol ls | grep -q "direct link"; then
      ok=1
      break
    fi
    sleep 1
  done
  [ -n "$ok" ] || fail "no direct link"
  local got
  got=$(in_net bob curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:9000/) || true
  [ "$got" = 200 ] || fail "carol's page: $got"
  # Both ping over UDP. Carol's only get to bob if she pings on her own accord:
  # her router doesn't let his in before.
  sleep 3
  in_net inet nft list chain inet count forward | grep -q "udp counter packets [1-9]" \
    || fail "no UDP"
  kill "$web" "$map" 2>/dev/null || true
  echo "ok"
}

echo "== IPv6, behind firewalls"
start
nodad=nodad
wire alice 2a00:1:0:a::2/64 inet 2a00:1:0:a::1/64
wire bobsrouter 2a00:1:0:1::2/64 inet 2a00:1:0:1::1/64
wire carolsrouter 2a00:1:0:2::2/64 inet 2a00:1:0:2::1/64
wire bob 2a00:1:0:b::2/64 bobsrouter 2a00:1:0:b::1/64
wire carol 2a00:1:0:c::2/64 carolsrouter 2a00:1:0:c::1/64
in_net inet ip route add 2a00:1:0:b::/64 via 2a00:1:0:1::2
in_net inet ip route add 2a00:1:0:c::/64 via 2a00:1:0:2::2
router bobsrouter
router carolsrouter
meet "[2a00:1:0:a::2]"
clean_up

echo "== IPv4, behind routers with the same network at home"
start
nodad=
wire alice 93.184.216.2/24 inet 93.184.216.1/24
wire bobsrouter 93.184.217.2/24 inet 93.184.217.1/24
wire carolsrouter 93.184.218.2/24 inet 93.184.218.1/24
wire bob 192.168.1.2/24 bobsrouter 192.168.1.1/24
wire carol 192.168.1.2/24 carolsrouter 192.168.1.1/24
router bobsrouter 'oifname "to-inet" masquerade;'
router carolsrouter 'oifname "to-inet" masquerade;'
meet 93.184.216.2
clean_up

echo "== IPv4, only UDP, behind routers that change the port"
start
wire alice 93.184.216.2/24 inet 93.184.216.1/24
wire bobsrouter 93.184.217.2/24 inet 93.184.217.1/24
wire carolsrouter 93.184.218.2/24 inet 93.184.218.1/24
wire bob 192.168.1.2/24 bobsrouter 192.168.1.1/24
wire carol 192.168.1.2/24 carolsrouter 192.168.1.1/24
for r in bobsrouter carolsrouter; do
  router $r 'oifname "to-inet" meta l4proto udp masquerade to :41000;
    oifname "to-inet" masquerade;'
done
no_tcp
stun
meet 93.184.216.2 93.184.216.2
kill "$stun" 2>/dev/null || true
