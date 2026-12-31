#!/usr/bin/env bash
# NAT traversal lab (Linux, root): builds this topology with network
# namespaces and checks that two nodes behind different NATs find a direct
# path (UDP hole punching), or fall back to the relay when the NATs are
# symmetric (SYMMETRIC=1).
#
#   [h1 10.1.0.2]──[nat1 MASQ 198.51.100.2]──┐
#                                             [inet 198.51.100.1  esdn control]
#   [h2 10.2.0.2]──[nat2 MASQ 198.51.100.6]──┘
#
#   h1: esdn up --tun          (kernel TCP/IP, real `ping` / `curl`)
#   h2: esdn up (userspace)    (netsim-core TCP stack, --serve 80)
#
# usage: sudo scripts/nat-lab.sh [path/to/esdn]      SYMMETRIC=1 for relay test
set -euo pipefail

ESDN=$(readlink -f "${1:-target/debug/esdn}")
WORK=$(mktemp -d)
SYMMETRIC=${SYMMETRIC:-0}
NS="inet nat1 nat2 h1 h2"

cleanup() {
  set +e
  for p in $(jobs -p); do kill "$p" 2>/dev/null; done
  for n in $NS; do ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null; done
  sleep 0.3
  for n in $NS; do ip netns del "$n" 2>/dev/null; done
  rm -rf "$WORK"
}
trap cleanup EXIT

x() { local n=$1; shift; ip netns exec "$n" "$@"; }

for n in $NS; do ip netns add "$n"; x "$n" ip link set lo up; done

link() { # ns1 if1 addr1 ns2 if2 addr2
  ip link add "$2" netns "$1" type veth peer name "$5" netns "$4"
  x "$1" ip addr add "$3" dev "$2"; x "$1" ip link set "$2" up
  x "$4" ip addr add "$6" dev "$5"; x "$4" ip link set "$5" up
}
link inet i1 198.51.100.1/30 nat1 wan 198.51.100.2/30
link inet i2 198.51.100.5/30 nat2 wan 198.51.100.6/30
link nat1 lan 10.1.0.1/24 h1 eth0 10.1.0.2/24
link nat2 lan 10.2.0.1/24 h2 eth0 10.2.0.2/24
x inet sysctl -qw net.ipv4.ip_forward=1
for i in 1 2; do
  x nat$i sysctl -qw net.ipv4.ip_forward=1
  x nat$i ip route add default via 198.51.100.$((i * 4 - 3))
  x h$i ip route add default via 10.$i.0.1
  if [ "$SYMMETRIC" = 1 ]; then
    x nat$i iptables -t nat -A POSTROUTING -o wan -j MASQUERADE --random-fully
  else
    x nat$i iptables -t nat -A POSTROUTING -o wan -j MASQUERADE
  fi
  # like a home router: nothing unsolicited gets in, neither to the LAN nor
  # to the router itself (accepting it would confirm a conntrack entry that
  # collides with the later outbound mapping and forces a port remap)
  for chain in FORWARD INPUT; do
    x nat$i iptables -A $chain -i wan -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    x nat$i iptables -A $chain -i wan -j DROP
  done
done

cd "$WORK"
x inet "$ESDN" control --listen 198.51.100.1:7443 --state ctl.json >ctl.log 2>&1 &
sleep 0.5
x inet "$ESDN" admin --state ctl.json authkey --reusable --control 198.51.100.1:7443 >ak.txt
JOIN=$(grep "esdn up" ak.txt | sed 's/^ *esdn up//')

x h2 python3 -m http.server 8000 --bind 127.0.0.1 >/dev/null 2>&1 &
x h1 "$ESDN" up $JOIN ${VERBOSE:+-v} --hostname h1 --state h1.json --tun esdn0 >h1.log 2>&1 &
x h2 "$ESDN" up $JOIN ${VERBOSE:+-v} --hostname h2 --state h2.json --serve 80=8000 >h2.log 2>&1 &
sleep 2

H2IP=$(x h1 "$ESDN" status --state h1.json --json | python3 -c 'import json,sys; print([p["ip"] for p in json.load(sys.stdin)["peers"] if p["name"]=="h2"][0])')
H2IP6=$(x h1 "$ESDN" status --state h1.json --json | python3 -c 'import json,sys; print([p["ip6"] for p in json.load(sys.stdin)["peers"] if p["name"]=="h2"][0])')
echo "== h1 status"; x h1 "$ESDN" status --state h1.json
echo "== kernel ping h1 → h2 ($H2IP) over the overlay"
x h1 ping -c 3 -i 0.3 "$H2IP"
x h1 ping -6 -c 3 -i 0.3 "$H2IP6"
echo "== esdn ping (path discovery)"
x h1 "$ESDN" ping --state h1.json h2 -c 6
echo "== HTTP from h1 (kernel TCP) to h2 (netsim-core TCP) by MagicDNS-equivalent address"
x h1 curl -s -o /dev/null -w "HTTP %{http_code}, %{size_download} bytes\n" "http://$H2IP/"
x h1 curl -fgs --max-time 10 -o /dev/null -w "IPv6 HTTP %{http_code}, %{size_download} bytes\n" "http://[$H2IP6]/"
echo "== h2 → h1 via SOCKS5 (h1 is a TUN node: its kernel answers)"
x h1 python3 -m http.server 8080 --bind 0.0.0.0 >/dev/null 2>&1 &
sleep 0.5
x h2 curl -s -o /dev/null -w "HTTP %{http_code}\n" --socks5-hostname 127.0.0.1:1055 http://h1.esdn:8080/
echo "== h1 status"; x h1 "$ESDN" status --state h1.json
echo "== NAT mappings seen by the server"
x inet "$ESDN" admin --state ctl.json nodes --json | python3 -c 'import json,sys; [print(n["name"], n["endpoints"]) for n in json.load(sys.stdin)]'

PATH_NOW=$(x h1 "$ESDN" ping --state h1.json h2 -c 1 | head -1)
echo "$PATH_NOW"
if [ "$SYMMETRIC" = 1 ]; then
  case "$PATH_NOW" in *relay*) echo "OK: symmetric NAT → relay";; *) echo "unexpected path"; exit 1;; esac
else
  case "$PATH_NOW" in *"direct 198.51.100.6"*) echo "OK: hole punched through both NATs";; *) echo "no direct path"; tail -n 40 h1.log h2.log; for i in 1 2; do echo "== nat$i"; x nat$i iptables -L FORWARD -v -n; x nat$i iptables -t nat -L POSTROUTING -v -n; x nat$i cat /proc/net/nf_conntrack 2>/dev/null | grep udp; x nat$i conntrack -L -p udp 2>/dev/null; done; exit 1;; esac
fi
