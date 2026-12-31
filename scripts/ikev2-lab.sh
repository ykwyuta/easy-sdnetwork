#!/usr/bin/env bash
# IKEv2 (strongSwan) gateway into the esdn overlay, checked in network
# namespaces with a strongSwan client standing in for an iPhone:
#
#   phone ──IKEv2/ESP──┐                   ┌── srv (esdn TUN node, web server)
#   198.51.100.10      inet (router, esdn control)
#                      └── gw (esdn TUN node + strongSwan, pool 10.99.0.0/24)
#
# Uses the files in examples/ikev2 as they are (pki.sh, swanctl.conf,
# firewall.sh). The client uses the same suites the iPhone profile asks for.
# This kernel may lack IPsec (ESP), so both strongSwan daemons use
# strongSwan's userspace IPsec (kernel-libipsec) on a TUN device.
#
# usage: sudo scripts/ikev2-lab.sh [path/to/esdn]
# needs: iproute2, iptables, curl, python3, strongSwan (charon, swanctl, pki)
set -euo pipefail

ESDN=$(readlink -f "${1:-target/debug/esdn}")
EX=$(readlink -f "$(dirname "$0")/../examples/ikev2")
WORK=$(mktemp -d)
NS="inet gw srv phone"
CHARON=${CHARON:-/usr/lib/ipsec/charon}
[ -x "$CHARON" ] || CHARON=/usr/libexec/ipsec/charon

# Ubuntu's AppArmor profiles keep charon and swanctl inside /etc; the lab's
# configs live in $WORK, so lift those profiles for the run
AA_PROFILES=()
for f in /etc/apparmor.d/usr.lib.ipsec.charon /etc/apparmor.d/usr.sbin.swanctl; do
  if [ -f "$f" ] && command -v apparmor_parser >/dev/null && [ -d /sys/kernel/security/apparmor ]; then
    apparmor_parser -R "$f" 2>/dev/null && AA_PROFILES+=("$f")
  fi
done

cleanup() {
  set +e
  for f in "${AA_PROFILES[@]}"; do apparmor_parser -r "$f"; done
  for p in $(jobs -p); do kill "$p" 2>/dev/null; done
  for n in $NS; do ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null; done
  sleep 0.3
  for n in $NS; do ip netns del "$n" 2>/dev/null; done
  rm -rf "$WORK"
}
trap cleanup EXIT

x() { local n=$1; shift; ip netns exec "$n" "$@"; }
fail() { echo "FAIL: $*"; for f in "$WORK"/*.log "$WORK"/*/charon.log; do echo "== $f"; tail -n 30 "$f"; done; exit 1; }

for n in $NS; do ip netns add "$n"; x "$n" ip link set lo up; done
link() { # ns1 if1 addr1 ns2 if2 addr2
  ip link add "$2" netns "$1" type veth peer name "$5" netns "$4"
  x "$1" ip addr add "$3" dev "$2"; x "$1" ip link set "$2" up
  x "$4" ip addr add "$6" dev "$5"; x "$4" ip link set "$5" up
}
link inet i1 198.51.100.1/30 gw wan 198.51.100.2/30
link inet i2 198.51.100.5/30 srv wan 198.51.100.6/30
link inet i3 198.51.100.9/30 phone wan 198.51.100.10/30
x inet sysctl -qw net.ipv4.ip_forward=1
x gw ip route add default via 198.51.100.1
x srv ip route add default via 198.51.100.5
x phone ip route add default via 198.51.100.9

cd "$WORK"

echo "== esdn: control, gateway (advertises the phone pool) and a server"
# phones (10.99.0.0/24 behind gw) may reach tag:web on TCP 8000 only
cat >policy.json <<'JSON'
{ "acls": [ { "action": "accept", "src": ["10.99.0.0/24"], "proto": "tcp", "dst": ["tag:web:8000"] } ] }
JSON
x inet "$ESDN" control --listen 198.51.100.1:7443 --state ctl.json --policy policy.json >ctl.log 2>&1 &
sleep 0.5
key() { x inet "$ESDN" admin --state ctl.json authkey --control 198.51.100.1:7443 "$@" | grep "esdn up" | sed 's/^ *esdn up//'; }
JOIN=$(key)
JOIN_WEB=$(key --tag tag:web)
# shellcheck disable=SC2086
x gw "$ESDN" up $JOIN --hostname gw --state gw.json --tun esdn0 --advertise-routes 10.99.0.0/24 >gw.log 2>&1 &
# shellcheck disable=SC2086
x srv "$ESDN" up $JOIN_WEB --hostname srv --state srv.json --tun esdn0 >srv.log 2>&1 &
x srv python3 -m http.server 8000 >/dev/null 2>&1 &
x srv python3 -m http.server 8001 >/dev/null 2>&1 & # not allowed by the ACL
sleep 2
x inet "$ESDN" admin --state ctl.json approve gw 10.99.0.0/24
st() { x "$1" "$ESDN" status --state "$1.json" --json; }
GW_IP=$(st gw | python3 -c 'import json,sys; print(json.load(sys.stdin)["ip"])')
SRV_IP=$(st srv | python3 -c 'import json,sys; print(json.load(sys.stdin)["ip"])')
echo "gw $GW_IP, srv $SRV_IP"

echo "== certificates (examples/ikev2/pki.sh)"
export DIR="$WORK/pki" P12_PASSWORD=lab
"$EX/pki.sh" ca
"$EX/pki.sh" server vpn.lab.example
"$EX/pki.sh" client iphone1
"$EX/pki.sh" client iphone2
"$EX/pki.sh" revoke iphone2
"$EX/make-mobileconfig.sh" vpn.lab.example "$DIR/clients/iphone1.p12" "$DIR/ca/esdn-vpn-ca.crt" "$GW_IP" >iphone1.mobileconfig
python3 -c 'import plistlib,sys; plistlib.load(open(sys.argv[1],"rb"))' iphone1.mobileconfig
echo "iphone1.mobileconfig is a valid property list"

# one strongSwan per namespace: own config, own vici socket, own /run
strongswan() { # name
  local d="$WORK/$1"
  mkdir -p "$d"/swanctl/{conf.d,x509,x509ca,x509crl,private}
  echo "include conf.d/*.conf" >"$d/swanctl/swanctl.conf"
  cat >"$d/strongswan.conf" <<CONF
charon {
  load = random nonce openssl pem pkcs1 pkcs8 x509 revocation constraints pubkey kernel-libipsec kernel-netlink socket-default vici updown
  plugins {
    vici { socket = unix://$d/charon.vici }
    kernel-libipsec { allow_peer_ts = yes }
  }
  filelog { log { path = $d/charon.log
    flush_line = yes
    default = 1
    ike = 2
    cfg = 2 } }
}
swanctl { load = pem pkcs1 pkcs8 x509 openssl }
CONF
}
start_charon() { # ns name
  x "$1" env STRONGSWAN_CONF="$WORK/$2/strongswan.conf" unshare -m sh -c \
    "mount -t tmpfs none /run && exec $CHARON" >"$WORK/$2-daemon.log" 2>&1 &
  for _ in $(seq 50); do [ -S "$WORK/$2/charon.vici" ] && return; sleep 0.1; done
  fail "charon in $1 did not start"
}
sw() { # name command args...
  local n=$1 cmd=$2; shift 2
  env STRONGSWAN_CONF="$WORK/$n/strongswan.conf" SWANCTL_DIR="$WORK/$n/swanctl" \
    swanctl "$cmd" --uri "unix://$WORK/$n/charon.vici" "$@"
}

echo "== gateway: examples/ikev2/swanctl.conf + firewall.sh"
strongswan gw
cp "$DIR/ca/esdn-vpn-ca.crt" gw/swanctl/x509ca/
cp "$DIR/server/gateway.crt" gw/swanctl/x509/
cp "$DIR/server/gateway.key" gw/swanctl/private/
cp "$DIR/crl/esdn-vpn.crl" gw/swanctl/x509crl/
sed -e "s/vpn\.example\.com/vpn.lab.example/" -e "s/dns = 100\.64\.0\.1/dns = $GW_IP/" \
  "$EX/swanctl.conf" >gw/swanctl/conf.d/esdn-iphone.conf
start_charon gw gw
sw gw --load-all --noprompt >gw-load.log 2>&1 || fail "gateway config did not load"
# libipsec decrypts onto the ipsec0 TUN device instead of tagging packets
x gw env POOL=10.99.0.0/24 OVERLAY_IP="$GW_IP" IPSEC_IN="-i ipsec0" IPSEC_OUT="-o ipsec0" "$EX/firewall.sh"
x gw python3 -m http.server 9000 >/dev/null 2>&1 & # must stay unreachable for phones

echo "== phone: strongSwan client with the iPhone profile's suites"
strongswan phone
cp "$DIR/ca/esdn-vpn-ca.crt" phone/swanctl/x509ca/
for c in iphone1 iphone2; do
  cp "$DIR/clients/$c.crt" phone/swanctl/x509/
  cp "$DIR/clients/$c.key" phone/swanctl/private/
done
phone_conn() { # name cert proposals esp_proposals
  cat <<CONF
  $1 {
    version = 2
    remote_addrs = 198.51.100.2
    vips = 0.0.0.0
    proposals = $3
    local { auth = pubkey
      certs = $2.crt
      id = $2 }
    remote { auth = pubkey
      id = vpn.lab.example }
    children { esdn { remote_ts = 100.64.0.0/10
      esp_proposals = $4 } }
  }
CONF
}
{
  echo "connections {"
  phone_conn good iphone1 aes256gcm16-prfsha384-ecp384 aes256gcm16-ecp384
  phone_conn revoked iphone2 aes256gcm16-prfsha384-ecp384 aes256gcm16-ecp384
  phone_conn weak iphone1 aes128-sha256-modp2048 aes128-sha256-modp2048
  echo "}"
} >phone/swanctl/conf.d/phone.conf
start_charon phone phone
sw phone --load-all --noprompt >phone-load.log 2>&1 || fail "phone config did not load"

echo "== a revoked certificate is refused"
if sw phone --initiate --ike revoked --child esdn --timeout 10 >phone-revoked.log 2>&1; then
  fail "revoked certificate was accepted"
fi
grep -q "certificate was revoked" gw/charon.log || fail "no revocation in the gateway log"
echo "refused (gateway: certificate was revoked)"

echo "== a weaker suite is refused"
if sw phone --initiate --ike weak --child esdn --timeout 10 >phone-weak.log 2>&1; then
  fail "weak proposal was accepted"
fi
grep -q "NO_PROPOSAL_CHOSEN" phone/charon.log || fail "no NO_PROPOSAL_CHOSEN"
echo "refused (NO_PROPOSAL_CHOSEN)"

echo "== connect with the good certificate"
sw phone --initiate --ike good --child esdn --timeout 15 >phone-good.log 2>&1 || fail "could not connect"
sw phone --list-sas | tee sas.txt
grep -q "AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384" sas.txt || fail "unexpected IKE suite"
VIP=$(x phone ip -4 -o addr show | awk '/10\.99\.0\./ {print $4}' | cut -d/ -f1)
[ -n "$VIP" ] || fail "no virtual IP"
echo "phone got $VIP"

echo "== phone → srv over IKEv2 → gw → esdn overlay"
x phone curl -fs --max-time 10 -o /dev/null -w "HTTP %{http_code}\n" "http://$SRV_IP:8000/" || fail "no HTTP through the gateway"

echo "== the esdn ACL applies to phones (srv:8001 is not allowed)"
if x phone curl -fs --max-time 3 -o /dev/null "http://$SRV_IP:8001/"; then
  fail "ACL did not stop the phone"
fi
echo "srv:8001: blocked by the ACL"

echo "== MagicDNS from the phone (DNS server from the IKEv2 pool: $GW_IP)"
ANSWER=$(x phone python3 - "$GW_IP" srv.esdn <<'PY'
import socket, struct, sys
server, name = sys.argv[1], sys.argv[2]
q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
q += struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(q, (server, 53)); r = s.recv(512)
print(socket.inet_ntoa(r[-4:]) if struct.unpack(">H", r[6:8])[0] else "no answer")
PY
)
echo "srv.esdn → $ANSWER"
[ "$ANSWER" = "$SRV_IP" ] || fail "MagicDNS did not answer"

echo "== phones cannot reach the gateway's own services, and the overlay cannot open connections to them"
if x phone curl -fs --max-time 3 -o /dev/null "http://$GW_IP:9000/"; then
  fail "phone reached a service on the gateway"
fi
echo "gateway service: unreachable"
if x srv ping -c 1 -W 2 "$VIP" >/dev/null 2>&1; then
  fail "the overlay could open a connection to the phone"
fi
echo "overlay → phone: dropped (ACL and firewall)"

echo "OK: IKEv2 (AES-256-GCM, SHA-384, P-384, certificates) into the esdn overlay"
