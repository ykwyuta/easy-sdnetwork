#!/usr/bin/env bash
# Small CA for the IKEv2 gateway, using strongSwan's pki tool (ECDSA P-384).
#
#   ./pki.sh ca                      create the CA          (ca/esdn-vpn-ca.{key,crt})
#   ./pki.sh server vpn.example.com  gateway certificate    (server/gateway.{key,crt})
#   ./pki.sh client iphone-alice     device certificate     (clients/iphone-alice.{key,crt,p12})
#   ./pki.sh revoke iphone-alice     revoke a device        (and rewrite the CRL)
#   ./pki.sh crl                     rewrite the CRL        (crl/esdn-vpn.crl, valid CRL_DAYS)
#
# Run it in a directory only you can read (DIR, default ./esdn-vpn-pki); keep
# the CA key offline if you can. Copy to the gateway:
#   ca/esdn-vpn-ca.crt → /etc/swanctl/x509ca/   server/gateway.crt → /etc/swanctl/x509/
#   server/gateway.key → /etc/swanctl/private/  crl/esdn-vpn.crl  → /etc/swanctl/x509crl/
# then `swanctl --load-creds`. The gateway refuses every client once the CRL
# expires, so rewrite and copy it before then (e.g. monthly).
set -euo pipefail
umask 077

DIR=${DIR:-esdn-vpn-pki}
CA_NAME=${CA_NAME:-esdn VPN CA}
CRL_DAYS=${CRL_DAYS:-45}
mkdir -p "$DIR"/{ca,server,clients,crl}
cd "$DIR"
CAKEY=ca/esdn-vpn-ca.key
CACRT=ca/esdn-vpn-ca.crt

# hide the notices about optional plugins that are not installed
pki() { command pki "$@" 2> >(grep -v "^plugin '.*': failed to load" >&2); }

need_ca() { [ -f "$CAKEY" ] || { echo "run '$0 ca' first" >&2; exit 1; }; }

crl() {
  need_ca
  # the previous CRL carries the earlier revocations and the CRL number;
  # certificates in crl/pending are added once, then kept in crl/revoked
  local args=() c
  [ -f crl/esdn-vpn.crl ] && args+=(--lastcrl crl/esdn-vpn.crl)
  for c in crl/pending/*.crt; do
    [ -e "$c" ] && args+=(--reason key-compromise --cert "$c")
  done
  pki --signcrl --cacert "$CACRT" --cakey "$CAKEY" --lifetime "$CRL_DAYS" \
    --digest sha384 "${args[@]}" --outform pem >crl/new.crl
  mv crl/new.crl crl/esdn-vpn.crl
  for c in crl/pending/*.crt; do
    [ -e "$c" ] && mv "$c" crl/revoked/
  done
  echo "crl/esdn-vpn.crl (valid $CRL_DAYS days)"
}

case "${1:-}" in
ca)
  [ -f "$CAKEY" ] && { echo "$CAKEY exists" >&2; exit 1; }
  pki --gen --type ecdsa --size 384 --outform pem >"$CAKEY"
  pki --self --ca --lifetime 3650 --in "$CAKEY" --type ecdsa --digest sha384 \
    --dn "CN=$CA_NAME" --outform pem >"$CACRT"
  crl
  ;;
server)
  need_ca
  name=${2:?server DNS name}
  pki --gen --type ecdsa --size 384 --outform pem >server/gateway.key
  pki --pub --in server/gateway.key --type ecdsa |
    pki --issue --cacert "$CACRT" --cakey "$CAKEY" --lifetime 825 --digest sha384 \
      --dn "CN=$name" --san "$name" --flag serverAuth --flag ikeIntermediate \
      --outform pem >server/gateway.crt
  echo "server/gateway.crt for $name"
  ;;
client)
  need_ca
  name=${2:?device name}
  case "$name" in *[!A-Za-z0-9.-]*) echo "use letters, digits, '.' and '-'" >&2; exit 1;; esac
  [ -f "clients/$name.crt" ] && { echo "clients/$name.crt exists" >&2; exit 1; }
  pki --gen --type ecdsa --size 384 --outform pem >"clients/$name.key"
  pki --pub --in "clients/$name.key" --type ecdsa |
    pki --issue --cacert "$CACRT" --cakey "$CAKEY" --lifetime 730 --digest sha384 \
      --dn "CN=$name" --san "$name" --flag clientAuth --outform pem >"clients/$name.crt"
  # P12_LEGACY=1 for devices that cannot read OpenSSL 3's AES-256 PKCS#12
  legacy=()
  [ "${P12_LEGACY:-0}" = 1 ] && legacy=(-legacy)
  if [ -n "${P12_PASSWORD:-}" ]; then pass=(-passout env:P12_PASSWORD); else pass=(); fi
  openssl pkcs12 -export "${legacy[@]}" -inkey "clients/$name.key" -in "clients/$name.crt" \
    -certfile "$CACRT" -name "$name" "${pass[@]}" -out "clients/$name.p12"
  echo "clients/$name.p12"
  ;;
revoke)
  need_ca
  name=${2:?device name}
  [ -f "clients/$name.crt" ] || { echo "clients/$name.crt not found" >&2; exit 1; }
  [ -f "crl/revoked/$name.crt" ] && { echo "$name is already revoked" >&2; exit 1; }
  mkdir -p crl/pending crl/revoked
  cp "clients/$name.crt" "crl/pending/$name.crt"
  crl
  ;;
crl) crl ;;
*) sed -n '2,15p' "$0"; exit 1 ;;
esac
