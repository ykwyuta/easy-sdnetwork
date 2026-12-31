#!/usr/bin/env bash
# Firewall for an IKEv2 gateway that is also an esdn node (TUN mode).
#
# Phones (the IKEv2 address pool) may
#   * open connections into the esdn overlay, and
#   * ask this gateway's MagicDNS,
# and nothing else: not the gateway's own services, not its LAN, not the
# Internet through it, and nobody can open connections to them.
#
# usage: sudo POOL=10.99.0.0/24 OVERLAY_IP=100.64.0.1 ESDN_IF=esdn0 ./firewall.sh
#
# Packets are matched to IPsec with the "policy" match (kernel IPsec), so a
# spoofed, unencrypted packet with a pool address is dropped. With
# strongSwan's userspace IPsec (kernel-libipsec) set IPSEC_IN="-i ipsec0" and
# IPSEC_OUT="-o ipsec0".
set -euo pipefail

POOL=${POOL:-10.99.0.0/24}
OVERLAY_IP=${OVERLAY_IP:?set OVERLAY_IP to this node\'s esdn address}
ESDN_IF=${ESDN_IF:-esdn0}
IPSEC_IN=${IPSEC_IN:--m policy --dir in --pol ipsec}
IPSEC_OUT=${IPSEC_OUT:--m policy --dir out --pol ipsec}
IPT=${IPT:-iptables}

# own chains, so the script can be run again
for c in ESDN-VPN-FWD ESDN-VPN-IN; do
  $IPT -N $c 2>/dev/null || $IPT -F $c
done
$IPT -C FORWARD -j ESDN-VPN-FWD 2>/dev/null || $IPT -I FORWARD 1 -j ESDN-VPN-FWD
$IPT -C INPUT -j ESDN-VPN-IN 2>/dev/null || $IPT -I INPUT 1 -j ESDN-VPN-IN

# phone → overlay (new connections), overlay → phone (replies only)
# shellcheck disable=SC2086
$IPT -A ESDN-VPN-FWD -s "$POOL" $IPSEC_IN -o "$ESDN_IF" -j ACCEPT
# shellcheck disable=SC2086
$IPT -A ESDN-VPN-FWD -d "$POOL" -i "$ESDN_IF" $IPSEC_OUT \
  -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
$IPT -A ESDN-VPN-FWD -s "$POOL" -j DROP
$IPT -A ESDN-VPN-FWD -d "$POOL" -j DROP

# phone → this gateway: MagicDNS only
for proto in udp tcp; do
  # shellcheck disable=SC2086
  $IPT -A ESDN-VPN-IN -s "$POOL" $IPSEC_IN -d "$OVERLAY_IP" -p $proto --dport 53 -j ACCEPT
done
$IPT -A ESDN-VPN-IN -s "$POOL" -j DROP

sysctl -qw net.ipv4.ip_forward=1
echo "firewall for $POOL → $ESDN_IF ($OVERLAY_IP) installed"
