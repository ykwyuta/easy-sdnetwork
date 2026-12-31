#!/usr/bin/env bash
# Build an iOS / iPadOS / macOS configuration profile (.mobileconfig) for the
# IKEv2 gateway in swanctl.conf.
#
# usage: ./make-mobileconfig.sh <server name> <client.p12> <ca.crt> [MagicDNS ip] [domain] > iphone.mobileconfig
#
# The PKCS#12 file goes into the profile still encrypted; its password is not
# stored, so the device asks for it when the profile is installed. Hand the
# password over by another channel than the profile.
set -euo pipefail

SERVER=${1:?server name (as in the gateway certificate)}
P12=${2:?client PKCS#12 file}
CA=${3:?CA certificate (PEM)}
DNS_IP=${4:-}
DOMAIN=${5:-esdn}
NAME=${NAME:-esdn}

uuid() { cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen; }
P12_UUID=$(uuid)
CA_UUID=$(uuid)
VPN_UUID=$(uuid)
PROFILE_UUID=$(uuid)
CA_CN=$(openssl x509 -in "$CA" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p')
CA_DER_B64=$(openssl x509 -in "$CA" -outform der | base64 | tr -d '\n')
P12_B64=$(base64 <"$P12" | tr -d '\n')
P12_NAME=$(basename "$P12" .p12)

dns=""
if [ -n "$DNS_IP" ]; then
  dns="
      <key>DNS</key>
      <dict>
        <key>ServerAddresses</key>
        <array><string>$DNS_IP</string></array>
        <key>SupplementalMatchDomains</key>
        <array><string>$DOMAIN</string></array>
        <key>SupplementalMatchDomainsNoSearch</key>
        <integer>1</integer>
      </dict>"
fi

# IKE and Child SA parameters match "aes256gcm16-prfsha384-ecp384" and
# "aes256gcm16-ecp384" on the gateway (DH group 20 = ECP-384).
sa() {
  cat <<SA
        <dict>
          <key>EncryptionAlgorithm</key><string>AES-256-GCM</string>
          <key>IntegrityAlgorithm</key><string>SHA2-384</string>
          <key>DiffieHellmanGroup</key><integer>20</integer>
          <key>LifeTimeInMinutes</key><integer>$1</integer>
        </dict>
SA
}

cat <<XML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadIdentifier</key><string>net.esdn.vpn.$PROFILE_UUID</string>
  <key>PayloadUUID</key><string>$PROFILE_UUID</string>
  <key>PayloadDisplayName</key><string>$NAME VPN ($SERVER)</string>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.security.root</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadIdentifier</key><string>net.esdn.vpn.ca.$CA_UUID</string>
      <key>PayloadUUID</key><string>$CA_UUID</string>
      <key>PayloadDisplayName</key><string>$CA_CN</string>
      <key>PayloadContent</key><data>$CA_DER_B64</data>
    </dict>
    <dict>
      <key>PayloadType</key><string>com.apple.security.pkcs12</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadIdentifier</key><string>net.esdn.vpn.client.$P12_UUID</string>
      <key>PayloadUUID</key><string>$P12_UUID</string>
      <key>PayloadDisplayName</key><string>$P12_NAME</string>
      <key>PayloadCertificateFileName</key><string>$P12_NAME.p12</string>
      <key>PayloadContent</key><data>$P12_B64</data>
    </dict>
    <dict>
      <key>PayloadType</key><string>com.apple.vpn.managed</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>PayloadIdentifier</key><string>net.esdn.vpn.ikev2.$VPN_UUID</string>
      <key>PayloadUUID</key><string>$VPN_UUID</string>
      <key>PayloadDisplayName</key><string>$NAME</string>
      <key>UserDefinedName</key><string>$NAME</string>
      <key>VPNType</key><string>IKEv2</string>
      <key>IKEv2</key>
      <dict>
        <key>RemoteAddress</key><string>$SERVER</string>
        <key>RemoteIdentifier</key><string>$SERVER</string>
        <key>LocalIdentifier</key><string>$P12_NAME</string>
        <key>AuthenticationMethod</key><string>Certificate</string>
        <key>CertificateType</key><string>ECDSA384</string>
        <key>PayloadCertificateUUID</key><string>$P12_UUID</string>
        <key>ServerCertificateIssuerCommonName</key><string>$CA_CN</string>
        <key>ServerCertificateCommonName</key><string>$SERVER</string>
        <key>ExtendedAuthEnabled</key><integer>0</integer>
        <key>EnablePFS</key><integer>1</integer>
        <key>EnableCertificateRevocationCheck</key><integer>0</integer>
        <key>DisableMOBIKE</key><integer>0</integer>
        <key>DisableRedirect</key><integer>1</integer>
        <key>DeadPeerDetectionRate</key><string>Medium</string>
        <key>IKESecurityAssociationParameters</key>
$(sa 1440)
        <key>ChildSecurityAssociationParameters</key>
$(sa 60)
      </dict>$dns
    </dict>
  </array>
</dict>
</plist>
XML
