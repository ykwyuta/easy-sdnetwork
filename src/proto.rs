//! Control protocol between nodes and the coordination server.
//!
//! Runs over a [`crate::secure`] channel. Each application message starts
//! with a kind byte: `J` = JSON control message, `R` = relayed datagram
//! (`R | 32-byte key | data`; towards the server the key is the
//! destination, from the server it is the source).

use crate::keys::Key;
use crate::private_endpoint::route_matches;
use netsim_core::Ipv4Cidr;
use netsim_core::acl::AclRule;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

pub const KIND_JSON: u8 = b'J';
pub const KIND_RELAY: u8 = b'R';
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    /// First message on every connection. `auth_key` is needed only when the
    /// node key is not registered yet.
    Login {
        auth_key: Option<String>,
        hostname: String,
        os: String,
        version: String,
        #[serde(default)]
        advertise_routes: Vec<Ipv4Cidr>,
        #[serde(default)]
        endpoints: Vec<SocketAddr>,
        #[serde(default)]
        ipv6: bool,
        #[serde(default)]
        advertise_exit: bool,
    },
    /// Our candidate UDP endpoints changed.
    Endpoints { endpoints: Vec<SocketAddr> },
    /// Remove this node from the network.
    Logout,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    LoginError {
        message: String,
    },
    NetMap(NetMap),
    /// The node was deleted by an administrator.
    Removed,
}

/// What a node knows about one member of the network.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub key: Key,
    pub name: String,
    pub fqdn: String,
    pub ip: Ipv4Addr,
    #[serde(default)]
    pub ip6: Option<Ipv6Addr>,
    #[serde(default)]
    pub exit: bool,
    pub endpoints: Vec<SocketAddr>,
    /// Approved subnet routes this node serves.
    pub routes: Vec<Ipv4Cidr>,
    pub tags: Vec<String>,
    pub os: String,
    pub online: bool,
    /// Unix seconds.
    pub last_seen: u64,
    /// Unix time when the registered node key stops being accepted.
    #[serde(default)]
    pub key_expires: Option<u64>,
}

impl PeerInfo {
    pub(crate) fn matches(&self, target: &str) -> bool {
        let target = target.trim().trim_end_matches('.');
        self.name.eq_ignore_ascii_case(target)
            || self.fqdn.eq_ignore_ascii_case(target)
            || target.parse::<Ipv4Addr>().ok() == Some(self.ip)
            || self
                .ip6
                .is_some_and(|ip| target.parse::<Ipv6Addr>().ok() == Some(ip))
    }

    pub(crate) fn expired(&self, now: u64) -> bool {
        self.key_expires.is_some_and(|expires| expires <= now)
    }
    pub(crate) fn allows_ip(&self, ip: Ipv4Addr) -> bool {
        self.ip == ip || self.routes.iter().any(|route| route_matches(route, ip))
    }

    /// Destinations reachable through this node (its own /32 + routes).
    pub fn allowed_ips(&self) -> Vec<Ipv4Cidr> {
        let mut v = vec![Ipv4Cidr::new(self.ip, 32)];
        v.extend(self.routes.iter().map(|r| r.net()));
        v
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetMap {
    #[serde(rename = "self")]
    pub me: PeerInfo,
    pub peers: Vec<PeerInfo>,
    /// MagicDNS domain, e.g. `esdn`.
    pub domain: String,
    /// The overlay prefix (100.64.0.0/10).
    pub prefix: Ipv4Cidr,
    /// Inbound packet filter for this node (first match wins, implicit deny).
    pub packet_filter: Vec<AclRule>,
    #[serde(default)]
    pub packet_filter6: Vec<crate::policy::Acl6Rule>,
    /// Routes this node advertised that still wait for approval.
    #[serde(default)]
    pub pending_routes: Vec<Ipv4Cidr>,
}

/// A DNS domain made of plain labels (`esdn`, `corp.example`): letters,
/// digits and inner hyphens only. The agent hands the domain to OS commands
/// (resolvectl, PowerShell), so nothing else may get through.
pub fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
#[test]
fn domains() {
    assert!(valid_domain("esdn"));
    assert!(valid_domain("corp.example"));
    for bad in [
        "",
        "a..b",
        "-a",
        "x'; Remove-Item C:\\ -Recurse; '",
        "a b",
        "a.",
        "é",
    ] {
        assert!(!valid_domain(bad), "{bad}");
    }
}

pub fn json_frame<T: Serialize>(m: &T) -> Vec<u8> {
    let mut v = vec![KIND_JSON];
    serde_json::to_writer(&mut v, m).expect("serialize");
    v
}

pub fn relay_frame(key: &Key, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(33 + data.len());
    v.push(KIND_RELAY);
    v.extend_from_slice(&key.0);
    v.extend_from_slice(data);
    v
}

pub enum Frame<T> {
    Json(T),
    Relay(Key, Vec<u8>),
}

pub fn parse_frame<T: for<'de> Deserialize<'de>>(b: &[u8]) -> anyhow::Result<Frame<T>> {
    match b.first() {
        Some(&KIND_JSON) => Ok(Frame::Json(serde_json::from_slice(&b[1..])?)),
        Some(&KIND_RELAY) if b.len() >= 33 => Ok(Frame::Relay(
            Key::from_slice(&b[1..33]).unwrap(),
            b[33..].to_vec(),
        )),
        _ => anyhow::bail!("不明なフレーム"),
    }
}

/// Requests on the coordination server's admin port (127.0.0.1 only).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum AdminReq {
    Nodes,
    CreateAuthKey {
        #[serde(default)]
        reusable: bool,
        #[serde(default)]
        tags: Vec<String>,
        /// Lifetime in hours (default 24).
        #[serde(default)]
        expiry_hours: Option<u64>,
        /// Node name the joining node gets (confirmed, so the policy may
        /// refer to it). Such a key is single-use.
        #[serde(default)]
        name: Option<String>,
    },
    AuthKeys,
    DeleteNode {
        node: String,
    },
    ApproveRoutes {
        node: String,
        routes: Vec<Ipv4Cidr>,
    },
    ApproveExit {
        node: String,
        enabled: bool,
    },
    SetTags {
        node: String,
        tags: Vec<String>,
    },
    Rename {
        node: String,
        name: String,
    },
    Info,
}

/// Requests on a node's local API (127.0.0.1 only).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum LocalReq {
    Status,
    Ping { target: String, count: u32 },
    Logout,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerStatus {
    pub name: String,
    pub fqdn: String,
    pub ip: Ipv4Addr,
    #[serde(default)]
    pub ip6: Option<Ipv6Addr>,
    #[serde(default)]
    pub exit: bool,
    pub key: Key,
    pub os: String,
    pub online: bool,
    pub routes: Vec<Ipv4Cidr>,
    pub tags: Vec<String>,
    /// "direct 1.2.3.4:41641", "relay", or "idle".
    pub path: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake_secs: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Status {
    pub connected: bool,
    pub control: String,
    pub name: String,
    pub fqdn: String,
    pub ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub ip6: Option<Ipv6Addr>,
    #[serde(default)]
    pub exit_node: Option<String>,
    #[serde(default)]
    pub key_expires: Option<u64>,
    pub key: Key,
    pub mode: String,
    pub endpoints: Vec<SocketAddr>,
    pub peers: Vec<PeerStatus>,
    pub pending_routes: Vec<Ipv4Cidr>,
    /// This node's approved subnet routes.
    #[serde(default)]
    pub routes: Vec<Ipv4Cidr>,
    /// The overlay prefix.
    #[serde(default)]
    pub prefix: Option<Ipv4Cidr>,
    pub socks5: Option<String>,
    pub dns: Option<String>,
    pub message: Option<String>,
}
