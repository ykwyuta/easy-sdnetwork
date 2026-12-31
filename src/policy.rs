//! Access policy (a Tailscale-style ACL file) and its compilation into
//! per-node packet filters made of `netsim-core` [`AclRule`]s.
//!
//! ```json
//! {
//!   "groups": { "group:admins": ["alice-pc", "tag:ops"] },
//!   "acls": [
//!     { "action": "accept", "src": ["group:admins"], "dst": ["*:*"] },
//!     { "action": "accept", "src": ["tag:web"], "proto": "tcp", "dst": ["tag:db:5432"] },
//!     { "action": "accept", "src": ["*"], "dst": ["tag:web:80,443", "10.0.0.0/24:22"] }
//!   ],
//!   "autoApprovers": { "routes": { "10.0.0.0/8": ["tag:router"] } }
//! }
//! ```
//!
//! Selectors: `*`, a node name, `tag:x`, `group:x`, an IPv4 address or CIDR.
//! Destinations are `selector:ports` with ports `*`, `22`, `80,443` or
//! `8000-8099`. Without a policy file everything is allowed.

use crate::ipv6::{self, Cidr6};
use anyhow::{Context, Result, bail};
use netsim_core::Ipv4Cidr;
use netsim_core::acl::{AclAction, AclProto, AclRule};
use netsim_core::packet::IpPayload;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub groups: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub acls: Vec<AclEntry>,
    #[serde(default, rename = "autoApprovers")]
    pub auto_approvers: AutoApprovers,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AutoApprovers {
    /// route → selectors allowed to serve it without manual approval
    #[serde(default)]
    pub routes: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AclEntry {
    #[serde(default = "accept")]
    pub action: String,
    pub src: Vec<String>,
    pub dst: Vec<String>,
    /// "tcp", "udp", "icmp" or omitted for any.
    #[serde(default)]
    pub proto: Option<String>,
}

fn accept() -> String {
    "accept".into()
}

/// What the policy needs to know about a node.
#[derive(Clone, Debug)]
pub struct NodeFacts {
    pub name: String,
    /// Whether the name was given by the admin (an auth key issued for the
    /// name, or `esdn admin rename`). A node picks its own hostname, so only
    /// confirmed names are matched by name selectors: otherwise any holder
    /// of an auth key could join as `alice-laptop` and inherit her rules.
    pub name_confirmed: bool,
    pub ip: Ipv4Addr,
    pub tags: Vec<String>,
    pub routes: Vec<Ipv4Cidr>,
}

impl NodeFacts {
    fn name_matches(&self, sel: &str) -> bool {
        self.name_confirmed && self.name.eq_ignore_ascii_case(sel)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Acl6Rule {
    proto: AclProto,
    src: Cidr6,
    dst: Cidr6,
    ports: Ports,
}

impl Acl6Rule {
    pub(crate) fn src(&self) -> Cidr6 {
        self.src
    }

    pub(crate) fn matches(&self, packet: &crate::wire::IpPacket) -> bool {
        let (IpAddr::V6(src), IpAddr::V6(dst)) = (packet.src, packet.dst) else {
            return false;
        };
        let (proto, port) = match &packet.payload {
            IpPayload::Tcp(s) => (AclProto::Tcp, Some(s.dst_port)),
            IpPayload::Udp(d) => (AclProto::Udp, Some(d.dst_port)),
            IpPayload::Icmp(_) => (AclProto::Icmp, None),
            _ => (AclProto::Any, None),
        };
        (self.proto == AclProto::Any || self.proto == proto)
            && self.src.contains(src)
            && self.dst.contains(dst)
            && self
                .ports
                .is_none_or(|(lo, hi)| port.is_some_and(|p| (lo..=hi).contains(&p)))
    }
}

impl Policy {
    /// The default: every node may reach every node on every port.
    pub fn allow_all() -> Policy {
        Policy {
            acls: vec![AclEntry {
                action: accept(),
                src: vec!["*".into()],
                dst: vec!["*:*".into()],
                proto: None,
            }],
            ..Default::default()
        }
    }

    pub fn parse(text: &str) -> Result<Policy> {
        // allow // comments and trailing commas (HuJSON-ish) for hand-written files
        let p: Policy =
            serde_json::from_str(&strip_hujson(text)).context("ポリシーの JSON が不正です")?;
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> Result<()> {
        for g in self.groups.keys() {
            if !g.starts_with("group:") {
                bail!("グループ名は group: で始めてください: {g}");
            }
        }
        for (i, a) in self.acls.iter().enumerate() {
            if a.action != "accept" {
                bail!("acls[{i}]: action は accept のみ対応です");
            }
            proto_of(&a.proto).with_context(|| format!("acls[{i}]"))?;
            for d in &a.dst {
                split_dst(d).with_context(|| format!("acls[{i}].dst"))?;
            }
        }
        for r in self.auto_approvers.routes.keys() {
            r.parse::<Ipv4Cidr>()
                .map_err(|e| anyhow::anyhow!("autoApprovers.routes: {e}"))?;
        }
        Ok(())
    }

    /// Expand a selector into address ranges.
    fn resolve(&self, sel: &str, nodes: &[NodeFacts], depth: usize) -> Vec<Ipv4Cidr> {
        let sel = sel.trim();
        if sel == "*" {
            return vec![Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0)];
        }
        if let Some(members) = self.groups.get(sel) {
            if depth > 8 {
                return vec![];
            }
            return members
                .iter()
                .flat_map(|m| self.resolve(m, nodes, depth + 1))
                .collect();
        }
        if sel.starts_with("tag:") {
            return nodes
                .iter()
                .filter(|n| n.tags.iter().any(|t| t == sel))
                .map(|n| Ipv4Cidr::new(n.ip, 32))
                .collect();
        }
        if let Some(n) = nodes.iter().find(|n| n.name_matches(sel)) {
            return vec![Ipv4Cidr::new(n.ip, 32)];
        }
        match sel.parse::<Ipv4Cidr>() {
            Ok(c) => vec![c.net()],
            Err(_) => vec![],
        }
    }

    fn selector_matches(&self, sel: &str, node: &NodeFacts, depth: usize) -> bool {
        if sel == "*" || node.name_matches(sel) || node.tags.iter().any(|t| t == sel) {
            return true;
        }
        if let Some(members) = self.groups.get(sel) {
            return depth < 8
                && members
                    .iter()
                    .any(|m| self.selector_matches(m, node, depth + 1));
        }
        false
    }

    fn resolve6(&self, sel: &str, nodes: &[NodeFacts], depth: usize) -> Vec<Cidr6> {
        let sel = sel.trim();
        if let Ok(network) = sel.parse() {
            return vec![network];
        }
        if sel == "*" {
            return vec![Cidr6 {
                addr: Ipv6Addr::UNSPECIFIED,
                prefix: 0,
            }];
        }
        if let Some(members) = self.groups.get(sel) {
            return if depth < 8 {
                members
                    .iter()
                    .flat_map(|m| self.resolve6(m, nodes, depth + 1))
                    .collect()
            } else {
                vec![]
            };
        }
        nodes
            .iter()
            .filter(|node| self.selector_matches(sel, node, depth))
            .map(|node| Cidr6 {
                addr: ipv6::node_address(node.ip),
                prefix: 128,
            })
            .collect()
    }

    pub fn compile_for6(
        &self,
        target: &NodeFacts,
        nodes: &[NodeFacts],
        exit: bool,
    ) -> Vec<Acl6Rule> {
        let mut out = Vec::new();
        let own = ipv6::node_address(target.ip);
        for entry in &self.acls {
            let proto = proto_of(&entry.proto).unwrap_or(AclProto::Any);
            let sources: Vec<_> = entry
                .src
                .iter()
                .flat_map(|s| self.resolve6(s, nodes, 0))
                .collect();
            for dest in &entry.dst {
                let Ok((host, ports)) = split_dst(dest) else {
                    continue;
                };
                for mut dst in self.resolve6(host, nodes, 0) {
                    if !exit {
                        if !dst.contains(own) {
                            continue;
                        }
                        dst = Cidr6 {
                            addr: own,
                            prefix: 128,
                        };
                    }
                    for &src in &sources {
                        for &ports in &ports {
                            let rule = Acl6Rule {
                                proto,
                                src,
                                dst,
                                ports,
                            };
                            if !out.contains(&rule) {
                                out.push(rule);
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// Routes from `advertised` that the policy approves automatically.
    pub fn auto_approved(&self, node: &NodeFacts, advertised: &[Ipv4Cidr]) -> Vec<Ipv4Cidr> {
        advertised
            .iter()
            .filter(|r| {
                self.auto_approvers.routes.iter().any(|(k, sels)| {
                    let Ok(k) = k.parse::<Ipv4Cidr>() else {
                        return false;
                    };
                    k.contains(r.network())
                        && r.prefix >= k.prefix
                        && sels.iter().any(|s| self.selector_matches(s, node, 0))
                })
            })
            .copied()
            .collect()
    }

    /// The inbound packet filter for `target`: rules whose destination is the
    /// node's own address or one of its subnet routes.
    pub fn compile_for(&self, target: &NodeFacts, nodes: &[NodeFacts]) -> Vec<AclRule> {
        let mut own: Vec<Ipv4Cidr> = vec![Ipv4Cidr::new(target.ip, 32)];
        own.extend(target.routes.iter().map(|r| r.net()));
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for a in &self.acls {
            let proto = proto_of(&a.proto).unwrap_or(AclProto::Any);
            let srcs: Vec<Ipv4Cidr> = a
                .src
                .iter()
                .flat_map(|s| self.resolve(s, nodes, 0))
                .collect();
            for d in &a.dst {
                let Ok((host, ports)) = split_dst(d) else {
                    continue;
                };
                for dc in self.resolve(host, nodes, 0) {
                    for o in &own {
                        let Some(dst) = intersect(&dc, o) else {
                            continue;
                        };
                        for s in &srcs {
                            for p in &ports {
                                let r = AclRule {
                                    action: AclAction::Permit,
                                    proto,
                                    src: *s,
                                    dst,
                                    dst_ports: *p,
                                };
                                let k = r.describe();
                                if seen.insert(k) {
                                    out.push(r);
                                }
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

/// The more specific of two overlapping prefixes, or None.
fn intersect(a: &Ipv4Cidr, b: &Ipv4Cidr) -> Option<Ipv4Cidr> {
    if a.prefix <= b.prefix && a.contains(b.network()) {
        Some(b.net())
    } else if b.prefix <= a.prefix && b.contains(a.network()) {
        Some(a.net())
    } else {
        None
    }
}

fn proto_of(p: &Option<String>) -> Result<AclProto> {
    Ok(match p.as_deref().map(|s| s.to_ascii_lowercase()) {
        None => AclProto::Any,
        Some(s) => match s.as_str() {
            "" | "*" | "ip" | "any" => AclProto::Any,
            "tcp" => AclProto::Tcp,
            "udp" => AclProto::Udp,
            "icmp" => AclProto::Icmp,
            o => bail!("不明なプロトコル: {o}"),
        },
    })
}

/// "host:ports" → (host, port ranges). `None` = any port.
/// A destination port range; `None` = any port.
pub type Ports = Option<(u16, u16)>;

pub fn split_dst(d: &str) -> Result<(&str, Vec<Ports>)> {
    let (host, ports) = d
        .rsplit_once(':')
        .with_context(|| format!("宛先は host:ports の形式です: {d}"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if ports.trim() == "*" {
        return Ok((host, vec![None]));
    }
    let mut v = Vec::new();
    for p in ports.split(',') {
        let p = p.trim();
        let (lo, hi) = match p.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u16>()?, b.trim().parse::<u16>()?),
            None => {
                let x = p
                    .parse::<u16>()
                    .with_context(|| format!("ポートが不正です: {p}"))?;
                (x, x)
            }
        };
        if lo > hi {
            bail!("ポート範囲が逆です: {p}");
        }
        v.push(Some((lo, hi)));
    }
    Ok((host, v))
}

/// Remove `//` comments and trailing commas so hand-edited files parse.
fn strip_hujson(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut in_str = false;
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            _ => out.push(c),
        }
    }
    // trailing commas
    let mut res = String::with_capacity(out.len());
    let b: Vec<char> = out.chars().collect();
    let mut i = 0;
    let mut in_str = false;
    while i < b.len() {
        let c = b[i];
        if in_str {
            res.push(c);
            if c == '\\' && i + 1 < b.len() {
                res.push(b[i + 1]);
                i += 1;
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            res.push(c);
        } else if c == ',' {
            let mut j = i + 1;
            while j < b.len() && b[j].is_whitespace() {
                j += 1;
            }
            if j < b.len() && (b[j] == '}' || b[j] == ']') {
                // drop it
            } else {
                res.push(c);
            }
        } else {
            res.push(c);
        }
        i += 1;
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsim_core::packet::{IcmpPacket, IpPayload, Ipv4Packet, TcpFlags, TcpSegment};

    fn node(name: &str, ip: [u8; 4], tags: &[&str], routes: &[&str]) -> NodeFacts {
        NodeFacts {
            name: name.into(),
            name_confirmed: true,
            ip: Ipv4Addr::from(ip),
            tags: tags.iter().map(|s| s.to_string()).collect(),
            routes: routes.iter().map(|r| r.parse().unwrap()).collect(),
        }
    }

    fn tcp(src: [u8; 4], dst: [u8; 4], port: u16) -> Ipv4Packet {
        Ipv4Packet::new(
            src.into(),
            dst.into(),
            IpPayload::Tcp(TcpSegment {
                src_port: 50000,
                dst_port: port,
                seq: 0,
                ack: 0,
                flags: TcpFlags(TcpFlags::SYN),
                window: 1000,
                mss: None,
                payload: vec![],
            }),
        )
    }

    fn allowed(rules: &[AclRule], p: &Ipv4Packet) -> bool {
        netsim_core::acl::Acl {
            name: "t".into(),
            rules: rules.to_vec(),
        }
        .evaluate(p)
        .0
    }

    #[test]
    fn compile() {
        let text = r#"{
            // admins may do anything
            "groups": { "group:admins": ["laptop"] },
            "acls": [
                { "src": ["group:admins"], "dst": ["*:*"] },
                { "src": ["tag:web"], "proto": "tcp", "dst": ["tag:db:5432",] },
                { "src": ["*"], "dst": ["tag:web:80,443", "10.0.0.0/24:22"] },
            ],
            "autoApprovers": { "routes": { "10.0.0.0/8": ["tag:router"] } }
        }"#;
        let p = Policy::parse(text).unwrap();
        let nodes = vec![
            node("laptop", [100, 64, 0, 1], &[], &[]),
            node("web1", [100, 64, 0, 2], &["tag:web"], &[]),
            node("db1", [100, 64, 0, 3], &["tag:db"], &[]),
            node("gw", [100, 64, 0, 4], &["tag:router"], &["10.0.0.0/16"]),
        ];
        let db = p.compile_for(&nodes[2], &nodes);
        assert!(allowed(&db, &tcp([100, 64, 0, 2], [100, 64, 0, 3], 5432)));
        assert!(!allowed(&db, &tcp([100, 64, 0, 2], [100, 64, 0, 3], 22)));
        assert!(allowed(&db, &tcp([100, 64, 0, 1], [100, 64, 0, 3], 22)));
        let ping = Ipv4Packet::new(
            [100, 64, 0, 2].into(),
            [100, 64, 0, 3].into(),
            IpPayload::Icmp(IcmpPacket::EchoRequest {
                id: 1,
                seq: 1,
                data: vec![],
            }),
        );
        assert!(!allowed(&db, &ping));
        let web = p.compile_for(&nodes[1], &nodes);
        assert!(allowed(&web, &tcp([100, 64, 0, 3], [100, 64, 0, 2], 443)));
        assert!(!allowed(&web, &tcp([100, 64, 0, 3], [100, 64, 0, 2], 8080)));
        let gw = p.compile_for(&nodes[3], &nodes);
        assert!(allowed(&gw, &tcp([100, 64, 0, 3], [10, 0, 0, 9], 22)));
        assert!(!allowed(&gw, &tcp([100, 64, 0, 3], [10, 0, 1, 9], 22)));
        assert_eq!(
            p.auto_approved(&nodes[3], &nodes[3].routes),
            nodes[3].routes
        );
        assert!(
            p.auto_approved(&nodes[0], &["10.1.0.0/16".parse().unwrap()])
                .is_empty()
        );
        assert!(Policy::parse(r#"{"acls":[{"src":["*"],"dst":["x"]}]}"#).is_err());
    }

    #[test]
    fn default_allows_everything() {
        let p = Policy::allow_all();
        let nodes = vec![
            node("a", [100, 64, 0, 1], &[], &[]),
            node("b", [100, 64, 0, 2], &[], &[]),
        ];
        let r = p.compile_for(&nodes[1], &nodes);
        assert!(allowed(&r, &tcp([100, 64, 0, 1], [100, 64, 0, 2], 1)));
    }

    #[test]
    fn example_policy_parses() {
        let p = Policy::parse(include_str!("../examples/policy.json")).unwrap();
        assert_eq!(p.acls.len(), 4);
        assert_eq!(p.groups["group:admins"].len(), 2);
    }
}
