//! MagicDNS: answers `name` / `name.<domain>` with overlay addresses and the
//! reverse (PTR) names, using yy-network's DNS wire format implementation.
//! Other names are forwarded to an upstream resolver when one is configured.

use super::socks::{NetMapRx, lookup};
use netsim_core::dns::{self, DnsMessage, RData, Rr};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tracing::debug;

const TTL: u32 = 60;

/// Build the answer for a query, or None when it should be forwarded.
pub fn answer(q: &DnsMessage, nm: &crate::proto::NetMap) -> Option<DnsMessage> {
    let name = dns::norm(&q.question);
    let domain = dns::norm(&nm.domain);
    let mut r = DnsMessage::answer_to(q);
    r.recursion_available = true;
    if let Some(reverse) = name.strip_suffix(".ip6.arpa") {
        let mut addr = 0u128;
        let mut digits = 0;
        for label in reverse.split('.').rev() {
            if label.len() != 1 || digits == 32 {
                return None;
            }
            addr = (addr << 4) | u128::from(u8::from_str_radix(label, 16).ok()?);
            digits += 1;
        }
        let ip = Ipv6Addr::from(addr);
        if digits != 32
            || !(crate::ipv6::Cidr6 {
                addr: crate::ipv6::PREFIX,
                prefix: 64,
            })
            .contains(ip)
        {
            return None;
        }
        r.authoritative = true;
        match std::iter::once(&nm.me)
            .chain(&nm.peers)
            .find(|p| p.ip6 == Some(ip))
        {
            Some(p) if matches!(q.qtype, dns::TYPE_PTR | dns::TYPE_ANY) => {
                r.answers
                    .push(Rr::new(&name, TTL, RData::Ptr(p.fqdn.clone())));
            }
            Some(_) => {}
            None => r.rcode = dns::RCODE_NXDOMAIN,
        }
        return Some(r);
    }
    if name.ends_with(".in-addr.arpa") {
        let parts: Vec<&str> = name.trim_end_matches(".in-addr.arpa").split('.').collect();
        if parts.len() == 4 {
            let o: Vec<u8> = parts.iter().rev().filter_map(|p| p.parse().ok()).collect();
            if o.len() == 4 {
                let ip = Ipv4Addr::new(o[0], o[1], o[2], o[3]);
                if nm.prefix.contains(ip) {
                    r.authoritative = true;
                    match std::iter::once(&nm.me)
                        .chain(nm.peers.iter())
                        .find(|p| p.ip == ip)
                    {
                        Some(p) if q.qtype == dns::TYPE_PTR || q.qtype == dns::TYPE_ANY => {
                            r.answers
                                .push(Rr::new(&name, TTL, RData::Ptr(p.fqdn.clone())));
                        }
                        Some(_) => {}
                        None => r.rcode = dns::RCODE_NXDOMAIN,
                    }
                    return Some(r);
                }
            }
        }
        return None;
    }
    let in_domain = name == domain || name.ends_with(&format!(".{domain}"));
    let single_label = !name.contains('.') && !name.is_empty();
    if !in_domain && !single_label {
        return None;
    }
    let host = name.strip_suffix(&format!(".{domain}")).unwrap_or(&name);
    if name == domain {
        r.authoritative = true;
        return Some(r);
    }
    match lookup(nm, host).filter(|_| host.parse::<Ipv4Addr>().is_err()) {
        Some(ip) => {
            r.authoritative = true;
            if q.qtype == dns::TYPE_A || q.qtype == dns::TYPE_ANY {
                r.answers.push(Rr::new(&name, TTL, RData::A(ip)));
            }
            if matches!(q.qtype, dns::TYPE_AAAA | dns::TYPE_ANY)
                && let Some(ip6) = std::iter::once(&nm.me)
                    .chain(&nm.peers)
                    .find(|p| p.ip == ip)
                    .and_then(|p| p.ip6)
            {
                r.answers.push(Rr::new(&name, TTL, RData::Aaaa(ip6)));
            }
            Some(r)
        }
        None if in_domain => {
            r.authoritative = true;
            r.rcode = dns::RCODE_NXDOMAIN;
            Some(r)
        }
        None => None,
    }
}

pub async fn serve(sock: UdpSocket, nm: NetMapRx, upstream: Option<SocketAddr>) {
    let sock = Arc::new(sock);
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let Some(q) = DnsMessage::decode(&buf[..n]) else {
            continue;
        };
        if q.response {
            continue;
        }
        let snap = nm.borrow().clone();
        let local = snap.as_ref().and_then(|m| answer(&q, m));
        match local {
            Some(r) => {
                debug!("MagicDNS: {} → {}", q.question, r.summary());
                let _ = sock.send_to(&r.encode(), from).await;
            }
            None => {
                let raw = buf[..n].to_vec();
                let sock = sock.clone();
                tokio::spawn(async move {
                    let resp = match upstream {
                        Some(u) => forward(&raw, u).await,
                        None => None,
                    };
                    let out = resp.unwrap_or_else(|| {
                        let mut r = DnsMessage::answer_to(&q);
                        r.rcode = if upstream.is_some() {
                            dns::RCODE_SERVFAIL
                        } else {
                            dns::RCODE_REFUSED
                        };
                        r.encode()
                    });
                    let _ = sock.send_to(&out, from).await;
                });
            }
        }
    }
}

async fn forward(q: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let s = UdpSocket::bind(if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await
    .ok()?;
    s.send_to(q, upstream).await.ok()?;
    let mut b = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), s.recv_from(&mut b))
        .await
        .ok()?
        .ok()?;
    b.truncate(n);
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Key;
    use crate::proto::{NetMap, PeerInfo};

    fn peer(name: &str, ip: [u8; 4]) -> PeerInfo {
        PeerInfo {
            key: Key::default(),
            name: name.into(),
            fqdn: format!("{name}.esdn"),
            ip: ip.into(),
            ip6: Some(crate::ipv6::node_address(ip.into())),
            exit: false,
            endpoints: vec![],
            routes: vec![],
            tags: vec![],
            os: "linux".into(),
            online: true,
            last_seen: 0,
            key_expires: None,
        }
    }

    #[test]
    fn magicdns() {
        let nm = NetMap {
            me: peer("me", [100, 64, 0, 1]),
            peers: vec![peer("pc2", [100, 64, 0, 2])],
            domain: "esdn".into(),
            prefix: "100.64.0.0/10".parse().unwrap(),
            packet_filter: vec![],
            packet_filter6: vec![],
            pending_routes: vec![],
        };
        let q = DnsMessage::query(1, "pc2.esdn", dns::TYPE_A);
        let r = answer(&DnsMessage::decode(&q.encode()).unwrap(), &nm).unwrap();
        assert_eq!(r.answers[0].data, RData::A(Ipv4Addr::new(100, 64, 0, 2)));
        let r = answer(&DnsMessage::query(2, "pc2", dns::TYPE_A), &nm).unwrap();
        assert_eq!(r.answers.len(), 1);
        let r = answer(&DnsMessage::query(3, "nope.esdn", dns::TYPE_A), &nm).unwrap();
        assert_eq!(r.rcode, dns::RCODE_NXDOMAIN);
        let r = answer(
            &DnsMessage::query(4, "2.0.64.100.in-addr.arpa", dns::TYPE_PTR),
            &nm,
        )
        .unwrap();
        assert_eq!(r.answers[0].data, RData::Ptr("pc2.esdn".into()));
        assert!(answer(&DnsMessage::query(5, "example.com", dns::TYPE_A), &nm).is_none());
    }
}
