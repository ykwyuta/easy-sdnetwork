//! Minimal STUN (RFC 8489) binding request / response, used to learn the
//! public address a NAT maps our UDP socket to. The coordination server
//! answers binding requests on its UDP port; any public STUN server works too.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const MAGIC: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub type TxId = [u8; 12];

/// Is this datagram a STUN message? (top two bits zero + magic cookie)
pub fn is_stun(b: &[u8]) -> bool {
    b.len() >= 20 && b[0] & 0xc0 == 0 && u32::from_be_bytes([b[4], b[5], b[6], b[7]]) == MAGIC
}

pub fn request(tx: &TxId) -> Vec<u8> {
    let mut b = Vec::with_capacity(20);
    b.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&MAGIC.to_be_bytes());
    b.extend_from_slice(tx);
    b
}

/// Parse a binding request; returns its transaction id.
pub fn parse_request(b: &[u8]) -> Option<TxId> {
    if !is_stun(b) || u16::from_be_bytes([b[0], b[1]]) != BINDING_REQUEST {
        return None;
    }
    b[8..20].try_into().ok()
}

pub fn response(tx: &TxId, addr: SocketAddr) -> Vec<u8> {
    let mut attr = Vec::new();
    let xport = addr.port() ^ (MAGIC >> 16) as u16;
    match addr.ip() {
        IpAddr::V4(ip) => {
            attr.extend_from_slice(&[0, 1]);
            attr.extend_from_slice(&xport.to_be_bytes());
            let x = u32::from(ip) ^ MAGIC;
            attr.extend_from_slice(&x.to_be_bytes());
        }
        IpAddr::V6(ip) => {
            attr.extend_from_slice(&[0, 2]);
            attr.extend_from_slice(&xport.to_be_bytes());
            let mut key = MAGIC.to_be_bytes().to_vec();
            key.extend_from_slice(tx);
            for (o, k) in ip.octets().iter().zip(key) {
                attr.push(o ^ k);
            }
        }
    }
    let mut b = Vec::new();
    b.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    b.extend_from_slice(&((4 + attr.len()) as u16).to_be_bytes());
    b.extend_from_slice(&MAGIC.to_be_bytes());
    b.extend_from_slice(tx);
    b.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    b.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    b.extend_from_slice(&attr);
    b
}

/// Parse a binding success response: (transaction id, mapped address).
pub fn parse_response(b: &[u8]) -> Option<(TxId, SocketAddr)> {
    if !is_stun(b) || u16::from_be_bytes([b[0], b[1]]) != BINDING_SUCCESS {
        return None;
    }
    let tx: TxId = b[8..20].try_into().ok()?;
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    let body = b.get(20..20 + len)?;
    let mut i = 0;
    let mut plain = None;
    while i + 4 <= body.len() {
        let t = u16::from_be_bytes([body[i], body[i + 1]]);
        let l = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        let v = body.get(i + 4..i + 4 + l)?;
        let xor = t == ATTR_XOR_MAPPED_ADDRESS;
        if (xor || t == ATTR_MAPPED_ADDRESS) && v.len() >= 8 {
            let mut port = u16::from_be_bytes([v[2], v[3]]);
            if xor {
                port ^= (MAGIC >> 16) as u16;
            }
            let ip = match v[1] {
                1 => {
                    let mut x = u32::from_be_bytes([v[4], v[5], v[6], v[7]]);
                    if xor {
                        x ^= MAGIC;
                    }
                    IpAddr::V4(Ipv4Addr::from(x))
                }
                2 if v.len() >= 20 => {
                    let mut o: [u8; 16] = v[4..20].try_into().ok()?;
                    if xor {
                        let mut key = MAGIC.to_be_bytes().to_vec();
                        key.extend_from_slice(&tx);
                        for (a, k) in o.iter_mut().zip(key) {
                            *a ^= k;
                        }
                    }
                    IpAddr::V6(Ipv6Addr::from(o))
                }
                _ => return None,
            };
            let a = SocketAddr::new(ip, port);
            if xor {
                return Some((tx, a));
            }
            plain = Some(a);
        }
        i += 4 + ((l + 3) & !3);
    }
    plain.map(|a| (tx, a))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let tx = [7u8; 12];
        let req = request(&tx);
        assert!(is_stun(&req));
        assert_eq!(parse_request(&req), Some(tx));
        for a in ["203.0.113.7:41641", "[2001:db8::1]:5000"] {
            let a: SocketAddr = a.parse().unwrap();
            let r = response(&tx, a);
            assert_eq!(parse_response(&r), Some((tx, a)));
        }
    }
}
