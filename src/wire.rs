//! Data-plane wire formats and an IPv4 decoder.
//!
//! Outer UDP datagrams (also carried unchanged through the relay):
//!
//! ```text
//! 0x81 HandshakeInit  | sender_idx u32 | Noise IK message 1 (payload: unix-time ns u64)
//! 0x82 HandshakeResp  | sender_idx u32 | receiver_idx u32 | Noise IK message 2
//! 0x83 Transport      | receiver_idx u32 | counter u64 | ChaCha20-Poly1305 ciphertext
//! ```
//!
//! The plaintext of a transport message starts with a kind byte
//! ([`Inner`]): an IP packet, or one of the path-discovery messages.
//!
//! IP packets are decoded into `netsim-core`'s structured packet model
//! (the encoder lives there), so the ACL engine and the userspace TCP stack
//! of yy-network can work on them directly.

use netsim_core::packet::{
    IcmpPacket, IpFragment, IpPayload, Ipv4Packet, PROTO_ICMP, PROTO_TCP, PROTO_UDP, TcpFlags,
    TcpSegment, UdpDatagram,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const T_INIT: u8 = 0x81;
pub const T_RESP: u8 = 0x82;
pub const T_DATA: u8 = 0x83;

/// MTU of the overlay interface. Leaves room for the outer IPv6/UDP header,
/// our 13-byte header and the 16-byte AEAD tag inside a 1500-byte path.
pub const OVERLAY_MTU: usize = 1280;
/// TCP MSS used by the userspace stack (MTU - IPv4 - TCP headers).
pub const OVERLAY_MSS: usize = OVERLAY_MTU - 40;

#[derive(Debug, PartialEq)]
pub enum Outer<'a> {
    Init {
        sender: u32,
        noise: &'a [u8],
    },
    Resp {
        sender: u32,
        receiver: u32,
        noise: &'a [u8],
    },
    Data {
        receiver: u32,
        counter: u64,
        ct: &'a [u8],
    },
}

pub fn parse_outer(b: &[u8]) -> Option<Outer<'_>> {
    let u32_at =
        |i: usize| -> Option<u32> { Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?)) };
    match *b.first()? {
        T_INIT => Some(Outer::Init {
            sender: u32_at(1)?,
            noise: b.get(5..)?,
        }),
        T_RESP => Some(Outer::Resp {
            sender: u32_at(1)?,
            receiver: u32_at(5)?,
            noise: b.get(9..)?,
        }),
        T_DATA => Some(Outer::Data {
            receiver: u32_at(1)?,
            counter: u64::from_be_bytes(b.get(5..13)?.try_into().ok()?),
            ct: b.get(13..)?,
        }),
        _ => None,
    }
}

pub fn init(sender: u32, noise: &[u8]) -> Vec<u8> {
    let mut v = vec![T_INIT];
    v.extend_from_slice(&sender.to_be_bytes());
    v.extend_from_slice(noise);
    v
}

pub fn resp(sender: u32, receiver: u32, noise: &[u8]) -> Vec<u8> {
    let mut v = vec![T_RESP];
    v.extend_from_slice(&sender.to_be_bytes());
    v.extend_from_slice(&receiver.to_be_bytes());
    v.extend_from_slice(noise);
    v
}

pub fn data_header(receiver: u32, counter: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(13 + OVERLAY_MTU + 32);
    v.push(T_DATA);
    v.extend_from_slice(&receiver.to_be_bytes());
    v.extend_from_slice(&counter.to_be_bytes());
    v
}

/// Plaintext of a transport message.
#[derive(Debug, Clone, PartialEq)]
pub enum Inner {
    /// An IPv4 packet for the overlay.
    Ip(Vec<u8>),
    /// Path probe. Sent directly to a candidate endpoint.
    Ping { tx: u64 },
    /// Answer to a probe, sent back to the address the ping came from.
    /// `seen` is that address, which tells the pinger its own mapping.
    Pong { tx: u64, seen: Option<SocketAddr> },
    /// Sent through the relay: "please probe my endpoints now" — both sides
    /// sending at the same time is what opens the NAT pinholes.
    CallMeMaybe { endpoints: Vec<SocketAddr> },
    /// Confirms a fresh session; also keeps NAT mappings alive.
    Keepalive,
}

impl Inner {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Inner::Ip(p) => {
                let mut v = Vec::with_capacity(p.len() + 1);
                v.push(0);
                v.extend_from_slice(p);
                v
            }
            Inner::Ping { tx } => {
                let mut v = vec![1];
                v.extend_from_slice(&tx.to_be_bytes());
                v
            }
            Inner::Pong { tx, seen } => {
                let mut v = vec![2];
                v.extend_from_slice(&tx.to_be_bytes());
                if let Some(a) = seen {
                    v.extend_from_slice(a.to_string().as_bytes());
                }
                v
            }
            Inner::CallMeMaybe { endpoints } => {
                let mut v = vec![3];
                let s: Vec<String> = endpoints.iter().map(|e| e.to_string()).collect();
                v.extend_from_slice(s.join(" ").as_bytes());
                v
            }
            Inner::Keepalive => vec![4],
        }
    }

    pub fn decode(b: &[u8]) -> Option<Inner> {
        let rest = b.get(1..)?;
        Some(match b[0] {
            0 => Inner::Ip(rest.to_vec()),
            1 => Inner::Ping {
                tx: u64::from_be_bytes(rest.get(..8)?.try_into().ok()?),
            },
            2 => Inner::Pong {
                tx: u64::from_be_bytes(rest.get(..8)?.try_into().ok()?),
                seen: std::str::from_utf8(&rest[8..])
                    .ok()
                    .and_then(|s| s.parse().ok()),
            },
            3 => Inner::CallMeMaybe {
                endpoints: std::str::from_utf8(rest)
                    .ok()?
                    .split_whitespace()
                    .filter_map(|s| s.parse().ok())
                    .collect(),
            },
            4 => Inner::Keepalive,
            _ => return None,
        })
    }
}

/// Source and destination of an IPv4 packet without a full decode.
pub fn ipv4_addrs(b: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if b.len() < 20 || b[0] >> 4 != 4 {
        return None;
    }
    Some((
        Ipv4Addr::new(b[12], b[13], b[14], b[15]),
        Ipv4Addr::new(b[16], b[17], b[18], b[19]),
    ))
}

pub fn ip_addrs(b: &[u8]) -> Option<(IpAddr, IpAddr)> {
    if b.first()? >> 4 == 6 && b.len() >= 40 {
        let src = Ipv6Addr::from(<[u8; 16]>::try_from(&b[8..24]).ok()?);
        let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&b[24..40]).ok()?);
        Some((src.into(), dst.into()))
    } else {
        let (src, dst) = ipv4_addrs(b)?;
        Some((src.into(), dst.into()))
    }
}

pub struct IpPacket {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub payload: IpPayload,
}

pub(crate) type FlowKey = (u8, SocketAddr, SocketAddr);

impl IpPacket {
    pub(crate) fn flow_key(&self) -> Option<FlowKey> {
        let (src, dst) = match &self.payload {
            IpPayload::Tcp(t) => (t.src_port, t.dst_port),
            IpPayload::Udp(u) => (u.src_port, u.dst_port),
            IpPayload::Icmp(IcmpPacket::EchoRequest { id, .. }) => (*id, 0),
            IpPayload::Icmp(IcmpPacket::EchoReply { id, .. }) => (0, *id),
            _ => return None,
        };
        Some((
            self.payload.proto(),
            SocketAddr::new(self.src, src),
            SocketAddr::new(self.dst, dst),
        ))
    }
}

pub fn decode_ip(b: &[u8]) -> Option<IpPacket> {
    let (src, dst) = ip_addrs(b)?;
    let payload = if src.is_ipv4() {
        decode_ipv4(b)?.payload
    } else {
        let len = usize::from(u16::from_be_bytes([b[4], b[5]]));
        let body = b.get(40..40 + len)?;
        match (b[6], body.first().copied(), body.get(1).copied()) {
            (58, Some(kind @ (128 | 129)), Some(0)) if body.len() >= 8 => {
                let id = u16::from_be_bytes([body[4], body[5]]);
                let seq = u16::from_be_bytes([body[6], body[7]]);
                let data = body[8..].to_vec();
                IpPayload::Icmp(if kind == 128 {
                    IcmpPacket::EchoRequest { id, seq, data }
                } else {
                    IcmpPacket::EchoReply { id, seq, data }
                })
            }
            (proto, _, _) => decode_l4(proto, body).unwrap_or(IpPayload::Raw {
                proto,
                data: body.to_vec(),
            }),
        }
    };
    Some(IpPacket { src, dst, payload })
}

pub fn encode_ip(p: IpPacket, id: u16) -> Option<Vec<u8>> {
    match (p.src, p.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut v4 = Ipv4Packet::new(src, dst, p.payload);
            v4.id = id;
            v4.df = true;
            Some(v4.encode())
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => encode_ipv6(src, dst, p.payload),
        _ => None,
    }
}

fn encode_ipv6(src: Ipv6Addr, dst: Ipv6Addr, payload: IpPayload) -> Option<Vec<u8>> {
    let zero = Ipv4Addr::UNSPECIFIED;
    let (proto, checksum_at, mut body) = match payload {
        IpPayload::Tcp(t) => (PROTO_TCP, 16, t.encode(zero, zero)),
        IpPayload::Udp(u) => (PROTO_UDP, 6, u.encode(zero, zero)),
        IpPayload::Icmp(IcmpPacket::EchoRequest { id, seq, data }) => {
            (58, 2, icmp6_echo(128, id, seq, data))
        }
        IpPayload::Icmp(IcmpPacket::EchoReply { id, seq, data }) => {
            (58, 2, icmp6_echo(129, id, seq, data))
        }
        _ => return None,
    };
    let len = u16::try_from(body.len()).ok()?;
    body[checksum_at..checksum_at + 2].fill(0);
    let src = src.octets();
    let dst = dst.octets();
    let pseudo = [0, 0, (len >> 8) as u8, len as u8, 0, 0, 0, proto];
    let mut sum = 0u32;
    for part in [&src[..], &dst[..], &pseudo[..], &body] {
        for bytes in part.chunks(2) {
            sum += u32::from(u16::from_be_bytes([bytes[0], *bytes.get(1).unwrap_or(&0)]));
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    let checksum = if checksum == 0 && proto == PROTO_UDP {
        0xffff
    } else {
        checksum
    };
    body[checksum_at..checksum_at + 2].copy_from_slice(&checksum.to_be_bytes());
    let mut out = Vec::with_capacity(40 + body.len());
    out.extend_from_slice(&[0x60, 0, 0, 0]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&[proto, 64]);
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    out.extend(body);
    Some(out)
}

fn icmp6_echo(kind: u8, id: u16, seq: u16, data: Vec<u8>) -> Vec<u8> {
    let mut bytes = vec![kind, 0, 0, 0];
    bytes.extend(id.to_be_bytes());
    bytes.extend(seq.to_be_bytes());
    bytes.extend(data);
    bytes
}

/// The pieces of an IPv4 fragment that the packet filter needs.
pub struct Ipv4Fragment {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub id: u16,
    /// Byte offset of this fragment's data in the original datagram.
    pub offset: u16,
    /// For the first fragment: its decoded transport header (ports are what
    /// the filter looks at) and that header's length in bytes. `None` when the
    /// first fragment is too short to hold the whole header (the "tiny
    /// fragment" trick), which must be dropped.
    pub head: Option<(IpPayload, u16)>,
}

/// `Some` when `b` is an IPv4 fragment (more-fragments set or offset > 0).
pub fn ipv4_fragment(b: &[u8]) -> Option<Ipv4Fragment> {
    if b.len() < 20 || b[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((b[0] & 0x0f) as usize) * 4;
    let total = (u16::from_be_bytes([b[2], b[3]]) as usize).min(b.len());
    if ihl < 20 || total < ihl {
        return None;
    }
    let flags = u16::from_be_bytes([b[6], b[7]]);
    let more = flags & 0x2000 != 0;
    let offset = (flags & 0x1fff) * 8;
    if !more && offset == 0 {
        return None;
    }
    let (src, dst) = ipv4_addrs(b)?;
    let proto = b[9];
    let body = &b[ihl..total];
    let head = if offset != 0 {
        None
    } else {
        match proto {
            PROTO_TCP => decode_l4(proto, body).map(|l4| (l4, u16::from(body[12] >> 4) * 4)),
            PROTO_UDP | PROTO_ICMP => decode_l4(proto, body).map(|l4| (l4, 8)),
            _ => Some((
                IpPayload::Raw {
                    proto,
                    data: Vec::new(),
                },
                0,
            )),
        }
    };
    Some(Ipv4Fragment {
        src,
        dst,
        proto,
        id: u16::from_be_bytes([b[4], b[5]]),
        offset,
        head,
    })
}

/// Decode IPv4 bytes into netsim-core's structured packet.
pub fn decode_ipv4(b: &[u8]) -> Option<Ipv4Packet> {
    if b.len() < 20 || b[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((b[0] & 0x0f) as usize) * 4;
    let total = (u16::from_be_bytes([b[2], b[3]]) as usize).min(b.len());
    if ihl < 20 || total < ihl {
        return None;
    }
    let id = u16::from_be_bytes([b[4], b[5]]);
    let flags = u16::from_be_bytes([b[6], b[7]]);
    let df = flags & 0x4000 != 0;
    let more = flags & 0x2000 != 0;
    let offset = (flags & 0x1fff) * 8;
    let proto = b[9];
    let (src, dst) = ipv4_addrs(b)?;
    let body = &b[ihl..total];
    let payload = if more || offset != 0 {
        IpPayload::Fragment(IpFragment {
            proto,
            offset,
            more,
            data: body.to_vec(),
            whole: None,
        })
    } else {
        decode_l4(proto, body).unwrap_or(IpPayload::Raw {
            proto,
            data: body.to_vec(),
        })
    };
    Some(Ipv4Packet {
        src,
        dst,
        ttl: b[8],
        id,
        dscp: b[1] >> 2,
        df,
        payload,
    })
}

fn decode_l4(proto: u8, b: &[u8]) -> Option<IpPayload> {
    match proto {
        PROTO_ICMP => {
            if b.len() < 8 {
                return None;
            }
            let id = u16::from_be_bytes([b[4], b[5]]);
            let seq = u16::from_be_bytes([b[6], b[7]]);
            let rest = b[8..].to_vec();
            Some(IpPayload::Icmp(match (b[0], b[1]) {
                (8, 0) => IcmpPacket::EchoRequest {
                    id,
                    seq,
                    data: rest,
                },
                (0, 0) => IcmpPacket::EchoReply {
                    id,
                    seq,
                    data: rest,
                },
                (3, code) => IcmpPacket::DestUnreachable {
                    code,
                    original: rest,
                    mtu: seq,
                },
                (11, _) => IcmpPacket::TimeExceeded { original: rest },
                _ => return None,
            }))
        }
        PROTO_UDP => {
            if b.len() < 8 {
                return None;
            }
            let len = (u16::from_be_bytes([b[4], b[5]]) as usize).clamp(8, b.len());
            Some(IpPayload::Udp(UdpDatagram {
                src_port: u16::from_be_bytes([b[0], b[1]]),
                dst_port: u16::from_be_bytes([b[2], b[3]]),
                payload: b[8..len].to_vec(),
            }))
        }
        PROTO_TCP => {
            if b.len() < 20 {
                return None;
            }
            let hl = ((b[12] >> 4) as usize) * 4;
            if hl < 20 || hl > b.len() {
                return None;
            }
            let mut mss = None;
            let mut o = &b[20..hl];
            while let Some(&kind) = o.first() {
                match kind {
                    0 => break,
                    1 => o = &o[1..],
                    _ => {
                        let l = *o.get(1)? as usize;
                        if l < 2 || l > o.len() {
                            break;
                        }
                        if kind == 2 && l == 4 {
                            mss = Some(u16::from_be_bytes([o[2], o[3]]));
                        }
                        o = &o[l..];
                    }
                }
            }
            Some(IpPayload::Tcp(TcpSegment {
                src_port: u16::from_be_bytes([b[0], b[1]]),
                dst_port: u16::from_be_bytes([b[2], b[3]]),
                seq: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
                ack: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
                flags: TcpFlags(b[13] & 0x3f),
                window: u16::from_be_bytes([b[14], b[15]]),
                mss,
                payload: b[hl..].to_vec(),
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(p: Ipv4Packet) {
        let b = p.encode();
        let d = decode_ipv4(&b).unwrap();
        assert_eq!(d, p);
        assert_eq!(d.encode(), b);
    }

    #[test]
    fn ipv4_roundtrip() {
        let a = Ipv4Addr::new(100, 64, 0, 1);
        let c = Ipv4Addr::new(100, 64, 0, 2);
        rt(Ipv4Packet::new(
            a,
            c,
            IpPayload::Icmp(IcmpPacket::EchoRequest {
                id: 9,
                seq: 3,
                data: b"abc".to_vec(),
            }),
        ));
        rt(Ipv4Packet::new(
            a,
            c,
            IpPayload::Udp(UdpDatagram {
                src_port: 5353,
                dst_port: 53,
                payload: b"q".to_vec(),
            }),
        ));
        rt(Ipv4Packet::new(
            a,
            c,
            IpPayload::Tcp(TcpSegment {
                src_port: 40000,
                dst_port: 80,
                seq: 1,
                ack: 0,
                flags: TcpFlags(TcpFlags::SYN),
                window: 65535,
                mss: Some(1240),
                payload: vec![],
            }),
        ));
        rt(Ipv4Packet::new(
            a,
            c,
            IpPayload::Raw {
                proto: 47,
                data: vec![1, 2, 3],
            },
        ));
    }

    #[test]
    fn inner_roundtrip() {
        for m in [
            Inner::Ip(vec![0x45, 0, 0]),
            Inner::Ping { tx: 42 },
            Inner::Pong {
                tx: 42,
                seen: Some("1.2.3.4:5".parse().unwrap()),
            },
            Inner::Pong { tx: 1, seen: None },
            Inner::CallMeMaybe {
                endpoints: vec!["1.2.3.4:5".parse().unwrap(), "[::1]:9".parse().unwrap()],
            },
            Inner::Keepalive,
        ] {
            assert_eq!(Inner::decode(&m.encode()), Some(m));
        }
    }

    #[test]
    fn outer() {
        assert_eq!(
            parse_outer(&init(5, b"nn")),
            Some(Outer::Init {
                sender: 5,
                noise: b"nn"
            })
        );
        assert_eq!(
            parse_outer(&resp(5, 6, b"x")),
            Some(Outer::Resp {
                sender: 5,
                receiver: 6,
                noise: b"x"
            })
        );
        let mut d = data_header(9, 77);
        d.extend_from_slice(b"ct");
        assert_eq!(
            parse_outer(&d),
            Some(Outer::Data {
                receiver: 9,
                counter: 77,
                ct: b"ct"
            })
        );
        assert_eq!(parse_outer(&[0x83, 1]), None);
    }
}
