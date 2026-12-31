//! # easy-sdnetwork
//!
//! A small, easy-to-run software-defined mesh VPN in the spirit of
//! Tailscale:
//!
//! * **coordination server** ([`control`]) — node registration with
//!   pre-auth keys, address assignment (100.64.0.0/10), MagicDNS names,
//!   ACL policy, network-map push, built-in relay and STUN;
//! * **node agent** ([`agent`]) — Noise IK (Curve25519 / ChaCha20-Poly1305 /
//!   BLAKE2s) sessions between peers, NAT traversal with STUN, pings and
//!   call-me-maybe hole punching, relay fallback, cryptokey routing,
//!   stateful packet filter, subnet routes, MagicDNS;
//! * data plane through a kernel **TUN** device (Linux) or a **userspace
//!   TCP/IP stack** (any OS, no privileges) with SOCKS5 and port forwards.
//!
//! Reused from [yy-network](https://github.com/ykwyuta/yy-network)'s
//! `netsim-core`: the TCP state machine (the userspace stack), the
//! IPv4/ICMP/TCP/UDP packet model and encoders, the ACL engine and flow
//! keys (packet filter), CIDR handling and the DNS message format
//! (MagicDNS).

#![allow(clippy::large_enum_variant)]

pub mod agent;
pub mod apiauth;
pub mod control;
pub mod ipv6;
pub mod keys;
pub mod policy;
mod private_endpoint;
pub mod proto;
pub mod replay;
pub mod secure;
pub mod stun;
mod underlay;
pub mod web;
pub mod wire;
