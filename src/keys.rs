//! Curve25519 keys. A node's identity *is* its static Noise key: the same key
//! authenticates the node to the coordination server and to its peers.

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// Noise pattern used for both the control channel and the data plane.
/// IK: the initiator knows the responder's static key beforehand and sends
/// its own (encrypted) in the first message — one round trip, mutual auth.
pub const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

pub fn noise_params() -> snow::params::NoiseParams {
    NOISE_PARAMS.parse().expect("valid noise params")
}

/// A 32-byte public key, printed as base64.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Key(pub [u8; 32]);

impl Key {
    pub fn from_slice(b: &[u8]) -> Option<Key> {
        Some(Key(b.try_into().ok()?))
    }
    /// Short form for logs: first 8 base64 characters.
    pub fn short(&self) -> String {
        self.to_string()[..8].to_string()
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&B64.encode(self.0))
    }
}
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({})", self.short())
    }
}
impl FromStr for Key {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let b = B64.decode(s.trim()).context("鍵の base64 が不正です")?;
        match Key::from_slice(&b) {
            Some(k) => Ok(k),
            None => bail!("鍵は 32 バイトである必要があります"),
        }
    }
}
impl Serialize for Key {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}
impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A static key pair.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyPair {
    pub private: Key,
    pub public: Key,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyPair(public={})", self.public)
    }
}

impl KeyPair {
    pub fn generate() -> KeyPair {
        let kp = snow::Builder::new(noise_params())
            .generate_keypair()
            .expect("keypair");
        KeyPair {
            private: Key::from_slice(&kp.private).unwrap(),
            public: Key::from_slice(&kp.public).unwrap(),
        }
    }

    pub fn initiator(&self, remote: &Key) -> Result<snow::HandshakeState> {
        Ok(snow::Builder::new(noise_params())
            .local_private_key(&self.private.0)?
            .remote_public_key(&remote.0)?
            .build_initiator()?)
    }

    pub fn responder(&self) -> Result<snow::HandshakeState> {
        Ok(snow::Builder::new(noise_params())
            .local_private_key(&self.private.0)?
            .build_responder()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn key_roundtrip() {
        let kp = KeyPair::generate();
        let s = kp.public.to_string();
        assert_eq!(s.parse::<Key>().unwrap(), kp.public);
        let j = serde_json::to_string(&kp).unwrap();
        let back: KeyPair = serde_json::from_str(&j).unwrap();
        assert_eq!(back.private, kp.private);
    }

    #[test]
    fn ik_handshake() {
        let a = KeyPair::generate();
        let b = KeyPair::generate();
        let mut i = a.initiator(&b.public).unwrap();
        let mut r = b.responder().unwrap();
        let mut m1 = [0u8; 256];
        let mut m2 = [0u8; 256];
        let mut p = [0u8; 256];
        let n = i.write_message(b"hello", &mut m1).unwrap();
        let k = r.read_message(&m1[..n], &mut p).unwrap();
        assert_eq!(&p[..k], b"hello");
        assert_eq!(r.get_remote_static().unwrap(), &a.public.0);
        let n = r.write_message(&[], &mut m2).unwrap();
        i.read_message(&m2[..n], &mut p).unwrap();
        let ti = i.into_stateless_transport_mode().unwrap();
        let tr = r.into_stateless_transport_mode().unwrap();
        let n = ti.write_message(7, b"data", &mut m1).unwrap();
        let k = tr.read_message(7, &m1[..n], &mut p).unwrap();
        assert_eq!(&p[..k], b"data");
    }
}
