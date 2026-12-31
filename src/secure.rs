//! Noise IK over a byte stream (TCP), used for the control / relay channel.
//!
//! Framing: `u32 length | bytes`. The first two frames are the Noise
//! handshake; after that every frame is one Noise transport message whose
//! nonce is an implicit per-direction counter. A transport plaintext starts
//! with a continuation byte (1 = more chunks follow) so application
//! messages may exceed the 64 KiB Noise limit.

use crate::keys::{Key, KeyPair};
use anyhow::{Context, Result, bail};
use snow::StatelessTransportState;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

const PROLOGUE_PAYLOAD: &[u8] = b"esdn-control/1";
const MAX_FRAME: usize = 65535;
const CHUNK: usize = MAX_FRAME - 16 - 1;
const MAX_MESSAGE: usize = 32 << 20;

pub struct SecureRead<T> {
    r: ReadHalf<T>,
    t: Arc<StatelessTransportState>,
    nonce: u64,
    buf: Vec<u8>,
    max: usize,
}

pub struct SecureWrite<T> {
    w: WriteHalf<T>,
    t: Arc<StatelessTransportState>,
    nonce: u64,
    buf: Vec<u8>,
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let len = r.read_u32().await? as usize;
    if len > MAX_FRAME {
        bail!("フレームが大きすぎます ({len})");
    }
    let mut b = vec![0; len];
    r.read_exact(&mut b).await?;
    Ok(b)
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, b: &[u8]) -> Result<()> {
    let mut v = Vec::with_capacity(4 + b.len());
    v.extend_from_slice(&(b.len() as u32).to_be_bytes());
    v.extend_from_slice(b);
    w.write_all(&v).await?;
    Ok(())
}

/// Connect as a client; `server` must be the server's static public key.
pub async fn client<T: AsyncRead + AsyncWrite + Unpin>(
    mut s: T,
    me: &KeyPair,
    server: &Key,
) -> Result<(SecureRead<T>, SecureWrite<T>)> {
    let mut hs = me.initiator(server)?;
    let mut buf = vec![0u8; MAX_FRAME];
    let n = hs.write_message(PROLOGUE_PAYLOAD, &mut buf)?;
    write_frame(&mut s, &buf[..n]).await?;
    let m2 = read_frame(&mut s)
        .await
        .context("サーバからハンドシェイク応答がありません")?;
    hs.read_message(&m2, &mut buf)
        .context("サーバの鍵が一致しません (--control-key を確認してください)")?;
    split(s, hs.into_stateless_transport_mode()?)
}

/// Accept a client; returns its static key (= node identity).
pub async fn server<T: AsyncRead + AsyncWrite + Unpin>(
    mut s: T,
    me: &KeyPair,
) -> Result<(Key, SecureRead<T>, SecureWrite<T>)> {
    let mut hs = me.responder()?;
    let mut buf = vec![0u8; MAX_FRAME];
    let m1 = read_frame(&mut s).await?;
    let n = hs.read_message(&m1, &mut buf)?;
    if &buf[..n] != PROLOGUE_PAYLOAD {
        bail!("不明なプロトコル");
    }
    let peer = Key::from_slice(hs.get_remote_static().context("no remote static")?).unwrap();
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(&mut s, &buf[..n]).await?;
    let (r, w) = split(s, hs.into_stateless_transport_mode()?)?;
    Ok((peer, r, w))
}

fn split<T: AsyncRead + AsyncWrite>(
    s: T,
    t: StatelessTransportState,
) -> Result<(SecureRead<T>, SecureWrite<T>)> {
    let t = Arc::new(t);
    let (r, w) = tokio::io::split(s);
    Ok((
        SecureRead {
            r,
            t: t.clone(),
            nonce: 0,
            buf: vec![0; MAX_FRAME],
            max: MAX_MESSAGE,
        },
        SecureWrite {
            w,
            t,
            nonce: 0,
            buf: vec![0; MAX_FRAME],
        },
    ))
}

impl<T: AsyncRead> SecureRead<T> {
    /// Refuse messages larger than `max` bytes (default 32 MiB).
    pub fn set_max_message(&mut self, max: usize) {
        self.max = max.min(MAX_MESSAGE);
    }

    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut msg = Vec::new();
        loop {
            let f = read_frame(&mut self.r).await?;
            let n = self
                .t
                .read_message(self.nonce, &f, &mut self.buf)
                .map_err(|e| anyhow::anyhow!("復号失敗: {e}"))?;
            self.nonce += 1;
            if n == 0 {
                bail!("空のメッセージ");
            }
            msg.extend_from_slice(&self.buf[1..n]);
            if msg.len() > self.max {
                bail!("メッセージが大きすぎます");
            }
            if self.buf[0] == 0 {
                return Ok(msg);
            }
        }
    }
}

impl<T: AsyncWrite> SecureWrite<T> {
    pub async fn send(&mut self, msg: &[u8]) -> Result<()> {
        let mut chunks = msg.chunks(CHUNK).peekable();
        if msg.is_empty() {
            return self.send_chunk(&[], false).await;
        }
        while let Some(c) = chunks.next() {
            let more = chunks.peek().is_some();
            self.send_chunk(c, more).await?;
        }
        self.w.flush().await?;
        Ok(())
    }

    async fn send_chunk(&mut self, c: &[u8], more: bool) -> Result<()> {
        let mut p = Vec::with_capacity(c.len() + 1);
        p.push(more as u8);
        p.extend_from_slice(c);
        let n = self
            .t
            .write_message(self.nonce, &p, &mut self.buf)
            .map_err(|e| anyhow::anyhow!("暗号化失敗: {e}"))?;
        self.nonce += 1;
        let mut v = Vec::with_capacity(4 + n);
        v.extend_from_slice(&(n as u32).to_be_bytes());
        v.extend_from_slice(&self.buf[..n]);
        self.w.write_all(&v).await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) {
        let _ = self.w.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn stream_roundtrip() {
        let srv = KeyPair::generate();
        let cli = KeyPair::generate();
        let (a, b) = tokio::io::duplex(1 << 20);
        let spub = srv.public;
        let cpub = cli.public;
        let h = tokio::spawn(async move {
            let (peer, mut r, mut w) = server(b, &srv).await.unwrap();
            assert_eq!(peer, cpub);
            let m = r.recv().await.unwrap();
            w.send(&m).await.unwrap();
        });
        let (mut r, mut w) = client(a, &cli, &spub).await.unwrap();
        let big: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        w.send(&big).await.unwrap();
        assert_eq!(r.recv().await.unwrap(), big);
        h.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_server_key_fails() {
        let srv = KeyPair::generate();
        let cli = KeyPair::generate();
        let other = KeyPair::generate();
        let (a, b) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let _ = server(b, &srv).await;
        });
        assert!(client(a, &cli, &other.public).await.is_err());
    }

    #[tokio::test]
    async fn oversized_messages_are_refused() {
        let srv = KeyPair::generate();
        let cli = KeyPair::generate();
        let (a, b) = tokio::io::duplex(1 << 20);
        let spub = srv.public;
        let h = tokio::spawn(async move {
            let (_, mut r, _w) = server(b, &srv).await.unwrap();
            r.set_max_message(100_000);
            (r.recv().await.map(|m| m.len()), r.recv().await.is_err())
        });
        let (_r, mut w) = client(a, &cli, &spub).await.unwrap();
        w.send(&[1; 100_000]).await.unwrap();
        w.send(&[2; 100_001]).await.unwrap();
        let (first, second_refused) = h.await.unwrap();
        assert_eq!(first.unwrap(), 100_000);
        assert!(second_refused);
    }
}
