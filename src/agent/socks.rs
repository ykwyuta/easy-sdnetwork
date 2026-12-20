//! SOCKS5 proxy and local port forwards for userspace mode.
//!
//! Destinations inside the overlay (MagicDNS names, overlay addresses,
//! subnet routes) go through the userspace stack; anything else is dialed
//! directly from the host, so a browser can use the proxy for everything.

use super::netstack::{self, Netstack};
use crate::private_endpoint::is_service_ip;
use crate::proto::NetMap;
use anyhow::{Result, bail};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, info};

pub type NetMapRx = watch::Receiver<Option<Arc<NetMap>>>;

/// Look a name up in the network map: `name`, `name.domain`, or an address.
pub fn lookup(nm: &NetMap, host: &str) -> Option<Ipv4Addr> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    std::iter::once(&nm.me)
        .chain(nm.peers.iter())
        .find(|p| p.name == h || p.fqdn == h)
        .map(|p| p.ip)
}

/// Is `ip` reachable through the overlay?
pub fn in_overlay(nm: &NetMap, ip: Ipv4Addr) -> bool {
    ip == nm.me.ip || nm.peers.iter().any(|p| p.allows_ip(ip))
}

enum Target {
    Overlay(Ipv4Addr),
    Host(String),
    Unavailable,
}

fn decide(nm: &Option<Arc<NetMap>>, host: &str, port: u16) -> Target {
    if let Some(nm) = nm
        && let Some(ip) = lookup(nm, host)
        && in_overlay(nm, ip)
    {
        return Target::Overlay(ip);
    }
    if host
        .trim()
        .trim_end_matches('.')
        .parse()
        .is_ok_and(is_service_ip)
    {
        return Target::Unavailable;
    }
    Target::Host(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

/// Connect `local` to host:port, through the overlay when it belongs there.
/// `on_ready` is called once the remote side accepted (or refused).
async fn connect_and_pipe<F, Fut>(
    stack: &Netstack,
    nm: &NetMapRx,
    local: TcpStream,
    host: &str,
    port: u16,
    on_ready: F,
) -> Result<()>
where
    F: FnOnce(TcpStream, bool) -> Fut,
    Fut: std::future::Future<Output = Option<TcpStream>>,
{
    let target = decide(&nm.borrow(), host, port);
    match target {
        Target::Unavailable => {
            on_ready(local, false).await;
            bail!("{host}:{port} のプライベートエンドポイントへの経路がありません");
        }
        Target::Overlay(ip) => match stack.connect(ip, port).await {
            Ok(conn) => {
                if let Some(local) = on_ready(local, true).await {
                    netstack::pipe(local, conn).await;
                }
            }
            Err(e) => {
                on_ready(local, false).await;
                bail!("{host}:{port} ({ip}) に接続できません: {e}");
            }
        },
        Target::Host(addr) => match TcpStream::connect(&addr).await {
            Ok(mut remote) => {
                if let Some(mut local) = on_ready(local, true).await {
                    let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                }
            }
            Err(e) => {
                on_ready(local, false).await;
                bail!("{addr} に接続できません: {e}");
            }
        },
    }
    Ok(())
}

pub async fn serve_socks5(l: TcpListener, stack: Netstack, nm: NetMapRx) {
    loop {
        let Ok((s, _)) = l.accept().await else {
            continue;
        };
        let stack = stack.clone();
        let nm = nm.clone();
        tokio::spawn(async move {
            if let Err(e) = socks_conn(s, stack, nm).await {
                debug!("SOCKS5: {e:#}");
            }
        });
    }
}

async fn socks_conn(mut s: TcpStream, stack: Netstack, nm: NetMapRx) -> Result<()> {
    // greeting
    let ver = s.read_u8().await?;
    if ver != 5 {
        bail!("SOCKS バージョン {ver} は未対応");
    }
    let n = s.read_u8().await? as usize;
    let mut methods = vec![0u8; n];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xff]).await?;
        bail!("認証なし方式が提示されませんでした");
    }
    s.write_all(&[5, 0]).await?;
    // request
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await?;
    if h[1] != 1 {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("CONNECT 以外のコマンド ({}) は未対応", h[1]);
    }
    let host = match h[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            Ipv4Addr::from(a).to_string()
        }
        3 => {
            let l = s.read_u8().await? as usize;
            let mut d = vec![0u8; l];
            s.read_exact(&mut d).await?;
            String::from_utf8_lossy(&d).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        t => bail!("不明なアドレス種別 {t}"),
    };
    let port = s.read_u16().await?;
    debug!("SOCKS5 CONNECT {host}:{port}");
    connect_and_pipe(&stack, &nm, s, &host, port, |mut s, ok| async move {
        let rep = if ok { 0 } else { 5 };
        if s.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .is_err()
            || !ok
        {
            return None;
        }
        Some(s)
    })
    .await
}

/// `listen` → overlay `host:port` (like `ssh -L`).
pub async fn serve_forward(l: TcpListener, host: String, port: u16, stack: Netstack, nm: NetMapRx) {
    info!(
        "ポート転送: {} → {host}:{port}",
        l.local_addr().map(|a| a.to_string()).unwrap_or_default()
    );
    loop {
        let Ok((s, _)) = l.accept().await else {
            continue;
        };
        let (stack, nm, host) = (stack.clone(), nm.clone(), host.clone());
        tokio::spawn(async move {
            if let Err(e) = connect_and_pipe(&stack, &nm, s, &host, port, |s, ok| async move {
                ok.then_some(s)
            })
            .await
            {
                debug!("転送: {e:#}");
            }
        });
    }
}

/// Parse `[addr:]port=host:port`.
pub fn parse_forward(s: &str) -> Result<(SocketAddr, String, u16)> {
    let (l, r) = s
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("形式: [127.0.0.1:]8080=host:port"))?;
    let listen: SocketAddr = match l.parse::<u16>() {
        Ok(p) => SocketAddr::from(([127, 0, 0, 1], p)),
        Err(_) => l.parse()?,
    };
    let (h, p) = r
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("転送先は host:port です"))?;
    Ok((listen, h.to_string(), p.parse()?))
}

/// Parse `port[=target]` for `--serve`; target defaults to 127.0.0.1:port.
pub fn parse_serve(s: &str) -> Result<(u16, String)> {
    match s.split_once('=') {
        Some((p, t)) => {
            let t = match t.parse::<u16>() {
                Ok(tp) => format!("127.0.0.1:{tp}"),
                Err(_) => t.to_string(),
            };
            Ok((p.parse()?, t))
        }
        None => {
            let p: u16 = s.parse()?;
            Ok((p, format!("127.0.0.1:{p}")))
        }
    }
}
