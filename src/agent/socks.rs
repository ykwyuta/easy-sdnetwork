//! SOCKS5 proxy and local port forwards for userspace mode.
//!
//! Destinations inside the overlay (MagicDNS names, overlay addresses,
//! subnet routes) go through the userspace stack; anything else is dialed
//! directly from the host, so a browser can use the proxy for everything.

use super::netstack::{self, Netstack};
use super::udp;
use crate::private_endpoint::is_service_ip;
use crate::proto::NetMap;
use anyhow::{Result, bail};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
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
pub fn in_overlay(nm: &NetMap, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip == nm.me.ip || nm.peers.iter().any(|p| p.allows_ip(ip)),
        IpAddr::V6(ip) => nm.me.ip6 == Some(ip) || nm.peers.iter().any(|p| p.ip6 == Some(ip)),
    }
}

enum Target {
    Overlay(IpAddr),
    Host(String),
    Unavailable,
}

fn decide(nm: &Option<Arc<NetMap>>, host: &str, port: u16) -> Target {
    let host = host
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(host);
    if let Some(nm) = nm
        && let Some(ip) = host
            .parse()
            .ok()
            .or_else(|| lookup(nm, host).map(IpAddr::V4))
        && in_overlay(nm, ip)
    {
        return Target::Overlay(ip);
    }
    if host
        .trim()
        .trim_end_matches('.')
        .parse()
        .is_ok_and(is_service_ip)
        || host.parse().is_ok_and(|ip| {
            crate::ipv6::Cidr6 {
                addr: crate::ipv6::PREFIX,
                prefix: 64,
            }
            .contains(ip)
        })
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
    let target = match remote_target(nm, host, port, stack.exit_node.as_deref()).await {
        Ok(target) => target,
        Err(error) => {
            on_ready(local, false).await;
            return Err(error);
        }
    };
    match target {
        Target::Unavailable => {
            on_ready(local, false).await;
            bail!("{host}:{port} への利用可能な経路がありません");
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

async fn remote_target(
    nm: &NetMapRx,
    host: &str,
    port: u16,
    requested: Option<&str>,
) -> Result<Target> {
    let target = decide(&nm.borrow(), host, port);
    let Target::Host(address) = target else {
        return Ok(target);
    };
    let Some(requested) = requested else {
        return Ok(Target::Host(address));
    };
    let map = nm
        .borrow()
        .clone()
        .ok_or_else(|| anyhow::anyhow!("ネットワークマップがありません"))?;
    let Some(exit) = map.peers.iter().find(|p| p.exit && p.matches(requested)) else {
        return Ok(Target::Unavailable);
    };
    let ip = tokio::net::lookup_host(&address)
        .await?
        .map(|addr| addr.ip())
        .filter(|&ip| !ip.is_ipv6() || (map.me.ip6.is_some() && exit.ip6.is_some()))
        .find(|&ip| crate::ipv6::exit_destination(ip, map.prefix));
    Ok(ip.map_or(Target::Unavailable, Target::Overlay))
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
    if h[0] != 5 || h[2] != 0 || !matches!(h[1], 1 | 3) {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("SOCKS5 コマンド ({}) は未対応", h[1]);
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
    if h[1] == 3 {
        return udp_association(s, stack, nm, &host, port).await;
    }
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

async fn udp_association(
    mut control: TcpStream,
    stack: Netstack,
    nm: NetMapRx,
    host: &str,
    port: u16,
) -> Result<()> {
    let peer = control.peer_addr()?.ip();
    if !host
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_unspecified() || ip == peer)
    {
        control.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("UDP ASSOCIATE の送信元 IP が制御接続と一致しません");
    }
    let udp_socket =
        Arc::new(UdpSocket::bind(SocketAddr::new(control.local_addr()?.ip(), 0)).await?);
    let mut reply = vec![5, 0, 0];
    push_address(
        &mut reply,
        &udp_socket.local_addr()?.ip().to_string(),
        udp_socket.local_addr()?.port(),
    );
    control.write_all(&reply).await?;
    let mut client = (port != 0).then_some(SocketAddr::new(peer, port));
    let mut flows = UdpFlows::new(udp_socket.clone(), stack, nm);
    let mut buf = [0; udp::MAX_PAYLOAD + 263];
    loop {
        tokio::select! {
            _ = control.read_u8() => return Ok(()),
            packet = udp_socket.recv_from(&mut buf) => {
                let (n, from) = match packet {
                    Ok(packet) => packet,
                    Err(e) if udp::oversized(&e) => continue,
                    Err(e) => return Err(e.into()),
                };
                if from.ip() != peer || client.is_some_and(|expected| expected != from) {
                    continue;
                }
                if let Some((host, port, data)) = parse_datagram(&buf[..n]) {
                    client = Some(from);
                    flows.send(from, host, port, data, true);
                }
            }
        }
    }
}

struct UdpFlows {
    socket: Arc<UdpSocket>,
    stack: Netstack,
    nm: NetMapRx,
    flows: HashMap<(SocketAddr, String, u16), mpsc::Sender<Vec<u8>>>,
}

impl UdpFlows {
    fn new(socket: Arc<UdpSocket>, stack: Netstack, nm: NetMapRx) -> Self {
        Self {
            socket,
            stack,
            nm,
            flows: HashMap::new(),
        }
    }

    fn send(&mut self, from: SocketAddr, host: String, port: u16, data: &[u8], socks: bool) {
        if data.len() > udp::MAX_PAYLOAD || port == 0 {
            return;
        }
        let key = (from, host, port);
        self.flows.retain(|_, sender| !sender.is_closed());
        if let Some(sender) = self.flows.get(&key) {
            let _ = sender.try_send(data.to_vec());
            return;
        }
        if self.flows.len() >= udp::MAX_FLOWS {
            return;
        }
        let (tx, rx) = mpsc::channel(32);
        let _ = tx.try_send(data.to_vec());
        self.flows.insert(key.clone(), tx);
        let (stack, nm, socket) = (self.stack.clone(), self.nm.clone(), self.socket.clone());
        tokio::spawn(proxy_datagrams(stack, nm, socket, key, rx, socks));
    }
}

pub(crate) async fn serve_udp_forward(
    socket: UdpSocket,
    host: String,
    port: u16,
    stack: Netstack,
    nm: NetMapRx,
) {
    let socket = Arc::new(socket);
    let mut flows = UdpFlows::new(socket.clone(), stack, nm);
    let mut buf = [0; udp::MAX_PAYLOAD + 1];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, peer)) => flows.send(peer, host.clone(), port, &buf[..n], false),
            Err(e) if udp::oversized(&e) => continue,
            Err(_) => return,
        }
    }
}

async fn proxy_datagrams(
    stack: Netstack,
    nm: NetMapRx,
    socket: Arc<UdpSocket>,
    (client, host, port): (SocketAddr, String, u16),
    mut input: mpsc::Receiver<Vec<u8>>,
    socks: bool,
) {
    let mut header = Vec::new();
    if socks {
        header.extend([0, 0, 0]);
        push_address(&mut header, &host, port);
    }
    let reply = |data: Vec<u8>| {
        let mut packet = header.clone();
        packet.extend(data);
        socket.try_send_to(&packet, client).is_ok()
    };
    match remote_target(&nm, &host, port, stack.exit_node.as_deref()).await {
        Ok(Target::Overlay(ip)) => {
            let Some(mut conn) = stack.open_udp(SocketAddr::new(ip, port)).await else {
                return;
            };
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(udp::IDLE) => return,
                    data = input.recv() => match data {
                        Some(data) => { if !conn.send(data).await { return; } }
                        None => return,
                    },
                    data = conn.recv.recv() => match data {
                        Some(data) => { reply(data); }
                        None => return,
                    },
                }
            }
        }
        Ok(Target::Host(addr)) => udp::relay(addr, input, reply).await,
        _ => {}
    }
}

fn parse_datagram(bytes: &[u8]) -> Option<(String, u16, &[u8])> {
    if !bytes.starts_with(&[0, 0, 0]) {
        return None;
    }
    let (host, end) = match *bytes.get(3)? {
        1 => (
            Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(4..8)?).ok()?).to_string(),
            8,
        ),
        4 => (
            Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(4..20)?).ok()?).to_string(),
            20,
        ),
        3 => {
            let len = usize::from(*bytes.get(4)?);
            (
                std::str::from_utf8(bytes.get(5..5 + len)?).ok()?.to_owned(),
                5 + len,
            )
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(bytes.get(end..end + 2)?.try_into().ok()?);
    Some((host, port, &bytes[end + 2..]))
}

fn push_address(bytes: &mut Vec<u8>, host: &str, port: u16) {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            bytes.push(1);
            bytes.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            bytes.push(4);
            bytes.extend(ip.octets());
        }
        Err(_) => {
            bytes.extend([3, host.len() as u8]);
            bytes.extend(host.as_bytes());
        }
    }
    bytes.extend(port.to_be_bytes());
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
