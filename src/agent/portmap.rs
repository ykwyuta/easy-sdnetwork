//! Opt-in IPv4 UDP port leases on the agent's local router.

use super::engine::Cmd;
use anyhow::{Context, Result, bail, ensure};
use igd_next::aio::Gateway;
use igd_next::aio::tokio::{Tokio, search_gateway};
use igd_next::{PortMappingProtocol, SearchOptions};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tracing::{debug, info};

const LEASE: u32 = 120;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const RETRY: Duration = Duration::from_secs(10);

pub(super) struct Request {
    pub upnp: bool,
    pub nat_pmp: Option<Ipv4Addr>,
    pub local: Option<Ipv4Addr>,
    pub port: u16,
}

enum Router {
    NatPmp(UdpSocket),
    Upnp {
        gateway: Gateway<Tokio>,
        local: SocketAddrV4,
    },
}

struct Mapping {
    router: Router,
    external: SocketAddrV4,
    expires: Instant,
    renew: Instant,
}

impl Mapping {
    fn new(router: Router, external: SocketAddrV4, lifetime: u32) -> Self {
        let now = Instant::now();
        let life = Duration::from_secs(u64::from(lifetime));
        Self {
            router,
            external,
            expires: now + life,
            renew: now + life / 2,
        }
    }

    async fn renew(&mut self, port: u16) -> Result<()> {
        let (external, life) = match &self.router {
            Router::NatPmp(socket) => pmp_map(socket, port, self.external.port(), LEASE).await?,
            Router::Upnp { gateway, local } => {
                let std::net::IpAddr::V4(ip) = gateway.get_external_ip().await? else {
                    bail!("UPnP 外部アドレスが IPv4 ではありません")
                };
                ensure!(usable(ip), "UPnP 外部アドレスが利用できません");
                gateway
                    .add_port(
                        PortMappingProtocol::UDP,
                        self.external.port(),
                        (*local).into(),
                        LEASE,
                        "easy-sdnetwork",
                    )
                    .await?;
                (SocketAddrV4::new(ip, self.external.port()), LEASE)
            }
        };
        let now = Instant::now();
        self.external = external;
        let life = Duration::from_secs(u64::from(life));
        self.expires = now + life;
        self.renew = now + life / 2;
        Ok(())
    }

    async fn release(self, port: u16) {
        let sock = self.external.port();
        match self.router {
            Router::NatPmp(socket) => {
                let _ = pmp_request(&socket, port, sock, 0).await;
            }
            Router::Upnp { gateway, .. } => {
                let _ = gateway.remove_port(PortMappingProtocol::UDP, sock).await;
            }
        }
    }
}

pub(super) async fn run(
    request: Request,
    commands: mpsc::Sender<Cmd>,
    mut stop: watch::Receiver<bool>,
) {
    let mut active: Option<Mapping> = None;
    let mut published: Option<SocketAddr> = None;
    let mut next = Instant::now();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            _ = tokio::time::sleep_until(next) => {}
        }
        if active.as_ref().is_some_and(|m| m.expires <= Instant::now()) {
            active = None;
        }
        let attempt = async {
            if let Some(m) = &mut active {
                m.renew(request.port).await
            } else {
                active = Some(discover(&request).await?);
                Ok(())
            }
        };
        let result = tokio::select! {
            _ = stop.changed() => break,
            r = tokio::time::timeout(REQUEST_TIMEOUT, attempt) => r.context("ポートマッピングのタイムアウト").and_then(|r| r),
        };
        if let Err(error) = &result {
            debug!("UDP ポートマッピング: {error:#}");
        }
        let now = Instant::now();
        let endpoint = active
            .as_ref()
            .filter(|m| m.expires > now)
            .map(|m| SocketAddr::V4(m.external));
        if endpoint != published {
            if let Some(endpoint) = endpoint {
                info!("ルータの UDP ポートマッピング: {endpoint}");
            }
            if commands.send(Cmd::MappedEndpoint(endpoint)).await.is_err() {
                break;
            }
            published = endpoint;
        }
        next = active
            .as_ref()
            .filter(|m| m.expires > now)
            .map_or(now + RETRY, |m| {
                if result.is_ok() {
                    m.renew
                } else {
                    m.expires.min(now + RETRY)
                }
            });
    }
    if let Some(mapping) = active {
        let _ = tokio::time::timeout(REQUEST_TIMEOUT, mapping.release(request.port)).await;
    }
}

async fn discover(request: &Request) -> Result<Mapping> {
    if let Some(router) = request.nat_pmp {
        let pmp = async {
            let socket = UdpSocket::bind(SocketAddrV4::new(
                request.local.unwrap_or(Ipv4Addr::UNSPECIFIED),
                0,
            ))
            .await?;
            socket.connect(SocketAddrV4::new(router, 5351)).await?;
            let (external, life) = pmp_map(&socket, request.port, request.port, LEASE).await?;
            Ok::<_, anyhow::Error>(Mapping::new(Router::NatPmp(socket), external, life))
        };
        match pmp.await {
            Ok(mapping) => return Ok(mapping),
            Err(error) if !request.upnp => return Err(error),
            Err(error) => debug!("NAT-PMP: {error:#}"),
        }
    }
    ensure!(request.upnp, "ポートマッピング方式が選択されていません");
    let options = SearchOptions {
        bind_addr: SocketAddrV4::new(request.local.unwrap_or(Ipv4Addr::UNSPECIFIED), 0).into(),
        timeout: Some(Duration::from_secs(4)),
        ..Default::default()
    };
    let bind_addr = options.bind_addr;
    let gateway = search_gateway(options).await?;
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(gateway.addr).await?;
    let SocketAddr::V4(local) = socket.local_addr()? else {
        bail!("UPnP ゲートウェイが IPv4 ではありません")
    };
    let local = SocketAddrV4::new(*local.ip(), request.port);
    let external = gateway
        .get_any_address(
            PortMappingProtocol::UDP,
            local.into(),
            LEASE,
            "easy-sdnetwork",
        )
        .await?;
    let SocketAddr::V4(external) = external else {
        bail!("UPnP 外部アドレスが IPv4 ではありません")
    };
    if !usable(*external.ip()) || external.port() == 0 {
        if external.port() != 0 {
            let _ = gateway
                .remove_port(PortMappingProtocol::UDP, external.port())
                .await;
        }
        bail!("UPnP 外部アドレスが利用できません");
    }
    Ok(Mapping::new(
        Router::Upnp { gateway, local },
        external,
        LEASE,
    ))
}

async fn pmp_map(
    socket: &UdpSocket,
    port: u16,
    suggested: u16,
    lease: u32,
) -> Result<(SocketAddrV4, u32)> {
    let external = pmp_exchange(socket, &[0, 0], 128, 12).await?;
    let ip = Ipv4Addr::new(external[8], external[9], external[10], external[11]);
    let (external_port, lifetime) = pmp_request(socket, port, suggested, lease).await?;
    ensure!(
        usable(ip) && external_port != 0 && lifetime != 0,
        "NAT-PMP が無効なリースを返しました"
    );
    Ok((SocketAddrV4::new(ip, external_port), lifetime))
}

fn usable(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_loopback()
}

async fn pmp_request(
    socket: &UdpSocket,
    port: u16,
    suggested: u16,
    lease: u32,
) -> Result<(u16, u32)> {
    let mut req = [0u8; 12];
    req[1] = 1; // Map UDP
    req[4..6].copy_from_slice(&port.to_be_bytes());
    req[6..8].copy_from_slice(&suggested.to_be_bytes());
    req[8..12].copy_from_slice(&lease.to_be_bytes());
    let answer = pmp_exchange(socket, &req, 129, 16).await?;
    ensure!(
        u16::from_be_bytes(answer[8..10].try_into()?) == port,
        "NAT-PMP 内部ポートが一致しません"
    );
    Ok((
        u16::from_be_bytes(answer[10..12].try_into()?),
        u32::from_be_bytes(answer[12..16].try_into()?),
    ))
}

async fn pmp_exchange(
    socket: &UdpSocket,
    request: &[u8],
    code: u8,
    len: usize,
) -> Result<[u8; 32]> {
    let mut answer = [0; 32];
    for timeout in [250, 500, 1000] {
        socket.send(request).await?;
        let Ok(n) =
            tokio::time::timeout(Duration::from_millis(timeout), socket.recv(&mut answer)).await
        else {
            continue;
        };
        if n? != len || answer[..2] != [0, code] {
            continue;
        }
        let status = u16::from_be_bytes([answer[2], answer[3]]);
        ensure!(status == 0, "NAT-PMP エラー {status}");
        return Ok(answer);
    }
    bail!("NAT-PMP から有効な応答がありません")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn nat_pmp_accepts_the_assigned_external_port_and_lifetime() {
        let router = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(router.local_addr().unwrap()).await.unwrap();
        let gateway = tokio::spawn(async move {
            let mut buf = [0; 32];
            let (n, peer) = router.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &[0, 0]);
            router
                .send_to(&[0, 128, 0, 0, 0, 0, 0, 1, 203, 0, 113, 10], peer)
                .await
                .unwrap();
            let (n, peer) = router.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 12);
            assert_eq!(buf[1], 1);
            assert_eq!(&buf[4..6], &41641u16.to_be_bytes());
            let mut response = vec![0, 129, 0, 0, 0, 0, 0, 1];
            response.extend(41641u16.to_be_bytes());
            response.extend(45123u16.to_be_bytes());
            response.extend(90u32.to_be_bytes());
            router.send_to(&response, peer).await.unwrap();
        });
        let (mapped, life) = pmp_map(&client, 41641, 41641, LEASE).await.unwrap();
        assert_eq!(mapped, "203.0.113.10:45123".parse().unwrap());
        assert_eq!(life, 90);
        gateway.await.unwrap();
    }
}
