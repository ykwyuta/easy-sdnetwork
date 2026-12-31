//! The node agent (`esdn up`).

pub mod control_client;
pub mod engine;
pub mod magicdns;
pub mod netstack;
mod portmap;
pub mod socks;
pub mod tun;
pub(crate) mod udp;

use crate::keys::{Key, KeyPair};
use crate::private_endpoint::is_service_ip;
use crate::proto::{LocalReq, Status};
use anyhow::{Context, Result, bail};
use engine::{Cmd, CtlOut, Engine, EngineIo, PingResult};
use netsim_core::Ipv4Cidr;
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};

#[derive(Clone, Debug, PartialEq)]
pub enum Mode {
    /// Userspace TCP/IP (no privileges): SOCKS5, port forwards, --serve.
    Userspace,
    /// Kernel TUN interface with this name (Linux, root).
    Tun(String),
}

#[derive(Clone, Debug)]
pub struct PrivateEndpoint {
    listen: EndpointListen,
    target: SocketAddr,
}

#[derive(Clone, Copy, Debug)]
enum EndpointListen {
    Node(u16),
    Dedicated(SocketAddrV4),
}

impl FromStr for PrivateEndpoint {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (listen, target) = value
            .split_once('=')
            .context("形式: :ポート=実IP:ポート または 専用IPv4:ポート=実IP:ポート")?;
        let listen = if let Some(port) = listen.strip_prefix(':') {
            let port: u16 = port.parse().context("仮想ポートが不正です")?;
            if port == 0 {
                bail!("仮想ポートには 1〜65535 を指定してください");
            }
            EndpointListen::Node(port)
        } else {
            let listen: SocketAddrV4 =
                listen.parse().context("仮想 IPv4 またはポートが不正です")?;
            if !is_service_ip(*listen.ip()) || listen.port() == 0 {
                bail!(
                    "専用 IPv4 には 100.127.255.1〜100.127.255.254 とポート 1〜65535 を指定してください"
                );
            }
            EndpointListen::Dedicated(listen)
        };
        let target: SocketAddr = target
            .parse()
            .context("実宛先の IP またはポートが不正です")?;
        if target.port() == 0
            || target.ip().is_unspecified()
            || target.ip().is_multicast()
            || target.ip() == IpAddr::V4(Ipv4Addr::BROADCAST)
        {
            bail!("実宛先にはユニキャスト IP とポート 1〜65535 を指定してください");
        }
        Ok(Self { listen, target })
    }
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub control: String,
    pub control_key: Key,
    pub auth_key: Option<String>,
    pub require_registration: bool,
    pub hostname: String,
    pub key: KeyPair,
    pub udp_port: u16,
    pub bind_ip: Option<IpAddr>,
    pub mode: Mode,
    pub socks5: Option<SocketAddr>,
    pub dns: Option<SocketAddr>,
    pub dns_upstream: Option<SocketAddr>,
    pub serve: Vec<(u16, String)>,
    pub serve_udp: Vec<(u16, String)>,
    pub private_endpoints: Vec<PrivateEndpoint>,
    pub forwards: Vec<(SocketAddr, String, u16)>,
    pub forwards_udp: Vec<(SocketAddr, String, u16)>,
    pub advertise_routes: Vec<Ipv4Cidr>,
    pub advertise_exit: bool,
    /// As an exit node, also relay to this host's private networks.
    pub exit_allow_lan: bool,
    pub exit_node: Option<String>,
    pub upnp: bool,
    pub nat_pmp: Option<Ipv4Addr>,
    pub local_api: Option<SocketAddr>,
    /// Token local API clients must present (see `apiauth`).
    pub local_api_token: String,
    /// Never use direct paths (always relay). For testing / strict networks.
    pub no_direct: bool,
    pub extra_endpoints: Vec<SocketAddr>,
    /// TUN mode: serve MagicDNS on <overlay ip>:53 and register it with the
    /// OS resolver (Windows NRPT / systemd-resolved) for the MagicDNS domain.
    pub os_dns: bool,
}

impl AgentConfig {
    pub fn new(control: &str, control_key: Key, key: KeyPair, hostname: &str) -> Self {
        AgentConfig {
            control: control.into(),
            control_key,
            auth_key: None,
            require_registration: false,
            hostname: hostname.into(),
            key,
            udp_port: 41641,
            bind_ip: None,
            mode: Mode::Userspace,
            socks5: Some(SocketAddr::from(([127, 0, 0, 1], 1055))),
            dns: Some(SocketAddr::from(([127, 0, 0, 1], 53535))),
            dns_upstream: None,
            serve: vec![],
            serve_udp: vec![],
            private_endpoints: vec![],
            forwards: vec![],
            forwards_udp: vec![],
            advertise_routes: vec![],
            advertise_exit: false,
            exit_allow_lan: false,
            exit_node: None,
            upnp: false,
            nat_pmp: None,
            local_api: Some(SocketAddr::from(([127, 0, 0, 1], 41112))),
            local_api_token: crate::apiauth::new_token(),
            no_direct: false,
            extra_endpoints: vec![],
            os_dns: true,
        }
    }
}

/// Status shared between tasks.
pub struct Shared {
    st: Mutex<Status>,
}

impl Shared {
    pub fn set(&self, f: impl FnOnce(&mut Status)) {
        f(&mut self.st.lock().unwrap());
    }
    pub fn snapshot(&self) -> Status {
        self.st.lock().unwrap().clone()
    }
}

/// A running agent.
pub struct Agent {
    pub udp: SocketAddr,
    pub socks5: Option<SocketAddr>,
    pub dns: Option<SocketAddr>,
    pub local_api: Option<SocketAddr>,
    pub forwards: Vec<SocketAddr>,
    pub forwards_udp: Vec<SocketAddr>,
    pub stack: Option<netstack::Netstack>,
    cmd: mpsc::Sender<Cmd>,
    ctl_out: mpsc::Sender<CtlOut>,
    engine: JoinHandle<()>,
    tasks: Vec<JoinHandle<()>>,
    portmap: Option<(watch::Sender<bool>, JoinHandle<()>)>,
}

impl Agent {
    pub async fn status(&self) -> Result<Status> {
        status(&self.cmd).await
    }

    pub async fn ping(&self, target: &str) -> Result<PingResult, String> {
        ping(&self.cmd, target).await
    }

    pub async fn logout(&self) {
        let _ = self.ctl_out.send(CtlOut::Logout).await;
    }

    /// Wait until the engine stops (removed / logged out).
    pub async fn wait(&mut self) {
        let _ = (&mut self.engine).await;
    }

    pub fn shutdown(&self) {
        if let Some((stop, _)) = &self.portmap {
            let _ = stop.send(true);
        }
        self.engine.abort();
        for t in &self.tasks {
            t.abort();
        }
    }

    pub async fn release_port_mapping(&mut self) {
        if let Some((stop, task)) = self.portmap.take() {
            let _ = stop.send(true);
            let _ = task.await;
        }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn status(cmd: &mpsc::Sender<Cmd>) -> Result<Status> {
    let (tx, rx) = oneshot::channel();
    cmd.send(Cmd::Status(tx))
        .await
        .ok()
        .context("エンジン停止")?;
    Ok(rx.await?)
}

async fn ping(cmd: &mpsc::Sender<Cmd>, target: &str) -> Result<PingResult, String> {
    let (tx, rx) = oneshot::channel();
    cmd.send(Cmd::Ping {
        target: target.into(),
        reply: tx,
    })
    .await
    .map_err(|_| "エンジン停止".to_string())?;
    rx.await.map_err(|_| "エンジン停止".to_string())?
}

pub async fn start(cfg: AgentConfig) -> Result<Agent> {
    if (cfg.advertise_exit || cfg.exit_node.is_some()) && cfg.mode != Mode::Userspace {
        bail!("出口ノードはユーザ空間モードの SOCKS5 / ポート転送で利用できます");
    }
    if cfg.advertise_exit && cfg.exit_node.is_some() {
        bail!("出口ノードの提供と利用は同時に指定できません");
    }
    if cfg
        .nat_pmp
        .is_some_and(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
    {
        bail!("NAT-PMP にはルータのユニキャスト IPv4 を指定してください");
    }
    if (cfg.upnp || cfg.nat_pmp.is_some())
        && (cfg.no_direct || cfg.bind_ip.is_some_and(|ip| ip.is_ipv6()))
    {
        bail!("ポートマッピングには IPv4 を使える直接通信が必要です");
    }
    if !cfg.private_endpoints.is_empty() && cfg.mode != Mode::Userspace {
        bail!("プライベートエンドポイントの提供にはユーザ空間モードが必要です");
    }
    let mut private_endpoints = HashMap::new();
    let mut serve: HashMap<_, _> = cfg.serve.iter().cloned().collect();
    let mut routes = cfg.advertise_routes.clone();
    for endpoint in &cfg.private_endpoints {
        let listen = match endpoint.listen {
            EndpointListen::Node(port) => {
                if serve.insert(port, endpoint.target.to_string()).is_some() {
                    bail!(
                        "ノード IP の TCP ポート {port} が --serve または --private-endpoint で重複しています"
                    );
                }
                continue;
            }
            EndpointListen::Dedicated(listen) => listen,
        };
        if private_endpoints.insert(listen, endpoint.target).is_some() {
            bail!("プライベートエンドポイント {} が重複しています", listen);
        }
        let route = Ipv4Cidr::new(*listen.ip(), 32);
        if !routes.contains(&route) {
            routes.push(route);
        }
    }

    let bind = SocketAddr::new(
        cfg.bind_ip
            .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
        cfg.udp_port,
    );
    let bind_udp = |port| {
        crate::underlay::udp(SocketAddr::new(bind.ip(), port)).or_else(|err| {
            if cfg.bind_ip.is_none() {
                crate::underlay::udp(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port))
            } else {
                Err(err)
            }
        })
    };
    let udp = match bind_udp(cfg.udp_port) {
        Ok(u) => u,
        Err(e) if cfg.udp_port != 0 => {
            warn!("UDP {bind} を使えません ({e}) → 空きポートを使います");
            bind_udp(0)?
        }
        Err(e) => return Err(e.into()),
    };
    let udp = Arc::new(udp);
    let udp_addr = udp.local_addr()?;
    let control_addrs: Vec<_> = tokio::net::lookup_host(&cfg.control)
        .await
        .with_context(|| format!("コントロールサーバ {} の名前解決に失敗", cfg.control))?
        .collect();

    let shared = Arc::new(Shared {
        st: Mutex::new(Status {
            connected: false,
            control: cfg.control.clone(),
            name: String::new(),
            fqdn: String::new(),
            ip: None,
            ip6: None,
            exit_node: None,
            key_expires: None,
            key: cfg.key.public,
            mode: match &cfg.mode {
                Mode::Userspace => "userspace".into(),
                Mode::Tun(n) => format!("tun ({n})"),
            },
            endpoints: vec![],
            peers: vec![],
            pending_routes: vec![],
            routes: vec![],
            prefix: None,
            socks5: None,
            dns: None,
            message: None,
        }),
    });

    let (ctl_out_tx, ctl_out_rx) = mpsc::channel(2048);
    let (ctl_in_tx, ctl_in_rx) = mpsc::channel(2048);
    let (dev_in_tx, dev_in_rx) = mpsc::channel::<Vec<u8>>(4096); // engine → device
    let (dev_out_tx, dev_out_rx) = mpsc::channel::<Vec<u8>>(4096); // device → engine
    let (cmd_tx, cmd_rx) = mpsc::channel(64);
    let (nm_tx, mut nm_rx) = watch::channel(None);
    let mut tasks = Vec::new();

    let mut socks_addr = None;
    let mut dns_addr = None;
    let mut fwd_addrs = vec![];
    let mut udp_fwd_addrs = vec![];
    let mut stack_handle = None;
    match &cfg.mode {
        Mode::Userspace => {
            let stack = netstack::start(
                netstack::StackConfig {
                    serve,
                    serve_udp: cfg.serve_udp.iter().cloned().collect(),
                    private_endpoints,
                    exit_node: cfg.exit_node.clone(),
                    exit_allow_lan: cfg.exit_allow_lan,
                },
                nm_rx.clone(),
                dev_in_rx,
                dev_out_tx,
            );
            if let Some(a) = cfg.socks5 {
                let l = TcpListener::bind(a)
                    .await
                    .with_context(|| format!("SOCKS5 {a} を待受できません"))?;
                socks_addr = Some(l.local_addr()?);
                tasks.push(tokio::spawn(socks::serve_socks5(
                    l,
                    stack.clone(),
                    nm_rx.clone(),
                )));
            }
            for (listen, host, port) in &cfg.forwards {
                let l = TcpListener::bind(listen)
                    .await
                    .with_context(|| format!("転送元 {listen} を待受できません"))?;
                fwd_addrs.push(l.local_addr()?);
                tasks.push(tokio::spawn(socks::serve_forward(
                    l,
                    host.clone(),
                    *port,
                    stack.clone(),
                    nm_rx.clone(),
                )));
            }
            for (listen, host, port) in &cfg.forwards_udp {
                let socket = UdpSocket::bind(listen)
                    .await
                    .with_context(|| format!("UDP 転送元 {listen} を待受できません"))?;
                udp_fwd_addrs.push(socket.local_addr()?);
                tasks.push(tokio::spawn(socks::serve_udp_forward(
                    socket,
                    host.clone(),
                    *port,
                    stack.clone(),
                    nm_rx.clone(),
                )));
            }
            stack_handle = Some(stack);
        }
        Mode::Tun(name) => {
            if !cfg.serve.is_empty() || !cfg.serve_udp.is_empty() || !cfg.forwards.is_empty() {
                warn!("TUN モードでは --serve / --forward は不要です (カーネルが直接通信します)");
            }
            tun::start(
                name,
                nm_rx.clone(),
                dev_out_tx,
                dev_in_rx,
                cfg.dns_upstream,
                cfg.os_dns,
            )?;
        }
    }
    if let Some(a) = cfg.dns {
        let s = UdpSocket::bind(a)
            .await
            .with_context(|| format!("MagicDNS {a} を待受できません"))?;
        dns_addr = Some(s.local_addr()?);
        tasks.push(tokio::spawn(magicdns::serve(
            s,
            nm_rx.clone(),
            cfg.dns_upstream,
        )));
    }
    shared.set(|s| {
        s.socks5 = socks_addr.map(|a| a.to_string());
        s.dns = dns_addr.map(|a| a.to_string());
    });

    let io = EngineIo {
        udp: udp.clone(),
        ctl_out: ctl_out_tx.clone(),
        ctl_in: ctl_in_rx,
        dev_tx: dev_in_tx,
        dev_rx: dev_out_rx,
        cmd_rx,
        netmap_tx: nm_tx,
    };
    let engine = Engine::new(
        cfg.key.clone(),
        &io,
        shared.clone(),
        cfg.no_direct,
        control_addrs,
        cfg.extra_endpoints.clone(),
        cfg.exit_node.clone(),
    );
    let engine = tokio::spawn(engine.run(io));

    let (first_tx, first_rx) = oneshot::channel();
    let ccfg = control_client::ClientCfg {
        control: cfg.control.clone(),
        server_key: cfg.control_key,
        kp: cfg.key.clone(),
        auth_key: cfg.auth_key.clone(),
        hostname: cfg.hostname.clone(),
        routes,
        advertise_exit: cfg.advertise_exit,
    };
    tasks.push(tokio::spawn(control_client::run(
        ccfg,
        shared.clone(),
        ctl_in_tx,
        ctl_out_rx,
        Some(first_tx),
    )));

    let mut api_addr = None;
    if let Some(a) = cfg.local_api {
        match TcpListener::bind(a).await {
            Ok(l) => {
                api_addr = Some(l.local_addr()?);
                tasks.push(tokio::spawn(local_api(
                    l,
                    cfg.local_api_token.clone(),
                    cmd_tx.clone(),
                    ctl_out_tx.clone(),
                )));
            }
            Err(e) => warn!("ローカル API {a} を待受できません: {e}"),
        }
    }

    let agent = Agent {
        udp: udp_addr,
        socks5: socks_addr,
        dns: dns_addr,
        local_api: api_addr,
        forwards: fwd_addrs,
        forwards_udp: udp_fwd_addrs,
        stack: stack_handle,
        cmd: cmd_tx,
        ctl_out: ctl_out_tx,
        engine,
        tasks,
        portmap: None,
    };
    let registration = async {
        first_rx
            .await
            .context("コントロールクライアントが停止しました")?
            .map_err(anyhow::Error::msg)?;
        nm_rx
            .wait_for(Option::is_some)
            .await
            .context("初回ネットワークマップを反映できません")?;
        anyhow::Ok(())
    };
    match tokio::time::timeout(Duration::from_secs(15), registration).await {
        Ok(result) => {
            result?;
            info!("ネットワークに参加しました");
        }
        Err(_) if cfg.require_registration => bail!("新しいノード鍵の登録がタイムアウトしました"),
        Err(_) => warn!("コントロールサーバに接続できていません (バックグラウンドで再試行します)"),
    }
    let mut agent = agent;
    if cfg.upnp || cfg.nat_pmp.is_some() {
        let (stop, stop_rx) = watch::channel(false);
        let request = portmap::Request {
            upnp: cfg.upnp,
            nat_pmp: cfg.nat_pmp,
            local: match cfg.bind_ip {
                Some(IpAddr::V4(ip)) => Some(ip),
                _ => None,
            },
            port: udp_addr.port(),
        };
        let task = tokio::spawn(portmap::run(request, agent.cmd.clone(), stop_rx));
        agent.portmap = Some((stop, task));
    }
    Ok(agent)
}

async fn local_api(
    l: TcpListener,
    token: String,
    cmd: mpsc::Sender<Cmd>,
    ctl: mpsc::Sender<CtlOut>,
) {
    loop {
        let Ok((s, peer)) = l.accept().await else {
            continue;
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let (cmd, ctl, token) = (cmd.clone(), ctl.clone(), token.clone());
        tokio::spawn(async move {
            let _ = local_conn(s, &token, cmd, ctl).await;
        });
    }
}

async fn local_conn(
    s: TcpStream,
    token: &str,
    cmd: mpsc::Sender<Cmd>,
    ctl: mpsc::Sender<CtlOut>,
) -> Result<()> {
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    // any local process can connect: only the token holder may go on
    if let Err(e) = crate::apiauth::check_hello(&mut r, token).await {
        w.write_all(format!("{}\n", json!({"error": format!("{e:#}")})).as_bytes())
            .await?;
        return Ok(());
    }
    while let Some(line) = crate::apiauth::read_line(&mut r).await? {
        let req: LocalReq = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                // Anything that is not our JSON (an HTTP request from a web
                // page, say) ends the connection: a request body must never
                // be read as a later command.
                w.write_all(format!("{}\n", json!({"error": e.to_string()})).as_bytes())
                    .await?;
                return Ok(());
            }
        };
        match req {
            LocalReq::Status => {
                let st = status(&cmd).await?;
                w.write_all(format!("{}\n", serde_json::to_string(&st)?).as_bytes())
                    .await?;
            }
            LocalReq::Ping { target, count } => {
                for i in 0..count.max(1) {
                    let line = match ping(&cmd, &target).await {
                        Ok(r) => {
                            json!({"name": r.name, "ip": r.ip.to_string(), "via": r.via, "rtt_ms": r.rtt.as_secs_f64() * 1000.0})
                        }
                        Err(e) => json!({"error": e}),
                    };
                    w.write_all(format!("{line}\n").as_bytes()).await?;
                    if i + 1 < count {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
                w.write_all(b"{\"done\":true}\n").await?;
            }
            LocalReq::Logout => {
                let _ = ctl.send(CtlOut::Logout).await;
                w.write_all(b"{\"ok\":true}\n").await?;
            }
        }
    }
    Ok(())
}

/// Send a request to a running agent's local API and return the lines.
pub async fn local_request(
    addr: SocketAddr,
    token: &str,
    req: &LocalReq,
    mut on_line: impl FnMut(serde_json::Value) -> bool,
) -> Result<()> {
    let s = TcpStream::connect(addr).await.with_context(|| {
        format!("ローカル API {addr} に接続できません (esdn up は起動していますか?)")
    })?;
    let (r, mut w) = s.into_split();
    let msg = format!(
        "{}{}\n",
        crate::apiauth::hello(token),
        serde_json::to_string(req)?
    );
    w.write_all(msg.as_bytes()).await?;
    let mut lines = BufReader::new(r).lines();
    while let Some(l) = lines.next_line().await? {
        let v: serde_json::Value = serde_json::from_str(&l)?;
        if let Some(e) = v.get("error").and_then(|e| e.as_str())
            && e.contains("トークン")
        {
            bail!("{e}");
        }
        if !on_line(v) {
            break;
        }
    }
    Ok(())
}
