//! Userspace TCP/IP stack ("netstack" mode) built on yy-network's
//! `netsim-core`: its TCP state machine (handshake, sliding window, NewReno
//! congestion control, RTO, delayed ACK, persist timer) and its packet model
//! run here against real overlay traffic instead of a simulated wire.
//!
//! It needs no privileges and no TUN driver, so it works the same on
//! Windows, macOS and Linux:
//!
//! * inbound: answers ICMP echo, accepts TCP for `--serve` ports and for
//!   approved private endpoints and advertised subnet routes, and proxies
//!   each connection to a real socket;
//! * outbound: SOCKS5 / port forwards open TCP connections into the overlay.

use crate::private_endpoint::is_service_ip;
use crate::wire::{self, OVERLAY_MSS};
use netsim_core::packet::{IcmpPacket, IpPayload, Ipv4Packet, TcpFlags, TcpSegment};
use netsim_core::tcp::{ConnKey, TcpConn, TcpEvent, reset_for};
use netsim_core::{Ipv4Cidr, SimTime};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tracing::{debug, trace};

/// Unacknowledged bytes a connection may hold before reading from the local
/// socket pauses (send-side back-pressure).
const SEND_BUDGET: usize = 512 * 1024;

#[derive(Clone, Debug, Default)]
pub struct StackConfig {
    /// overlay port → local target ("127.0.0.1:8000")
    pub serve: HashMap<u16, String>,
    /// Proxy inbound TCP whose destination lies in these routes to the real
    /// destination (subnet router).
    pub subnet_routes: Vec<Ipv4Cidr>,
    pub private_endpoints: HashMap<SocketAddrV4, SocketAddr>,
}

/// Data from the stack to the application side of a connection.
#[derive(Debug)]
pub enum ToApp {
    Data(Vec<u8>),
    Eof,
    Reset,
}

enum Ev {
    Connect {
        dst: Ipv4Addr,
        port: u16,
        reply: oneshot::Sender<Result<AppConn, String>>,
    },
    Data(ConnKey, Vec<u8>),
    Eof(ConnKey),
    Abort(ConnKey),
    Dialed {
        key: ConnKey,
        syn: TcpSegment,
        res: std::io::Result<TcpStream>,
    },
}

/// Application side of an overlay TCP connection.
pub struct AppConn {
    key: ConnKey,
    rx: mpsc::UnboundedReceiver<ToApp>,
    budget: Arc<Semaphore>,
    ev: mpsc::Sender<Ev>,
}

struct Conn {
    tcp: TcpConn,
    app: mpsc::UnboundedSender<ToApp>,
    budget: Arc<Semaphore>,
    connect_reply: Option<oneshot::Sender<Result<AppConn, String>>>,
    /// Pending AppConn handed out once the handshake completes.
    app_side: Option<AppConn>,
}

/// Handle used by SOCKS5 / port forwards.
#[derive(Clone)]
pub struct Netstack {
    ev: mpsc::Sender<Ev>,
}

impl Netstack {
    /// Open a TCP connection into the overlay.
    pub async fn connect(&self, dst: Ipv4Addr, port: u16) -> Result<AppConn, String> {
        let (tx, rx) = oneshot::channel();
        self.ev
            .send(Ev::Connect {
                dst,
                port,
                reply: tx,
            })
            .await
            .map_err(|_| "netstack 停止".to_string())?;
        match tokio::time::timeout(Duration::from_secs(20), rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("netstack 停止".into()),
            Err(_) => Err("接続タイムアウト".into()),
        }
    }
}

/// Start the stack. `inbound` receives packets from the engine, `outbound`
/// sends packets to it.
pub fn start(
    cfg: StackConfig,
    netmap: watch::Receiver<Option<Arc<crate::proto::NetMap>>>,
    inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::Sender<Vec<u8>>,
) -> Netstack {
    let (ev_tx, ev_rx) = mpsc::channel(4096);
    let st = Stack {
        cfg,
        netmap,
        out: outbound,
        ev_tx: ev_tx.clone(),
        conns: HashMap::new(),
        dialing: HashSet::new(),
        start: Instant::now(),
        ip_id: 0,
    };
    tokio::spawn(st.run(inbound, ev_rx));
    Netstack { ev: ev_tx }
}

struct Stack {
    cfg: StackConfig,
    netmap: watch::Receiver<Option<Arc<crate::proto::NetMap>>>,
    out: mpsc::Sender<Vec<u8>>,
    ev_tx: mpsc::Sender<Ev>,
    conns: HashMap<ConnKey, Conn>,
    dialing: HashSet<ConnKey>,
    start: Instant,
    ip_id: u16,
}

fn v4(ip: IpAddr) -> Ipv4Addr {
    match ip {
        IpAddr::V4(a) => a,
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    }
}

impl Stack {
    fn now(&self) -> SimTime {
        self.start.elapsed().as_micros() as SimTime
    }

    fn my_ip(&self) -> Option<Ipv4Addr> {
        self.netmap.borrow().as_ref().map(|m| m.me.ip)
    }

    fn private_route_approved(&self, dst: Ipv4Addr) -> bool {
        self.netmap
            .borrow()
            .as_ref()
            .is_some_and(|m| m.me.routes.contains(&Ipv4Cidr::new(dst, 32)))
    }

    fn close_revoked_endpoints(&mut self) {
        let approved = self.netmap.borrow().clone();
        self.conns.retain(|key, conn| {
            let addr = v4(key.0);
            let revoked = is_service_ip(addr)
                && approved.as_ref().is_none_or(|nm| {
                    addr != nm.me.ip && !nm.me.routes.contains(&Ipv4Cidr::new(addr, 32))
                });
            if revoked {
                let _ = conn.app.send(ToApp::Reset);
            }
            !revoked
        });
    }

    async fn run(mut self, mut inbound: mpsc::Receiver<Vec<u8>>, mut ev: mpsc::Receiver<Ev>) {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                p = inbound.recv() => match p { Some(p) => self.on_packet(&p), None => return },
                e = ev.recv() => match e { Some(e) => self.on_event(e), None => return },
                changed = self.netmap.changed() => {
                    if changed.is_err() { return; }
                    self.close_revoked_endpoints();
                },
                _ = tick.tick() => self.poll_all(),
            }
        }
    }

    fn emit(&mut self, src: Ipv4Addr, dst: Ipv4Addr, payload: IpPayload) {
        self.ip_id = self.ip_id.wrapping_add(1);
        let mut p = Ipv4Packet::new(src, dst, payload);
        p.id = self.ip_id;
        p.df = true;
        let _ = self.out.try_send(p.encode());
    }

    fn emit_seg(&mut self, key: &ConnKey, seg: TcpSegment) {
        self.emit(v4(key.0), v4(key.2), IpPayload::Tcp(seg));
    }

    fn on_packet(&mut self, b: &[u8]) {
        let Some(p) = wire::decode_ipv4(b) else {
            return;
        };
        let Some(me) = self.my_ip() else { return };
        let local = p.dst == me;
        if !local && is_service_ip(p.dst) {
            if !self.private_route_approved(p.dst) {
                return;
            }
        } else if !local && !self.cfg.subnet_routes.iter().any(|r| r.contains(p.dst)) {
            return;
        }
        match p.payload {
            IpPayload::Icmp(IcmpPacket::EchoRequest { id, seq, data }) if local => {
                self.emit(
                    p.dst,
                    p.src,
                    IpPayload::Icmp(IcmpPacket::EchoReply { id, seq, data }),
                );
            }
            IpPayload::Tcp(seg) => self.on_tcp(p.src, p.dst, seg),
            _ => {}
        }
    }

    fn on_tcp(&mut self, src: Ipv4Addr, dst: Ipv4Addr, seg: TcpSegment) {
        let key: ConnKey = (IpAddr::V4(dst), seg.dst_port, IpAddr::V4(src), seg.src_port);
        let now = self.now();
        if let Some(c) = self.conns.get_mut(&key) {
            let before = c.tcp.buf.len();
            let (segs, evs) = c.tcp.on_segment(&seg, now);
            let after = c.tcp.buf.len();
            if after < before {
                c.budget.add_permits(before - after);
            }
            for s in segs {
                self.emit_seg(&key, s);
            }
            self.handle_events(&key, evs);
            return;
        }
        let is_syn = seg.flags.has(TcpFlags::SYN) && !seg.flags.has(TcpFlags::ACK);
        if !is_syn {
            if let Some(r) = reset_for(&seg) {
                self.emit_seg(&key, r);
            }
            return;
        }
        if self.dialing.contains(&key) {
            return; // retransmitted SYN while we are still connecting
        }
        let me = self.my_ip();
        let target = if Some(dst) == me {
            self.cfg.serve.get(&seg.dst_port).cloned()
        } else if is_service_ip(dst) {
            self.cfg
                .private_endpoints
                .get(&SocketAddrV4::new(dst, seg.dst_port))
                .map(SocketAddr::to_string)
        } else {
            Some(SocketAddr::new(IpAddr::V4(dst), seg.dst_port).to_string())
        };
        let Some(target) = target else {
            trace!("{dst}:{} は公開されていません → RST", seg.dst_port);
            if let Some(r) = reset_for(&seg) {
                self.emit_seg(&key, r);
            }
            return;
        };
        debug!(
            "{src}:{} → {dst}:{} を {target} へ中継",
            seg.src_port, seg.dst_port
        );
        self.dialing.insert(key);
        let ev = self.ev_tx.clone();
        tokio::spawn(async move {
            let res =
                match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&target))
                    .await
                {
                    Ok(r) => r,
                    Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")),
                };
            let _ = ev.send(Ev::Dialed { key, syn: seg, res }).await;
        });
    }

    fn new_conn(&mut self, key: ConnKey, tcp: TcpConn) -> AppConn {
        let (app_tx, app_rx) = mpsc::unbounded_channel();
        let budget = Arc::new(Semaphore::new(SEND_BUDGET));
        self.conns.insert(
            key,
            Conn {
                tcp,
                app: app_tx,
                budget: budget.clone(),
                connect_reply: None,
                app_side: None,
            },
        );
        AppConn {
            key,
            rx: app_rx,
            budget,
            ev: self.ev_tx.clone(),
        }
    }

    fn on_event(&mut self, e: Ev) {
        let now = self.now();
        match e {
            Ev::Connect { dst, port, reply } => {
                let Some(me) = self.my_ip() else {
                    let _ = reply.send(Err("まだネットワークに参加していません".into()));
                    return;
                };
                let lport = loop {
                    let p: u16 = 49152 + rand::random::<u16>() % 16384;
                    if !self
                        .conns
                        .keys()
                        .any(|k| k.1 == p && k.2 == IpAddr::V4(dst) && k.3 == port)
                    {
                        break p;
                    }
                };
                let key: ConnKey = (IpAddr::V4(me), lport, IpAddr::V4(dst), port);
                let (tcp, syn) = TcpConn::connect(key, rand::random(), now, OVERLAY_MSS);
                let app = self.new_conn(key, tcp);
                let c = self.conns.get_mut(&key).unwrap();
                c.connect_reply = Some(reply);
                c.app_side = Some(app);
                self.emit_seg(&key, syn);
            }
            Ev::Dialed { key, syn, res } => {
                self.dialing.remove(&key);
                let dst = v4(key.0);
                if is_service_ip(dst)
                    && Some(dst) != self.my_ip()
                    && !self.private_route_approved(dst)
                {
                    return;
                }
                match res {
                    Ok(stream) => {
                        let (tcp, synack) =
                            TcpConn::accept(key, rand::random(), &syn, now, OVERLAY_MSS);
                        let app = self.new_conn(key, tcp);
                        self.emit_seg(&key, synack);
                        tokio::spawn(pipe(stream, app));
                    }
                    Err(e) => {
                        debug!("中継先への接続に失敗: {e}");
                        if let Some(r) = reset_for(&syn) {
                            self.emit_seg(&key, r);
                        }
                    }
                }
            }
            Ev::Data(key, d) => {
                if let Some(c) = self.conns.get_mut(&key) {
                    c.tcp.write(&d);
                    let (segs, evs) = c.tcp.poll(now);
                    for s in segs {
                        self.emit_seg(&key, s);
                    }
                    self.handle_events(&key, evs);
                }
            }
            Ev::Eof(key) => {
                if let Some(c) = self.conns.get_mut(&key) {
                    c.tcp.close();
                }
            }
            Ev::Abort(key) => {
                if let Some(c) = self.conns.remove(&key)
                    && !c.tcp.is_closed()
                {
                    let r = c.tcp.rst();
                    self.emit_seg(&key, r);
                }
            }
        }
    }

    fn handle_events(&mut self, key: &ConnKey, evs: Vec<TcpEvent>) {
        for e in evs {
            let Some(c) = self.conns.get_mut(key) else {
                return;
            };
            match e {
                TcpEvent::Opened => {
                    if let (Some(r), Some(app)) = (c.connect_reply.take(), c.app_side.take())
                        && let Err(Ok(app)) = r.send(Ok(app))
                    {
                        // the requester went away
                        drop(app);
                        c.tcp.close();
                    }
                }
                TcpEvent::Data(d) => {
                    let _ = c.app.send(ToApp::Data(d));
                }
                TcpEvent::PeerClosed => {
                    let _ = c.app.send(ToApp::Eof);
                }
                TcpEvent::Reset => {
                    let _ = c.app.send(ToApp::Reset);
                    if let Some(r) = c.connect_reply.take() {
                        let _ = r.send(Err("接続が拒否されました".into()));
                    }
                    self.conns.remove(key);
                }
                TcpEvent::Closed => {
                    if let Some(r) = c.connect_reply.take() {
                        let _ = r.send(Err("接続が閉じられました".into()));
                    }
                    self.conns.remove(key);
                }
                TcpEvent::StateChange(..) | TcpEvent::Info(_) => {}
            }
        }
    }

    fn poll_all(&mut self) {
        let now = self.now();
        let keys: Vec<ConnKey> = self.conns.keys().copied().collect();
        for key in keys {
            let Some(c) = self.conns.get_mut(&key) else {
                continue;
            };
            let (segs, evs) = c.tcp.poll(now);
            for s in segs {
                self.emit_seg(&key, s);
            }
            self.handle_events(&key, evs);
        }
    }
}

/// Shovel bytes between a local socket and an overlay connection.
pub async fn pipe(stream: TcpStream, conn: AppConn) {
    let AppConn {
        key,
        mut rx,
        budget,
        ev,
    } = conn;
    stream.set_nodelay(true).ok();
    let (mut r, mut w) = stream.into_split();
    let ev2 = ev.clone();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match r.read(&mut buf).await {
                Ok(0) => {
                    let _ = ev2.send(Ev::Eof(key)).await;
                    return;
                }
                Ok(n) => n,
                Err(_) => {
                    let _ = ev2.send(Ev::Abort(key)).await;
                    return;
                }
            };
            match budget.acquire_many(n as u32).await {
                Ok(p) => p.forget(),
                Err(_) => return,
            }
            if ev2.send(Ev::Data(key, buf[..n].to_vec())).await.is_err() {
                return;
            }
        }
    });
    while let Some(m) = rx.recv().await {
        match m {
            ToApp::Data(d) => {
                if w.write_all(&d).await.is_err() {
                    let _ = ev.send(Ev::Abort(key)).await;
                    break;
                }
            }
            ToApp::Eof => {
                let _ = w.shutdown().await;
            }
            ToApp::Reset => break,
        }
    }
    // the overlay side is gone (closed or reset): stop reading too
    reader.abort();
}
