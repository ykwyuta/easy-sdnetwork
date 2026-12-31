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

use super::udp;
use crate::private_endpoint::is_service_ip;
use crate::wire::{self, OVERLAY_MSS};
use netsim_core::SimTime;
use netsim_core::packet::{IcmpPacket, IpPayload, TcpFlags, TcpSegment, UdpDatagram};
use netsim_core::tcp::{ConnKey, TcpConn, TcpEvent, reset_for};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tracing::{debug, trace};

/// Unacknowledged bytes a connection may hold before reading from the local
/// socket pauses (send-side back-pressure).
const SEND_BUDGET: usize = 512 * 1024;
/// Received bytes not yet written to the local socket. The advertised TCP
/// window shrinks as this fills, so a well-behaved sender pauses; a sender
/// that ignores the window and overruns MAX_UNREAD is reset.
const RCV_BUF: usize = netsim_core::tcp::RCV_BUF;
const MAX_UNREAD: usize = 4 * RCV_BUF;
/// Open overlay TCP connections, and connections being dialed for peers.
const MAX_CONNS: usize = 4096;
const MAX_DIALING: usize = 256;

#[derive(Clone, Debug, Default)]
pub struct StackConfig {
    /// overlay port → local target ("127.0.0.1:8000")
    pub serve: HashMap<u16, String>,
    pub serve_udp: HashMap<u16, String>,
    pub private_endpoints: HashMap<SocketAddrV4, SocketAddr>,
    pub exit_node: Option<String>,
    /// As an exit node, also relay to private / LAN addresses of this
    /// host's networks (off by default: an exit node is for the internet).
    pub exit_allow_lan: bool,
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
        dst: IpAddr,
        port: u16,
        reply: oneshot::Sender<Result<AppConn, String>>,
    },
    Data(ConnKey, Vec<u8>),
    /// The application drained received data: the window may reopen.
    Drained(ConnKey),
    Eof(ConnKey),
    Abort(ConnKey),
    Dialed {
        key: ConnKey,
        syn: TcpSegment,
        res: std::io::Result<TcpStream>,
    },
    OpenUdp {
        remote: SocketAddr,
        reply: oneshot::Sender<Option<UdpConn>>,
    },
    SendUdp {
        port: u16,
        id: u64,
        data: Vec<u8>,
    },
    UdpReply {
        key: udp::Tuple,
        id: u64,
        data: Vec<u8>,
    },
    CloseRelay {
        key: udp::Tuple,
        id: u64,
    },
}

pub(crate) struct UdpConn {
    port: u16,
    id: u64,
    pub recv: mpsc::Receiver<Vec<u8>>,
    ev: mpsc::Sender<Ev>,
}

impl UdpConn {
    pub(crate) async fn send(&self, data: Vec<u8>) -> bool {
        data.len() <= udp::MAX_PAYLOAD
            && self
                .ev
                .send(Ev::SendUdp {
                    port: self.port,
                    id: self.id,
                    data,
                })
                .await
                .is_ok()
    }
}

struct ClientUdp {
    id: u64,
    local: IpAddr,
    remote: SocketAddr,
    reply: mpsc::Sender<Vec<u8>>,
}

struct RelayUdp {
    id: u64,
    input: mpsc::Sender<Vec<u8>>,
}

/// Application side of an overlay TCP connection.
pub struct AppConn {
    key: ConnKey,
    rx: mpsc::UnboundedReceiver<ToApp>,
    budget: Arc<Semaphore>,
    unread: Arc<AtomicUsize>,
    ev: mpsc::Sender<Ev>,
}

struct Conn {
    tcp: TcpConn,
    app: mpsc::UnboundedSender<ToApp>,
    budget: Arc<Semaphore>,
    /// Bytes handed to the application and not yet written out; this bounds
    /// what `app` (unbounded) can hold.
    unread: Arc<AtomicUsize>,
    connect_reply: Option<oneshot::Sender<Result<AppConn, String>>>,
    /// Pending AppConn handed out once the handshake completes.
    app_side: Option<AppConn>,
}

/// Handle used by SOCKS5 / port forwards.
#[derive(Clone)]
pub struct Netstack {
    ev: mpsc::Sender<Ev>,
    pub(crate) exit_node: Option<String>,
}

impl Netstack {
    pub(crate) async fn open_udp(&self, remote: SocketAddr) -> Option<UdpConn> {
        let (tx, rx) = oneshot::channel();
        self.ev.send(Ev::OpenUdp { remote, reply: tx }).await.ok()?;
        rx.await.ok()?
    }
    /// Open a TCP connection into the overlay.
    pub async fn connect(&self, dst: IpAddr, port: u16) -> Result<AppConn, String> {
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
    let exit_node = cfg.exit_node.clone();
    let st = Stack {
        cfg,
        netmap,
        out: outbound,
        ev_tx: ev_tx.clone(),
        conns: HashMap::new(),
        dialing: HashSet::new(),
        udp_clients: HashMap::new(),
        udp_relays: HashMap::new(),
        next_udp_flow: 0,
        start: Instant::now(),
        ip_id: 0,
    };
    tokio::spawn(st.run(inbound, ev_rx));
    Netstack {
        ev: ev_tx,
        exit_node,
    }
}

struct Stack {
    cfg: StackConfig,
    netmap: watch::Receiver<Option<Arc<crate::proto::NetMap>>>,
    out: mpsc::Sender<Vec<u8>>,
    ev_tx: mpsc::Sender<Ev>,
    conns: HashMap<ConnKey, Conn>,
    dialing: HashSet<ConnKey>,
    udp_clients: HashMap<u16, ClientUdp>,
    udp_relays: HashMap<udp::Tuple, RelayUdp>,
    next_udp_flow: u64,
    start: Instant,
    ip_id: u16,
}

fn local_address(map: Option<&crate::proto::NetMap>, addr: IpAddr) -> bool {
    map.is_some_and(|m| {
        Some(addr) == Some(m.me.ip.into()) || Some(addr) == m.me.ip6.map(IpAddr::V6)
    })
}

/// Addresses a subnet router never dials for a peer, whatever routes were
/// approved: its own loopback (local services such as the agent's API), link
/// local (cloud metadata), and addresses that are not one host.
fn dialable(ip: Ipv4Addr) -> bool {
    !(ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.octets()[0] == 0)
}

fn routed_address(map: Option<&crate::proto::NetMap>, addr: IpAddr, exit_lan: bool) -> bool {
    map.is_some_and(|m| {
        let subnet = if let IpAddr::V4(v4) = addr {
            dialable(v4)
                && m.me
                    .routes
                    .iter()
                    .any(|route| crate::private_endpoint::route_matches(route, v4))
        } else {
            false
        };
        subnet
            || (m.me.exit
                && crate::ipv6::exit_destination(addr, m.prefix)
                && (exit_lan || !crate::ipv6::lan_address(addr)))
    })
}

fn tcp_mss(addr: IpAddr) -> usize {
    if addr.is_ipv6() {
        OVERLAY_MSS - 20
    } else {
        OVERLAY_MSS
    }
}

impl Stack {
    fn now(&self) -> SimTime {
        self.start.elapsed().as_micros() as SimTime
    }

    fn my_ip(&self, family: IpAddr) -> Option<IpAddr> {
        let map = self.netmap.borrow();
        let me = &map.as_ref()?.me;
        match family {
            IpAddr::V4(_) => Some(me.ip.into()),
            IpAddr::V6(_) => me.ip6.map(IpAddr::V6),
        }
    }

    fn close_revoked_endpoints(&mut self) {
        let approved = self.netmap.borrow().clone();
        let exit_lan = self.cfg.exit_allow_lan;
        self.conns.retain(|key, conn| {
            let revoked = !local_address(approved.as_deref(), key.0)
                && !routed_address(approved.as_deref(), key.0, exit_lan);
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
                    let map = self.netmap.borrow();
                    let exit_lan = self.cfg.exit_allow_lan;
                    self.udp_relays.retain(|(local, _), _| {
                        local_address(map.as_deref(), local.ip())
                            || routed_address(map.as_deref(), local.ip(), exit_lan)
                    });
                },
                _ = tick.tick() => self.poll_all(),
            }
        }
    }

    fn emit(&mut self, src: IpAddr, dst: IpAddr, payload: IpPayload) {
        self.ip_id = self.ip_id.wrapping_add(1);
        if let Some(bytes) = wire::encode_ip(wire::IpPacket { src, dst, payload }, self.ip_id) {
            let _ = self.out.try_send(bytes);
        }
    }

    fn emit_seg(&mut self, key: &ConnKey, seg: TcpSegment) {
        self.emit(key.0, key.2, IpPayload::Tcp(seg));
    }

    fn on_packet(&mut self, b: &[u8]) {
        let Some(p) = wire::decode_ip(b) else {
            return;
        };
        let Some(me) = self.my_ip(p.dst) else { return };
        let local = p.dst == me;
        if !local
            && !routed_address(
                self.netmap.borrow().as_deref(),
                p.dst,
                self.cfg.exit_allow_lan,
            )
        {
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
            IpPayload::Udp(datagram) => self.on_udp(p.src, p.dst, datagram),
            _ => {}
        }
    }

    fn on_udp(&mut self, src: IpAddr, dst: IpAddr, datagram: UdpDatagram) {
        let (source, local) = (
            SocketAddr::new(src, datagram.src_port),
            SocketAddr::new(dst, datagram.dst_port),
        );
        if datagram.payload.len() > udp::MAX_PAYLOAD || source.port() == 0 || local.port() == 0 {
            return;
        }
        if let Some(session) = self.udp_clients.get(&local.port()) {
            if session.remote == source && session.local == dst {
                let _ = session.reply.try_send(datagram.payload);
            }
            return;
        }
        let key = (local, source);
        if let Some(relay) = self.udp_relays.get(&key) {
            let _ = relay.input.try_send(datagram.payload);
            return;
        }
        if self.udp_relays.len() >= udp::MAX_FLOWS {
            return;
        }
        let target = if Some(dst) == self.my_ip(dst) {
            self.cfg.serve_udp.get(&local.port()).cloned()
        } else if matches!(dst, IpAddr::V4(ip) if is_service_ip(ip)) {
            None
        } else {
            Some(local.to_string())
        };
        let Some(target) = target else { return };
        let (tx, rx) = mpsc::channel(32);
        let _ = tx.try_send(datagram.payload);
        self.next_udp_flow += 1;
        let id = self.next_udp_flow;
        self.udp_relays.insert(key, RelayUdp { id, input: tx });
        let ev = self.ev_tx.clone();
        tokio::spawn(async move {
            udp::relay(target, rx, |data| {
                !matches!(
                    ev.try_send(Ev::UdpReply { key, id, data }),
                    Err(mpsc::error::TrySendError::Closed(_))
                )
            })
            .await;
            let _ = ev.send(Ev::CloseRelay { key, id }).await;
        });
    }

    fn on_tcp(&mut self, src: IpAddr, dst: IpAddr, seg: TcpSegment) {
        let key: ConnKey = (dst, seg.dst_port, src, seg.src_port);
        let now = self.now();
        if let Some(c) = self.conns.get_mut(&key) {
            sync_window(c);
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
        if self.conns.len() >= MAX_CONNS || self.dialing.len() >= MAX_DIALING {
            debug!(
                "接続数の上限: {src}:{} → {dst}:{} を拒否",
                seg.src_port, seg.dst_port
            );
            if let Some(r) = reset_for(&seg) {
                self.emit_seg(&key, r);
            }
            return;
        }
        let me = self.my_ip(dst);
        let target = if Some(dst) == me {
            self.cfg.serve.get(&seg.dst_port).cloned()
        } else if let IpAddr::V4(dst) = dst
            && is_service_ip(dst)
        {
            self.cfg
                .private_endpoints
                .get(&SocketAddrV4::new(dst, seg.dst_port))
                .map(SocketAddr::to_string)
        } else {
            Some(SocketAddr::new(dst, seg.dst_port).to_string())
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
        let unread = Arc::new(AtomicUsize::new(0));
        self.conns.insert(
            key,
            Conn {
                tcp,
                app: app_tx,
                budget: budget.clone(),
                unread: unread.clone(),
                connect_reply: None,
                app_side: None,
            },
        );
        AppConn {
            key,
            rx: app_rx,
            budget,
            unread,
            ev: self.ev_tx.clone(),
        }
    }

    fn on_event(&mut self, e: Ev) {
        let now = self.now();
        match e {
            Ev::OpenUdp { remote, reply } => {
                self.udp_clients.retain(|_, c| !c.reply.is_closed());
                let conn = self.my_ip(remote.ip()).and_then(|local| {
                    if self.udp_clients.len() >= udp::MAX_FLOWS {
                        return None;
                    }
                    let start = rand::random::<u16>() % 16384;
                    let port = (0..16384).map(|i| 49152 + (start + i) % 16384).find(|p| {
                        !self.udp_clients.contains_key(p) && !self.cfg.serve_udp.contains_key(p)
                    })?;
                    let (tx, rx) = mpsc::channel(32);
                    self.next_udp_flow += 1;
                    let id = self.next_udp_flow;
                    self.udp_clients.insert(
                        port,
                        ClientUdp {
                            id,
                            local,
                            remote,
                            reply: tx,
                        },
                    );
                    Some(UdpConn {
                        port,
                        id,
                        recv: rx,
                        ev: self.ev_tx.clone(),
                    })
                });
                let _ = reply.send(conn);
            }
            Ev::SendUdp { port, id, data } => {
                if let Some(c) = self
                    .udp_clients
                    .get(&port)
                    .filter(|c| c.id == id && !c.reply.is_closed())
                {
                    self.emit(
                        c.local,
                        c.remote.ip(),
                        IpPayload::Udp(UdpDatagram {
                            src_port: port,
                            dst_port: c.remote.port(),
                            payload: data,
                        }),
                    );
                }
            }
            Ev::UdpReply {
                key: (local, remote),
                id,
                data,
            } => {
                if self
                    .udp_relays
                    .get(&(local, remote))
                    .is_some_and(|flow| flow.id == id)
                {
                    self.emit(
                        local.ip(),
                        remote.ip(),
                        IpPayload::Udp(UdpDatagram {
                            src_port: local.port(),
                            dst_port: remote.port(),
                            payload: data,
                        }),
                    );
                }
            }
            Ev::CloseRelay { key, id } => {
                if self.udp_relays.get(&key).is_some_and(|flow| flow.id == id) {
                    self.udp_relays.remove(&key);
                }
            }
            Ev::Connect { dst, port, reply } => {
                let Some(me) = self.my_ip(dst) else {
                    let _ = reply.send(Err("まだネットワークに参加していません".into()));
                    return;
                };
                let lport = loop {
                    let p: u16 = 49152 + rand::random::<u16>() % 16384;
                    if !self
                        .conns
                        .keys()
                        .any(|k| k.1 == p && k.2 == dst && k.3 == port)
                    {
                        break p;
                    }
                };
                let key: ConnKey = (me, lport, dst, port);
                let (tcp, syn) = TcpConn::connect(key, rand::random(), now, tcp_mss(dst));
                let app = self.new_conn(key, tcp);
                let c = self.conns.get_mut(&key).unwrap();
                c.connect_reply = Some(reply);
                c.app_side = Some(app);
                self.emit_seg(&key, syn);
            }
            Ev::Dialed { key, syn, res } => {
                self.dialing.remove(&key);
                let dst = key.0;
                if Some(dst) != self.my_ip(dst)
                    && !routed_address(
                        self.netmap.borrow().as_deref(),
                        dst,
                        self.cfg.exit_allow_lan,
                    )
                {
                    return;
                }
                match res {
                    Ok(stream) => {
                        let (tcp, synack) =
                            TcpConn::accept(key, rand::random(), &syn, now, tcp_mss(dst));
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
            Ev::Drained(key) => {
                if let Some(c) = self.conns.get_mut(&key)
                    && c.tcp.state == netsim_core::tcp::TcpState::Established
                {
                    sync_window(c);
                    let update = window_update(&c.tcp);
                    self.emit_seg(&key, update);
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
                    let unread = c.unread.fetch_add(d.len(), Ordering::AcqRel) + d.len();
                    if unread > MAX_UNREAD {
                        // the sender ignores our window: drop the connection
                        // rather than buffer without bound
                        debug!("受信ウィンドウを超えて送られたため切断: {key:?}");
                        let _ = c.app.send(ToApp::Reset);
                        let r = c.tcp.rst();
                        self.conns.remove(key);
                        self.emit_seg(key, r);
                        return;
                    }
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
            sync_window(c);
            let (segs, evs) = c.tcp.poll(now);
            for s in segs {
                self.emit_seg(&key, s);
            }
            self.handle_events(&key, evs);
        }
    }
}

/// Advertise only the receive space the application has not yet used.
fn sync_window(c: &mut Conn) {
    c.tcp.rcv_buf = RCV_BUF.saturating_sub(c.unread.load(Ordering::Acquire));
}

/// A bare ACK that carries the current window.
fn window_update(tcp: &TcpConn) -> TcpSegment {
    TcpSegment {
        src_port: tcp.key.1,
        dst_port: tcp.key.3,
        seq: tcp
            .snd_una
            .wrapping_add(tcp.sent as u32)
            .wrapping_add(tcp.fin_sent as u32),
        ack: tcp.rcv_nxt,
        flags: TcpFlags(TcpFlags::ACK),
        window: tcp.rcv_buf.min(65535) as u16,
        mss: None,
        payload: vec![],
    }
}

/// Shovel bytes between a local socket and an overlay connection.
pub async fn pipe(stream: TcpStream, conn: AppConn) {
    let AppConn {
        key,
        mut rx,
        budget,
        unread,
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
                let before = unread.fetch_sub(d.len(), Ordering::AcqRel);
                // the window had (nearly) closed and now has room again:
                // tell the sender instead of waiting for its persist probe
                if before > RCV_BUF / 2 && before - d.len() <= RCV_BUF / 2 {
                    let _ = ev.send(Ev::Drained(key)).await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;
    use crate::proto::{NetMap, PeerInfo};
    use netsim_core::Ipv4Cidr;

    #[test]
    fn a_subnet_router_never_dials_its_own_loopback() {
        let route = |s: &str| s.parse::<Ipv4Cidr>().unwrap();
        let me = PeerInfo {
            key: KeyPair::generate().public,
            name: "router".into(),
            fqdn: "router.esdn".into(),
            ip: Ipv4Addr::new(100, 64, 0, 1),
            ip6: None,
            exit: false,
            endpoints: vec![],
            routes: vec![route("0.0.0.0/1"), route("128.0.0.0/1")],
            tags: vec![],
            os: "test".into(),
            online: true,
            last_seen: 0,
            key_expires: None,
        };
        let map = NetMap {
            me,
            peers: vec![],
            domain: "esdn".into(),
            prefix: route("100.64.0.0/10"),
            packet_filter: vec![],
            packet_filter6: vec![],
            pending_routes: vec![],
        };
        let routed = |ip: &str| routed_address(Some(&map), ip.parse().unwrap(), false);
        assert!(routed("192.168.1.10"));
        assert!(routed("10.0.0.1"));
        for ip in [
            "127.0.0.1",
            "127.1.2.3",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            assert!(!routed(ip), "{ip} must not be dialed");
        }

        // an exit node relays to the internet, not to its own LAN
        let mut exit = map.clone();
        exit.me.routes.clear();
        exit.me.exit = true;
        let via_exit = |ip: &str, lan| routed_address(Some(&exit), ip.parse().unwrap(), lan);
        assert!(via_exit("93.184.216.34", false));
        assert!(via_exit("2001:db8::1", false));
        for ip in [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.5.5",
            "100.100.1.1",
            "fd00::1",
            "127.0.0.1",
        ] {
            assert!(!via_exit(ip, false), "{ip} reached through the exit node");
        }
        assert!(via_exit("192.168.1.1", true), "--exit-node-allow-lan");
        assert!(!via_exit("127.0.0.1", true));
    }
}
