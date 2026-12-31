//! The data-plane engine ("magicsock"): sessions, NAT traversal and routing.
//!
//! * One UDP socket carries everything: Noise handshakes, encrypted
//!   transport messages and STUN.
//! * A session is created lazily when the first packet for a peer appears.
//!   The handshake is sent to every known endpoint of the peer *and* through
//!   the relay, so the first working path wins.
//! * Path discovery: encrypted pings are sent to all candidate endpoints;
//!   a pong proves a direct path. A `CallMeMaybe` through the relay makes the
//!   peer probe us at the same time, which opens the NAT pinholes on both
//!   sides (UDP hole punching). Traffic moves from the relay to the best
//!   direct path as soon as one answers, and falls back when it goes quiet.
//! * Inbound IP packets are checked against the sender's allowed IPs
//!   (cryptokey routing) and the ACL packet filter, with a stateful
//!   connection table for replies.

use super::Shared;
use crate::keys::{Key, KeyPair};
use crate::proto::{NetMap, PeerInfo, PeerStatus, Status};
use crate::replay::ReplayWindow;
use crate::stun;
use crate::wire::{self, FlowKey, Inner, Outer};
use netsim_core::Ipv4Cidr;
use netsim_core::acl::Acl;
use snow::StatelessTransportState;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, info, trace};

const HANDSHAKE_RETRY: Duration = Duration::from_secs(2);
const HANDSHAKE_GIVEUP: Duration = Duration::from_secs(20);
const REKEY_AFTER: Duration = Duration::from_secs(120);
const SESSION_MAX_AGE: Duration = Duration::from_secs(180);
const PATH_TRUST: Duration = Duration::from_millis(6500);
const HEARTBEAT: Duration = Duration::from_secs(2);
const CALLME_EVERY: Duration = Duration::from_secs(5);
const ACTIVE_FOR: Duration = Duration::from_secs(60);
const CONNTRACK_TTL: Duration = Duration::from_secs(300);
/// Upper bound on tracked connections, so a peer cannot grow the table
/// without limit by opening flows.
const MAX_CONNTRACK: usize = 65536;
/// How long the rest of a fragmented datagram may trail its first fragment.
const FRAGMENT_TTL: Duration = Duration::from_secs(30);
const MAX_FRAGMENTED_DATAGRAMS: usize = 4096;
const MAX_INIT_TS: usize = 65536;
/// Fragments that overtook their first fragment wait this long at most,
/// within these limits.
const FRAGMENT_WAIT: Duration = Duration::from_secs(2);
const MAX_WAITING_DATAGRAMS: usize = 256;
const MAX_FRAGMENTS_PER_DATAGRAM: usize = 64;
const MAX_WAITING_FRAGMENT_BYTES: usize = 1 << 20;

struct WaitingFragments {
    since: Instant,
    bytes: usize,
    frags: Vec<(u16, Vec<u8>)>,
}
/// A peer's CallMeMaybe starts at most one probe round per interval.
const CALLME_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// A fragmented datagram: (peer, src, dst, protocol, IP id).
type FragKey = (Key, Ipv4Addr, Ipv4Addr, u8, u16);
const MAX_QUEUE: usize = 128;
const MAX_CANDIDATES: usize = 16;

/// Messages from the control client.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum CtlIn {
    NetMap(NetMap),
    Relay(Key, Vec<u8>),
    Connected(bool),
    Error(String),
    Removed,
}

/// Messages to the control client.
#[derive(Debug)]
pub enum CtlOut {
    Relay(Key, Vec<u8>),
    Endpoints(Vec<SocketAddr>),
    Logout,
}

#[derive(Debug, Clone)]
pub struct PingResult {
    pub name: String,
    pub ip: Ipv4Addr,
    pub via: String,
    pub rtt: Duration,
}

pub enum Cmd {
    Status(oneshot::Sender<Status>),
    Ping {
        target: String,
        reply: oneshot::Sender<Result<PingResult, String>>,
    },
    MappedEndpoint(Option<SocketAddr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Path {
    Direct(SocketAddr),
    Relay,
}

impl std::fmt::Display for Path {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Path::Direct(a) => write!(f, "direct {a}"),
            Path::Relay => f.write_str("relay"),
        }
    }
}

struct Session {
    local: u32,
    remote: u32,
    t: StatelessTransportState,
    send_ctr: u64,
    replay: ReplayWindow,
    created: Instant,
    /// Responder sessions are confirmed by the first transport message.
    confirmed: bool,
}

struct PendingHs {
    idx: u32,
    hs: snow::HandshakeState,
    sent_at: Instant,
    first_at: Instant,
}

#[derive(Default)]
struct PathInfo {
    last_pong: Option<Instant>,
    latency: Option<Duration>,
}

struct Peer {
    info: PeerInfo,
    sessions: Vec<Session>,
    hs: Option<PendingHs>,
    queue: VecDeque<Vec<u8>>,
    ping_queue: Vec<u64>,
    last_init_ts: u64,
    paths: HashMap<SocketAddr, PathInfo>,
    best: Option<SocketAddr>,
    last_heartbeat: Option<Instant>,
    last_callme: Option<Instant>,
    /// When the peer's last CallMeMaybe was acted on.
    last_callme_rx: Option<Instant>,
    active_until: Option<Instant>,
    last_handshake: Option<SystemTime>,
    rx_bytes: u64,
    tx_bytes: u64,
}

impl Peer {
    fn new(info: PeerInfo) -> Peer {
        Peer {
            info,
            sessions: vec![],
            hs: None,
            queue: VecDeque::new(),
            ping_queue: vec![],
            last_init_ts: 0,
            paths: HashMap::new(),
            best: None,
            last_heartbeat: None,
            last_callme: None,
            last_callme_rx: None,
            active_until: None,
            last_handshake: None,
            rx_bytes: 0,
            tx_bytes: 0,
        }
    }

    fn alive(&self, a: &SocketAddr, now: Instant) -> bool {
        self.paths
            .get(a)
            .and_then(|p| p.last_pong)
            .is_some_and(|t| now.duration_since(t) < PATH_TRUST)
    }

    fn current_path(&self, now: Instant, no_direct: bool) -> Path {
        match self.best {
            Some(b) if !no_direct && self.alive(&b, now) => Path::Direct(b),
            _ => Path::Relay,
        }
    }

    /// Newest session that may be used for sending.
    fn send_session(&mut self) -> Option<&mut Session> {
        self.sessions
            .iter_mut()
            .rev()
            .find(|s| s.confirmed && s.created.elapsed() < SESSION_MAX_AGE)
    }

    fn candidates(&self) -> Vec<SocketAddr> {
        let mut v: Vec<SocketAddr> = self.info.endpoints.clone();
        for a in self.paths.keys() {
            if !v.contains(a) {
                v.push(*a);
            }
        }
        v.truncate(MAX_CANDIDATES);
        v
    }

    fn choose_best(&mut self, now: Instant) {
        let mut best: Option<(SocketAddr, Duration)> = None;
        for (a, p) in &self.paths {
            if !self.alive(a, now) {
                continue;
            }
            let l = p.latency.unwrap_or(Duration::from_secs(1));
            if best.is_none_or(|(_, bl)| l < bl) {
                best = Some((*a, l));
            }
        }
        // hysteresis: keep the current path unless the new one is clearly better
        if let (Some(cur), Some((cand, cl))) = (self.best, best)
            && cur != cand
            && self.alive(&cur, now)
        {
            let curl = self.paths[&cur].latency.unwrap_or(Duration::from_secs(1));
            if cl.as_micros() * 10 > curl.as_micros() * 7 {
                return;
            }
        }
        let new = best.map(|b| b.0);
        if new != self.best {
            match new {
                Some(a) => info!("{} への経路: direct {a}", self.info.name),
                None => info!("{} への経路: relay", self.info.name),
            }
            self.best = new;
        }
    }
}

struct PendingPing {
    peer: Key,
    path: Path,
    sent: Instant,
    reply: Option<oneshot::Sender<Result<PingResult, String>>>,
}

pub struct Engine {
    kp: KeyPair,
    udp: Arc<UdpSocket>,
    ctl: mpsc::Sender<CtlOut>,
    dev_tx: mpsc::Sender<Vec<u8>>,
    shared: Arc<Shared>,
    netmap_tx: watch::Sender<Option<Arc<NetMap>>>,
    no_direct: bool,
    peers: HashMap<Key, Peer>,
    routes: Vec<(Ipv4Cidr, Key)>,
    by_idx: HashMap<u32, Key>,
    filter: Acl,
    filter6: Vec<crate::policy::Acl6Rule>,
    my_ip: Option<Ipv4Addr>,
    my_ip6: Option<Ipv6Addr>,
    prefix: Ipv4Cidr,
    requested_exit: Option<String>,
    exit: Option<Key>,
    conntrack: HashMap<(Key, FlowKey), Instant>,
    /// Fragmented IPv4 datagrams whose first fragment passed the filter:
    /// (peer, src, dst, proto, id) → (when, transport header length).
    frags: HashMap<FragKey, (Instant, u16)>,
    /// Newest handshake timestamp seen from each key (replay protection
    /// that outlives the peer's entry).
    init_ts: HashMap<Key, u64>,
    /// Fragments that arrived before their datagram's first fragment.
    frag_wait: HashMap<FragKey, WaitingFragments>,
    frag_wait_bytes: usize,
    pings: HashMap<u64, PendingPing>,
    // endpoint discovery
    probes: Vec<StunProbe>,
    local_eps: Vec<SocketAddr>,
    mapped_endpoint: Option<SocketAddr>,
    extra_endpoints: Vec<SocketAddr>,
    endpoints: Vec<SocketAddr>,
    last_gc: Instant,
}

struct StunProbe {
    server: SocketAddr,
    pending: Option<(stun::TxId, Instant)>,
    observed: Option<(SocketAddr, Instant)>,
}

fn unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

pub struct EngineIo {
    pub udp: Arc<UdpSocket>,
    pub ctl_out: mpsc::Sender<CtlOut>,
    pub ctl_in: mpsc::Receiver<CtlIn>,
    pub dev_tx: mpsc::Sender<Vec<u8>>,
    pub dev_rx: mpsc::Receiver<Vec<u8>>,
    pub cmd_rx: mpsc::Receiver<Cmd>,
    pub netmap_tx: watch::Sender<Option<Arc<NetMap>>>,
}

impl Engine {
    pub fn new(
        kp: KeyPair,
        io: &EngineIo,
        shared: Arc<Shared>,
        no_direct: bool,
        control_addrs: Vec<SocketAddr>,
        extra_endpoints: Vec<SocketAddr>,
        requested_exit: Option<String>,
    ) -> Engine {
        let local = io.udp.local_addr().ok();
        let probes = [true, false]
            .into_iter()
            .filter_map(|v4| {
                if !v4 && !local.is_some_and(|addr| addr.is_ipv6()) {
                    return None;
                }
                control_addrs
                    .iter()
                    .find(|addr| addr.is_ipv4() == v4)
                    .map(|&server| StunProbe {
                        server,
                        pending: None,
                        observed: None,
                    })
            })
            .collect();
        Engine {
            kp,
            udp: io.udp.clone(),
            ctl: io.ctl_out.clone(),
            dev_tx: io.dev_tx.clone(),
            shared,
            netmap_tx: io.netmap_tx.clone(),
            no_direct,
            peers: HashMap::new(),
            routes: vec![],
            by_idx: HashMap::new(),
            filter: Acl {
                name: "netmap".into(),
                rules: vec![],
            },
            my_ip: None,
            my_ip6: None,
            filter6: vec![],
            prefix: Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0),
            requested_exit,
            exit: None,
            conntrack: HashMap::new(),
            frags: HashMap::new(),
            init_ts: HashMap::new(),
            frag_wait: HashMap::new(),
            frag_wait_bytes: 0,
            pings: HashMap::new(),
            probes,
            local_eps: Vec::new(),
            mapped_endpoint: None,
            extra_endpoints,
            endpoints: vec![],
            last_gc: Instant::now(),
        }
    }

    pub async fn run(mut self, mut io: EngineIo) {
        let mut buf = vec![0u8; 65536];
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        self.refresh_local_endpoint();
        loop {
            tokio::select! {
                r = io.udp.recv_from(&mut buf) => {
                    match r {
                        Ok((n, from)) => {
                            let from = canonical(from);
                            let data = buf[..n].to_vec();
                            self.on_datagram(&data, Path::Direct(from));
                        }
                        Err(e) => trace!("UDP 受信エラー: {e}"),
                    }
                }
                m = io.ctl_in.recv() => {
                    match m {
                        Some(CtlIn::NetMap(nm)) => self.apply_netmap(nm),
                        Some(CtlIn::Relay(src, data)) => self.on_relay(src, &data),
                        Some(CtlIn::Connected(c)) => {
                            self.shared.set(|s| { s.connected = c; if c { s.message = None; } });
                        }
                        Some(CtlIn::Error(e)) => self.shared.set(|s| s.message = Some(e)),
                        Some(CtlIn::Removed) => {
                            info!("このノードはネットワークから削除されました");
                            self.shared.set(|s| { s.connected = false; s.message = Some("ネットワークから削除されました".into()); });
                            return;
                        }
                        None => return,
                    }
                }
                p = io.dev_rx.recv() => {
                    match p { Some(p) => self.on_outbound(p), None => return }
                }
                c = io.cmd_rx.recv() => {
                    match c {
                        Some(Cmd::Status(tx)) => { let _ = tx.send(self.status()); }
                        Some(Cmd::Ping { target, reply }) => self.cmd_ping(&target, reply),
                        Some(Cmd::MappedEndpoint(endpoint)) => {
                            self.mapped_endpoint = endpoint;
                            self.update_endpoints();
                        }
                        None => return,
                    }
                }
                _ = tick.tick() => {
                    let now = crate::control::now_secs();
                    let map = self.netmap_tx.borrow().clone();
                    if let Some(map) = map {
                        if map.me.expired(now) {
                            self.shared.set(|s| {
                                s.connected = false;
                                s.message = Some("ノード鍵が期限切れです".into());
                            });
                            return;
                        }
                        if map.peers.iter().any(|p| p.expired(now)) {
                            let mut map = (*map).clone();
                            map.peers.retain(|p| !p.expired(now));
                            self.apply_netmap(map);
                        }
                    }
                    self.on_tick();
                }
            }
        }
    }

    // ---------------------------------------------------------------- netmap

    fn apply_netmap(&mut self, nm: NetMap) {
        if self.my_ip != Some(nm.me.ip) {
            info!("自ノード: {} ({})", nm.me.fqdn, nm.me.ip);
        }
        self.my_ip = Some(nm.me.ip);
        self.my_ip6 = nm.me.ip6;
        self.prefix = nm.prefix;
        let keep: Vec<Key> = nm.peers.iter().map(|p| p.key).collect();
        self.peers.retain(|k, p| {
            let k2 = keep.contains(k);
            if !k2 {
                info!("ピア削除: {}", p.info.name);
            }
            k2
        });
        self.by_idx.retain(|_, k| keep.contains(k));
        for p in &nm.peers {
            match self.peers.get_mut(&p.key) {
                Some(e) => e.info = p.clone(),
                None => {
                    debug!("ピア追加: {} {}", p.name, p.ip);
                    self.peers.insert(p.key, Peer::new(p.clone()));
                }
            }
        }
        let mut routes: Vec<(Ipv4Cidr, Key)> = nm
            .peers
            .iter()
            .flat_map(|p| p.allowed_ips().into_iter().map(move |c| (c, p.key)))
            .collect();
        routes.sort_by_key(|r| std::cmp::Reverse(r.0.prefix));
        self.routes = routes;
        self.filter.rules = nm.packet_filter.clone();
        self.filter6 = nm.packet_filter6.clone();
        let exit = self
            .requested_exit
            .as_ref()
            .and_then(|target| nm.peers.iter().find(|p| p.exit && p.matches(target)));
        self.exit = exit.map(|p| p.key);
        self.shared.set(|s| {
            s.name = nm.me.name.clone();
            s.fqdn = nm.me.fqdn.clone();
            s.ip = Some(nm.me.ip);
            s.ip6 = nm.me.ip6;
            s.exit_node = exit.map(|p| p.name.clone());
            s.key_expires = nm.me.key_expires;
            s.pending_routes = nm.pending_routes.clone();
            s.routes = nm.me.routes.clone();
            s.prefix = Some(nm.prefix);
        });
        self.netmap_tx.send_replace(Some(Arc::new(nm)));
    }

    fn route(&self, dst: IpAddr) -> Option<Key> {
        let direct = match dst {
            IpAddr::V4(dst) => self
                .routes
                .iter()
                .find(|(c, _)| crate::private_endpoint::route_matches(c, dst))
                .map(|(_, k)| *k),
            IpAddr::V6(dst) => self
                .peers
                .values()
                .find(|p| p.info.ip6 == Some(dst))
                .map(|p| p.info.key),
        };
        direct.or_else(|| {
            crate::ipv6::exit_destination(dst, self.prefix)
                .then_some(self.exit)
                .flatten()
        })
    }

    // ------------------------------------------------------------------ send

    fn send_raw(&self, to: &Key, path: Path, data: &[u8]) {
        match path {
            Path::Direct(a) => {
                let addr = self
                    .udp
                    .local_addr()
                    .map_or(a, |local| crate::underlay::destination(local, a));
                if let Err(e) = self.udp.try_send_to(data, addr) {
                    trace!("UDP 送信失敗 {a}: {e}");
                }
            }
            Path::Relay => {
                let _ = self.ctl.try_send(CtlOut::Relay(*to, data.to_vec()));
            }
        }
    }

    /// Encrypt and send on the peer's newest session. Returns false when
    /// there is no usable session.
    fn send_inner(&mut self, key: &Key, inner: &Inner, path: Option<Path>) -> bool {
        let now = Instant::now();
        let no_direct = self.no_direct;
        let Some(peer) = self.peers.get_mut(key) else {
            return false;
        };
        let path = path.unwrap_or_else(|| peer.current_path(now, no_direct));
        let Some(s) = peer.send_session() else {
            return false;
        };
        let pt = inner.encode();
        let mut out = wire::data_header(s.remote, s.send_ctr);
        let hl = out.len();
        out.resize(hl + pt.len() + 16, 0);
        let Ok(n) = s.t.write_message(s.send_ctr, &pt, &mut out[hl..]) else {
            return false;
        };
        out.truncate(hl + n);
        s.send_ctr += 1;
        if let Inner::Ip(p) = inner {
            peer.tx_bytes += p.len() as u64;
        }
        let k = *key;
        self.send_raw(&k, path, &out);
        true
    }

    fn send_ip(&mut self, key: Key, pkt: Vec<u8>) {
        let now = Instant::now();
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        peer.active_until = Some(now + ACTIVE_FOR);
        let needs_rekey = peer
            .send_session()
            .is_some_and(|s| s.created.elapsed() > REKEY_AFTER);
        let inner = Inner::Ip(pkt);
        if self.send_inner(&key, &inner, None) {
            if needs_rekey {
                self.start_handshake(key, false);
            }
            return;
        }
        let Inner::Ip(pkt) = inner else {
            unreachable!()
        };
        let peer = self.peers.get_mut(&key).unwrap();
        if peer.queue.len() >= MAX_QUEUE {
            peer.queue.pop_front();
        }
        peer.queue.push_back(pkt);
        self.start_handshake(key, false);
    }

    fn new_index(&self) -> u32 {
        loop {
            let i: u32 = rand::random();
            if i != 0 && !self.by_idx.contains_key(&i) {
                return i;
            }
        }
    }

    fn start_handshake(&mut self, key: Key, retry: bool) {
        let now = Instant::now();
        let idx = self.new_index();
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        let first_at = match &peer.hs {
            Some(h) if !retry => {
                if now.duration_since(h.sent_at) < HANDSHAKE_RETRY {
                    return;
                }
                h.first_at
            }
            Some(h) => h.first_at,
            None => now,
        };
        if let Some(old) = peer.hs.take() {
            self.by_idx.remove(&old.idx);
        }
        let Ok(mut hs) = self.kp.initiator(&peer.info.key) else {
            return;
        };
        let mut buf = vec![0u8; 256];
        let Ok(n) = hs.write_message(&unix_nanos().to_be_bytes(), &mut buf) else {
            return;
        };
        let pkt = wire::init(idx, &buf[..n]);
        debug!("{} へハンドシェイク開始 (idx {idx:08x})", peer.info.name);
        let cands = if self.no_direct {
            vec![]
        } else {
            peer.candidates()
        };
        peer.hs = Some(PendingHs {
            idx,
            hs,
            sent_at: now,
            first_at,
        });
        self.by_idx.insert(idx, key);
        for c in cands {
            self.send_raw(&key, Path::Direct(c), &pkt);
        }
        self.send_raw(&key, Path::Relay, &pkt);
    }

    // --------------------------------------------------------------- receive

    /// A datagram the relay delivered. The relay vouches for the sender's
    /// key only loosely; every message is still authenticated by Noise.
    fn on_relay(&mut self, src: Key, data: &[u8]) {
        if self.peers.contains_key(&src) {
            self.on_datagram(data, Path::Relay);
        }
    }

    fn on_datagram(&mut self, data: &[u8], path: Path) {
        if let Path::Direct(from) = path {
            if stun::is_stun(data) {
                self.on_stun(data, from);
                return;
            }
            if self.no_direct {
                return;
            }
        }
        match wire::parse_outer(data) {
            Some(Outer::Init { sender, noise }) => self.on_init(sender, noise, path),
            Some(Outer::Resp {
                sender,
                receiver,
                noise,
            }) => self.on_resp(sender, receiver, noise, path),
            Some(Outer::Data {
                receiver,
                counter,
                ct,
            }) => self.on_data(receiver, counter, ct, path),
            None => {}
        }
    }

    fn on_init(&mut self, sender: u32, noise: &[u8], path: Path) {
        let Ok(mut hs) = self.kp.responder() else {
            return;
        };
        let mut p = [0u8; 64];
        let Ok(n) = hs.read_message(noise, &mut p) else {
            trace!("不正なハンドシェイク");
            return;
        };
        let Some(key) = hs.get_remote_static().and_then(Key::from_slice) else {
            return;
        };
        if n < 8 {
            return;
        }
        let ts = u64::from_be_bytes(p[..8].try_into().unwrap());
        let idx = self.new_index();
        let Some(peer) = self.peers.get_mut(&key) else {
            debug!("未知のノード {} からのハンドシェイクを破棄", key.short());
            return;
        };
        // the newest timestamp is kept per key, also while the peer is out
        // of the map, so a captured Init cannot be replayed after it returns
        let last = self
            .init_ts
            .get(&key)
            .copied()
            .unwrap_or(0)
            .max(peer.last_init_ts);
        if ts <= last {
            trace!(
                "{} からの古いハンドシェイク (再送/リプレイ) を破棄",
                peer.info.name
            );
            return;
        }
        peer.last_init_ts = ts;
        if self.init_ts.len() < MAX_INIT_TS || self.init_ts.contains_key(&key) {
            self.init_ts.insert(key, ts);
        }
        let mut out = vec![0u8; 256];
        let Ok(m) = hs.write_message(&[], &mut out) else {
            return;
        };
        let Ok(t) = hs.into_stateless_transport_mode() else {
            return;
        };
        let resp = wire::resp(idx, sender, &out[..m]);
        debug!("{} からハンドシェイク受信 ({path})", peer.info.name);
        peer.sessions.push(Session {
            local: idx,
            remote: sender,
            t,
            send_ctr: 0,
            replay: ReplayWindow::new(),
            created: Instant::now(),
            confirmed: false,
        });
        peer.last_handshake = Some(SystemTime::now());
        let dropped: Vec<u32> = if peer.sessions.len() > 3 {
            peer.sessions
                .drain(..peer.sessions.len() - 3)
                .map(|s| s.local)
                .collect()
        } else {
            vec![]
        };
        if let Path::Direct(a) = path {
            peer.paths.entry(a).or_default();
        }
        for d in dropped {
            self.by_idx.remove(&d);
        }
        self.by_idx.insert(idx, key);
        self.send_raw(&key, path, &resp);
    }

    fn on_resp(&mut self, sender: u32, receiver: u32, noise: &[u8], path: Path) {
        let Some(key) = self.by_idx.get(&receiver).copied() else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        let Some(pending) = peer.hs.as_mut() else {
            return;
        };
        if pending.idx != receiver {
            return;
        }
        let mut p = [0u8; 64];
        if pending.hs.read_message(noise, &mut p).is_err() {
            return;
        }
        let pending = peer.hs.take().unwrap();
        let Ok(t) = pending.hs.into_stateless_transport_mode() else {
            return;
        };
        debug!("{} とのセッション確立 ({path})", peer.info.name);
        peer.sessions.push(Session {
            local: receiver,
            remote: sender,
            t,
            send_ctr: 0,
            replay: ReplayWindow::new(),
            created: Instant::now(),
            confirmed: true,
        });
        peer.last_handshake = Some(SystemTime::now());
        let dropped: Vec<u32> = if peer.sessions.len() > 3 {
            peer.sessions
                .drain(..peer.sessions.len() - 3)
                .map(|s| s.local)
                .collect()
        } else {
            vec![]
        };
        for d in dropped {
            self.by_idx.remove(&d);
        }
        if let Path::Direct(a) = path {
            peer.paths.entry(a).or_default();
        }
        let queued: Vec<Vec<u8>> = peer.queue.drain(..).collect();
        let pings = std::mem::take(&mut peer.ping_queue);
        // confirm the session on the responder side
        self.send_inner(&key, &Inner::Keepalive, Some(path));
        for q in queued {
            self.send_inner(&key, &Inner::Ip(q), None);
        }
        for tx in pings {
            if let Some(pp) = self.pings.get_mut(&tx) {
                pp.sent = Instant::now();
                let path = self
                    .peers
                    .get(&key)
                    .map(|p| p.current_path(Instant::now(), self.no_direct))
                    .unwrap_or(Path::Relay);
                self.pings.get_mut(&tx).unwrap().path = path;
                self.send_inner(&key, &Inner::Ping { tx }, Some(path));
            }
        }
        self.heartbeat(key, true);
    }

    fn on_data(&mut self, receiver: u32, counter: u64, ct: &[u8], path: Path) {
        let Some(key) = self.by_idx.get(&receiver).copied() else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        let Some(s) = peer.sessions.iter_mut().find(|s| s.local == receiver) else {
            return;
        };
        let mut pt = vec![0u8; ct.len()];
        let Ok(n) = s.t.read_message(counter, ct, &mut pt) else {
            return;
        };
        if !s.replay.check_and_update(counter) {
            return;
        }
        pt.truncate(n);
        if !s.confirmed {
            s.confirmed = true;
            debug!("{} とのセッションを確認 ({path})", peer.info.name);
        }
        if let Path::Direct(a) = path
            && !peer.paths.contains_key(&a)
            && peer.paths.len() < MAX_CANDIDATES
        {
            peer.paths.insert(a, PathInfo::default());
        }
        let Some(inner) = Inner::decode(&pt) else {
            return;
        };
        match inner {
            Inner::Ip(p) => {
                peer.rx_bytes += p.len() as u64;
                peer.active_until = Some(Instant::now() + ACTIVE_FOR);
                self.on_inbound(key, p);
            }
            Inner::Ping { tx } => {
                let seen = if let Path::Direct(a) = path {
                    Some(a)
                } else {
                    None
                };
                self.send_inner(&key, &Inner::Pong { tx, seen }, Some(path));
            }
            Inner::Pong { tx, .. } => self.on_pong(key, tx, path),
            Inner::CallMeMaybe { endpoints } => {
                let now = Instant::now();
                let peer = self.peers.get_mut(&key).unwrap();
                // a peer may not use us to spray pings: one probe round per
                // CALLME_MIN_INTERVAL, only at plausible unicast endpoints
                if peer
                    .last_callme_rx
                    .is_some_and(|t| now.duration_since(t) < CALLME_MIN_INTERVAL)
                {
                    return;
                }
                peer.last_callme_rx = Some(now);
                for e in endpoints
                    .into_iter()
                    .map(canonical)
                    .filter(|e| probe_target(*e))
                    .take(MAX_CANDIDATES)
                {
                    if peer.paths.len() < MAX_CANDIDATES {
                        peer.paths.entry(e).or_default();
                    }
                }
                peer.active_until = Some(now + ACTIVE_FOR);
                debug!("{} から CallMeMaybe: 直接経路を探索", peer.info.name);
                self.heartbeat(key, true);
            }
            Inner::Keepalive => {}
        }
    }

    fn on_pong(&mut self, key: Key, tx: u64, path: Path) {
        let Some(pp) = self.pings.remove(&tx) else {
            return;
        };
        if pp.peer != key {
            return;
        }
        let now = Instant::now();
        let rtt = now.duration_since(pp.sent);
        let peer = self.peers.get_mut(&key).unwrap();
        if let Path::Direct(a) = path {
            let pi = peer.paths.entry(a).or_default();
            pi.last_pong = Some(now);
            pi.latency = Some(match pi.latency {
                Some(l) => (l * 3 + rtt) / 4,
                None => rtt,
            });
            peer.choose_best(now);
        }
        if let Some(r) = pp.reply {
            let _ = r.send(Ok(PingResult {
                name: peer.info.name.clone(),
                ip: peer.info.ip,
                via: path.to_string(),
                rtt,
            }));
        }
    }

    fn on_inbound(&mut self, from: Key, pkt: Vec<u8>) {
        if let Some(f) = wire::ipv4_fragment(&pkt) {
            return self.on_inbound_fragment(from, pkt, f);
        }
        let Some(p) = wire::decode_ip(&pkt) else {
            return;
        };
        if self.inbound_allowed(from, p) {
            let _ = self.dev_tx.try_send(pkt);
        }
    }

    /// IPv4 fragments. The device (kernel) reassembles them, so the filter
    /// must not see them as port-less packets: the first fragment is judged
    /// on its transport header like a whole packet, and later fragments pass
    /// only as part of a datagram whose first fragment passed. A later
    /// fragment may not reach back into the transport header (overlap), and a
    /// first fragment too short to hold the header is dropped.
    fn on_inbound_fragment(&mut self, from: Key, pkt: Vec<u8>, f: wire::Ipv4Fragment) {
        let key = (from, f.src, f.dst, f.proto, f.id);
        if f.offset != 0 {
            match self.frags.get(&key) {
                Some(&(t, header_len)) if t.elapsed() < FRAGMENT_TTL => {
                    if f.offset >= header_len {
                        let _ = self.dev_tx.try_send(pkt);
                    } else {
                        debug!("ヘッダに重なるフラグメントを破棄: {} → {}", f.src, f.dst);
                    }
                }
                Some(_) => {}
                // the head has not arrived yet: hold the fragment briefly
                None => self.hold_fragment(key, f.offset, pkt),
            }
            return;
        }
        let waiting = self.frag_wait.remove(&key);
        if let Some(w) = &waiting {
            self.frag_wait_bytes -= w.bytes;
        }
        let Some((head, header_len)) = f.head else {
            debug!("短すぎる先頭フラグメントを破棄: {} → {}", f.src, f.dst);
            return;
        };
        let p = wire::IpPacket {
            src: f.src.into(),
            dst: f.dst.into(),
            payload: head,
        };
        if !self.inbound_allowed(from, p) {
            debug!("フラグメントを拒否: {} → {} id={}", f.src, f.dst, f.id);
            return;
        }
        if self.frags.len() < MAX_FRAGMENTED_DATAGRAMS || self.frags.contains_key(&key) {
            self.frags.insert(key, (Instant::now(), header_len));
        }
        let _ = self.dev_tx.try_send(pkt);
        // later fragments that overtook the head may follow now
        for (offset, frag) in waiting.map(|w| w.frags).unwrap_or_default() {
            if offset >= header_len {
                let _ = self.dev_tx.try_send(frag);
            }
        }
    }

    fn hold_fragment(&mut self, key: FragKey, offset: u16, pkt: Vec<u8>) {
        if self.frag_wait_bytes + pkt.len() > MAX_WAITING_FRAGMENT_BYTES
            || (!self.frag_wait.contains_key(&key) && self.frag_wait.len() >= MAX_WAITING_DATAGRAMS)
        {
            return;
        }
        let w = self
            .frag_wait
            .entry(key)
            .or_insert_with(|| WaitingFragments {
                since: Instant::now(),
                bytes: 0,
                frags: Vec::new(),
            });
        if w.frags.len() >= MAX_FRAGMENTS_PER_DATAGRAM {
            return;
        }
        w.bytes += pkt.len();
        self.frag_wait_bytes += pkt.len();
        w.frags.push((offset, pkt));
    }

    /// Cryptokey routing, connection tracking and the ACL for one inbound
    /// packet (or the head of a fragmented one).
    fn inbound_allowed(&mut self, from: Key, p: wire::IpPacket) -> bool {
        let (src, dst) = (p.src, p.dst);
        let peer = &self.peers[&from];
        let flow = p.flow_key();
        let reply = flow.is_some_and(|(proto, src, dst)| {
            self.conntrack.contains_key(&(from, (proto, dst, src)))
        });
        // cryptokey routing: the source must be one the peer may use
        let source_allowed = match src {
            IpAddr::V4(ip) => peer.info.allows_ip(ip),
            IpAddr::V6(ip) => peer.info.ip6 == Some(ip),
        };
        let exit_reply =
            self.exit == Some(from) && reply && crate::ipv6::exit_destination(src, self.prefix);
        if !source_allowed && !exit_reply {
            debug!("{} からの送信元 {src} は許可されていません", peer.info.name);
            return false;
        }
        let ok = reply
            || match (src, dst) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    let v4 = netsim_core::packet::Ipv4Packet::new(s, d, p.payload);
                    self.filter.evaluate(&v4).0
                }
                (IpAddr::V6(_), IpAddr::V6(_)) => self.filter6.iter().any(|r| r.matches(&p)),
                _ => false,
            };
        if !ok {
            debug!("ACL で拒否: {src} → {dst}");
            return false;
        }
        if let Some(k) = flow {
            // remember allowed inbound flows too so our replies pass
            self.track(from, k);
        }
        true
    }

    fn track(&mut self, peer: Key, flow: FlowKey) {
        let key = (peer, flow);
        if self.conntrack.len() < MAX_CONNTRACK || self.conntrack.contains_key(&key) {
            self.conntrack.insert(key, Instant::now());
        }
    }

    fn on_outbound(&mut self, pkt: Vec<u8>) {
        let Some((_, dst)) = wire::ip_addrs(&pkt) else {
            return;
        };
        if self.my_ip.map(IpAddr::V4) == Some(dst) || self.my_ip6.map(IpAddr::V6) == Some(dst) {
            let _ = self.dev_tx.try_send(pkt);
            return;
        }
        let Some(key) = self.route(dst) else {
            trace!("{dst} への経路がありません");
            return;
        };
        if let Some(p) = wire::decode_ip(&pkt)
            && let Some(k) = p.flow_key()
        {
            self.track(key, k);
        }
        self.send_ip(key, pkt);
    }

    // ------------------------------------------------------- path discovery

    fn send_ping(
        &mut self,
        key: Key,
        path: Path,
        reply: Option<oneshot::Sender<Result<PingResult, String>>>,
    ) {
        let tx: u64 = rand::random();
        self.pings.insert(
            tx,
            PendingPing {
                peer: key,
                path,
                sent: Instant::now(),
                reply,
            },
        );
        self.send_inner(&key, &Inner::Ping { tx }, Some(path));
    }

    /// Probe direct paths. `force` probes every candidate now.
    fn heartbeat(&mut self, key: Key, force: bool) {
        if self.no_direct {
            return;
        }
        let now = Instant::now();
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        if peer.send_session().is_none() {
            return;
        }
        if !force
            && peer
                .last_heartbeat
                .is_some_and(|t| now.duration_since(t) < HEARTBEAT)
        {
            return;
        }
        peer.last_heartbeat = Some(now);
        peer.choose_best(now);
        let targets: Vec<SocketAddr> = match peer.best {
            Some(b) if !force && peer.alive(&b, now) => vec![b],
            _ => peer.candidates(),
        };
        let callme = peer.best.is_none_or(|b| !peer.alive(&b, now))
            && peer
                .last_callme
                .is_none_or(|t| now.duration_since(t) >= CALLME_EVERY);
        if callme {
            peer.last_callme = Some(now);
        }
        for t in targets {
            self.send_ping(key, Path::Direct(t), None);
        }
        if callme && !self.endpoints.is_empty() {
            let eps = self.endpoints.clone();
            self.send_inner(
                &key,
                &Inner::CallMeMaybe { endpoints: eps },
                Some(Path::Relay),
            );
        }
    }

    fn cmd_ping(&mut self, target: &str, reply: oneshot::Sender<Result<PingResult, String>>) {
        let Some(key) = self.resolve_peer(target) else {
            let _ = reply.send(Err(format!("ピアが見つかりません: {target}")));
            return;
        };
        let now = Instant::now();
        let no_direct = self.no_direct;
        let peer = self.peers.get_mut(&key).unwrap();
        peer.active_until = Some(now + ACTIVE_FOR);
        let path = peer.current_path(now, no_direct);
        if peer.send_session().is_none() {
            let tx: u64 = rand::random();
            peer.ping_queue.push(tx);
            self.pings.insert(
                tx,
                PendingPing {
                    peer: key,
                    path,
                    sent: now,
                    reply: Some(reply),
                },
            );
            self.start_handshake(key, false);
            return;
        }
        self.send_ping(key, path, Some(reply));
        self.heartbeat(key, false);
    }

    fn resolve_peer(&self, t: &str) -> Option<Key> {
        self.peers
            .values()
            .find(|p| p.info.matches(t))
            .map(|p| p.info.key)
    }

    // ------------------------------------------------------------ endpoints

    fn refresh_local_endpoint(&mut self) {
        let Ok(la) = self.udp.local_addr() else {
            return;
        };
        self.local_eps = if la.ip().is_unspecified() {
            let mut targets: Vec<_> = self.probes.iter().map(|p| p.server).collect();
            if !targets.iter().any(SocketAddr::is_ipv4) {
                targets.push(SocketAddr::from(([192, 0, 2, 1], 9)));
            }
            if la.is_ipv6() && !targets.iter().any(SocketAddr::is_ipv6) {
                targets.push("[2001:db8::1]:9".parse().unwrap());
            }
            targets
                .into_iter()
                .filter_map(|target| {
                    let probe = std::net::UdpSocket::bind(if target.is_ipv4() {
                        "0.0.0.0:0"
                    } else {
                        "[::]:0"
                    })
                    .ok()?;
                    probe.connect(target).ok()?;
                    let addr = probe.local_addr().ok()?;
                    Some(canonical(SocketAddr::new(addr.ip(), la.port())))
                })
                .collect()
        } else {
            vec![canonical(la)]
        };
        self.update_endpoints();
    }

    fn update_endpoints(&mut self) {
        let mut v = Vec::new();
        for e in self
            .local_eps
            .iter()
            .chain(
                self.probes
                    .iter()
                    .filter_map(|p| p.observed.as_ref().map(|(addr, _)| addr)),
            )
            .chain(self.mapped_endpoint.iter())
            .chain(self.extra_endpoints.iter())
        {
            if !v.contains(e) {
                v.push(*e);
            }
        }
        if v != self.endpoints {
            info!("自ノードのエンドポイント: {v:?}");
            self.endpoints = v.clone();
            self.shared.set(|s| s.endpoints = v.clone());
            let _ = self.ctl.try_send(CtlOut::Endpoints(v));
        }
    }

    fn on_stun(&mut self, data: &[u8], from: SocketAddr) {
        let Some((tx, addr)) = stun::parse_response(data) else {
            return;
        };
        let Some(probe) = self
            .probes
            .iter_mut()
            .find(|p| p.server == from && p.pending.is_some_and(|(pending, _)| pending == tx))
        else {
            return;
        };
        probe.pending = None;
        let addr = canonical(addr);
        let changed = probe.observed.is_none_or(|(old, _)| old != addr);
        probe.observed = Some((addr, Instant::now()));
        if changed {
            debug!("STUN: 外部から見たアドレス {addr}");
            self.update_endpoints();
        }
    }

    fn stun_tick(&mut self, now: Instant) {
        let Ok(local) = self.udp.local_addr() else {
            return;
        };
        let mut refresh = false;
        for probe in &mut self.probes {
            let due = match (probe.observed, probe.pending) {
                (_, Some((_, sent))) => now.duration_since(sent) > Duration::from_secs(2),
                (Some((_, last)), None) => now.duration_since(last) > Duration::from_secs(30),
                (None, None) => true,
            };
            if due {
                refresh = true;
                if probe
                    .observed
                    .is_some_and(|(_, last)| now.duration_since(last) > Duration::from_secs(90))
                {
                    probe.observed = None;
                }
                let tx: stun::TxId = rand::random();
                probe.pending = Some((tx, now));
                let addr = crate::underlay::destination(local, probe.server);
                let _ = self.udp.try_send_to(&stun::request(&tx), addr);
            }
        }
        if refresh {
            self.refresh_local_endpoint();
        }
    }

    // ----------------------------------------------------------------- tick

    fn on_tick(&mut self) {
        let now = Instant::now();
        self.stun_tick(now);
        let keys: Vec<Key> = self.peers.keys().copied().collect();
        for key in keys {
            let peer = self.peers.get_mut(&key).unwrap();
            // expire old sessions
            let before: Vec<u32> = peer.sessions.iter().map(|s| s.local).collect();
            peer.sessions
                .retain(|s| s.created.elapsed() < SESSION_MAX_AGE + Duration::from_secs(30));
            for idx in before {
                if !peer.sessions.iter().any(|s| s.local == idx)
                    && peer.hs.as_ref().is_none_or(|h| h.idx != idx)
                {
                    self.by_idx.remove(&idx);
                }
            }
            let peer = self.peers.get_mut(&key).unwrap();
            // handshake retransmission
            if let Some(h) = &peer.hs {
                if now.duration_since(h.first_at) > HANDSHAKE_GIVEUP {
                    debug!("{} とのハンドシェイクを断念", peer.info.name);
                    let idx = h.idx;
                    peer.hs = None;
                    peer.queue.clear();
                    let pq = std::mem::take(&mut peer.ping_queue);
                    self.by_idx.remove(&idx);
                    for tx in pq {
                        if let Some(PendingPing { reply: Some(r), .. }) = self.pings.remove(&tx) {
                            let _ = r.send(Err("ハンドシェイクがタイムアウトしました".into()));
                        }
                    }
                    continue;
                }
                if now.duration_since(h.sent_at) >= HANDSHAKE_RETRY {
                    self.start_handshake(key, true);
                    continue;
                }
            }
            let peer = self.peers.get_mut(&key).unwrap();
            let active = peer.active_until.is_some_and(|t| t > now);
            if active {
                self.heartbeat(key, false);
            } else {
                let p = self.peers.get_mut(&key).unwrap();
                p.choose_best(now);
            }
        }
        // ping timeouts
        let expired: Vec<u64> = self
            .pings
            .iter()
            .filter(|(_, p)| now.duration_since(p.sent) > Duration::from_secs(5))
            .map(|(k, _)| *k)
            .collect();
        for tx in expired {
            if let Some(PendingPing { reply: Some(r), .. }) = self.pings.remove(&tx) {
                let _ = r.send(Err("タイムアウト".into()));
            }
        }
        if now.duration_since(self.last_gc) > Duration::from_secs(10) {
            self.last_gc = now;
            self.conntrack
                .retain(|_, t| now.duration_since(*t) < CONNTRACK_TTL);
            self.frags
                .retain(|_, (t, _)| now.duration_since(*t) < FRAGMENT_TTL);
        }
        if !self.frag_wait.is_empty() {
            let mut freed = 0;
            self.frag_wait.retain(|_, w| {
                let keep = now.duration_since(w.since) < FRAGMENT_WAIT;
                if !keep {
                    freed += w.bytes;
                }
                keep
            });
            self.frag_wait_bytes -= freed;
        }
    }

    fn status(&self) -> Status {
        let now = Instant::now();
        let mut s = self.shared.snapshot();
        let mut peers: Vec<PeerStatus> = self
            .peers
            .values()
            .map(|p| {
                let path = if p.send_session_ref().is_none() {
                    "idle".to_string()
                } else {
                    p.current_path(now, self.no_direct).to_string()
                };
                PeerStatus {
                    name: p.info.name.clone(),
                    fqdn: p.info.fqdn.clone(),
                    ip: p.info.ip,
                    ip6: p.info.ip6,
                    exit: p.info.exit,
                    key: p.info.key,
                    os: p.info.os.clone(),
                    online: p.info.online,
                    routes: p.info.routes.clone(),
                    tags: p.info.tags.clone(),
                    path,
                    rx_bytes: p.rx_bytes,
                    tx_bytes: p.tx_bytes,
                    last_handshake_secs: p
                        .last_handshake
                        .and_then(|t| t.elapsed().ok())
                        .map(|d| d.as_secs()),
                }
            })
            .collect();
        peers.sort_by_key(|p| p.ip);
        s.peers = peers;
        s.key = self.kp.public;
        s
    }
}

impl Peer {
    fn send_session_ref(&self) -> Option<&Session> {
        self.sessions
            .iter()
            .rev()
            .find(|s| s.confirmed && s.created.elapsed() < SESSION_MAX_AGE)
    }
}

/// IPv4-mapped IPv6 → IPv4, so addresses compare equal.
/// Whether an endpoint a peer told us about may be probed: one unicast host
/// with a port, not a broadcast or multicast group.
fn probe_target(a: SocketAddr) -> bool {
    a.port() != 0
        && match a.ip() {
            IpAddr::V4(ip) => {
                !(ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.octets()[0] == 0)
            }
            IpAddr::V6(ip) => !(ip.is_unspecified() || ip.is_multicast()),
        }
}

pub fn canonical(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), a.port()),
            None => a,
        },
        _ => a,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netsim_core::acl::{AclAction, AclProto, AclRule};
    use netsim_core::packet::{IpPayload, Ipv4Packet, TcpFlags, TcpSegment};
    use std::sync::Mutex;

    const ME: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

    fn info(key: Key, name: &str, ip: Ipv4Addr) -> PeerInfo {
        PeerInfo {
            key,
            name: name.into(),
            fqdn: format!("{name}.esdn"),
            ip,
            ip6: None,
            exit: false,
            endpoints: vec![],
            routes: vec![],
            tags: vec![],
            os: "test".into(),
            online: true,
            last_seen: 0,
            key_expires: None,
        }
    }

    /// An engine whose filter lets PEER reach ME on TCP port 80 only, and
    /// the receiver of what it hands to the device.
    async fn engine() -> (Engine, Key, mpsc::Receiver<Vec<u8>>) {
        let (e, peer, rx, _) = engine_with(&KeyPair::generate()).await;
        (e, peer, rx)
    }

    async fn engine_with(peer_kp: &KeyPair) -> (Engine, Key, mpsc::Receiver<Vec<u8>>, NetMap) {
        let kp = KeyPair::generate();
        let peer = peer_kp.public;
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (ctl_out, _ctl_out_rx) = mpsc::channel(16);
        let (_ctl_in_tx, ctl_in) = mpsc::channel(16);
        let (dev_tx, dev_out) = mpsc::channel(16);
        let (_dev_in, dev_rx) = mpsc::channel(16);
        let (_cmd, cmd_rx) = mpsc::channel(16);
        let (netmap_tx, _) = watch::channel(None);
        let io = EngineIo {
            udp,
            ctl_out,
            ctl_in,
            dev_tx,
            dev_rx,
            cmd_rx,
            netmap_tx,
        };
        let shared = Arc::new(Shared {
            st: Mutex::new(Status {
                connected: true,
                control: String::new(),
                name: String::new(),
                fqdn: String::new(),
                ip: None,
                ip6: None,
                exit_node: None,
                key_expires: None,
                key: kp.public,
                mode: "test".into(),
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
        let mut e = Engine::new(kp.clone(), &io, shared, true, vec![], vec![], None);
        let nm = NetMap {
            me: info(kp.public, "me", ME),
            peers: vec![info(peer, "peer", PEER)],
            domain: "esdn".into(),
            prefix: Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10),
            packet_filter: vec![AclRule {
                action: AclAction::Permit,
                proto: AclProto::Tcp,
                src: Ipv4Cidr::new(PEER, 32),
                dst: Ipv4Cidr::new(ME, 32),
                dst_ports: Some((80, 80)),
            }],
            packet_filter6: vec![],
            pending_routes: vec![],
        };
        e.apply_netmap(nm.clone());
        // keep the engine's channels open for the test's lifetime
        std::mem::forget((_ctl_out_rx, _ctl_in_tx, _dev_in, _cmd));
        (e, peer, dev_out, nm)
    }

    #[tokio::test]
    async fn a_handshake_cannot_be_replayed_after_the_peer_returns() {
        let peer_kp = KeyPair::generate();
        let (mut e, peer, _rx, nm) = engine_with(&peer_kp).await;
        let me = nm.me.key;
        let init = |ts: u64| {
            let mut hs = peer_kp.initiator(&me).unwrap();
            let mut buf = vec![0u8; 256];
            let n = hs.write_message(&ts.to_be_bytes(), &mut buf).unwrap();
            buf.truncate(n);
            buf
        };
        let sessions = |e: &Engine| e.peers.get(&peer).map_or(0, |p| p.sessions.len());
        let first = init(1_000);
        e.on_init(1, &first, Path::Relay);
        assert_eq!(sessions(&e), 1);
        e.on_init(2, &first, Path::Relay);
        assert_eq!(sessions(&e), 1, "replay accepted");

        // the peer leaves the map and comes back
        let mut empty = nm.clone();
        empty.peers.clear();
        e.apply_netmap(empty);
        e.apply_netmap(nm);
        assert_eq!(sessions(&e), 0);
        e.on_init(3, &first, Path::Relay);
        assert_eq!(sessions(&e), 0, "replay accepted after the peer returned");
        e.on_init(4, &init(2_000), Path::Relay);
        assert_eq!(sessions(&e), 1, "a fresh handshake is accepted");
    }

    fn syn(port: u16) -> Ipv4Packet {
        let mut p = Ipv4Packet::new(
            PEER,
            ME,
            IpPayload::Tcp(TcpSegment {
                src_port: 40000,
                dst_port: port,
                seq: 1,
                ack: 0,
                flags: TcpFlags(TcpFlags::SYN),
                window: 65535,
                mss: None,
                payload: vec![7; 200],
            }),
        );
        p.id = 4242;
        p.df = false;
        p
    }

    fn delivered(rx: &mut mpsc::Receiver<Vec<u8>>) -> usize {
        let mut n = 0;
        while rx.try_recv().is_ok() {
            n += 1;
        }
        n
    }

    #[test]
    fn only_unicast_endpoints_are_probed() {
        let ok = |s: &str| probe_target(s.parse().unwrap());
        assert!(ok("198.51.100.7:41641"));
        assert!(ok("[2001:db8::1]:41641"));
        for bad in [
            "255.255.255.255:9",
            "224.0.0.251:5353",
            "0.0.0.0:41641",
            "198.51.100.7:0",
            "[ff02::1]:9",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn fragments_cannot_dodge_the_port_filter() {
        let (mut e, peer, mut rx) = engine().await;
        // whole packets: the filter works
        e.on_inbound(peer, syn(80).encode());
        e.on_inbound(peer, syn(22).encode());
        assert_eq!(delivered(&mut rx), 1);

        // a SYN to a blocked port split into fragments stays blocked
        let frags = syn(22).fragment(68);
        assert!(frags.len() > 1);
        for f in &frags {
            e.on_inbound(peer, f.encode());
        }
        assert_eq!(delivered(&mut rx), 0, "fragmented SYN to :22 got through");

        // fragments of an allowed packet still pass, all of them
        let mut ok = syn(80);
        ok.id = 4243;
        let frags = ok.fragment(68);
        for f in &frags {
            e.on_inbound(peer, f.encode());
        }
        assert_eq!(delivered(&mut rx), frags.len());
    }

    #[tokio::test]
    async fn fragments_that_overtake_their_head_wait_for_it() {
        let (mut e, peer, mut rx) = engine().await;
        let mut ok = syn(80);
        ok.id = 500;
        let frags = ok.fragment(68);
        for f in frags.iter().rev() {
            e.on_inbound(peer, f.encode());
        }
        assert_eq!(delivered(&mut rx), frags.len(), "reordered datagram lost");

        // held fragments of a refused datagram are never released
        let mut bad = syn(22);
        bad.id = 501;
        for f in bad.fragment(68).iter().rev() {
            e.on_inbound(peer, f.encode());
        }
        assert_eq!(delivered(&mut rx), 0);
        assert!(e.frag_wait.is_empty() && e.frag_wait_bytes == 0);
    }

    #[tokio::test]
    async fn tiny_and_overlapping_fragments_are_dropped() {
        let (mut e, peer, mut rx) = engine().await;
        let whole = syn(22).encode();
        let ihl = 20;
        let fragment = |offset: usize, more: bool, data: &[u8]| {
            let mut b = whole[..ihl].to_vec();
            b.extend_from_slice(data);
            let total = b.len() as u16;
            b[2..4].copy_from_slice(&total.to_be_bytes());
            let flags = (offset as u16 / 8) | if more { 0x2000 } else { 0 };
            b[6..8].copy_from_slice(&flags.to_be_bytes());
            b
        };
        let tcp = &whole[ihl..];
        // first fragment with only 8 bytes of the TCP header: no ports to judge
        e.on_inbound(peer, fragment(0, true, &tcp[..8]));
        e.on_inbound(peer, fragment(8, false, &tcp[8..]));
        assert_eq!(delivered(&mut rx), 0);

        // allowed head (port 80), then a fragment at offset 0..20 rewriting
        // the header to port 22 is refused; one after the header passes
        let mut head = syn(80);
        head.id = 99;
        let head = head.encode();
        let h80 = fragment(0, true, &head[ihl..ihl + 24]);
        let mut h80 = h80;
        h80[4..6].copy_from_slice(&99u16.to_be_bytes());
        e.on_inbound(peer, h80);
        assert_eq!(delivered(&mut rx), 1);
        let mut overlap = fragment(16, true, &tcp[16..40]);
        overlap[4..6].copy_from_slice(&99u16.to_be_bytes());
        e.on_inbound(peer, overlap);
        assert_eq!(delivered(&mut rx), 0, "overlapping fragment accepted");
        let mut tail = fragment(24, false, &tcp[24..]);
        tail[4..6].copy_from_slice(&99u16.to_be_bytes());
        e.on_inbound(peer, tail);
        assert_eq!(delivered(&mut rx), 1);

        // a trailing fragment with no accepted head is dropped
        let mut stray = fragment(24, false, &tcp[24..]);
        stray[4..6].copy_from_slice(&7u16.to_be_bytes());
        e.on_inbound(peer, stray);
        assert_eq!(delivered(&mut rx), 0);
    }
}
