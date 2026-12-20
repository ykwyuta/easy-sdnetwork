//! Coordination server ("control plane") with a built-in relay and STUN.
//!
//! * Nodes connect over Noise IK (TCP). A node's static key is its identity;
//!   the first login needs a pre-authorised key issued by the admin.
//! * The server assigns overlay addresses (100.64.0.0/10), MagicDNS names,
//!   compiles the ACL policy into per-node packet filters and pushes a
//!   network map to every node whenever something changes.
//! * The same TCP connection relays end-to-end encrypted datagrams between
//!   nodes that cannot reach each other directly (like Tailscale's DERP).
//! * The same port number on UDP answers STUN binding requests so nodes can
//!   learn their public (NAT-mapped) address.
//! * An admin API (JSON lines and a small web page) listens on localhost.

use crate::ipv6;
use crate::keys::{Key, KeyPair};
use crate::policy::{NodeFacts, Policy};
use crate::private_endpoint::is_service_ip;
use crate::proto::{self, AdminReq, ClientMsg, Frame, NetMap, PeerInfo, ServerMsg};
use crate::{secure, stun};
use anyhow::{Context, Result, bail};
use netsim_core::Ipv4Cidr;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

#[derive(Clone, Debug)]
pub struct ControlConfig {
    /// TCP (control + relay) and UDP (STUN) address.
    pub listen: SocketAddr,
    /// Admin API, keep it on localhost.
    pub admin: SocketAddr,
    pub state_path: PathBuf,
    pub policy_path: Option<PathBuf>,
    pub domain: String,
    pub prefix: Ipv4Cidr,
    /// Lifetime of node identities. Zero keeps new keys valid indefinitely.
    pub node_key_hours: u64,
}

impl ControlConfig {
    pub fn new(listen: SocketAddr, state_path: PathBuf) -> Self {
        ControlConfig {
            listen,
            admin: SocketAddr::from(([127, 0, 0, 1], listen.port().wrapping_add(1))),
            state_path,
            policy_path: None,
            domain: "esdn".into(),
            prefix: Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10),
            node_key_hours: 90 * 24,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeRec {
    pub key: Key,
    pub name: String,
    pub hostname: String,
    pub ip: Ipv4Addr,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub os: String,
    pub created: u64,
    #[serde(default)]
    pub key_expires: Option<u64>,
    #[serde(default)]
    pub last_seen: u64,
    #[serde(default)]
    pub advertised_routes: Vec<Ipv4Cidr>,
    /// Routes approved by the admin (auto-approved ones are computed).
    #[serde(default)]
    pub approved_routes: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub endpoints: Vec<SocketAddr>,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub advertise_exit: bool,
    #[serde(default)]
    pub approved_exit: bool,
}

impl NodeRec {
    fn expired(&self, now: u64) -> bool {
        self.key_expires.is_some_and(|expires| expires <= now)
    }
    fn exit(&self) -> bool {
        self.advertise_exit && self.approved_exit && !self.expired(now_secs())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthKeyRec {
    pub key: String,
    pub reusable: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    pub created: u64,
    pub expires: u64,
    #[serde(default)]
    pub used: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistState {
    pub server_key: KeyPair,
    #[serde(default)]
    pub nodes: Vec<NodeRec>,
    #[serde(default)]
    pub auth_keys: Vec<AuthKeyRec>,
}

struct Conn {
    id: u64,
    ctl: mpsc::UnboundedSender<Vec<u8>>,
    relay: mpsc::Sender<Vec<u8>>,
    last_map: Option<NetMap>,
}

struct Inner {
    st: PersistState,
    policy: Policy,
    policy_text: Option<String>,
    conns: HashMap<Key, Conn>,
    next_conn: u64,
    dirty: bool,
}

pub struct ControlServer {
    cfg: ControlConfig,
    inner: Mutex<Inner>,
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_token(prefix: &str) -> String {
    let b: [u8; 24] = rand::random();
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{prefix}{hex}")
}

/// Turn a hostname into a DNS label.
pub fn sanitize_name(h: &str) -> String {
    let mut s: String = h
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let s = s.trim_matches('-');
    let s = if s.is_empty() { "node" } else { s };
    s.chars().take(50).collect()
}

impl ControlServer {
    /// Load (or create) the state file.
    pub fn open(cfg: ControlConfig) -> Result<Arc<ControlServer>> {
        let mut st: PersistState = if cfg.state_path.exists() {
            let t = std::fs::read_to_string(&cfg.state_path).context("状態ファイルを読めません")?;
            serde_json::from_str(&t).context("状態ファイルが壊れています")?
        } else {
            let st = PersistState {
                server_key: KeyPair::generate(),
                nodes: vec![],
                auth_keys: vec![],
            };
            if let Some(d) = cfg.state_path.parent() {
                std::fs::create_dir_all(d).ok();
            }
            save_state(&cfg.state_path, &st)?;
            st
        };
        if cfg.node_key_hours != 0 {
            let expires = now_secs().saturating_add(cfg.node_key_hours.saturating_mul(3600));
            let mut migrated = false;
            for node in &mut st.nodes {
                if node.key_expires.is_none() {
                    node.key_expires = Some(expires);
                    migrated = true;
                }
            }
            if migrated {
                save_state(&cfg.state_path, &st)?;
            }
        }
        let (policy, policy_text) = match &cfg.policy_path {
            Some(p) if p.exists() => {
                let t = std::fs::read_to_string(p)?;
                (Policy::parse(&t)?, Some(t))
            }
            Some(p) => bail!("ポリシーファイルがありません: {}", p.display()),
            None => (Policy::allow_all(), None),
        };
        Ok(Arc::new(ControlServer {
            cfg,
            inner: Mutex::new(Inner {
                st,
                policy,
                policy_text,
                conns: HashMap::new(),
                next_conn: 1,
                dirty: false,
            }),
        }))
    }

    pub fn public_key(&self) -> Key {
        self.inner.lock().unwrap().st.server_key.public
    }

    pub fn config(&self) -> &ControlConfig {
        &self.cfg
    }

    /// Bind all listeners and serve forever.
    pub async fn run(self: Arc<Self>) -> Result<()> {
        let (tcp, udp, admin) = self.bind().await?;
        self.serve(tcp, udp, admin).await
    }

    pub async fn bind(&self) -> Result<(TcpListener, UdpSocket, TcpListener)> {
        let tcp = crate::underlay::tcp(self.cfg.listen)
            .with_context(|| format!("{} を待受できません", self.cfg.listen))?;
        let la = tcp.local_addr()?;
        let udp = crate::underlay::udp(la).with_context(|| format!("UDP {la} を待受できません"))?;
        let admin = TcpListener::bind(self.cfg.admin)
            .await
            .with_context(|| format!("管理ポート {} を待受できません", self.cfg.admin))?;
        Ok((tcp, udp, admin))
    }

    pub async fn serve(
        self: Arc<Self>,
        tcp: TcpListener,
        udp: UdpSocket,
        admin: TcpListener,
    ) -> Result<()> {
        info!(
            "コントロールサーバ起動: {} (TCP 制御/リレー, UDP STUN), 管理 API {}, サーバ鍵 {}",
            tcp.local_addr()?,
            admin.local_addr()?,
            self.public_key()
        );
        tokio::spawn(stun_loop(udp));
        let me = self.clone();
        tokio::spawn(async move { me.admin_loop(admin).await });
        let me = self.clone();
        tokio::spawn(async move { me.housekeeping().await });
        loop {
            let (s, addr) = tcp.accept().await?;
            s.set_nodelay(true).ok();
            let me = self.clone();
            tokio::spawn(async move {
                if let Err(e) = me.handle_conn(s, addr).await {
                    debug!("接続 {addr} 終了: {e:#}");
                }
            });
        }
    }

    async fn housekeeping(self: Arc<Self>) {
        let mut mtime = self.policy_mtime();
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            // reload the policy file when it changes
            let m = self.policy_mtime();
            if m != mtime {
                mtime = m;
                if let Some(p) = &self.cfg.policy_path {
                    match std::fs::read_to_string(p)
                        .map_err(anyhow::Error::from)
                        .and_then(|t| Ok((Policy::parse(&t)?, t)))
                    {
                        Ok((pol, t)) => {
                            info!("ポリシーを再読み込みしました");
                            let mut g = self.inner.lock().unwrap();
                            g.policy = pol;
                            g.policy_text = Some(t);
                            drop(g);
                            self.broadcast();
                        }
                        Err(e) => warn!("ポリシーの再読み込みに失敗 (以前のポリシーを維持): {e:#}"),
                    }
                }
            }
            self.disconnect_expired();
            let mut g = self.inner.lock().unwrap();
            if g.dirty {
                g.dirty = false;
                if let Err(e) = save_state(&self.cfg.state_path, &g.st) {
                    warn!("状態の保存に失敗: {e:#}");
                }
            }
        }
    }

    fn policy_mtime(&self) -> Option<SystemTime> {
        self.cfg
            .policy_path
            .as_ref()
            .and_then(|p| std::fs::metadata(p).ok())
            .and_then(|m| m.modified().ok())
    }

    fn disconnect_expired(&self) {
        let mut g = self.inner.lock().unwrap();
        let now = now_secs();
        let expired: Vec<_> =
            g.st.nodes
                .iter()
                .filter(|n| n.expired(now) && g.conns.contains_key(&n.key))
                .map(|n| n.key)
                .collect();
        let stale_maps = g.conns.values().any(|conn| {
            conn.last_map
                .as_ref()
                .is_some_and(|map| map.peers.iter().any(|p| p.expired(now)))
        });
        if expired.is_empty() && !stale_maps {
            return;
        }
        for key in expired {
            if let Some(connection) = g.conns.remove(&key) {
                let _ = connection.ctl.send(proto::json_frame(&ServerMsg::Removed));
            }
        }
        drop(g);
        self.broadcast();
    }

    fn save_now(&self, g: &mut Inner) {
        g.dirty = false;
        if let Err(e) = save_state(&self.cfg.state_path, &g.st) {
            warn!("状態の保存に失敗: {e:#}");
        }
    }

    async fn handle_conn(self: Arc<Self>, s: TcpStream, addr: SocketAddr) -> Result<()> {
        let kp = self.inner.lock().unwrap().st.server_key.clone();
        let (node_key, mut r, mut w) =
            tokio::time::timeout(Duration::from_secs(10), secure::server(s, &kp))
                .await
                .context("ハンドシェイクのタイムアウト")??;
        let first = tokio::time::timeout(Duration::from_secs(10), r.recv())
            .await
            .context("ログインのタイムアウト")??;
        let login = match proto::parse_frame::<ClientMsg>(&first)? {
            Frame::Json(m @ ClientMsg::Login { .. }) => m,
            _ => bail!("最初のメッセージは login である必要があります"),
        };
        if let Err(e) = self.login(&node_key, login) {
            let msg = proto::json_frame(&ServerMsg::LoginError {
                message: format!("{e:#}"),
            });
            w.send(&msg).await.ok();
            w.shutdown().await;
            bail!("ログイン拒否 {}: {e:#}", node_key.short());
        }
        let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (relay_tx, mut relay_rx) = mpsc::channel::<Vec<u8>>(2048);
        let id = {
            let mut g = self.inner.lock().unwrap();
            let id = g.next_conn;
            g.next_conn += 1;
            if let Some(old) = g.conns.insert(
                node_key,
                Conn {
                    id,
                    ctl: ctl_tx,
                    relay: relay_tx,
                    last_map: None,
                },
            ) {
                debug!("{} の古い接続を置き換え (#{})", node_key.short(), old.id);
            }
            if let Some(n) = g.st.nodes.iter().find(|n| n.key == node_key) {
                info!("ノード接続: {} ({}) from {addr}", n.name, n.ip);
            }
            id
        };
        self.broadcast();

        let writer = tokio::spawn(async move {
            loop {
                let f = tokio::select! {
                    biased;
                    f = ctl_rx.recv() => f,
                    f = relay_rx.recv() => f,
                };
                let Some(f) = f else { break };
                if w.send(&f).await.is_err() {
                    break;
                }
            }
            w.shutdown().await;
        });

        let res: Result<()> = async {
            loop {
                let b = r.recv().await?;
                match proto::parse_frame::<ClientMsg>(&b)? {
                    Frame::Relay(dst, data) => {
                        let g = self.inner.lock().unwrap();
                        if let Some(c) = g.conns.get(&dst) {
                            // like UDP: drop when the receiver is slow
                            let _ = c.relay.try_send(proto::relay_frame(&node_key, &data));
                        }
                    }
                    Frame::Json(ClientMsg::Endpoints { endpoints }) => {
                        let mut g = self.inner.lock().unwrap();
                        if let Some(n) = g.st.nodes.iter_mut().find(|n| n.key == node_key) {
                            n.endpoints = endpoints;
                        }
                        drop(g);
                        self.broadcast();
                    }
                    Frame::Json(ClientMsg::Logout) => {
                        let mut g = self.inner.lock().unwrap();
                        g.st.nodes.retain(|n| n.key != node_key);
                        self.save_now(&mut g);
                        info!("ノード {} がログアウトしました", node_key.short());
                        return Ok(());
                    }
                    Frame::Json(ClientMsg::Login { .. }) => {}
                }
            }
        }
        .await;

        {
            let mut g = self.inner.lock().unwrap();
            if g.conns.get(&node_key).map(|c| c.id) == Some(id) {
                g.conns.remove(&node_key);
                if let Some(n) = g.st.nodes.iter_mut().find(|n| n.key == node_key) {
                    n.last_seen = now_secs();
                    info!("ノード切断: {} ({})", n.name, n.ip);
                }
                g.dirty = true;
            }
        }
        writer.abort();
        self.broadcast();
        res
    }

    fn login(&self, key: &Key, m: ClientMsg) -> Result<()> {
        let ClientMsg::Login {
            auth_key,
            hostname,
            os,
            advertise_routes,
            endpoints,
            ipv6,
            advertise_exit,
            ..
        } = m
        else {
            unreachable!()
        };
        let mut g = self.inner.lock().unwrap();
        let now = now_secs();
        if let Some(n) = g.st.nodes.iter_mut().find(|n| n.key == *key) {
            if n.expired(now) {
                bail!(
                    "ノード鍵が期限切れです。新しい認証キーで esdn up --new-key を実行してください"
                );
            }
            n.os = os;
            n.hostname = hostname;
            n.advertised_routes = advertise_routes;
            n.endpoints = endpoints;
            n.ipv6 = ipv6;
            n.advertise_exit = advertise_exit;
            n.last_seen = now;
            g.dirty = true;
            return Ok(());
        }
        let Some(ak) = auth_key else {
            bail!("未登録のノードです。--auth-key を指定してください")
        };
        let Some(rec) = g.st.auth_keys.iter_mut().find(|k| k.key == ak) else {
            bail!("認証キーが無効です")
        };
        if rec.expires <= now {
            bail!("認証キーの有効期限が切れています");
        }
        if rec.used && !rec.reusable {
            bail!("この認証キーは使用済みです (使い捨て)");
        }
        rec.used = true;
        let tags = rec.tags.clone();
        let ip = alloc_ip(&self.cfg.prefix, &g.st.nodes)
            .context("割り当て可能なアドレスがありません")?;
        let name = unique_name(&sanitize_name(&hostname), &g.st.nodes);
        info!("新しいノードを登録: {name} {ip} tags={tags:?}");
        g.st.nodes.push(NodeRec {
            key: *key,
            name,
            hostname,
            ip,
            tags,
            os,
            created: now,
            key_expires: (self.cfg.node_key_hours != 0)
                .then(|| now.saturating_add(self.cfg.node_key_hours.saturating_mul(3600))),
            last_seen: now,
            advertised_routes: advertise_routes,
            approved_routes: vec![],
            endpoints,
            ipv6,
            advertise_exit,
            approved_exit: false,
        });
        self.save_now(&mut g);
        Ok(())
    }

    fn effective_routes(policy: &Policy, n: &NodeRec) -> Vec<Ipv4Cidr> {
        if n.expired(now_secs()) {
            return Vec::new();
        }
        let facts = NodeFacts {
            name: n.name.clone(),
            ip: n.ip,
            tags: n.tags.clone(),
            routes: vec![],
        };
        let auto = policy.auto_approved(&facts, &n.advertised_routes);
        n.advertised_routes
            .iter()
            .filter(|r| auto.contains(r) || n.approved_routes.iter().any(|a| a.net() == r.net()))
            .map(|r| r.net())
            .collect()
    }

    fn published_routes(g: &Inner) -> Vec<Vec<Ipv4Cidr>> {
        let mut routes: Vec<Vec<Ipv4Cidr>> =
            g.st.nodes
                .iter()
                .map(|n| Self::effective_routes(&g.policy, n))
                .collect();
        // Publish a service address only when it has a single approved owner.
        let mut owners: HashMap<_, _> =
            g.st.nodes
                .iter()
                .filter(|n| is_service_ip(n.ip))
                .map(|n| (n.ip, None))
                .collect();
        for (node, routes) in g.st.nodes.iter().zip(&routes) {
            for route in routes
                .iter()
                .filter(|r| r.prefix == 32 && is_service_ip(r.addr))
            {
                owners
                    .entry(route.addr)
                    .and_modify(|owner| {
                        if *owner != Some(node.key) {
                            *owner = None;
                        }
                    })
                    .or_insert(Some(node.key));
            }
        }
        for (node, routes) in g.st.nodes.iter().zip(&mut routes) {
            routes.retain(|route| {
                route.prefix != 32
                    || owners
                        .get(&route.addr)
                        .is_none_or(|owner| *owner == Some(node.key))
            });
        }
        routes
    }

    fn netmaps(&self, g: &Inner) -> Vec<(Key, NetMap)> {
        let routes = Self::published_routes(g);
        let facts: Vec<NodeFacts> =
            g.st.nodes
                .iter()
                .zip(&routes)
                .map(|(n, r)| {
                    let mut routes = r.clone();
                    if n.exit() {
                        routes.push(Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0));
                    }
                    NodeFacts {
                        name: n.name.clone(),
                        ip: n.ip,
                        tags: n.tags.clone(),
                        routes,
                    }
                })
                .collect();
        let infos: Vec<PeerInfo> =
            g.st.nodes
                .iter()
                .zip(&routes)
                .map(|(n, r)| PeerInfo {
                    key: n.key,
                    name: n.name.clone(),
                    fqdn: format!("{}.{}", n.name, self.cfg.domain),
                    ip: n.ip,
                    ip6: n.ipv6.then(|| ipv6::node_address(n.ip)),
                    exit: n.exit(),
                    endpoints: n.endpoints.clone(),
                    routes: r.clone(),
                    tags: n.tags.clone(),
                    os: n.os.clone(),
                    online: g.conns.contains_key(&n.key),
                    last_seen: if g.conns.contains_key(&n.key) {
                        now_secs()
                    } else {
                        n.last_seen
                    },
                    key_expires: n.key_expires,
                })
                .collect();
        let mut out = Vec::new();
        for (i, n) in g.st.nodes.iter().enumerate() {
            if n.expired(now_secs()) || !g.conns.contains_key(&n.key) {
                continue;
            }
            let mut me = infos[i].clone();
            me.last_seen = 0;
            let peers = infos
                .iter()
                .enumerate()
                .filter(|(j, p)| *j != i && !p.expired(now_secs()))
                .map(|(_, p)| {
                    let mut p = p.clone();
                    // last_seen of online peers would change every push
                    if p.online {
                        p.last_seen = 0;
                    }
                    p
                })
                .collect();
            out.push((
                n.key,
                NetMap {
                    me,
                    peers,
                    domain: self.cfg.domain.clone(),
                    prefix: self.cfg.prefix,
                    packet_filter: g.policy.compile_for(&facts[i], &facts),
                    packet_filter6: g.policy.compile_for6(&facts[i], &facts, n.exit()),
                    pending_routes: n
                        .advertised_routes
                        .iter()
                        .filter(|r| !routes[i].contains(&r.net()))
                        .copied()
                        .collect(),
                },
            ));
        }
        out
    }

    /// Push changed network maps to every connected node.
    pub fn broadcast(&self) {
        let mut g = self.inner.lock().unwrap();
        let maps = self.netmaps(&g);
        for (k, m) in maps {
            if let Some(c) = g.conns.get_mut(&k)
                && c.last_map.as_ref() != Some(&m)
            {
                let _ = c.ctl.send(proto::json_frame(&ServerMsg::NetMap(m.clone())));
                c.last_map = Some(m);
            }
        }
    }

    fn find_node<'a>(g: &'a mut Inner, sel: &str) -> Result<&'a mut NodeRec> {
        let sel = sel.trim();
        g.st.nodes
            .iter_mut()
            .find(|n| {
                n.name.eq_ignore_ascii_case(sel)
                    || n.ip.to_string() == sel
                    || n.key.to_string() == sel
            })
            .with_context(|| format!("ノードが見つかりません: {sel}"))
    }

    /// Execute an admin request.
    pub fn admin(&self, req: AdminReq) -> Result<Value> {
        let mut g = self.inner.lock().unwrap();
        let res = match req {
            AdminReq::Info => json!({
                "server_key": g.st.server_key.public.to_string(),
                "listen": self.cfg.listen.to_string(),
                "domain": self.cfg.domain,
                "prefix": self.cfg.prefix.to_string(),
                "nodes": g.st.nodes.len(),
                "online": g.conns.len(),
                "policy": g.policy_text.clone().unwrap_or_else(|| serde_json::to_string_pretty(&Policy::allow_all()).unwrap()),
            }),
            AdminReq::Nodes => {
                let v: Vec<Value> = g
                    .st
                    .nodes
                    .iter()
                    .zip(Self::published_routes(&g))
                    .map(|(n, routes)| {
                        json!({
                            "name": n.name, "ip": n.ip.to_string(), "key": n.key.to_string(), "hostname": n.hostname,
                            "os": n.os, "tags": n.tags, "online": g.conns.contains_key(&n.key),
                            "last_seen": n.last_seen, "created": n.created,
                            "key_expires": n.key_expires, "key_expired": n.expired(now_secs()),
                            "ip6": n.ipv6.then(|| ipv6::node_address(n.ip)),
                            "advertise_exit": n.advertise_exit, "exit": n.exit(),
                            "endpoints": n.endpoints.iter().map(|e| e.to_string()).collect::<Vec<_>>(),
                            "advertised_routes": n.advertised_routes.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
                            "routes": routes.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                json!(v)
            }
            AdminReq::CreateAuthKey {
                reusable,
                tags,
                expiry_hours,
            } => {
                for t in &tags {
                    if !t.starts_with("tag:") {
                        bail!("タグは tag: で始めてください: {t}");
                    }
                }
                let now = now_secs();
                let rec = AuthKeyRec {
                    key: random_token("esdnkey-"),
                    reusable,
                    tags,
                    created: now,
                    expires: now + expiry_hours.unwrap_or(24).max(1) * 3600,
                    used: false,
                };
                g.st.auth_keys.push(rec.clone());
                self.save_now(&mut g);
                json!({
                    "auth_key": rec.key, "reusable": rec.reusable, "tags": rec.tags, "expires": rec.expires,
                    "server_key": g.st.server_key.public.to_string(),
                })
            }
            AdminReq::AuthKeys => {
                let now = now_secs();
                g.st.auth_keys
                    .retain(|k| k.expires > now && (k.reusable || !k.used));
                json!(g.st.auth_keys.iter().map(|k| json!({
                    "key": format!("{}…", &k.key[..16]), "reusable": k.reusable, "tags": k.tags, "expires": k.expires, "used": k.used
                })).collect::<Vec<_>>())
            }
            AdminReq::DeleteNode { node } => {
                let key = Self::find_node(&mut g, &node)?.key;
                g.st.nodes.retain(|n| n.key != key);
                if let Some(c) = g.conns.remove(&key) {
                    let _ = c.ctl.send(proto::json_frame(&ServerMsg::Removed));
                }
                self.save_now(&mut g);
                json!({"deleted": node})
            }
            AdminReq::ApproveRoutes { node, routes } => {
                let n = Self::find_node(&mut g, &node)?;
                n.approved_routes = routes.iter().map(|r| r.net()).collect();
                let v = json!({"node": n.name, "approved_routes": n.approved_routes.iter().map(|r| r.to_string()).collect::<Vec<_>>()});
                self.save_now(&mut g);
                v
            }
            AdminReq::ApproveExit { node, enabled } => {
                let n = Self::find_node(&mut g, &node)?;
                if enabled && !n.advertise_exit {
                    bail!("このノードは出口ノードを広告していません");
                }
                n.approved_exit = enabled;
                let v = json!({"node": n.name, "exit": n.exit()});
                self.save_now(&mut g);
                v
            }
            AdminReq::SetTags { node, tags } => {
                for t in &tags {
                    if !t.starts_with("tag:") {
                        bail!("タグは tag: で始めてください: {t}");
                    }
                }
                let n = Self::find_node(&mut g, &node)?;
                n.tags = tags;
                let v = json!({"node": n.name, "tags": n.tags});
                self.save_now(&mut g);
                v
            }
            AdminReq::Rename { node, name } => {
                let name = sanitize_name(&name);
                let key = Self::find_node(&mut g, &node)?.key;
                if g.st.nodes.iter().any(|n| n.key != key && n.name == name) {
                    bail!("名前 {name} は使用中です");
                }
                Self::find_node(&mut g, &node)?.name = name.clone();
                self.save_now(&mut g);
                json!({"renamed": name})
            }
        };
        drop(g);
        self.broadcast();
        Ok(res)
    }

    async fn admin_loop(self: Arc<Self>, l: TcpListener) {
        loop {
            let Ok((s, peer)) = l.accept().await else {
                continue;
            };
            if !peer.ip().is_loopback() {
                continue;
            }
            let me = self.clone();
            tokio::spawn(async move {
                let _ = me.admin_conn(s).await;
            });
        }
    }

    async fn admin_conn(self: Arc<Self>, s: TcpStream) -> Result<()> {
        let (r, mut w) = s.into_split();
        let mut lines = BufReader::new(r).lines();
        while let Some(line) = lines.next_line().await? {
            if line.starts_with("GET ") || line.starts_with("POST ") {
                return crate::web::serve_admin(self.clone(), line, lines, w).await;
            }
            let resp = match serde_json::from_str::<AdminReq>(&line) {
                Ok(req) => match self.admin(req) {
                    Ok(v) => json!({"ok": true, "result": v}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                },
                Err(e) => json!({"ok": false, "error": format!("不正な要求: {e}")}),
            };
            w.write_all(format!("{resp}\n").as_bytes()).await?;
        }
        Ok(())
    }
}

fn save_state(path: &PathBuf, st: &PersistState) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(st)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).ok();
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn alloc_ip(prefix: &Ipv4Cidr, nodes: &[NodeRec]) -> Option<Ipv4Addr> {
    let base = u32::from(prefix.network());
    let size = 1u64 << (32 - prefix.prefix as u32);
    let reserved = Ipv4Addr::new(100, 100, 100, 100);
    (1..size.saturating_sub(1))
        .map(|i| Ipv4Addr::from(base + i as u32))
        .find(|ip| {
            *ip != reserved
                && !is_service_ip(*ip)
                && ip.octets()[3] != 0
                && ip.octets()[3] != 255
                && !nodes.iter().any(|n| n.ip == *ip)
        })
}

fn unique_name(base: &str, nodes: &[NodeRec]) -> String {
    if !nodes.iter().any(|n| n.name == base) {
        return base.to_string();
    }
    (2..)
        .map(|i| format!("{base}-{i}"))
        .find(|c| !nodes.iter().any(|n| &n.name == c))
        .unwrap()
}

async fn stun_loop(udp: UdpSocket) {
    let mut buf = [0u8; 1500];
    loop {
        let Ok((n, from)) = udp.recv_from(&mut buf).await else {
            continue;
        };
        if let Some(tx) = stun::parse_request(&buf[..n]) {
            let _ = udp.send_to(&stun::response(&tx, from), from).await;
        }
    }
}

/// Send one admin request to a running server.
pub async fn admin_request(addr: SocketAddr, req: &AdminReq) -> Result<Value> {
    let s = TcpStream::connect(addr).await.with_context(|| {
        format!("管理 API {addr} に接続できません (esdn control は起動していますか?)")
    })?;
    let (r, mut w) = s.into_split();
    w.write_all(format!("{}\n", serde_json::to_string(req)?).as_bytes())
        .await?;
    let mut lines = BufReader::new(r).lines();
    let line = lines.next_line().await?.context("応答がありません")?;
    let v: Value = serde_json::from_str(&line)?;
    if v["ok"].as_bool() == Some(true) {
        Ok(v["result"].clone())
    } else {
        bail!("{}", v["error"].as_str().unwrap_or("error"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_and_ips() {
        assert_eq!(sanitize_name("My_Laptop.local"), "my-laptop-local");
        assert_eq!(sanitize_name("--"), "node");
        let p = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10);
        assert_eq!(alloc_ip(&p, &[]), Some(Ipv4Addr::new(100, 64, 0, 1)));
    }

    #[test]
    fn an_expired_key_cannot_log_in_or_advertise_routes() {
        let path =
            std::env::temp_dir().join(format!("esdn-expiry-{:x}.json", rand::random::<u64>()));
        let cfg = ControlConfig::new("127.0.0.1:0".parse().unwrap(), path.clone());
        let server = ControlServer::open(cfg.clone()).unwrap();
        let grant = server
            .admin(AdminReq::CreateAuthKey {
                reusable: true,
                tags: vec![],
                expiry_hours: Some(1),
            })
            .unwrap();
        let login = || ClientMsg::Login {
            auth_key: Some(grant["auth_key"].as_str().unwrap().to_owned()),
            hostname: "client".into(),
            os: "test".into(),
            version: "test".into(),
            advertise_routes: vec!["192.168.0.0/24".parse().unwrap()],
            endpoints: vec![],
            ipv6: true,
            advertise_exit: true,
        };
        let key = KeyPair::generate().public;
        server.login(&key, login()).unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        let (relay, _relay_rx) = mpsc::channel(1);
        {
            let mut inner = server.inner.lock().unwrap();
            assert!(inner.st.nodes[0].key_expires.unwrap() > now_secs());
            inner.st.nodes[0].key_expires = Some(now_secs());
            inner.st.nodes[0].approved_exit = true;
            inner.st.nodes[0].approved_routes = vec!["192.168.0.0/24".parse().unwrap()];
            inner.conns.insert(
                key,
                Conn {
                    id: 1,
                    ctl: tx,
                    relay,
                    last_map: None,
                },
            );
            server.save_now(&mut inner);
        }
        server.disconnect_expired();
        assert!(server.inner.lock().unwrap().conns.is_empty());
        let reloaded = ControlServer::open(cfg).unwrap();
        assert!(reloaded.login(&key, login()).is_err());
        let inner = reloaded.inner.lock().unwrap();
        assert!(ControlServer::published_routes(&inner)[0].is_empty());
        assert!(!inner.st.nodes[0].exit());
        drop(inner);
        std::fs::remove_file(path).unwrap();
    }
}
