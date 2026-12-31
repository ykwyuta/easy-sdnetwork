#![allow(clippy::large_enum_variant)]

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use esdn::agent::{self, AgentConfig, Mode, PrivateEndpoint};
use esdn::control::{self, ControlConfig, ControlServer};
use esdn::keys::{Key, KeyPair};
use esdn::proto::{AdminReq, LocalReq, Status};
use netsim_core::Ipv4Cidr;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "esdn",
    version,
    about = "easy-sdnetwork: Tailscale 風のメッシュ VPN を簡単に構成するツール"
)]
struct Cli {
    /// 詳細ログ (-v: debug, -vv: trace)
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// コーディネーションサーバ (制御 + リレー + STUN) を起動する
    Control {
        /// 待受アドレス (TCP: 制御/リレー, UDP: STUN)
        #[arg(long, default_value = "0.0.0.0:7443")]
        listen: SocketAddr,
        /// 管理 API / Web 画面 (既定: 127.0.0.1:<listen+1>)
        #[arg(long)]
        admin: Option<SocketAddr>,
        /// 状態ファイル (サーバ鍵・ノード・認証キー)
        #[arg(long, default_value = "esdn-control.json")]
        state: PathBuf,
        /// ACL ポリシーファイル (JSON)。変更は自動で再読み込みされる
        #[arg(long)]
        policy: Option<PathBuf>,
        /// MagicDNS のドメイン
        #[arg(long, default_value = "esdn")]
        domain: String,
        /// オーバーレイのアドレス範囲
        #[arg(long, default_value = "100.64.0.0/10")]
        prefix: Ipv4Cidr,
        /// ノード鍵の有効時間 (0 は無期限)
        #[arg(long, default_value_t = 2160)]
        node_key_hours: u64,
    },
    /// 起動中のコーディネーションサーバを管理する
    Admin {
        /// 管理 API のアドレス
        #[arg(long, default_value = "127.0.0.1:7444")]
        admin: SocketAddr,
        /// esdn control の状態ファイル (横の .api-token を認証に使う)
        #[arg(long, default_value = "esdn-control.json")]
        state: PathBuf,
        #[command(subcommand)]
        cmd: AdminCmd,
    },
    /// このマシンをネットワークに参加させる (ノードエージェント)
    Up(UpArgs),
    /// 接続状態とピアの一覧
    Status {
        #[arg(long)]
        json: bool,
        #[arg(long, default_value = "127.0.0.1:41112")]
        local_api: SocketAddr,
        /// esdn up の状態ファイル (横の .api-token を認証に使う)
        #[arg(long)]
        state: Option<PathBuf>,
    },
    /// ピアへの到達性と経路 (direct / relay) を確認する
    Ping {
        /// ピア名、FQDN または 100.x アドレス
        target: String,
        #[arg(short, default_value_t = 4)]
        c: u32,
        #[arg(long, default_value = "127.0.0.1:41112")]
        local_api: SocketAddr,
        /// esdn up の状態ファイル (横の .api-token を認証に使う)
        #[arg(long)]
        state: Option<PathBuf>,
    },
    /// ネットワークから抜ける (ノードを削除し、エージェントを停止)
    Logout {
        #[arg(long, default_value = "127.0.0.1:41112")]
        local_api: SocketAddr,
        /// esdn up の状態ファイル (横の .api-token を認証に使う)
        #[arg(long)]
        state: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AdminCmd {
    /// サーバ情報
    Info,
    /// 管理画面の URL (API トークン付き) を表示する
    Web,
    /// ノード一覧
    Nodes {
        #[arg(long)]
        json: bool,
    },
    /// 認証キーを発行し、参加コマンドを表示する
    Authkey {
        /// 何台でも使えるキーにする
        #[arg(long)]
        reusable: bool,
        /// 付与するタグ (tag:xxx)。複数可
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// 有効期限 (時間)
        #[arg(long, default_value_t = 24)]
        expiry: u64,
        /// 参加するノードに付ける名前 (確定名。ACL でノード名として参照できる)。使い捨てキーになる
        #[arg(long, conflicts_with = "reusable")]
        name: Option<String>,
        /// 参加コマンドに表示するサーバのアドレス (host:port)
        #[arg(long)]
        control: Option<String>,
    },
    /// 未使用の認証キー一覧
    Authkeys,
    /// ノードを削除する
    Delete { node: String },
    /// サブネット経路を承認する (空にすると取り消し)
    Approve { node: String, routes: Vec<Ipv4Cidr> },
    /// 出口ノードの広告を承認する
    ApproveExit {
        node: String,
        #[arg(long)]
        revoke: bool,
    },
    /// ノードのタグを設定する
    Tag { node: String, tags: Vec<String> },
    /// ノード名 (MagicDNS 名) を変更する
    Rename { node: String, name: String },
}

#[derive(clap::Args)]
struct UpArgs {
    /// コーディネーションサーバ (host:port)
    #[arg(long)]
    control: Option<String>,
    /// サーバの公開鍵 (esdn admin authkey が表示します)
    #[arg(long)]
    control_key: Option<Key>,
    /// 認証キー (初回のみ必要)
    #[arg(long)]
    auth_key: Option<String>,
    /// 新しいノード鍵で再登録する (新しい参加用キーが必要)
    #[arg(long, requires = "auth_key")]
    new_key: bool,
    /// ノード名 (既定: ホスト名)
    #[arg(long)]
    hostname: Option<String>,
    /// ノード鍵などを保存するファイル
    #[arg(long)]
    state: Option<PathBuf>,
    /// ピア間通信の UDP ポート (0 = 自動)
    #[arg(long, default_value_t = 41641)]
    port: u16,
    /// OS の仮想インターフェースを使う (Linux: TUN / Windows: Wintun、要管理者権限)。既定はユーザ空間モード
    #[arg(long, num_args = 0..=1, default_missing_value = "esdn0")]
    tun: Option<String>,
    /// SOCKS5 プロキシ (ユーザ空間モード)。"off" で無効
    #[arg(long, default_value = "127.0.0.1:1055")]
    socks5: String,
    /// MagicDNS サーバ。"off" で無効
    #[arg(long, default_value = "127.0.0.1:53535")]
    dns: String,
    /// MagicDNS で答えられない名前の転送先 (例: 1.1.1.1:53)
    #[arg(long)]
    dns_upstream: Option<SocketAddr>,
    /// このノードのポートを公開する (ユーザ空間モード): 80 / 80=8080 / 80=192.168.1.5:80
    #[arg(long)]
    serve: Vec<String>,
    /// オーバーレイの UDP ポートを実サービスへ中継する (例: 5353=192.168.1.10:53)
    #[arg(long, conflicts_with = "tun")]
    serve_udp: Vec<String>,
    /// ノード IP または専用 IP で TCP サービスを公開 (例: :443=192.168.1.10:8443)
    #[arg(long, conflicts_with = "tun")]
    private_endpoint: Vec<PrivateEndpoint>,
    /// ローカルポートをピアへ転送: 8080=pc2:80 / 127.0.0.1:2222=pc2:22
    #[arg(long)]
    forward: Vec<String>,
    /// ローカル UDP ポートをピアへ転送 (例: 5353=pc2:53)
    #[arg(long, conflicts_with = "tun")]
    forward_udp: Vec<String>,
    /// このノード経由で到達できるサブネット (カンマ区切り)
    #[arg(long, value_delimiter = ',')]
    advertise_routes: Vec<Ipv4Cidr>,
    /// SOCKS5 / ポート転送向けの出口ノードを提供する
    #[arg(long, conflicts_with_all = ["exit_node", "tun"])]
    advertise_exit_node: bool,
    /// 出口ノードとして、このホストの LAN (プライベートアドレス) への中継も許可する
    #[arg(long, requires = "advertise_exit_node")]
    exit_node_allow_lan: bool,
    /// オーバーレイ外の通信に使う承認済みの出口ノードを選択する
    #[arg(long, conflicts_with = "tun")]
    exit_node: Option<String>,
    /// ローカル API (esdn status / ping が使う)
    #[arg(long, default_value = "127.0.0.1:41112")]
    local_api: SocketAddr,
    /// 直接通信を使わず常にリレーを使う
    #[arg(long)]
    relay_only: bool,
    /// UPnP IGD 対応ルータで直接通信の UDP ポートを開く
    #[arg(long, conflicts_with = "relay_only")]
    upnp: bool,
    /// NAT-PMP 対応ルータ (IPv4) で直接通信の UDP ポートを開く
    #[arg(long, conflicts_with = "relay_only")]
    nat_pmp: Option<std::net::Ipv4Addr>,
    /// TUN モードで MagicDNS を OS の名前解決に登録しない
    #[arg(long)]
    no_os_dns: bool,
    /// 追加で広告するエンドポイント (ポートフォワード済みの公開アドレスなど)
    #[arg(long)]
    endpoint: Vec<SocketAddr>,
}

#[derive(Serialize, Deserialize)]
struct NodeState {
    key: KeyPair,
    #[serde(default)]
    control: Option<String>,
    #[serde(default)]
    control_key: Option<Key>,
}

fn default_state_path() -> PathBuf {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))
    };
    base.unwrap_or_else(|| PathBuf::from("."))
        .join("esdn")
        .join("node.json")
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "node".into())
}

fn opt_addr(s: &str) -> Result<Option<SocketAddr>> {
    if s.eq_ignore_ascii_case("off") || s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(
            s.parse()
                .with_context(|| format!("アドレスが不正です: {s}"))?,
        ))
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let level = match cli.verbose {
        0 => tracing::Level::INFO,
        1 => tracing::Level::DEBUG,
        _ => tracing::Level::TRACE,
    };
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .init();
    if let Err(e) = run(cli.cmd).await {
        eprintln!("エラー: {e:#}");
        std::process::exit(1);
    }
}

async fn run(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Control {
            listen,
            admin,
            state,
            policy,
            domain,
            prefix,
            node_key_hours,
        } => {
            let mut cfg = ControlConfig::new(listen, state);
            if let Some(a) = admin {
                cfg.admin = a;
            }
            cfg.policy_path = policy;
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            if !esdn::proto::valid_domain(&domain) {
                bail!(
                    "--domain {domain:?} は DNS ドメインとして不正です (英数字とハイフンのラベルを . でつなげてください)"
                );
            }
            cfg.domain = domain;
            cfg.prefix = prefix.net();
            cfg.node_key_hours = node_key_hours;
            cfg.admin_token = esdn::apiauth::new_token();
            let admin = cfg.admin;
            let token_path = esdn::apiauth::token_path(&cfg.state_path);
            esdn::apiauth::write_token(&token_path, &cfg.admin_token)?;
            let srv = ControlServer::open(cfg)?;
            println!("サーバ鍵: {}", srv.public_key());
            println!("管理 API トークン: {}", token_path.display());
            println!("管理画面: esdn admin web で URL を表示します");
            println!("ノードを追加するには: esdn admin --admin {admin} authkey");
            srv.run().await
        }
        Cmd::Admin { admin, state, cmd } => {
            let token = esdn::apiauth::read_token(&esdn::apiauth::token_path(&state))?;
            admin_cmd(admin, &token, cmd).await
        }
        Cmd::Up(a) => up(a).await,
        Cmd::Status {
            json,
            local_api,
            state,
        } => {
            let token = local_token(state)?;
            let mut st: Option<Status> = None;
            agent::local_request(local_api, &token, &LocalReq::Status, |v| {
                st = serde_json::from_value(v).ok();
                false
            })
            .await?;
            let st = st.context("不正な応答")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                print_status(&st);
            }
            Ok(())
        }
        Cmd::Ping {
            target,
            c,
            local_api,
            state,
        } => {
            let token = local_token(state)?;
            let mut ok = 0;
            agent::local_request(
                local_api,
                &token,
                &LocalReq::Ping {
                    target: target.clone(),
                    count: c,
                },
                |v| {
                    if v["done"].as_bool() == Some(true) {
                        return false;
                    }
                    if let Some(e) = v["error"].as_str() {
                        println!("{target}: {e}");
                    } else {
                        ok += 1;
                        println!(
                            "pong from {} ({}) via {} in {:.2}ms",
                            v["name"].as_str().unwrap_or(""),
                            v["ip"].as_str().unwrap_or(""),
                            v["via"].as_str().unwrap_or(""),
                            v["rtt_ms"].as_f64().unwrap_or(0.0)
                        );
                    }
                    true
                },
            )
            .await?;
            if ok == 0 {
                bail!("応答がありません");
            }
            Ok(())
        }
        Cmd::Logout { local_api, state } => {
            let token = local_token(state)?;
            agent::local_request(local_api, &token, &LocalReq::Logout, |_| false).await?;
            println!("ログアウトしました");
            Ok(())
        }
    }
}

/// The local API token of the `esdn up` that uses this state file.
fn local_token(state: Option<PathBuf>) -> Result<String> {
    let state = state.unwrap_or_else(default_state_path);
    esdn::apiauth::read_token(&esdn::apiauth::token_path(&state))
}

async fn admin_cmd(admin: SocketAddr, token: &str, cmd: AdminCmd) -> Result<()> {
    if let AdminCmd::Web = cmd {
        // the token goes in the fragment: browsers never send it anywhere
        println!("http://{admin}/#token={token}");
        return Ok(());
    }
    let req = match &cmd {
        AdminCmd::Info | AdminCmd::Web => AdminReq::Info,
        AdminCmd::Nodes { .. } => AdminReq::Nodes,
        AdminCmd::Authkey {
            reusable,
            tags,
            expiry,
            name,
            ..
        } => AdminReq::CreateAuthKey {
            reusable: *reusable,
            tags: tags.clone(),
            expiry_hours: Some(*expiry),
            name: name.clone(),
        },
        AdminCmd::Authkeys => AdminReq::AuthKeys,
        AdminCmd::Delete { node } => AdminReq::DeleteNode { node: node.clone() },
        AdminCmd::Approve { node, routes } => AdminReq::ApproveRoutes {
            node: node.clone(),
            routes: routes.clone(),
        },
        AdminCmd::ApproveExit { node, revoke } => AdminReq::ApproveExit {
            node: node.clone(),
            enabled: !revoke,
        },
        AdminCmd::Tag { node, tags } => AdminReq::SetTags {
            node: node.clone(),
            tags: tags.clone(),
        },
        AdminCmd::Rename { node, name } => AdminReq::Rename {
            node: node.clone(),
            name: name.clone(),
        },
    };
    let v = control::admin_request(admin, token, &req).await?;
    match cmd {
        AdminCmd::Nodes { json: false } => {
            let nodes = v.as_array().cloned().unwrap_or_default();
            if nodes.is_empty() {
                println!(
                    "ノードはまだありません。`esdn admin authkey` で参加用のキーを発行してください。"
                );
            }
            for n in nodes {
                let strs = |k: &str| {
                    n[k].as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default()
                };
                // `?` marks a name the node picked itself: ACL name
                // selectors ignore it until `esdn admin rename` confirms it
                let name = format!(
                    "{}{}",
                    n["name"].as_str().unwrap_or(""),
                    if n["name_confirmed"].as_bool() == Some(false) {
                        "?"
                    } else {
                        ""
                    }
                );
                println!(
                    "{:<16} {:<20} {:<8} {:<8} {}{}{}",
                    n["ip"].as_str().unwrap_or(""),
                    name,
                    n["os"].as_str().unwrap_or(""),
                    if n["online"].as_bool() == Some(true) {
                        "online"
                    } else {
                        "offline"
                    },
                    strs("tags"),
                    if strs("routes").is_empty() {
                        String::new()
                    } else {
                        format!(" routes={}", strs("routes"))
                    },
                    {
                        let adv = strs("advertised_routes");
                        if adv != strs("routes") && !adv.is_empty() {
                            format!(" (広告: {adv})")
                        } else {
                            String::new()
                        }
                    }
                );
            }
        }
        AdminCmd::Authkey { control, .. } => {
            let ctl = match control {
                Some(c) => c,
                None => {
                    let info = control::admin_request(admin, token, &AdminReq::Info).await?;
                    let l = info["listen"].as_str().unwrap_or("").to_string();
                    if l.starts_with("0.0.0.0:") || l.starts_with("[::]:") {
                        format!(
                            "<サーバのアドレス>:{}",
                            l.rsplit(':').next().unwrap_or("7443")
                        )
                    } else {
                        l
                    }
                }
            };
            println!("認証キー: {}", v["auth_key"].as_str().unwrap_or(""));
            println!();
            println!("参加させるマシンで実行してください:");
            println!(
                "  esdn up --control {ctl} --control-key {} --auth-key {}",
                v["server_key"].as_str().unwrap_or(""),
                v["auth_key"].as_str().unwrap_or("")
            );
        }
        _ => println!("{}", serde_json::to_string_pretty(&v)?),
    }
    Ok(())
}

async fn up(a: UpArgs) -> Result<()> {
    let state_path = a.state.clone().unwrap_or_else(default_state_path);
    let api_token = esdn::apiauth::new_token();
    let mut st: NodeState = match std::fs::read_to_string(&state_path) {
        Ok(t) => serde_json::from_str(&t)
            .with_context(|| format!("{} が壊れています", state_path.display()))?,
        Err(_) => NodeState {
            key: KeyPair::generate(),
            control: None,
            control_key: None,
        },
    };
    if a.new_key {
        st.key = KeyPair::generate();
    }
    if let Some(c) = &a.control {
        st.control = Some(c.clone());
    }
    if let Some(k) = a.control_key {
        st.control_key = Some(k);
    }
    let control = st
        .control
        .clone()
        .context("--control <host:port> を指定してください")?;
    let control_key = st
        .control_key
        .context("--control-key を指定してください (esdn admin authkey が表示します)")?;

    let mut cfg = AgentConfig::new(
        &control,
        control_key,
        st.key.clone(),
        &a.hostname.clone().unwrap_or_else(hostname),
    );
    cfg.auth_key = a.auth_key.clone();
    cfg.require_registration = a.new_key;
    cfg.udp_port = a.port;
    cfg.mode = match &a.tun {
        Some(n) => Mode::Tun(n.clone()),
        None => Mode::Userspace,
    };
    cfg.socks5 = if cfg.mode == Mode::Userspace {
        opt_addr(&a.socks5)?
    } else {
        None
    };
    cfg.dns = opt_addr(&a.dns)?;
    cfg.dns_upstream = a.dns_upstream;
    cfg.serve = a
        .serve
        .iter()
        .map(|s| esdn::agent::socks::parse_serve(s))
        .collect::<Result<_>>()?;
    cfg.serve_udp = a
        .serve_udp
        .iter()
        .map(|s| esdn::agent::socks::parse_serve(s))
        .collect::<Result<_>>()?;
    cfg.private_endpoints = a.private_endpoint.clone();
    cfg.forwards = a
        .forward
        .iter()
        .map(|s| esdn::agent::socks::parse_forward(s))
        .collect::<Result<_>>()?;
    cfg.advertise_routes = a.advertise_routes.iter().map(|r| r.net()).collect();
    cfg.forwards_udp = a
        .forward_udp
        .iter()
        .map(|s| esdn::agent::socks::parse_forward(s))
        .collect::<Result<_>>()?;
    cfg.advertise_exit = a.advertise_exit_node;
    cfg.exit_allow_lan = a.exit_node_allow_lan;
    cfg.exit_node = a.exit_node.clone();
    cfg.local_api = Some(a.local_api);
    cfg.local_api_token = api_token.clone();
    cfg.no_direct = a.relay_only;
    cfg.upnp = a.upnp;
    cfg.nat_pmp = a.nat_pmp;
    cfg.extra_endpoints = a.endpoint.clone();
    cfg.os_dns = !a.no_os_dns;

    let mut agent = agent::start(cfg).await?;
    // remember the key and server only after a successful start
    if let Some(d) = state_path.parent() {
        std::fs::create_dir_all(d).ok();
    }
    esdn::keys::write_private(&state_path, &serde_json::to_vec_pretty(&st)?)?;
    // `esdn status` / `ping` / `logout` authenticate with this file
    esdn::apiauth::write_token(&esdn::apiauth::token_path(&state_path), &api_token)?;
    let s = agent.status().await?;
    println!(
        "参加しました: {} ({})",
        s.fqdn,
        s.ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into())
    );
    if let Some(sx) = agent.socks5 {
        println!("SOCKS5 プロキシ: {sx}  (例: curl --socks5-hostname {sx} http://<ピア名>/)");
    }
    if let Some(ip6) = s.ip6 {
        println!("オーバーレイ IPv6: {ip6}");
    }
    if let Some(d) = agent.dns {
        println!(
            "MagicDNS: {d}  (例: nslookup -port={} <ピア名> {})",
            d.port(),
            d.ip()
        );
    }
    for (f, (_, h, p)) in agent.forwards.iter().zip(
        a.forward
            .iter()
            .filter_map(|s| esdn::agent::socks::parse_forward(s).ok()),
    ) {
        println!("転送: {f} → {h}:{p}");
    }
    for f in &agent.forwards_udp {
        println!("UDP 転送: {f}");
    }
    tokio::select! {
        _ = agent.wait() => {
            let s = agent.status().await.ok();
            if let Some(m) = s.and_then(|s| s.message) {
                println!("{m}");
            }
        }
        _ = tokio::signal::ctrl_c() => println!("停止します"),
    }
    agent.release_port_mapping().await;
    Ok(())
}

fn human(b: u64) -> String {
    match b {
        0..1024 => format!("{b}B"),
        1024..1048576 => format!("{:.1}KB", b as f64 / 1024.0),
        _ => format!("{:.1}MB", b as f64 / 1048576.0),
    }
}

fn print_status(st: &Status) {
    let me = st.ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into());
    println!(
        "{:<16} {:<20} {:<8} {} ({})",
        me,
        st.name,
        std::env::consts::OS,
        if st.connected {
            "connected"
        } else {
            "disconnected"
        },
        st.mode
    );
    if let Some(m) = &st.message {
        println!("  ! {m}");
    }
    if let Some(ip6) = st.ip6 {
        println!("  IPv6: {ip6}");
    }
    if let Some(expires) = st.key_expires {
        println!("  ノード鍵の期限 (Unix 秒): {expires}");
    }
    if let Some(node) = &st.exit_node {
        println!("  出口ノード: {node}");
    }
    if !st.pending_routes.is_empty() {
        println!(
            "  ! 承認待ちの経路: {:?} (esdn admin approve で承認)",
            st.pending_routes
                .iter()
                .map(|r| r.to_string())
                .collect::<Vec<_>>()
        );
    }
    for p in &st.peers {
        let state = if !p.online && p.path == "idle" {
            "offline".to_string()
        } else {
            p.path.clone()
        };
        let traffic = if p.tx_bytes + p.rx_bytes > 0 {
            format!(", tx {} rx {}", human(p.tx_bytes), human(p.rx_bytes))
        } else {
            String::new()
        };
        let routes = if p.routes.is_empty() {
            String::new()
        } else {
            format!(
                " routes={}",
                p.routes
                    .iter()
                    .map(|r| r.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        println!(
            "{:<16} {:<20} {:<8} {state}{traffic}{routes}",
            p.ip.to_string(),
            p.name,
            p.os
        );
    }
}
