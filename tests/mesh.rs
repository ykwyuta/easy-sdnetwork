//! End-to-end tests: a real coordination server and several agents on
//! loopback, talking over real UDP / TCP sockets.

use esdn::agent::{self, Agent, AgentConfig};
use esdn::control::{ControlConfig, ControlServer};
use esdn::keys::{Key, KeyPair};
use esdn::proto::AdminReq;
use netsim_core::dns::{self, DnsMessage, RData};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn tmp(name: &str) -> PathBuf {
    let r: u64 = rand::random();
    std::env::temp_dir().join(format!("esdn-test-{name}-{r:x}.json"))
}

async fn start_control(policy: Option<&str>) -> (Arc<ControlServer>, SocketAddr, Key) {
    // Windows can give an ephemeral TCP port that is excluded for UDP.
    let mut sockets = None;
    for _ in 0..32 {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        match TcpListener::bind(udp.local_addr().unwrap()).await {
            Ok(tcp) => {
                sockets = Some((tcp, udp));
                break;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AddrInUse
                ) => {}
            Err(e) => panic!("control TCP bind: {e}"),
        }
    }
    let (tcp, udp) = sockets.expect("control requires a port available for TCP and UDP");
    let addr = tcp.local_addr().unwrap();
    let mut cfg = ControlConfig::new(addr, tmp("control"));
    cfg.admin = "127.0.0.1:0".parse().unwrap();
    if let Some(p) = policy {
        let path = tmp("policy");
        std::fs::write(&path, p).unwrap();
        cfg.policy_path = Some(path);
    }
    let srv = ControlServer::open(cfg).unwrap();
    let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(srv.clone().serve(tcp, udp, admin));
    let key = srv.public_key();
    (srv, addr, key)
}

fn auth_key(srv: &ControlServer, tags: &[&str]) -> String {
    let v = srv
        .admin(AdminReq::CreateAuthKey {
            reusable: true,
            tags: tags.iter().map(|s| s.to_string()).collect(),
            expiry_hours: None,
        })
        .unwrap();
    v["auth_key"].as_str().unwrap().to_string()
}

fn agent_cfg(addr: SocketAddr, key: Key, name: &str, auth: &str) -> AgentConfig {
    let mut c = AgentConfig::new(&addr.to_string(), key, KeyPair::generate(), name);
    c.auth_key = Some(auth.into());
    c.udp_port = 0;
    c.bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    c.socks5 = Some("127.0.0.1:0".parse().unwrap());
    c.dns = Some("127.0.0.1:0".parse().unwrap());
    c.local_api = None;
    c
}

async fn echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    a
}

async fn wait_peers(a: &Agent, n: usize) {
    let t0 = Instant::now();
    loop {
        let s = a.status().await.unwrap();
        if s.connected && s.peers.iter().filter(|p| p.online).count() >= n {
            return;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "peers did not appear: {s:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// SOCKS5 CONNECT through an agent.
async fn socks_connect(proxy: SocketAddr, host: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await?;
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await?;
    if rep[1] != 0 {
        return Err(std::io::Error::other(format!("socks reply {}", rep[1])));
    }
    Ok(s)
}

async fn echo_roundtrip(proxy: SocketAddr, host: &str, port: u16, size: usize) {
    let s = socks_connect(proxy, host, port).await.unwrap();
    let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
    let (mut r, mut w) = s.into_split();
    let d2 = data.clone();
    let wr = tokio::spawn(async move {
        w.write_all(&d2).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), r.read_to_end(&mut got))
        .await
        .expect("echo timed out")
        .unwrap();
    wr.await.unwrap();
    assert_eq!(got.len(), data.len());
    assert!(got == data, "echoed data differs");
}

async fn dns_query(server: SocketAddr, name: &str, qtype: u16) -> DnsMessage {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&DnsMessage::query(7, name, qtype).encode(), server)
        .await
        .unwrap();
    let mut b = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), s.recv_from(&mut b))
        .await
        .unwrap()
        .unwrap();
    DnsMessage::decode(&b[..n]).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_endpoint_requires_approval_and_relays_only_the_configured_port() {
    let (srv, addr, key) = start_control(Some(
        r#"{
        "acls": [{ "action": "accept", "src": ["client"], "proto": "tcp",
                   "dst": ["100.127.255.10:*"] }]
    }"#,
    ))
    .await;
    let ak = auth_key(&srv, &[]);
    let backend = echo_server().await;
    let ip = "100.127.255.10";
    let route = format!("{ip}/32").parse().unwrap();
    let covering_route = "100.127.255.0/24".parse().unwrap();
    let mut provider_cfg = agent_cfg(addr, key, "provider", &ak);
    provider_cfg.advertise_routes = vec![covering_route];
    provider_cfg.private_endpoints = vec![format!("{ip}:18080={backend}").parse().unwrap()];
    let provider = agent::start(provider_cfg).await.unwrap();
    let client = agent::start(agent_cfg(addr, key, "client", &ak))
        .await
        .unwrap();
    wait_peers(&provider, 1).await;
    wait_peers(&client, 1).await;
    assert!(
        provider
            .status()
            .await
            .unwrap()
            .pending_routes
            .contains(&route)
    );

    let approve = |routes| {
        srv.admin(AdminReq::ApproveRoutes {
            node: "provider".into(),
            routes,
        })
        .unwrap()
    };
    let wait_routes = |routes| {
        let client = &client;
        async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if client
                        .status()
                        .await
                        .unwrap()
                        .peers
                        .iter()
                        .any(|p| p.name == "provider" && p.routes == routes)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            })
            .await
            .unwrap();
        }
    };

    let proxy = client.socks5.unwrap();
    approve(vec![covering_route]);
    wait_routes(vec![covering_route]).await;
    assert!(socks_connect(proxy, ip, 18080).await.is_err());

    approve(vec![covering_route, route]);
    wait_routes(vec![covering_route, route]).await;
    echo_roundtrip(proxy, ip, 18080, 25_000).await;
    assert!(socks_connect(proxy, ip, backend.port()).await.is_err());

    let guest = agent::start(agent_cfg(addr, key, "guest", &ak))
        .await
        .unwrap();
    wait_peers(&guest, 2).await;
    // The ACL drops the SYN without opening a backend connection.
    assert!(
        tokio::time::timeout(
            Duration::from_secs(2),
            socks_connect(guest.socks5.unwrap(), ip, 18080)
        )
        .await
        .is_err()
    );

    approve(vec![covering_route]);
    wait_routes(vec![covering_route]).await;
    assert!(socks_connect(proxy, ip, 18080).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_endpoint_can_share_the_provider_node_ip() {
    let (srv, addr, key) = start_control(None).await;
    let ak = auth_key(&srv, &[]);
    let backend = echo_server().await;
    let mut provider_cfg = agent_cfg(addr, key, "provider", &ak);
    provider_cfg.serve = vec![(18081, backend.to_string())];
    provider_cfg.private_endpoints = vec![format!(":18080={backend}").parse().unwrap()];

    let mut conflicting_cfg = provider_cfg.clone();
    conflicting_cfg.serve.push((18080, backend.to_string()));
    assert!(
        matches!(agent::start(conflicting_cfg).await, Err(e) if e.to_string().contains("18080"))
    );

    let provider = agent::start(provider_cfg).await.unwrap();
    let mut client_cfg = agent_cfg(addr, key, "client", &ak);
    client_cfg.forwards = vec![("127.0.0.1:0".parse().unwrap(), "provider".into(), 18080)];
    let client = agent::start(client_cfg).await.unwrap();
    wait_peers(&client, 1).await;

    let status = provider.status().await.unwrap();
    assert!(status.pending_routes.is_empty());
    let ip = status.ip.unwrap().to_string();
    let proxy = client.socks5.unwrap();
    echo_roundtrip(proxy, &ip, 18080, 25_000).await;
    echo_roundtrip(proxy, "provider", 18081, 1024).await;
    assert!(socks_connect(proxy, &ip, 18082).await.is_err());

    let mut forward = TcpStream::connect(client.forwards[0]).await.unwrap();
    forward.write_all(b"existing IP").await.unwrap();
    let mut reply = [0; 11];
    tokio::time::timeout(Duration::from_secs(5), forward.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"existing IP");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mesh_direct_relay_dns_and_subnet() {
    let (srv, addr, key) = start_control(None).await;
    let ak = auth_key(&srv, &[]);
    let echo = echo_server().await;

    let a = agent::start(agent_cfg(addr, key, "alpha", &ak))
        .await
        .unwrap();
    let mut cb = agent_cfg(addr, key, "bravo", &ak);
    cb.serve = vec![(7, echo.to_string())];
    cb.advertise_routes = vec!["127.0.0.0/8".parse().unwrap()];
    let b = agent::start(cb).await.unwrap();
    let mut cc = agent_cfg(addr, key, "charlie", &ak);
    cc.serve = vec![(7, echo.to_string())];
    cc.no_direct = true;
    let c = agent::start(cc).await.unwrap();
    for x in [&a, &b, &c] {
        wait_peers(x, 2).await;
    }
    let sa = a.status().await.unwrap();
    assert_eq!(sa.fqdn, "alpha.esdn");
    let bravo_ip = sa.peers.iter().find(|p| p.name == "bravo").unwrap().ip;

    // MagicDNS
    let r = dns_query(a.dns.unwrap(), "bravo.esdn", dns::TYPE_A).await;
    assert_eq!(r.answers[0].data, RData::A(bravo_ip));
    let r = dns_query(a.dns.unwrap(), "nobody.esdn", dns::TYPE_A).await;
    assert_eq!(r.rcode, dns::RCODE_NXDOMAIN);

    // TCP through the userspace stacks (netsim-core TCP on both ends), by name
    echo_roundtrip(a.socks5.unwrap(), "bravo", 7, 300_000).await;
    echo_roundtrip(a.socks5.unwrap(), &bravo_ip.to_string(), 7, 1000).await;

    // a port that is not served is refused (RST from the remote stack)
    assert!(
        socks_connect(a.socks5.unwrap(), "bravo.esdn", 9)
            .await
            .is_err()
    );

    // direct path is found between alpha and bravo
    let t0 = Instant::now();
    loop {
        let p = a.ping("bravo").await.unwrap();
        if p.via.starts_with("direct") {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "no direct path: {p:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // charlie refuses direct paths: everything goes through the relay
    echo_roundtrip(a.socks5.unwrap(), "charlie.esdn", 7, 100_000).await;
    for _ in 0..3 {
        let p = a.ping("charlie").await.unwrap();
        assert_eq!(p.via, "relay");
    }

    // subnet route: not approved yet → not reachable through bravo
    let st = b.status().await.unwrap();
    assert_eq!(st.pending_routes.len(), 1);
    srv.admin(AdminReq::ApproveRoutes {
        node: "bravo".into(),
        routes: vec!["127.0.0.0/8".parse().unwrap()],
    })
    .unwrap();
    let t0 = Instant::now();
    while !a
        .status()
        .await
        .unwrap()
        .peers
        .iter()
        .any(|p| p.name == "bravo" && !p.routes.is_empty())
    {
        assert!(t0.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // alpha reaches 127.0.0.1:<echo> *via bravo* (bravo dials it)
    echo_roundtrip(a.socks5.unwrap(), "127.0.0.1", echo.port(), 50_000).await;

    // traffic counters
    let sa = a.status().await.unwrap();
    let pb = sa.peers.iter().find(|p| p.name == "bravo").unwrap();
    assert!(pb.tx_bytes > 300_000 && pb.rx_bytes > 300_000, "{pb:?}");

    // removing a node pushes a new map to the others
    srv.admin(AdminReq::DeleteNode {
        node: "charlie".into(),
    })
    .unwrap();
    let t0 = Instant::now();
    while a
        .status()
        .await
        .unwrap()
        .peers
        .iter()
        .any(|p| p.name == "charlie")
    {
        assert!(t0.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(c);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acl_policy_is_enforced() {
    let policy = r#"{
        "acls": [
            { "src": ["tag:client"], "dst": ["tag:server:7"] },
        ]
    }"#;
    let (srv, addr, key) = start_control(Some(policy)).await;
    let ak_client = auth_key(&srv, &["tag:client"]);
    let ak_server = auth_key(&srv, &["tag:server"]);
    let ak_other = auth_key(&srv, &[]);
    let echo = echo_server().await;

    let mut cs = agent_cfg(addr, key, "srv", &ak_server);
    cs.serve = vec![(7, echo.to_string()), (8, echo.to_string())];
    let s = agent::start(cs).await.unwrap();
    let c = agent::start(agent_cfg(addr, key, "cli", &ak_client))
        .await
        .unwrap();
    let o = agent::start(agent_cfg(addr, key, "other", &ak_other))
        .await
        .unwrap();
    for x in [&s, &c, &o] {
        wait_peers(x, 2).await;
    }

    // allowed
    echo_roundtrip(c.socks5.unwrap(), "srv", 7, 10_000).await;
    // port 8 is served but not allowed by the policy: the SYN is dropped
    let r = tokio::time::timeout(
        Duration::from_secs(3),
        socks_connect(c.socks5.unwrap(), "srv", 8),
    )
    .await;
    assert!(!matches!(r, Ok(Ok(_))), "port 8 must be blocked");
    // a node without the tag is blocked
    let r = tokio::time::timeout(
        Duration::from_secs(3),
        socks_connect(o.socks5.unwrap(), "srv", 7),
    )
    .await;
    assert!(!matches!(r, Ok(Ok(_))), "untagged node must be blocked");
    // replies to connections the server opens itself are allowed (stateful)
    // and the reverse direction is not: cli has no inbound rule at all
    let r = tokio::time::timeout(
        Duration::from_secs(3),
        socks_connect(s.socks5.unwrap(), "cli", 7),
    )
    .await;
    assert!(!matches!(r, Ok(Ok(_))));

    // unknown auth key is rejected at login
    let mut bad = agent_cfg(addr, key, "bad", "esdnkey-wrong");
    bad.socks5 = None;
    bad.dns = None;
    assert!(agent::start(bad).await.is_err());
}
