//! Kernel TUN interface: Linux (`/dev/net/tun`) and Windows (Wintun).
//!
//! Every application on the host can then use overlay addresses directly;
//! the OS's own TCP/IP stack is used. The device is kept in sync with the
//! network map: overlay address, peers' subnet routes, and MagicDNS (a DNS
//! server on `<overlay ip>:53` registered with the OS resolver for the
//! MagicDNS domain only).

use super::socks::NetMapRx;
use anyhow::Result;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{info, warn};

/// What the sync loop needs from a platform device.
trait Device: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn set_address(&self, ip: Ipv4Addr, prefix: u8, old: Option<(Ipv4Addr, u8)>) -> Result<()>;
    fn set_address6(&self, ip: std::net::Ipv6Addr, old: Option<std::net::Ipv6Addr>) -> Result<()>;
    fn add_route(&self, cidr: &str) -> Result<()>;
    fn del_route(&self, cidr: &str) -> Result<()>;
    /// Send queries for `domain` to `server` (port 53). Best effort.
    fn set_dns(&self, server: Ipv4Addr, domain: &str) -> Result<()>;
    fn clear_dns(&self) {}
}

/// Create the interface and start moving packets. Returns the interface name.
pub fn start(
    name: &str,
    nm: NetMapRx,
    to_engine: mpsc::Sender<Vec<u8>>,
    from_engine: mpsc::Receiver<Vec<u8>>,
    dns_upstream: Option<SocketAddr>,
    magicdns: bool,
) -> Result<String> {
    let dev: Arc<dyn Device> = platform::open(name, to_engine, from_engine)?;
    let ifname = dev.name().to_string();
    tokio::spawn(sync(dev, nm, dns_upstream, magicdns));
    Ok(ifname)
}

/// Keep addresses, routes and DNS in sync with the network map.
async fn sync(
    dev: Arc<dyn Device>,
    mut nm: NetMapRx,
    upstream: Option<SocketAddr>,
    magicdns: bool,
) {
    let ifc = dev.name().to_string();
    let mut addr: Option<(Ipv4Addr, u8)> = None;
    let mut addr6 = None;
    let mut routes: Vec<String> = vec![];
    let mut dns_task: Option<tokio::task::JoinHandle<()>> = None;
    loop {
        let snap = nm.borrow_and_update().clone();
        if let Some(m) = snap {
            if let Some(a6) = m.me.ip6
                && addr6 != Some(a6)
            {
                match dev.set_address6(a6, addr6) {
                    Ok(()) => addr6 = Some(a6),
                    Err(e) => warn!("IPv6 アドレス設定に失敗: {e:#}"),
                }
            }
            let a = (m.me.ip, m.prefix.prefix);
            if addr != Some(a) {
                match dev.set_address(a.0, a.1, addr) {
                    Ok(_) => info!("{ifc} に {}/{} を設定しました", a.0, a.1),
                    Err(e) => warn!("アドレス設定に失敗: {e:#}"),
                }
                addr = Some(a);
                if magicdns {
                    if let Some(t) = dns_task.take() {
                        t.abort();
                    }
                    dns_task = Some(tokio::spawn(os_dns(
                        dev.clone(),
                        a.0,
                        m.domain.clone(),
                        nm.clone(),
                        upstream,
                    )));
                }
            }
            let want: Vec<String> = m
                .peers
                .iter()
                .flat_map(|p| p.routes.iter().map(|r| r.net().to_string()))
                .collect();
            for r in routes.iter().filter(|r| !want.contains(r)) {
                let _ = dev.del_route(r);
            }
            for r in want.iter().filter(|r| !routes.contains(r)) {
                match dev.add_route(r) {
                    Ok(_) => info!("経路 {r} → {ifc}"),
                    Err(e) => warn!("経路追加に失敗 {r}: {e:#}"),
                }
            }
            routes = want;
        }
        if nm.changed().await.is_err() {
            dev.clear_dns();
            return;
        }
    }
}

/// MagicDNS for every application: a DNS server on `<overlay ip>:53`,
/// registered with the OS resolver for the MagicDNS domain.
async fn os_dns(
    dev: Arc<dyn Device>,
    ip: Ipv4Addr,
    domain: String,
    nm: NetMapRx,
    upstream: Option<SocketAddr>,
) {
    if !crate::proto::valid_domain(&domain) {
        warn!("MagicDNS ドメイン {domain:?} が不正なため OS の DNS 設定を行いません");
        return;
    }
    let bind = SocketAddr::from((ip, 53));
    // the address may need a moment before it can be bound (DAD on Windows)
    let mut sock = None;
    for _ in 0..50 {
        match tokio::net::UdpSocket::bind(bind).await {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(200)).await,
        }
    }
    let Some(sock) = sock else {
        warn!(
            "MagicDNS を {bind} で待ち受けできません (名前解決は 127.0.0.1 の MagicDNS を使ってください)"
        );
        return;
    };
    match dev.set_dns(ip, &domain) {
        Ok(_) => info!("MagicDNS: *.{domain} の名前解決を {bind} に向けました"),
        Err(e) => {
            warn!("OS の DNS 設定に失敗 (名前解決は 127.0.0.1 の MagicDNS を使ってください): {e:#}")
        }
    }
    super::magicdns::serve(sock, nm, upstream).await;
}

fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| anyhow::anyhow!("{cmd} を実行できません: {e}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "{cmd} {}: {}{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

// ------------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
mod platform {
    use super::{Device, run};
    use anyhow::{Context, Result, bail};
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::net::Ipv4Addr;
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use tracing::{info, warn};

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        flags: libc::c_short,
        _pad: [u8; 22],
    }

    struct Linux {
        name: String,
    }

    fn ip(args: &[&str]) -> Result<()> {
        run("ip", args).map(|_| ())
    }

    impl Device for Linux {
        fn name(&self) -> &str {
            &self.name
        }
        fn set_address(&self, a: Ipv4Addr, prefix: u8, old: Option<(Ipv4Addr, u8)>) -> Result<()> {
            if let Some((o, p)) = old {
                let _ = ip(&["addr", "del", &format!("{o}/{p}"), "dev", &self.name]);
            }
            ip(&[
                "addr",
                "replace",
                &format!("{a}/{prefix}"),
                "dev",
                &self.name,
            ])
        }
        fn set_address6(
            &self,
            addr: std::net::Ipv6Addr,
            old: Option<std::net::Ipv6Addr>,
        ) -> Result<()> {
            if let Some(old) = old {
                let _ = ip(&["-6", "addr", "del", &format!("{old}/64"), "dev", &self.name]);
            }
            ip(&[
                "-6",
                "addr",
                "replace",
                &format!("{addr}/64"),
                "dev",
                &self.name,
            ])
        }
        fn add_route(&self, cidr: &str) -> Result<()> {
            ip(&["route", "replace", cidr, "dev", &self.name])
        }
        fn del_route(&self, cidr: &str) -> Result<()> {
            ip(&["route", "del", cidr, "dev", &self.name])
        }
        fn set_dns(&self, server: Ipv4Addr, domain: &str) -> Result<()> {
            // systemd-resolved: per-link DNS server + routing-only domain
            run("resolvectl", &["dns", &self.name, &server.to_string()])?;
            run("resolvectl", &["domain", &self.name, &format!("~{domain}")])?;
            Ok(())
        }
    }

    pub fn open(
        name: &str,
        to_engine: mpsc::Sender<Vec<u8>>,
        mut from_engine: mpsc::Receiver<Vec<u8>>,
    ) -> Result<Arc<dyn Device>> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .context("/dev/net/tun を開けません (root 権限が必要です)")?;
        let mut req = IfReq {
            name: [0; 16],
            flags: IFF_TUN | IFF_NO_PI,
            _pad: [0; 22],
        };
        let nb = name.as_bytes();
        if nb.len() > 15 {
            bail!("インターフェース名が長すぎます");
        }
        req.name[..nb.len()].copy_from_slice(nb);
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
        if rc < 0 {
            bail!(
                "TUNSETIFF に失敗: {} (CAP_NET_ADMIN が必要です)",
                std::io::Error::last_os_error()
            );
        }
        let ifname = String::from_utf8_lossy(&req.name)
            .trim_end_matches('\0')
            .to_string();
        ip(&[
            "link",
            "set",
            "dev",
            &ifname,
            "mtu",
            &crate::wire::OVERLAY_MTU.to_string(),
            "up",
        ])?;
        info!("TUN インターフェース {ifname} を作成しました");

        let mut reader = file.try_clone()?;
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                match reader.read(&mut buf) {
                    Ok(n) if n > 0 => {
                        if to_engine.blocking_send(buf[..n].to_vec()).is_err() {
                            return;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!("TUN 読み込みエラー: {e}");
                        return;
                    }
                }
            }
        });
        let mut writer = file;
        std::thread::spawn(move || {
            while let Some(p) = from_engine.blocking_recv() {
                let _ = writer.write(&p);
            }
        });
        Ok(Arc::new(Linux { name: ifname }))
    }
}

// ----------------------------------------------------------------- Windows

#[cfg(windows)]
mod platform {
    use super::{Device, run};
    use anyhow::{Context, Result, anyhow};
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use tracing::{info, warn};

    const NRPT_COMMENT: &str = "easy-sdnetwork MagicDNS";

    struct Windows {
        name: String,
        index: u32,
        adapter: Arc<wintun::Adapter>,
    }

    fn mask(prefix: u8) -> Ipv4Addr {
        Ipv4Addr::from(netsim_core::addr::prefix_mask(prefix))
    }

    fn powershell(script: &str) -> Result<String> {
        run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", script],
        )
    }

    fn remove_nrpt() {
        let _ = powershell(&format!(
            "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{NRPT_COMMENT}' }} | ForEach-Object {{ Remove-DnsClientNrptRule -Name $_.Name -Force }}"
        ));
    }

    impl Device for Windows {
        fn name(&self) -> &str {
            &self.name
        }
        fn set_address(&self, a: Ipv4Addr, prefix: u8, _old: Option<(Ipv4Addr, u8)>) -> Result<()> {
            // `set address ... static` replaces any previous address
            self.adapter
                .set_network_addresses_tuple(a.into(), mask(prefix).into(), None)
                .map_err(|e| anyhow!("{e}"))
        }
        fn set_address6(
            &self,
            addr: std::net::Ipv6Addr,
            old: Option<std::net::Ipv6Addr>,
        ) -> Result<()> {
            if let Some(old) = old {
                let _ = run(
                    "netsh",
                    &[
                        "interface",
                        "ipv6",
                        "delete",
                        "address",
                        &self.name,
                        &old.to_string(),
                        "store=active",
                    ],
                );
            }
            run(
                "netsh",
                &[
                    "interface",
                    "ipv6",
                    "add",
                    "address",
                    &self.name,
                    &format!("{addr}/64"),
                    "store=active",
                ],
            )?;
            Ok(())
        }
        fn add_route(&self, cidr: &str) -> Result<()> {
            run(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "add",
                    "route",
                    &format!("prefix={cidr}"),
                    &format!("interface={}", self.index),
                    "store=active",
                ],
            )
            .map(|_| ())
        }
        fn del_route(&self, cidr: &str) -> Result<()> {
            run(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "delete",
                    "route",
                    &format!("prefix={cidr}"),
                    &format!("interface={}", self.index),
                    "store=active",
                ],
            )
            .map(|_| ())
        }
        fn set_dns(&self, server: Ipv4Addr, domain: &str) -> Result<()> {
            // Name Resolution Policy Table: only *.<domain> goes to MagicDNS,
            // everything else keeps using the normal DNS servers.
            remove_nrpt();
            powershell(&format!(
                "Add-DnsClientNrptRule -Namespace '.{domain}' -NameServers '{server}' -Comment '{NRPT_COMMENT}' | Out-Null; Clear-DnsClientCache"
            ))
            .map(|_| ())
        }
        fn clear_dns(&self) {
            remove_nrpt();
        }
    }

    /// Stable adapter GUID per interface name, so Windows does not create a
    /// new "Network 2, 3, ..." profile on every start.
    fn guid_for(name: &str) -> u128 {
        let mut h: u128 = 0x6573_646e_0000_4000_8000_0000_0000_0000; // "esdn"
        for b in name.bytes() {
            h = h.rotate_left(7) ^ b as u128;
            h = h.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
        }
        // RFC 4122 variant / version 4 bits
        (h & !(0xf000u128 << 64) | (0x4000u128 << 64)) & !(0xc000u128 << 48) | (0x8000u128 << 48)
    }

    /// Load wintun.dll by full path only: next to esdn.exe, or installed in
    /// System32. The DLL search order (current directory, PATH) is never
    /// used, so a wintun.dll planted elsewhere cannot run as administrator.
    fn load_wintun() -> Result<wintun::Wintun> {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("wintun.dll")));
        let system = std::env::var_os("SystemRoot")
            .map(|r| std::path::Path::new(&r).join("System32").join("wintun.dll"));
        for p in [exe_dir, system].into_iter().flatten() {
            if p.is_file() {
                return unsafe { wintun::load_from_path(&p) }
                    .map_err(|e| anyhow!("{} を読み込めません: {e}", p.display()));
            }
        }
        Err(anyhow!(
            "wintun.dll が見つかりません。https://www.wintun.net/ から入手し、\
             アーキテクチャに合った wintun.dll (例: bin/amd64/wintun.dll) を esdn.exe と同じフォルダに置いてください"
        ))
    }

    pub fn open(
        name: &str,
        to_engine: mpsc::Sender<Vec<u8>>,
        mut from_engine: mpsc::Receiver<Vec<u8>>,
    ) -> Result<Arc<dyn Device>> {
        let wt = load_wintun()?;
        let adapter = match wintun::Adapter::open(&wt, name) {
            Ok(a) => a, // left over from a previous run
            Err(_) => wintun::Adapter::create(&wt, name, "easy-sdnetwork", Some(guid_for(name)))
                .map_err(|e| {
                    anyhow!("Wintun アダプタを作成できません: {e} (管理者として実行してください)")
                })?,
        };
        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|e| anyhow!("Wintun セッションを開始できません: {e}"))?,
        );
        if let Err(e) = adapter.set_mtu(crate::wire::OVERLAY_MTU) {
            warn!("MTU の設定に失敗: {e}");
        }
        let index = adapter
            .get_adapter_index()
            .map_err(|e| anyhow!("{e}"))
            .context("アダプタ番号")?;
        // wintun::Adapter::set_mtu configures the IPv4 interface only.
        if let Err(e) = run(
            "netsh",
            &[
                "interface",
                "ipv6",
                "set",
                "interface",
                &format!("interface={index}"),
                &format!("mtu={}", crate::wire::OVERLAY_MTU),
                "store=active",
            ],
        ) {
            warn!("IPv6 MTU の設定に失敗: {e}");
        }
        let ifname = adapter.get_name().unwrap_or_else(|_| name.to_string());
        info!("Wintun アダプタ {ifname} (index {index}) を作成しました");

        let rs = session.clone();
        std::thread::spawn(move || {
            loop {
                match rs.receive_blocking() {
                    Ok(p) => {
                        let b = p.bytes();
                        if matches!(b.first().map(|v| v >> 4), Some(4 | 6))
                            && to_engine.blocking_send(b.to_vec()).is_err()
                        {
                            return;
                        }
                    }
                    Err(e) => {
                        warn!("Wintun 受信エラー: {e}");
                        return;
                    }
                }
            }
        });
        let ws = session.clone();
        std::thread::spawn(move || {
            while let Some(p) = from_engine.blocking_recv() {
                if p.is_empty() || p.len() > u16::MAX as usize {
                    continue;
                }
                // ring full → drop, like a NIC would
                if let Ok(mut pkt) = ws.allocate_send_packet(p.len() as u16) {
                    pkt.bytes_mut().copy_from_slice(&p);
                    ws.send_packet(pkt);
                }
            }
            let _ = ws.shutdown();
        });
        Ok(Arc::new(Windows {
            name: ifname,
            index,
            adapter,
        }))
    }
}

// ------------------------------------------------------------------- other

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::Device;
    use anyhow::Result;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    pub fn open(
        _name: &str,
        _to: mpsc::Sender<Vec<u8>>,
        _from: mpsc::Receiver<Vec<u8>>,
    ) -> Result<Arc<dyn Device>> {
        anyhow::bail!(
            "TUN モードは Linux と Windows に対応しています。この OS ではユーザ空間モード (既定) を使ってください"
        )
    }
}
