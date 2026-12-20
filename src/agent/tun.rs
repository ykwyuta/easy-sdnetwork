//! Kernel TUN interface (Linux). Every application on the host can then use
//! overlay addresses directly; the kernel's own TCP/IP stack is used.

use super::socks::NetMapRx;
use anyhow::Result;
use tokio::sync::mpsc;

#[cfg(target_os = "linux")]
pub fn start(
    name: &str,
    mut nm: NetMapRx,
    to_engine: mpsc::Sender<Vec<u8>>,
    mut from_engine: mpsc::Receiver<Vec<u8>>,
) -> Result<String> {
    use anyhow::{Context, bail};
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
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

    // keep addresses and routes in sync with the network map
    let ifc = ifname.clone();
    tokio::spawn(async move {
        let mut addr: Option<String> = None;
        let mut routes: Vec<String> = vec![];
        loop {
            let snap = nm.borrow_and_update().clone();
            if let Some(m) = snap {
                let a = format!("{}/{}", m.me.ip, m.prefix.prefix);
                if addr.as_ref() != Some(&a) {
                    if let Some(old) = &addr {
                        let _ = ip(&["addr", "del", old, "dev", &ifc]);
                    }
                    match ip(&["addr", "replace", &a, "dev", &ifc]) {
                        Ok(_) => info!("{ifc} に {a} を設定しました"),
                        Err(e) => warn!("アドレス設定に失敗: {e:#}"),
                    }
                    addr = Some(a);
                }
                let want: Vec<String> = m
                    .peers
                    .iter()
                    .flat_map(|p| p.routes.iter().map(|r| r.net().to_string()))
                    .collect();
                for r in routes.iter().filter(|r| !want.contains(r)) {
                    let _ = ip(&["route", "del", r, "dev", &ifc]);
                }
                for r in want.iter().filter(|r| !routes.contains(r)) {
                    match ip(&["route", "replace", r, "dev", &ifc]) {
                        Ok(_) => info!("経路 {r} → {ifc}"),
                        Err(e) => warn!("経路追加に失敗 {r}: {e:#}"),
                    }
                }
                routes = want;
            }
            if nm.changed().await.is_err() {
                return;
            }
        }
    });
    Ok(ifname)
}

#[cfg(target_os = "linux")]
fn ip(args: &[&str]) -> Result<()> {
    let out = std::process::Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| anyhow::anyhow!("ip コマンドを実行できません: {e}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "ip {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn start(
    _name: &str,
    _nm: NetMapRx,
    _to: mpsc::Sender<Vec<u8>>,
    _from: mpsc::Receiver<Vec<u8>>,
) -> Result<String> {
    anyhow::bail!("TUN モードは現在 Linux のみ対応です。ユーザ空間モード (既定) を使ってください")
}
