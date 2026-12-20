//! Node side of the control connection: login, network map updates, relay.

use super::Shared;
use super::engine::{CtlIn, CtlOut};
use crate::keys::{Key, KeyPair};
use crate::proto::{self, ClientMsg, Frame, ServerMsg};
use crate::secure;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

#[derive(Clone)]
pub struct ClientCfg {
    pub control: String,
    pub server_key: Key,
    pub kp: KeyPair,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub routes: Vec<netsim_core::Ipv4Cidr>,
    pub advertise_exit: bool,
}

enum End {
    Login(String),
    Removed,
    Logout,
    Io(anyhow::Error),
}

pub async fn run(
    cfg: ClientCfg,
    shared: Arc<Shared>,
    to_engine: mpsc::Sender<CtlIn>,
    mut from_engine: mpsc::Receiver<CtlOut>,
    mut first: Option<oneshot::Sender<Result<(), String>>>,
) {
    let mut backoff = Duration::from_millis(500);
    loop {
        let end = session(&cfg, &shared, &to_engine, &mut from_engine, &mut first).await;
        let _ = to_engine.send(CtlIn::Connected(false)).await;
        match end {
            End::Removed => {
                let _ = to_engine.send(CtlIn::Removed).await;
                return;
            }
            End::Logout => {
                info!("ログアウトしました");
                let _ = to_engine.send(CtlIn::Removed).await;
                return;
            }
            End::Login(m) => {
                warn!("ログインできません: {m}");
                if let Some(f) = first.take() {
                    let _ = f.send(Err(m));
                    let _ = to_engine.send(CtlIn::Removed).await;
                    return;
                }
                let _ = to_engine.send(CtlIn::Error(m)).await;
                backoff = Duration::from_secs(30);
            }
            End::Io(e) => {
                warn!(
                    "コントロールサーバとの接続が切れました: {e:#} ({}秒後に再接続)",
                    backoff.as_secs_f32()
                );
                let _ = to_engine
                    .send(CtlIn::Error(format!(
                        "コントロールサーバに接続できません: {e:#}"
                    )))
                    .await;
            }
        }
        // drain stale relay traffic while waiting
        let sleep = tokio::time::sleep(backoff);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = &mut sleep => break,
                m = from_engine.recv() => match m {
                    None => return,
                    Some(CtlOut::Logout) => { let _ = to_engine.send(CtlIn::Removed).await; return; }
                    Some(_) => {}
                }
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn session(
    cfg: &ClientCfg,
    shared: &Arc<Shared>,
    to_engine: &mpsc::Sender<CtlIn>,
    from_engine: &mut mpsc::Receiver<CtlOut>,
    first: &mut Option<oneshot::Sender<Result<(), String>>>,
) -> End {
    let conn = async {
        let s = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&cfg.control))
            .await??;
        s.set_nodelay(true).ok();
        let (r, w) = tokio::time::timeout(
            Duration::from_secs(10),
            secure::client(s, &cfg.kp, &cfg.server_key),
        )
        .await??;
        anyhow::Ok((r, w))
    };
    let (mut r, mut w) = match conn.await {
        Ok(x) => x,
        Err(e) => return End::Io(e),
    };
    let login = ClientMsg::Login {
        auth_key: cfg.auth_key.clone(),
        hostname: cfg.hostname.clone(),
        os: std::env::consts::OS.into(),
        version: proto::VERSION.into(),
        advertise_routes: cfg.routes.clone(),
        ipv6: true,
        advertise_exit: cfg.advertise_exit,
        endpoints: shared.snapshot().endpoints,
    };
    if let Err(e) = w.send(&proto::json_frame(&login)).await {
        return End::Io(e);
    }
    let (ftx, mut frx) = mpsc::channel::<anyhow::Result<Vec<u8>>>(1024);
    let reader = tokio::spawn(async move {
        loop {
            let r = r.recv().await;
            let stop = r.is_err();
            if ftx.send(r).await.is_err() || stop {
                return;
            }
        }
    });
    let end = loop {
        tokio::select! {
            f = frx.recv() => {
                let b = match f {
                    Some(Ok(b)) => b,
                    Some(Err(e)) => break End::Io(e),
                    None => break End::Io(anyhow::anyhow!("reader stopped")),
                };
                match proto::parse_frame::<ServerMsg>(&b) {
                    Ok(Frame::Relay(src, data)) => { let _ = to_engine.try_send(CtlIn::Relay(src, data)); }
                    Ok(Frame::Json(ServerMsg::NetMap(nm))) => {
                        if let Some(f) = first.take() {
                            let _ = f.send(Ok(()));
                        }
                        let _ = to_engine.send(CtlIn::Connected(true)).await;
                        let _ = to_engine.send(CtlIn::NetMap(nm)).await;
                    }
                    Ok(Frame::Json(ServerMsg::LoginError { message })) => break End::Login(message),
                    Ok(Frame::Json(ServerMsg::Removed)) => break End::Removed,
                    Err(e) => break End::Io(e),
                }
            }
            m = from_engine.recv() => {
                let res = match m {
                    None => break End::Logout,
                    Some(CtlOut::Relay(dst, data)) => w.send(&proto::relay_frame(&dst, &data)).await,
                    Some(CtlOut::Endpoints(endpoints)) => w.send(&proto::json_frame(&ClientMsg::Endpoints { endpoints })).await,
                    Some(CtlOut::Logout) => {
                        let _ = w.send(&proto::json_frame(&ClientMsg::Logout)).await;
                        break End::Logout;
                    }
                };
                if let Err(e) = res {
                    break End::Io(e);
                }
            }
        }
    };
    reader.abort();
    w.shutdown().await;
    end
}
