//! Connected host-side datagram sockets for one userspace relay flow.

use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

pub const MAX_PAYLOAD: usize = crate::wire::OVERLAY_MTU - 48;
pub const MAX_FLOWS: usize = 256;
pub const IDLE: Duration = Duration::from_secs(60);

pub fn oversized(error: &std::io::Error) -> bool {
    // Winsock reports a truncated datagram as WSAEMSGSIZE.
    cfg!(windows) && error.raw_os_error() == Some(10040)
}

pub async fn connect(target: &str) -> std::io::Result<UdpSocket> {
    let mut last = std::io::Error::other("UDP 宛先のアドレスがありません");
    for addr in tokio::net::lookup_host(target).await? {
        let local = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let result = async {
            let socket = UdpSocket::bind(local).await?;
            socket.connect(addr).await?;
            Ok::<_, std::io::Error>(socket)
        }
        .await;
        match result {
            Ok(socket) => return Ok(socket),
            Err(error) => last = error,
        }
    }
    Err(last)
}

pub async fn relay(
    target: String,
    mut input: mpsc::Receiver<Vec<u8>>,
    reply: impl Fn(Vec<u8>) -> bool,
) {
    let Ok(Ok(socket)) = tokio::time::timeout(Duration::from_secs(10), connect(&target)).await
    else {
        return;
    };
    let mut buf = [0; MAX_PAYLOAD + 1];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(IDLE) => return,
            data = input.recv() => {
                let Some(data) = data else { return };
                if socket.send(&data).await.is_err() { return; }
            }
            result = socket.recv(&mut buf) => {
                let n = match result {
                    Ok(n) => n,
                    Err(e) if oversized(&e) => continue,
                    Err(_) => return,
                };
                if n <= MAX_PAYLOAD && !reply(buf[..n].to_vec()) { return; }
            }
        }
    }
}

pub type Tuple = (SocketAddr, SocketAddr);
