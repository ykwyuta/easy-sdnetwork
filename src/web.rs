//! A small admin web page served on the coordination server's admin port
//! (localhost only): node list, route approval and auth-key creation.

use crate::control::ControlServer;
use crate::proto::AdminReq;
use anyhow::Result;
use serde_json::json;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const PAGE: &str = include_str!("admin.html");

pub async fn serve_admin(
    srv: Arc<ControlServer>,
    port: u16,
    request_line: String,
    mut r: BufReader<OwnedReadHalf>,
    mut w: OwnedWriteHalf,
) -> Result<()> {
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut len = 0usize;
    let mut token = None;
    let mut origin_ok = true;
    let mut host = String::new();
    let mut origin = None;
    let mut headers = 0;
    while let Some(h) = crate::apiauth::read_line(&mut r).await? {
        if h.is_empty() {
            break;
        }
        headers += 1;
        if headers > 100 {
            anyhow::bail!("ヘッダが多すぎます");
        }
        if let Some((k, v)) = h.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            match k.as_str() {
                "content-length" => len = v.parse().unwrap_or(0),
                "x-esdn" => token = Some(v),
                "host" => host = v,
                "origin" => origin = Some(v),
                _ => {}
            }
        }
    }
    if let Some(o) = origin {
        origin_ok = o == format!("http://{host}");
    }
    let (status, ctype, body) = match (method.as_str(), path.as_str()) {
        // DNS rebinding: a page on evil.example re-pointed at 127.0.0.1 is
        // "same origin" to the browser, so only loopback host names count.
        _ if !local_host(&host, port) => (
            "421 Misdirected Request",
            "text/plain",
            "forbidden host".to_string(),
        ),
        ("GET", "/") => ("200 OK", "text/html; charset=utf-8", PAGE.to_string()),
        ("POST", "/api") => {
            // the page gets the token from its URL (`esdn admin web`) and
            // sends it in X-Esdn, which also rules out plain form posts
            let token_ok = token.is_some_and(|t| crate::apiauth::secret_eq(&t, &srv.admin_token()));
            if !token_ok || !origin_ok || len > 1 << 20 {
                ("403 Forbidden", "text/plain", "forbidden".to_string())
            } else {
                let mut b = vec![0u8; len];
                r.read_exact(&mut b).await?;
                let v = match serde_json::from_slice::<AdminReq>(&b) {
                    Ok(req) => match srv.admin(req) {
                        Ok(v) => json!({"ok": true, "result": v}),
                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    },
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                };
                ("200 OK", "application/json", v.to_string())
            }
        }
        _ => ("404 Not Found", "text/plain", "not found".to_string()),
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    w.write_all(resp.as_bytes()).await?;
    w.shutdown().await?;
    Ok(())
}

/// Whether a Host header names this loopback listener (and not some other
/// name that merely resolves to it).
pub(crate) fn local_host(host: &str, port: u16) -> bool {
    let host = host.to_ascii_lowercase();
    let (name, p) = match host.rsplit_once(':') {
        Some((n, p)) if !p.contains(']') && (!n.contains(':') || n.ends_with(']')) => (n, Some(p)),
        _ => (host.as_str(), None),
    };
    if p.is_some_and(|p| p.parse() != Ok(port)) {
        return false;
    }
    let ip = name.trim_start_matches('[').trim_end_matches(']');
    name == "localhost"
        || ip
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::local_host;

    #[test]
    fn only_loopback_host_names_are_accepted() {
        assert!(local_host("127.0.0.1:7444", 7444));
        assert!(local_host("localhost:7444", 7444));
        assert!(local_host("LOCALHOST:7444", 7444));
        assert!(local_host("[::1]:7444", 7444));
        assert!(local_host("127.0.0.1", 7444));
        assert!(!local_host("rebind.evil.example:7444", 7444));
        assert!(!local_host("127.0.0.1:7445", 7444));
        assert!(!local_host("127.0.0.1.evil.example:7444", 7444));
        assert!(local_host("127.0.0.2:7444", 7444));
        assert!(!local_host("", 7444));
        assert!(!local_host("0x7f.1:7444", 7444));
    }
}
