//! A small admin web page served on the coordination server's admin port
//! (localhost only): node list, route approval and auth-key creation.

use crate::control::ControlServer;
use crate::proto::AdminReq;
use anyhow::Result;
use serde_json::json;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const PAGE: &str = include_str!("admin.html");

pub async fn serve_admin(
    srv: Arc<ControlServer>,
    request_line: String,
    mut lines: Lines<BufReader<OwnedReadHalf>>,
    mut w: OwnedWriteHalf,
) -> Result<()> {
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut len = 0usize;
    let mut custom = false;
    let mut origin_ok = true;
    let mut host = String::new();
    let mut origin = None;
    while let Some(h) = lines.next_line().await? {
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            match k.as_str() {
                "content-length" => len = v.parse().unwrap_or(0),
                "x-esdn" => custom = true,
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
        ("GET", "/") => ("200 OK", "text/html; charset=utf-8", PAGE.to_string()),
        ("POST", "/api") => {
            if !custom || !origin_ok || len > 1 << 20 {
                ("403 Forbidden", "text/plain", "forbidden".to_string())
            } else {
                let mut r = lines.into_inner();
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
