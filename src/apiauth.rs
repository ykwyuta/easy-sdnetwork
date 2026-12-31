//! Authentication for the local JSON-lines APIs (the coordination server's
//! admin API and a node's local API). Both listen on loopback only, but any
//! local process could still talk to them; a client must first send a token
//! that only the user who started the server can read (an owner-only file
//! next to the state file).
//!
//! ```text
//! client → {"token":"<64 hex digits>"}\n
//! client → <request>\n        server → <response lines>
//! ```

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// Longest request line either API accepts.
pub const MAX_LINE: usize = 64 * 1024;

#[derive(Serialize, Deserialize)]
struct Hello {
    token: String,
}

pub fn new_token() -> String {
    let b: [u8; 32] = rand::random();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Where the token for a server or node with this state file lives.
pub fn token_path(state: &Path) -> PathBuf {
    state.with_extension("api-token")
}

pub fn write_token(path: &Path, token: &str) -> Result<()> {
    if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d).ok();
    }
    crate::keys::write_private(path, token.as_bytes())
}

pub fn read_token(path: &Path) -> Result<String> {
    let t = std::fs::read_to_string(path).with_context(|| {
        format!(
            "API トークン {} を読めません (サーバ / エージェントを起動したユーザで実行してください)",
            path.display()
        )
    })?;
    Ok(t.trim().to_string())
}

/// The first line a client sends.
pub fn hello(token: &str) -> String {
    let mut s = serde_json::to_string(&Hello {
        token: token.into(),
    })
    .expect("serialize");
    s.push('\n');
    s
}

/// Read one line of at most [`MAX_LINE`] bytes (without the newline).
/// `Ok(None)` at end of input; an error for a longer line.
pub async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (chunk, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(i) => (&avail[..i], Some(i + 1)),
            None => (avail, None),
        };
        if buf.len() + chunk.len() > MAX_LINE {
            bail!("行が長すぎます");
        }
        buf.extend_from_slice(chunk);
        match done {
            Some(n) => {
                r.consume(n);
                break;
            }
            None => {
                let n = chunk.len();
                r.consume(n);
            }
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(
        String::from_utf8(buf).context("UTF-8 ではありません")?,
    ))
}

/// Server side: the first line must carry the expected token.
pub async fn check_hello<R: AsyncBufRead + Unpin>(r: &mut R, token: &str) -> Result<()> {
    let line = read_line(r).await?.context("切断されました")?;
    let hello: Hello = serde_json::from_str(&line).context("認証がありません")?;
    if !secret_eq(&hello.token, token) {
        bail!("API トークンが違います");
    }
    Ok(())
}

/// Compare secrets without an early exit on the first differing byte.
pub fn secret_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn lines_are_bounded() {
        let mut r = BufReader::new(&b"ab\r\ncd\nef"[..]);
        assert_eq!(read_line(&mut r).await.unwrap().as_deref(), Some("ab"));
        assert_eq!(read_line(&mut r).await.unwrap().as_deref(), Some("cd"));
        assert_eq!(read_line(&mut r).await.unwrap().as_deref(), Some("ef"));
        assert!(read_line(&mut r).await.unwrap().is_none());
        let long = vec![b'x'; MAX_LINE + 1];
        let mut r = BufReader::new(&long[..]);
        assert!(read_line(&mut r).await.is_err());
    }

    #[tokio::test]
    async fn hello_is_checked() {
        let t = new_token();
        let ok = hello(&t);
        assert!(
            check_hello(&mut BufReader::new(ok.as_bytes()), &t)
                .await
                .is_ok()
        );
        let bad = hello(&new_token());
        assert!(
            check_hello(&mut BufReader::new(bad.as_bytes()), &t)
                .await
                .is_err()
        );
        let http = "POST / HTTP/1.1\r\n";
        assert!(
            check_hello(&mut BufReader::new(http.as_bytes()), &t)
                .await
                .is_err()
        );
        assert!(!secret_eq("abc", "abd") && secret_eq("abc", "abc"));
    }
}
