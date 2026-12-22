//! Shared wire format and bounded HTTP client for the two demo probes.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::net::SocketAddrV4;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

// Alternate loopback ports let isolated smoke tests run without touching a
// developer's existing web server. Guests use the wildcard listener by default.
pub fn http_addr() -> Result<SocketAddrV4> {
    Ok(std::env::var("MV_HTTP_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8080".into())
        .parse()?)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SocketIdentity {
    pub local_addr: String,
    pub peer_addr: String,
    pub inode: Option<u64>,
}

impl SocketIdentity {
    pub fn capture(stream: &TcpStream) -> Result<Self> {
        // Sample once on connect. A missing /proc mount is different from
        // inode 0 and must not turn into a synthetic identifier.
        #[cfg(target_os = "linux")]
        let inode = {
            use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
            std::fs::metadata(format!("/proc/self/fd/{}", stream.as_raw_fd()))
                .ok()
                .map(|s| s.ino())
        };
        #[cfg(not(target_os = "linux"))]
        let inode = None;
        Ok(Self {
            local_addr: stream.local_addr()?.to_string(),
            peer_addr: stream.peer_addr()?.to_string(),
            inode,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Link {
    pub id: String,
    pub progress: u64,
    pub healthy: bool,
    pub socket: SocketIdentity,
    pub peer_instance: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Probe {
    pub schema_version: u8,
    pub node: String,
    // This is immutable across forks. Only the orchestrator knows the current branch.
    pub boot_branch: Option<String>,
    pub instance: String,
    pub ready: bool,
    pub expected_peers: usize,
    pub active_peers: usize,
    pub tcp_attempts: u64,
    pub tcp_connects: u64,
    pub tcp_reconnects: u64,
    pub successful_ops: u64,
    pub failed_ops: u64,
    pub links: BTreeMap<String, Link>,
}

pub fn instance_id() -> Result<String> {
    let mut bytes = [0; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("{:032x}", u128::from_le_bytes(bytes)))
}

pub fn token(s: &str) -> Result<&str> {
    ensure!(
        (1..=100).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "invalid demo argument"
    );
    Ok(s)
}

pub async fn request(host: &str, path: &str) -> Result<String> {
    let (status, body) = tokio::time::timeout(Duration::from_secs(6), async {
        let mut stream = TcpStream::connect((host, http_addr()?.port())).await?;
        let method = if path == "/status" { "GET" } else { "POST" };
        stream
            .write_all(
                format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut raw = String::new();
        stream.take(1 << 20).read_to_string(&mut raw).await?;
        let (headers, body) = raw.split_once("\r\n\r\n").context("missing HTTP headers")?;
        let status = headers
            .split_whitespace()
            .nth(1)
            .context("missing HTTP status")?
            .parse::<u16>()?;
        let len = headers
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .context("missing Content-Length")?
            .parse::<usize>()?;
        ensure!(len == body.len(), "incomplete HTTP response");
        Ok::<_, anyhow::Error>((status, body.to_owned()))
    })
    .await
    .context("demo HTTP timeout")??;
    ensure!(status == 200, "HTTP {status} {body}");
    Ok(body)
}

// Read complete headers. A single read() may end in the middle of a path or
// request body length, especially over a newly restored network.
pub async fn request_line(stream: &mut TcpStream) -> Result<String> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut reader = BufReader::new(stream.take(4096));
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        ensure!(line.ends_with(" HTTP/1.1\r\n"), "invalid HTTP request");
        let mut header = String::new();
        loop {
            header.clear();
            ensure!(
                reader.read_line(&mut header).await? > 0,
                "truncated HTTP headers"
            );
            if header == "\r\n" {
                return Ok(line);
            }
        }
    })
    .await?
}

pub async fn post(path: &str) -> Result<()> {
    let body = request("127.0.0.1", path).await?;
    println!("{body}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_cannot_change_route_or_add_parameters() {
        for invalid in ["", "item&key=bad", "item?value", "bad\r\n"] {
            assert!(token(invalid).is_err());
        }
        assert_eq!(token("demo-1").unwrap(), "demo-1");
    }

    #[test]
    fn missing_link_counter_is_not_zero() {
        assert!(serde_json::from_str::<Link>(r#"{"id":"abc","healthy":true}"#).is_err());
    }
}
