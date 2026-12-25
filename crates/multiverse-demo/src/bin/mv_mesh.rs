//! mv-mesh: every node streams hash-chained records to every other node over
//! one long-lived TCP connection per pair, and checks every record it gets.
//!
//! A record names its sequence number, the wall-clock nanosecond it was
//! made at and the hash of the record before it. A fork re-creates records
//! after its Point at other instants, so a receiver whose Point holds records
//! its sender's Point never made sees the chain break. A stream that keeps
//! its chain, its connection and its progress through a fork carried on.
//!
//!   mv-mesh serve                 run the node (MV_NODE_NAME, MV_PEERS)
//!   mv-mesh probe --ready         exit 0 once the status endpoint answers
//!   mv-mesh probe --strict        print status JSON, exit 0 only if every
//!                                 stream is connected, unbroken and moving
//!   mv-mesh probe --reset         start a new measuring window for gaps
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const RECORD: usize = 64;
const MAGIC: &[u8; 4] = b"MVM1";
const STATUS_ADDR: &str = "127.0.0.1:7101";

#[derive(Default, Serialize, Clone)]
struct Inbound {
    peer: String,
    records: u64,
    last_seq: u64,
    /// Longest silence between two records in the current window.
    max_gap_ms: u64,
    since_last_ms: u64,
    error: Option<String>,
    #[serde(skip)]
    last_at: Option<Instant>,
    #[serde(skip)]
    last_hash: u64,
}

#[derive(Default, Serialize, Clone)]
struct Outbound {
    peer: String,
    records: u64,
    error: Option<String>,
}

#[derive(Default)]
struct State {
    node: String,
    expected: Vec<String>,
    inbound: BTreeMap<String, Inbound>,
    outbound: BTreeMap<String, Outbound>,
    window_started: Option<Instant>,
}

type Shared = Arc<Mutex<State>>;

fn mix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn record_hash(sender: u32, seq: u64, t_ns: u64, prev: u64) -> u64 {
    mix(mix(mix(mix(u64::from(sender)) ^ seq) ^ t_ns) ^ prev)
}

fn encode(sender: u32, seq: u64, prev: u64) -> ([u8; RECORD], u64) {
    let t_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let hash = record_hash(sender, seq, t_ns, prev);
    let mut buf = [0u8; RECORD];
    buf[..4].copy_from_slice(MAGIC);
    buf[4..8].copy_from_slice(&sender.to_le_bytes());
    buf[8..16].copy_from_slice(&seq.to_le_bytes());
    buf[16..24].copy_from_slice(&t_ns.to_le_bytes());
    buf[24..32].copy_from_slice(&prev.to_le_bytes());
    buf[32..40].copy_from_slice(&hash.to_le_bytes());
    (buf, hash)
}

fn word(buf: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(buf[at..at + 8].try_into().unwrap())
}

/// Checks one record against the chain so far and returns its hash.
fn verify(buf: &[u8; RECORD], last_seq: u64, last_hash: u64, first: bool) -> Result<u64, String> {
    if &buf[..4] != MAGIC {
        return Err("record framing lost".into());
    }
    let sender = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let (seq, t_ns, prev, hash) = (word(buf, 8), word(buf, 16), word(buf, 24), word(buf, 32));
    if record_hash(sender, seq, t_ns, prev) != hash {
        return Err(format!("record {seq} corrupt"));
    }
    if !first && seq != last_seq + 1 {
        return Err(format!("expected record {}, got {seq}", last_seq + 1));
    }
    if !first && prev != last_hash {
        return Err(format!(
            "record {seq} does not follow record {last_seq}: the sender made it in another history"
        ));
    }
    Ok(hash)
}

fn host_octet(ip: &str) -> u32 {
    ip.rsplit('.')
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

async fn send_loop(
    mut w: tokio::net::tcp::OwnedWriteHalf,
    peer: String,
    me: u32,
    period: Duration,
    st: Shared,
) {
    let mut seq = 0u64;
    let mut prev = 0u64;
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        seq += 1;
        let (buf, hash) = encode(me, seq, prev);
        if let Err(e) = w.write_all(&buf).await {
            if let Some(o) = st.lock().await.outbound.get_mut(&peer) {
                o.error = Some(format!("write: {e}"));
            }
            return;
        }
        prev = hash;
        if let Some(o) = st.lock().await.outbound.get_mut(&peer) {
            o.records = seq;
        }
    }
}

async fn recv_loop(mut r: tokio::net::tcp::OwnedReadHalf, peer: String, st: Shared) {
    let mut buf = [0u8; RECORD];
    let mut first = true;
    loop {
        let read = r.read_exact(&mut buf).await;
        let mut guard = st.lock().await;
        let Some(s) = guard.inbound.get_mut(&peer) else {
            return;
        };
        if let Err(e) = read {
            s.error.get_or_insert(format!("read: {e}"));
            return;
        }
        match verify(&buf, s.last_seq, s.last_hash, first) {
            Ok(hash) => {
                let now = Instant::now();
                if let Some(at) = s.last_at {
                    s.max_gap_ms = s.max_gap_ms.max(now.duration_since(at).as_millis() as u64);
                }
                s.last_at = Some(now);
                s.last_hash = hash;
                s.last_seq = word(&buf, 8);
                s.records += 1;
                first = false;
            }
            Err(e) => {
                s.error.get_or_insert(e);
                return;
            }
        }
    }
}

/// Both ends of a pair write and read on the one connection. The first
/// eight bytes name the dialing node so the listener can tell who it is.
async fn attach(stream: TcpStream, peer: String, me: u32, period: Duration, st: Shared) {
    let _ = stream.set_nodelay(true);
    {
        let mut g = st.lock().await;
        g.inbound.insert(
            peer.clone(),
            Inbound {
                peer: peer.clone(),
                ..Default::default()
            },
        );
        g.outbound.insert(
            peer.clone(),
            Outbound {
                peer: peer.clone(),
                ..Default::default()
            },
        );
    }
    let (r, w) = stream.into_split();
    tokio::spawn(send_loop(w, peer.clone(), me, period, st.clone()));
    tokio::spawn(recv_loop(r, peer, st));
}

async fn status_json(st: &Shared, reset: bool) -> String {
    let mut g = st.lock().await;
    let now = Instant::now();
    if reset {
        g.window_started = Some(now);
        for s in g.inbound.values_mut() {
            s.max_gap_ms = 0;
        }
    }
    for s in g.inbound.values_mut() {
        s.since_last_ms = s
            .last_at
            .map_or(u64::MAX, |t| now.duration_since(t).as_millis() as u64);
    }
    let missing: Vec<&String> = g
        .expected
        .iter()
        .filter(|p| !g.inbound.contains_key(*p))
        .collect();
    let healthy = missing.is_empty()
        && g.inbound
            .values()
            .all(|s| s.error.is_none() && s.since_last_ms < 3000)
        && g.outbound.values().all(|o| o.error.is_none());
    serde_json::json!({
        "ready": true,
        "node": g.node,
        "healthy": healthy,
        "missing": missing,
        "window_ms": g.window_started.map(|t| now.duration_since(t).as_millis() as u64),
        "max_gap_ms": g.inbound.values().map(|s| s.max_gap_ms).max().unwrap_or(0),
        "inbound": g.inbound.values().collect::<Vec<_>>(),
        "outbound": g.outbound.values().collect::<Vec<_>>(),
    })
    .to_string()
}

async fn status_server(st: Shared) -> Result<()> {
    let listener = TcpListener::bind(STATUS_ADDR).await?;
    loop {
        let (mut sock, _) = listener.accept().await?;
        let st = st.clone();
        tokio::spawn(async move {
            let mut req = [0u8; 512];
            let n = sock.read(&mut req).await.unwrap_or(0);
            let reset = req[..n].starts_with(b"GET /reset");
            let body = status_json(&st, reset).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}

async fn serve() -> Result<()> {
    let node = std::env::var("MV_NODE_NAME").context("MV_NODE_NAME")?;
    let peers_raw = std::env::var("MV_PEERS").context("MV_PEERS")?;
    let port: u16 = std::env::var("MV_MESH_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(7100);
    let rate: u64 = std::env::var("MV_MESH_RATE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(500);
    let period = Duration::from_micros(1_000_000 / rate.max(1));
    let peers: Vec<(String, String)> = peers_raw
        .split(',')
        .filter_map(|p| p.split_once('='))
        .map(|(n, ip)| (n.trim().to_string(), ip.trim().to_string()))
        .collect();
    let me = peers
        .iter()
        .find(|(n, _)| *n == node)
        .map(|(_, ip)| host_octet(ip))
        .context("MV_PEERS does not name this node")?;
    let st: Shared = Arc::new(Mutex::new(State {
        node: node.clone(),
        expected: peers
            .iter()
            .filter(|(n, _)| *n != node)
            .map(|(n, _)| n.clone())
            .collect(),
        window_started: Some(Instant::now()),
        ..Default::default()
    }));
    tokio::spawn(status_server(st.clone()));
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    {
        let st = st.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut name = [0u8; 32];
                if sock.read_exact(&mut name).await.is_err() {
                    continue;
                }
                let peer = String::from_utf8_lossy(&name)
                    .trim_end_matches('\0')
                    .to_string();
                attach(sock, peer, me, period, st.clone()).await;
            }
        });
    }
    // The smaller name dials, once. A broken connection stays broken: that
    // is what the probe reports.
    for (peer, ip) in peers.into_iter().filter(|(n, _)| *n > node) {
        let st = st.clone();
        let node = node.clone();
        tokio::spawn(async move {
            loop {
                match TcpStream::connect((ip.as_str(), port)).await {
                    Ok(mut sock) => {
                        let mut name = [0u8; 32];
                        let bytes = node.as_bytes();
                        name[..bytes.len().min(32)].copy_from_slice(&bytes[..bytes.len().min(32)]);
                        if sock.write_all(&name).await.is_ok() {
                            attach(sock, peer, me, period, st).await;
                            return;
                        }
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
                }
            }
        });
    }
    std::future::pending::<()>().await;
    Ok(())
}

async fn probe(mode: &str) -> Result<()> {
    let path = if mode == "--reset" {
        "/reset"
    } else {
        "/status"
    };
    let mut sock = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(STATUS_ADDR))
        .await
        .context("status endpoint timeout")??;
    sock.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await?;
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut raw))
        .await
        .context("status read timeout")??;
    let text = String::from_utf8_lossy(&raw);
    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    println!("{body}");
    if mode == "--strict" {
        let v: serde_json::Value = serde_json::from_str(body)?;
        if v["healthy"] != serde_json::Value::Bool(true) {
            bail!("mesh not healthy");
        }
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("serve") => serve().await,
        Some("probe") => probe(args.get(2).map_or("--ready", String::as_str)).await,
        _ => bail!("usage: mv-mesh serve | probe [--ready|--strict|--reset]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_detects_a_record_from_another_history() {
        let (r1, h1) = encode(10, 1, 0);
        assert_eq!(verify(&r1, 0, 0, true), Ok(h1));
        let (r2, h2) = encode(10, 2, h1);
        assert_eq!(verify(&r2, 1, h1, false), Ok(h2));
        // The same sequence number, made again at another instant.
        std::thread::sleep(Duration::from_millis(1));
        let (other2, _) = encode(10, 2, h1);
        let (other3, _) = encode(10, 3, word(&other2, 32));
        assert!(
            verify(&other3, 2, h2, false)
                .unwrap_err()
                .contains("another history")
        );
        let (r4, _) = encode(10, 4, h2);
        assert!(
            verify(&r4, 2, h2, false)
                .unwrap_err()
                .contains("expected record 3")
        );
        let mut bad = r2;
        bad[20] ^= 1;
        assert!(verify(&bad, 1, h1, false).is_err());
        bad[0] = b'X';
        assert_eq!(
            verify(&bad, 1, h1, false),
            Err("record framing lost".into())
        );
    }
}
