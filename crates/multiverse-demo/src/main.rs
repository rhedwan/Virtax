use std::collections::{BTreeMap, HashMap};
use std::env;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};

const PEER_PORT: u16 = 7000;
const HTTP_PORT: u16 = 8080;
const HEARTBEAT_MS: u64 = 200;
const LEASE_TIMEOUT_MS: u64 = 2200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Role {
    Leader,
    Follower,
    Candidate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
enum PeerMsg {
    Heartbeat {
        term: u64,
        leader: String,
        commit_index: u64,
        accounts: BTreeMap<String, i64>,
        kv: BTreeMap<String, String>,
    },
    HeartbeatAck {
        term: u64,
        from: String,
        commit_index: u64,
    },
    VoteReq {
        term: u64,
        candidate: String,
        commit_index: u64,
    },
    VoteResp {
        term: u64,
        from: String,
        granted: bool,
    },
    Append {
        req_id: u64,
        term: u64,
        leader: String,
        commit_index: u64,
        accounts: BTreeMap<String, i64>,
        kv: BTreeMap<String, String>,
    },
    AppendAck {
        req_id: u64,
        term: u64,
        from: String,
        ok: bool,
    },
}

struct NodeState {
    node_name: String,
    self_ip: String,
    peers: Vec<(String, String)>, // (name, ip) excluding self
    role: Role,
    term: u64,
    leader: Option<String>,
    voted_for: Option<String>,
    votes_received: usize,
    commit_index: u64,
    accounts: BTreeMap<String, i64>,
    kv: BTreeMap<String, String>,
    last_leader_contact: Instant,
    peer_last_ack: HashMap<String, Instant>,
    peer_tx: HashMap<String, mpsc::UnboundedSender<String>>,
    tcp_connects: u64,
    tcp_reconnects: u64,
    frames_tx: u64,
    frames_rx: u64,
    next_req_id: u64,
    pending_acks: HashMap<u64, usize>,
    started_at: Instant,
}

impl NodeState {
    fn new(node_name: String, self_ip: String, peers: Vec<(String, String)>) -> Self {
        let mut accounts = BTreeMap::new();
        accounts.insert("alice".to_string(), 1000);
        accounts.insert("bob".to_string(), 1000);
        accounts.insert("charlie".to_string(), 1000);

        // Deterministic initial leader: lexicographically smallest node name starts as Leader at term 1
        let mut all_names: Vec<String> = peers.iter().map(|(n, _)| n.clone()).collect();
        all_names.push(node_name.clone());
        all_names.sort();
        let initial_leader = all_names.first().cloned();
        let role = if initial_leader.as_deref() == Some(node_name.as_str()) {
            Role::Leader
        } else {
            Role::Follower
        };

        let now = Instant::now();
        Self {
            node_name,
            self_ip,
            peers,
            role,
            term: 1,
            leader: initial_leader,
            voted_for: None,
            votes_received: 0,
            commit_index: 0,
            accounts,
            kv: BTreeMap::new(),
            last_leader_contact: now,
            peer_last_ack: HashMap::new(),
            peer_tx: HashMap::new(),
            tcp_connects: 0,
            tcp_reconnects: 0,
            frames_tx: 0,
            frames_rx: 0,
            next_req_id: 1,
            pending_acks: HashMap::new(),
            started_at: now,
        }
    }

    fn quorum_size(&self) -> usize {
        (self.peers.len() + 1) / 2 + 1
    }

    fn has_quorum(&self) -> bool {
        let now = Instant::now();
        match self.role {
            Role::Leader => {
                let alive_peers = self
                    .peer_last_ack
                    .values()
                    .filter(|t| now.duration_since(**t) <= Duration::from_millis(LEASE_TIMEOUT_MS))
                    .count();
                alive_peers + 1 >= self.quorum_size()
            }
            Role::Follower => {
                now.duration_since(self.last_leader_contact)
                    <= Duration::from_millis(LEASE_TIMEOUT_MS)
            }
            Role::Candidate => false,
        }
    }

    fn accounts_sum(&self) -> i64 {
        self.accounts.values().sum()
    }

    fn state_hash(&self) -> String {
        // Deterministic FNV-1a 64-bit digest over commit_index + accounts + kv
        let mut h: u64 = 0xcbf29ce484222325;
        let feed = |h: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *h ^= b as u64;
                *h = h.wrapping_mul(0x100000001b3);
            }
        };
        feed(&mut h, &self.commit_index.to_be_bytes());
        for (k, v) in &self.accounts {
            feed(&mut h, k.as_bytes());
            feed(&mut h, &v.to_be_bytes());
        }
        for (k, v) in &self.kv {
            feed(&mut h, k.as_bytes());
            feed(&mut h, v.as_bytes());
        }
        format!("{h:016x}")
    }

    fn broadcast(&mut self, msg: &PeerMsg) {
        if let Ok(mut line) = serde_json::to_string(msg) {
            line.push('\n');
            for tx in self.peer_tx.values() {
                if tx.send(line.clone()).is_ok() {
                    self.frames_tx += 1;
                }
            }
        }
    }

    fn send_to(&mut self, peer: &str, msg: &PeerMsg) {
        if let Some(tx) = self.peer_tx.get(peer) {
            if let Ok(mut line) = serde_json::to_string(msg) {
                line.push('\n');
                if tx.send(line).is_ok() {
                    self.frames_tx += 1;
                }
            }
        }
    }

    fn status_json(&self) -> serde_json::Value {
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| self.node_name.clone());
        serde_json::json!({
            "node": self.node_name,
            "host": hostname,
            "self_ip": self.self_ip,
            "role": format!("{:?}", self.role),
            "term": self.term,
            "leader": self.leader,
            "quorum": self.has_quorum(),
            "commit_index": self.commit_index,
            "accounts": self.accounts,
            "accounts_sum": self.accounts_sum(),
            "kv_keys": self.kv.len(),
            "kv": self.kv,
            "state_hash": self.state_hash(),
            "tcp_connects": self.tcp_connects,
            "tcp_reconnects": self.tcp_reconnects,
            "frames_tx": self.frames_tx,
            "frames_rx": self.frames_rx,
            "uptime_ms": self.started_at.elapsed().as_millis() as u64,
        })
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("probe") {
        return run_probe().await;
    }
    if args.get(1).map(|s| s.as_str()) == Some("tx") {
        let from = args.get(2).map(|s| s.as_str()).unwrap_or("alice");
        let to = args.get(3).map(|s| s.as_str()).unwrap_or("bob");
        let amt = args.get(4).map(|s| s.as_str()).unwrap_or("10");
        return run_http_post(&format!("/transfer?from={from}&to={to}&amount={amt}")).await;
    }
    if args.get(1).map(|s| s.as_str()) == Some("corrupt") {
        return run_http_post("/corrupt?account=alice&amount=-9999").await;
    }

    run_server().await
}

async fn run_server() -> Result<()> {
    let node_name = env::var("MV_NODE_NAME").unwrap_or_else(|_| "node-1".to_string());
    let self_ip = env::var("MV_SELF_IP").unwrap_or_else(|_| "127.0.0.1".to_string());
    let peers_raw = env::var("MV_PEERS").unwrap_or_default();
    let auto_tx_ms: u64 = env::var("MV_AUTO_TX_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(500);

    let mut peers = Vec::new();
    for entry in peers_raw.split(',').filter(|s| !s.is_empty()) {
        if let Some((name, ip)) = entry.split_once('=') {
            if name != node_name {
                peers.push((name.to_string(), ip.to_string()));
            }
        }
    }

    let state = Arc::new(Mutex::new(NodeState::new(
        node_name.clone(),
        self_ip.clone(),
        peers.clone(),
    )));

    // 1. Bind peer replication TCP listener specifically to MV_SELF_IP:7000
    //    (directly tests IP-bound listener survival across forks too!)
    let peer_listener = TcpListener::bind((self_ip.as_str(), PEER_PORT))
        .await
        .with_context(|| format!("bind peer TCP listener on {self_ip}:{PEER_PORT}"))?;
    eprintln!("[mv-kv:{node_name}] peer TCP listening on {self_ip}:{PEER_PORT}");

    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                match peer_listener.accept().await {
                    Ok((stream, addr)) => {
                        let _ = stream.set_nodelay(true);
                        eprintln!("[mv-kv] accepted persistent peer TCP from {addr}");
                        let st_conn = Arc::clone(&st);
                        tokio::spawn(async move {
                            handle_peer_rx(st_conn, stream).await;
                        });
                    }
                    Err(e) => {
                        eprintln!("[mv-kv] accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
    }

    // 2. Maintain ONE persistent outbound TCP stream to each peer (never closes unless TCP breaks!)
    for (peer_name, peer_ip) in peers {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        state.lock().await.peer_tx.insert(peer_name.clone(), tx);

        let st = Arc::clone(&state);
        tokio::spawn(async move {
            // Brief startup jitter so all listeners bind cleanly
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut connected_once = false;
            loop {
                match TcpStream::connect((peer_ip.as_str(), PEER_PORT)).await {
                    Ok(mut stream) => {
                        let _ = stream.set_nodelay(true);
                        {
                            let mut g = st.lock().await;
                            if connected_once {
                                g.tcp_reconnects += 1;
                                eprintln!(
                                    "[mv-kv] RECONNECTED to {peer_name} ({peer_ip}:{PEER_PORT}) total_reconnects={}",
                                    g.tcp_reconnects
                                );
                            } else {
                                connected_once = true;
                                g.tcp_connects += 1;
                                eprintln!(
                                    "[mv-kv] CONNECTED persistent TCP to {peer_name} ({peer_ip}:{PEER_PORT})"
                                );
                            }
                        }

                        // Drain messages forever on this single open TCP stream
                        while let Some(line) = rx.recv().await {
                            if let Err(e) = stream.write_all(line.as_bytes()).await {
                                eprintln!("[mv-kv] peer write to {peer_name} failed: {e}");
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        });
    }

    // 3. Consensus ticker (heartbeats, leader lease check, follower election timeout)
    {
        let st = Arc::clone(&state);
        let election_offset_ms = match node_name.as_str() {
            "node-1" => 0u64,
            "node-2" => 250u64,
            _ => 550u64,
        };
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(HEARTBEAT_MS));
            loop {
                interval.tick().await;
                let mut g = st.lock().await;
                let now = Instant::now();
                match g.role {
                    Role::Leader => {
                        // Broadcast heartbeat over persistent TCP links
                        let hb = PeerMsg::Heartbeat {
                            term: g.term,
                            leader: g.node_name.clone(),
                            commit_index: g.commit_index,
                            accounts: g.accounts.clone(),
                            kv: g.kv.clone(),
                        };
                        g.broadcast(&hb);

                        // Step down if we lost majority heartbeat ACKs after initial warmup
                        if now.duration_since(g.started_at) > Duration::from_secs(3)
                            && !g.has_quorum()
                        {
                            eprintln!(
                                "[mv-kv:{}] lost quorum at term {} -> stepping down to Follower",
                                g.node_name, g.term
                            );
                            g.role = Role::Follower;
                            g.leader = None;
                        }
                    }
                    Role::Follower | Role::Candidate => {
                        let timeout = Duration::from_millis(LEASE_TIMEOUT_MS + election_offset_ms);
                        if now.duration_since(g.last_leader_contact) > timeout {
                            g.term += 1;
                            g.role = Role::Candidate;
                            g.leader = None;
                            g.voted_for = Some(g.node_name.clone());
                            g.votes_received = 1;
                            g.last_leader_contact = now;
                            let req = PeerMsg::VoteReq {
                                term: g.term,
                                candidate: g.node_name.clone(),
                                commit_index: g.commit_index,
                            };
                            eprintln!(
                                "[mv-kv:{}] election timeout -> requesting votes for term {}",
                                g.node_name, g.term
                            );
                            g.broadcast(&req);
                        }
                    }
                }
            }
        });
    }

    // 4. Optional continuous background transfer workload (runs on whichever node is current Leader!)
    if auto_tx_ms > 0 {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut tick = 0u64;
            let mut interval = tokio::time::interval(Duration::from_millis(auto_tx_ms));
            let names = ["alice", "bob", "charlie"];
            loop {
                interval.tick().await;
                let can_propose = {
                    let g = st.lock().await;
                    g.role == Role::Leader && g.has_quorum()
                };
                if can_propose {
                    let from = names[(tick % 3) as usize];
                    let to = names[((tick + 1) % 3) as usize];
                    let _ = propose_transfer(&st, from, to, 5).await;
                    tick += 1;
                }
            }
        });
    }

    // 5. Minimal HTTP/1.1 API server on 0.0.0.0:8080
    let http_listener = TcpListener::bind(("0.0.0.0", HTTP_PORT))
        .await
        .with_context(|| format!("bind HTTP listener on 0.0.0.0:{HTTP_PORT}"))?;
    eprintln!("[mv-kv:{node_name}] HTTP API listening on 0.0.0.0:{HTTP_PORT}");

    loop {
        let (stream, _) = http_listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_http(st, stream).await;
        });
    }
}

async fn handle_peer_rx(state: Arc<Mutex<NodeState>>, stream: TcpStream) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let Ok(msg) = serde_json::from_str::<PeerMsg>(line.trim()) else {
                    continue;
                };
                let mut g = state.lock().await;
                g.frames_rx += 1;
                let now = Instant::now();
                match msg {
                    PeerMsg::Heartbeat {
                        term,
                        leader,
                        commit_index,
                        accounts,
                        kv,
                    } => {
                        if term >= g.term {
                            g.term = term;
                            g.role = Role::Follower;
                            g.leader = Some(leader.clone());
                            g.last_leader_contact = now;
                            if commit_index >= g.commit_index {
                                g.commit_index = commit_index;
                                g.accounts = accounts;
                                g.kv = kv;
                            }
                            let ack = PeerMsg::HeartbeatAck {
                                term: g.term,
                                from: g.node_name.clone(),
                                commit_index: g.commit_index,
                            };
                            g.send_to(&leader, &ack);
                        }
                    }
                    PeerMsg::HeartbeatAck { term, from, .. } => {
                        if term > g.term {
                            g.term = term;
                            g.role = Role::Follower;
                            g.leader = None;
                        } else if term == g.term {
                            g.peer_last_ack.insert(from, now);
                        }
                    }
                    PeerMsg::VoteReq {
                        term,
                        candidate,
                        commit_index,
                    } => {
                        let grant = if term > g.term && commit_index >= g.commit_index {
                            g.term = term;
                            g.role = Role::Follower;
                            g.leader = None;
                            g.voted_for = Some(candidate.clone());
                            g.last_leader_contact = now;
                            true
                        } else {
                            false
                        };
                        let resp = PeerMsg::VoteResp {
                            term: g.term,
                            from: g.node_name.clone(),
                            granted: grant,
                        };
                        g.send_to(&candidate, &resp);
                    }
                    PeerMsg::VoteResp {
                        term,
                        from,
                        granted,
                    } => {
                        if term > g.term {
                            g.term = term;
                            g.role = Role::Follower;
                            g.leader = None;
                        } else if g.role == Role::Candidate && term == g.term && granted {
                            g.votes_received += 1;
                            g.peer_last_ack.insert(from, now);
                            if g.votes_received >= g.quorum_size() {
                                g.role = Role::Leader;
                                g.leader = Some(g.node_name.clone());
                                eprintln!(
                                    "[mv-kv:{}] ELECTED LEADER at term {} (commit={})",
                                    g.node_name, g.term, g.commit_index
                                );
                                let hb = PeerMsg::Heartbeat {
                                    term: g.term,
                                    leader: g.node_name.clone(),
                                    commit_index: g.commit_index,
                                    accounts: g.accounts.clone(),
                                    kv: g.kv.clone(),
                                };
                                g.broadcast(&hb);
                            }
                        }
                    }
                    PeerMsg::Append {
                        req_id,
                        term,
                        leader,
                        commit_index,
                        accounts,
                        kv,
                    } => {
                        let ok = if term >= g.term {
                            g.term = term;
                            g.role = Role::Follower;
                            g.leader = Some(leader.clone());
                            g.last_leader_contact = now;
                            g.commit_index = commit_index;
                            g.accounts = accounts;
                            g.kv = kv;
                            true
                        } else {
                            false
                        };
                        let ack = PeerMsg::AppendAck {
                            req_id,
                            term: g.term,
                            from: g.node_name.clone(),
                            ok,
                        };
                        g.send_to(&leader, &ack);
                    }
                    PeerMsg::AppendAck {
                        req_id,
                        term,
                        from,
                        ok,
                    } => {
                        if term == g.term && ok {
                            g.peer_last_ack.insert(from, now);
                            if let Some(cnt) = g.pending_acks.get_mut(&req_id) {
                                *cnt += 1;
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn propose_transfer(
    state: &Arc<Mutex<NodeState>>,
    from: &str,
    to: &str,
    amount: i64,
) -> Result<serde_json::Value> {
    let (req_id, quorum, term, new_commit, hash) = {
        let mut g = state.lock().await;
        if g.role != Role::Leader || !g.has_quorum() {
            return Err(anyhow!("not leader or no quorum"));
        }
        let mut next_accounts = g.accounts.clone();
        *next_accounts.entry(from.to_string()).or_insert(0) -= amount;
        *next_accounts.entry(to.to_string()).or_insert(0) += amount;
        let next_commit = g.commit_index + 1;
        let req_id = g.next_req_id;
        g.next_req_id += 1;
        g.pending_acks.insert(req_id, 1); // count self

        let msg = PeerMsg::Append {
            req_id,
            term: g.term,
            leader: g.node_name.clone(),
            commit_index: next_commit,
            accounts: next_accounts.clone(),
            kv: g.kv.clone(),
        };
        g.broadcast(&msg);
        (req_id, g.quorum_size(), g.term, next_commit, next_accounts)
    };

    // Wait up to 800ms for quorum AppendAck over persistent TCP streams
    let deadline = Instant::now() + Duration::from_millis(800);
    loop {
        {
            let mut g = state.lock().await;
            if g.pending_acks.get(&req_id).copied().unwrap_or(0) >= quorum {
                g.pending_acks.remove(&req_id);
                g.commit_index = new_commit;
                g.accounts = hash;
                return Ok(serde_json::json!({
                    "ok": true,
                    "term": term,
                    "commit_index": g.commit_index,
                    "accounts_sum": g.accounts_sum(),
                    "state_hash": g.state_hash(),
                }));
            }
        }
        if Instant::now() >= deadline {
            state.lock().await.pending_acks.remove(&req_id);
            return Err(anyhow!("quorum append timeout"));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn handle_http(state: Arc<Mutex<NodeState>>, mut stream: TcpStream) -> Result<()> {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let params: HashMap<&str, &str> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .collect();

    let (status, body) = match route {
        "/status" => {
            let g = state.lock().await;
            ("200 OK", serde_json::to_string(&g.status_json())?)
        }
        "/transfer" => {
            let from = params.get("from").copied().unwrap_or("alice");
            let to = params.get("to").copied().unwrap_or("bob");
            let amount: i64 = params
                .get("amount")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10);
            match propose_transfer(&state, from, to, amount).await {
                Ok(v) => ("200 OK", serde_json::to_string(&v)?),
                Err(e) => (
                    "503 Service Unavailable",
                    serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
                ),
            }
        }
        "/put" => {
            let key = params.get("key").copied().unwrap_or("k").to_string();
            let val = params.get("val").copied().unwrap_or("v").to_string();
            let mut g = state.lock().await;
            if g.role != Role::Leader || !g.has_quorum() {
                (
                    "503 Service Unavailable",
                    serde_json::json!({ "ok": false, "error": "not leader or no quorum" })
                        .to_string(),
                )
            } else {
                g.kv.insert(key, val);
                g.commit_index += 1;
                let hb = PeerMsg::Heartbeat {
                    term: g.term,
                    leader: g.node_name.clone(),
                    commit_index: g.commit_index,
                    accounts: g.accounts.clone(),
                    kv: g.kv.clone(),
                };
                g.broadcast(&hb);
                (
                    "200 OK",
                    serde_json::json!({ "ok": true, "commit_index": g.commit_index, "state_hash": g.state_hash() }).to_string(),
                )
            }
        }
        "/corrupt" => {
            let acc = params.get("account").copied().unwrap_or("alice").to_string();
            let amt: i64 = params
                .get("amount")
                .and_then(|v| v.parse().ok())
                .unwrap_or(-9999);
            let mut g = state.lock().await;
            *g.accounts.entry(acc).or_insert(0) += amt;
            g.commit_index += 1;
            (
                "200 OK",
                serde_json::json!({ "corrupted": true, "accounts_sum": g.accounts_sum() })
                    .to_string(),
            )
        }
        _ => ("404 Not Found", "{\"error\":\"not found\"}".to_string()),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    Ok(())
}

async fn run_probe() -> Result<()> {
    let mut s = TcpStream::connect(("127.0.0.1", HTTP_PORT)).await?;
    s.write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut raw = String::new();
    s.read_to_string(&mut raw).await?;
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or(&raw);
    let v: serde_json::Value = serde_json::from_str(body)?;

    let role = v["role"].as_str().unwrap_or("?");
    let term = v["term"].as_u64().unwrap_or(0);
    let leader = v["leader"].as_str().unwrap_or("none");
    let quorum = v["quorum"].as_bool().unwrap_or(false);
    let commit = v["commit_index"].as_u64().unwrap_or(0);
    let sum = v["accounts_sum"].as_i64().unwrap_or(0);
    let hash = v["state_hash"].as_str().unwrap_or("");
    let short_hash = &hash[..hash.len().min(8)];
    let reconnects = v["tcp_reconnects"].as_u64().unwrap_or(0);
    let tx = v["frames_tx"].as_u64().unwrap_or(0);
    let rx = v["frames_rx"].as_u64().unwrap_or(0);

    println!(
        "role={:<9} term={} leader={:<6} quorum={:<5} commit={:<4} sum={} hash={} reconnects={} frames={}/{}",
        role, term, leader, quorum, commit, sum, short_hash, reconnects, tx, rx
    );

    if sum != 3000 || !quorum {
        std::process::exit(1);
    }
    Ok(())
}

async fn run_http_post(path: &str) -> Result<()> {
    let mut s = TcpStream::connect(("127.0.0.1", HTTP_PORT)).await?;
    let req = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await?;
    let mut raw = String::new();
    s.read_to_string(&mut raw).await?;
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or(&raw);
    println!("{body}");
    Ok(())
}
