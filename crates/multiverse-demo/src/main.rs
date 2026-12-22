use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use multiverse_demo::{
    Link, Probe, SocketIdentity, http_addr, instance_id, post, request, request_line, token,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};

const PEER_PORT: u16 = 7000;

const HEARTBEAT_MS: u64 = 200;
const DEFAULT_LEASE_MS: u64 = 2200;
// Tuning the election timer must not allow an old echo to count as fresh.
const LINK_FRESHNESS: Duration = Duration::from_millis(2200);

fn configured_lease_ms(raw: Option<&std::ffi::OsStr>) -> Result<u64> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_LEASE_MS);
    };
    let ms = raw
        .to_str()
        .context("invalid MV_LEASE_MS encoding")?
        .parse::<u64>()
        .context("invalid MV_LEASE_MS")?;
    ensure!(
        (1000..=30_000).contains(&ms),
        "MV_LEASE_MS must be between 1000 and 30000"
    );
    Ok(ms)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Role {
    Leader,
    Follower,
    Candidate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
enum PeerMsg {
    Echo {
        id: String,
        sequence: u64,
    },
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

#[derive(Serialize, Deserialize, Debug)]
struct EchoReply {
    node: String,
    instance: String,
    id: String,
    sequence: u64,
}

#[derive(Serialize, Deserialize)]
struct KvProbe {
    #[serde(flatten)]
    probe: Probe,
    host: String,
    self_ip: String,
    role: Role,
    term: u64,
    leader: Option<String>,
    lease_ms: u64,
    quorum: bool,
    commit_index: u64,
    accounts: BTreeMap<String, i64>,
    accounts_sum: i64,
    kv_keys: usize,
    kv: BTreeMap<String, String>,
    state_hash: String,
    frames_tx: u64,
    frames_rx: u64,
    proposal_failures: u64,
    uptime_ms: u128,
}

struct NodeState {
    instance: String,
    links: BTreeMap<String, (Link, Instant)>,
    tcp_attempts: u64,
    successful_ops: u64,
    failed_ops: u64,
    proposal_failures: u64,
    node_name: String,
    self_ip: String,
    peers: Vec<(String, String)>, // (name, ip) excluding self
    role: Role,
    term: u64,
    leader: Option<String>,
    voted_for: Option<String>,
    votes_received: HashSet<String>,
    commit_index: u64,
    accounts: BTreeMap<String, i64>,
    kv: BTreeMap<String, String>,
    lease_ms: u64,
    last_leader_contact: Instant,
    peer_last_ack: HashMap<String, Instant>,
    peer_tx: HashMap<String, mpsc::Sender<String>>,
    tcp_connects: u64,
    tcp_reconnects: u64,
    frames_tx: u64,
    frames_rx: u64,
    next_req_id: u64,
    pending_acks: HashMap<u64, HashSet<String>>,
    started_at: Instant,
}

impl NodeState {
    fn new(
        node_name: String,
        self_ip: String,
        peers: Vec<(String, String)>,
        instance: String,
        lease_ms: u64,
    ) -> Self {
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
            instance,
            links: BTreeMap::new(),
            tcp_attempts: 0,
            successful_ops: 0,
            failed_ops: 0,
            proposal_failures: 0,
            node_name,
            self_ip,
            peers,
            role,
            term: 1,
            leader: initial_leader,
            voted_for: None,
            votes_received: HashSet::new(),
            commit_index: 0,
            accounts,
            kv: BTreeMap::new(),
            lease_ms,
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
        self.peers.len().div_ceil(2) + 1
    }

    fn has_quorum(&self) -> bool {
        let now = Instant::now();
        match self.role {
            Role::Leader => {
                let alive_peers = self
                    .peer_last_ack
                    .values()
                    .filter(|t| now.duration_since(**t) <= Duration::from_millis(self.lease_ms))
                    .count();
                alive_peers >= self.quorum_size() - 1
            }
            Role::Follower => {
                self.leader.is_some()
                    && now.duration_since(self.last_leader_contact)
                        <= Duration::from_millis(self.lease_ms)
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
                if tx.try_send(line.clone()).is_ok() {
                    self.frames_tx += 1;
                }
            }
        }
    }

    fn send_to(&mut self, peer: &str, msg: &PeerMsg) {
        if let Some(tx) = self.peer_tx.get(peer)
            && let Ok(mut line) = serde_json::to_string(msg)
        {
            line.push('\n');
            if tx.try_send(line).is_ok() {
                self.frames_tx += 1;
            }
        }
    }

    fn status(&self) -> KvProbe {
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| self.node_name.clone());
        let links: BTreeMap<_, _> = self
            .links
            .iter()
            .map(|(name, (link, last))| {
                let mut current = link.clone();
                current.healthy &= last.elapsed() <= LINK_FRESHNESS;
                (name.clone(), current)
            })
            .collect();
        let active = links.values().filter(|link| link.healthy).count();
        KvProbe {
            probe: Probe {
                schema_version: 1,
                node: self.node_name.clone(),
                boot_branch: env::var("MV_BRANCH").ok(),
                instance: self.instance.clone(),
                ready: active == self.peers.len()
                    && self.has_quorum()
                    && self.accounts_sum() == 3000,
                expected_peers: self.peers.len(),
                active_peers: active,
                tcp_attempts: self.tcp_attempts,
                tcp_connects: self.tcp_connects,
                tcp_reconnects: self.tcp_reconnects,
                successful_ops: self.successful_ops,
                failed_ops: self.failed_ops + self.proposal_failures,
                links,
            },
            host,
            self_ip: self.self_ip.clone(),
            role: self.role,
            term: self.term,
            leader: self.leader.clone(),
            lease_ms: self.lease_ms,
            quorum: self.has_quorum(),
            commit_index: self.commit_index,
            accounts: self.accounts.clone(),
            accounts_sum: self.accounts_sum(),
            kv_keys: self.kv.len(),
            kv: self.kv.clone(),
            state_hash: self.state_hash(),
            frames_tx: self.frames_tx,
            frames_rx: self.frames_rx,
            proposal_failures: self.proposal_failures,
            uptime_ms: self.started_at.elapsed().as_millis(),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("probe") => {
            return run_probe(
                args.get(2).is_some_and(|s| s == "--json"),
                args.get(3).map_or("127.0.0.1", String::as_str),
            )
            .await;
        }
        Some("peer-check") => {
            let host = args
                .get(2)
                .context("expected peer IPv4")?
                .parse::<std::net::Ipv4Addr>()?;
            let peer = args.get(3).context("expected peer name")?;
            return tokio::time::timeout(Duration::from_secs(4), async {
                let connect = || TcpStream::connect((host, PEER_PORT));
                let (a, b) = tokio::try_join!(connect(), connect())?;
                let sockets = [SocketIdentity::capture(&a)?, SocketIdentity::capture(&b)?];
                ensure!(
                    sockets[0].local_addr != sockets[1].local_addr,
                    "duplicate source"
                );
                let mut a = BufReader::new(a);
                let mut b = BufReader::new(b);
                let (a_id, b_id) = (instance_id()?, instance_id()?);
                let (instance, other) =
                    tokio::try_join!(echo(&mut a, peer, &a_id, 1), echo(&mut b, peer, &b_id, 1))?;
                ensure!(
                    instance == other && instance == echo(&mut a, peer, &a_id, 2).await?,
                    "inconsistent peer identity"
                );
                println!(
                    "{}",
                    serde_json::json!({"ok":true,"instance":instance,"sockets":sockets})
                );
                Ok(())
            })
            .await?;
        }
        Some("put") => {
            return post(&format!(
                "/put?key={}&val={}",
                token(args.get(2).context("expected key")?)?,
                token(args.get(3).context("expected value")?)?
            ))
            .await;
        }
        Some("tx") => {
            let from = token(args.get(2).map_or("alice", String::as_str))?;
            let to = token(args.get(3).map_or("bob", String::as_str))?;
            let amt = args.get(4).map_or("10", String::as_str).parse::<i64>()?;
            return post(&format!("/transfer?from={from}&to={to}&amount={amt}")).await;
        }
        Some("corrupt") => return post("/corrupt?account=alice&amount=-9999").await,
        Some("server") | None => (),
        _ => anyhow::bail!("unknown command"),
    }
    run_server().await
}

async fn run_server() -> Result<()> {
    let node_name = env::var("MV_NODE_NAME").unwrap_or_else(|_| "node-1".to_string());
    let self_ip = env::var("MV_SELF_IP").unwrap_or_else(|_| "127.0.0.1".to_string());
    let peers_raw = env::var("MV_PEERS").unwrap_or_default();
    let auto_tx_ms: u64 = env::var("MV_AUTO_TX_MS")
        .ok()
        .map(|v| v.parse())
        .transpose()
        .context("invalid MV_AUTO_TX_MS")?
        .unwrap_or(500);

    let mut peers = Vec::new();
    for entry in peers_raw.split(',').filter(|s| !s.is_empty()) {
        let (name, ip) = entry.split_once('=').context("invalid MV_PEERS entry")?;
        token(name)?;
        ip.parse::<std::net::Ipv4Addr>()?;
        if name != node_name {
            ensure!(
                !peers.iter().any(|(n, i)| n == name || i == ip),
                "duplicate peer"
            );
            peers.push((name.to_string(), ip.to_string()));
        }
    }

    let state = Arc::new(Mutex::new(NodeState::new(
        node_name.clone(),
        self_ip.clone(),
        peers.clone(),
        instance_id()?,
        configured_lease_ms(env::var_os("MV_LEASE_MS").as_deref())?,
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
        let (tx, mut rx) = mpsc::channel::<String>(64);
        state.lock().await.peer_tx.insert(peer_name.clone(), tx);
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut connected_once = false;
            loop {
                st.lock().await.tcp_attempts += 1;
                match TcpStream::connect((peer_ip.as_str(), PEER_PORT)).await {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        let mut g = st.lock().await;
                        g.tcp_connects += 1;
                        if connected_once {
                            g.tcp_reconnects += 1;
                        }
                        connected_once = true;
                        let socket = match SocketIdentity::capture(&stream) {
                            Ok(socket) => socket,
                            Err(err) => {
                                g.failed_ops += 1;
                                eprintln!(
                                    "[mv-kv] missing socket information for {peer_name}: {err}"
                                );
                                return;
                            }
                        };
                        let id = format!("{}-{peer_name}-{}", g.instance, g.tcp_connects);
                        g.links.insert(
                            peer_name.clone(),
                            (
                                Link {
                                    id: id.clone(),
                                    progress: 0,
                                    healthy: false,
                                    socket,
                                    peer_instance: None,
                                },
                                Instant::now(),
                            ),
                        );
                        drop(g);
                        if let Err(err) = drive_link(&st, &mut rx, stream, &peer_name, &id).await {
                            eprintln!("[mv-kv] lost {peer_name}: {err}");
                        }
                        let mut g = st.lock().await;
                        g.links.remove(&peer_name);
                        g.peer_last_ack.remove(&peer_name);
                        g.failed_ops += 1;
                    }
                    Err(_) => {
                        st.lock().await.failed_ops += 1;
                    }
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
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
                        let timeout = Duration::from_millis(g.lease_ms + election_offset_ms);
                        if now.duration_since(g.last_leader_contact) > timeout {
                            g.term += 1;
                            g.role = Role::Candidate;
                            g.leader = None;
                            g.voted_for = Some(g.node_name.clone());
                            g.votes_received.clear();
                            let candidate = g.node_name.clone();
                            g.votes_received.insert(candidate);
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
                    let _ = propose(&st, Update::Transfer(from, to, 5)).await;
                    tick += 1;
                }
            }
        });
    }

    // 5. Minimal HTTP/1.1 API server on 0.0.0.0:8080
    let addr = http_addr()?;
    let http_listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind HTTP listener on {addr}"))?;
    eprintln!("[mv-kv:{node_name}] HTTP API listening on {addr}");

    loop {
        let (stream, _) = http_listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_http(st, stream).await;
        });
    }
}

// Each stream carries replication frames and independent challenges. The reply
// must come back on that very same socket, even between otherwise idle followers.
async fn echo(
    stream: &mut BufReader<TcpStream>,
    peer: &str,
    id: &str,
    sequence: u64,
) -> Result<String> {
    let line = challenge(id, sequence)?;
    stream.get_mut().write_all(&line).await?;
    reply(stream, peer, id, sequence).await
}

fn challenge(id: &str, sequence: u64) -> Result<Vec<u8>> {
    let mut line = serde_json::to_vec(&PeerMsg::Echo {
        id: id.to_owned(),
        sequence,
    })?;
    line.push(b'\n');
    Ok(line)
}

async fn reply<R: tokio::io::AsyncBufRead + Unpin>(
    stream: &mut R,
    peer: &str,
    id: &str,
    sequence: u64,
) -> Result<String> {
    let mut reply = String::new();
    stream.read_line(&mut reply).await?;
    let ack: EchoReply = serde_json::from_str(&reply)?;
    ensure!(
        ack.node == peer && !ack.instance.is_empty() && ack.id == id && ack.sequence == sequence,
        "unexpected echo reply"
    );
    Ok(ack.instance)
}

async fn drive_link(
    state: &Mutex<NodeState>,
    rx: &mut mpsc::Receiver<String>,
    stream: TcpStream,
    peer: &str,
    id: &str,
) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut tick = tokio::time::interval(Duration::from_millis(HEARTBEAT_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut seq = 0;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                seq += 1;
                let instance = tokio::time::timeout(Duration::from_secs(30),async {
                    writer.write_all(&challenge(id,seq)?).await?;
                    // A diagnostic reply must never block consensus writes on
                    // this full-duplex stream. Keep the read future alive.
                    let response=reply(&mut reader,peer,id,seq);
                    tokio::pin!(response);
                    loop {
                        tokio::select!{
                            answer=&mut response=>break answer,
                            message=rx.recv()=>writer.write_all(message.context("peer channel closed")?.as_bytes()).await?,
                        }
                    }
                }).await??;
                let mut g = state.lock().await;
                let (link, last) = g.links.get_mut(peer).context("missing outbound link")?;
                ensure!(link.peer_instance.as_ref().is_none_or(|prev| prev == &instance),
                    "peer instance changed on {peer}");
                link.peer_instance = Some(instance);
                link.progress = seq;
                link.healthy = true;
                *last = Instant::now();
                g.successful_ops += 1;
            }
            line = rx.recv() => {
                let line = line.context("peer channel closed")?;
                tokio::time::timeout(Duration::from_secs(30), writer.write_all(line.as_bytes())).await??;
            }
        }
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
                    PeerMsg::Echo { id, sequence } => {
                        let ack = EchoReply {
                            node: g.node_name.clone(),
                            instance: g.instance.clone(),
                            id,
                            sequence,
                        };
                        drop(g);
                        let Ok(mut line) = serde_json::to_vec(&ack) else {
                            break;
                        };
                        line.push(b'\n');
                        if reader.get_mut().write_all(&line).await.is_err() {
                            break;
                        }
                    }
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
                        if term > g.term {
                            g.term = term;
                            g.role = Role::Follower;
                            g.leader = None;
                            g.voted_for = None;
                        }
                        let grant = if term == g.term
                            && commit_index >= g.commit_index
                            && g.voted_for.is_none()
                        {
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
                            g.votes_received.insert(from.clone());
                            g.peer_last_ack.insert(from, now);
                            if g.votes_received.len() >= g.quorum_size() {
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
                        ..
                    } => {
                        // A proposal is not committed until a subsequent leader heartbeat.
                        let ok = if term >= g.term && commit_index > g.commit_index {
                            g.term = term;
                            g.role = Role::Follower;
                            g.leader = Some(leader.clone());
                            g.last_leader_contact = now;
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
                            g.peer_last_ack.insert(from.clone(), now);
                            if let Some(acks) = g.pending_acks.get_mut(&req_id) {
                                acks.insert(from);
                            }
                        }
                    }
                }
            }
        }
    }
}

enum Update<'a> {
    Transfer(&'a str, &'a str, i64),
    Put(String, String),
}

async fn propose(state: &Mutex<NodeState>, update: Update<'_>) -> Result<serde_json::Value> {
    let response = propose_inner(state, update).await;
    if response.is_err() {
        state.lock().await.proposal_failures += 1;
    }
    response
}

async fn propose_inner(state: &Mutex<NodeState>, update: Update<'_>) -> Result<serde_json::Value> {
    let (req_id, term, new_commit, accounts, kv, proposal, deadline) = {
        let mut g = state.lock().await;
        ensure!(
            g.role == Role::Leader && g.has_quorum(),
            "not leader or no quorum"
        );
        ensure!(g.pending_acks.is_empty(), "another proposal in flight");
        let mut accounts = g.accounts.clone();
        let mut kv = g.kv.clone();
        match update {
            Update::Transfer(from, to, amount) => {
                ensure!(
                    from != to && amount > 0 && accounts.get(from).is_some_and(|&n| n >= amount),
                    "invalid transfer"
                );
                *accounts.get_mut(from).context("missing sender")? -= amount;
                *accounts.get_mut(to).context("unknown recipient")? += amount;
            }
            Update::Put(key, value) => {
                kv.insert(key, value);
            }
        }
        let next_commit = g.commit_index + 1;
        let req_id = g.next_req_id;
        g.next_req_id += 1;
        let me = g.node_name.clone();
        g.pending_acks.insert(req_id, HashSet::from([me.clone()]));
        let msg = PeerMsg::Append {
            req_id,
            term: g.term,
            leader: me,
            commit_index: next_commit,
            accounts: accounts.clone(),
            kv: kv.clone(),
        };
        let deadline = Instant::now() + Duration::from_millis(g.lease_ms);
        g.broadcast(&msg);
        (req_id, g.term, next_commit, accounts, kv, msg, deadline)
    };
    // A lost append or ACK can outlive the former 800 ms cutoff during
    // TCP backoff. Retry the same request, never a second transaction.
    let cadence = Duration::from_millis(HEARTBEAT_MS);
    let mut retry = Instant::now() + cadence;
    loop {
        {
            let mut g = state.lock().await;
            if g.role != Role::Leader
                || term != g.term
                || g.commit_index + 1 != new_commit
                || Instant::now() >= deadline
            {
                g.pending_acks.remove(&req_id);
                return Err(anyhow!("leadership changed or quorum append timeout"));
            }
            if g.pending_acks
                .get(&req_id)
                .is_some_and(|acks| acks.len() >= g.quorum_size())
            {
                g.pending_acks.remove(&req_id);
                g.commit_index = new_commit;
                g.accounts = accounts;
                g.kv = kv;
                let msg = PeerMsg::Heartbeat {
                    term,
                    leader: g.node_name.clone(),
                    commit_index: new_commit,
                    accounts: g.accounts.clone(),
                    kv: g.kv.clone(),
                };
                g.broadcast(&msg);
                return Ok(serde_json::json!({
                    "ok": true, "term": term, "commit_index": new_commit,
                    "accounts_sum": g.accounts_sum(), "state_hash":g.state_hash(),
                }));
            }
            if Instant::now() >= retry {
                g.broadcast(&proposal);
                retry = Instant::now() + cadence;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn handle_http(state: Arc<Mutex<NodeState>>, mut stream: TcpStream) -> Result<()> {
    let line = request_line(&mut stream).await?;
    let mut fields = line.split_whitespace();
    let method = fields.next().context("missing HTTP method")?;
    let path = fields.next().context("missing HTTP path")?;
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    ensure!(route == "/status" || method == "POST", "expected POST");
    let params: HashMap<&str, &str> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .collect();

    let (status, body) = match route {
        "/status" => {
            let g = state.lock().await;
            ("200 OK", serde_json::to_string(&g.status())?)
        }
        "/transfer" => {
            let from = params.get("from").copied().unwrap_or("alice");
            let to = params.get("to").copied().unwrap_or("bob");
            let amount: i64 = params
                .get("amount")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10);
            match propose(&state, Update::Transfer(from, to, amount)).await {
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
            match propose(&state, Update::Put(key, val)).await {
                Ok(v) => ("200 OK", v.to_string()),
                Err(e) => (
                    "503 Service Unavailable",
                    serde_json::json!({"ok":false,"error":e.to_string()}).to_string(),
                ),
            }
        }
        "/corrupt" => {
            let acc = params
                .get("account")
                .copied()
                .unwrap_or("alice")
                .to_string();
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

async fn run_probe(json: bool, host: &str) -> Result<()> {
    let body = request(host, "/status").await?;
    let v: KvProbe = serde_json::from_str(&body)?;
    if json {
        println!("{body}");
    } else {
        println!(
            "role={:<9?} term={} leader={:<6} quorum={:<5} commit={:<4} sum={} hash={:.8} reconnects={} frames={}/{}",
            v.role,
            v.term,
            v.leader.as_deref().unwrap_or("none"),
            v.quorum,
            v.commit_index,
            v.accounts_sum,
            v.state_hash,
            v.probe.tcp_reconnects,
            v.frames_tx,
            v.frames_rx
        );
    }
    if !v.probe.ready {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
