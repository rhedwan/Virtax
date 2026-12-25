use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use futures::future::join_all;
use multiverse_core::agent::{self, TunnelHttpResponse};
use multiverse_core::{MultiverseEngine, agent::probe_args};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use virtax::MachineId;

#[derive(Debug, Clone)]
pub struct ShadowOptions {
    pub primary: String,
    pub targets: Vec<String>,
    pub fork_shadow: Option<String>,
    pub setup_cmds: Vec<String>,
    pub node: String,
    pub port: u16,
    pub listen: Option<String>,
    pub max_requests: usize,
    pub requests_file: Option<PathBuf>,
    pub ignore_json_fields: Vec<String>,
    pub state_probe: Option<String>,
    pub auto_snapshot_on_diff: bool,
    pub timeout_ms: u64,
    pub out: Option<PathBuf>,
    pub fail_on_diff: bool,
    pub during_cmd: Option<String>,
    pub during_after: usize,
}

/// A command run on the shadow branch while mirrored traffic flows, such as
/// a schema migration. Times are milliseconds since the first request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuringOutcome {
    pub branch: String,
    pub node: String,
    pub command: String,
    pub started_ms: u64,
    pub finished_ms: u64,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayRequest {
    #[serde(default = "default_get")]
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

fn default_get() -> String {
    "GET".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchOutcome {
    pub branch: String,
    pub status: Option<u16>,
    pub latency_ms: f64,
    pub body_preview: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldDiff {
    pub path: String,
    pub primary: String,
    pub shadow: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowDiff {
    pub shadow_branch: String,
    pub diverged: bool,
    pub kind: String, // "match" | "status_mismatch" | "body_diff" | "transport_error"
    pub primary_status: Option<u16>,
    pub shadow_status: Option<u16>,
    pub latency_delta_ms: f64,
    pub field_diffs: Vec<FieldDiff>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestRecord {
    pub seq: usize,
    pub method: String,
    pub path: String,
    pub primary: BranchOutcome,
    pub shadows: Vec<BranchOutcome>,
    pub diffs: Vec<ShadowDiff>,
    pub auto_snapshot: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateProbeOutcome {
    pub branch: String,
    pub node: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowSummary {
    pub primary: String,
    pub shadows: Vec<String>,
    pub node: String,
    pub port: u16,
    pub total_requests: usize,
    pub matched_requests: usize,
    pub diverged_requests: usize,
    pub auto_snapshots: Vec<String>,
    pub state_probe_diverged: bool,
    pub state_probes: Vec<StateProbeOutcome>,
    pub records: Vec<RequestRecord>,
    /// When each request was sent, in milliseconds since the first.
    #[serde(default)]
    pub sent_ms: Vec<u64>,
    #[serde(default)]
    pub during: Option<DuringOutcome>,
}

#[derive(Clone)]
struct ResolvedTarget {
    branch: String,
    machine_id: MachineId,
}

pub async fn run(engine: Arc<MultiverseEngine>, opts: ShadowOptions) -> Result<()> {
    ensure!(
        opts.listen.is_some() ^ opts.requests_file.is_some(),
        "specify exactly one of --listen <addr> or --requests <file.json>"
    );
    ensure!(
        opts.during_cmd.is_none() || opts.requests_file.is_some(),
        "--during-cmd needs --requests"
    );

    let mut shadow_branches = opts.targets.clone();
    if let Some(fork_name) = &opts.fork_shadow {
        println!(
            "Live-forking shadow branch '{}' from '{}' (keeping warm sockets open)...",
            fork_name, opts.primary
        );
        let rep = engine
            .fork(&opts.primary, vec![fork_name.clone()], None)
            .await?;
        println!(
            "Shadow branch '{}' ready in {} ms (snapshot '{}', cut {} ms)",
            fork_name, rep.total_ms, rep.snapshot.name, rep.snapshot.cut_duration_ms
        );
        if !shadow_branches.contains(fork_name) {
            shadow_branches.push(fork_name.clone());
        }
        for spec in &opts.setup_cmds {
            let (node_name, cmd) = parse_node_cmd(spec)?;
            let state = engine.store.load()?;
            let bn = state
                .branch(fork_name)?
                .nodes
                .get(node_name)
                .ok_or_else(|| anyhow!("no node '{node_name}' in shadow branch '{fork_name}'"))?;
            let mid: MachineId = bn.machine_id.parse()?;
            println!("Running setup on '{fork_name}/{node_name}': {cmd}");
            let (code, stdout, stderr) =
                agent::exec_capture(&engine.client, &mid, probe_args(cmd)).await?;
            ensure!(
                code == 0,
                "setup command on '{fork_name}/{node_name}' failed (exit {code}): {stderr} {stdout}"
            );
        }
    }

    ensure!(
        !shadow_branches.is_empty(),
        "specify at least one shadow branch via --targets or --fork-shadow"
    );

    let state = engine.store.load()?;
    let primary_target = resolve_target(&state, &opts.primary, &opts.node)?;
    let mut shadow_targets = Vec::with_capacity(shadow_branches.len());
    for b in &shadow_branches {
        shadow_targets.push(resolve_target(&state, b, &opts.node)?);
    }

    let ignore_set: BTreeSet<String> = opts.ignore_json_fields.iter().cloned().collect();
    let timeout_dur = Duration::from_millis(opts.timeout_ms.max(200));

    let during_target = match &opts.during_cmd {
        Some(spec) => {
            let (node, cmd) = parse_node_cmd(spec)?;
            let target = resolve_target(&state, &shadow_branches[0], node)?;
            Some((target, node.to_string(), cmd.to_string()))
        }
        None => None,
    };
    let mut during_task = None;
    let mut sent_ms = Vec::new();
    let traffic_start = Instant::now();

    let records = Arc::new(Mutex::new(Vec::<RequestRecord>::new()));
    let auto_snaps = Arc::new(Mutex::new(Vec::<String>::new()));
    let snapped_branches = Arc::new(Mutex::new(BTreeSet::<String>::new()));

    println!(
        "\nMultiverse Shadow Active: primary={} -> shadows=[{}] | target={}:{}",
        opts.primary,
        shadow_branches.join(", "),
        opts.node,
        opts.port
    );

    if let Some(req_path) = &opts.requests_file {
        let text = std::fs::read_to_string(req_path)
            .with_context(|| format!("read shadow requests file {}", req_path.display()))?;
        let requests: Vec<ReplayRequest> = serde_json::from_str(&text)
            .with_context(|| format!("parse shadow requests JSON {}", req_path.display()))?;
        ensure!(!requests.is_empty(), "requests file is empty");

        for (idx, req) in requests.iter().enumerate() {
            if idx == opts.during_after
                && let Some((target, node, cmd)) = during_target.clone()
            {
                println!(
                    "[during] starting on '{}/{node}' after {idx} requests: {cmd}",
                    target.branch
                );
                let client = engine.client.clone();
                during_task = Some(tokio::spawn(async move {
                    let started_ms = traffic_start.elapsed().as_millis() as u64;
                    let result =
                        agent::exec_capture(&client, &target.machine_id, probe_args(&cmd)).await;
                    let finished_ms = traffic_start.elapsed().as_millis() as u64;
                    let (exit_code, stdout, stderr, error) = match result {
                        Ok((code, out, err)) => (Some(code), out, err, None),
                        Err(e) => (None, String::new(), String::new(), Some(format!("{e:#}"))),
                    };
                    DuringOutcome {
                        branch: target.branch,
                        node,
                        command: cmd,
                        started_ms,
                        finished_ms,
                        exit_code,
                        stdout: stdout.trim().to_string(),
                        stderr: stderr.trim().to_string(),
                        error,
                    }
                }));
            }
            sent_ms.push(traffic_start.elapsed().as_millis() as u64);
            let hdrs: Vec<(String, String)> = req
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let body_bytes = req.body.as_deref().unwrap_or("").as_bytes();
            let rec = mirror_once(
                &engine,
                idx + 1,
                &req.method,
                &req.path,
                &hdrs,
                body_bytes,
                &primary_target,
                &shadow_targets,
                opts.port,
                timeout_dur,
                &ignore_set,
                opts.auto_snapshot_on_diff,
                &snapped_branches,
                &auto_snaps,
            )
            .await;
            print_request_record(&rec);
            records.lock().await.push(rec);
        }
    } else if let Some(listen_addr) = &opts.listen {
        let listener = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("bind shadow proxy on {listen_addr}"))?;
        let bound = listener.local_addr()?;
        println!(
            "Shadow HTTP/1.1 proxy listening on http://{bound} (forwarding primary response live, mirroring shadows concurrently{})",
            if opts.max_requests > 0 {
                format!(", max_requests={}", opts.max_requests)
            } else {
                ", Ctrl-C to stop".into()
            }
        );

        let mut seq = 0usize;
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        loop {
            if opts.max_requests > 0 && seq >= opts.max_requests {
                break;
            }
            let accepted = tokio::select! {
                _ = &mut ctrl_c => {
                    println!("\nShutting down shadow proxy...");
                    break;
                }
                res = listener.accept() => res,
            };
            let (mut sock, _peer) = accepted?;
            seq += 1;
            let raw_req = match read_incoming_http_request(&mut sock).await {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[shadow #{seq}] invalid incoming HTTP request: {e:#}");
                    let _ = sock
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    continue;
                }
            };

            // Launch primary AND all shadows concurrently; write primary's response
            // back to the live caller immediately when primary finishes!
            let t0 = Instant::now();
            let primary_fut = agent::tunnel_http(
                &engine.client,
                &primary_target.machine_id,
                opts.port,
                &raw_req.method,
                &raw_req.path,
                &raw_req.headers,
                &raw_req.body,
                timeout_dur,
            );
            let shadow_futs = shadow_targets.iter().map(|t| {
                let client = engine.client.clone();
                let mid = t.machine_id.clone();
                let bname = t.branch.clone();
                let method = raw_req.method.clone();
                let path = raw_req.path.clone();
                let headers = raw_req.headers.clone();
                let body = raw_req.body.clone();
                let port = opts.port;
                async move {
                    let s0 = Instant::now();
                    let res = agent::tunnel_http(
                        &client,
                        &mid,
                        port,
                        &method,
                        &path,
                        &headers,
                        &body,
                        timeout_dur,
                    )
                    .await;
                    (bname, s0.elapsed().as_secs_f64() * 1000.0, res)
                }
            });

            let shadow_handle = tokio::spawn(join_all(shadow_futs));
            let primary_res = primary_fut.await;
            let primary_ms = t0.elapsed().as_secs_f64() * 1000.0;

            match &primary_res {
                Ok(resp) => {
                    let _ = sock.write_all(&resp.raw).await;
                    let _ = sock.shutdown().await;
                }
                Err(e) => {
                    let msg = serde_json::json!({"error": format!("primary tunnel error: {e:#}")})
                        .to_string();
                    let http = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                        msg.len()
                    );
                    let _ = sock.write_all(http.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            }

            let shadow_results = shadow_handle
                .await
                .unwrap_or_else(|e| vec![("shadow".into(), 0.0, Err(anyhow!("join error: {e}")))]);

            let rec = finalize_record(
                &engine,
                seq,
                &raw_req.method,
                &raw_req.path,
                &primary_target.branch,
                primary_ms,
                primary_res,
                shadow_results,
                &ignore_set,
                opts.auto_snapshot_on_diff,
                &snapped_branches,
                &auto_snaps,
            )
            .await;
            print_request_record(&rec);
            records.lock().await.push(rec);
        }
    }

    let during = match during_task {
        Some(task) => {
            let outcome = task.await.context("during command task")?;
            println!(
                "[during] '{}' exited {:?} after {} ms (from {} ms to {} ms into the traffic)",
                outcome.command,
                outcome.exit_code,
                outcome.finished_ms - outcome.started_ms,
                outcome.started_ms,
                outcome.finished_ms
            );
            Some(outcome)
        }
        None => None,
    };

    let mut state_probes = Vec::new();
    let mut state_probe_diverged = false;
    if let Some(probe_spec) = &opts.state_probe {
        let (probe_node, cmd) = parse_node_cmd(probe_spec)?;
        let fresh_state = engine.store.load()?;
        let mut all_branches = vec![opts.primary.clone()];
        all_branches.extend(shadow_branches.iter().cloned());
        for b in &all_branches {
            let bn = fresh_state
                .branch(b)?
                .nodes
                .get(probe_node)
                .ok_or_else(|| anyhow!("no node '{probe_node}' in branch '{b}'"))?;
            let mid: MachineId = bn.machine_id.parse()?;
            let outcome = match tokio::time::timeout(
                timeout_dur,
                agent::exec_capture(&engine.client, &mid, probe_args(cmd)),
            )
            .await
            {
                Ok(Ok((code, out, err))) => StateProbeOutcome {
                    branch: b.clone(),
                    node: probe_node.to_string(),
                    exit_code: Some(code),
                    stdout: out.trim().to_string(),
                    stderr: err.trim().to_string(),
                    error: None,
                },
                Ok(Err(e)) => StateProbeOutcome {
                    branch: b.clone(),
                    node: probe_node.to_string(),
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: Some(format!("{e:#}")),
                },
                Err(_) => StateProbeOutcome {
                    branch: b.clone(),
                    node: probe_node.to_string(),
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: Some("state probe timed out".into()),
                },
            };
            state_probes.push(outcome);
        }
        if let Some(first) = state_probes.first() {
            for other in state_probes.iter().skip(1) {
                if other.exit_code != first.exit_code
                    || other.stdout != first.stdout
                    || other.error.is_some()
                {
                    state_probe_diverged = true;
                }
            }
        }
    }

    let recs = records.lock().await.clone();
    let total_requests = recs.len();
    let diverged_requests = recs
        .iter()
        .filter(|r| r.diffs.iter().any(|d| d.diverged))
        .count();
    let summary = ShadowSummary {
        primary: opts.primary.clone(),
        shadows: shadow_branches,
        node: opts.node,
        port: opts.port,
        total_requests,
        matched_requests: total_requests - diverged_requests,
        diverged_requests,
        auto_snapshots: auto_snaps.lock().await.clone(),
        state_probe_diverged,
        state_probes,
        records: recs,
        sent_ms,
        during,
    };

    print_summary(&summary);
    if let Some(out_path) = &opts.out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out_path, serde_json::to_string_pretty(&summary)?)?;
        println!("Wrote shadow diff report to {}", out_path.display());
    }

    if opts.fail_on_diff && (summary.diverged_requests > 0 || summary.state_probe_diverged) {
        bail!(
            "shadow divergence detected ({} diverged request(s), state_probe_diverged={})",
            summary.diverged_requests,
            summary.state_probe_diverged
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn mirror_once(
    engine: &MultiverseEngine,
    seq: usize,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    primary: &ResolvedTarget,
    shadows: &[ResolvedTarget],
    port: u16,
    timeout_dur: Duration,
    ignore: &BTreeSet<String>,
    auto_snapshot: bool,
    snapped: &Arc<Mutex<BTreeSet<String>>>,
    auto_snaps: &Arc<Mutex<Vec<String>>>,
) -> RequestRecord {
    let p_fut = async {
        let t0 = Instant::now();
        let res = agent::tunnel_http(
            &engine.client,
            &primary.machine_id,
            port,
            method,
            path,
            headers,
            body,
            timeout_dur,
        )
        .await;
        (t0.elapsed().as_secs_f64() * 1000.0, res)
    };
    let s_futs = join_all(shadows.iter().map(|t| async move {
        let t0 = Instant::now();
        let res = agent::tunnel_http(
            &engine.client,
            &t.machine_id,
            port,
            method,
            path,
            headers,
            body,
            timeout_dur,
        )
        .await;
        (t.branch.clone(), t0.elapsed().as_secs_f64() * 1000.0, res)
    }));
    let ((p_ms, p_res), s_res) = tokio::join!(p_fut, s_futs);
    finalize_record(
        engine,
        seq,
        method,
        path,
        &primary.branch,
        p_ms,
        p_res,
        s_res,
        ignore,
        auto_snapshot,
        snapped,
        auto_snaps,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finalize_record(
    engine: &MultiverseEngine,
    seq: usize,
    method: &str,
    path: &str,
    primary_branch: &str,
    primary_ms: f64,
    primary_res: Result<TunnelHttpResponse>,
    shadow_results: Vec<(String, f64, Result<TunnelHttpResponse>)>,
    ignore: &BTreeSet<String>,
    auto_snapshot: bool,
    snapped: &Arc<Mutex<BTreeSet<String>>>,
    auto_snaps: &Arc<Mutex<Vec<String>>>,
) -> RequestRecord {
    let primary_outcome = outcome_from(primary_branch, primary_ms, &primary_res);
    let mut shadow_outcomes = Vec::with_capacity(shadow_results.len());
    let mut diffs = Vec::with_capacity(shadow_results.len());
    let mut captured_snap = None;

    for (bname, s_ms, s_res) in &shadow_results {
        shadow_outcomes.push(outcome_from(bname, *s_ms, s_res));
        let diff = compare_responses(bname, primary_ms, &primary_res, *s_ms, s_res, ignore);
        if diff.diverged && auto_snapshot {
            let mut guard = snapped.lock().await;
            if guard.insert(bname.clone()) {
                drop(guard);
                let snap_name = format!(
                    "shadow-diverge-{bname}-req{seq}-{}",
                    chrono::Utc::now().timestamp()
                );
                match engine.snapshot(bname, Some(snap_name.clone())).await {
                    Ok(snap) => {
                        auto_snaps.lock().await.push(snap.name.clone());
                        captured_snap = Some(snap.name);
                    }
                    Err(e) => {
                        eprintln!("  [auto-snapshot failed on {bname}]: {e:#}");
                    }
                }
            }
        }
        diffs.push(diff);
    }

    RequestRecord {
        seq,
        method: method.to_string(),
        path: path.to_string(),
        primary: primary_outcome,
        shadows: shadow_outcomes,
        diffs,
        auto_snapshot: captured_snap,
    }
}

fn outcome_from(branch: &str, latency_ms: f64, res: &Result<TunnelHttpResponse>) -> BranchOutcome {
    match res {
        Ok(r) => BranchOutcome {
            branch: branch.to_string(),
            status: Some(r.status),
            latency_ms,
            body_preview: preview_bytes(&r.body, 200),
            error: None,
        },
        Err(e) => BranchOutcome {
            branch: branch.to_string(),
            status: None,
            latency_ms,
            body_preview: String::new(),
            error: Some(format!("{e:#}")),
        },
    }
}

pub fn compare_responses(
    shadow_branch: &str,
    primary_ms: f64,
    primary: &Result<TunnelHttpResponse>,
    shadow_ms: f64,
    shadow: &Result<TunnelHttpResponse>,
    ignore_fields: &BTreeSet<String>,
) -> ShadowDiff {
    let latency_delta_ms = shadow_ms - primary_ms;
    match (primary, shadow) {
        (Ok(p), Ok(s)) => {
            if p.status != s.status {
                return ShadowDiff {
                    shadow_branch: shadow_branch.to_string(),
                    diverged: true,
                    kind: "status_mismatch".to_string(),
                    primary_status: Some(p.status),
                    shadow_status: Some(s.status),
                    latency_delta_ms,
                    field_diffs: vec![],
                    detail: Some(format!(
                        "HTTP {} vs {} | primary={} | shadow={}",
                        p.status,
                        s.status,
                        preview_bytes(&p.body, 120),
                        preview_bytes(&s.body, 120)
                    )),
                };
            }
            if let (Ok(pv), Ok(sv)) = (
                serde_json::from_slice::<Value>(&p.body),
                serde_json::from_slice::<Value>(&s.body),
            ) {
                let mut fdiffs = Vec::new();
                diff_json("$", &pv, &sv, ignore_fields, &mut fdiffs);
                if fdiffs.is_empty() {
                    return ShadowDiff {
                        shadow_branch: shadow_branch.to_string(),
                        diverged: false,
                        kind: "match".to_string(),
                        primary_status: Some(p.status),
                        shadow_status: Some(s.status),
                        latency_delta_ms,
                        field_diffs: vec![],
                        detail: None,
                    };
                }
                return ShadowDiff {
                    shadow_branch: shadow_branch.to_string(),
                    diverged: true,
                    kind: "body_diff".to_string(),
                    primary_status: Some(p.status),
                    shadow_status: Some(s.status),
                    latency_delta_ms,
                    field_diffs: fdiffs,
                    detail: None,
                };
            }
            if p.body == s.body {
                ShadowDiff {
                    shadow_branch: shadow_branch.to_string(),
                    diverged: false,
                    kind: "match".to_string(),
                    primary_status: Some(p.status),
                    shadow_status: Some(s.status),
                    latency_delta_ms,
                    field_diffs: vec![],
                    detail: None,
                }
            } else {
                ShadowDiff {
                    shadow_branch: shadow_branch.to_string(),
                    diverged: true,
                    kind: "body_diff".to_string(),
                    primary_status: Some(p.status),
                    shadow_status: Some(s.status),
                    latency_delta_ms,
                    field_diffs: vec![FieldDiff {
                        path: "$".to_string(),
                        primary: preview_bytes(&p.body, 120),
                        shadow: preview_bytes(&s.body, 120),
                    }],
                    detail: Some("non-JSON response bodies differ".to_string()),
                }
            }
        }
        (Ok(p), Err(se)) => ShadowDiff {
            shadow_branch: shadow_branch.to_string(),
            diverged: true,
            kind: "transport_error".to_string(),
            primary_status: Some(p.status),
            shadow_status: None,
            latency_delta_ms,
            field_diffs: vec![],
            detail: Some(format!("shadow request failed: {se:#}")),
        },
        (Err(pe), Ok(s)) => ShadowDiff {
            shadow_branch: shadow_branch.to_string(),
            diverged: true,
            kind: "transport_error".to_string(),
            primary_status: None,
            shadow_status: Some(s.status),
            latency_delta_ms,
            field_diffs: vec![],
            detail: Some(format!("primary request failed: {pe:#}")),
        },
        (Err(pe), Err(se)) => ShadowDiff {
            shadow_branch: shadow_branch.to_string(),
            diverged: true,
            kind: "transport_error".to_string(),
            primary_status: None,
            shadow_status: None,
            latency_delta_ms,
            field_diffs: vec![],
            detail: Some(format!("both failed: primary=({pe:#}) shadow=({se:#})")),
        },
    }
}

pub fn diff_json(
    path: &str,
    a: &Value,
    b: &Value,
    ignore: &BTreeSet<String>,
    out: &mut Vec<FieldDiff>,
) {
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => {
            let mut keys: BTreeSet<&str> = ma.keys().map(String::as_str).collect();
            keys.extend(mb.keys().map(String::as_str));
            for k in keys {
                if ignore.contains(k) {
                    continue;
                }
                let child = format!("{path}.{k}");
                match (ma.get(k), mb.get(k)) {
                    (Some(va), Some(vb)) => diff_json(&child, va, vb, ignore, out),
                    (Some(va), None) => out.push(FieldDiff {
                        path: child,
                        primary: va.to_string(),
                        shadow: "<missing>".to_string(),
                    }),
                    (None, Some(vb)) => out.push(FieldDiff {
                        path: child,
                        primary: "<missing>".to_string(),
                        shadow: vb.to_string(),
                    }),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(la), Value::Array(lb)) => {
            let n = la.len().max(lb.len());
            for i in 0..n {
                let child = format!("{path}[{i}]");
                match (la.get(i), lb.get(i)) {
                    (Some(va), Some(vb)) => diff_json(&child, va, vb, ignore, out),
                    (Some(va), None) => out.push(FieldDiff {
                        path: child,
                        primary: va.to_string(),
                        shadow: "<missing>".to_string(),
                    }),
                    (None, Some(vb)) => out.push(FieldDiff {
                        path: child,
                        primary: "<missing>".to_string(),
                        shadow: vb.to_string(),
                    }),
                    (None, None) => {}
                }
            }
        }
        _ => {
            if a != b {
                out.push(FieldDiff {
                    path: path.to_string(),
                    primary: a.to_string(),
                    shadow: b.to_string(),
                });
            }
        }
    }
}

struct IncomingHttp {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn read_incoming_http_request(stream: &mut TcpStream) -> Result<IncomingHttp> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .context("incoming HTTP header timeout")??;
        ensure!(n > 0, "client closed before completing HTTP headers");
        buf.extend_from_slice(&chunk[..n]);
        ensure!(buf.len() <= 64 * 1024, "HTTP request headers too large");
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end - 4]).context("non-UTF8 HTTP request")?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().context("missing HTTP request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().context("missing method")?.to_string();
    let path = parts.next().context("missing path")?.to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().context("invalid Content-Length")?;
            }
            headers.push((key, val));
        }
    }
    ensure!(content_length <= 2 * 1024 * 1024, "HTTP body exceeds 2 MiB");
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .context("incoming HTTP body timeout")??;
        ensure!(n > 0, "client closed before completing HTTP body");
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok(IncomingHttp {
        method,
        path,
        headers,
        body,
    })
}

fn resolve_target(
    state: &multiverse_core::ClusterState,
    branch_name: &str,
    node_name: &str,
) -> Result<ResolvedTarget> {
    let b = state.branch(branch_name)?;
    ensure!(
        !b.hibernated,
        "branch '{branch_name}' is hibernated; run `multiverse wake {branch_name}` first"
    );
    let n = b
        .nodes
        .get(node_name)
        .ok_or_else(|| anyhow!("no node '{node_name}' in branch '{branch_name}'"))?;
    ensure!(
        !n.killed,
        "node '{node_name}' in branch '{branch_name}' is killed"
    );
    Ok(ResolvedTarget {
        branch: branch_name.to_string(),
        machine_id: n.machine_id.parse()?,
    })
}

pub fn parse_node_cmd(spec: &str) -> Result<(&str, &str)> {
    let (node, cmd) = spec
        .split_once(':')
        .with_context(|| format!("expected '<node>:<command>', got '{spec}'"))?;
    ensure!(
        !node.trim().is_empty() && !cmd.trim().is_empty(),
        "empty node or command in '{spec}'"
    );
    Ok((node.trim(), cmd.trim()))
}

fn preview_bytes(bytes: &[u8], max_len: usize) -> String {
    let s = String::from_utf8_lossy(bytes).replace(['\r', '\n'], " ");
    if s.len() <= max_len {
        s
    } else {
        format!("{}...", &s[..max_len])
    }
}

fn print_request_record(rec: &RequestRecord) {
    let p_status = rec
        .primary
        .status
        .map(|s| s.to_string())
        .unwrap_or_else(|| "ERR".into());
    println!(
        "[#{:02}] {:<4} {:<36} primary={} ({:.1}ms)",
        rec.seq, rec.method, rec.path, p_status, rec.primary.latency_ms
    );
    for d in &rec.diffs {
        if !d.diverged {
            println!(
                "      -> {:<18} MATCH   status={} (delta {:+.1}ms)",
                d.shadow_branch,
                d.shadow_status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "ERR".into()),
                d.latency_delta_ms
            );
        } else {
            println!(
                "      -> {:<18} DIVERGE [{}] status={} (delta {:+.1}ms)",
                d.shadow_branch,
                d.kind,
                d.shadow_status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "ERR".into()),
                d.latency_delta_ms
            );
            if let Some(det) = &d.detail {
                println!("         detail: {det}");
            }
            for f in &d.field_diffs {
                println!(
                    "         diff {}: primary={} | shadow={}",
                    f.path, f.primary, f.shadow
                );
            }
        }
    }
    if let Some(snap) = &rec.auto_snapshot {
        println!("      -> AUTO-SNAPSHOT captured forensic Point set '{snap}'");
    }
}

fn print_summary(s: &ShadowSummary) {
    println!("\n{}", "=".repeat(88));
    println!(
        "Shadow Summary: primary={} shadows=[{}] | requests={} matched={} diverged={}",
        s.primary,
        s.shadows.join(", "),
        s.total_requests,
        s.matched_requests,
        s.diverged_requests
    );
    if !s.auto_snapshots.is_empty() {
        println!(
            "Forensic snapshots captured on divergence: {}",
            s.auto_snapshots.join(", ")
        );
    }
    if !s.state_probes.is_empty() {
        println!(
            "\nPost-shadow state probe (diverged={}):",
            s.state_probe_diverged
        );
        for p in &s.state_probes {
            println!(
                "  {:<18} {}/{} exit={:?} | {}",
                p.branch,
                p.branch,
                p.node,
                p.exit_code,
                if let Some(e) = &p.error {
                    format!("ERR: {e}")
                } else {
                    p.stdout.clone()
                }
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_resp(status: u16, body: &str) -> Result<TunnelHttpResponse> {
        Ok(TunnelHttpResponse {
            status,
            reason: "OK".into(),
            headers: vec![],
            body: body.as_bytes().to_vec(),
            raw: vec![],
        })
    }

    #[test]
    fn json_structural_diff_respects_ignored_fields() {
        let p = ok_resp(
            200,
            r#"{"count":3,"sum":300,"rtt_ms":1.2,"meta":{"pid":11,"ok":true}}"#,
        );
        let s_same = ok_resp(
            200,
            r#"{"count":3,"sum":300,"rtt_ms":4.9,"meta":{"pid":99,"ok":true}}"#,
        );
        let ignore: BTreeSet<String> = ["rtt_ms", "pid"].into_iter().map(String::from).collect();
        let d1 = compare_responses("shadow-1", 1.2, &p, 4.9, &s_same, &ignore);
        assert!(!d1.diverged);
        assert_eq!(d1.kind, "match");

        let s_diff = ok_resp(
            200,
            r#"{"count":2,"sum":200,"rtt_ms":4.9,"meta":{"pid":99,"ok":false}}"#,
        );
        let d2 = compare_responses("shadow-1", 1.2, &p, 4.9, &s_diff, &ignore);
        assert!(d2.diverged);
        assert_eq!(d2.kind, "body_diff");
        let paths: Vec<&str> = d2.field_diffs.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, vec!["$.count", "$.meta.ok", "$.sum"]);
    }

    #[test]
    fn compare_flags_status_and_transport_divergences() {
        let p = ok_resp(200, r#"{"ok":true}"#);
        let s_500 = ok_resp(500, r#"{"error":"relation orders does not exist"}"#);
        let d_status = compare_responses("s", 1.0, &p, 2.0, &s_500, &BTreeSet::new());
        assert!(d_status.diverged);
        assert_eq!(d_status.kind, "status_mismatch");

        let s_err: Result<TunnelHttpResponse> = Err(anyhow!("connection reset by peer"));
        let d_err = compare_responses("s", 1.0, &p, 2.0, &s_err, &BTreeSet::new());
        assert!(d_err.diverged);
        assert_eq!(d_err.kind, "transport_error");
    }
}
