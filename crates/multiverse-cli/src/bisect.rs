use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use multiverse_core::{MultiverseEngine, agent};
use serde::{Deserialize, Serialize};
use virtax::MachineId;

use crate::shadow::parse_node_cmd;

#[derive(Debug, Clone)]
pub struct TimelineBisectOptions {
    pub branch: String,
    pub snapshots: Vec<String>,
    pub invariant: String,
    pub settle_ms: u64,
    pub timeout_ms: u64,
    pub keep_failing: bool,
    pub out: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct FaultBisectOptions {
    pub from_snapshot: String,
    pub faults_file: PathBuf,
    pub invariant: String,
    pub settle_ms: u64,
    pub timeout_ms: u64,
    pub keep_failing: bool,
    pub out: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultSpec {
    pub id: String,
    /// One of: "partition", "isolate", "flap", "reset", "loss", "latency", "kill"
    pub kind: String,
    pub node: String,
    #[serde(default)]
    pub peer: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub asymmetric: bool,
    #[serde(default)]
    pub after_pkts: Option<u32>,
    #[serde(default)]
    pub period_ms: Option<u32>,
    #[serde(default)]
    pub down_ms: Option<u32>,
    #[serde(default)]
    pub percent: Option<f64>,
    #[serde(default)]
    pub delay_ms: Option<u32>,
    #[serde(default)]
    pub jitter_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BisectTrial {
    pub step: usize,
    pub subject: String,
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub output_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineBisectReport {
    pub snapshots_checked: Vec<String>,
    pub last_good_snapshot: String,
    pub first_bad_snapshot: String,
    pub kept_branch: Option<String>,
    pub trials: Vec<BisectTrial>,
    pub total_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultBisectReport {
    pub from_snapshot: String,
    pub candidate_faults: Vec<String>,
    pub minimal_faults: Vec<FaultSpec>,
    pub kept_branch: Option<String>,
    pub trials: Vec<BisectTrial>,
    pub total_ms: u64,
}

#[derive(Debug, Clone)]
struct ProbeOutcome {
    passed: bool,
    exit_code: Option<i32>,
    output: String,
}

pub async fn run_timeline(engine: &MultiverseEngine, opts: TimelineBisectOptions) -> Result<()> {
    let started = Instant::now();
    let (inv_node, inv_cmd) = parse_node_cmd(&opts.invariant)?;
    let state = engine.store.load()?;

    let snapshots: Vec<String> = if !opts.snapshots.is_empty() {
        for s in &opts.snapshots {
            ensure!(
                state.snapshots.contains_key(s),
                "snapshot '{s}' not found in cluster state"
            );
        }
        opts.snapshots.clone()
    } else {
        let mut snaps: Vec<_> = state
            .snapshots
            .values()
            .filter(|s| s.source_branch == opts.branch)
            .collect();
        snaps.sort_by_key(|s| s.created_at);
        snaps.into_iter().map(|s| s.name.clone()).collect()
    };

    ensure!(
        snapshots.len() >= 2,
        "timeline bisect requires at least 2 snapshots (found {})",
        snapshots.len()
    );

    println!(
        "Multiverse Timeline Bisect across {} snapshots: [{}]",
        snapshots.len(),
        snapshots.join(" -> ")
    );
    println!("Invariant: {inv_node}: {inv_cmd}");

    let run_tag = chrono::Utc::now().timestamp_micros();
    let trials = tokio::sync::Mutex::new(Vec::<BisectTrial>::new());
    let cache = tokio::sync::Mutex::new(BTreeMap::<usize, bool>::new());

    let eval_snapshot = |idx: usize| {
        let snap_name = snapshots[idx].clone();
        let source_branch = state
            .snapshots
            .get(&snap_name)
            .map(|s| s.source_branch.clone())
            .unwrap_or_else(|| opts.branch.clone());
        let trials = &trials;
        let cache = &cache;
        async move {
            if let Some(&cached) = cache.lock().await.get(&idx) {
                return Ok::<bool, anyhow::Error>(cached);
            }
            let step_num = trials.lock().await.len() + 1;
            let t0 = Instant::now();
            let tmp_branch = format!("bisect-tl-{run_tag}-s{step_num}");
            let probe = eval_forked_branch(
                engine,
                &source_branch,
                &snap_name,
                &tmp_branch,
                &[],
                inv_node,
                inv_cmd,
                opts.settle_ms,
                opts.timeout_ms,
                false,
            )
            .await?;
            let ms = t0.elapsed().as_millis() as u64;
            println!(
                "  [step {step_num:02}] snapshot={:<24} -> {} (exit={:?}, {} ms)",
                snap_name,
                if probe.passed { "PASS" } else { "FAIL" },
                probe.exit_code,
                ms
            );
            trials.lock().await.push(BisectTrial {
                step: step_num,
                subject: snap_name,
                passed: probe.passed,
                exit_code: probe.exit_code,
                duration_ms: ms,
                output_preview: truncate_preview(&probe.output, 160),
            });
            cache.lock().await.insert(idx, probe.passed);
            Ok(probe.passed)
        }
    };

    let first_ok = eval_snapshot(0).await?;
    ensure!(
        first_ok,
        "earliest snapshot '{}' ALREADY fails the invariant; cannot bisect regression",
        snapshots[0]
    );
    let last_ok = eval_snapshot(snapshots.len() - 1).await?;
    ensure!(
        !last_ok,
        "latest snapshot '{}' still PASSES the invariant; no failure to bisect",
        snapshots[snapshots.len() - 1]
    );

    let (lo, hi) = binary_search_boundary(snapshots.len(), eval_snapshot).await?;
    let trials = trials.into_inner();

    let last_good = snapshots[lo].clone();
    let first_bad = snapshots[hi].clone();
    let mut kept_branch = None;

    if opts.keep_failing {
        let keep_name = format!("bisect-bad-{first_bad}");
        let source_branch = state
            .snapshots
            .get(&first_bad)
            .map(|s| s.source_branch.clone())
            .unwrap_or_else(|| opts.branch.clone());
        engine
            .fork(
                &source_branch,
                vec![keep_name.clone()],
                Some(first_bad.clone()),
            )
            .await?;
        kept_branch = Some(keep_name);
    }

    let report = TimelineBisectReport {
        snapshots_checked: snapshots,
        last_good_snapshot: last_good.clone(),
        first_bad_snapshot: first_bad.clone(),
        kept_branch: kept_branch.clone(),
        trials,
        total_ms: started.elapsed().as_millis() as u64,
    };

    println!("\n{}", "=".repeat(84));
    println!(
        "Timeline Bisect Result ({} trials in {} ms):",
        report.trials.len(),
        report.total_ms
    );
    println!("  Last GOOD snapshot : {}", report.last_good_snapshot);
    println!("  First BAD snapshot : {}", report.first_bad_snapshot);
    if let Some(kb) = &kept_branch {
        println!("  Kept failing branch: {kb}");
    }

    if let Some(out_path) = &opts.out {
        write_json(out_path, &report)?;
    }
    Ok(())
}

pub async fn run_faults(engine: &MultiverseEngine, opts: FaultBisectOptions) -> Result<()> {
    let started = Instant::now();
    let (inv_node, inv_cmd) = parse_node_cmd(&opts.invariant)?;
    let state = engine.store.load()?;
    let snap = state
        .snapshots
        .get(&opts.from_snapshot)
        .ok_or_else(|| anyhow!("snapshot '{}' not found", opts.from_snapshot))?
        .clone();

    let text = std::fs::read_to_string(&opts.faults_file)
        .with_context(|| format!("read faults file {}", opts.faults_file.display()))?;
    let faults: Vec<FaultSpec> = serde_json::from_str(&text)
        .with_context(|| format!("parse faults JSON {}", opts.faults_file.display()))?;
    ensure!(
        !faults.is_empty(),
        "faults file must contain at least one fault"
    );

    let candidate_ids: Vec<String> = faults.iter().map(|f| f.id.clone()).collect();
    println!(
        "Multiverse Fault Delta-Debugger (ddmin) from snapshot '{}'",
        snap.name
    );
    println!(
        "Candidates ({}): [{}]",
        faults.len(),
        candidate_ids.join(", ")
    );
    println!("Invariant : {inv_node}: {inv_cmd}");

    let run_tag = chrono::Utc::now().timestamp_micros();
    let trials = tokio::sync::Mutex::new(Vec::<BisectTrial>::new());
    let memo = tokio::sync::Mutex::new(BTreeMap::<Vec<usize>, bool>::new());

    // Helper: returns Ok(true) if the subset REPRODUCES the failure (invariant fails!),
    // Ok(false) if the cluster still PASSES the invariant under this subset.
    let eval_reproduces = |subset: &[usize]| {
        let mut key = subset.to_vec();
        key.sort_unstable();
        key.dedup();
        let chosen: Vec<FaultSpec> = key.iter().map(|&i| faults[i].clone()).collect();
        let label = if chosen.is_empty() {
            "<baseline:no-faults>".to_string()
        } else {
            chosen
                .iter()
                .map(|f| f.id.as_str())
                .collect::<Vec<_>>()
                .join("+")
        };
        let source_branch = snap.source_branch.clone();
        let snap_name = snap.name.clone();
        let trials = &trials;
        let memo = &memo;
        async move {
            if let Some(&cached) = memo.lock().await.get(&key) {
                return Ok::<bool, anyhow::Error>(cached);
            }
            let step_num = trials.lock().await.len() + 1;
            let t0 = Instant::now();
            let tmp_branch = format!("bisect-dd-{run_tag}-s{step_num}");
            let probe = eval_forked_branch(
                engine,
                &source_branch,
                &snap_name,
                &tmp_branch,
                &chosen,
                inv_node,
                inv_cmd,
                opts.settle_ms,
                opts.timeout_ms,
                false,
            )
            .await?;
            let ms = t0.elapsed().as_millis() as u64;
            let reproduces = !probe.passed;
            println!(
                "  [step {step_num:02}] faults=[{label}] -> {} (exit={:?}, {} ms)",
                if reproduces {
                    "REPRODUCES FAIL"
                } else {
                    "PASS (no repro)"
                },
                probe.exit_code,
                ms
            );
            trials.lock().await.push(BisectTrial {
                step: step_num,
                subject: label,
                passed: probe.passed,
                exit_code: probe.exit_code,
                duration_ms: ms,
                output_preview: truncate_preview(&probe.output, 160),
            });
            memo.lock().await.insert(key, reproduces);
            Ok(reproduces)
        }
    };

    // Verify clean baseline passes and full fault set fails.
    let baseline_fails = eval_reproduces(&[]).await?;
    ensure!(
        !baseline_fails,
        "snapshot '{}' already fails the invariant with ZERO faults injected",
        snap.name
    );
    let all_indices: Vec<usize> = (0..faults.len()).collect();
    let full_fails = eval_reproduces(&all_indices).await?;
    ensure!(
        full_fails,
        "full fault set did NOT trigger an invariant failure; nothing to minimize"
    );

    let minimal_indices = ddmin_minimize(all_indices, eval_reproduces).await?;
    let trials = trials.into_inner();
    let minimal_faults: Vec<FaultSpec> =
        minimal_indices.iter().map(|&i| faults[i].clone()).collect();

    let mut kept_branch = None;
    if opts.keep_failing {
        let keep_name = format!("bisect-min-{}", chrono::Utc::now().timestamp());
        eval_forked_branch(
            engine,
            &snap.source_branch,
            &snap.name,
            &keep_name,
            &minimal_faults,
            inv_node,
            inv_cmd,
            opts.settle_ms,
            opts.timeout_ms,
            true,
        )
        .await?;
        kept_branch = Some(keep_name);
    }

    let report = FaultBisectReport {
        from_snapshot: snap.name,
        candidate_faults: candidate_ids,
        minimal_faults: minimal_faults.clone(),
        kept_branch: kept_branch.clone(),
        trials,
        total_ms: started.elapsed().as_millis() as u64,
    };

    println!("\n{}", "=".repeat(84));
    println!(
        "Minimal Fault Set Isolated ({}/{} faults, {} trials in {} ms):",
        report.minimal_faults.len(),
        report.candidate_faults.len(),
        report.trials.len(),
        report.total_ms
    );
    for f in &report.minimal_faults {
        println!(
            "  * {} | kind={} node={} peer={} port={:?} asymmetric={}",
            f.id,
            f.kind,
            f.node,
            f.peer.as_deref().unwrap_or("*"),
            f.port,
            f.asymmetric
        );
    }
    if let Some(kb) = &kept_branch {
        println!("  Kept reproduction branch: {kb}");
    }

    if let Some(out_path) = &opts.out {
        write_json(out_path, &report)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn eval_forked_branch(
    engine: &MultiverseEngine,
    source_branch: &str,
    snapshot_name: &str,
    tmp_branch: &str,
    faults: &[FaultSpec],
    inv_node: &str,
    inv_cmd: &str,
    settle_ms: u64,
    timeout_ms: u64,
    keep_branch: bool,
) -> Result<ProbeOutcome> {
    engine
        .fork(
            source_branch,
            vec![tmp_branch.to_string()],
            Some(snapshot_name.to_string()),
        )
        .await?;

    let outcome = async {
        for f in faults {
            apply_fault(engine, tmp_branch, f).await?;
        }
        if settle_ms > 0 {
            tokio::time::sleep(Duration::from_millis(settle_ms)).await;
        }
        let state = engine.store.load()?;
        let bn = state
            .branch(tmp_branch)?
            .nodes
            .get(inv_node)
            .ok_or_else(|| anyhow!("no node '{inv_node}' in branch '{tmp_branch}'"))?;
        if bn.killed {
            return Ok(ProbeOutcome {
                passed: false,
                exit_code: Some(137),
                output: "invariant target node was killed".into(),
            });
        }
        let mid: MachineId = bn.machine_id.parse()?;
        let res = tokio::time::timeout(
            Duration::from_millis(timeout_ms.max(500)),
            agent::exec_capture(&engine.client, &mid, agent::probe_args(inv_cmd)),
        )
        .await;
        match res {
            Ok(Ok((code, out, err))) => {
                let combined = if err.trim().is_empty() {
                    out.trim().to_string()
                } else {
                    format!("{} | stderr: {}", out.trim(), err.trim())
                };
                Ok(ProbeOutcome {
                    passed: code == 0,
                    exit_code: Some(code),
                    output: combined,
                })
            }
            Ok(Err(e)) => Ok(ProbeOutcome {
                passed: false,
                exit_code: None,
                output: format!("exec error: {e:#}"),
            }),
            Err(_) => Ok(ProbeOutcome {
                passed: false,
                exit_code: None,
                output: "invariant command timed out".into(),
            }),
        }
    }
    .await;

    if !keep_branch {
        let _ = engine.destroy_branch(tmp_branch).await;
    }
    outcome
}

async fn apply_fault(engine: &MultiverseEngine, branch: &str, f: &FaultSpec) -> Result<()> {
    match f.kind.as_str() {
        "partition" => {
            let peer = f
                .peer
                .as_deref()
                .with_context(|| format!("fault '{}' (partition) requires 'peer'", f.id))?;
            engine
                .chaos_partition(branch, &f.node, peer, f.asymmetric, f.port, f.after_pkts)
                .await
        }
        "isolate" => engine.chaos_isolate(branch, &f.node).await,
        "flap" => {
            let period_ms = f.period_ms.unwrap_or(2000);
            let down_ms = f.down_ms.unwrap_or(1000);
            engine
                .chaos_flap(
                    branch,
                    &f.node,
                    f.peer.as_deref(),
                    f.port,
                    period_ms,
                    down_ms,
                    f.asymmetric,
                )
                .await
        }
        "reset" => {
            engine
                .chaos_reset(
                    branch,
                    &f.node,
                    f.peer.as_deref(),
                    f.port,
                    f.after_pkts,
                    f.asymmetric,
                )
                .await
        }
        "loss" => {
            let pct = f.percent.unwrap_or(50.0);
            engine
                .chaos_loss(branch, &f.node, f.peer.as_deref(), pct, f.port)
                .await
        }
        "latency" => {
            let delay = f.delay_ms.unwrap_or(100);
            let jitter = f.jitter_ms.unwrap_or(0);
            let loss = f.percent.unwrap_or(0.0);
            engine
                .chaos_latency(branch, &f.node, delay, jitter, loss)
                .await?;
            Ok(())
        }
        "kill" => engine.chaos_kill(branch, &f.node).await,
        other => bail!("unsupported fault kind '{other}' on fault '{}'", f.id),
    }
}

/// Binary search for the exact `(last_good, first_bad)` adjacent pair given
/// `is_good(0) == true` and `is_good(len - 1) == false`.
pub async fn binary_search_boundary<F, Fut>(len: usize, mut is_good: F) -> Result<(usize, usize)>
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = Result<bool>>,
{
    ensure!(len >= 2, "need at least 2 points to bisect");
    let mut lo = 0usize;
    let mut hi = len - 1;
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if is_good(mid).await? {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok((lo, hi))
}

/// Zeller's `ddmin` delta-debugging algorithm: given an initial failing set `items`,
/// returns a 1-minimal failing subset where removing any single element stops reproduction.
pub async fn ddmin_minimize<F, Fut>(mut items: Vec<usize>, mut reproduces: F) -> Result<Vec<usize>>
where
    F: FnMut(&[usize]) -> Fut,
    Fut: Future<Output = Result<bool>>,
{
    if items.len() <= 1 {
        return Ok(items);
    }
    let mut n = 2usize;
    while items.len() >= 2 {
        let chunks = split_chunks(&items, n);
        let mut reduced = false;

        // Phase 1: check each subset chunk
        for chunk in &chunks {
            if !chunk.is_empty() && reproduces(chunk).await? {
                items = chunk.clone();
                n = 2;
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        // Phase 2: check each complement (all chunks except one)
        if chunks.len() > 2 {
            for skip in 0..chunks.len() {
                let comp: Vec<usize> = chunks
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| *idx != skip)
                    .flat_map(|(_, c)| c.iter().copied())
                    .collect();
                if !comp.is_empty() && reproduces(&comp).await? {
                    items = comp;
                    n = (n - 1).max(2);
                    reduced = true;
                    break;
                }
            }
            if reduced {
                continue;
            }
        }

        // Phase 3: increase granularity up to |items|
        if n >= items.len() {
            break;
        }
        n = (n * 2).min(items.len());
    }
    Ok(items)
}

fn split_chunks(items: &[usize], n: usize) -> Vec<Vec<usize>> {
    let n = n.max(1).min(items.len());
    let base = items.len() / n;
    let rem = items.len() % n;
    let mut out = Vec::with_capacity(n);
    let mut offset = 0;
    for i in 0..n {
        let sz = base + usize::from(i < rem);
        out.push(items[offset..offset + sz].to_vec());
        offset += sz;
    }
    out
}

fn truncate_preview(s: &str, max_len: usize) -> String {
    let flat = s.replace(['\r', '\n'], " ");
    if flat.len() <= max_len {
        flat
    } else {
        format!("{}...", &flat[..max_len])
    }
}

fn write_json<T: Serialize>(path: &PathBuf, value: &T) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(value)?)?;
    println!("Wrote bisect report to {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[tokio::test]
    async fn binary_search_pinpoints_exact_regression_boundary() {
        for len in [2usize, 3, 5, 8, 16] {
            for first_bad in 1..len {
                let calls = RefCell::new(0usize);
                let (lo, hi) = binary_search_boundary(len, |mid| {
                    *calls.borrow_mut() += 1;
                    async move { Ok(mid < first_bad) }
                })
                .await
                .unwrap();
                assert_eq!((lo, hi), (first_bad - 1, first_bad));
                assert!(*calls.borrow() <= (len as f64).log2().ceil() as usize + 1);
            }
        }
    }

    #[tokio::test]
    async fn ddmin_isolates_single_and_two_fault_minimal_culprits() {
        // Case 1: single culprit fault #5 out of 8 candidate faults.
        let calls_1 = RefCell::new(0usize);
        let min_1 = ddmin_minimize((0..8).collect(), |sub| {
            *calls_1.borrow_mut() += 1;
            let hit = sub.contains(&5);
            async move { Ok(hit) }
        })
        .await
        .unwrap();
        assert_eq!(min_1, vec![5]);
        assert!(*calls_1.borrow() <= 6);

        // Case 2: 2-fault interaction culprit (requires BOTH fault #1 AND fault #4 simultaneously!).
        let min_2 = ddmin_minimize((0..6).collect(), |sub| {
            let hit = sub.contains(&1) && sub.contains(&4);
            async move { Ok(hit) }
        })
        .await
        .unwrap();
        assert_eq!(min_2, vec![1, 4]);
    }
}
