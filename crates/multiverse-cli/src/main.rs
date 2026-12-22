mod bench;
mod top;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use multiverse_core::{
    ClusterState, MultiverseEngine, StateStore, TopologySpec, agent, engine::BranchLiveReport,
};
use virtax::MachineId;

#[derive(Parser)]
#[command(
    name = "multiverse",
    version,
    about = "Git branches & kernel-level chaos debugging for live multi-VM clusters on Virtax"
)]
struct Cli {
    /// Path to multiverse state file (defaults to $MULTIVERSE_STATE or $HOME/.multiverse/state.json)
    #[arg(long, global = true)]
    state: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Boot the root Gen-0 cluster from a TOML topology manifest
    Up {
        /// Path to topology TOML file
        manifest: PathBuf,
        /// Name of the root branch
        #[arg(long, default_value = "main")]
        branch: String,
    },
    /// Take a coordinated network checkpoint across all VMs in a branch
    Snapshot {
        /// Source branch name
        #[arg(default_value = "main")]
        branch: String,
        /// Optional snapshot name
        #[arg(long)]
        name: Option<String>,
    },
    /// Fork a running multi-VM cluster into 1 or N isolated live branches
    Fork {
        /// Source branch name
        #[arg(default_value = "main")]
        source: String,
        /// Target branch name (when spawning a single branch)
        #[arg(long)]
        name: Option<String>,
        /// Number of parallel branches to spawn simultaneously
        #[arg(long, default_value_t = 1)]
        branches: usize,
        /// Name prefix when spawning multiple branches (e.g. exp -> exp-1, exp-2, ...)
        #[arg(long, default_value = "branch")]
        prefix: String,
        /// Fork from an existing snapshot instead of taking a new live checkpoint
        #[arg(long)]
        from_snapshot: Option<String>,
    },
    /// Render the Git-style ASCII branch & snapshot DAG with live Virtax memory stats
    Tree,
    /// Interactive live TUI dashboard (DAG, eBPF packet rates, worker memory, live fork/chaos hotkeys)
    Top {
        /// Optional live probe command executed inside every node on refresh (e.g. "/bin/mv-kv probe")
        #[arg(long)]
        probe: Option<String>,
        /// Refresh interval in milliseconds
        #[arg(long, default_value_t = 1500)]
        interval_ms: u64,
        /// Render a single live frame to stdout (headless/non-TTY friendly) and exit
        #[arg(long)]
        render_once: bool,
        /// Virtual terminal width when using --render-once
        #[arg(long, default_value_t = 136)]
        width: u16,
        /// Virtual terminal height when using --render-once
        #[arg(long, default_value_t = 36)]
        height: u16,
    },
    /// Inspect detailed live eBPF socket virtualization & flow stats for a branch (or all)
    Status {
        /// Optional branch name (defaults to all branches)
        branch: Option<String>,
    },
    /// Inject or heal in-kernel eBPF TC / tc-netem chaos faults on a branch
    Chaos {
        #[command(subcommand)]
        action: ChaosCommands,
    },
    /// Run side-by-side counterfactual comparison across branches
    Diff {
        /// Specific branch names (defaults to all branches)
        branches: Vec<String>,
        /// Command executed inside every node to compare live application state
        #[arg(long)]
        probe: Option<String>,
    },
    /// Time-travel rewind a branch back to an earlier checkpoint snapshot
    Rewind {
        /// Branch to rewind
        branch: String,
        /// Target snapshot name
        snapshot: String,
    },
    /// Rolling checkpoint ring buffer & optional "Fork on Error" trigger
    Watch {
        /// Branch to watch
        #[arg(default_value = "main")]
        branch: String,
        /// Checkpoint interval in seconds
        #[arg(long, default_value_t = 10)]
        every: u64,
        /// Max rolling snapshots to keep in the ring buffer
        #[arg(long, default_value_t = 4)]
        keep: usize,
        /// Optional probe command run on the first node; if it exits non-zero, auto-fork a forensic branch!
        #[arg(long)]
        fork_on_fail: Option<String>,
        /// Optional node name to run the --fork-on-fail probe against (defaults to first node)
        #[arg(long)]
        probe_node: Option<String>,
        /// Stop after N watch ticks (0 = run until Ctrl-C)
        #[arg(long, default_value_t = 0)]
        ticks: usize,
    },
    /// Execute a command inside a specific node of a branch
    Exec {
        /// Branch name
        branch: String,
        /// Node name
        node: String,
        /// Command and arguments
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Run the reproducible Multiverse benchmark suite (cuts, parallel fan-out, Gen-0->N depth, path RTT)
    Bench {
        /// Topology manifest to benchmark (defaults to examples/kv-cluster.toml)
        #[arg(long, default_value = "examples/kv-cluster.toml")]
        manifest: PathBuf,
        /// Number of coordinated checkpoints to measure
        #[arg(long, default_value_t = 3)]
        cuts: usize,
        /// Parallel fan-out branch count (spawns N full clusters simultaneously)
        #[arg(long, default_value_t = 3)]
        fanout: usize,
        /// Recursive multi-generation fork depth (Gen-0 -> Gen-D)
        #[arg(long, default_value_t = 3)]
        depth: usize,
        /// Output machine-readable JSON instead of Markdown report
        #[arg(long)]
        json: bool,
        /// Optional path to write JSON benchmark report
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Reconcile unfinished operations and verify the recorded parents
    Recover,
    /// Tear down one branch or the entire Multiverse cluster cleanly
    Destroy {
        /// Destroy only a single branch
        #[arg(long, conflicts_with = "all", required_unless_present = "all")]
        branch: Option<String>,
        /// Destroy all branches, snapshots, and networks
        #[arg(long)]
        all: bool,
        /// Keep cached base OCI image disks on Virtax for faster re-runs
        #[arg(long, requires = "all", conflicts_with = "branch")]
        keep_base_disks: bool,
    },
}

#[derive(Subcommand)]
enum ChaosCommands {
    /// Drop 100% of packets between two nodes in a branch (eBPF TC)
    Partition {
        branch: String,
        node_a: String,
        node_b: String,
        /// Drop only node_a -> node_b traffic (asymmetric partition)
        #[arg(long)]
        asymmetric: bool,
    },
    /// Isolate one node from ALL other peers in its branch (split-brain)
    Isolate { branch: String, node: String },
    /// Inject probabilistic packet loss (0-100%) via eBPF TC
    Loss {
        branch: String,
        node: String,
        #[arg(long)]
        percent: f64,
        /// Limit loss to traffic with one specific peer
        #[arg(long)]
        peer: Option<String>,
        /// Limit loss to one specific port
        #[arg(long)]
        port: Option<u16>,
    },
    /// Inject kernel tc-netem latency/jitter/loss on eth0 via raw netlink
    Latency {
        branch: String,
        node: String,
        #[arg(long)]
        delay_ms: u32,
        #[arg(long, default_value_t = 0)]
        jitter_ms: u32,
        #[arg(long, default_value_t = 0.0)]
        loss_percent: f64,
    },
    /// Force-stop (crash) a node inside a branch
    Kill { branch: String, node: String },
    /// Clear all eBPF + netem chaos faults on every live node in a branch
    Heal { branch: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Commands::Bench {
        manifest,
        cuts,
        fanout,
        depth,
        json,
        out,
    } = cli.command
    {
        return bench::run(bench::BenchOptions {
            manifest,
            cuts,
            fanout,
            depth,
            json,
            out,
        })
        .await;
    }
    let store = StateStore::new(cli.state.unwrap_or_else(StateStore::default_path));
    let engine = MultiverseEngine::connect(store).await?;

    match cli.command {
        Commands::Up { manifest, branch } => {
            let spec = TopologySpec::from_file(&manifest)?;
            println!(
                "Booting cluster '{}' (branch '{}', {} nodes) on Virtax...",
                spec.name,
                branch,
                spec.nodes.len()
            );
            let b = engine.up(spec, &branch).await?;
            println!(
                "Cluster ready in {} ms | branch={} subnet={} gen={}",
                b.fork_duration_ms
                    .context("missing branch readiness timing")?,
                b.name,
                b.subnet_cidr,
                b.generation
            );
            for n in b.nodes.values() {
                println!(
                    "  - {:<10} ip={:<13} id={} dns=[{}]",
                    n.name,
                    n.ip,
                    n.machine_id,
                    n.known_as.join(",")
                );
            }
        }
        Commands::Snapshot { branch, name } => {
            let snap = engine.snapshot(&branch, name).await?;
            println!(
                "Captured coordinated checkpoint '{}' from branch '{}' in {} ms ({} VMs):",
                snap.name,
                snap.source_branch,
                snap.cut_duration_ms,
                snap.points.len()
            );
            for p in snap.points.values() {
                println!("  - {:<10} point={}", p.node_name, p.point_id);
            }
        }
        Commands::Fork {
            source,
            name,
            branches,
            prefix,
            from_snapshot,
        } => {
            let targets: Vec<String> = if let Some(single) = name {
                vec![single]
            } else if branches == 1 {
                vec![format!("{prefix}-1")]
            } else {
                (1..=branches).map(|i| format!("{prefix}-{i}")).collect()
            };

            println!(
                "Forking '{}' -> [{}] ({} parallel cluster{})...",
                source,
                targets.join(", "),
                targets.len(),
                if targets.len() == 1 { "" } else { "s" }
            );
            let report = engine.fork(&source, targets, from_snapshot).await?;
            println!(
                "Fork complete in {} ms (checkpoint: {} ms | snapshot: {})",
                report.total_ms, report.snapshot.cut_duration_ms, report.snapshot.name
            );
            for b in &report.branches {
                let ips: Vec<String> = b
                    .nodes
                    .values()
                    .map(|n| format!("{}={}", n.name, n.ip))
                    .collect();
                println!(
                    "  * {:<12} gen={} subnet={:<14} wake={} ms | {}",
                    b.name,
                    b.generation,
                    b.subnet_cidr,
                    b.fork_duration_ms
                        .context("missing branch readiness timing")?,
                    ips.join(" ")
                );
            }
            print_worker_memory(&engine).await;
        }
        Commands::Tree => {
            let state = engine.store.load()?;
            let reports = engine.inspect_branches(vec![], None).await?;
            render_tree(&state, &reports);
            print_worker_memory(&engine).await;
        }
        Commands::Top {
            probe,
            interval_ms,
            render_once,
            width,
            height,
        } => {
            top::run(
                engine,
                top::TopOptions {
                    probe_cmd: probe,
                    interval_ms,
                    render_once,
                    width,
                    height,
                },
            )
            .await?;
        }
        Commands::Status { branch } => {
            let filter = branch.map(|b| vec![b]).unwrap_or_default();
            let reports = engine.inspect_branches(filter, None).await?;
            for r in &reports {
                print_branch_status(r);
            }
            print_worker_memory(&engine).await;
        }
        Commands::Chaos { action } => match action {
            ChaosCommands::Partition {
                branch,
                node_a,
                node_b,
                asymmetric,
            } => {
                engine
                    .chaos_partition(&branch, &node_a, &node_b, asymmetric)
                    .await?;
                println!(
                    "Injected {} partition in '{}': {} {} {}",
                    if asymmetric {
                        "asymmetric"
                    } else {
                        "symmetric"
                    },
                    branch,
                    node_a,
                    if asymmetric { "->" } else { "<->" },
                    node_b
                );
            }
            ChaosCommands::Isolate { branch, node } => {
                engine.chaos_isolate(&branch, &node).await?;
                println!(
                    "Isolated '{node}' from all peers in branch '{branch}' (split-brain active)"
                );
            }
            ChaosCommands::Loss {
                branch,
                node,
                percent,
                peer,
                port,
            } => {
                engine
                    .chaos_loss(&branch, &node, peer.as_deref(), percent, port)
                    .await?;
                println!(
                    "Injected {percent:.1}% eBPF packet loss on '{branch}/{node}' (peer={}, port={})",
                    peer.as_deref().unwrap_or("*"),
                    port.map(|p| p.to_string()).unwrap_or_else(|| "*".into())
                );
            }
            ChaosCommands::Latency {
                branch,
                node,
                delay_ms,
                jitter_ms,
                loss_percent,
            } => {
                let applied = engine
                    .chaos_latency(&branch, &node, delay_ms, jitter_ms, loss_percent)
                    .await?;
                println!("Applied kernel tc-netem on '{branch}/{node}': {applied}");
            }
            ChaosCommands::Kill { branch, node } => {
                engine.chaos_kill(&branch, &node).await?;
                println!("Force-stopped '{branch}/{node}' (simulated node crash)");
            }
            ChaosCommands::Heal { branch } => {
                engine.chaos_heal(&branch).await?;
                println!("Cleared all eBPF + netem chaos faults on branch '{branch}'");
            }
        },
        Commands::Diff { branches, probe } => {
            let reports = engine.inspect_branches(branches, probe).await?;
            print_diff_table(&reports);
            print_worker_memory(&engine).await;
        }
        Commands::Rewind { branch, snapshot } => {
            println!("Rewinding branch '{branch}' back to snapshot '{snapshot}'...");
            let rewound = engine.rewind(&branch, &snapshot).await?;
            println!(
                "Rewound '{branch}' in {} ms -> subnet={} gen={}",
                rewound.fork_duration_ms.unwrap_or(0),
                rewound.subnet_cidr,
                rewound.generation
            );
        }
        Commands::Watch {
            branch,
            every,
            keep,
            fork_on_fail,
            probe_node,
            ticks,
        } => {
            run_watch(
                &engine,
                &branch,
                every,
                keep,
                fork_on_fail.as_deref(),
                probe_node.as_deref(),
                ticks,
            )
            .await?;
        }
        Commands::Exec { branch, node, cmd } => {
            let state = engine.store.load()?;
            let bn = state
                .branch(&branch)?
                .nodes
                .get(&node)
                .ok_or_else(|| anyhow::anyhow!("no node '{node}' in branch '{branch}'"))?;
            let mid: MachineId = bn.machine_id.parse()?;
            let (code, stdout, stderr) = agent::exec_capture(&engine.client, &mid, cmd).await?;
            if !stdout.is_empty() {
                print!("{stdout}");
            }
            if !stderr.is_empty() {
                eprint!("{stderr}");
            }
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Bench { .. } => unreachable!("handled before connecting"),
        Commands::Recover => {
            engine.recover().await?;
            println!("Recovery complete. No pending operations.");
        }
        Commands::Destroy {
            branch,
            all,
            keep_base_disks,
        } => {
            if all {
                engine.destroy_all(keep_base_disks).await?;
                println!("Destroyed all Multiverse branches, snapshots, and networks.");
            } else if let Some(b) = branch {
                engine.destroy_branch(&b).await?;
                println!("Destroyed branch '{b}'.");
            } else {
                bail!("pass --branch <name> or --all");
            }
        }
    }

    Ok(())
}

async fn run_watch(
    engine: &MultiverseEngine,
    branch: &str,
    every_secs: u64,
    keep: usize,
    fork_on_fail: Option<&str>,
    probe_node: Option<&str>,
    max_ticks: usize,
) -> Result<()> {
    anyhow::ensure!(
        keep > 0 && every_secs > 0,
        "watch interval and ring size must be positive"
    );
    let mut ring: Vec<String> = Vec::new();
    let mut tick = 0usize;
    println!(
        "Watching branch '{branch}' (rolling checkpoint every {every_secs}s, ring size={keep}{})",
        fork_on_fail
            .map(|c| format!(", fork-on-fail='{c}'"))
            .unwrap_or_default()
    );

    loop {
        tick += 1;

        // Check probe BEFORE taking next checkpoint so we can fork the last healthy checkpoint
        // AND the failing live state!
        if let Some(cmd) = fork_on_fail {
            let state = engine.store.load()?;
            let b = state.branch(branch)?;
            let target_node = match probe_node {
                Some(n) => b.nodes.get(n),
                None => b.nodes.values().next(),
            };
            {
                let node = target_node.context("no matching watch probe node")?;
                let mid: MachineId = node.machine_id.parse()?;
                let result = tokio::time::timeout(
                    Duration::from_secs(8),
                    agent::exec_capture(&engine.client, &mid, agent::probe_args(cmd)),
                )
                .await;
                let failure = match result {
                    Ok(Ok((0, _, _))) => None,
                    Ok(Ok((code, _, _))) => Some(format!("probe exit {code}")),
                    Ok(Err(e)) => Some(format!("probe unavailable: {e:#}")),
                    Err(_) => Some("probe deadline exceeded".to_string()),
                };
                if let Some(reason) = failure {
                    eprintln!("[tick {tick}] failure on {branch}/{}: {reason}", node.name);
                    let run = chrono::Utc::now().timestamp_micros();
                    if let Some(last_good) = ring.last() {
                        let pre_crash = format!("forensic-pre-{run}-t{tick}");
                        let pre = engine
                            .fork(branch, vec![pre_crash.clone()], Some(last_good.clone()))
                            .await?;
                        println!(
                            "  -> Auto-forked last healthy cut '{last_good}' into '{pre_crash}' ({} ms)",
                            pre.total_ms
                        );
                    }
                    let forensic = format!("forensic-crash-{run}-t{tick}");
                    let rep = engine.fork(branch, vec![forensic.clone()], None).await?;
                    println!(
                        "  -> Auto-forked live failing cluster into '{forensic}' ({} ms)",
                        rep.total_ms
                    );
                    return Ok(());
                }
            }
        }

        let snap_name = format!(
            "ring-{branch}-{}-t{tick}",
            chrono::Utc::now().timestamp_micros()
        );
        let snap = engine.snapshot(branch, Some(snap_name.clone())).await?;
        println!(
            "[tick {tick}] checkpoint '{}' captured in {} ms",
            snap.name, snap.cut_duration_ms
        );
        ring.push(snap_name);

        // Evict oldest snapshot beyond ring buffer capacity
        while ring.len() > keep {
            let oldest = ring.remove(0);
            engine.prune_snapshot(&oldest).await?;
            println!("  (pruned old ring checkpoint '{oldest}')");
        }

        if max_ticks > 0 && tick >= max_ticks {
            break;
        }
        tokio::time::sleep(Duration::from_secs(every_secs)).await;
    }

    Ok(())
}

fn render_tree(state: &ClusterState, reports: &[BranchLiveReport]) {
    let report_map: BTreeMap<&str, &BranchLiveReport> = reports
        .iter()
        .map(|r| (r.branch.name.as_str(), r))
        .collect();

    println!(
        "\nMultiverse Cluster '{}' ({} branches, {} snapshots)",
        state.name,
        state.branches.len(),
        state.snapshots.len()
    );
    println!("{}", "=".repeat(88));

    for (branch, prefix) in top::branch_order(state) {
        let stats = format_ebpf(report_map.get(branch.name.as_str()).copied());
        let chaos = if branch.active_chaos.is_empty() {
            "none recorded".into()
        } else {
            branch.active_chaos.join(", ")
        };
        let via = branch
            .parent_snapshot
            .as_ref()
            .map(|name| format!(" via {name}"))
            .unwrap_or_default();
        println!(
            "{prefix}{} [gen={} {} | {} VMs | {stats} | chaos: {chaos}]{via}",
            branch.name,
            branch.generation,
            branch.subnet_cidr,
            branch.nodes.len()
        );
    }
}

fn format_ebpf(report: Option<&BranchLiveReport>) -> String {
    match report.and_then(top::summarize_ebpf) {
        Some((flows, tx, rx, dropped)) => format!("flows={flows} rw={tx}/{rx} drop={dropped}"),
        None => "eBPF unavailable".into(),
    }
}

fn print_branch_status(r: &BranchLiveReport) {
    println!(
        "\nBranch '{}' (gen={} subnet={} parent={} chaos=[{}])",
        r.branch.name,
        r.branch.generation,
        r.branch.subnet_cidr,
        r.branch.parent_branch.as_deref().unwrap_or("root"),
        r.branch.active_chaos.join(", ")
    );
    println!("{}", "-".repeat(102));
    println!(
        "{:<10} {:<14} {:<6} {:<6} {:<16} {:<18} {:<14} ANCESTRAL",
        "NODE", "IP", "GEN", "FLOWS", "EBPF RW(tx/rx)", "PKTS(tx/rx/drop)", "NETEM"
    );
    for n in &r.nodes {
        if n.killed {
            println!("{:<10} {:<14} KILLED", n.name, n.ip);
            continue;
        }
        if let Some(err) = &n.error {
            println!("{} {} unavailable: {err}", n.name, n.ip);
            continue;
        }
        if let Some(s) = &n.status {
            println!(
                "  {} capacity: prefixes {}/{} flows {}/{} listeners {}/{} errors translation={} parse={} gated={}",
                n.name,
                s.ancestral_prefixes.len(),
                s.prefix_capacity,
                s.tracked_flows,
                s.flow_capacity,
                s.tracked_listeners,
                s.listener_capacity,
                s.translation_errors,
                s.parse_errors,
                s.quiesced
            );
        }
        let (fgen, flows, netem, anc) = match &n.status {
            Some(s) => (
                s.fork_generation.to_string(),
                s.tracked_flows.to_string(),
                s.netem_spec.clone(),
                s.ancestral_prefixes.join(","),
            ),
            None => ("?".into(), "?".into(), "?".into(), "".into()),
        };
        if !n.status.as_ref().is_some_and(|s| s.ebpf_attached)
            || n.flow_stats.as_ref().is_none_or(|s| s.peers.is_empty())
        {
            println!("{} {} eBPF statistics unavailable", n.name, n.ip);
            continue;
        }
        let (mut tx, mut rx, mut tx_rw, mut rx_rw, mut drop) = (0u128, 0u128, 0u128, 0u128, 0u128);
        if let Some(fs) = &n.flow_stats {
            for p in &fs.peers {
                tx += u128::from(p.tx_pkts);
                rx += u128::from(p.rx_pkts);
                tx_rw += u128::from(p.tx_rewritten);
                rx_rw += u128::from(p.rx_rewritten);
                drop += u128::from(p.tx_dropped) + u128::from(p.rx_dropped);
            }
        }
        println!(
            "{:<10} {:<14} {:<6} {:<6} {:<16} {:<18} {:<14} {}",
            n.name,
            n.ip,
            fgen,
            flows,
            format!("{tx_rw}/{rx_rw}"),
            format!("{tx}/{rx}/{drop}"),
            netem,
            anc
        );
    }
}

fn print_diff_table(reports: &[BranchLiveReport]) {
    println!(
        "\nMultiverse Counterfactual Diff ({} branches)",
        reports.len()
    );
    println!("{}", "=".repeat(110));
    for r in reports {
        let stats = format_ebpf(Some(r));
        let chaos = if r.branch.active_chaos.is_empty() {
            "none".to_string()
        } else {
            r.branch.active_chaos.join("; ")
        };
        println!(
            "\n[{}] gen={} subnet={} {stats} chaos=[{}]",
            r.branch.name, r.branch.generation, r.branch.subnet_cidr, chaos
        );
        for n in &r.nodes {
            if n.killed {
                println!("  {:<10} {:<14} [KILLED]", n.name, n.ip);
                continue;
            }
            if let Some(out) = &n.probe_stdout {
                let exit = n.probe_exit.unwrap_or(-1);
                println!("  {:<10} {:<14} exit={:<2} | {}", n.name, n.ip, exit, out);
            } else if let Some(err) = &n.error {
                println!("  {:<10} {:<14} ERROR: {err}", n.name, n.ip);
            } else {
                let fgen = n
                    .status
                    .as_ref()
                    .map(|s| s.fork_generation.to_string())
                    .unwrap_or_else(|| "?".into());
                let lo = n
                    .status
                    .as_ref()
                    .map(|s| s.loopback_ips.join(","))
                    .unwrap_or_default();
                println!("  {:<10} {:<14} gen={} lo=[{}]", n.name, n.ip, fgen, lo);
            }
        }
    }
}

async fn print_worker_memory(engine: &MultiverseEngine) {
    match engine.cow_memory_summary().await {
        Err(e) => eprintln!("worker memory unavailable: {e:#}"),
        Ok(workers) => {
            println!("\nVirtax worker memory (allocation / in-use, worker-wide):");
            for w in workers {
                println!(
                    "  worker={} | allocated={} MiB | host_in_use={} MiB | put_away={} MiB | total={} MiB",
                    w.worker_name,
                    w.allocated_mib,
                    w.physical_in_use_mib,
                    w.put_away_mib,
                    w.total_mib
                );
            }
        }
    }
}

#[cfg(test)]
mod command_tests {
    use super::*;
    #[test]
    fn destroy_requires_one_unambiguous_scope() {
        for invalid in [
            &[][..],
            &["--all", "--branch", "x"],
            &["--branch", "x", "--keep-base-disks"],
        ] {
            assert!(
                Cli::try_parse_from(
                    ["multiverse", "destroy"]
                        .into_iter()
                        .chain(invalid.iter().copied())
                )
                .is_err(),
                "accepted invalid destroy flags: {invalid:?}"
            );
        }
        assert!(Cli::try_parse_from(["multiverse", "destroy", "--all"]).is_ok());
        assert!(Cli::try_parse_from(["multiverse", "destroy", "--branch", "x"]).is_ok());
    }
}
