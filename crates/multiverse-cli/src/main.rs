mod bench;
mod bisect;
mod breakpoint;
mod shadow;
mod top;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use multiverse_core::{
    ClusterState, MultiverseEngine, StateStore, TopologySpec, VIRTAX_MAX_CAPTURE_DEPTH, agent,
    engine::BranchLiveReport,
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

    /// How checkpoints capture members: paused (the default), running (never
    /// paused, gates stay closed), or apart (one at a time: a negative control
    /// for the cut check). Defaults to $MULTIVERSE_CAPTURE, else paused.
    #[arg(long, global = true)]
    capture: Option<multiverse_core::CaptureMode>,

    /// Fork snapshots whose consistent-cut check failed
    #[arg(long, global = true)]
    allow_inconsistent_cut: bool,

    /// Milliseconds between members for --capture apart
    #[arg(long, global = true, default_value_t = 250)]
    apart_gap_ms: u64,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Capture a coordinated checkpoint when an observed condition first matches
    Breakpoint(breakpoint::Args),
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
    /// Mirror live or scripted HTTP traffic across primary & shadow branches, diffing responses/state
    Shadow {
        /// Primary branch whose response is returned to callers
        #[arg(long, default_value = "main")]
        primary: String,
        /// Existing shadow branch(es) to mirror traffic into (comma-separated or repeated)
        #[arg(long = "targets", value_delimiter = ',')]
        targets: Vec<String>,
        /// Automatically live-fork a new shadow branch from --primary before shadowing
        #[arg(long)]
        fork_shadow: Option<String>,
        /// Setup command(s) '<node>:<cmd>' to apply on the newly forked shadow branch before traffic
        #[arg(long = "setup-cmd")]
        setup_cmds: Vec<String>,
        /// Target node name inside every branch
        #[arg(long)]
        node: String,
        /// Target TCP port inside the node
        #[arg(long)]
        port: u16,
        /// Run a live async HTTP/1.1 mirroring proxy on this local address (e.g. 127.0.0.1:18080)
        #[arg(long)]
        listen: Option<String>,
        /// Stop live proxy cleanly after serving N requests (0 = run until Ctrl-C)
        #[arg(long, default_value_t = 0)]
        max_requests: usize,
        /// Replay a JSON array of HTTP requests instead of listening on a port
        #[arg(long)]
        requests: Option<PathBuf>,
        /// Comma-separated JSON field names to ignore during structural body diff
        #[arg(long, value_delimiter = ',')]
        ignore_json_fields: Vec<String>,
        /// Post-shadow state probe '<node>:<cmd>' run across primary and all shadow branches
        #[arg(long)]
        state_probe: Option<String>,
        /// Automatically capture a coordinated Virtax snapshot of the first diverging shadow branch
        #[arg(long)]
        auto_snapshot_on_diff: bool,
        /// Per-branch request timeout in milliseconds
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        /// Write machine-readable JSON shadow diff report to this file
        #[arg(long)]
        out: Option<PathBuf>,
        /// Exit non-zero if any shadow response or state probe diverged
        #[arg(long)]
        fail_on_diff: bool,
        /// '<node>:<cmd>' to run on the (first) shadow branch while the
        /// requests are mirrored, such as a schema migration
        #[arg(long)]
        during_cmd: Option<String>,
        /// Start --during-cmd after this many mirrored requests
        #[arg(long, default_value_t = 0)]
        during_after: usize,
    },
    /// Automated counterfactual debugging: binary-search timelines or delta-debug minimal faults
    Bisect {
        #[command(subcommand)]
        mode: BisectCommands,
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
    /// Coordinated multi-VM hibernation: gate traffic, flush disks, and park a branch to the pool (0 worker RAM/CPU)
    Hibernate {
        /// Branch to hibernate
        branch: String,
    },
    /// Coordinated multi-VM wake: restore a hibernated branch from the pool with live TCP connections preserved
    Wake {
        /// Branch to wake
        branch: String,
    },
    /// Auto-hibernate idle or aged branches to reclaim worker RAM/vCPU
    Park {
        /// Park branches with zero new eBPF peer packets for at least this many seconds
        #[arg(long)]
        idle_secs: Option<u64>,
        /// Park branches whose age since creation/last wake is at least this many seconds
        #[arg(long)]
        max_age_secs: Option<u64>,
        /// Comma-separated branch names to never auto-park
        #[arg(long, value_delimiter = ',', default_value = "main")]
        exclude: Vec<String>,
        /// Polling interval in seconds when running continuously
        #[arg(long, default_value_t = 10)]
        interval_secs: u64,
        /// Perform a single sweep and exit (ideal for cron or CI)
        #[arg(long)]
        once: bool,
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
        #[arg(
            long,
            conflicts_with_all = ["all", "snapshot"],
            required_unless_present_any = ["all", "snapshot"]
        )]
        branch: Option<String>,
        /// Remove only one snapshot and its Points
        #[arg(long, conflicts_with = "all")]
        snapshot: Option<String>,
        /// Destroy all branches, snapshots, and networks
        #[arg(long)]
        all: bool,
        /// Keep cached base OCI image disks on Virtax for faster re-runs
        #[arg(long, requires = "all", conflicts_with = "branch")]
        keep_base_disks: bool,
    },
}

#[derive(Subcommand)]
enum BisectCommands {
    /// Binary-search a snapshot timeline to find the exact first failing checkpoint
    Timeline {
        /// Branch whose snapshots to search if --snapshots is omitted
        #[arg(long, default_value = "main")]
        branch: String,
        /// Explicit ordered snapshot names from earliest (good) to latest (bad)
        #[arg(long, value_delimiter = ',')]
        snapshots: Vec<String>,
        /// Invariant check '<node>:<cmd>' (exit 0 = PASS, non-zero = FAIL)
        #[arg(long)]
        invariant: String,
        /// Wait time in ms after fork wake before running invariant
        #[arg(long, default_value_t = 300)]
        settle_ms: u64,
        /// Per-probe invariant timeout in ms
        #[arg(long, default_value_t = 8000)]
        timeout_ms: u64,
        /// Preserve a live forked branch at the first failing snapshot
        #[arg(long)]
        keep_failing: bool,
        /// Write JSON bisect report to path
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Delta-debug (ddmin) a candidate fault list to isolate the minimal culprit fault subset
    Faults {
        /// Healthy snapshot to fork fresh test branches from
        #[arg(long)]
        from_snapshot: String,
        /// JSON file containing candidate FaultSpec entries
        #[arg(long)]
        faults: PathBuf,
        /// Invariant check '<node>:<cmd>' (exit 0 = PASS, non-zero = FAIL)
        #[arg(long)]
        invariant: String,
        /// Wait time in ms after injecting faults before evaluating invariant
        #[arg(long, default_value_t = 1500)]
        settle_ms: u64,
        /// Per-probe invariant timeout in ms
        #[arg(long, default_value_t = 8000)]
        timeout_ms: u64,
        /// Preserve a live branch reproducing only the minimal culprit fault set
        #[arg(long)]
        keep_failing: bool,
        /// Write JSON delta-debugging report to path
        #[arg(long)]
        out: Option<PathBuf>,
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
        /// Restrict partition to a single TCP/UDP service port (e.g. 2380 or 5432)
        #[arg(long)]
        port: Option<u16>,
        /// Allow the first N matching packets through before dropping
        #[arg(long)]
        after_pkts: Option<u32>,
    },
    /// Isolate one node from ALL other peers in its branch (split-brain)
    Isolate { branch: String, node: String },
    /// Inject periodic kernel link flapping (alternating down/up windows) via eBPF TC
    Flap {
        branch: String,
        node_a: String,
        /// Optional peer node (omit to flap traffic to all peers)
        #[arg(long)]
        peer: Option<String>,
        /// Optional TCP/UDP service port to flap
        #[arg(long)]
        port: Option<u16>,
        /// Total flap cycle duration in milliseconds
        #[arg(long, default_value_t = 2000)]
        period_ms: u32,
        /// Blackhole duration inside each cycle in milliseconds
        #[arg(long, default_value_t = 1000)]
        down_ms: u32,
        /// Flap only outbound traffic from node_a (asymmetric flap)
        #[arg(long)]
        asymmetric: bool,
    },
    /// Inject surgical in-kernel TCP RST packets on matching flows via eBPF TC
    Reset {
        branch: String,
        node: String,
        /// Optional peer node (omit to reset flows to all peers)
        #[arg(long)]
        peer: Option<String>,
        /// Optional TCP service port to reset
        #[arg(long)]
        port: Option<u16>,
        /// Allow the first N matching packets through before sending TCP RST
        #[arg(long)]
        after_pkts: Option<u32>,
        /// Inject RST only on egress from node (default: both directions)
        #[arg(long)]
        asymmetric: bool,
    },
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
    let mut engine = MultiverseEngine::connect(store).await?;
    if let Some(mode) = cli.capture {
        engine.capture = mode;
    }
    engine.allow_inconsistent = cli.allow_inconsistent_cut;
    engine.apart_gap = Duration::from_millis(cli.apart_gap_ms);
    let engine = engine;

    match cli.command {
        Commands::Breakpoint(args) => breakpoint::run(&engine, args).await?,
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
                "Captured coordinated checkpoint '{}' from branch '{}' in {} ms ({} VMs | fs_sync={} ms | capture_depth={}/{VIRTAX_MAX_CAPTURE_DEPTH}):",
                snap.name,
                snap.source_branch,
                snap.cut_duration_ms,
                snap.points.len(),
                snap.fs_sync_max_ms,
                snap.capture_depth
            );
            for p in snap.points.values() {
                println!("  - {:<10} point={}", p.node_name, p.point_id);
            }
            if let Some(proof) = &snap.cut {
                println!(
                    "  cut ({} capture, gate window {} ms): {}",
                    snap.capture_mode,
                    snap.phase_ms.get("barrier_window").copied().unwrap_or(0),
                    proof.summary()
                );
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
                port,
                after_pkts,
            } => {
                engine
                    .chaos_partition(&branch, &node_a, &node_b, asymmetric, port, after_pkts)
                    .await?;
                println!(
                    "Injected {} partition in '{}': {} {} {}{}{}",
                    if asymmetric {
                        "asymmetric"
                    } else {
                        "symmetric"
                    },
                    branch,
                    node_a,
                    if asymmetric { "->" } else { "<->" },
                    node_b,
                    port.map(|p| format!(" port={p}")).unwrap_or_default(),
                    after_pkts
                        .map(|n| format!(" after_pkts={n}"))
                        .unwrap_or_default()
                );
            }
            ChaosCommands::Isolate { branch, node } => {
                engine.chaos_isolate(&branch, &node).await?;
                println!(
                    "Isolated '{node}' from all peers in branch '{branch}' (split-brain active)"
                );
            }
            ChaosCommands::Flap {
                branch,
                node_a,
                peer,
                port,
                period_ms,
                down_ms,
                asymmetric,
            } => {
                engine
                    .chaos_flap(
                        &branch,
                        &node_a,
                        peer.as_deref(),
                        port,
                        period_ms,
                        down_ms,
                        asymmetric,
                    )
                    .await?;
                println!(
                    "Injected {} eBPF flap in '{}': {} {} {} (down={}ms / period={}ms, port={})",
                    if asymmetric {
                        "asymmetric"
                    } else {
                        "symmetric"
                    },
                    branch,
                    node_a,
                    if asymmetric { "->" } else { "<->" },
                    peer.as_deref().unwrap_or("*"),
                    down_ms,
                    period_ms,
                    port.map(|p| p.to_string()).unwrap_or_else(|| "*".into())
                );
            }
            ChaosCommands::Reset {
                branch,
                node,
                peer,
                port,
                after_pkts,
                asymmetric,
            } => {
                engine
                    .chaos_reset(
                        &branch,
                        &node,
                        peer.as_deref(),
                        port,
                        after_pkts,
                        asymmetric,
                    )
                    .await?;
                println!(
                    "Armed in-kernel eBPF TCP RST on '{branch}/{node}' (peer={}, port={}, after_pkts={})",
                    peer.as_deref().unwrap_or("*"),
                    port.map(|p| p.to_string()).unwrap_or_else(|| "*".into()),
                    after_pkts.unwrap_or(0)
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
        Commands::Shadow {
            primary,
            targets,
            fork_shadow,
            setup_cmds,
            node,
            port,
            listen,
            max_requests,
            requests,
            ignore_json_fields,
            state_probe,
            auto_snapshot_on_diff,
            timeout_ms,
            out,
            fail_on_diff,
            during_cmd,
            during_after,
        } => {
            shadow::run(
                Arc::new(engine),
                shadow::ShadowOptions {
                    primary,
                    targets,
                    fork_shadow,
                    setup_cmds,
                    node,
                    port,
                    listen,
                    max_requests,
                    requests_file: requests,
                    ignore_json_fields,
                    state_probe,
                    auto_snapshot_on_diff,
                    timeout_ms,
                    out,
                    fail_on_diff,
                    during_cmd,
                    during_after,
                },
            )
            .await?;
        }
        Commands::Bisect { mode } => match mode {
            BisectCommands::Timeline {
                branch,
                snapshots,
                invariant,
                settle_ms,
                timeout_ms,
                keep_failing,
                out,
            } => {
                bisect::run_timeline(
                    &engine,
                    bisect::TimelineBisectOptions {
                        branch,
                        snapshots,
                        invariant,
                        settle_ms,
                        timeout_ms,
                        keep_failing,
                        out,
                    },
                )
                .await?;
            }
            BisectCommands::Faults {
                from_snapshot,
                faults,
                invariant,
                settle_ms,
                timeout_ms,
                keep_failing,
                out,
            } => {
                bisect::run_faults(
                    &engine,
                    bisect::FaultBisectOptions {
                        from_snapshot,
                        faults_file: faults,
                        invariant,
                        settle_ms,
                        timeout_ms,
                        keep_failing,
                        out,
                    },
                )
                .await?;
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
        Commands::Hibernate { branch } => {
            println!("Hibernating branch '{branch}' (quiesce + sync + pool suspend)...");
            let rep = engine.hibernate(&branch).await?;
            println!(
                "Hibernated '{branch}' ({} VMs) in {} ms (quiesce={} ms | fs_sync={} ms | suspend={} ms) -> 0 worker RAM/vCPU",
                rep.nodes, rep.total_ms, rep.quiesce_ms, rep.fs_sync_max_ms, rep.hibernate_ms
            );
            print_worker_memory(&engine).await;
        }
        Commands::Wake { branch } => {
            println!("Waking hibernated branch '{branch}' from Virtax pool...");
            let rep = engine.wake(&branch).await?;
            println!(
                "Woke '{branch}' ({} VMs) in {} ms (wake={} ms | unquiesce={} ms | health={} ms)",
                rep.nodes, rep.total_ms, rep.wake_ms, rep.unquiesce_ms, rep.health_ms
            );
            print_worker_memory(&engine).await;
        }
        Commands::Park {
            idle_secs,
            max_age_secs,
            exclude,
            interval_secs,
            once,
        } => {
            run_park(
                &engine,
                idle_secs,
                max_age_secs,
                &exclude,
                interval_secs,
                once,
            )
            .await?;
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
            let br = state.branch(&branch)?;
            ensure!(
                !br.hibernated,
                "branch '{branch}' is hibernated; run `multiverse wake {branch}` first"
            );
            let bn = br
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
            snapshot,
            all,
            keep_base_disks,
        } => {
            if let Some(name) = snapshot {
                engine.prune_snapshot(&name).await?;
                println!("Removed snapshot '{name}'.");
            } else if all {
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
            "[tick {tick}] checkpoint '{}' captured in {} ms (fs_sync={} ms | depth={}/{VIRTAX_MAX_CAPTURE_DEPTH})",
            snap.name, snap.cut_duration_ms, snap.fs_sync_max_ms, snap.capture_depth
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

async fn run_park(
    engine: &MultiverseEngine,
    idle_secs: Option<u64>,
    max_age_secs: Option<u64>,
    exclude: &[String],
    interval_secs: u64,
    once: bool,
) -> Result<()> {
    ensure!(
        idle_secs.is_some() || max_age_secs.is_some(),
        "specify at least one of --idle-secs or --max-age-secs"
    );
    ensure!(interval_secs > 0, "--interval-secs must be positive");
    let excluded: BTreeSet<&str> = exclude.iter().map(String::as_str).collect();
    let mut last_traffic: BTreeMap<String, (u128, Instant)> = BTreeMap::new();

    let idle_label = idle_secs.map_or_else(|| "off".to_string(), |s| format!("{s}s"));
    let age_label = max_age_secs.map_or_else(|| "off".to_string(), |s| format!("{s}s"));
    println!(
        "Multiverse Park active (idle={idle_label}, max_age={age_label}, exclude=[{}]{})",
        exclude.join(","),
        if once {
            ", mode=once"
        } else {
            ", Ctrl-C to stop"
        }
    );

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    loop {
        let state = engine.store.load()?;
        let reports = engine.inspect_branches(vec![], None).await?;
        let now_mono = Instant::now();
        let now_utc = chrono::Utc::now();

        let to_park = select_branches_to_park(
            &state,
            &reports,
            &excluded,
            idle_secs,
            max_age_secs,
            now_mono,
            now_utc,
            &mut last_traffic,
        );

        for (bname, reason) in to_park {
            println!("Auto-parking branch '{bname}' ({reason})...");
            match engine.hibernate(&bname).await {
                Ok(rep) => {
                    println!(
                        "  -> Hibernated '{bname}' in {} ms (fs_sync={} ms) -> freed {} VMs from worker",
                        rep.total_ms, rep.fs_sync_max_ms, rep.nodes
                    );
                    last_traffic.remove(&bname);
                }
                Err(e) => eprintln!("  -> Failed to park '{bname}': {e:#}"),
            }
        }

        if once {
            break;
        }
        tokio::select! {
            _ = &mut ctrl_c => {
                println!("Stopping multiverse park.");
                break;
            }
            _ = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn select_branches_to_park(
    state: &ClusterState,
    reports: &[BranchLiveReport],
    excluded: &BTreeSet<&str>,
    idle_secs: Option<u64>,
    max_age_secs: Option<u64>,
    now_mono: Instant,
    now_utc: chrono::DateTime<chrono::Utc>,
    last_traffic: &mut BTreeMap<String, (u128, Instant)>,
) -> Vec<(String, String)> {
    let report_map: BTreeMap<&str, &BranchLiveReport> = reports
        .iter()
        .map(|r| (r.branch.name.as_str(), r))
        .collect();
    let mut selected = Vec::new();
    for (name, branch) in &state.branches {
        if branch.hibernated
            || excluded.contains(name.as_str())
            || branch.nodes.values().any(|n| n.killed)
        {
            last_traffic.remove(name);
            continue;
        }
        if let Some(max_age) = max_age_secs {
            let ref_ts = branch.last_active_at.unwrap_or(branch.created_at);
            let age = now_utc.signed_duration_since(ref_ts).num_seconds().max(0) as u64;
            if age >= max_age {
                selected.push((name.clone(), format!("age {age}s >= {max_age}s")));
                continue;
            }
        }
        if let Some(idle_limit) = idle_secs
            && let Some(rep) = report_map.get(name.as_str())
            && let Some(total_pkts) = branch_total_packets(rep)
        {
            match last_traffic.get_mut(name) {
                Some((prev_pkts, since)) => {
                    if *prev_pkts != total_pkts {
                        *prev_pkts = total_pkts;
                        *since = now_mono;
                    } else if now_mono.duration_since(*since).as_secs() >= idle_limit {
                        selected
                            .push((name.clone(), format!("0 peer packets for >= {idle_limit}s")));
                    }
                }
                None => {
                    last_traffic.insert(name.clone(), (total_pkts, now_mono));
                    if idle_limit == 0 {
                        selected.push((name.clone(), "idle threshold 0s".into()));
                    }
                }
            }
        }
    }
    selected
}

fn branch_total_packets(rep: &BranchLiveReport) -> Option<u128> {
    let mut total = 0u128;
    for n in &rep.nodes {
        let fs = n.flow_stats.as_ref()?;
        for p in &fs.peers {
            total = total
                .checked_add(u128::from(p.tx_pkts))?
                .checked_add(u128::from(p.rx_pkts))?;
        }
    }
    Some(total)
}

fn render_tree(state: &ClusterState, reports: &[BranchLiveReport]) {
    let report_map: BTreeMap<&str, &BranchLiveReport> = reports
        .iter()
        .map(|r| (r.branch.name.as_str(), r))
        .collect();

    println!(
        "\nMultiverse Cluster '{}' ({} branches, {} snapshots, est_pool_layers={} MiB)",
        state.name,
        state.branches.len(),
        state.snapshots.len(),
        state.estimated_pool_layer_overhead_mib()
    );
    println!("{}", "=".repeat(96));

    for (branch, prefix) in top::branch_order(state) {
        let stats = if branch.hibernated {
            "HIBERNATED (0 worker RAM/vCPU)".to_string()
        } else {
            format_ebpf(report_map.get(branch.name.as_str()).copied())
        };
        let chaos = if branch.active_chaos.is_empty() {
            "none recorded".into()
        } else {
            branch.active_chaos.join(", ")
        };
        let depth = if branch.capture_depth > 0 {
            format!(
                " | captures={}/{VIRTAX_MAX_CAPTURE_DEPTH}",
                branch.capture_depth
            )
        } else {
            String::new()
        };
        let via = branch
            .parent_snapshot
            .as_ref()
            .map(|name| format!(" via {name}"))
            .unwrap_or_default();
        println!(
            "{prefix}{} [gen={} {} | {} VMs | {stats}{depth} | chaos: {chaos}]{via}",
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
        "\nBranch '{}' (gen={} subnet={} parent={} state={} captures={}/{VIRTAX_MAX_CAPTURE_DEPTH} chaos=[{}])",
        r.branch.name,
        r.branch.generation,
        r.branch.subnet_cidr,
        r.branch.parent_branch.as_deref().unwrap_or("root"),
        if r.branch.hibernated {
            "hibernated"
        } else {
            "running"
        },
        r.branch.capture_depth,
        r.branch.active_chaos.join(", ")
    );
    println!("{}", "-".repeat(102));
    println!(
        "{:<10} {:<14} {:<6} {:<6} {:<16} {:<18} {:<14} ANCESTRAL",
        "NODE", "IP", "GEN", "FLOWS", "EBPF RW(tx/rx)", "PKTS(tx/rx/drop)", "NETEM"
    );
    for n in &r.nodes {
        if n.hibernated {
            println!(
                "{:<10} {:<14} HIBERNATED (suspended to Virtax pool)",
                n.name, n.ip
            );
            continue;
        }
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
                "  {} capacity: prefixes {}/{} flows {}/{} listeners {}/{} errors translation={} parse={} gated={} nat saved={} restored={} ct_flows={}",
                n.name,
                s.ancestral_prefixes.len(),
                s.prefix_capacity,
                s.tracked_flows,
                s.flow_capacity,
                s.tracked_listeners,
                s.listener_capacity,
                s.translation_errors,
                s.parse_errors,
                s.quiesced,
                s.nat_saved,
                s.nat_restored,
                s.ct_flows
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
            if n.hibernated {
                println!("  {:<10} {:<14} [HIBERNATED]", n.name, n.ip);
                continue;
            }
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

    #[test]
    fn park_selector_respects_exclusions_hibernated_age_and_idle_packets() {
        let mut state = ClusterState::new(
            TopologySpec::from_file(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../examples/kv-cluster.toml")
                    .as_path(),
            )
            .unwrap(),
        );
        let old_ts = chrono::Utc::now() - chrono::Duration::seconds(120);
        let fresh_ts = chrono::Utc::now() - chrono::Duration::seconds(5);
        for (name, ts, hib) in [
            ("main", old_ts, false),
            ("aged-fork", old_ts, false),
            ("fresh-idle", fresh_ts, false),
            ("already-hib", old_ts, true),
        ] {
            state.branches.insert(
                name.into(),
                serde_json::from_value(serde_json::json!({
                    "name": name, "generation": 0, "network_id": name,
                    "subnet_cidr": "10.64.1.0/24", "subnet_prefix": "10.64.1",
                    "created_at": ts, "hibernated": hib,
                    "nodes": {"a": {"name": "a", "machine_id": "m", "host_octet": 10, "ip": "10.64.1.10", "known_as": []}}
                }))
                .unwrap(),
            );
        }
        let reports: Vec<BranchLiveReport> = state
            .branches
            .values()
            .map(|b| BranchLiveReport {
                branch: b.clone(),
                nodes: vec![multiverse_core::engine::NodeLiveReport {
                    name: "a".into(),
                    machine_id: "m".into(),
                    ip: "10.64.1.10".into(),
                    host_octet: 10,
                    killed: false,
                    hibernated: b.hibernated,
                    status: None,
                    flow_stats: Some(Default::default()),
                    probe_exit: None,
                    probe_stdout: None,
                    error: None,
                }],
            })
            .collect();
        let excluded = BTreeSet::from(["main"]);
        let mut tracker = BTreeMap::new();
        let t0 = Instant::now();
        let first = select_branches_to_park(
            &state,
            &reports,
            &excluded,
            Some(30),
            Some(60),
            t0,
            chrono::Utc::now(),
            &mut tracker,
        );
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].0, "aged-fork");

        let second = select_branches_to_park(
            &state,
            &reports,
            &excluded,
            Some(30),
            Some(60),
            t0 + Duration::from_secs(35),
            chrono::Utc::now(),
            &mut tracker,
        );
        let names: BTreeSet<_> = second.into_iter().map(|(n, _)| n).collect();
        assert!(names.contains("aged-fork") && names.contains("fresh-idle"));
        assert!(!names.contains("main") && !names.contains("already-hib"));
    }
}
