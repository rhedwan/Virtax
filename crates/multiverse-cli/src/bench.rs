use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use multiverse_core::{MultiverseEngine, StateStore, TopologySpec, agent};
use serde::Serialize;
use virtax::MachineId;

pub struct BenchOptions {
    pub manifest: PathBuf,
    pub cuts: usize,
    pub fanout: usize,
    pub depth: usize,
    pub json: bool,
    pub out: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
pub struct BenchReport {
    pub cluster_name: String,
    pub nodes_per_cluster: usize,
    pub cold_boot_ms: u64,
    pub global_cuts_ms: Vec<u64>,
    pub global_cut_median_ms: u64,
    pub fanout_steps: Vec<FanoutStep>,
    pub recursive_depth: Vec<DepthStep>,
    pub ebpf_rtt_overhead: Vec<RttSample>,
    pub total_reconnects_observed: u64,
}

#[derive(Debug, Serialize)]
pub struct FanoutStep {
    pub label: String,
    pub branches_added: usize,
    pub total_branches: usize,
    pub total_vms: usize,
    pub fork_wall_ms: u64,
    pub allocated_mib: u64,
    pub host_in_use_mib: u64,
    pub put_away_mib: u64,
    pub cow_ratio: f64,
    pub zero_reconnects: bool,
}

#[derive(Debug, Serialize)]
pub struct DepthStep {
    pub generation: u32,
    pub branch: String,
    pub subnet: String,
    pub fork_ms: u64,
    pub loopback_pins: usize,
    pub reconnects: u64,
    pub ebpf_rewritten_pkts: u64,
}

#[derive(Debug, Serialize)]
pub struct RttSample {
    pub label: String,
    pub generation: u32,
    pub target_ip: String,
    pub translated: bool,
    pub avg_rtt_ms: f64,
}

pub async fn run(opts: BenchOptions) -> Result<()> {
    let spec = TopologySpec::from_file(&opts.manifest)?;
    let bench_state_path = PathBuf::from("/tmp/multiverse-bench-state.json");
    let store = StateStore::new(&bench_state_path);
    let engine = MultiverseEngine::connect(store).await?;

    // Ensure clean slate before starting
    let _ = engine.destroy_all(true).await;

    let res = run_inner(&engine, spec, &opts).await;

    // Always clean up benchmark VMs, points, and networks
    let _ = engine.destroy_all(true).await;

    let report = res?;
    if let Some(out_path) = &opts.out {
        std::fs::write(out_path, serde_json::to_string_pretty(&report)?)
            .with_context(|| format!("write benchmark JSON to {}", out_path.display()))?;
    }

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_markdown_report(&report);
    }
    Ok(())
}

async fn run_inner(
    engine: &MultiverseEngine,
    spec: TopologySpec,
    opts: &BenchOptions,
) -> Result<BenchReport> {
    let nodes_per_cluster = spec.nodes.len();
    eprintln!(
        "[bench] 1/5 Booting baseline {}-node cluster '{}'...",
        nodes_per_cluster, spec.name
    );
    let t_boot = Instant::now();
    let main_branch = engine.up(spec.clone(), "main").await?;
    let cold_boot_ms = t_boot.elapsed().as_millis() as u64;
    tokio::time::sleep(Duration::from_secs(3)).await;

    let mut total_reconnects = 0u64;
    let mut fanout_steps = Vec::new();
    let (alloc0, phys0, swap0, ratio0) = read_cow(engine).await;
    fanout_steps.push(FanoutStep {
        label: "baseline (1 cluster)".to_string(),
        branches_added: 1,
        total_branches: 1,
        total_vms: nodes_per_cluster,
        fork_wall_ms: cold_boot_ms,
        allocated_mib: alloc0,
        host_in_use_mib: phys0,
        put_away_mib: swap0,
        cow_ratio: ratio0,
        zero_reconnects: true,
    });

    // 2. Repeated coordinated global cuts
    eprintln!(
        "[bench] 2/5 Running {} coordinated global cuts on 'main'...",
        opts.cuts
    );
    let mut cuts_ms = Vec::new();
    let mut last_snap = String::new();
    for i in 1..=opts.cuts.max(1) {
        let sname = format!("bench-cut-{i}");
        let snap = engine.snapshot("main", Some(sname.clone())).await?;
        cuts_ms.push(snap.cut_duration_ms);
        last_snap = sname;
    }
    let mut sorted_cuts = cuts_ms.clone();
    sorted_cuts.sort_unstable();
    let global_cut_median_ms = sorted_cuts[sorted_cuts.len() / 2];

    // 3. Parallel fan-out scaling + CoW memory efficiency
    eprintln!(
        "[bench] 3/5 Running parallel fan-out scaling (1x, then {}x parallel cluster forks)...",
        opts.fanout
    );
    let f1 = engine
        .fork("main", vec!["fan-1".to_string()], Some(last_snap.clone()))
        .await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let rc1 = count_branch_reconnects(engine, &["fan-1"]).await;
    total_reconnects += rc1;
    let (alloc1, phys1, swap1, ratio1) = read_cow(engine).await;
    fanout_steps.push(FanoutStep {
        label: "1x live cluster fork".to_string(),
        branches_added: 1,
        total_branches: 2,
        total_vms: 2 * nodes_per_cluster,
        fork_wall_ms: f1.total_ms,
        allocated_mib: alloc1,
        host_in_use_mib: phys1,
        put_away_mib: swap1,
        cow_ratio: ratio1,
        zero_reconnects: rc1 == 0,
    });

    if opts.fanout > 0 {
        let names: Vec<String> = (1..=opts.fanout).map(|i| format!("par-{i}")).collect();
        let fn_rep = engine
            .fork("main", names.clone(), Some(last_snap.clone()))
            .await?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let name_refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
        let rcn = count_branch_reconnects(engine, &name_refs).await;
        total_reconnects += rcn;
        let (allocn, physn, swapn, ration) = read_cow(engine).await;
        let total_br = 2 + opts.fanout;
        fanout_steps.push(FanoutStep {
            label: format!("{}x parallel cluster fork", opts.fanout),
            branches_added: opts.fanout,
            total_branches: total_br,
            total_vms: total_br * nodes_per_cluster,
            fork_wall_ms: fn_rep.total_ms,
            allocated_mib: allocn,
            host_in_use_mib: physn,
            put_away_mib: swapn,
            cow_ratio: ration,
            zero_reconnects: rcn == 0,
        });

        // Clean parallel fan-out branches before recursive depth chain so we keep generous CPU headroom
        for n in names {
            let _ = engine.destroy_branch(&n).await;
        }
    }

    // 4. Recursive multi-generation fork chain (Gen-0 -> Gen-1 -> Gen-2 -> ... -> Gen-D)
    eprintln!(
        "[bench] 4/5 Running Gen-0 -> Gen-{} recursive live fork chain...",
        opts.depth
    );
    let mut recursive_depth = Vec::new();
    let mut prev_branch = "fan-1".to_string(); // Already Gen-1!
    {
        let (pins, rc, rw) = inspect_depth_metrics(engine, "fan-1").await;
        recursive_depth.push(DepthStep {
            generation: 1,
            branch: "fan-1".to_string(),
            subnet: f1.branches[0].subnet_cidr.clone(),
            fork_ms: f1.total_ms,
            loopback_pins: pins,
            reconnects: rc,
            ebpf_rewritten_pkts: rw,
        });
    }

    for g in 2..=opts.depth.max(2) {
        let next_name = format!("depth-g{g}");
        let rep = engine
            .fork(&prev_branch, vec![next_name.clone()], None)
            .await?;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (pins, rc, rw) = inspect_depth_metrics(engine, &next_name).await;
        total_reconnects += rc;
        recursive_depth.push(DepthStep {
            generation: g as u32,
            branch: next_name.clone(),
            subnet: rep.branches[0].subnet_cidr.clone(),
            fork_ms: rep.total_ms,
            loopback_pins: pins,
            reconnects: rc,
            ebpf_rewritten_pkts: rw,
        });
        prev_branch = next_name;
    }

    // 5. Kernel eBPF TC packet translation RTT overhead (Gen-0 native vs Gen-1 & deepest Gen rewritten)
    eprintln!("[bench] 5/5 Measuring in-guest eBPF TC translation RTT overhead...");
    let gen0_target = format!("{}.10", main_branch.subnet_prefix);
    let mut ebpf_rtt_overhead = Vec::new();
    if let Some(rtt0) = measure_ping_rtt(engine, "main", "node-2", &gen0_target).await {
        ebpf_rtt_overhead.push(RttSample {
            label: "Gen-0 native (no translation)".to_string(),
            generation: 0,
            target_ip: gen0_target.clone(),
            translated: false,
            avg_rtt_ms: rtt0,
        });
    }
    if let Some(rtt1) = measure_ping_rtt(engine, "fan-1", "node-2", &gen0_target).await {
        ebpf_rtt_overhead.push(RttSample {
            label: "Gen-1 eBPF TC ancestral rewrite".to_string(),
            generation: 1,
            target_ip: gen0_target.clone(),
            translated: true,
            avg_rtt_ms: rtt1,
        });
    }
    if prev_branch != "fan-1" {
        let deepest_gen = opts.depth.max(2) as u32;
        if let Some(rttd) = measure_ping_rtt(engine, &prev_branch, "node-2", &gen0_target).await {
            ebpf_rtt_overhead.push(RttSample {
                label: format!("Gen-{deepest_gen} eBPF TC ancestral rewrite"),
                generation: deepest_gen,
                target_ip: gen0_target,
                translated: true,
                avg_rtt_ms: rttd,
            });
        }
    }

    Ok(BenchReport {
        cluster_name: spec.name,
        nodes_per_cluster,
        cold_boot_ms,
        global_cuts_ms: cuts_ms,
        global_cut_median_ms,
        fanout_steps,
        recursive_depth,
        ebpf_rtt_overhead,
        total_reconnects_observed: total_reconnects,
    })
}

async fn read_cow(engine: &MultiverseEngine) -> (u64, u64, u64, f64) {
    if let Ok(workers) = engine.cow_memory_summary().await {
        if let Some(w) = workers.first() {
            return (
                w.allocated_mib,
                w.physical_in_use_mib,
                w.put_away_mib,
                w.sharing_ratio,
            );
        }
    }
    (0, 0, 0, 1.0)
}

async fn count_branch_reconnects(engine: &MultiverseEngine, branches: &[&str]) -> u64 {
    let names: Vec<String> = branches.iter().map(|s| s.to_string()).collect();
    let Ok(reports) = engine
        .inspect_branches(names, Some("/bin/mv-kv probe".to_string()))
        .await
    else {
        return 0;
    };
    let mut sum = 0u64;
    for r in reports {
        for n in r.nodes {
            if let Some(out) = n.probe_stdout {
                for tok in out.split_whitespace() {
                    if let Some(val) = tok.strip_prefix("reconnects=") {
                        if let Ok(v) = val.parse::<u64>() {
                            sum += v;
                        }
                    }
                }
            }
        }
    }
    sum
}

async fn inspect_depth_metrics(engine: &MultiverseEngine, branch: &str) -> (usize, u64, u64) {
    let Ok(reports) = engine
        .inspect_branches(vec![branch.to_string()], Some("/bin/mv-kv probe".to_string()))
        .await
    else {
        return (0, 0, 0);
    };
    let Some(r) = reports.first() else {
        return (0, 0, 0);
    };
    let mut pins = 0usize;
    let mut rc = 0u64;
    let mut rw = 0u64;
    for n in &r.nodes {
        if let Some(st) = &n.status {
            pins = pins.max(st.loopback_ips.len());
        }
        if let Some(fs) = &n.flow_stats {
            for p in &fs.peers {
                rw += p.tx_rewritten + p.rx_rewritten;
            }
        }
        if let Some(out) = &n.probe_stdout {
            for tok in out.split_whitespace() {
                if let Some(val) = tok.strip_prefix("reconnects=") {
                    if let Ok(v) = val.parse::<u64>() {
                        rc += v;
                    }
                }
            }
        }
    }
    (pins, rc, rw)
}

async fn measure_ping_rtt(
    engine: &MultiverseEngine,
    branch: &str,
    node: &str,
    target_ip: &str,
) -> Option<f64> {
    let state = engine.store.load().ok()?;
    let b = state.branch(branch).ok()?;
    let bn = b.nodes.get(node)?;
    let mid: MachineId = bn.machine_id.parse().ok()?;
    let cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        format!("ping -c 10 -i 0.05 {target_ip}"),
    ];
    let (_, out, _) = agent::exec_capture(&engine.client, &mid, cmd).await.ok()?;
    // BusyBox ping summary line: `round-trip min/avg/max = 0.412/0.584/0.910 ms`
    for line in out.lines() {
        if let Some(idx) = line.find("= ") {
            let stats = &line[idx + 2..];
            let nums = stats.split_whitespace().next()?;
            let parts: Vec<&str> = nums.split('/').collect();
            if parts.len() >= 2 {
                if let Ok(avg) = parts[1].parse::<f64>() {
                    return Some((avg * 1000.0).round() / 1000.0);
                }
            }
        }
    }
    None
}

fn print_markdown_report(r: &BenchReport) {
    println!("\n# Multiverse on Virtax — Reproducible Benchmark Report\n");
    println!(
        "- **Topology:** `{}` ({} VMs / cluster)",
        r.cluster_name, r.nodes_per_cluster
    );
    println!("- **Cold cluster boot:** `{} ms`", r.cold_boot_ms);
    println!(
        "- **Coordinated global cut ({}x):** median **`{} ms`** (samples: {:?} ms)",
        r.global_cuts_ms.len(),
        r.global_cut_median_ms,
        r.global_cuts_ms
    );
    println!(
        "- **Total TCP reconnects across all forks & generations:** **`{}`**\n",
        r.total_reconnects_observed
    );

    println!("## Parallel Fan-Out & `virtax_host.ko` CoW Memory Scaling\n");
    println!("| Step | Total Branches | Total VMs | Wall Time | Allocated RAM | Host RAM In Use | CoW Ratio | TCP Reconnects |");
    println!("| - | -: | -: | -: | -: | -: | -: | - |");
    for s in &r.fanout_steps {
        println!(
            "| {} | {} | {} | {} ms | {} MiB | {} MiB | **{:.2}x** | {} |",
            s.label,
            s.total_branches,
            s.total_vms,
            s.fork_wall_ms,
            s.allocated_mib,
            s.host_in_use_mib,
            s.cow_ratio,
            if s.zero_reconnects { "0 ✓" } else { "NON-ZERO" }
        );
    }

    println!("\n## Recursive Multi-Generation Fork Survival (Gen-0 -> Gen-N)\n");
    println!("| Generation | Branch | Subnet | Fork Wall Time | Loopback Ancestral Pins | eBPF Rewritten Pkts | TCP Reconnects |");
    println!("| -: | - | - | -: | -: | -: | -: |");
    for d in &r.recursive_depth {
        println!(
            "| Gen-{} | `{}` | `{}` | {} ms | {} | {} | **{}** |",
            d.generation,
            d.branch,
            d.subnet,
            d.fork_ms,
            d.loopback_pins,
            d.ebpf_rewritten_pkts,
            d.reconnects
        );
    }

    if !r.ebpf_rtt_overhead.is_empty() {
        println!("\n## In-Guest eBPF TC Translation Latency Overhead (10x ICMP Ping to Gen-0 IP)\n");
        println!("| Path | Generation | Target IP | eBPF Rewritten | Avg RTT |");
        println!("| - | -: | - | - | -: |");
        for sample in &r.ebpf_rtt_overhead {
            println!(
                "| {} | Gen-{} | `{}` | {} | **{:.3} ms** |",
                sample.label,
                sample.generation,
                sample.target_ip,
                if sample.translated { "yes" } else { "no" },
                sample.avg_rtt_ms
            );
        }
    }
}
