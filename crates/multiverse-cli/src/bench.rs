//! Benchmarks are isolated, run-scoped KV integration tests. All observations
//! are mandatory except the explicitly labelled diagnostic ICMP samples.
mod diagnostics;
mod evidence;
mod report;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use multiverse_core::{ClusterBranch, MultiverseEngine, StateStore, TopologySpec, agent};
use tokio::time::{sleep, timeout};
use virtax::{MachineId, Member};

use evidence::{Deltas, Samples, Violation, collect, compare, coverage};
use report::{Action, Ping, Report, Step, Verdict, Worker};

const INSPECT_TIMEOUT: Duration = Duration::from_secs(10);
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_millis(200);

pub struct BenchOptions {
    pub manifest: PathBuf,
    pub cuts: usize,
    pub fanout: usize,
    pub depth: usize,
    pub json: bool,
    pub out: Option<PathBuf>,
}

pub async fn run(opts: BenchOptions) -> Result<()> {
    let mut report = Report::new(&opts);
    let path = opts.out.clone().unwrap_or_else(|| {
        PathBuf::from("benchmarks/results")
            .join(&report.run_id)
            .join("report.json")
    });
    eprintln!("[bench] report {}", path.display());
    if let Err(err) = execute(&opts, &mut report).await {
        report.failure_reasons.push(diagnostic(&err));
    }
    report.finish();
    report.write(&path)?;
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.markdown());
    }
    ensure!(
        report.verdict == Verdict::Pass,
        "benchmark {} did not pass: {}",
        report.run_id,
        report.failure_reasons.join(" | ")
    );
    Ok(())
}

async fn execute(opts: &BenchOptions, report: &mut Report) -> Result<()> {
    // TOML parse errors may quote the original line, including environment
    // values. Only retain the high-level parser or validation diagnostic.
    let mut spec = TopologySpec::from_file(&opts.manifest)
        .map_err(|e| anyhow::anyhow!("invalid or unreadable benchmark topology: {e}"))?;
    spec.name.clone_from(&report.run_id);
    let image = std::env::var("MV_KV_IMAGE")
        .context("set MV_KV_IMAGE to a compatible KV image with structured probes")?;
    ensure!(
        !image.is_empty()
            && image
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:/@-".contains(&b))
            && !image.contains("://")
            && image
                .split_once('@')
                .is_none_or(|(_, digest)| digest.starts_with("sha256:")),
        "invalid MV_KV_IMAGE reference"
    );
    for node in &mut spec.nodes {
        node.image.clone_from(&image);
    }
    report.plan(&spec)?;
    // Never share a state file, cluster name or disk cache with another run.
    let dir = std::env::temp_dir().join(format!("multiverse-{}", report.run_id));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&dir)
        .context("create exclusive benchmark directory")?;
    let state = dir.join("state.json");
    eprintln!("[bench] cluster {} state {}", spec.name, state.display());
    let connected = timeout(
        INSPECT_TIMEOUT,
        MultiverseEngine::connect(StateStore::new(&state)),
    )
    .await
    .context("Virtax connection timeout")
    .and_then(|r| r);
    let engine = match connected {
        Ok(engine) => engine,
        Err(e) => {
            std::fs::remove_dir(&dir).context("remove unused benchmark directory")?;
            return Err(e);
        }
    };
    let mut suite = Suite {
        engine,
        spec,
        live: BTreeMap::new(),
        last: Samples::new(),
        checkpoint: None,
    };
    let measurements = suite.measure(report).await;
    // This is the only exit after invoking the suite, including partial failures.
    let cleanup = async {
        suite.cleanup().await?;
        // The directory was created exclusively for this run, and all engine
        // operations have ended. Leave any unexpected files available for review.
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("state.json.")
                && name.ends_with(".lock")
                && entry.file_type()?.is_file()
            {
                std::fs::remove_file(entry.path())?;
            }
        }
        std::fs::remove_dir(&dir)?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    match cleanup {
        Ok(()) => report.cleanup = Verdict::Pass,
        Err(error) => {
            report.cleanup = Verdict::Incomplete;
            report.failure_reasons.push(format!(
                "cleanup incomplete for {}: {}",
                report.run_id,
                diagnostic(&error)
            ));
            eprintln!("[bench] inspect or recover using state {}", state.display());
        }
    }
    measurements
}

struct Suite {
    engine: MultiverseEngine,
    spec: TopologySpec,
    live: BTreeMap<String, ClusterBranch>,
    last: Samples,
    // The single child and parallel fan-out both use the same checkpoint.
    checkpoint: Option<(String, Samples)>,
}

fn elapsed(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

fn diagnostic(error: &anyhow::Error) -> String {
    let mut message = format!("{error:#}");
    for key in ["VIRTAX_API_KEY", "VIRTAX_API", "GHCR_TOKEN"] {
        if let Ok(secret) = std::env::var(key)
            && !secret.is_empty()
        {
            message = message.replace(&secret, "[redacted]");
        }
    }
    redact(&message)
}

fn redact(message: &str) -> String {
    // Do not retain service error bodies, URLs or authentication headers.
    let line = message.lines().next().unwrap_or("operation failed");
    let lower = line.to_ascii_lowercase();
    let offset = [
        "authorization:",
        "bearer ",
        "password=",
        "token=",
        "secret=",
        "https://",
        "http://",
    ]
    .iter()
    .filter_map(|s| lower.find(s))
    .min();
    match offset {
        Some(i) => format!("{}[redacted]", &line[..i]),
        None => line.to_string(),
    }
}

impl Suite {
    async fn measure(&mut self, report: &mut Report) -> Result<()> {
        let version = timeout(INSPECT_TIMEOUT, self.engine.client.version())
            .await
            .context("Virtax version timeout")??;
        report.set_virtax(version.build, version.differing)?;
        for step in &mut report.steps {
            eprintln!("[bench] {} {:?}", step.label, step.expected_branches);
            step.verdict = Verdict::Incomplete;
            match self.run_step(step).await {
                Ok(()) => step.verdict = Verdict::Pass,
                Err(err) => {
                    step.verdict = Verdict::on_error(&err);
                    step.reason = Some(diagnostic(&err));
                    return Err(err).with_context(|| {
                        format!("cluster {}, step {}", self.spec.name, step.label)
                    });
                }
            }
        }
        Ok(())
    }

    async fn cleanup(&self) -> Result<()> {
        if self.engine.store.path().try_exists()? {
            let stored = self.engine.store.load()?;
            ensure!(
                stored.name == self.spec.name,
                "refusing cleanup: state belongs to another cluster"
            );
            if !stored.pending.is_empty() {
                self.engine
                    .recover()
                    .await
                    .context("reconcile incomplete benchmark operations")?;
            }
            self.engine.destroy_all(false).await?;
            ensure!(
                !self.engine.store.path().try_exists()?,
                "state retained after destroy"
            );
        } else {
            ensure!(self.live.is_empty(), "missing state for running VMs");
        }
        Ok(())
    }

    async fn inspect(&self, names: &[String]) -> Result<Samples> {
        let reports = timeout(
            INSPECT_TIMEOUT,
            self.engine
                .inspect_branches(names.to_vec(), Some("/bin/mv-kv probe --json".to_string())),
        )
        .await
        .with_context(|| format!("probe timeout for branches {names:?}"))?;
        collect(reports, names, &self.live, &self.spec)
    }

    async fn run_step(&mut self, step: &mut Step) -> Result<()> {
        let mut started = Instant::now();
        match step.action {
            Action::Boot => {
                let branch = self.engine.up(self.spec.clone(), &step.source).await?;
                ensure!(
                    branch.name == step.source && branch.generation == 0,
                    "invalid boot result"
                );
                self.add_branch(step, branch)?;
            }
            Action::Snapshot => {
                // Capture a new baseline as close as possible to preparation.
                let pre = self
                    .inspect(&step.expected_branches)
                    .await
                    .context("pre-snapshot baseline")?;
                let history = self.prior(&step.expected_branches)?;
                if let Err(error) = compare(&history, &pre, &mut step.reconnect_deltas) {
                    step.baseline = history;
                    step.observed = pre;
                    return Err(error).context("pre-snapshot drift");
                }
                step.reconnect_deltas.clear();
                step.baseline = pre.clone();
                let name = step.snapshot.clone().context("missing snapshot name")?;
                step.timings_ms
                    .insert("baseline_inspection".into(), elapsed(started));
                started = Instant::now();
                let snapshot = self
                    .engine
                    .snapshot(&step.source, Some(name.clone()))
                    .await?;
                ensure!(
                    snapshot.name == name && snapshot.source_branch == step.source,
                    "snapshot identity mismatch"
                );
                coverage(
                    "Point",
                    self.spec.nodes.iter().map(|n| n.name.as_str()),
                    snapshot.points.keys().map(String::as_str),
                )?;
                step.timings_ms
                    .insert("cut".into(), snapshot.cut_duration_ms);
                for phase in [
                    "preflight",
                    "quiesce",
                    "verify",
                    "pause",
                    "paused",
                    "capture",
                    "ready",
                    "resume",
                    "release",
                    "health",
                    "barrier_window",
                ] {
                    ensure!(
                        snapshot.phase_ms.contains_key(phase),
                        "missing snapshot phase timing for {phase}"
                    );
                }
                step.epoch = Some(snapshot.epoch);
                for (phase, ms) in snapshot.phase_ms {
                    step.timings_ms.insert(format!("snapshot_{phase}"), ms);
                }
                self.checkpoint = Some((name, pre));
            }
            Action::Fork => {
                let (snapshot, pre) = self
                    .checkpoint
                    .as_ref()
                    .context("missing checkpoint baseline")?;
                ensure!(
                    step.snapshot.as_ref() == Some(snapshot),
                    "stale checkpoint baseline"
                );
                let source = pre.get(&step.source).context("wrong snapshot source")?;
                for name in &step.expected_branches {
                    step.baseline.insert(name.clone(), source.clone());
                }
                let output = self
                    .engine
                    .fork(
                        &step.source,
                        step.expected_branches.clone(),
                        step.snapshot.clone(),
                    )
                    .await?;
                ensure!(output.snapshot.name == *snapshot, "wrong fork checkpoint");
                coverage(
                    "fork target",
                    step.expected_branches.iter().map(String::as_str),
                    output.branches.iter().map(|b| b.name.as_str()),
                )?;
                for branch in output.branches {
                    ensure!(
                        branch.parent_snapshot == step.snapshot
                            && branch.parent_branch.as_ref() == Some(&step.source)
                            && branch.generation == output.snapshot.generation + 1,
                        "wrong fork lineage for {}",
                        branch.name
                    );
                    self.add_branch(step, branch)?;
                }
            }
            Action::Final => {
                coverage(
                    "live branch",
                    step.expected_branches.iter().map(String::as_str),
                    self.live.keys().map(String::as_str),
                )?;
                step.baseline = self.prior(&step.expected_branches)?;
            }
        }
        if matches!(step.action, Action::Final) {
            // Recheck continuity after diagnostics so failures in the last
            // interval cannot be hidden by a previously healthy sample.
            for branch in &step.expected_branches {
                step.optional_icmp.push(self.ping(branch).await);
            }
            step.timings_ms
                .insert("optional_icmp".into(), elapsed(started));
            started = Instant::now();
        }
        step.timings_ms.insert("engine".into(), elapsed(started));
        self.verify_progress(step, started).await?;
        self.read_workers(step).await?;
        self.last.extend(step.observed.clone());
        if step.label == "parallel" {
            // Release only the branches created by this step, after observation.
            for branch in &step.expected_branches {
                self.engine
                    .destroy_branch(branch)
                    .await
                    .with_context(|| format!("release {branch}"))?;
                self.live.remove(branch);
                self.last.remove(branch);
            }
        }
        Ok(())
    }

    fn prior(&self, names: &[String]) -> Result<Samples> {
        names
            .iter()
            .map(|name| {
                let previous = self
                    .last
                    .get(name)
                    .with_context(|| format!("no prior measurement for {name}"))?;
                Ok((name.clone(), previous.clone()))
            })
            .collect()
    }

    fn add_branch(&mut self, step: &mut Step, branch: ClusterBranch) -> Result<()> {
        ensure!(
            !self.live.contains_key(&branch.name),
            "duplicate branch {}",
            branch.name
        );
        ensure!(
            !self
                .live
                .values()
                .any(|old| old.network_id == branch.network_id
                    || old.subnet_cidr == branch.subnet_cidr),
            "reused subnet or network for {}",
            branch.name
        );
        coverage(
            "VM",
            self.spec.nodes.iter().map(|n| n.name.as_str()),
            branch.nodes.keys().map(String::as_str),
        )?;
        let mut machines = std::collections::BTreeSet::new();
        for machine in self
            .live
            .values()
            .chain([&branch])
            .flat_map(|b| b.nodes.values())
        {
            ensure!(
                !machine.machine_id.is_empty() && machines.insert(&machine.machine_id),
                "missing or reused VM for {}/{}",
                branch.name,
                machine.name
            );
        }
        step.timings_ms.insert(
            format!("{}_network_ready", branch.name),
            branch
                .network_ready_ms
                .context("missing network readiness timing")?,
        );
        step.timings_ms.insert(
            format!("{}_readiness_command", branch.name),
            branch
                .fork_duration_ms
                .context("missing application readiness timing")?,
        );
        self.live.insert(branch.name.clone(), branch);
        Ok(())
    }

    async fn verify_progress(&self, step: &mut Step, started: Instant) -> Result<()> {
        // The engine polls the topology readiness command. Every subsequent
        // benchmark inspection is mandatory, including the first one.
        step.first = self
            .inspect(&step.expected_branches)
            .await
            .context("first observation")?;
        step.timings_ms
            .insert("application_ready".into(), elapsed(started));
        if matches!(step.action, Action::Boot) {
            step.baseline = step.first.clone();
        }
        compare(&step.baseline, &step.first, &mut step.reconnect_deltas)
            .context("baseline comparison")?;
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            sleep(POLL_INTERVAL).await;
            step.reconnect_deltas.clear();
            let next = self
                .inspect(&step.expected_branches)
                .await
                .context("progress observation")?;
            step.observe(next)?;
            if Instant::now() >= deadline {
                bail!(Violation(format!(
                    "missing fresh peer traffic, replicated commit or convergence in {:?}",
                    step.expected_branches
                )));
            }
            if compare(&step.first, &step.observed, &mut Deltas::new())? {
                break;
            }
        }
        step.timings_ms
            .insert("application_progress".into(), elapsed(started));
        Ok(())
    }

    async fn read_workers(&self, step: &mut Step) -> Result<()> {
        let nodes = timeout(INSPECT_TIMEOUT, self.engine.client.nodes())
            .await
            .context("worker telemetry timeout")??;
        for member in nodes.members {
            let Member::Worker(worker) = member else {
                continue;
            };
            let name = worker.name.to_string();
            let sample = Worker {
                given_bytes: worker
                    .memory_given
                    .with_context(|| format!("missing memory_given for {name}"))?
                    .get(),
                in_use_bytes: worker
                    .memory_in_use
                    .with_context(|| format!("missing memory_in_use for {name}"))?
                    .get(),
                reclaimable_bytes: worker.memory_reclaimable.map(|b| b.get()),
                put_away_bytes: worker.memory_put_away.map(|b| b.get()),
            };
            ensure!(
                !name.is_empty() && step.workers.insert(name, sample).is_none(),
                "duplicate worker memory result"
            );
        }
        ensure!(!step.workers.is_empty(), "missing worker memory metrics");
        let configured = self.spec.nodes.iter().try_fold(0u64, |total, node| {
            total
                .checked_add(self.spec.node_memory_mib(node))
                .context("configured VM memory overflow")
        })?;
        step.configured_guest_mib = Some(
            configured
                .checked_mul(self.live.len() as u64)
                .context("configured VM memory overflow")?,
        );
        Ok(())
    }

    // Optional diagnostic only. Ping traverses the entire stack and cannot
    // isolate TC runtime. An unavailable utility never yields a made-up sample.
    async fn ping(&self, branch: &str) -> Ping {
        let source = &self.spec.nodes[1].name;
        let target = self.live["main"].nodes[&self.spec.nodes[0].name].ip.clone();
        let mut ping = Ping {
            branch: branch.into(),
            source: source.clone(),
            target: target.clone(),
            verdict: Verdict::Skipped,
            avg_rtt_ms: None,
            loss_percent: None,
            reason: None,
            guest_window: None,
            window_unavailable: None,
        };
        let result = async {
            let mid: MachineId = self.live[branch].nodes[source].machine_id.parse()?;
            let start = diagnostics::Counters::read(&self.engine.client, &mid).await;
            let cmd = ["ping", "-c", "10", "-i", "0.05", &target]
                .map(str::to_owned)
                .to_vec();
            let (code, stdout, _) = timeout(
                INSPECT_TIMEOUT,
                agent::exec_capture(&self.engine.client, &mid, cmd),
            )
            .await??;
            ensure!(code == 0, "ping exited with {code}");
            let end = diagnostics::Counters::read(&self.engine.client, &mid).await;
            match start.and_then(|before| before.window(end?)) {
                Ok(window) => ping.guest_window = Some(window),
                Err(error) => ping.window_unavailable = Some(diagnostic(&error)),
            }
            parse_ping(&stdout)
        }
        .await;
        match result {
            Ok((rtt, loss)) => {
                ping.verdict = Verdict::Pass;
                ping.avg_rtt_ms = Some(rtt);
                ping.loss_percent = Some(loss);
            }
            Err(error) => ping.reason = Some(diagnostic(&error)),
        }
        ping
    }
}

fn parse_ping(output: &str) -> Result<(f64, f64)> {
    let stats = output
        .lines()
        .find(|line| line.contains("min/avg/max"))
        .context("missing RTT summary")?;
    let (_, list) = stats.split_once('=').context("invalid RTT summary")?;
    let mean: f64 = list
        .split('/')
        .nth(1)
        .context("missing mean RTT")?
        .parse()?;
    let loss: f64 = output
        .lines()
        .find(|line| line.contains("packet loss"))
        .and_then(|line| {
            line.split_whitespace()
                .find_map(|token| token.strip_suffix('%'))
        })
        .context("missing loss summary")?
        .parse()?;
    ensure!(
        mean.is_finite() && mean >= 0.0 && (0.0..=100.0).contains(&loss),
        "invalid RTT or packet loss"
    );
    Ok((mean, loss))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_keeps_phase_without_auth_or_raw_service_output() {
        for text in [
            "capture: Authorization: Bearer private",
            "capture: Token=private",
            "capture: https://private",
            "capture: timeout\nprivate",
        ] {
            let message = redact(text);
            assert!(message.contains("capture") && !message.contains("private"));
        }
    }

    #[test]
    fn ping_requires_valid_summary_not_echo_timestamps() {
        let summary = "10 packets transmitted, 9 packets received, 10% packet loss\nround-trip min/avg/max = 0.412/0.584/0.910 ms";
        assert_eq!(parse_ping(summary).unwrap(), (0.584, 10.0));
        for invalid in [
            "64 bytes from 10.0.0.1: time=0.4 ms",
            &summary.replace("0.584", "NaN"),
            &summary.replace("10%", "101%"),
            &summary.replace("packet loss", "unexpected"),
        ] {
            assert!(parse_ping(invalid).is_err());
        }
    }
}
