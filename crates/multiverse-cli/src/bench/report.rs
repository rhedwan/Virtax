use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use chrono::Utc;
use multiverse_core::TopologySpec;
use serde::Serialize;

use super::BenchOptions;
use super::evidence::{Deltas, Samples, Violation, compare, coverage};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub(super) enum Verdict {
    Pass,
    Fail,
    Incomplete,
    Skipped,
}

impl Verdict {
    pub fn on_error(error: &anyhow::Error) -> Self {
        if error.is::<Violation>() {
            Self::Fail
        } else {
            Self::Incomplete
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Incomplete => "INCOMPLETE",
            Self::Skipped => "SKIPPED",
        }
    }
}

#[derive(Serialize)]
pub(super) struct Parameters {
    pub cuts: usize,
    pub depth: usize,
    pub fanout: usize,
}

#[derive(Serialize)]
struct Host {
    git_commit: Option<String>,
    git_tracked_changes: Option<bool>,
    kernel: Option<String>,
    cpu: Option<String>,
    logical_cpus: Option<usize>,
    memory_kib: Option<u64>,
    virtax_sdk: Option<&'static str>,
    virtax_build: Option<String>,
    virtax_differing: Vec<String>,
}

fn command(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

impl Host {
    fn detect() -> Self {
        let cpu = fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|raw| {
                raw.lines().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    (key.trim() == "model name").then(|| value.trim().to_owned())
                })
            })
            .or_else(|| command("uname", &["-m"]));
        let memory_kib = fs::read_to_string("/proc/meminfo").ok().and_then(|raw| {
            raw.lines().find_map(|line| {
                line.strip_prefix("MemTotal:")?
                    .split_whitespace()
                    .next()?
                    .parse()
                    .ok()
            })
        });
        let virtax_sdk = include_str!("../../../../Cargo.lock")
            .split_once("name = \"virtax\"\nversion = \"")
            .and_then(|(_, rest)| rest.split_once('"').map(|(version, _)| version));
        Self {
            git_commit: command(
                "git",
                &["-C", env!("CARGO_MANIFEST_DIR"), "rev-parse", "HEAD"],
            ),
            git_tracked_changes: command(
                "git",
                &[
                    "-C",
                    env!("CARGO_MANIFEST_DIR"),
                    "status",
                    "--porcelain",
                    "--untracked-files=no",
                ],
            )
            .map(|s| !s.is_empty()),
            kernel: command("uname", &["-srmo"]),
            logical_cpus: std::thread::available_parallelism().ok().map(usize::from),
            cpu,
            memory_kib,
            virtax_sdk,
            virtax_build: None,
            virtax_differing: Vec::new(),
        }
    }
}

#[derive(Serialize)]
struct NodeSpec {
    name: String,
    host_octet: u8,
    cpus: u32,
    configured_mib: u64,
    image: String,
    auto_tx_ms: u64,
    lease_ms: u64,
}

pub(super) fn lease_ms(node: &multiverse_core::NodeSpec) -> Result<u64> {
    let value = node
        .env
        .get("MV_LEASE_MS")
        .map_or("2200", String::as_str)
        .parse::<u64>()
        .with_context(|| format!("{}: invalid MV_LEASE_MS", node.name))?;
    ensure!(
        (1000..=30000).contains(&value),
        "{}: MV_LEASE_MS must be 1000..=30000",
        node.name
    );
    Ok(value)
}

#[derive(Serialize)]
pub(super) struct Worker {
    pub given_bytes: u64,
    pub in_use_bytes: u64,
    pub reclaimable_bytes: Option<u64>,
    pub put_away_bytes: Option<u64>,
}

#[derive(Serialize)]
pub(super) struct Ping {
    pub branch: String,
    pub source: String,
    pub target: String,
    pub verdict: Verdict,
    pub avg_rtt_ms: Option<f64>,
    pub loss_percent: Option<f64>,
    pub reason: Option<String>,
    pub guest_window: Option<super::diagnostics::Window>,
    pub window_unavailable: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Action {
    Boot,
    Snapshot,
    Fork,
    Final,
}

#[derive(Serialize)]
pub(super) struct Step {
    pub label: String,
    pub action: Action,
    pub source: String,
    pub snapshot: Option<String>,
    pub epoch: Option<String>,
    pub expected_branches: Vec<String>,
    pub verdict: Verdict,
    pub reason: Option<String>,
    pub timings_ms: BTreeMap<String, u64>,
    pub baseline: Samples,
    pub first: Samples,
    pub observed: Samples,
    pub reconnect_deltas: Deltas,
    pub workers: BTreeMap<String, Worker>,
    pub configured_guest_mib: Option<u64>,
    pub optional_icmp: Vec<Ping>,
}

impl Step {
    pub(super) fn new(
        label: &str,
        action: Action,
        source: &str,
        snapshot: Option<&str>,
        expected: Vec<String>,
    ) -> Self {
        Self {
            label: label.to_owned(),
            action,
            source: source.to_owned(),
            snapshot: snapshot.map(str::to_owned),
            epoch: None,
            expected_branches: expected,
            verdict: Verdict::Skipped,
            reason: None,
            timings_ms: BTreeMap::new(),
            baseline: Samples::new(),
            first: Samples::new(),
            observed: Samples::new(),
            reconnect_deltas: Deltas::new(),
            workers: BTreeMap::new(),
            configured_guest_mib: None,
            optional_icmp: Vec::new(),
        }
    }

    pub fn observe(&mut self, next: Samples) -> Result<()> {
        // A failing observation is evidence. Save it before validation and
        // never retain a delta from a previous polling interval.
        let previous = std::mem::replace(&mut self.observed, next);
        self.reconnect_deltas.clear();
        compare(&self.baseline, &self.observed, &mut self.reconnect_deltas)
            .context("checkpoint continuity")?;
        if !previous.is_empty() {
            compare(&previous, &self.observed, &mut Deltas::new())
                .context("counter regression between samples")?;
        }
        Ok(())
    }

    // Recheck coverage from the actual samples before rendering a success.
    // A partially assembled result must remain incomplete even if a caller
    // accidentally set the transition flag too early.
    fn verify(&self, topology: &[NodeSpec]) -> Result<()> {
        ensure!(
            !self.workers.is_empty() && self.configured_guest_mib.is_some(),
            "missing memory evidence"
        );
        for timing in ["engine", "application_ready", "application_progress"] {
            ensure!(
                self.timings_ms.contains_key(timing),
                "missing {timing} timing"
            );
        }
        if matches!(self.action, Action::Snapshot) {
            ensure!(
                self.epoch.as_ref().is_some_and(|id| !id.is_empty()),
                "missing checkpoint epoch"
            );
        }
        coverage(
            "branch",
            self.expected_branches.iter().map(String::as_str),
            self.observed.keys().map(String::as_str),
        )?;
        for nodes in self.observed.values() {
            coverage(
                "node",
                topology.iter().map(|n| n.name.as_str()),
                nodes.keys().map(String::as_str),
            )?;
        }
        let mut deltas = Deltas::new();
        compare(&self.baseline, &self.first, &mut Deltas::new())?;
        compare(&self.baseline, &self.observed, &mut deltas)?;
        ensure!(
            deltas == self.reconnect_deltas,
            "missing or inconsistent reconnect deltas"
        );
        ensure!(
            compare(&self.first, &self.observed, &mut Deltas::new())?,
            "unconfirmed workload progress"
        );
        Ok(())
    }
}

#[derive(Serialize)]
pub(super) struct Report {
    schema_version: u32,
    pub run_id: String,
    timestamp: String,
    environment: Host,
    pub parameters: Parameters,
    topology: Vec<NodeSpec>,
    pub steps: Vec<Step>,
    pub cleanup: Verdict,
    pub failure_reasons: Vec<String>,
    pub verdict: Verdict,
}

impl Report {
    pub fn new(opts: &BenchOptions) -> Self {
        let now = Utc::now();
        Self {
            schema_version: 2,
            run_id: format!("b{:x}-{:x}", now.timestamp_micros(), std::process::id()),
            timestamp: now.to_rfc3339(),
            environment: Host::detect(),
            parameters: Parameters {
                cuts: opts.cuts,
                depth: opts.depth,
                fanout: opts.fanout,
            },
            topology: vec![],
            steps: vec![],
            cleanup: Verdict::Skipped,
            failure_reasons: vec![],
            verdict: Verdict::Incomplete,
        }
    }

    pub fn plan(&mut self, spec: &TopologySpec) -> Result<()> {
        let Parameters {
            cuts,
            depth,
            fanout,
        } = self.parameters;
        ensure!((1..=16000).contains(&cuts), "cuts must be in 1..=16000");
        ensure!(
            (1..=16000).contains(&depth) && fanout < 16000 && depth + fanout < 15998,
            "invalid depth or fanout for subnet pool"
        );
        ensure!(
            spec.nodes.len() >= 2,
            "KV benchmark requires at least two nodes"
        );
        for n in &spec.nodes {
            ensure!(
                n.command == ["/bin/mv-kv", "server"]
                    && n.readiness_command == ["/bin/mv-kv", "probe", "--json"],
                "{}: only mv-kv is supported by bench",
                n.name
            );
            let auto_tx_ms = n
                .env
                .get("MV_AUTO_TX_MS")
                .map_or("500", String::as_str)
                .parse::<u64>()
                .context("invalid MV_AUTO_TX_MS")?;
            ensure!(
                auto_tx_ms > 0,
                "{}: bench requires continuous transactions",
                n.name
            );
            self.topology.push(NodeSpec {
                name: n.name.clone(),
                host_octet: n.host_octet,
                cpus: spec.node_cpus(n),
                configured_mib: spec.node_memory_mib(n),
                image: n.image.clone(),
                auto_tx_ms,
                lease_ms: lease_ms(n)?,
            });
        }
        let main = || vec!["main".to_owned()];
        self.steps
            .push(Step::new("boot", Action::Boot, "main", None, main()));
        for i in 1..=cuts {
            let id = format!("cut-{i}");
            self.steps
                .push(Step::new(&id, Action::Snapshot, "main", Some(&id), main()));
        }
        let snapshot = format!("cut-{cuts}");
        let mut live = vec!["main".to_owned(), "fan-1".to_owned()];
        self.steps.push(Step::new(
            "fan-1",
            Action::Fork,
            "main",
            Some(&snapshot),
            vec!["fan-1".to_owned()],
        ));
        if fanout > 0 {
            let targets = (1..=fanout).map(|i| format!("par-{i}")).collect();
            self.steps.push(Step::new(
                "parallel",
                Action::Fork,
                "main",
                Some(&snapshot),
                targets,
            ));
        }
        let mut parent = "fan-1".to_owned();
        for generation in 2..=depth {
            let child = format!("depth-g{generation}");
            let cut = format!("cut-{child}");
            self.steps.push(Step::new(
                &cut,
                Action::Snapshot,
                &parent,
                Some(&cut),
                vec![parent.clone()],
            ));
            self.steps.push(Step::new(
                &child,
                Action::Fork,
                &parent,
                Some(&cut),
                vec![child.clone()],
            ));
            live.push(child.clone());
            parent = child;
        }
        self.steps
            .push(Step::new("final", Action::Final, "main", None, live));
        Ok(())
    }

    pub fn set_virtax(&mut self, build: String, differing: Vec<String>) -> Result<()> {
        ensure!(!build.is_empty(), "Virtax returned no build version");
        self.environment.virtax_build = Some(build);
        self.environment.virtax_differing = differing;
        Ok(())
    }

    pub fn finish(&mut self) {
        for step in &mut self.steps {
            if step.verdict == Verdict::Pass
                && let Err(error) = step.verify(&self.topology)
            {
                let reason = format!("{} evidence: {}", step.label, super::diagnostic(&error));
                step.verdict = Verdict::on_error(&error);
                step.reason = Some(reason.clone());
                self.failure_reasons.push(reason);
            }
        }
        let p = &self.parameters;
        if self.failure_reasons.is_empty()
            && (self
                .steps
                .last()
                .is_none_or(|s| !matches!(s.action, Action::Final))
                || self.steps.len() != 1 + p.cuts + 2 * p.depth + usize::from(p.fanout > 0))
        {
            self.failure_reasons
                .push("incomplete benchmark plan".into());
        }
        self.verdict = if self.steps.iter().any(|s| s.verdict == Verdict::Fail) {
            Verdict::Fail
        } else if self.steps.is_empty()
            || !self.failure_reasons.is_empty()
            || self.cleanup != Verdict::Pass
            || self.steps.iter().any(|s| s.verdict != Verdict::Pass)
        {
            Verdict::Incomplete
        } else {
            Verdict::Pass
        };
    }

    pub fn markdown(&self) -> String {
        let mut out = format!(
            "# Multiverse KV benchmark\n\n**{}**\n\nRun `{}` at {}\n\n",
            self.verdict.label(),
            self.run_id,
            self.timestamp
        );
        out.push_str("| Step | Result | Verified branches | Engine ms | Ready ms | Progress ms | Added reconnects |\n| --- | --- | --- | --- | --- | --- | --- |\n");
        for s in &self.steps {
            let ms = |key: &str| {
                s.timings_ms
                    .get(key)
                    .map(u64::to_string)
                    .unwrap_or_else(|| "n/a".into())
            };
            let delta = if s.verdict == Verdict::Pass {
                s.reconnect_deltas
                    .values()
                    .flat_map(|m| m.values())
                    .sum::<i128>()
                    .to_string()
            } else {
                "unverified".into()
            };
            let coverage = if s.verdict == Verdict::Pass {
                s.observed.len().to_string()
            } else {
                "unverified".into()
            };
            writeln!(
                out,
                "| {} | {} | {coverage}/{} | {} | {} | {} | {delta} |",
                s.label,
                s.verdict.label(),
                s.expected_branches.len(),
                ms("engine"),
                ms("application_ready"),
                ms("application_progress")
            )
            .expect("format into string");
        }
        writeln!(out, "\nCleanup **{}**", self.cleanup.label()).expect("format into string");
        for reason in &self.failure_reasons {
            writeln!(out, "\n- {}", reason.replace('\n', " ")).expect("format into string");
        }
        out.push_str("\nTimes are cumulative from each step's start. Cold boot includes image preparation and any binary staging. Ready means successful probes. Progress requires fresh application round trips on all peer sockets, replicated commits, converged state and bidirectional peer traffic. Reconnect deltas use inherited counters.\n\nWorker memory readings cover the entire worker. They do not measure per-branch physical memory or copy-on-write savings. Optional ICMP samples measure end-to-end latency.\n");
        for s in &self.steps {
            for ping in &s.optional_icmp {
                writeln!(
                    out,
                    "\n- ICMP `{}` to `{}` **{}** {}",
                    ping.branch,
                    ping.target,
                    ping.verdict.label(),
                    match (ping.avg_rtt_ms, ping.loss_percent) {
                        (Some(ms), Some(loss)) => format!("mean {ms} ms, loss {loss}%"),
                        _ => ping
                            .reason
                            .clone()
                            .unwrap_or_else(|| "no measurement".into()),
                    }
                )
                .expect("format into string");
            }
        }
        out
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let bundle = path.file_name().is_some_and(|name| name == "report.json");
        let md = if bundle {
            path.with_file_name("summary.md")
        } else {
            path.with_extension("md")
        };
        ensure!(md != path, "--out must name a JSON file, not Markdown");
        let parent = path.parent().context("missing output directory")?;
        fs::create_dir_all(parent)?;
        // Stage complete files privately. Publish the JSON last, as the
        // bundle's commit marker. hard_link fails if a destination exists.
        let mut files = Vec::new();
        if bundle {
            files.push((
                parent.join("environment.json"),
                serde_json::to_vec_pretty(&self.environment)?,
            ));
        }
        files.push((md, self.markdown().into_bytes()));
        files.push((path.to_owned(), serde_json::to_vec_pretty(self)?));
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let temp = parent.join(format!(".{}.tmp", self.run_id));
        fs::DirBuilder::new().mode(0o700).create(&temp)?;
        let mut published = Vec::new();
        let result = (|| -> Result<()> {
            for (index, (dest, bytes)) in files.iter().enumerate() {
                ensure!(
                    !dest.try_exists()?,
                    "output exists: {} (use a fresh path)",
                    dest.display()
                );
                let mut file = fs::File::create_new(temp.join(index.to_string()))?;
                file.write_all(bytes)?;
                file.sync_all()?;
            }
            for (index, (dest, _)) in files.iter().enumerate() {
                let src = temp.join(index.to_string());
                fs::hard_link(&src, dest).with_context(|| format!("publish {}", dest.display()))?;
                published.push((src, dest));
            }
            Ok(())
        })();
        if result.is_err() {
            for (src, dest) in published {
                let ours = src.metadata()?;
                if let Ok(actual) = dest.symlink_metadata()
                    && (ours.dev(), ours.ino()) == (actual.dev(), actual.ino())
                {
                    fs::remove_file(dest)?;
                }
            }
        }
        fs::remove_dir_all(temp)?;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(depth: usize, fanout: usize) -> Result<Report> {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/kv-cluster.toml");
        let spec = TopologySpec::from_file(&manifest)?;
        let mut report = Report::new(&BenchOptions {
            manifest,
            cuts: 1,
            depth,
            fanout,
            json: false,
            out: None,
        });
        report.plan(&spec)?;
        Ok(report)
    }

    #[test]
    fn lease_is_bounded_and_reported_per_node() {
        let p = plan(1, 0).unwrap();
        assert!(p.topology.iter().all(|n| n.lease_ms == 2200));
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/kv-cluster.toml");
        let mut node = TopologySpec::from_file(&manifest).unwrap().nodes.remove(0);
        node.env.remove("MV_LEASE_MS");
        assert_eq!(lease_ms(&node).unwrap(), 2200);
        for valid in [1000, 5000, 30000] {
            node.env.insert("MV_LEASE_MS".into(), valid.to_string());
            assert_eq!(lease_ms(&node).unwrap(), valid);
        }
        for invalid in ["999", "30001", "", "false"] {
            node.env.insert("MV_LEASE_MS".into(), invalid.into());
            assert!(lease_ms(&node).is_err());
        }
    }

    #[test]
    fn exact_scope_and_depth() {
        assert!(plan(0, 0).is_err());
        let first = plan(1, 0).unwrap();
        assert_eq!(
            first
                .steps
                .iter()
                .map(|s| s.label.as_str())
                .collect::<Vec<_>>(),
            vec!["boot", "cut-1", "fan-1", "final"]
        );
        let recursive = plan(5, 3).unwrap();
        let fan = recursive
            .steps
            .iter()
            .find(|s| s.label == "parallel")
            .unwrap();
        assert_eq!(fan.expected_branches, ["par-1", "par-2", "par-3"]);
        assert_eq!(recursive.steps.last().unwrap().expected_branches.len(), 6);
    }

    #[test]
    fn incomplete_and_failed_runs_cannot_be_presented_as_successes() {
        let mut r = plan(1, 0).unwrap();
        r.cleanup = Verdict::Pass;
        r.steps[0].verdict = Verdict::Pass;
        r.finish();
        assert_eq!(r.verdict, Verdict::Incomplete);
        for (step, expected) in [
            (Verdict::Skipped, "INCOMPLETE"),
            (Verdict::Incomplete, "INCOMPLETE"),
            (Verdict::Fail, "FAIL"),
        ] {
            r.steps[1].verdict = step;
            r.finish();
            assert_eq!(serde_json::to_value(&r).unwrap()["verdict"], expected);
            assert!(r.markdown().contains(&format!("\n\n**{expected}**")));
        }
    }

    #[test]
    fn cleanup_errors_invalidate_the_run() {
        let mut r = plan(1, 0).unwrap();
        for step in &mut r.steps {
            step.verdict = Verdict::Pass;
        }
        r.cleanup = Verdict::Incomplete;
        r.failure_reasons.push("cleanup failed".into());
        r.finish();
        assert_eq!(r.verdict, Verdict::Incomplete);
        assert!(r.markdown().contains("cleanup failed"));
    }

    #[test]
    fn passing_flags_without_samples_cannot_publish_a_verified_report() {
        let mut r = plan(1, 0).unwrap();
        for step in &mut r.steps {
            step.verdict = Verdict::Pass;
        }
        r.cleanup = Verdict::Pass;
        r.finish();
        let dir = std::env::temp_dir().join(&r.run_id);
        fs::create_dir(&dir).unwrap();
        let path = dir.join("report.json");
        r.write(&path).unwrap();
        assert!(r.write(&path).is_err());
        let report: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let text = fs::read_to_string(dir.join("summary.md")).unwrap();
        let environment: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("environment.json")).unwrap()).unwrap();
        assert_eq!(report["verdict"], "INCOMPLETE");
        assert_eq!(environment, report["environment"]);
        assert!(text.contains("**INCOMPLETE**") && text.contains("unverified"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
