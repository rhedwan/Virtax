//! Observe one guest, then checkpoint the whole branch when a condition matches.
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, create_dir_all};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::Utc;
use clap::Parser;
use multiverse_core::{MultiverseEngine, agent};
use serde::de::{self, Deserialize, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};
use virtax::MachineId;

#[derive(Parser)]
#[command(group(clap::ArgGroup::new("condition").required(true)
    .args(["equals", "gt", "changed", "exit_zero", "http_status"])))]
pub struct Args {
    branch: String,
    /// New snapshot name. Existing snapshots are never replaced.
    #[arg(long)]
    name: String,
    /// Guest to observe.
    #[arg(long)]
    node: String,
    /// Dotted JSON path. Array indices are zero-based, e.g. 0.Status.raftTerm.
    #[arg(long)]
    field: Option<String>,
    /// Match a JSON scalar or plain text. Quote numeric strings as JSON.
    #[arg(long, requires = "field")]
    equals: Option<String>,
    /// Match an unsigned integer strictly above this threshold.
    #[arg(long, requires = "field")]
    gt: Option<u64>,
    /// Wait for a change from the first observed scalar.
    #[arg(long, requires = "field")]
    changed: bool,
    /// Match guest exit 0. Exit 1 keeps polling. Other exits fail.
    #[arg(long, conflicts_with = "field")]
    exit_zero: bool,
    /// Match a GET status through the private machine tunnel.
    #[arg(long, conflicts_with_all = ["field", "command"], requires = "port",
        value_parser = clap::value_parser!(u16).range(100..=599))]
    http_status: Option<u16>,
    #[arg(long, requires = "http_status", value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    #[arg(long, requires = "http_status")]
    path: Option<String>,
    /// Polling deadline. A started checkpoint always runs to completion.
    #[arg(long, default_value_t = 30000, value_parser = clap::value_parser!(u64).range(1..=86400000))]
    timeout_ms: u64,
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u64).range(1..=86400000))]
    interval_ms: u64,
    /// Require the condition to still hold after capture, before publication.
    #[arg(long)]
    held: bool,
    /// Also require this JSON field to identify the same event on both reads.
    #[arg(long, requires_all = ["held", "field"])]
    identity: Option<String>,
    /// New private JSON receipt file. Selected values are recorded verbatim.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Read-only guest probe. Print one JSON document unless using --exit-zero.
    #[arg(last = true, required_unless_present = "http_status", num_args = 1..)]
    command: Vec<String>,
}

pub async fn run(engine: &MultiverseEngine, args: Args) -> Result<()> {
    capture(engine, args, true).await
}

fn receipt_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        create_dir_all(parent)?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create new breakpoint receipt {}", path.display()))
}

async fn capture(engine: &MultiverseEngine, args: Args, print: bool) -> Result<()> {
    let (operator, expected) = args.condition()?;
    let file = args.out.as_deref().map(receipt_file).transpose()?;
    let started = Instant::now();
    let mut report = json!({
        "schema_version": 1, "branch": args.branch, "node": args.node,
        "snapshot": args.name, "field": args.field, "operator": operator,
        "expected": expected, "baseline": null, "matched": null,
        "identity_field": args.identity, "identity": null, "samples": 0,
        "held": args.held, "verified": false, "reason": "preflight",
    });
    let result = args.observe(engine, &expected, &mut report).await;
    report["elapsed_ms"] = json!(started.elapsed().as_millis());
    report["verdict"] = json!(if result.is_ok() { "PASS" } else { "FAIL" });
    let receipt = serde_json::to_string_pretty(&report)?;
    if let Some(mut file) = file {
        writeln!(file, "{receipt}").context("writing breakpoint receipt")?;
        file.sync_all()?;
    }
    if print {
        println!("{receipt}");
    }
    result
}

impl Args {
    fn condition(&self) -> Result<(&'static str, Value)> {
        ensure!(!self.name.trim().is_empty(), "snapshot name is empty");
        for path in self.field.iter().chain(&self.identity) {
            ensure!(
                path.split('.').all(|s| !s.is_empty()) && path.split('.').count() <= 64,
                "expected a nonempty dotted JSON path with at most 64 components"
            );
        }
        if let Some(text) = &self.equals {
            let value = serde_json::from_str(text).unwrap_or_else(|_| json!(text));
            check_scalar(&value)?;
            Ok(("equals", value))
        } else if let Some(threshold) = self.gt {
            Ok(("gt", json!(threshold)))
        } else if self.changed {
            Ok(("changed", Value::Null))
        } else if self.exit_zero {
            Ok(("exit-zero", json!(0)))
        } else {
            let path = self.path.as_deref().unwrap_or("/");
            ensure!(
                path.starts_with('/') && path.bytes().all(|b| b.is_ascii_graphic()),
                "invalid HTTP request path"
            );
            Ok(("http-status", json!(self.http_status)))
        }
    }

    async fn observe(
        &self,
        engine: &MultiverseEngine,
        expected: &Value,
        report: &mut Value,
    ) -> Result<()> {
        let state = engine.store.load()?;
        ensure!(
            !state.snapshots.contains_key(&self.name),
            "snapshot already exists"
        );
        let source = state.branch(&self.branch)?;
        let node = source.nodes.get(&self.node).context("unknown probe node")?;
        ensure!(!source.hibernated && !node.killed, "probe node is offline");
        let machine = node.machine_id.parse::<MachineId>()?;
        report["machine_id"] = json!(node.machine_id);
        report["reason"] = json!("probe");
        let wait = async {
            let mut samples = 0u64;
            loop {
                samples += 1;
                report["samples"] = json!(samples);
                let reading = self.sample(engine, &machine).await?;
                if self.changed && report["baseline"].is_null() {
                    report["baseline"] = reading.value.clone();
                }
                if self.matches(&reading.value, expected, &report["baseline"])? {
                    self.require_identity(&reading)?;
                    break Ok::<_, anyhow::Error>(reading);
                }
                sleep(Duration::from_millis(self.interval_ms)).await;
            }
        };
        let matched = match timeout(Duration::from_millis(self.timeout_ms), wait).await {
            Ok(result) => result?,
            Err(_) => {
                report["reason"] = json!("timeout");
                bail!("breakpoint timed out after {} ms", self.timeout_ms);
            }
        };
        report["matched_at"] = json!(Utc::now());
        report["matched"] = matched.value.clone();
        report["identity"] = json!(matched.identity);
        report["reason"] = json!("checkpoint");
        // Never cancel a checkpoint on the polling deadline. Even a failed
        // verification must go through the engine's journaled recovery.
        let verify = async {
            if self.held {
                report["reason"] = json!("verification");
                let after = self.sample(engine, &machine).await?;
                self.verify(&matched, &after)?;
                report["verified"] = json!(true);
                report["reason"] = json!("checkpoint");
            }
            Ok(())
        };
        let snapshot = engine
            .snapshot_guarded(source, self.name.clone(), verify)
            .await?;
        report["epoch"] = json!(snapshot.epoch);
        report["captured_at"] = json!(snapshot.created_at);
        report["cut_duration_ms"] = json!(snapshot.cut_duration_ms);
        report["points"] = json!(
            snapshot
                .points
                .into_iter()
                .map(|(k, v)| (k, v.point_id))
                .collect::<BTreeMap<_, _>>()
        );
        report["reason"] = Value::Null;
        Ok(())
    }

    async fn sample(&self, engine: &MultiverseEngine, machine: &MachineId) -> Result<Reading> {
        let budget = Duration::from_secs(10);
        if let Some(port) = self.port {
            let path = self.path.as_deref().unwrap_or("/");
            let response =
                agent::tunnel_http(&engine.client, machine, port, "GET", path, &[], &[], budget)
                    .await
                    .map_err(|_| anyhow!("HTTP probe failed"))?;
            return Ok(Reading {
                value: json!(response.status),
                identity: None,
            });
        }
        let (code, stdout, _) = timeout(
            budget,
            agent::exec_capture(&engine.client, machine, self.command.clone()),
        )
        .await
        .context("guest probe exceeded deadline")?
        .map_err(|_| anyhow!("guest probe failed"))?;
        self.read_guest(code, &stdout)
    }

    fn read_guest(&self, code: i32, stdout: &str) -> Result<Reading> {
        if self.exit_zero {
            ensure!(matches!(code, 0 | 1), "guest predicate exited with {code}");
            return Ok(Reading {
                value: json!(code),
                identity: None,
            });
        }
        ensure!(code == 0, "guest probe exited with {code}");
        ensure!(stdout.len() <= 1024 * 1024, "probe JSON exceeds 1 MiB");
        let value = scalar(stdout, self.field.as_deref().context("missing --field")?)?;
        // Before delivery XPENDING returns [0, null, ...]. The identity is
        // required only for a match and its post-capture verification.
        let identity = self
            .identity
            .as_deref()
            .and_then(|s| scalar(stdout, s).ok());
        Ok(Reading { value, identity })
    }

    fn require_identity(&self, reading: &Reading) -> Result<()> {
        ensure!(
            self.identity.is_none() || reading.identity.is_some(),
            "missing or invalid event identity"
        );
        Ok(())
    }

    fn matches(&self, value: &Value, expected: &Value, baseline: &Value) -> Result<bool> {
        if let Some(threshold) = self.gt {
            return Ok(value
                .as_u64()
                .context("--gt requires an unsigned integer")?
                > threshold);
        }
        let target = if self.changed { baseline } else { expected };
        ensure!(
            std::mem::discriminant(value) == std::mem::discriminant(target),
            "breakpoint field has unexpected JSON type"
        );
        Ok(if self.changed {
            value != target
        } else {
            value == target
        })
    }

    fn verify(&self, matched: &Reading, after: &Reading) -> Result<()> {
        self.require_identity(after)?;
        let held = match self.gt {
            Some(limit) => after.value.as_u64().is_some_and(|v| v > limit),
            None => after.value == matched.value,
        };
        ensure!(
            held && after.identity == matched.identity,
            "breakpoint changed during capture"
        );
        Ok(())
    }
}

struct Reading {
    value: Value,
    identity: Option<Value>,
}

fn check_scalar(v: &Value) -> Result<()> {
    ensure!(
        v.is_boolean()
            || v.is_number()
            || v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 512),
        "expected a number, boolean or nonempty string of at most 512 bytes"
    );
    Ok(())
}

// Deserialize only the selected path and reject ambiguous duplicate fields.
// Neither parsing errors nor receipts contain other guest output.
fn scalar(stdout: &str, path: &str) -> Result<Value> {
    let mut de = serde_json::Deserializer::from_str(stdout);
    let value = Select(path)
        .deserialize(&mut de)
        .map_err(|_| anyhow!("missing or invalid JSON field {path}"))?;
    de.end()
        .map_err(|_| anyhow!("trailing data after probe JSON"))?;
    check_scalar(&value)?;
    Ok(value)
}

struct Select<'a>(&'a str);

impl<'de> DeserializeSeed<'de> for Select<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, de: D) -> Result<Value, D::Error> {
        if self.0.is_empty() {
            Value::deserialize(de)
        } else {
            de.deserialize_any(self)
        }
    }
}

impl<'de> Visitor<'de> for Select<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("object or array")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
        let (key, rest) = self.0.split_once('.').unwrap_or((self.0, ""));
        let mut found = None;
        while let Some(name) = map.next_key::<String>()? {
            if name == key {
                if found.is_some() {
                    return Err(de::Error::custom("duplicate field"));
                }
                found = Some(map.next_value_seed(Select(rest))?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        found.ok_or_else(|| de::Error::custom("missing field"))
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Value, S::Error> {
        let (index, rest) = self.0.split_once('.').unwrap_or((self.0, ""));
        let index = index.parse::<usize>().map_err(de::Error::custom)?;
        for _ in 0..index {
            if seq.next_element::<IgnoredAny>()?.is_none() {
                return Err(de::Error::custom("array too short"));
            }
        }
        let value = seq
            .next_element_seed(Select(rest))?
            .ok_or_else(|| de::Error::custom("missing index"))?;
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(flags: &[&str]) -> Args {
        let prefix = ["breakpoint", "main", "--name", "cut", "--node", "node"];
        Args::try_parse_from(
            prefix
                .into_iter()
                .chain(flags.iter().copied())
                .chain(["--", "probe"]),
        )
        .unwrap()
    }

    #[test]
    fn held_checkout_checks_buyer_and_phase() {
        let args = args(&[
            "--field",
            "phase",
            "--equals",
            "waiting",
            "--held",
            "--identity",
            "buyer_id",
        ]);
        let (_, expected) = args.condition().unwrap();
        let matched = args
            .read_guest(0, r#"{"phase":"waiting","buyer_id":"a"}"#)
            .unwrap();
        assert!(
            args.matches(&matched.value, &expected, &Value::Null)
                .unwrap()
        );
        assert!(args.verify(&matched, &matched).is_ok());
        for changed in [
            r#"{"phase":"waiting","buyer_id":"b"}"#,
            r#"{"phase":"complete","buyer_id":"a"}"#,
        ] {
            assert!(
                args.verify(&matched, &args.read_guest(0, changed).unwrap())
                    .is_err()
            );
        }
        for invalid in [
            r#"{"phase":"waiting"}"#,
            r#"{"phase":"waiting","buyer_id":""}"#,
        ] {
            let reading = args.read_guest(0, invalid).unwrap();
            assert!(args.require_identity(&reading).is_err());
            assert!(args.verify(&matched, &reading).is_err());
        }
    }

    #[test]
    fn queue_identity_can_appear_with_the_first_delivery() {
        let args = args(&["--field", "0", "--equals", "1", "--held", "--identity", "1"]);
        let (_, expected) = args.condition().unwrap();
        let before = args.read_guest(0, "[0, null, null, null]").unwrap();
        assert!(
            !args
                .matches(&before.value, &expected, &Value::Null)
                .unwrap()
        );
        let delivered = args.read_guest(0, r#"[1, "1-0", "1-0", []]"#).unwrap();
        assert!(
            args.matches(&delivered.value, &expected, &Value::Null)
                .unwrap()
        );
        assert!(args.require_identity(&delivered).is_ok());
        assert_eq!(delivered.identity, Some(json!("1-0")));
    }

    #[test]
    fn rejects_ambiguous_partial_and_failed_guest_output_without_echoing_it() {
        let args = args(&["--field", "phase", "--equals", "waiting"]);
        for (code, text) in [
            (2, r#"{"phase":"waiting","secret":"private"}"#),
            (0, r#"{"phase":"private","phase":"waiting"}"#),
            (0, r#"{"phase":null,"secret":"private"}"#),
            (0, r#"{"phase":"waiting"} {"secret":"private"}"#),
            (0, r#"{"phase":"waiting","secret":"private""#),
            (0, r#"{"phase":{"secret":"private"}}"#),
        ] {
            let err = args.read_guest(code, text).err().unwrap();
            assert!(!format!("{err:#}").contains("private"));
        }
    }

    #[test]
    fn indexes_guest_arrays_and_preserves_large_integers() {
        let args = args(&[
            "--field",
            "0.Status.raftTerm",
            "--gt",
            "9007199254740992",
            "--held",
        ]);
        let sample = args
            .read_guest(0, r#"[{"Status":{"raftTerm":9007199254740993}},{}]"#)
            .unwrap();
        assert!(
            args.matches(&sample.value, &Value::Null, &Value::Null)
                .unwrap()
        );
        assert!(
            !args
                .matches(&json!(9007199254740992u64), &Value::Null, &Value::Null)
                .unwrap()
        );
        assert!(
            args.matches(&json!("99"), &Value::Null, &Value::Null)
                .is_err()
        );
        assert!(
            args.verify(
                &sample,
                &Reading {
                    value: json!(1),
                    identity: None
                }
            )
            .is_err()
        );
        assert_eq!(scalar(r#"[1,"123",null]"#, "0").unwrap(), json!(1));
        assert!(scalar("[]", "0").is_err());
    }

    #[test]
    fn leader_changes_compare_with_first_observation_and_reject_type_drift() {
        let args = args(&["--field", "leader", "--changed"]);
        let first = json!(1);
        assert!(!args.matches(&first, &Value::Null, &first).unwrap());
        assert!(args.matches(&json!(2), &Value::Null, &first).unwrap());
        assert!(args.matches(&json!("1"), &Value::Null, &first).is_err());
    }

    #[test]
    fn exit_predicate_distinguishes_false_from_failure() {
        let args = args(&["--exit-zero"]);
        let (_, expected) = args.condition().unwrap();
        for code in [0, 1] {
            let sample = args.read_guest(code, "ignored").unwrap();
            assert_eq!(
                args.matches(&sample.value, &expected, &Value::Null)
                    .unwrap(),
                code == 0
            );
        }
        assert!(args.read_guest(127, "").is_err());
    }

    #[test]
    fn http_is_a_separate_guest_tunnel_mode() {
        let prefix = ["breakpoint", "main", "--name", "cut", "--node", "webapp"];
        let parse =
            |opts: &[&str]| Args::try_parse_from(prefix.into_iter().chain(opts.iter().copied()));
        let http = parse(&["--http-status", "500", "--port", "8080", "--path", "/order"]).unwrap();
        assert_eq!(http.condition().unwrap(), ("http-status", json!(500)));
        assert!(parse(&["--http-status", "500"]).is_err());
        assert!(parse(&["--http-status", "500", "--port", "8080", "--", "probe"]).is_err());
        assert!(parse(&["--field", "x", "--changed", "--gt", "1", "--", "probe"]).is_err());
        assert!(parse(&["--exit-zero"]).is_err());
        assert!(parse(&["--exit-zero", "--timeout-ms", "0", "--", "probe"]).is_err());
        let injected = parse(&[
            "--http-status",
            "500",
            "--port",
            "80",
            "--path",
            "/\r\nX: y",
        ])
        .unwrap();
        assert!(injected.condition().is_err());
    }
}
