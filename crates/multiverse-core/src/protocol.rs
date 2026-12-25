//! Dependency-free decisions shared by the coordinator and fault tests.
use serde::{Deserialize, Serialize};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Step {
    Preflight,
    Quiesce,
    Verify,
    Pause,
    Paused,
    Capture,
    Ready,
    Resume,
    Release,
    Health,
    /// Capture a machine that keeps running behind its closed gate.
    LiveCapture,
    /// Wait until the guest itself reports the capture's freeze.
    Taken,
    /// Wait until a Point taken before release is in the pool.
    Settle,
}

use Step::*;
/// Pause every member, capture, wait for the pool, resume, release.
pub const PAUSED: [Step; 10] = [
    Preflight, Quiesce, Verify, Pause, Paused, Capture, Ready, Resume, Release, Health,
];
/// Members keep running. Their gates stay closed from the first quiesce
/// until every guest has reported its freeze. Each release reads the ledger
/// once more, which must equal the reading at Verify.
pub const RUNNING: [Step; 8] = [
    Preflight,
    Quiesce,
    Verify,
    LiveCapture,
    Taken,
    Release,
    Settle,
    Health,
];
pub const ALL: [Step; 13] = [
    Preflight,
    Quiesce,
    Verify,
    Pause,
    Paused,
    Capture,
    Ready,
    Resume,
    Release,
    Health,
    LiveCapture,
    Taken,
    Settle,
];

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Preflight => "preflight",
            Quiesce => "quiesce",
            Verify => "verify",
            Pause => "pause",
            Paused => "paused",
            Capture => "capture",
            Ready => "ready",
            Resume => "resume",
            Release => "release",
            Health => "health",
            LiveCapture => "live-capture",
            Taken => "taken",
            Settle => "settle",
        }
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureMode {
    /// No member is paused: gates stay closed while each is captured running.
    Running,
    /// Every member is paused for the capture and resumed once the pool has
    /// its Point.
    #[default]
    Paused,
    /// A negative control: members are captured one after another, each
    /// behind its own gate, with traffic flowing in between. The cut check
    /// must find these Points inconsistent under load.
    Apart,
}

impl CaptureMode {
    pub fn plan(self) -> &'static [Step] {
        match self {
            CaptureMode::Paused => &PAUSED,
            CaptureMode::Running | CaptureMode::Apart => &RUNNING,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            CaptureMode::Running => "running",
            CaptureMode::Paused => "paused",
            CaptureMode::Apart => "apart",
        }
    }
}

impl std::str::FromStr for CaptureMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "running" => Ok(CaptureMode::Running),
            "paused" => Ok(CaptureMode::Paused),
            "apart" => Ok(CaptureMode::Apart),
            _ => Err(format!(
                "capture mode {s:?} is not paused, running or apart"
            )),
        }
    }
}
pub const LEASE_MS: u32 = 60_000;

// Linux can abort a TCP stream after repeated local egress drops even
// without a retransmission timeout. Only a fully paused member is immune
// to that running-guest timer. Share a short budget across consecutive
// phases on each side of the paused interval.
pub fn rpc_budget(step: Step, running_ms: u64) -> Option<u64> {
    match step {
        Quiesce | Verify | Pause | Resume | Release | LiveCapture | Taken => {
            2000u64.checked_sub(running_ms).filter(|v| *v != 0)
        }
        Ready | Health | Settle => Some(30_000),
        _ => Some(8_000),
    }
}

pub fn valid_ack(expected: &str, actual: &str, closed: bool, remaining: u32) -> bool {
    !expected.is_empty() && actual == expected && closed && (50_000..=LEASE_MS).contains(&remaining)
}
pub fn capacity(used: usize, max: u32) -> Result<(), String> {
    if max == 0 || used >= max as usize {
        Err(format!(
            "ancestral prefix capacity exhausted or unavailable ({used}/{max})"
        ))
    } else {
        Ok(())
    }
}

pub struct Coordinator {
    plan: &'static [Step],
    next: usize,
}
impl Default for Coordinator {
    fn default() -> Self {
        Self::new(&PAUSED)
    }
}
impl Coordinator {
    pub fn new(plan: &'static [Step]) -> Self {
        Self { plan, next: 0 }
    }
    pub fn current(&self) -> Option<Step> {
        self.plan.get(self.next).copied()
    }
    pub fn complete(&mut self, step: Step, expected: usize, successes: usize) -> bool {
        if self.current() != Some(step) || expected == 0 || successes != expected {
            return false;
        }
        self.next += 1;
        true
    }
    pub fn commit_allowed(&self) -> bool {
        self.next == self.plan.len()
    }
}

// A journal phase is written BEFORE dispatch. Include every attempted node,
// even one that did not answer. Never resume on a prepare-only failure.
// Returns (members may be paused, members may be gated).
pub fn recovery_steps(phase: &str) -> (bool, bool) {
    let step = ALL.iter().copied().find(|s| s.name() == phase);
    (
        matches!(step, Some(Pause | Paused | Capture | Ready | Resume)),
        matches!(
            step,
            Some(
                Quiesce
                    | Verify
                    | Pause
                    | Paused
                    | Capture
                    | Ready
                    | Resume
                    | Release
                    | LiveCapture
                    | Taken
            )
        ),
    )
}

/// Phases during which a capture may have been accepted but not settled.
pub fn capture_in_flight(phase: &str) -> bool {
    matches!(
        phase,
        "capture" | "ready" | "live-capture" | "taken" | "settle"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capped_gate_time_is_shared_by_phases_with_running_vms() {
        for step in [Quiesce, Verify, Pause, Resume, Release, LiveCapture, Taken] {
            assert_eq!(rpc_budget(step, 1500), Some(500));
            assert_eq!(rpc_budget(step, 2000), None);
            assert_eq!(rpc_budget(step, 4000), None);
        }
        assert_eq!(rpc_budget(Capture, 4000), Some(8000));
        assert_eq!(rpc_budget(Ready, 4000), Some(30_000));
    }
    #[test]
    fn stale_or_expiring_ack_fails() {
        assert!(valid_ack("a", "a", true, LEASE_MS));
        assert!(!valid_ack("a", "b", true, LEASE_MS));
        assert!(!valid_ack("a", "a", false, LEASE_MS));
        assert!(!valid_ack("a", "a", true, 1));
        assert!(!valid_ack("", "", true, LEASE_MS));
    }
    #[test]
    fn capacity_boundaries() {
        for n in [0, 1, 2, 3] {
            assert!(capacity(n, 4).is_ok());
        }
        for n in [4, 5] {
            assert!(capacity(n, 4).is_err());
        }
        assert!(capacity(0, 0).is_err());
    }
    #[test]
    fn cannot_skip_or_publish_partial_phase() {
        for plan in [&PAUSED[..], &RUNNING[..]] {
            let mut c = Coordinator::new(plan);
            assert!(!c.complete(plan[1], 3, 3));
            assert!(!c.complete(Preflight, 0, 0));
            for &step in plan {
                assert!(!c.commit_allowed());
                assert!(!c.complete(step, 3, 2));
                assert!(c.complete(step, 3, 3));
            }
            assert!(c.commit_allowed());
        }
    }
    #[test]
    fn running_plan_never_pauses_and_releases_before_the_pool() {
        assert!(!RUNNING.iter().any(|s| matches!(s, Pause | Paused | Resume)));
        let at = |s| RUNNING.iter().position(|x| *x == s).unwrap();
        assert!(at(Quiesce) < at(LiveCapture) && at(LiveCapture) < at(Taken));
        assert!(at(Taken) < at(Release) && at(Release) < at(Settle));
        for s in RUNNING {
            let (paused, _) = recovery_steps(s.name());
            assert!(!paused, "{s:?}");
        }
        assert_eq!(recovery_steps("taken"), (false, true));
        assert_eq!(recovery_steps("settle"), (false, false));
        assert!(capture_in_flight("live-capture") && !capture_in_flight("quiesce"));
        assert_eq!("apart".parse(), Ok(CaptureMode::Apart));
        assert!("both".parse::<CaptureMode>().is_err());
    }
    #[test]
    fn paused_plan_recovery_matches_original_indices() {
        for (i, step) in PAUSED.iter().enumerate() {
            let (paused, gated) = recovery_steps(step.name());
            assert_eq!(paused, (3..=7).contains(&i), "{step:?}");
            assert_eq!(gated, (1..=8).contains(&i), "{step:?}");
        }
        assert_eq!(CaptureMode::default(), CaptureMode::Paused);
    }
    #[test]
    fn partial_rpc_failure_matrix() {
        for fault in PAUSED {
            for failed in 1..8 {
                for after in [false, true] {
                    let mut c = Coordinator::new(&PAUSED);
                    let mut paused = [false; 3];
                    let mut gated = [false; 3];
                    let mut points = [false; 3];
                    while let Some(step) = c.current() {
                        let mut ok = 0;
                        for i in 0..3 {
                            let fail = step == fault && (failed & (1 << i)) != 0;
                            if !fail || after {
                                match step {
                                    Quiesce => gated[i] = true,
                                    Pause => paused[i] = true,
                                    Capture => points[i] = true,
                                    Resume => paused[i] = false,
                                    Release => gated[i] = false,
                                    _ => {}
                                }
                            }
                            if !fail {
                                ok += 1;
                            }
                        }
                        if !c.complete(step, 3, ok) {
                            break;
                        }
                    }
                    assert!(!c.commit_allowed());
                    assert_eq!(c.current(), Some(fault));
                    let (resume, release) = recovery_steps(fault.name());
                    for _ in 0..2 {
                        if resume {
                            paused.fill(false);
                        }
                        if release {
                            gated.fill(false);
                        }
                        points.fill(false);
                        assert!(
                            !paused.contains(&true)
                                && !gated.contains(&true)
                                && !points.contains(&true)
                        );
                    }
                }
            }
        }
    }
}
