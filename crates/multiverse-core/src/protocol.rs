//! Dependency-free decisions shared by the coordinator and fault tests.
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
}

use Step::*;
pub const STEPS: [Step; 10] = [
    Preflight, Quiesce, Verify, Pause, Paused, Capture, Ready, Resume, Release, Health,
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
        Quiesce | Verify | Pause | Resume | Release => {
            2000u64.checked_sub(running_ms).filter(|v| *v != 0)
        }
        Ready | Health => Some(30_000),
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

#[derive(Default)]
pub struct Coordinator {
    next: usize,
}
impl Coordinator {
    pub fn current(&self) -> Option<Step> {
        STEPS.get(self.next).copied()
    }
    pub fn complete(&mut self, step: Step, expected: usize, successes: usize) -> bool {
        if self.current() != Some(step) || expected == 0 || successes != expected {
            return false;
        }
        self.next += 1;
        true
    }
    pub fn commit_allowed(&self) -> bool {
        self.next == STEPS.len()
    }
}

// A journal phase is written BEFORE dispatch. Include every attempted node,
// even one that did not answer. Never resume on a prepare-only failure.
pub fn recovery_steps(phase: &str) -> (bool, bool) {
    let i = STEPS.iter().position(|s| s.name() == phase);
    (
        i.is_some_and(|n| (3..=7).contains(&n)),
        i.is_some_and(|n| (1..=8).contains(&n)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capped_gate_time_is_shared_by_phases_with_running_vms() {
        for step in [Quiesce, Verify, Pause, Resume, Release] {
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
        let mut c = Coordinator::default();
        assert!(!c.complete(Pause, 3, 3));
        assert!(!c.complete(Preflight, 0, 0));
        for step in STEPS {
            assert!(!c.commit_allowed());
            assert!(!c.complete(step, 3, 2));
            assert!(c.complete(step, 3, 3));
        }
        assert!(c.commit_allowed());
    }
    #[test]
    fn partial_rpc_failure_matrix() {
        for fault in STEPS {
            for failed in 1..8 {
                for after in [false, true] {
                    let mut c = Coordinator::default();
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
