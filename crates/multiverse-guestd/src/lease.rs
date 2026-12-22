//! Operation IDs are unique within a guest lifetime. Tombstones survive Point
//! restoration and prevent reordered requests from acquiring the barrier again.
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const WATCHDOG_POLL: Duration = Duration::from_millis(100);
// Virtax waits up to 10s for the restore hook. Count actual guest polls
// through the final 12s rather than letting a clock jump spend this window.
const FINAL_WINDOW: Duration = Duration::from_secs(12);

#[derive(Default)]
pub struct Barrier {
    active: Option<Lease>,
    // Closed epoch -> whether expiry or cancellation made this cut invalid.
    closed: HashMap<String, bool>,
}

struct Lease {
    epoch: String,
    until: Instant,
    seeded: Option<(u32, u32)>,
    grace_polls: u32,
}

fn validate_epoch(epoch: &str) -> Result<(), &'static str> {
    if epoch.is_empty() || epoch.len() > 128 || !epoch.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("epoch must contain 1..128 printable ASCII characters without spaces");
    }
    Ok(())
}

impl Barrier {
    pub fn epoch(&self) -> Option<&str> {
        self.active.as_ref().map(|l| l.epoch.as_str())
    }

    pub fn remaining_ms(&self, now: Instant) -> u32 {
        self.active.as_ref().map_or(0, |l| {
            l.until.saturating_duration_since(now).as_millis() as u32
        })
    }

    pub fn prepared(&self) -> bool {
        self.active.as_ref().is_some_and(|l| l.seeded.is_some())
    }

    pub fn ready(&self, now: Instant) -> bool {
        self.prepared() && self.remaining_ms(now) > 0
    }

    /// Only automatic release has a grace period. Neither the deadline nor
    /// the acknowledgement is extended. Sleep once per call, never catch up
    /// missed ticks after suspension. A failed kernel write remains retryable.
    pub fn watchdog_due(&mut self, now: Instant) -> bool {
        let Some(lease) = self.active.as_mut() else {
            return false;
        };
        if lease.until.saturating_duration_since(now) > FINAL_WINDOW {
            return false;
        }
        if lease.grace_polls != 0 {
            lease.grace_polls -= 1;
            return false;
        }
        now >= lease.until
    }

    // An identical retry returns its original acknowledgement without extending
    // the deadline. A failed prepare cannot be retried under the same epoch.
    pub fn begin(
        &mut self,
        epoch: &str,
        timeout_ms: u32,
        now: Instant,
    ) -> Result<Option<(u32, u32)>, &'static str> {
        validate_epoch(epoch)?;
        if !(1000..=300_000).contains(&timeout_ms) {
            return Err("lease must be between 1000 and 300000 ms");
        }
        if self.closed.contains_key(epoch) {
            return Err("snapshot epoch already closed");
        }
        if let Some(l) = &self.active {
            if l.epoch != epoch {
                return Err("another snapshot holds the barrier");
            }
            if !self.ready(now) {
                return Err("snapshot lease expired or incomplete");
            }
            return Ok(l.seeded);
        }
        let duration = Duration::from_millis(timeout_ms.into());
        self.active = Some(Lease {
            epoch: epoch.to_owned(),
            until: now + duration,
            seeded: None,
            grace_polls: (duration.min(FINAL_WINDOW).as_millis() / WATCHDOG_POLL.as_millis())
                as u32,
        });
        Ok(None)
    }

    pub fn acknowledge(&mut self, counts: (u32, u32), now: Instant) -> Result<(), &'static str> {
        if self.remaining_ms(now) == 0 {
            return Err("snapshot lease expired during preparation");
        }
        self.active.as_mut().ok_or("missing lease")?.seeded = Some(counts);
        Ok(())
    }

    // Check ownership before the caller writes the gate. Only close() commits a
    // release, so a failed kernel write can be retried (also by the watchdog).
    pub fn release_request(&mut self, epoch: &str) -> Result<Option<bool>, &'static str> {
        validate_epoch(epoch)?;
        match self.epoch() {
            Some(owner) if owner == epoch => Ok(None),
            Some(_) => {
                // A cancelled, delayed acquire may be queued behind this
                // operation. Tombstone it without releasing the owner.
                self.closed.entry(epoch.to_owned()).or_insert(true);
                Err("release epoch does not own the active barrier")
            }
            None => Ok(Some(*self.closed.entry(epoch.to_owned()).or_insert(true))),
        }
    }

    pub fn close(&mut self, invalid: bool) {
        if let Some(l) = self.active.take() {
            self.closed.insert(l.epoch, invalid);
        }
    }
}

/// Limits admit exactly the advertised number of entries. Test with small
/// capacities too, without allocating hundreds of guests.
pub fn check_capacity(resource: &str, required: usize, capacity: u32) -> Result<(), String> {
    if required > capacity as usize {
        Err(format!(
            "{resource} requires {required} entries, capacity is {capacity}"
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_do_not_renew_or_revive() {
        let mut gate = Barrier::default();
        let now = Instant::now();
        assert_eq!(gate.begin("a", 1000, now), Ok(None));
        assert!(!gate.ready(now));
        gate.acknowledge((3, 1), now).unwrap();
        let later = now + Duration::from_millis(700);
        assert_eq!(gate.begin("a", 60000, later), Ok(Some((3, 1))));
        assert_eq!(gate.remaining_ms(later), 300);
        assert!(!gate.ready(now + Duration::from_secs(1)));
        assert!(gate.begin("a", 1000, now + Duration::from_secs(1)).is_err());
        gate.close(true);
        assert_eq!(gate.release_request("a"), Ok(Some(true)));
        assert!(gate.begin("a", 1000, later).is_err());
    }

    #[test]
    fn clock_jump_does_not_open_gate_or_extend_validity() {
        let mut gate = Barrier::default();
        let start = Instant::now();
        gate.begin("captured", 60_000, start).unwrap();
        gate.acknowledge((2, 1), start).unwrap();
        let late = start + Duration::from_secs(3600);
        for tick in 0..120 {
            let now = late + WATCHDOG_POLL * tick;
            assert_eq!(gate.remaining_ms(now), 0);
            assert!(!gate.ready(now));
            assert!(gate.prepared());
            assert!(!gate.watchdog_due(now));
        }
        assert!(gate.begin("captured", 60_000, late).is_err());
        assert!(gate.watchdog_due(late + FINAL_WINDOW));
        assert!(gate.watchdog_due(late + FINAL_WINDOW + WATCHDOG_POLL));
        gate.close(true);
        assert_eq!(gate.release_request("captured"), Ok(Some(true)));
        gate.begin("fresh", 60_000, late + FINAL_WINDOW).unwrap();
        assert!(!gate.watchdog_due(late + FINAL_WINDOW + WATCHDOG_POLL));
    }

    #[test]
    fn continuously_running_parent_expires_on_original_deadline() {
        let mut gate = Barrier::default();
        let start = Instant::now();
        gate.begin("running", 60_000, start).unwrap();
        gate.acknowledge((2, 1), start).unwrap();
        for tick in 0..600 {
            assert!(!gate.watchdog_due(start + WATCHDOG_POLL * tick));
        }
        assert!(gate.watchdog_due(start + Duration::from_secs(60)));
    }

    #[test]
    fn release_is_scoped_idempotent_and_cancels_delayed_acquire() {
        let mut gate = Barrier::default();
        let now = Instant::now();
        assert_eq!(gate.release_request("late"), Ok(Some(true)));
        assert!(gate.begin("late", 1000, now).is_err());
        gate.begin("a", 1000, now).unwrap();
        gate.acknowledge((1, 1), now).unwrap();
        assert!(gate.begin("b", 1000, now).is_err());
        assert!(gate.release_request("cancelled-b").is_err());
        assert_eq!(gate.release_request("a"), Ok(None));
        // A failed gate write has not committed the release yet.
        assert_eq!(gate.epoch(), Some("a"));
        gate.close(false);
        assert!(gate.begin("cancelled-b", 1000, now).is_err());
        assert_eq!(gate.release_request("a"), Ok(Some(false)));
        gate.begin("b", 3000, now).unwrap();
        assert!(gate.release_request("a").is_err());
        assert_eq!(gate.remaining_ms(now + Duration::from_secs(1)), 2000);
    }

    #[test]
    fn malformed_and_expired_acquisitions_are_rejected() {
        let now = Instant::now();
        let mut gate = Barrier::default();
        assert!(gate.begin("", 1000, now).is_err());
        assert!(gate.begin("a", 999, now).is_err());
        assert!(gate.begin("a", 300001, now).is_err());
        gate.begin("a", 1000, now).unwrap();
        assert!(
            gate.acknowledge((0, 0), now + Duration::from_secs(1))
                .is_err()
        );
        assert!(!gate.ready(now));
    }

    #[test]
    fn reduced_capacity_boundaries() {
        for n in [1, 2, 4, 5] {
            assert!(check_capacity("prefixes", n, 5).is_ok());
        }
        assert!(check_capacity("prefixes", 6, 5).is_err());
        assert!(check_capacity("FLOW_MAP", 65_537, 65_536).is_err());
        assert!(check_capacity("LISTEN_MAP", 4097, 4096).is_err());
    }
}
