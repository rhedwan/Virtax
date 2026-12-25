//! Virtax's guest kernel module logs `virtax_guest: resumed N: ...` right
//! after a frozen machine continues: after a capture of a running machine,
//! a pause, a wake or a move. N counts every resume since boot. A counter
//! that moved past the value read before a capture is evidence, from inside
//! the guest, that the capture's freeze has happened.
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

#[derive(Default)]
pub struct Resumes {
    count: AtomicU64,
    open: AtomicBool,
}

impl Resumes {
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Acquire)
    }

    pub fn open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }
}

/// One `/dev/kmsg` record is `prefix;message`, the prefix being
/// `level,sequence,microseconds,flags`.
pub fn parse(record: &str) -> Option<u64> {
    let message = record.split_once(';').map_or(record, |(_, m)| m);
    let rest = message
        .trim_start()
        .strip_prefix("virtax_guest: resumed ")?;
    let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse().ok()
}

/// Reads the kernel log on its own thread for the life of the daemon. A
/// blocked read carries over into every fork of the machine.
pub fn spawn(resumes: Arc<Resumes>) {
    let started = std::thread::Builder::new()
        .name("kmsg".into())
        .spawn(move || {
            loop {
                if let Ok(mut file) = std::fs::File::open("/dev/kmsg") {
                    resumes.open.store(true, Ordering::Release);
                    let mut buf = vec![0u8; 8192];
                    loop {
                        match file.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if let Some(v) = std::str::from_utf8(&buf[..n]).ok().and_then(parse)
                                {
                                    resumes.count.fetch_max(v, Ordering::AcqRel);
                                }
                            }
                            // Records were overwritten before this reader got to them.
                            Err(e) if e.raw_os_error() == Some(libc::EPIPE) => continue,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
    if let Err(error) = started {
        eprintln!("[multiverse-guestd] kmsg reader unavailable: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_virtax_resume_records_only() {
        assert_eq!(
            parse("6,812,3479470,-;virtax_guest: resumed 1: clock set to 2026-12-25 06:53:49"),
            Some(1)
        );
        assert_eq!(parse("virtax_guest: resumed 42: clock set"), Some(42));
        assert_eq!(
            parse("6,1,2,-;virtax-init: WARN a guest service failed"),
            None
        );
        assert_eq!(parse("6,1,2,-;virtax_guest: resumed x"), None);
        assert_eq!(parse(""), None);
    }
}
