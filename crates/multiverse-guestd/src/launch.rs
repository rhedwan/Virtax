//! Cold boot only. Run as the OCI workload user, separate from the guest service.
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};

fn wait(path: &Path, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    loop {
        match std::fs::read(path) {
            Ok(bytes) if bytes == [1] => return Ok(()),
            Ok(bytes) => ensure!(bytes.is_empty(), "invalid network release marker"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        ensure!(
            start.elapsed() < timeout,
            "network startup barrier timed out"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

pub fn run(mut args: impl DoubleEndedIterator<Item = OsString>) -> Result<()> {
    let id = args
        .next()
        .and_then(|s| s.into_string().ok())
        .context("missing operation ID")?;
    ensure!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid operation ID"
    );
    // The coordinator puts the executable last so a stale daemon sees
    // a non-socket and refuses to bind, even when the workload has flags.
    let command = args.next_back().context("missing workload command")?;
    ensure!(
        Path::new(&command).is_absolute(),
        "expected absolute command"
    );
    wait(
        Path::new(&format!("/run/multiverse-ready-{id}")),
        Duration::from_secs(240),
    )?;
    // Preserve the workload's arguments, environment, PID and signal handling.
    Err(Command::new(command).args(args).exec()).context("start workload")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_release_allows_start() {
        let dir = std::env::temp_dir().join(format!("mv-start-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("release");
        assert!(wait(&path, Duration::ZERO).is_err());
        for content in [vec![], vec![0], vec![1, 2]] {
            std::fs::write(&path, content).unwrap();
            assert!(wait(&path, Duration::ZERO).is_err());
        }
        std::fs::write(&path, [1]).unwrap();
        wait(&path, Duration::ZERO).unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
