//! Whole-guest counters surrounding the optional ICMP test. Include the
//! concurrent application load, probes, shell and measurement overhead.
use anyhow::{Context, Result, ensure};
use multiverse_core::agent;
use serde::Serialize;
use std::time::Instant;
use tokio::time::timeout;
use virtax::{Client, MachineId};

#[derive(Serialize)]
pub(super) struct Window {
    seconds: f64,
    tcp_retrans_segs: u64,
    eth0_rx_bytes_per_second: f64,
    eth0_tx_bytes_per_second: f64,
    cpu_busy_percent: f64,
}

pub(super) struct Counters {
    sampled: Instant,
    retrans: u64,
    rx: u64,
    tx: u64,
    total: u64,
    idle: u64,
}

impl Counters {
    pub async fn read(client: &Client, mid: &MachineId) -> Result<Self> {
        let command = ["cat", "/proc/stat", "/proc/net/snmp", "/proc/net/dev"]
            .map(str::to_owned)
            .to_vec();
        let (code, stdout, _) = timeout(
            super::INSPECT_TIMEOUT,
            agent::exec_capture(client, mid, command),
        )
        .await??;
        ensure!(code == 0, "guest counter reader exited with {code}");
        Self::parse(&stdout)
    }

    fn parse(text: &str) -> Result<Self> {
        let fields = |label: &str| {
            text.lines()
                .find_map(|line| line.trim_start().strip_prefix(label))
                .with_context(|| format!("missing {label} counters"))
        };
        let cpu = fields("cpu ")?
            .split_whitespace()
            .take(8)
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()?;
        ensure!(cpu.len() == 8, "partial /proc/stat");
        let total = cpu
            .iter()
            .try_fold(0_u64, |a, b| a.checked_add(*b))
            .context("CPU tick overflow")?;
        let mut tcp = text.lines().filter_map(|line| line.strip_prefix("Tcp:"));
        let pos = tcp
            .next()
            .context("missing TCP field names")?
            .split_whitespace()
            .position(|f| f == "RetransSegs")
            .context("missing RetransSegs")?;
        let retrans = tcp
            .next()
            .context("missing TCP row")?
            .split_whitespace()
            .nth(pos)
            .context("missing retransmission counter")?
            .parse()?;
        let mut dev = fields("eth0:")?.split_whitespace();
        let rx = dev.next().context("missing RX bytes")?.parse()?;
        let tx = dev.nth(7).context("missing TX bytes")?.parse()?;
        Ok(Self {
            sampled: Instant::now(),
            retrans,
            rx,
            tx,
            total,
            idle: cpu[3] + cpu[4],
        })
    }

    pub fn window(self, after: Self) -> Result<Window> {
        let seconds = after.sampled.duration_since(self.sampled).as_secs_f64();
        ensure!(seconds > 0.0, "empty diagnostic window");
        let delta = |a: u64, b: u64| b.checked_sub(a).context("guest counters reset");
        let ticks = delta(self.total, after.total)?;
        let idle = delta(self.idle, after.idle)?;
        ensure!(ticks > 0 && idle <= ticks, "invalid CPU interval");
        Ok(Window {
            seconds,
            tcp_retrans_segs: delta(self.retrans, after.retrans)?,
            eth0_rx_bytes_per_second: delta(self.rx, after.rx)? as f64 / seconds,
            eth0_tx_bytes_per_second: delta(self.tx, after.tx)? as f64 / seconds,
            cpu_busy_percent: 100.0 * (ticks - idle) as f64 / ticks as f64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_guest_diagnostics_require_complete_counters() {
        let data = "cpu  5 2 3 18 2 1 0 0 2 0\nTcp: MaxConn RetransSegs\nTcp: -1 5\n  eth0: 10 1 0 0 0 0 0 0 20 2 0";
        let sample = Counters::parse(data).unwrap();
        assert_eq!(
            (
                sample.rx,
                sample.tx,
                sample.retrans,
                sample.total,
                sample.idle
            ),
            (10, 20, 5, 31, 20)
        );
        assert!(Counters::parse(&data.replace("RetransSegs", "x")).is_err());
        assert!(Counters::parse(&data.replace("eth0", "lo")).is_err());
        let mut after = Counters::parse(data).unwrap();
        after.sampled = sample.sampled + std::time::Duration::from_secs(2);
        after.rx += 80;
        after.total += 20;
        after.idle += 15;
        let result = sample.window(after).unwrap();
        assert_eq!(result.cpu_busy_percent, 25.0);
        assert_eq!(result.eth0_rx_bytes_per_second, 40.0);
    }
}
