//! mv-netbench: TCP latency and throughput between two machines over
//! connections that stay open, so the same sockets can be measured before a
//! fork and again in the fork, where Multiverse's eBPF rewrites every packet.
//!
//!   mv-netbench server [--port 5201]
//!   mv-netbench daemon --target IP:PORT --out FILE [--rr-secs 3] [--bulk-secs 3]
//!       Opens one request/response and one bulk connection, once, then
//!       alternates: 64-byte ping-pong for rr-secs, a one-way stream for
//!       bulk-secs. Appends one JSON line per phase to FILE.
//!   mv-netbench tunnel --peer IP [--port 4789] [--dev tun0]
//!       A minimal user-space overlay: IP packets from a TUN device, carried in
//!       UDP datagrams, the way overlay-based forking tools carry traffic.
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

const MSG: usize = 64;
const CHUNK: usize = 64 * 1024;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

fn server(port: u16) -> Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        std::thread::spawn(move || {
            let _ = s.set_nodelay(true);
            let mut kind = [0u8; 1];
            if s.read_exact(&mut kind).is_err() {
                return;
            }
            match kind[0] {
                b'R' => {
                    let mut buf = [0u8; MSG];
                    while s.read_exact(&mut buf).is_ok() {
                        if s.write_all(&buf).is_err() {
                            break;
                        }
                    }
                }
                b'B' => {
                    let mut buf = vec![0u8; CHUNK];
                    while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
                }
                _ => {}
            }
        });
    }
    Ok(())
}

fn connect(target: &str, kind: u8) -> TcpStream {
    loop {
        if let Ok(mut s) = TcpStream::connect(target) {
            let _ = s.set_nodelay(true);
            if s.write_all(&[kind]).is_ok() {
                return s;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

fn daemon(target: &str, out: &str, rr_secs: u64, bulk_secs: u64) -> Result<()> {
    let mut rr = connect(target, b'R');
    let mut bulk = connect(target, b'B');
    let rr_id = format!("{}->{}", rr.local_addr()?, rr.peer_addr()?);
    let bulk_id = format!("{}->{}", bulk.local_addr()?, bulk.peer_addr()?);
    let chunk = vec![0x5au8; CHUNK];
    let mut cycle = 0u64;
    loop {
        cycle += 1;
        let started = now_ms();
        let until = Instant::now() + Duration::from_secs(rr_secs);
        let mut lat = Vec::with_capacity(100_000);
        let mut buf = [0u8; MSG];
        let mut error = None;
        while Instant::now() < until {
            let t = Instant::now();
            if let Err(e) = rr.write_all(&buf).and_then(|_| rr.read_exact(&mut buf)) {
                error = Some(e.to_string());
                break;
            }
            lat.push(t.elapsed().as_micros() as u64);
        }
        lat.sort_unstable();
        let mean = if lat.is_empty() {
            0
        } else {
            lat.iter().sum::<u64>() / lat.len() as u64
        };
        let rr_line = serde_json::json!({
            "phase": "rr", "cycle": cycle, "t_ms": started as u64, "conn": rr_id,
            "n": lat.len(), "mean_us": mean,
            "p50_us": percentile(&lat, 0.50), "p90_us": percentile(&lat, 0.90),
            "p99_us": percentile(&lat, 0.99), "p999_us": percentile(&lat, 0.999),
            "max_us": lat.last().copied().unwrap_or(0), "error": error,
        });
        let started = now_ms();
        let t = Instant::now();
        let until = t + Duration::from_secs(bulk_secs);
        let mut bytes = 0u64;
        let mut error = None;
        while Instant::now() < until {
            match bulk.write_all(&chunk) {
                Ok(()) => bytes += CHUNK as u64,
                Err(e) => {
                    error = Some(e.to_string());
                    break;
                }
            }
        }
        let secs = t.elapsed().as_secs_f64();
        let bulk_line = serde_json::json!({
            "phase": "bulk", "cycle": cycle, "t_ms": started as u64, "conn": bulk_id,
            "bytes": bytes, "secs": secs, "mbps": bytes as f64 * 8.0 / secs / 1e6, "error": error,
        });
        let mut f = OpenOptions::new().create(true).append(true).open(out)?;
        writeln!(f, "{rr_line}\n{bulk_line}")?;
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: libc::c_short,
    _pad: [u8; 22],
}

fn tunnel(peer: &str, port: u16, dev: &str) -> Result<()> {
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR) };
    if fd < 0 {
        bail!("open /dev/net/tun: {}", std::io::Error::last_os_error());
    }
    let mut req = IfReq {
        name: [0; 16],
        flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
        _pad: [0; 22],
    };
    req.name[..dev.len().min(15)].copy_from_slice(&dev.as_bytes()[..dev.len().min(15)]);
    if unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req) } < 0 {
        bail!("TUNSETIFF: {}", std::io::Error::last_os_error());
    }
    let udp = UdpSocket::bind(("0.0.0.0", port))?;
    udp.connect((peer, port)).context("peer address")?;
    let up = udp.try_clone()?;
    let tx = std::thread::spawn(move || {
        let mut buf = vec![0u8; 65_536];
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                let _ = up.send(&buf[..n as usize]);
            }
        }
    });
    let mut buf = vec![0u8; 65_536];
    loop {
        if let Ok(n) = udp.recv(&mut buf) {
            unsafe { libc::write(fd, buf.as_ptr().cast(), n) };
        }
        if tx.is_finished() {
            bail!("tunnel reader ended");
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let num = |name: &str, default: u64| -> u64 {
        arg(&args, name)
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    match args.get(1).map(String::as_str) {
        Some("server") => server(num("--port", 5201) as u16),
        Some("daemon") => daemon(
            &arg(&args, "--target").context("--target IP:PORT")?,
            &arg(&args, "--out").unwrap_or_else(|| "/tmp/netbench.jsonl".into()),
            num("--rr-secs", 3),
            num("--bulk-secs", 3),
        ),
        Some("tunnel") => tunnel(
            &arg(&args, "--peer").context("--peer IP")?,
            num("--port", 4789) as u16,
            &arg(&args, "--dev").unwrap_or_else(|| "tun0".into()),
        ),
        _ => bail!(
            "usage: mv-netbench server | daemon --target IP:PORT --out FILE | tunnel --peer IP"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles() {
        let v: Vec<u64> = (1..=1000).collect();
        assert_eq!(percentile(&v, 0.5), 501);
        assert_eq!(percentile(&v, 0.99), 990);
        assert_eq!(percentile(&[], 0.5), 0);
        assert_eq!(percentile(&[7], 0.999), 7);
    }
}
