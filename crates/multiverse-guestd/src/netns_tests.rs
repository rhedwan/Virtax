//! Linux data plane test. Only launched in a pair of disposable namespaces by
//! tests/netns.sh. An address transition is performed here, not a Virtax fork.
use super::*;
use std::io::Write;
use std::net::{Ipv6Addr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::thread;
use std::time::Duration;

fn rendezvous(dir: &Path, side: &str, phase: &str) -> Result<()> {
    fs::write(dir.join(format!("{side}.{phase}")), [])?;
    let other = if side == "client" { "server" } else { "client" };
    let signal = dir.join(format!("{other}.{phase}"));
    let until = Instant::now() + Duration::from_secs(10);
    while !signal.exists() {
        ensure!(
            Instant::now() < until,
            "timeout waiting for {other} at {phase}"
        );
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

// One line per ledger entry: peer lport rport snd rcv ack_out ack_in flags.
fn write_ledger(agent: &DaemonState, dir: &Path, name: &str) -> Result<String> {
    let bpf = agent.bpf.as_ref().context("eBPF missing")?;
    let ledger = bpf.read_ledger()?;
    let text: String = ledger
        .iter()
        .map(|(k, v)| {
            format!(
                "{} {} {} {} {} {} {} {}\n",
                k.peer_host,
                u16::from_be(k.local_port),
                u16::from_be(k.remote_port),
                v.snd_hi,
                v.rcv_hi,
                v.ack_out,
                v.ack_in,
                v.flags
            )
        })
        .collect();
    fs::write(dir.join(format!("ledger.{name}")), text)?;
    ensure!(bpf.ledger_errors()? == 0, "ledger insertions failed");
    Ok(crate::bpf::ledger_digest(&ledger))
}

fn read_ledger(dir: &Path, name: &str) -> Result<Vec<[u32; 8]>> {
    fs::read_to_string(dir.join(format!("ledger.{name}")))?
        .lines()
        .map(|line| {
            let v = line
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<Vec<u32>, _>>()?;
            v.try_into()
                .map_err(|_| anyhow::anyhow!("short ledger line"))
        })
        .collect()
}

/// Entries of `receiver` (host `rh`) that hold more from `sender` (host
/// `sh`) than the sender's ledger shows it sent: data or ACKs.
fn orphans(rh: u32, receiver: &[[u32; 8]], sh: u32, sender: &[[u32; 8]]) -> usize {
    use multiverse_ebpf::{
        LEDGER_ACK_IN, LEDGER_ACK_OUT, LEDGER_FIN_IN, LEDGER_FIN_OUT, LEDGER_RCV, LEDGER_RST,
        LEDGER_SND,
    };
    let after = |a: u32, b: u32| (a.wrapping_sub(b) as i32) > 0;
    receiver
        .iter()
        .filter(|r| r[0] == sh)
        .filter(|r| {
            let flags = r[7];
            match sender
                .iter()
                .find(|s| s[0] == rh && s[1] == r[2] && s[2] == r[1])
            {
                None => {
                    flags & (LEDGER_RCV | LEDGER_ACK_IN) != 0
                        && flags & (LEDGER_FIN_IN | LEDGER_FIN_OUT | LEDGER_RST) == 0
                }
                Some(s) => {
                    (flags & LEDGER_RCV != 0 && (s[7] & LEDGER_SND == 0 || after(r[4], s[3])))
                        || (flags & LEDGER_ACK_IN != 0
                            && (s[7] & LEDGER_ACK_OUT == 0 || after(r[6], s[5])))
                }
            }
        })
        .count()
}

fn ip(args: &str) -> Result<()> {
    let status = Command::new("ip").args(args.split_whitespace()).status()?;
    ensure!(status.success(), "ip {args}: {status}");
    Ok(())
}

fn exchange(stream: &mut TcpStream, client: bool, seq: u64, sent: bool) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(6)))?;
    stream.set_write_timeout(Some(Duration::from_secs(6)))?;
    let mut payload = [0; 8];
    if client && !sent {
        stream.write_all(&seq.to_be_bytes())?;
    }
    stream.read_exact(&mut payload)?;
    if client {
        ensure!(payload == (!seq).to_be_bytes(), "reply mismatch for {seq}");
    } else {
        ensure!(payload == seq.to_be_bytes(), "request mismatch for {seq}");
        stream.write_all(&(!seq).to_be_bytes())?;
    }
    Ok(())
}

fn socket_cookie(stream: &TcpStream) -> Result<u64> {
    let mut cookie = 0u64;
    let mut len = size_of_val(&cookie) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_COOKIE,
            (&mut cookie as *mut u64).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure!(cookie != 0 && len as usize == size_of::<u64>());
    Ok(cookie)
}

fn process_ns() -> Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64)
}

fn retransmissions() -> Result<u64> {
    let text = fs::read_to_string("/proc/net/snmp")?;
    let mut tcp = text.lines().filter(|line| line.starts_with("Tcp:"));
    let i = tcp
        .next()
        .context("missing TCP header")?
        .split_whitespace()
        .position(|x| x == "RetransSegs")
        .context("no RetransSegs column")?;
    Ok(tcp
        .next()
        .and_then(|line| line.split_whitespace().nth(i))
        .context("missing TCP counters")?
        .parse()?)
}

// The same socket, veth pair, payload and exchange code in every mode. These
// measure end-to-end overhead including both Linux stacks and test processes.
fn sample(stream: &mut TcpStream, client: bool, mode: &str, base: u64) -> Result<()> {
    for n in 0..20 {
        exchange(stream, client, base + n, false)?;
    }
    let retrans = retransmissions()?;
    let cpu = process_ns()?;
    let mut rtt = [0u128; 200];
    for (i, elapsed) in rtt.iter_mut().enumerate() {
        let start = Instant::now();
        exchange(stream, client, base + 20 + i as u64, false)?;
        *elapsed = start.elapsed().as_nanos();
    }
    let expected = vec![0x5au8; 65_536];
    let mut data = vec![0u8; expected.len()];
    let start = Instant::now();
    for _ in 0..64 {
        if client {
            stream.write_all(&expected)?;
        } else {
            stream.read_exact(&mut data)?;
            ensure!(data == expected, "bulk transfer mismatch");
        }
    }
    exchange(stream, client, base + 220, false)?;
    let bulk_ns = start.elapsed().as_nanos();
    let cpu_ns = process_ns()? - cpu;
    if client {
        let delta = retransmissions()?
            .checked_sub(retrans)
            .context("counter reset")?;
        rtt.sort_unstable();
        println!(
            "NETNS mode={mode} samples={} min_ns={} median_ns={} mean_ns={} p95_ns={} max_ns={} bytes={} bulk_ns={bulk_ns} client_cpu_ns={cpu_ns} client_retrans={delta}",
            rtt.len(),
            rtt[0],
            rtt[99].midpoint(rtt[100]),
            rtt.iter().sum::<u128>() / 200,
            rtt[189],
            rtt[199],
            expected.len() * 64
        );
    }
    Ok(())
}

fn datagram(socket: &UdpSocket, value: u8, blocked: bool) -> Result<()> {
    socket.set_read_timeout(Some(if blocked {
        Duration::from_millis(200)
    } else {
        Duration::from_secs(3)
    }))?;
    ensure!(socket.send(&[value])? == 1);
    let mut buf = [0; 2];
    let read = socket.recv(&mut buf);
    if blocked {
        ensure!(
            matches!(read, Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut),
            "packet traversed a closed gate: {read:?}"
        );
    } else {
        ensure!(
            read? == 1 && buf[0] == value,
            "missing or unexpected datagram"
        );
    }
    Ok(())
}

fn reuse_port(stream: TcpStream, local: Ipv4Addr, peer: Ipv4Addr) -> Result<TcpStream> {
    let port = stream.local_addr()?.port();
    drop(stream);
    let output = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?
        .block_on(async {
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.bind((local, port).into())?;
            socket.connect((peer, 18101).into()).await?.into_std()
        })?;
    output.set_nonblocking(false)?;
    Ok(output)
}

// Fill the actual non-LRU kernel map, then cause a failed insertion through
// the TC packet path. Preserve every real socket while filling unused slots.
fn fill_flow_map(agent: &mut DaemonState, old_peer: Ipv4Addr) -> Result<()> {
    use multiverse_ebpf::{FlowKey, FlowVal};
    let ip = agent.verified_ip()?;
    agent
        .dataplane()?
        .set_config(DaemonState::config(ip, true))?;
    let mut snap = scan_proc_sockets(&agent.all_prefixes_set(), ip.octets()[3])?;
    for port in 0..=u16::MAX {
        if snap.flows.len() == FLOW_CAPACITY as usize {
            break;
        }
        snap.flows.insert(
            FlowKey {
                proto: 6,
                peer_host: 250,
                local_port: port,
                remote_port: 80u16.to_be(),
                pad: 0,
            },
            FlowVal::default(),
        );
    }
    let data = agent.dataplane()?;
    ensure!(data.seed_sockets(&snap)?.0 == FLOW_CAPACITY);
    snap.flows.insert(FlowKey::default(), FlowVal::default());
    ensure!(
        data.seed_sockets(&snap)
            .unwrap_err()
            .to_string()
            .contains("FLOW_MAP")
    );
    let before = data.error_counts()?;
    data.set_config(DaemonState::config(ip, false))?;
    let socket = UdpSocket::bind((ip, 0))?;
    ensure!(socket.send_to(&[1], (old_peer, 19100))? == 1);
    let deadline = Instant::now() + Duration::from_secs(2);
    while data.error_counts()?.0 == before.0 {
        ensure!(
            Instant::now() < deadline,
            "kernel map insertion failure was not counted"
        );
        thread::sleep(Duration::from_millis(10));
    }
    ensure!(data.flow_and_listener_counts()?.0 == FLOW_CAPACITY);
    Ok(())
}

#[test]
#[ignore = "requires isolated Linux network namespaces. Run tests/netns.sh"]
fn translated_tcp() -> Result<()> {
    let side = env::var("MV_TEST_SIDE")?;
    let dir = std::path::PathBuf::from(env::var("MV_TEST_DIR")?);
    ensure!(side == "client" || side == "server");
    ensure!(
        fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        "refusing to change the host network"
    );
    let client = side == "client";
    let (local, peer) = if client { (10, 11) } else { (11, 10) };
    let addr = |generation, host| Ipv4Addr::new(10, 64, generation, host);
    ensure!(netlink::get_primary_ipv4(PRIMARY_IF)? == Some(addr(1, local)));
    let udp = UdpSocket::bind((addr(1, local), 18102))?;
    udp.connect((addr(1, peer), 18102))?;
    let mut listeners = Vec::new();
    if !client {
        listeners.push(TcpListener::bind((addr(1, local), 18100))?);
        listeners.push(TcpListener::bind((Ipv4Addr::UNSPECIFIED, 18101))?);
        // Dual-stack, as Go servers such as kube-apiserver listen: accepted
        // IPv4 connections are IPv4-mapped rows of /proc/net/tcp6.
        listeners.push(TcpListener::bind((Ipv6Addr::UNSPECIFIED, 18103))?);
        // Inside the VXLAN overlay that tests/netns.sh set up.
        listeners.push(TcpListener::bind((Ipv4Addr::new(10, 42, 0, 2), 18104))?);
    }
    rendezvous(&dir, &side, "initial")?;
    let open = |generation, kind: usize| -> Result<TcpStream> {
        let stream = if client {
            TcpStream::connect_timeout(
                &(addr(generation, peer), [18100, 18101, 18103][kind]).into(),
                Duration::from_secs(6),
            )?
        } else {
            listeners[kind].accept()?.0
        };
        stream.set_nodelay(true)?;
        Ok(stream)
    };
    // Two simultaneous streams to one port, plus a wildcard-bound listener
    // and a dual-stack one.
    let mut streams = vec![open(1, 0)?, open(1, 0)?, open(1, 1)?, open(1, 2)?];
    // TCP between overlay addresses, as pod to pod across nodes: only the
    // outer VXLAN header is translated. No socket of this stream is in the
    // member scan, so it is kept apart from `streams`.
    let mut overlay = if client {
        TcpStream::connect_timeout(&"10.42.0.2:18104".parse()?, Duration::from_secs(6))?
    } else {
        listeners[3].accept()?.0
    };
    overlay.set_nodelay(true)?;
    exchange(&mut overlay, client, 90_000, false)?;
    for (i, stream) in streams.iter_mut().enumerate() {
        exchange(stream, client, i as u64, false)?;
    }
    sample(&mut streams[0], client, "native", 100)?;
    let mut agent = DaemonState::new();
    agent.ensure_initialized()?;
    rendezvous(&dir, &side, "attached")?;
    sample(&mut streams[0], client, "attached", 400)?;
    datagram(&udp, 10, false)?;
    // A one-sided barrier must stop both ingress and egress on that side.
    if client {
        agent
            .barrier
            .begin("oneside", 30_000, Instant::now())
            .map_err(anyhow::Error::msg)?;
        agent.prepare_for_capture()?;
    }
    rendezvous(&dir, &side, "oneside-gated")?;
    datagram(&udp, 11, true)?;
    rendezvous(&dir, &side, "oneside-silent")?;
    if client {
        agent.release(false)?;
    }
    rendezvous(&dir, &side, "oneside-released")?;
    datagram(&udp, 12, false)?;
    for generation in [2u8, 3] {
        let base = u64::from(generation) * 10_000;
        let tuples = streams
            .iter()
            .map(|s| Ok((s.local_addr()?, s.peer_addr()?, socket_cookie(s)?)))
            .collect::<Result<Vec<_>>>()?;
        rendezvous(&dir, &side, &format!("ready-{generation}"))?;
        agent
            .barrier
            .begin(&format!("cut-{generation}"), 30_000, Instant::now())
            .map_err(anyhow::Error::msg)?;
        let ((flows, bound), _) = agent.prepare_for_capture()?;
        ensure!(
            flows as usize == streams.len() + 1,
            "expected TCP streams and connected UDP, got {flows}"
        );
        // Both gates closed: the two ledgers are one instant of every stream.
        let gated = write_ledger(&agent, &dir, &format!("{side}-{generation}"))?;
        ensure!(bound == u32::from(!client));
        // Force the first poll to observe a one-hour jump. The lease is
        // invalid, but the captured gate must still protect address setup.
        let jumped = Instant::now() + Duration::from_secs(3600);
        ensure!(!agent.barrier.watchdog_due(jumped));
        ensure!(!agent.barrier.ready(jumped));
        agent.verify_gate()?;
        rendezvous(&dir, &side, &format!("gated-{generation}"))?;
        {
            let other = if client { "server" } else { "client" };
            let mine = read_ledger(&dir, &format!("{side}-{generation}"))?;
            let theirs = read_ledger(&dir, &format!("{other}-{generation}"))?;
            let both = mine
                .iter()
                .filter(|e| e[0] == u32::from(peer) && e[7] & 3 == 3)
                .count();
            // Only packets since the hooks attached are recorded. Before the
            // first switch only streams[0] has carried any.
            let expected = if generation == 2 { 1 } else { streams.len() };
            ensure!(
                both >= expected,
                "ledger tracks {both} of {expected} active streams"
            );
            ensure!(
                orphans(local.into(), &mine, peer.into(), &theirs) == 0,
                "a cut behind two closed gates was found inconsistent"
            );
        }
        // Leave one outstanding request during the switch. Other streams idle.
        if client {
            streams[0].write_all(&base.to_be_bytes())?;
        }
        rendezvous(&dir, &side, &format!("sent-{generation}"))?;
        ip(&format!(
            "addr del {}/24 dev eth0",
            addr(generation - 1, local)
        ))?;
        ip(&format!("addr add {}/24 dev eth0", addr(generation, local)))?;
        for old in 1..generation {
            ip(&format!(
                "route replace {}/32 via {} dev eth0",
                addr(old, peer),
                addr(generation, peer)
            ))?;
        }
        // This helper intentionally omits guest identity rotation.
        agent.handle_after_start_from_point()?;
        agent.verify_gate()?;
        ensure!(
            agent.restored.as_ref().map(|r| &r.0) == Some(&gated),
            "restore read another ledger than the cut"
        );
        ensure!(agent.barrier.epoch().is_none());
        ensure!(agent.fork_generation == u32::from(generation - 1));
        rendezvous(&dir, &side, &format!("restored-{generation}"))?;
        for (i, stream) in streams.iter_mut().enumerate() {
            ensure!(
                (
                    stream.local_addr()?,
                    stream.peer_addr()?,
                    socket_cookie(stream)?
                ) == tuples[i]
            );
            for seq in 0..100 {
                exchange(
                    stream,
                    client,
                    base + i as u64 * 100 + seq,
                    i == 0 && seq == 0,
                )?;
            }
        }
        datagram(&udp, generation, false)?;
        // Small segments are the ones a VXLAN device sends with a final
        // outer checksum over an inner checksum left to the device.
        for seq in 0..20 {
            exchange(&mut overlay, client, base + 3000 + seq, false)?;
        }
        if generation == 2 {
            sample(&mut streams[0], client, "translated", base + 2000)?;
        }
        for kind in 0..2 {
            let mut stream = open(generation, kind)?;
            exchange(&mut stream, client, base + 1000 + kind as u64, false)?;
            streams.push(stream);
        }
        let data = agent.dataplane()?;
        ensure!(data.error_counts()? == (0, 0));
        ensure!(
            data.read_stats()?
                .iter()
                .any(|(host, stat)| *host == u32::from(peer)
                    && stat.tx_rewritten > 0
                    && stat.rx_rewritten > 0)
        );
    }
    // Retire a gen-1 socket. Reuse the same ports and host octets with
    // gen-3 addresses and a wildcard listener, without another checkpoint.
    let mut retired = streams.remove(2);
    let old_cookie = socket_cookie(&retired)?;
    retired.shutdown(Shutdown::Write)?;
    ensure!(retired.read(&mut [0])? == 0);
    rendezvous(&dir, &side, "retired")?;
    let mut fresh = if client {
        reuse_port(retired, addr(3, local), addr(3, peer))?
    } else {
        drop(retired);
        open(3, 1)?
    };
    ensure!(fresh.local_addr()?.ip() == addr(3, local));
    ensure!(fresh.peer_addr()?.ip() == addr(3, peer));
    ensure!(socket_cookie(&fresh)? != old_cookie);
    exchange(&mut fresh, client, 40000, false)?;
    // Restart the listener on the new IP while the old LISTEN_MAP still
    // contains the pinned gen-1 address. Accepted streams remain open.
    drop(listeners);
    let rebound = if client {
        None
    } else {
        Some(TcpListener::bind((addr(3, local), 18100))?)
    };
    rendezvous(&dir, &side, "rebound")?;
    let mut restarted = match rebound {
        Some(listener) => listener.accept()?.0,
        None => TcpStream::connect_timeout(&(addr(3, peer), 18100).into(), Duration::from_secs(5))?,
    };
    ensure!(restarted.local_addr()?.ip() == addr(3, local));
    exchange(&mut restarted, client, 40001, false)?;
    // Verify that IPv4 UDP zero checksums remain disabled after translation.
    let enabled = 1i32;
    let rc = unsafe {
        libc::setsockopt(
            udp.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NO_CHECK,
            (&enabled as *const i32).cast(),
            size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    rendezvous(&dir, &side, "unchecked-udp")?;
    datagram(&udp, 4, false)?;
    ensure!(agent.dataplane()?.error_counts()? == (0, 0));

    // --- Grey-failure eBPF engine proofs on live native & translated sockets ---
    // 1. Directional port-scoped partition: block port 18102 (UDP) while TCP 18100/18101 keep flowing!
    rendezvous(&dir, &side, "chaos-port-start")?;
    if client {
        agent.dataplane()?.set_chaos_rules(
            &[(
                ChaosKey {
                    peer_host: peer,
                    direction: DIR_EGRESS,
                    port: 18102u16.to_be(),
                },
                ChaosRule {
                    drop_ppm: 1_000_000,
                    flags: CHAOS_FLAG_ENABLED,
                    flap_period_ms: 0,
                    flap_down_ms: 0,
                    trigger_after_pkts: 0,
                    seen_pkts: 0,
                },
            )],
            true,
        )?;
    }
    rendezvous(&dir, &side, "chaos-port-active")?;
    if client {
        datagram(&udp, 77, true)?;
    }
    // Preserved Gen-0 TCP stream on port 18100 MUST remain completely unaffected!
    exchange(&mut streams[0], client, 41001, false)?;
    rendezvous(&dir, &side, "chaos-port-done")?;
    if client {
        agent.dataplane()?.clear_chaos()?;
    }

    // 2. Trigger-after-N packets: pass first 2 UDP packets, then block packet #3!
    rendezvous(&dir, &side, "chaos-aftern-start")?;
    if client {
        agent.dataplane()?.set_chaos_rules(
            &[(
                ChaosKey {
                    peer_host: peer,
                    direction: DIR_EGRESS,
                    port: 18102u16.to_be(),
                },
                ChaosRule {
                    drop_ppm: 1_000_000,
                    flags: CHAOS_FLAG_ENABLED | CHAOS_FLAG_AFTER_N,
                    flap_period_ms: 0,
                    flap_down_ms: 0,
                    trigger_after_pkts: 2,
                    seen_pkts: 0,
                },
            )],
            true,
        )?;
        datagram(&udp, 81, false)?;
        datagram(&udp, 82, false)?;
        datagram(&udp, 83, true)?;
        agent.dataplane()?.clear_chaos()?;
    } else {
        // Echo the 2 permitted datagrams back to the client.
        udp.set_read_timeout(Some(Duration::from_secs(3)))?;
        for expected in [81u8, 82u8] {
            let mut b = [0u8; 2];
            ensure!(udp.recv(&mut b)? == 1 && b[0] == expected);
            ensure!(udp.send(&[expected])? == 1);
        }
    }
    rendezvous(&dir, &side, "chaos-aftern-done")?;

    // 3. Periodic link flapping (CHAOS_FLAG_FLAP): cycle 600ms with 300ms down window.
    // Over 1.6s we must observe BOTH blocked packets AND passed packets!
    rendezvous(&dir, &side, "chaos-flap-start")?;
    if client {
        agent.dataplane()?.set_chaos_rules(
            &[(
                ChaosKey {
                    peer_host: peer,
                    direction: DIR_EGRESS,
                    port: 18102u16.to_be(),
                },
                ChaosRule {
                    drop_ppm: 1_000_000,
                    flags: CHAOS_FLAG_ENABLED | CHAOS_FLAG_FLAP,
                    flap_period_ms: 600,
                    flap_down_ms: 300,
                    trigger_after_pkts: 0,
                    seen_pkts: 0,
                },
            )],
            true,
        )?;
        udp.set_read_timeout(Some(Duration::from_millis(80)))?;
        let mut saw_ok = false;
        let mut saw_drop = false;
        let deadline = Instant::now() + Duration::from_millis(1600);
        let mut seq = 100u8;
        while Instant::now() < deadline && !(saw_ok && saw_drop) {
            seq = seq.wrapping_add(1);
            let _ = udp.send(&[seq]);
            let mut b = [0u8; 2];
            match udp.recv(&mut b) {
                Ok(1) => saw_ok = true,
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    saw_drop = true;
                }
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            }
            thread::sleep(Duration::from_millis(50));
        }
        agent.dataplane()?.clear_chaos()?;
        ensure!(
            saw_ok && saw_drop,
            "flap must exhibit both pass and drop phases (ok={saw_ok}, drop={saw_drop})"
        );
    } else {
        udp.set_read_timeout(Some(Duration::from_millis(100)))?;
        let stop = dir.join("client.chaos-flap-done");
        let until = Instant::now() + Duration::from_secs(6);
        while !stop.exists() && Instant::now() < until {
            let mut b = [0u8; 2];
            if let Ok(1) = udp.recv(&mut b) {
                let _ = udp.send(&[b[0]]);
            }
        }
    }
    rendezvous(&dir, &side, "chaos-flap-done")?;

    // 4. Surgical in-kernel TCP RST injection on a LIVE translated Gen-0 socket!
    // Remove streams[1] (Gen-0 translated TCP stream to port 18100), arm CHAOS_FLAG_TCP_RST
    // on client egress to port 18100, and verify server sees immediate ECONNRESET!
    let mut victim = streams.remove(1);
    rendezvous(&dir, &side, "chaos-rst-start")?;
    if client {
        agent.dataplane()?.set_chaos_rules(
            &[(
                ChaosKey {
                    peer_host: peer,
                    direction: DIR_EGRESS,
                    port: 18100u16.to_be(),
                },
                ChaosRule {
                    drop_ppm: 1_000_000,
                    flags: CHAOS_FLAG_ENABLED | CHAOS_FLAG_TCP_RST,
                    flap_period_ms: 0,
                    flap_down_ms: 0,
                    trigger_after_pkts: 0,
                    seen_pkts: 0,
                },
            )],
            true,
        )?;
        // Trigger one packet on the translated Gen-0 stream: eBPF rewrites IP + flags to RST|ACK + L4 csum!
        victim.write_all(&0xDEAD_BEEFu64.to_be_bytes())?;
    } else {
        victim.set_read_timeout(Some(Duration::from_secs(4)))?;
        let mut buf = [0u8; 8];
        let res = victim.read(&mut buf);
        ensure!(
            matches!(res, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "expected immediate ECONNRESET from eBPF TCP RST injection, got {res:?}"
        );
    }
    rendezvous(&dir, &side, "chaos-rst-done")?;
    if client {
        agent.dataplane()?.clear_chaos()?;
    }
    drop(victim);

    // A cut taken one side at a time, with traffic in between, must be
    // caught: the server's ledger holds requests the client's never sent.
    rendezvous(&dir, &side, "apart-start")?;
    if client {
        agent
            .barrier
            .begin("apart-client", 30_000, Instant::now())
            .map_err(anyhow::Error::msg)?;
        agent.prepare_for_capture()?;
        write_ledger(&agent, &dir, "client-apart")?;
        agent.release(false)?;
    }
    rendezvous(&dir, &side, "apart-client-cut")?;
    for n in 0..20 {
        exchange(&mut streams[0], client, 42_000 + n, false)?;
    }
    rendezvous(&dir, &side, "apart-traffic")?;
    if !client {
        agent
            .barrier
            .begin("apart-server", 30_000, Instant::now())
            .map_err(anyhow::Error::msg)?;
        agent.prepare_for_capture()?;
        write_ledger(&agent, &dir, "server-apart")?;
        agent.release(false)?;
    }
    rendezvous(&dir, &side, "apart-server-cut")?;
    let early = read_ledger(&dir, "client-apart")?;
    let late = read_ledger(&dir, "server-apart")?;
    let caught = orphans(11, &late, 10, &early);
    ensure!(caught > 0, "a staggered cut was not caught");
    ensure!(
        orphans(10, &early, 11, &late) == 0,
        "the earlier side cannot be ahead"
    );
    if client {
        println!("NETNS ledger gated_cuts=consistent apart_cut_orphans={caught}");
    }

    ensure!(agent.dataplane()?.error_counts()? == (0, 0));
    rendezvous(&dir, &side, "before-capacity")?;
    if client {
        fill_flow_map(&mut agent, addr(1, peer))?;
    }
    rendezvous(&dir, &side, "after-capacity")?;
    exchange(&mut streams[0], client, 40002, false)?;
    rendezvous(&dir, &side, "done")
}
