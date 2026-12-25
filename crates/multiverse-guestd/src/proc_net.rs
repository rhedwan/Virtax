use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Error, ErrorKind};
use std::net::Ipv4Addr;

use multiverse_ebpf::{FlowKey, FlowVal, ListenKey};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SocketSnapshot {
    pub flows: HashMap<FlowKey, FlowVal>,
    pub listeners: HashMap<ListenKey, u32>,
    /// Ports with a wildcard (0.0.0.0 or dual-stack ::) listener, across tables.
    pub wildcard: HashSet<ListenKey>,
}

impl SocketSnapshot {
    /// These sockets plus eth0 tuples known only from conntrack. A tuple
    /// must agree with a socket that has the same key.
    pub fn with_flows(&self, extra: &HashMap<FlowKey, FlowVal>) -> io::Result<Self> {
        let mut out = self.clone();
        for (key, value) in extra {
            if out
                .flows
                .insert(*key, *value)
                .is_some_and(|old| old != *value)
            {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("conntrack and a socket disagree on {key:?}"),
                ));
            }
        }
        Ok(out)
    }

    fn check_local_host(&self, host: u8) -> io::Result<()> {
        for addr in self
            .listeners
            .values()
            .copied()
            .chain(self.flows.values().map(|flow| flow.sock_local_ip))
        {
            let ip = be_u32_to_ipv4(addr);
            if ip.octets()[3] != host {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("unsupported local address {ip}, expected host octet {host}"),
                ));
            }
        }
        Ok(())
    }
}

/// Convert a `/proc/net/{tcp,udp}` IPv4 hex field (host-endian u32 on x86_64)
/// into an `Ipv4Addr` and its network-byte-order `u32` (stored as u32::from_ne_bytes(octets)).
pub fn parse_proc_ipv4(hex: &str) -> Option<(Ipv4Addr, u32)> {
    let raw = u32::from_str_radix(hex, 16).ok()?;
    let octets = raw.to_ne_bytes();
    let ip = Ipv4Addr::from(octets);
    let ip_be = u32::from_ne_bytes(octets);
    Some((ip, ip_be))
}

pub fn ipv4_to_be_u32(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}

pub fn ipv4_prefix_be(ip: Ipv4Addr) -> u32 {
    let [a, b, c, _] = ip.octets();
    u32::from_ne_bytes([a, b, c, 0])
}

pub fn be_u32_to_ipv4(v: u32) -> Ipv4Addr {
    Ipv4Addr::from(v.to_ne_bytes())
}

pub fn scan_proc_sockets(valid_prefixes_be: &HashSet<u32>, host: u8) -> io::Result<SocketSnapshot> {
    let mut snap = SocketSnapshot::default();
    for (path, proto) in [
        ("/proc/net/tcp", IPPROTO_TCP),
        ("/proc/net/udp", IPPROTO_UDP),
        ("/proc/net/tcp6", IPPROTO_TCP),
        ("/proc/net/udp6", IPPROTO_UDP),
    ] {
        let text = read_table(path)?;
        parse_table(&text, proto, valid_prefixes_be, &mut snap)
            .map_err(|e| Error::new(e.kind(), format!("parse {path}: {e}")))?;
    }
    snap.check_local_host(host)?;
    Ok(snap)
}

fn endpoint(value: &str) -> Option<Option<(Ipv4Addr, u32, u16)>> {
    let (addr, port) = value.split_once(':')?;
    if port.len() != 4 || !addr.is_ascii() {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?.to_be();
    let v4 = match addr.len() {
        8 => addr,
        32 => match ipv4_in_ipv6(addr)? {
            Some(v4) => v4,
            None => return Some(None),
        },
        _ => return None,
    };
    let (ip, be) = parse_proc_ipv4(v4)?;
    Some(Some((ip, be, port)))
}

/// The IPv4 part of a `/proc/net/{tcp6,udp6}` address: an IPv4-mapped
/// address (`::ffff:a.b.c.d`, an IPv4 peer of a dual-stack socket), or `::`
/// (a dual-stack wildcard) as `0.0.0.0`. None for other IPv6 addresses.
/// The rows hold four host-endian u32 words, as the IPv4 tables hold one.
fn ipv4_in_ipv6(hex: &str) -> Option<Option<&str>> {
    let word = |i: usize| -> Option<[u8; 4]> {
        let raw = u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).ok()?;
        Some(raw.to_ne_bytes())
    };
    let words = [word(0)?, word(1)?, word(2)?, word(3)?];
    let mapped = words[2] == [0, 0, 0xff, 0xff];
    let unspecified = words[2] == [0; 4] && words[3] == [0; 4];
    Some((words[0] == [0; 4] && words[1] == [0; 4] && (mapped || unspecified)).then(|| &hex[24..]))
}

/// Read a socket table. The IPv6 tables may be missing when IPv6 is off.
fn read_table(path: &str) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == ErrorKind::NotFound && path.ends_with('6') => {
            Ok(String::from("local_address\n"))
        }
        other => other.map_err(|e| Error::new(e.kind(), format!("read {path}: {e}"))),
    }
}

/// Ledger keys of every TCP socket the kernel still has in any state but
/// LISTEN, TIME_WAIT included. Keys alias across peers with the same host
/// octet, which only keeps more entries.
pub fn live_tcp_keys() -> io::Result<HashSet<FlowKey>> {
    let mut keys = parse_live_tcp(&read_table("/proc/net/tcp")?)?;
    keys.extend(parse_live_tcp(&read_table("/proc/net/tcp6")?)?);
    Ok(keys)
}

fn parse_live_tcp(content: &str) -> io::Result<HashSet<FlowKey>> {
    let mut rows = content.lines();
    if !rows.next().is_some_and(|h| h.contains("local_address")) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "missing socket table header",
        ));
    }
    let mut keys = HashSet::new();
    for (i, line) in rows.enumerate() {
        let malformed = || {
            Error::new(
                ErrorKind::InvalidData,
                format!("malformed socket row {}", i + 2),
            )
        };
        let mut cols = line.split_whitespace().skip(1);
        let local = cols.next().and_then(endpoint).ok_or_else(malformed)?;
        let remote = cols.next().and_then(endpoint).ok_or_else(malformed)?;
        let state =
            u8::from_str_radix(cols.next().ok_or_else(malformed)?, 16).map_err(|_| malformed())?;
        let (Some((_, _, local_port)), Some((remote_ip, _, remote_port))) = (local, remote) else {
            continue; // an IPv6 peer
        };
        if state == 0x0a {
            continue;
        }
        keys.insert(FlowKey {
            proto: IPPROTO_TCP,
            peer_host: remote_ip.octets()[3],
            local_port,
            remote_port,
            pad: 0,
        });
    }
    Ok(keys)
}

fn parse_table(
    content: &str,
    proto: u8,
    prefixes: &HashSet<u32>,
    out: &mut SocketSnapshot,
) -> io::Result<()> {
    let mut rows = content.lines();
    if !rows.next().is_some_and(|h| h.contains("local_address")) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "missing socket table header",
        ));
    }
    for (i, line) in rows.enumerate() {
        let malformed = || {
            Error::new(
                ErrorKind::InvalidData,
                format!("malformed socket row {}", i + 2),
            )
        };
        let mut cols = line.split_whitespace().skip(1);
        let local = cols.next().and_then(endpoint).ok_or_else(malformed)?;
        let remote = cols.next().and_then(endpoint).ok_or_else(malformed)?;
        let state =
            u8::from_str_radix(cols.next().ok_or_else(malformed)?, 16).map_err(|_| malformed())?;
        let (
            Some((local_ip, sock_local_ip, local_port)),
            Some((remote_ip, sock_remote_ip, remote_port)),
        ) = (local, remote)
        else {
            continue; // an IPv6 socket or peer
        };
        let local = prefixes.contains(&ipv4_prefix_be(local_ip));
        if (proto == IPPROTO_TCP && state == 0x0a)
            || (proto == IPPROTO_UDP && remote_ip.is_unspecified())
        {
            let key = ListenKey {
                proto,
                local_port,
                pad: 0,
            };
            if local_ip.is_unspecified() {
                out.wildcard.insert(key);
            } else if local
                && out
                    .listeners
                    .insert(key, sock_local_ip)
                    .is_some_and(|old| old != sock_local_ip)
            {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("ambiguous IP-bound listeners {key:?}"),
                ));
            }
            continue;
        }
        // TIME_WAIT and CLOSE must not shadow a reused four-tuple. Both ends
        // must be peers. An external host with the same last octet would alias
        // the compressed key and redirect unrelated traffic.
        if (proto == IPPROTO_TCP && matches!(state, 0x06 | 0x07))
            || !local
            || !prefixes.contains(&ipv4_prefix_be(remote_ip))
        {
            continue;
        }
        let key = FlowKey {
            proto,
            peer_host: remote_ip.octets()[3],
            local_port,
            remote_port,
            pad: 0,
        };
        let value = FlowVal {
            sock_local_ip,
            sock_remote_ip,
        };
        if out.flows.insert(key, value).is_some_and(|old| old != value) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("ambiguous projected socket tuple {key:?}"),
            ));
        }
    }
    if out.wildcard.iter().any(|k| out.listeners.contains_key(k)) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "wildcard and IP-bound listeners share a port",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_little_endian_ipv4() {
        let (ip, be) = parse_proc_ipv4("0A01400A").unwrap();
        assert_eq!(ip, Ipv4Addr::new(10, 64, 1, 10));
        assert_eq!(be, ipv4_to_be_u32(Ipv4Addr::new(10, 64, 1, 10)));
        assert_eq!(
            be_u32_to_ipv4(ipv4_prefix_be(ip)),
            Ipv4Addr::new(10, 64, 1, 0)
        );
    }

    #[test]
    fn scans_established_and_listening_sockets() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0A01400A:1B58 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100
   1: 0A01400A:A112 0B01400A:1B58 01 00000000:00000000 00:00000000 00000000     0        0 101
";
        let mut prefixes = HashSet::new();
        prefixes.insert(ipv4_prefix_be(Ipv4Addr::new(10, 64, 1, 10)));
        let mut snap = SocketSnapshot::default();
        parse_table(sample, IPPROTO_TCP, &prefixes, &mut snap).unwrap();
        assert_eq!(snap.listeners.len(), 1);
        assert_eq!(
            u16::from_be(snap.listeners.keys().next().unwrap().local_port),
            7000
        );
        assert_eq!(snap.flows.len(), 1);
        assert_eq!(snap.flows.keys().next().unwrap().peer_host, 11);
        assert_eq!(
            u16::from_be(snap.flows.keys().next().unwrap().local_port),
            0xA112
        );
        assert_eq!(
            u16::from_be(snap.flows.keys().next().unwrap().remote_port),
            7000
        );
    }

    fn table(rows: &str) -> io::Result<SocketSnapshot> {
        let prefixes = HashSet::from([
            ipv4_prefix_be(Ipv4Addr::new(10, 64, 1, 0)),
            ipv4_prefix_be(Ipv4Addr::new(10, 64, 2, 0)),
        ]);
        let mut snap = SocketSnapshot::default();
        parse_table(
            &format!("sl local_address rem_address st\n{rows}"),
            IPPROTO_TCP,
            &prefixes,
            &mut snap,
        )?;
        Ok(snap)
    }

    #[test]
    fn simultaneous_flows_ignore_external_and_timewait() {
        let snap = table(
            "0: 0A01400A:A111 0B01400A:1B58 01
1: 0A01400A:A112 0B01400A:1B58 01
2: 0A01400A:A111 0B0200C0:1B58 01
3: 0A02400A:A111 0B02400A:1B58 06
4: 00000000:1B58 00000000:0000 0A",
        )
        .unwrap();
        assert_eq!(snap.flows.len(), 2);
        assert!(snap.listeners.is_empty());
    }

    #[test]
    fn ambiguous_projected_flows_fail_closed() {
        assert!(
            table(
                "0: 0A01400A:A111 0B01400A:1B58 01
1: 0A02400A:A111 0B02400A:1B58 01"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_unexpected_host_aliases() {
        let listeners = table("0: 0F01400A:1B58 00000000:0000 0A").unwrap();
        assert!(listeners.check_local_host(10).is_err());
        assert!(listeners.check_local_host(15).is_ok());
        let flows = table("0: 0F01400A:1B58 0B01400A:1B58 01").unwrap();
        assert!(flows.check_local_host(10).is_err());
    }

    #[test]
    fn udp_bound_connected_and_external() {
        let mut snap = SocketSnapshot::default();
        parse_table(
            "sl local_address rem_address st\n\
             0: 0A01400A:0042 00000000:0000 07\n\
             1: 0A01400A:00FF 0B01400A:0001 01\n\
             2: 0A01400A:00FF 0B0200C0:0001 01",
            IPPROTO_UDP,
            &HashSet::from([ipv4_prefix_be(Ipv4Addr::new(10, 64, 1, 0))]),
            &mut snap,
        )
        .unwrap();
        assert_eq!(snap.listeners.len(), 1);
        assert_eq!(snap.flows.len(), 1);
        let key = snap.flows.keys().next().unwrap();
        assert_eq!(
            (key.proto, key.peer_host, u16::from_be(key.local_port)),
            (17, 11, 255)
        );
    }

    #[test]
    fn live_keys_keep_time_wait_and_skip_listeners() {
        let keys = parse_live_tcp(
            "sl local_address rem_address st\n\
             0: 0A01400A:1B58 00000000:0000 0A\n\
             1: 0A01400A:A112 0B01400A:1B58 01\n\
             2: 0A01400A:A113 0C01400A:1B58 06",
        )
        .unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().any(|k| k.peer_host == 12));
        assert!(parse_live_tcp("").is_err());
    }

    #[test]
    fn rejects_ambiguous_listeners_and_malformed_rows() {
        assert!(
            table(
                "0: 0A01400A:1B58 00000000:0000 0A
1: 0A02400A:1B58 00000000:0000 0A"
            )
            .is_err()
        );
        assert!(
            table(
                "0: 0A01400A:1B58 00000000:0000 0A
1: 00000000:1B58 00000000:0000 0A"
            )
            .is_err()
        );
        assert!(table("0: 0A01400A:1B58 wrong 0A").is_err());
        assert!(
            parse_table(
                "",
                IPPROTO_UDP,
                &HashSet::new(),
                &mut SocketSnapshot::default()
            )
            .is_err()
        );
    }

    // ::ffff:10.64.1.10 and ::ffff:10.64.1.11 as /proc/net/tcp6 prints them.
    const V6_SELF: &str = "0000000000000000FFFF00000A01400A";
    const V6_PEER: &str = "0000000000000000FFFF00000B01400A";
    const V6_ANY: &str = "00000000000000000000000000000000";

    #[test]
    fn dual_stack_sockets_count_as_ipv4() {
        let snap = table(&format!(
            "0: {V6_ANY}:192B {V6_ANY}:0000 0A
1: {V6_SELF}:192B {V6_PEER}:B834 01
2: 00000000000000000000000001000000:1F90 00000000000000000000000001000000:A000 01
3: 000080FE00000000FF005450E1A7FE06:1F90 000080FE00000000FF005450E1A8FE06:A001 01"
        ))
        .unwrap();
        // The accepted IPv4 connection of a dual-stack listener on :6443.
        assert_eq!(snap.flows.len(), 1);
        let (key, value) = snap.flows.iter().next().unwrap();
        assert_eq!(key.peer_host, 11);
        assert_eq!(u16::from_be(key.local_port), 6443);
        assert_eq!(u16::from_be(key.remote_port), 0xB834);
        let self_ip = ipv4_to_be_u32(Ipv4Addr::new(10, 64, 1, 10));
        assert_eq!(value.sock_local_ip, self_ip);
        // `::` is a wildcard, so it is no IP-bound listener and conflicts
        // with one on the same port. ::1 and link-local rows are skipped.
        assert!(snap.listeners.is_empty());
        assert_eq!(snap.wildcard.len(), 1);
        assert!(
            table(&format!(
                "0: {V6_ANY}:192B {V6_ANY}:0000 0A
1: 0A01400A:192B 00000000:0000 0A"
            ))
            .is_err()
        );
        let keys = parse_live_tcp(&format!(
            "sl local_address rem_address st\n0: {V6_SELF}:192B {V6_PEER}:B834 01\n"
        ))
        .unwrap();
        assert_eq!(keys.len(), 1);
        assert!(table(&format!("0: {V6_SELF}:192B {}:0000 01", &V6_PEER[..30])).is_err());
    }
}
