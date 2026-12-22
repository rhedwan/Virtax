use std::collections::HashSet;
use std::fs;
use std::net::Ipv4Addr;

use multiverse_ebpf::{FlowKey, FlowVal, ListenKey};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

#[derive(Debug, Default)]
pub struct SocketSnapshot {
    pub flows: Vec<(FlowKey, FlowVal)>,
    pub listeners: Vec<(ListenKey, u32)>,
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

pub fn scan_proc_sockets(valid_prefixes_be: &HashSet<u32>) -> SocketSnapshot {
    let mut snap = SocketSnapshot::default();
    if let Ok(tcp) = fs::read_to_string("/proc/net/tcp") {
        parse_table(&tcp, IPPROTO_TCP, valid_prefixes_be, &mut snap);
    }
    if let Ok(udp) = fs::read_to_string("/proc/net/udp") {
        parse_table(&udp, IPPROTO_UDP, valid_prefixes_be, &mut snap);
    }
    snap
}

fn parse_table(
    content: &str,
    proto: u8,
    valid_prefixes_be: &HashSet<u32>,
    out: &mut SocketSnapshot,
) {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Some((l_ip_hex, l_port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Some((r_ip_hex, r_port_hex)) = cols[2].split_once(':') else {
            continue;
        };
        let Ok(state) = u8::from_str_radix(cols[3], 16) else {
            continue;
        };
        let Some((local_ip, local_ip_be)) = parse_proc_ipv4(l_ip_hex) else {
            continue;
        };
        let Some((remote_ip, remote_ip_be)) = parse_proc_ipv4(r_ip_hex) else {
            continue;
        };
        let Ok(local_port) = u16::from_str_radix(l_port_hex, 16) else {
            continue;
        };
        let Ok(remote_port) = u16::from_str_radix(r_port_hex, 16) else {
            continue;
        };

        let local_prefix = ipv4_prefix_be(local_ip);
        let remote_prefix = ipv4_prefix_be(remote_ip);

        // IP-bound listener (TCP_LISTEN = 0x0A, or unconnected UDP bound to a specific cluster IP)
        let is_listener = (proto == IPPROTO_TCP && state == 0x0A)
            || (proto == IPPROTO_UDP && remote_ip == Ipv4Addr::UNSPECIFIED);
        if is_listener {
            if local_ip != Ipv4Addr::UNSPECIFIED
                && local_ip != Ipv4Addr::LOCALHOST
                && valid_prefixes_be.contains(&local_prefix)
            {
                out.listeners.push((
                    ListenKey {
                        proto,
                        pad: 0,
                        local_port: local_port.to_be(),
                    },
                    local_ip_be,
                ));
            }
            continue;
        }

        // Skip TCP_CLOSE (0x07) or unspecified remote
        if (proto == IPPROTO_TCP && state == 0x07) || remote_ip == Ipv4Addr::UNSPECIFIED {
            continue;
        }

        // Track any flow whose remote or local endpoint belongs to our cluster branch prefixes
        if valid_prefixes_be.contains(&remote_prefix) || valid_prefixes_be.contains(&local_prefix) {
            if remote_ip == Ipv4Addr::LOCALHOST || local_ip == Ipv4Addr::LOCALHOST {
                continue;
            }
            let peer_host = remote_ip.octets()[3];
            out.flows.push((
                FlowKey {
                    proto,
                    peer_host,
                    local_port: local_port.to_be(),
                    remote_port: remote_port.to_be(),
                    pad: 0,
                },
                FlowVal {
                    sock_local_ip: local_ip_be,
                    sock_remote_ip: remote_ip_be,
                },
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_little_endian_ipv4() {
        let (ip, be) = parse_proc_ipv4("0A01400A").unwrap();
        assert_eq!(ip, Ipv4Addr::new(10, 64, 1, 10));
        assert_eq!(be, ipv4_to_be_u32(Ipv4Addr::new(10, 64, 1, 10)));
        assert_eq!(be_u32_to_ipv4(ipv4_prefix_be(ip)), Ipv4Addr::new(10, 64, 1, 0));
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
        parse_table(sample, IPPROTO_TCP, &prefixes, &mut snap);
        assert_eq!(snap.listeners.len(), 1);
        assert_eq!(u16::from_be(snap.listeners[0].0.local_port), 7000);
        assert_eq!(snap.flows.len(), 1);
        assert_eq!(snap.flows[0].0.peer_host, 11);
        assert_eq!(u16::from_be(snap.flows[0].0.local_port), 0xA112);
        assert_eq!(u16::from_be(snap.flows[0].0.remote_port), 7000);
    }
}
