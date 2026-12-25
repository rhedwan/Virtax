//! Conntrack over ctnetlink (NETLINK_NETFILTER). The guest kernel has
//! CONFIG_NF_CT_NETLINK but no /proc/net/nf_conntrack, and no BTF for
//! conntrack kfuncs, so this is the only way to read and write the table.
//!
//! Why a fork needs it: a pod's connection to another member VM has no socket
//! in the node's network namespace. Its eth0 tuple exists only as a conntrack
//! NAT binding. When Virtax gives eth0 the fork's address, Linux deletes every
//! binding that was masqueraded to the old address, and the pod's next packet
//! gets a new source port. So the capture saves those bindings, the fork
//! creates them again before its gate opens, and both seed FLOW_MAP with the
//! eth0 tuple of every member connection that conntrack knows.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{Context, Result, anyhow, bail, ensure};
use multiverse_ebpf::{FlowKey, FlowVal};

use crate::proc_net::{ipv4_prefix_be, ipv4_to_be_u32};

const NETLINK_NETFILTER: i32 = 12;
const CT_NEW: u16 = 1 << 8; // NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_NEW
const CT_GET: u16 = 1 << 8 | 1;
const CT_DELETE: u16 = 1 << 8 | 2;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
const CTA_PROTOINFO: u16 = 4;
const CTA_NAT_SRC: u16 = 6;
const CTA_TIMEOUT: u16 = 7;
const CTA_MARK: u16 = 8;
const CTA_NAT_DST: u16 = 13;
const CTA_ZONE: u16 = 18;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;
const CTA_PROTOINFO_TCP_WSCALE_ORIGINAL: u16 = 2;
const CTA_PROTOINFO_TCP_WSCALE_REPLY: u16 = 3;
const CTA_PROTOINFO_TCP_FLAGS_ORIGINAL: u16 = 4;
const CTA_PROTOINFO_TCP_FLAGS_REPLY: u16 = 5;
const CTA_NAT_V4_MINIP: u16 = 1;
const CTA_NAT_V4_MAXIP: u16 = 2;
const CTA_NAT_PROTO: u16 = 3;
const CTA_PROTONAT_PORT_MIN: u16 = 1;
const CTA_PROTONAT_PORT_MAX: u16 = 2;

pub const IPS_SEEN_REPLY: u32 = 1 << 1;
pub const IPS_ASSURED: u32 = 1 << 2;
pub const IPS_CONFIRMED: u32 = 1 << 3;
pub const IPS_SRC_NAT: u32 = 1 << 4;
pub const IPS_DST_NAT: u32 = 1 << 5;
const IPS_DYING: u32 = 1 << 9;
const IPS_TEMPLATE: u32 = 1 << 11;
const IPS_UNTRACKED: u32 = 1 << 12;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
/// TCP_CONNTRACK_SYN_RECV ..= TCP_CONNTRACK_LAST_ACK: open in both directions.
const TCP_OPEN_STATES: std::ops::RangeInclusive<u8> = 2..=6;
/// A re-created entry lives at least this long; its next packet refreshes it.
const MIN_TIMEOUT_S: u32 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tuple {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
}

impl Tuple {
    fn inverted(&self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            proto: self.proto,
            sport: self.dport,
            dport: self.sport,
        }
    }
}

impl fmt::Display for Tuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let proto = if self.proto == IPPROTO_TCP {
            "tcp"
        } else {
            "udp"
        };
        write!(
            f,
            "{proto} {}:{} -> {}:{}",
            self.src, self.sport, self.dst, self.dport
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInfo {
    pub state: u8,
    pub wscale: [u8; 2],
    pub flags: [u8; 2],
}

/// One IPv4 TCP or UDP conntrack entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub orig: Tuple,
    pub reply: Tuple,
    pub status: u32,
    pub timeout: u32,
    pub mark: u32,
    pub zone: u16,
    pub tcp: Option<TcpInfo>,
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} reply {}]", self.orig, self.reply)
    }
}

/// The member prefixes (current and ancestral, network order) and this VM's
/// host octet, as the socket scan sees them.
pub struct View<'a> {
    pub prefixes: &'a HashSet<u32>,
    pub host: u8,
}

impl View<'_> {
    fn member(&self, ip: Ipv4Addr) -> bool {
        self.prefixes.contains(&ipv4_prefix_be(ip))
    }
    fn is_self(&self, ip: Ipv4Addr) -> bool {
        self.member(ip) && ip.octets()[3] == self.host
    }
    fn is_peer(&self, ip: Ipv4Addr) -> bool {
        self.member(ip) && ip.octets()[3] != self.host
    }

    /// The eth0 tuple (local, remote) of a connection between this VM and
    /// another member: for traffic this VM sent, NAT'd or not, the reply
    /// tuple; for traffic a member sent here, DNAT'd or not, the original.
    pub fn on_wire(&self, e: &Entry) -> Option<(Tuple, FlowKey, FlowVal)> {
        let wire = if self.is_self(e.reply.dst) && self.is_peer(e.reply.src) {
            e.reply.inverted()
        } else if self.is_self(e.orig.dst) && self.is_peer(e.orig.src) {
            e.orig.inverted()
        } else {
            return None;
        };
        let key = FlowKey {
            proto: wire.proto,
            peer_host: wire.dst.octets()[3],
            local_port: wire.sport.to_be(),
            remote_port: wire.dport.to_be(),
            pad: 0,
        };
        let value = FlowVal {
            sock_local_ip: ipv4_to_be_u32(wire.src),
            sock_remote_ip: ipv4_to_be_u32(wire.dst),
        };
        Some((wire, key, value))
    }

    /// A binding Linux deletes when eth0 loses this address: source NAT to
    /// this VM, towards another member, open in both directions.
    pub fn must_recreate(&self, e: &Entry) -> bool {
        e.status & IPS_SRC_NAT != 0
            && e.status & IPS_SEEN_REPLY != 0
            && e.status & (IPS_DYING | IPS_TEMPLATE | IPS_UNTRACKED) == 0
            && e.zone == 0
            && self.is_self(e.reply.dst)
            && self.is_peer(e.reply.src)
            && e.tcp.is_none_or(|t| TCP_OPEN_STATES.contains(&t.state))
    }
}

/// What a capture saved: the bindings a fork creates again, and the eth0
/// tuples of every member connection in conntrack, for FLOW_MAP.
#[derive(Debug, Clone, Default)]
pub struct Carry {
    pub bindings: Vec<Entry>,
    pub flows: HashMap<FlowKey, FlowVal>,
}

impl Carry {
    pub fn from_entries(entries: &[Entry], view: &View) -> Result<Self> {
        let mut carry = Self::default();
        for e in entries {
            let Some((wire, key, value)) = view.on_wire(e) else {
                continue;
            };
            if carry
                .flows
                .insert(key, value)
                .is_some_and(|old| old != value)
            {
                bail!("two conntrack entries project onto one eth0 key: {wire}");
            }
            if view.must_recreate(e) {
                carry.bindings.push(e.clone());
            }
        }
        Ok(carry)
    }
}

/// Create the saved bindings again: delete any entry with the same original
/// tuple, create it with the same NAT address and port, and read it back.
/// Entries made this way carry no masquerade interface, so the kernel's
/// pending flush for the old address leaves them in place.
pub fn restore(bindings: &[Entry]) -> Result<u32> {
    if bindings.is_empty() {
        return Ok(0);
    }
    let sock = Socket::open()?;
    for e in bindings {
        sock.delete(&e.orig)
            .with_context(|| format!("remove stale NAT binding {e}"))?;
        sock.create(e)
            .with_context(|| format!("create NAT binding {e}"))?;
        let back = sock
            .get(&e.orig)?
            .with_context(|| format!("NAT binding {e} is missing after create"))?;
        ensure!(
            back.reply == e.reply,
            "NAT binding {e} came back with reply {}",
            back.reply
        );
    }
    Ok(bindings.len() as u32)
}

/// Every IPv4 TCP and UDP entry in this network namespace.
pub fn dump() -> Result<Vec<Entry>> {
    let sock = match Socket::open() {
        Ok(sock) => sock,
        // A kernel without nfnetlink tracks nothing that could need carrying.
        Err(e)
            if e.downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
                == Some(libc::EPROTONOSUPPORT) =>
        {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    };
    for _ in 0..3 {
        let (entries, interrupted) = sock.dump()?;
        if !interrupted {
            return Ok(entries);
        }
    }
    bail!("the conntrack table kept changing during the dump")
}

struct Socket(OwnedFd);

impl Socket {
    fn open() -> Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("socket(NETLINK_NETFILTER)");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let timeout = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        let status = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                mem::size_of_val(&timeout) as libc::socklen_t,
            )
        };
        if status < 0 {
            return Err(io::Error::last_os_error()).context("set ctnetlink receive timeout");
        }
        Ok(Self(fd))
    }

    fn send(&self, msg: &[u8]) -> Result<()> {
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        let sent = unsafe {
            libc::sendto(
                self.0.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&addr as *const libc::sockaddr_nl).cast(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error()).context("send ctnetlink request");
        }
        Ok(())
    }

    fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let n = unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error()).context("receive ctnetlink reply");
        }
        Ok(n as usize)
    }

    fn dump(&self) -> Result<(Vec<Entry>, bool)> {
        self.send(&Msg::new(CT_GET, NLM_F_REQUEST | NLM_F_DUMP).finish())?;
        let mut buf = vec![0u8; 64 * 1024];
        let (mut entries, mut interrupted) = (Vec::new(), false);
        loop {
            let n = self.recv(&mut buf)?;
            for (kind, flags, payload) in messages(&buf[..n])? {
                interrupted |= flags & NLM_F_DUMP_INTR != 0;
                match kind {
                    NLMSG_DONE => return Ok((entries, interrupted)),
                    NLMSG_ERROR => {
                        let code = errno(payload)?;
                        ensure!(code == 0, "conntrack dump failed: errno {}", -code);
                    }
                    CT_NEW => entries.extend(parse_entry(payload)?),
                    _ => {}
                }
            }
        }
    }

    /// Send one request with an ACK and collect any entries before the ACK.
    fn transact(&self, msg: Vec<u8>) -> Result<(i32, Vec<Entry>)> {
        self.send(&msg)?;
        let mut buf = vec![0u8; 16 * 1024];
        let mut entries = Vec::new();
        loop {
            let n = self.recv(&mut buf)?;
            for (kind, _, payload) in messages(&buf[..n])? {
                match kind {
                    NLMSG_ERROR => return Ok((errno(payload)?, entries)),
                    CT_NEW => entries.extend(parse_entry(payload)?),
                    _ => {}
                }
            }
        }
    }

    fn delete(&self, orig: &Tuple) -> Result<bool> {
        let mut m = Msg::new(CT_DELETE, NLM_F_REQUEST | NLM_F_ACK);
        m.tuple(CTA_TUPLE_ORIG, orig);
        match self.transact(m.finish())?.0 {
            0 => Ok(true),
            code if code == -libc::ENOENT => Ok(false),
            code => Err(anyhow!("conntrack delete failed: errno {}", -code)),
        }
    }

    fn get(&self, orig: &Tuple) -> Result<Option<Entry>> {
        let mut m = Msg::new(CT_GET, NLM_F_REQUEST | NLM_F_ACK);
        m.tuple(CTA_TUPLE_ORIG, orig);
        match self.transact(m.finish())? {
            (0, mut found) => Ok(found.pop()),
            (code, _) if code == -libc::ENOENT => Ok(None),
            (code, _) => Err(anyhow!("conntrack get failed: errno {}", -code)),
        }
    }

    fn create(&self, e: &Entry) -> Result<()> {
        let code = self.transact(create_msg(e))?.0;
        ensure!(code == 0, "conntrack create failed: errno {}", -code);
        Ok(())
    }
}

/// A create request: the original tuple, the reply it would have without
/// NAT, and the NAT ranges pinned to the saved address and port, so the
/// kernel computes exactly the saved reply tuple.
fn create_msg(e: &Entry) -> Vec<u8> {
    let mut m = Msg::new(
        CT_NEW,
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
    );
    m.tuple(CTA_TUPLE_ORIG, &e.orig);
    m.tuple(CTA_TUPLE_REPLY, &e.orig.inverted());
    if e.status & IPS_DST_NAT != 0 {
        m.nat(CTA_NAT_DST, e.reply.src, e.reply.sport);
    }
    if e.status & IPS_SRC_NAT != 0 {
        m.nat(CTA_NAT_SRC, e.reply.dst, e.reply.dport);
    }
    let status = IPS_CONFIRMED | (e.status & (IPS_SEEN_REPLY | IPS_ASSURED));
    m.attr(CTA_STATUS, &status.to_be_bytes());
    m.attr(CTA_TIMEOUT, &e.timeout.max(MIN_TIMEOUT_S).to_be_bytes());
    if e.mark != 0 {
        m.attr(CTA_MARK, &e.mark.to_be_bytes());
    }
    if let Some(t) = e.tcp {
        let outer = m.begin(CTA_PROTOINFO);
        let inner = m.begin(CTA_PROTOINFO_TCP);
        m.attr(CTA_PROTOINFO_TCP_STATE, &[t.state]);
        m.attr(CTA_PROTOINFO_TCP_WSCALE_ORIGINAL, &[t.wscale[0]]);
        m.attr(CTA_PROTOINFO_TCP_WSCALE_REPLY, &[t.wscale[1]]);
        // struct nf_ct_tcp_flags { flags, mask }: set every saved flag.
        m.attr(CTA_PROTOINFO_TCP_FLAGS_ORIGINAL, &[t.flags[0], 0xff]);
        m.attr(CTA_PROTOINFO_TCP_FLAGS_REPLY, &[t.flags[1], 0xff]);
        m.end(inner);
        m.end(outer);
    }
    m.finish()
}

struct Msg(Vec<u8>);

impl Msg {
    fn new(kind: u16, flags: u16) -> Self {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len, set by finish
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // seq
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
        // struct nfgenmsg: family, version, res_id.
        buf.extend_from_slice(&[libc::AF_INET as u8, 0, 0, 0]);
        Self(buf)
    }

    fn attr(&mut self, ty: u16, data: &[u8]) {
        self.0
            .extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(data);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
    }

    fn begin(&mut self, ty: u16) -> usize {
        let start = self.0.len();
        self.0.extend_from_slice(&0u16.to_ne_bytes());
        self.0.extend_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
        start
    }

    fn end(&mut self, start: usize) {
        let len = (self.0.len() - start) as u16;
        self.0[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }

    fn tuple(&mut self, ty: u16, t: &Tuple) {
        let outer = self.begin(ty);
        let ip = self.begin(CTA_TUPLE_IP);
        self.attr(CTA_IP_V4_SRC, &t.src.octets());
        self.attr(CTA_IP_V4_DST, &t.dst.octets());
        self.end(ip);
        let proto = self.begin(CTA_TUPLE_PROTO);
        self.attr(CTA_PROTO_NUM, &[t.proto]);
        self.attr(CTA_PROTO_SRC_PORT, &t.sport.to_be_bytes());
        self.attr(CTA_PROTO_DST_PORT, &t.dport.to_be_bytes());
        self.end(proto);
        self.end(outer);
    }

    fn nat(&mut self, ty: u16, ip: Ipv4Addr, port: u16) {
        let outer = self.begin(ty);
        self.attr(CTA_NAT_V4_MINIP, &ip.octets());
        self.attr(CTA_NAT_V4_MAXIP, &ip.octets());
        let proto = self.begin(CTA_NAT_PROTO);
        self.attr(CTA_PROTONAT_PORT_MIN, &port.to_be_bytes());
        self.attr(CTA_PROTONAT_PORT_MAX, &port.to_be_bytes());
        self.end(proto);
        self.end(outer);
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.0.len() as u32;
        self.0[..4].copy_from_slice(&len.to_ne_bytes());
        self.0
    }
}

/// Split a netlink datagram into (type, flags, payload) messages.
fn messages(mut data: &[u8]) -> Result<Vec<(u16, u16, &[u8])>> {
    let mut out = Vec::new();
    while data.len() >= 16 {
        let len = u32::from_ne_bytes(data[..4].try_into()?) as usize;
        ensure!(
            (16..=data.len()).contains(&len),
            "malformed netlink message"
        );
        let kind = u16::from_ne_bytes([data[4], data[5]]);
        let flags = u16::from_ne_bytes([data[6], data[7]]);
        out.push((kind, flags, &data[16..len]));
        data = &data[len.next_multiple_of(4).min(data.len())..];
    }
    Ok(out)
}

fn errno(payload: &[u8]) -> Result<i32> {
    let raw = payload.get(..4).context("short netlink error message")?;
    Ok(i32::from_ne_bytes(raw.try_into()?))
}

fn attributes(mut data: &[u8]) -> Result<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while data.len() >= 4 {
        let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
        ensure!(
            (4..=data.len()).contains(&len),
            "malformed netlink attribute"
        );
        let ty = u16::from_ne_bytes([data[2], data[3]]) & NLA_TYPE_MASK;
        out.push((ty, &data[4..len]));
        data = &data[len.next_multiple_of(4).min(data.len())..];
    }
    Ok(out)
}

fn find<'a>(attrs: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    attrs.iter().find(|(t, _)| *t == ty).map(|(_, v)| *v)
}

fn be32(data: &[u8]) -> Result<u32> {
    Ok(u32::from_be_bytes(
        data.get(..4).context("short u32")?.try_into()?,
    ))
}

fn be16(data: &[u8]) -> Result<u16> {
    Ok(u16::from_be_bytes(
        data.get(..2).context("short u16")?.try_into()?,
    ))
}

fn ipv4(data: &[u8]) -> Result<Ipv4Addr> {
    let raw: [u8; 4] = data.get(..4).context("short IPv4 address")?.try_into()?;
    Ok(Ipv4Addr::from(raw))
}

/// An IPv4 TCP or UDP tuple. None for IPv6, ICMP and other protocols.
fn parse_tuple(data: &[u8]) -> Result<Option<Tuple>> {
    let attrs = attributes(data)?;
    let (Some(ip), Some(proto)) = (find(&attrs, CTA_TUPLE_IP), find(&attrs, CTA_TUPLE_PROTO))
    else {
        return Ok(None);
    };
    let ip = attributes(ip)?;
    let (Some(src), Some(dst)) = (find(&ip, CTA_IP_V4_SRC), find(&ip, CTA_IP_V4_DST)) else {
        return Ok(None);
    };
    let proto = attributes(proto)?;
    let num = *find(&proto, CTA_PROTO_NUM)
        .and_then(|v| v.first())
        .context("tuple without protocol")?;
    if num != IPPROTO_TCP && num != IPPROTO_UDP {
        return Ok(None);
    }
    let port = |ty| -> Result<u16> { be16(find(&proto, ty).context("tuple without port")?) };
    Ok(Some(Tuple {
        src: ipv4(src)?,
        dst: ipv4(dst)?,
        proto: num,
        sport: port(CTA_PROTO_SRC_PORT)?,
        dport: port(CTA_PROTO_DST_PORT)?,
    }))
}

/// Parse an IPCTNL_MSG_CT_NEW payload (nfgenmsg, then attributes).
fn parse_entry(payload: &[u8]) -> Result<Option<Entry>> {
    ensure!(payload.len() >= 4, "short conntrack message");
    if payload[0] != libc::AF_INET as u8 {
        return Ok(None);
    }
    let attrs = attributes(&payload[4..])?;
    let tuple = |ty| -> Result<Option<Tuple>> { find(&attrs, ty).map_or(Ok(None), parse_tuple) };
    let (Some(orig), Some(reply)) = (tuple(CTA_TUPLE_ORIG)?, tuple(CTA_TUPLE_REPLY)?) else {
        return Ok(None);
    };
    let tcp = match find(&attrs, CTA_PROTOINFO) {
        Some(info) => match find(&attributes(info)?, CTA_PROTOINFO_TCP) {
            Some(tcp) => {
                let t = attributes(tcp)?;
                let byte = |ty| find(&t, ty).and_then(|v| v.first()).copied().unwrap_or(0);
                Some(TcpInfo {
                    state: byte(CTA_PROTOINFO_TCP_STATE),
                    wscale: [
                        byte(CTA_PROTOINFO_TCP_WSCALE_ORIGINAL),
                        byte(CTA_PROTOINFO_TCP_WSCALE_REPLY),
                    ],
                    flags: [
                        byte(CTA_PROTOINFO_TCP_FLAGS_ORIGINAL),
                        byte(CTA_PROTOINFO_TCP_FLAGS_REPLY),
                    ],
                })
            }
            None => None,
        },
        None => None,
    };
    let opt32 = |ty| find(&attrs, ty).map_or(Ok(0), be32);
    Ok(Some(Entry {
        orig,
        reply,
        status: opt32(CTA_STATUS)?,
        timeout: opt32(CTA_TIMEOUT)?,
        mark: opt32(CTA_MARK)?,
        zone: find(&attrs, CTA_ZONE).map_or(Ok(0), be16)?,
        tcp: if orig.proto == IPPROTO_TCP { tcp } else { None },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn tuple(src: &str, sport: u16, dst: &str, dport: u16) -> Tuple {
        Tuple {
            src: ip(src),
            dst: ip(dst),
            proto: IPPROTO_TCP,
            sport,
            dport,
        }
    }

    /// A pod on node .11 behind MASQUERADE, connected to the database .20.
    fn masqueraded() -> Entry {
        Entry {
            orig: tuple("10.42.1.3", 41000, "10.64.1.20", 5432),
            reply: tuple("10.64.1.20", 5432, "10.64.1.11", 23456),
            status: IPS_CONFIRMED | IPS_SEEN_REPLY | IPS_ASSURED | IPS_SRC_NAT,
            timeout: 431_000,
            mark: 0,
            zone: 0,
            tcp: Some(TcpInfo {
                state: 3,
                wscale: [7, 7],
                flags: [0x23, 0x23],
            }),
        }
    }

    fn view(prefixes: &HashSet<u32>) -> View<'_> {
        View { prefixes, host: 11 }
    }

    /// Wrap a create request's attributes as the kernel would dump them.
    fn as_dump(e: &Entry) -> Vec<u8> {
        let mut m = Msg::new(CT_NEW, 0);
        m.tuple(CTA_TUPLE_ORIG, &e.orig);
        m.tuple(CTA_TUPLE_REPLY, &e.reply);
        m.attr(CTA_STATUS, &e.status.to_be_bytes());
        m.attr(CTA_TIMEOUT, &e.timeout.to_be_bytes());
        let outer = m.begin(CTA_PROTOINFO);
        let inner = m.begin(CTA_PROTOINFO_TCP);
        let t = e.tcp.unwrap();
        m.attr(CTA_PROTOINFO_TCP_STATE, &[t.state]);
        m.attr(CTA_PROTOINFO_TCP_WSCALE_ORIGINAL, &[t.wscale[0]]);
        m.attr(CTA_PROTOINFO_TCP_WSCALE_REPLY, &[t.wscale[1]]);
        m.attr(CTA_PROTOINFO_TCP_FLAGS_ORIGINAL, &[t.flags[0], 0]);
        m.attr(CTA_PROTOINFO_TCP_FLAGS_REPLY, &[t.flags[1], 0]);
        m.end(inner);
        m.end(outer);
        m.finish()
    }

    #[test]
    fn parses_a_dumped_entry() {
        let e = masqueraded();
        let msgs = as_dump(&e);
        let parsed = messages(&msgs).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, CT_NEW);
        assert_eq!(parse_entry(parsed[0].2).unwrap(), Some(e));
        // Two messages in one datagram, as dumps arrive.
        let mut two = as_dump(&masqueraded());
        two.extend(as_dump(&masqueraded()));
        assert_eq!(messages(&two).unwrap().len(), 2);
        assert!(messages(&two[..20]).is_err());
    }

    #[test]
    fn create_pins_the_saved_nat_address_and_port() {
        let msg = create_msg(&masqueraded());
        let (kind, flags, payload) = messages(&msg).unwrap()[0];
        assert_eq!(kind, CT_NEW);
        assert_eq!(
            flags & (NLM_F_CREATE | NLM_F_EXCL),
            NLM_F_CREATE | NLM_F_EXCL
        );
        let attrs = attributes(&payload[4..]).unwrap();
        let reply = parse_tuple(find(&attrs, CTA_TUPLE_REPLY).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(reply, masqueraded().orig.inverted(), "the un-NATed reply");
        let nat = attributes(find(&attrs, CTA_NAT_SRC).unwrap()).unwrap();
        assert_eq!(
            ipv4(find(&nat, CTA_NAT_V4_MINIP).unwrap()).unwrap(),
            ip("10.64.1.11")
        );
        assert_eq!(
            ipv4(find(&nat, CTA_NAT_V4_MAXIP).unwrap()).unwrap(),
            ip("10.64.1.11")
        );
        let ports = attributes(find(&nat, CTA_NAT_PROTO).unwrap()).unwrap();
        assert_eq!(
            be16(find(&ports, CTA_PROTONAT_PORT_MIN).unwrap()).unwrap(),
            23456
        );
        assert_eq!(
            be16(find(&ports, CTA_PROTONAT_PORT_MAX).unwrap()).unwrap(),
            23456
        );
        assert!(find(&attrs, CTA_NAT_DST).is_none());
        let status = be32(find(&attrs, CTA_STATUS).unwrap()).unwrap();
        assert_eq!(status, IPS_CONFIRMED | IPS_SEEN_REPLY | IPS_ASSURED);
        let info = attributes(find(&attrs, CTA_PROTOINFO).unwrap()).unwrap();
        let tcp = attributes(find(&info, CTA_PROTOINFO_TCP).unwrap()).unwrap();
        assert_eq!(
            find(&tcp, CTA_PROTOINFO_TCP_FLAGS_ORIGINAL).unwrap(),
            [0x23, 0xff]
        );
    }

    #[test]
    fn classifies_member_connections() {
        let gen0 = ipv4_prefix_be(ip("10.64.1.0"));
        let gen1 = ipv4_prefix_be(ip("10.64.2.0"));
        let prefixes = HashSet::from([gen0, gen1]);
        let v = view(&prefixes);
        // A masqueraded pod connection: reset by a fork unless re-created.
        let pod = masqueraded();
        let (wire, key, value) = v.on_wire(&pod).unwrap();
        assert_eq!(wire, tuple("10.64.1.11", 23456, "10.64.1.20", 5432));
        assert_eq!((key.peer_host, u16::from_be(key.local_port)), (20, 23456));
        assert_eq!(value.sock_local_ip, ipv4_to_be_u32(ip("10.64.1.11")));
        assert!(v.must_recreate(&pod));
        // A member reaching a pod through a NodePort: DNAT only, kept by
        // Linux, but FLOW_MAP still needs its eth0 tuple.
        let nodeport = Entry {
            orig: tuple("10.64.1.20", 50000, "10.64.1.11", 30080),
            reply: tuple("10.42.1.3", 8080, "10.64.1.20", 50000),
            status: IPS_CONFIRMED | IPS_SEEN_REPLY | IPS_DST_NAT,
            ..pod.clone()
        };
        let (wire, ..) = v.on_wire(&nodeport).unwrap();
        assert_eq!(wire, tuple("10.64.1.11", 30080, "10.64.1.20", 50000));
        assert!(!v.must_recreate(&nodeport));
        // A plain socket of this VM, in either direction.
        let local = Entry {
            orig: tuple("10.64.1.11", 6443, "10.64.1.10", 40000),
            reply: tuple("10.64.1.10", 40000, "10.64.1.11", 6443),
            status: IPS_CONFIRMED | IPS_SEEN_REPLY,
            ..pod.clone()
        };
        assert_eq!(v.on_wire(&local).unwrap().0.sport, 6443);
        assert!(!v.must_recreate(&local));
        // Pod to pod, pod to the Virtax resolver, and NAT to the outside.
        let pod_to_pod = Entry {
            orig: tuple("10.42.1.3", 1, "10.42.0.4", 6379),
            reply: tuple("10.42.0.4", 6379, "10.42.1.3", 1),
            ..pod.clone()
        };
        let outside = Entry {
            orig: tuple("10.42.1.3", 1, "1.1.1.1", 443),
            reply: tuple("1.1.1.1", 443, "10.64.1.11", 2),
            ..pod.clone()
        };
        for e in [&pod_to_pod, &outside] {
            assert!(v.on_wire(e).is_none());
            assert!(!v.must_recreate(e));
        }
        // Not open in both directions, or closing: nothing to carry.
        let mut half = pod.clone();
        half.status &= !IPS_SEEN_REPLY;
        assert!(!v.must_recreate(&half));
        let mut closed = pod.clone();
        closed.tcp.as_mut().unwrap().state = 7;
        assert!(!v.must_recreate(&closed));
        let carry = Carry::from_entries(&[pod, nodeport, local, pod_to_pod, outside], &v).unwrap();
        assert_eq!((carry.bindings.len(), carry.flows.len()), (1, 3));
    }

    #[test]
    fn conflicting_projections_fail_closed() {
        let prefixes = HashSet::from([
            ipv4_prefix_be(ip("10.64.1.0")),
            ipv4_prefix_be(ip("10.64.2.0")),
        ]);
        let v = view(&prefixes);
        let a = masqueraded();
        // The same eth0 key with another prefix: one generation apart.
        let mut b = a.clone();
        b.reply = tuple("10.64.2.20", 5432, "10.64.2.11", 23456);
        b.orig.sport = 41001;
        assert!(Carry::from_entries(&[a, b], &v).is_err());
    }
}
