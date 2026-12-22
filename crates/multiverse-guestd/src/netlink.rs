use std::ffi::CString;
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{Context, Result, anyhow, ensure};

#[repr(C)]
#[derive(Clone, Copy)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfAddrMsg {
    ifa_family: u8,
    ifa_prefixlen: u8,
    ifa_flags: u8,
    ifa_scope: u8,
    ifa_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TcMsg {
    tcm_family: u8,
    tcm_pad1: u8,
    tcm_pad2: u16,
    tcm_ifindex: i32,
    tcm_handle: u32,
    tcm_parent: u32,
    tcm_info: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TcNetemQopt {
    latency: u32,
    limit: u32,
    loss: u32,
    gap: u32,
    duplicate: u32,
    jitter: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtAttr {
    rta_len: u16,
    rta_type: u16,
}

const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWQDISC: u16 = 36;
const RTM_DELQDISC: u16 = 37;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const TC_H_ROOT: u32 = 0xFFFF_FFFF;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn push_struct<T: Copy>(buf: &mut Vec<u8>, v: &T) {
    let bytes =
        unsafe { std::slice::from_raw_parts(v as *const T as *const u8, mem::size_of::<T>()) };
    buf.extend_from_slice(bytes);
}

fn push_rta(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let hdr = RtAttr {
        rta_len: (mem::size_of::<RtAttr>() + payload.len()) as u16,
        rta_type,
    };
    push_struct(buf, &hdr);
    buf.extend_from_slice(payload);
    let pad = align4(buf.len()) - buf.len();
    buf.resize(buf.len() + pad, 0);
}

pub fn get_ifindex(ifname: &str) -> Result<u32> {
    let cname = CString::new(ifname).context("invalid interface name")?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(anyhow!("interface {ifname} not found"));
    }
    Ok(idx)
}

fn open_netlink() -> Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("socket(AF_NETLINK)");
    }
    // Bound blocking calls even when a kernel response is lost. The gate
    // watchdog needs this same state lock to restore a failed parent.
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
        return Err(io::Error::last_os_error()).context("set netlink receive timeout");
    }
    Ok(fd)
}

fn send_netlink(fd: i32, buf: &[u8]) -> Result<()> {
    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let res = unsafe {
        libc::sendto(
            fd,
            buf.as_ptr() as *const libc::c_void,
            buf.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if res < 0 {
        return Err(io::Error::last_os_error()).context("sendto(AF_NETLINK)");
    }
    Ok(())
}

fn recv_ack(fd: i32) -> Result<i32> {
    let mut resp = [0u8; 4096];
    let n = unsafe { libc::recv(fd, resp.as_mut_ptr() as *mut libc::c_void, resp.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error()).context("receive netlink acknowledgement");
    }
    if n < (mem::size_of::<NlMsgHdr>() + 4) as isize {
        return Err(anyhow!("short netlink ack ({n} bytes)"));
    }
    let resp_type = u16::from_ne_bytes([resp[4], resp[5]]);
    if resp_type == libc::NLMSG_ERROR as u16 {
        let err_code = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
        return Ok(err_code);
    }
    Err(anyhow!(
        "unexpected netlink acknowledgement type {resp_type}"
    ))
}

pub fn get_interface_ipv4s(ifname: &str) -> Result<Vec<Ipv4Addr>> {
    let target_idx = get_ifindex(ifname)?;
    let fd = open_netlink()?;

    let mut req = Vec::with_capacity(64);
    let hdr = NlMsgHdr {
        nlmsg_len: (mem::size_of::<NlMsgHdr>() + mem::size_of::<IfAddrMsg>()) as u32,
        nlmsg_type: RTM_GETADDR,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };
    let msg = IfAddrMsg {
        ifa_family: libc::AF_INET as u8,
        ifa_prefixlen: 0,
        ifa_flags: 0,
        ifa_scope: 0,
        ifa_index: 0,
    };
    push_struct(&mut req, &hdr);
    push_struct(&mut req, &msg);

    send_netlink(fd.as_raw_fd(), &req)?;

    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error()).context("receive address dump");
        }
        ensure!(
            n as usize >= mem::size_of::<NlMsgHdr>() && n as usize <= buf.len(),
            "truncated netlink address dump"
        );
        let n = n as usize;
        let mut offset = 0usize;
        let mut done = false;
        while offset + mem::size_of::<NlMsgHdr>() <= n {
            let nl_len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
            let nl_type = u16::from_ne_bytes(buf[offset + 4..offset + 6].try_into().unwrap());
            ensure!(
                nl_len >= mem::size_of::<NlMsgHdr>() && offset + nl_len <= n,
                "malformed netlink address message"
            );
            let flags = u16::from_ne_bytes([buf[offset + 6], buf[offset + 7]]);
            ensure!(flags & 0x10 == 0, "interrupted netlink dump");
            if nl_type == libc::NLMSG_DONE as u16 {
                if nl_len >= mem::size_of::<NlMsgHdr>() + 4 {
                    let status =
                        i32::from_ne_bytes(buf[offset + 16..offset + 20].try_into().unwrap());
                    ensure!(status == 0, "netlink address dump ended with {status}");
                }
                done = true;
                break;
            }
            ensure!(
                nl_type != libc::NLMSG_ERROR as u16,
                "netlink address query failed"
            );
            if nl_type == RTM_NEWADDR
                && nl_len >= mem::size_of::<NlMsgHdr>() + mem::size_of::<IfAddrMsg>()
            {
                let ifa_off = offset + mem::size_of::<NlMsgHdr>();
                let ifa_family = buf[ifa_off];
                let ifa_index =
                    u32::from_ne_bytes(buf[ifa_off + 4..ifa_off + 8].try_into().unwrap());
                if ifa_family == libc::AF_INET as u8 && ifa_index == target_idx {
                    let mut rta_off = ifa_off + mem::size_of::<IfAddrMsg>();
                    let msg_end = offset + nl_len;
                    while rta_off + mem::size_of::<RtAttr>() <= msg_end {
                        let rta_len =
                            u16::from_ne_bytes(buf[rta_off..rta_off + 2].try_into().unwrap())
                                as usize;
                        let rta_type =
                            u16::from_ne_bytes(buf[rta_off + 2..rta_off + 4].try_into().unwrap());
                        ensure!(
                            rta_len >= mem::size_of::<RtAttr>() && rta_off + rta_len <= msg_end,
                            "malformed netlink address attribute"
                        );
                        if (rta_type == IFA_LOCAL || rta_type == IFA_ADDRESS) && rta_len >= 8 {
                            let val_off = rta_off + 4;
                            let ip = Ipv4Addr::new(
                                buf[val_off],
                                buf[val_off + 1],
                                buf[val_off + 2],
                                buf[val_off + 3],
                            );
                            if !out.contains(&ip) {
                                out.push(ip);
                            }
                        }
                        rta_off += align4(rta_len);
                    }
                }
            }
            offset += align4(nl_len);
        }
        if done {
            break;
        }
    }

    Ok(out)
}

pub fn get_primary_ipv4(ifname: &str) -> Result<Option<Ipv4Addr>> {
    Ok(get_interface_ipv4s(ifname)?.into_iter().next())
}

pub fn ensure_loopback_ipv4(ip: Ipv4Addr) -> Result<()> {
    let existing = get_interface_ipv4s("lo")?;
    if existing.contains(&ip) {
        return Ok(());
    }

    let lo_idx = get_ifindex("lo")?;
    let fd = open_netlink()?;

    let mut req = Vec::with_capacity(128);
    let hdr = NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: RTM_NEWADDR,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        nlmsg_seq: 2,
        nlmsg_pid: 0,
    };
    let msg = IfAddrMsg {
        ifa_family: libc::AF_INET as u8,
        ifa_prefixlen: 32,
        ifa_flags: 0,
        ifa_scope: 254, // RT_SCOPE_HOST
        ifa_index: lo_idx,
    };
    push_struct(&mut req, &hdr);
    push_struct(&mut req, &msg);
    let octets = ip.octets();
    push_rta(&mut req, IFA_LOCAL, &octets);
    push_rta(&mut req, IFA_ADDRESS, &octets);
    let total_len = req.len() as u32;
    req[0..4].copy_from_slice(&total_len.to_ne_bytes());

    let res = send_netlink(fd.as_raw_fd(), &req).and_then(|_| recv_ack(fd.as_raw_fd()));

    match res? {
        0 => Ok(()),
        code if code == -libc::EEXIST && get_interface_ipv4s("lo")?.contains(&ip) => Ok(()),
        code => Err(io::Error::from_raw_os_error(-code))
            .with_context(|| format!("failed to add {ip}/32 to lo")),
    }
}

pub fn list_pinned_loopback_ipv4s() -> Result<Vec<Ipv4Addr>> {
    Ok(get_interface_ipv4s("lo")?
        .into_iter()
        .filter(|ip| *ip != Ipv4Addr::LOCALHOST)
        .collect())
}

fn psched_us_to_ticks(us: u64) -> Result<u32> {
    let text = std::fs::read_to_string("/proc/net/psched")?;
    let mut fields = text.split_whitespace();
    let t2us = u64::from_str_radix(fields.next().context("psched missing t2us")?, 16)?;
    let us2t = u64::from_str_radix(fields.next().context("psched missing us2t")?, 16)?;
    ensure!(us2t > 0 && t2us > 0, "invalid psched conversion");
    let ticks = (us as u128 * t2us as u128) / (us2t as u128);
    u32::try_from(ticks).context("netem delay exceeds supported range")
}

fn send_netlink_tc(
    msg_type: u16,
    flags: u16,
    ifindex: i32,
    qopt: Option<TcNetemQopt>,
) -> Result<()> {
    let mut buf = Vec::with_capacity(256);
    let hdr = NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: msg_type,
        nlmsg_flags: flags,
        nlmsg_seq: 3,
        nlmsg_pid: 0,
    };
    let tcm = TcMsg {
        tcm_family: libc::AF_UNSPEC as u8,
        tcm_pad1: 0,
        tcm_pad2: 0,
        tcm_ifindex: ifindex,
        tcm_handle: 0x0001_0000,
        tcm_parent: TC_H_ROOT,
        tcm_info: 0,
    };
    push_struct(&mut buf, &hdr);
    push_struct(&mut buf, &tcm);

    if let Some(opt) = qopt {
        push_rta(&mut buf, TCA_KIND, b"netem\0");
        let opt_bytes = unsafe {
            std::slice::from_raw_parts(
                &opt as *const TcNetemQopt as *const u8,
                mem::size_of::<TcNetemQopt>(),
            )
        };
        push_rta(&mut buf, TCA_OPTIONS, opt_bytes);
    }

    let total_len = buf.len() as u32;
    buf[0..4].copy_from_slice(&total_len.to_ne_bytes());

    let fd = open_netlink()?;
    let res = send_netlink(fd.as_raw_fd(), &buf).and_then(|_| recv_ack(fd.as_raw_fd()));

    match res? {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(-code))
            .with_context(|| format!("netlink TC error {code}")),
    }
}

pub fn set_netem(ifname: &str, delay_ms: u32, jitter_ms: u32, loss_ppm: u32) -> Result<String> {
    let ifindex = get_ifindex(ifname)? as i32;
    if delay_ms == 0 && jitter_ms == 0 && loss_ppm == 0 {
        clear_netem(ifname)?;
        return Ok("none".to_string());
    }

    let loss_u32 = ((loss_ppm.min(1_000_000) as u64 * u32::MAX as u64) / 1_000_000) as u32;
    let qopt = TcNetemQopt {
        latency: psched_us_to_ticks(delay_ms as u64 * 1000)?,
        limit: 1000,
        loss: loss_u32,
        gap: 0,
        duplicate: 0,
        jitter: psched_us_to_ticks(jitter_ms as u64 * 1000)?,
    };
    send_netlink_tc(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        ifindex,
        Some(qopt),
    )?;
    Ok(format!(
        "delay={}ms jitter={}ms loss_ppm={}",
        delay_ms, jitter_ms, loss_ppm
    ))
}

pub fn clear_netem(ifname: &str) -> Result<()> {
    let ifindex = get_ifindex(ifname)? as i32;
    send_netlink_tc(RTM_DELQDISC, NLM_F_REQUEST | NLM_F_ACK, ifindex, None)
}
