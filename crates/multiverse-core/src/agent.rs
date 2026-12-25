use anyhow::{Context, Result, anyhow};
use futures::StreamExt;
use multiverse_proto::multiverse::agent::v1::{
    ClearChaosRequest, ClearChaosResponse, FlowStatsRequest, FlowStatsResponse, LedgerRequest,
    LedgerResponse, QuiesceRequest, QuiesceResponse, SetChaosRequest, SetChaosResponse,
    StatusRequest, StatusResponse, UnquiesceRequest, UnquiesceResponse,
};
use prost::Message;
use virtax::{Client, Ended, Exec, MachineId, TunnelTo, Written};

pub const AGENT_SERVICE: &str = "multiverse";

async fn unary_call<Req: Message, Resp: Message + Default>(
    client: &Client,
    machine_id: &MachineId,
    method: &str,
    req: &Req,
) -> Result<Resp> {
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        let mut payload = req.encode_to_vec();
        // Ensure a non-empty chunk so Virtax's Inside/Call always delivers a message frame to tonic.
        // Proto3 decoders safely ignore unknown varint field 1 on empty request messages.
        if payload.is_empty() {
            payload = vec![0x08, 0x01];
        }

        let mut stream = client
            .machine(machine_id)
            .call(AGENT_SERVICE, method, tokio_stream::once(payload))
            .await
            .with_context(|| format!("call {method} on {machine_id}"))?;

        let mut response_bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let bytes =
                chunk.with_context(|| format!("stream chunk from {method} on {machine_id}"))?;
            response_bytes.extend_from_slice(&bytes);
        }

        if response_bytes.is_empty() && method != "/multiverse.agent.v1.Agent/GetFlowStats" {
            return Err(anyhow!("empty {method} response on {machine_id}"));
        }
        Resp::decode(response_bytes.as_slice())
            .with_context(|| format!("decode response of {method} from {machine_id}"))
    })
    .await
    .with_context(|| format!("timeout in {method} on {machine_id}"))?
}

pub async fn get_status(client: &Client, machine_id: &MachineId) -> Result<StatusResponse> {
    unary_call(
        client,
        machine_id,
        "/multiverse.agent.v1.Agent/GetStatus",
        &StatusRequest {},
    )
    .await
}

pub async fn quiesce(
    client: &Client,
    machine_id: &MachineId,
    timeout_ms: u32,
    epoch: &str,
) -> Result<QuiesceResponse> {
    unary_call(
        client,
        machine_id,
        "/multiverse.agent.v1.Agent/Quiesce",
        &QuiesceRequest {
            timeout_ms,
            epoch: epoch.into(),
            skip_nat_carry: skip_nat_carry(),
        },
    )
    .await
}

/// MULTIVERSE_NO_NAT_CARRY=1 takes cuts without NAT bindings, so their forks
/// reset NAT'd pod connections. For the negative control only.
pub fn skip_nat_carry() -> bool {
    std::env::var("MULTIVERSE_NO_NAT_CARRY").is_ok_and(|v| v == "1")
}

pub async fn unquiesce(
    client: &Client,
    machine_id: &MachineId,
    epoch: &str,
) -> Result<UnquiesceResponse> {
    unary_call(
        client,
        machine_id,
        "/multiverse.agent.v1.Agent/Unquiesce",
        &UnquiesceRequest {
            epoch: epoch.into(),
        },
    )
    .await
}

pub async fn set_chaos(
    client: &Client,
    machine_id: &MachineId,
    req: SetChaosRequest,
) -> Result<SetChaosResponse> {
    unary_call(
        client,
        machine_id,
        "/multiverse.agent.v1.Agent/SetChaos",
        &req,
    )
    .await
}

pub async fn clear_chaos(client: &Client, machine_id: &MachineId) -> Result<ClearChaosResponse> {
    unary_call(
        client,
        machine_id,
        "/multiverse.agent.v1.Agent/ClearChaos",
        &ClearChaosRequest {},
    )
    .await
}

pub async fn get_flow_stats(client: &Client, machine_id: &MachineId) -> Result<FlowStatsResponse> {
    unary_call(
        client,
        machine_id,
        "/multiverse.agent.v1.Agent/GetFlowStats",
        &FlowStatsRequest {},
    )
    .await
}

pub async fn get_ledger(
    client: &Client,
    machine_id: &MachineId,
    entries: bool,
) -> Result<LedgerResponse> {
    unary_call(
        client,
        machine_id,
        "/multiverse.agent.v1.Agent/GetLedger",
        &LedgerRequest { entries },
    )
    .await
}

/// A guest service older than the cut ledger answers its calls with gRPC
/// Unimplemented, which Virtax reports as an API that does not do this yet.
pub fn lacks_rpc(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        matches!(
            e.downcast_ref::<virtax::Error>(),
            Some(virtax::Error::Unavailable(virtax::Unavailable::NotInApi))
        )
    })
}

pub fn ledger_entries(resp: &LedgerResponse) -> Vec<crate::cut::Entry> {
    resp.entries
        .iter()
        .map(|e| crate::cut::Entry {
            peer_host: e.peer_host as u8,
            local_port: e.local_port as u16,
            remote_port: e.remote_port as u16,
            snd_hi: e.snd_hi,
            rcv_hi: e.rcv_hi,
            ack_out: e.ack_out,
            ack_in: e.ack_in,
            tx_segs: e.tx_segs,
            rx_segs: e.rx_segs,
            flags: e.flags,
            syn_seq: e.syn_seq,
        })
        .collect()
}

pub fn probe_args(cmd: &str) -> Vec<String> {
    let trimmed = cmd.trim();
    const SHELL_META: &[char] = &[
        '|', '&', ';', '>', '<', '$', '`', '\'', '"', '(', ')', '*', '?', '[', ']', '\n', '\\',
    ];
    if trimmed.starts_with('/') && !trimmed.contains(SHELL_META) {
        let tokens: Vec<String> = trimmed.split_whitespace().map(String::from).collect();
        if !tokens.is_empty() {
            return tokens;
        }
    }
    vec!["sh".into(), "-c".into(), cmd.into()]
}

pub async fn exec_capture(
    client: &Client,
    machine_id: &MachineId,
    command: Vec<String>,
) -> Result<(i32, String, String)> {
    let mut stream = client
        .machine(machine_id)
        .exec(Exec::new(command), tokio_stream::empty())
        .await
        .with_context(|| format!("exec on {machine_id}"))?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut code = None;

    while let Some(item) = stream.next().await {
        match item? {
            Written::Output(b) => stdout.extend_from_slice(&b),
            Written::Errors(b) => stderr.extend_from_slice(&b),
            Written::Exited(_) if code.is_some() => {
                return Err(anyhow!("multiple exit frames on {machine_id}"));
            }
            Written::Exited(Ended::Code(c)) => code = Some(c),
            Written::Exited(Ended::Signal(_)) => code = Some(137),
            Written::Taken => return Err(anyhow!("exec session taken by another caller")),
            _ => {}
        }
    }

    Ok((
        code.with_context(|| format!("missing exec exit frame on {machine_id}"))?,
        String::from_utf8(stdout).context("invalid UTF-8 from guest stdout")?,
        String::from_utf8_lossy(&stderr).to_string(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelHttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub raw: Vec<u8>,
}

/// Send an HTTP/1.1 request directly into a private Virtax microVM port over its
/// out-of-band machine tunnel (`MachineHandle::tunnel`), without needing host IP routing.
#[allow(clippy::too_many_arguments)]
pub async fn tunnel_http(
    client: &Client,
    machine_id: &MachineId,
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout_dur: std::time::Duration,
) -> Result<TunnelHttpResponse> {
    let raw_req = build_http_request(method, path, headers, body);
    tokio::time::timeout(timeout_dur, async {
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
        tx.send(raw_req)
            .await
            .map_err(|_| anyhow!("tunnel request channel closed"))?;
        let sent = tokio_stream::wrappers::ReceiverStream::new(rx);
        let mut back = client
            .machine(machine_id)
            .tunnel(
                TunnelTo::Port {
                    port,
                    address: None,
                },
                sent,
            )
            .await
            .with_context(|| format!("open Virtax tunnel to {machine_id}:{port}"))?;

        let mut raw = Vec::new();
        while let Some(chunk) = back.next().await {
            let bytes =
                chunk.with_context(|| format!("read tunnel chunk from {machine_id}:{port}"))?;
            raw.extend_from_slice(&bytes);
            if raw.len() > 8 * 1024 * 1024 {
                return Err(anyhow!("tunnel HTTP response exceeded 8 MiB limit"));
            }
            if http_response_complete(&raw) {
                break;
            }
        }
        drop(tx);
        parse_http_response(raw)
    })
    .await
    .with_context(|| format!("timeout calling HTTP {method} {path} via {machine_id}:{port}"))?
}

pub fn build_http_request(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut out = format!("{method} {path} HTTP/1.1\r\n").into_bytes();
    let mut has_host = false;
    let mut has_len = false;
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if lower == "host" {
            has_host = true;
        } else if lower == "connection" {
            // Force close so tunnel terminates cleanly after a single response.
            continue;
        } else if lower == "content-length" {
            has_len = true;
        }
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !has_host {
        out.extend_from_slice(b"Host: localhost\r\n");
    }
    if !has_len && !body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn http_response_complete(raw: &[u8]) -> bool {
    let Some(body_start) = find_header_end(raw) else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..body_start - 4]);
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let body = &raw[body_start..];
    if let Some(len) = content_length {
        return body.len() >= len;
    }
    if chunked {
        return decode_chunked(body).is_ok();
    }
    false
}

pub fn parse_http_response(raw: Vec<u8>) -> Result<TunnelHttpResponse> {
    let body_start = find_header_end(&raw).context("incomplete HTTP response (missing headers)")?;
    let head = std::str::from_utf8(&raw[..body_start - 4]).context("non-UTF8 HTTP headers")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().context("missing HTTP status line")?;
    let mut parts = status_line.splitn(3, ' ');
    let _proto = parts.next().context("missing HTTP version")?;
    let status: u16 = parts
        .next()
        .context("missing HTTP status code")?
        .parse()
        .context("invalid HTTP status code")?;
    let reason = parts.next().unwrap_or("").to_string();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().ok();
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            headers.push((key, val));
        }
    }

    let raw_body = &raw[body_start..];
    let body = if chunked {
        decode_chunked(raw_body)?
    } else if let Some(len) = content_length {
        anyhow::ensure!(
            raw_body.len() >= len,
            "truncated HTTP body: expected {len} bytes, got {}",
            raw_body.len()
        );
        raw_body[..len].to_vec()
    } else {
        raw_body.to_vec()
    };

    Ok(TunnelHttpResponse {
        status,
        reason,
        headers,
        body,
        raw,
    })
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(anyhow!("incomplete chunk size line"));
        };
        let size_line = std::str::from_utf8(&data[..crlf]).context("invalid chunk size")?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).context("bad hex chunk size")?;
        data = &data[crlf + 2..];
        if size == 0 {
            anyhow::ensure!(
                data.starts_with(b"\r\n") || data.windows(4).any(|w| w == b"\r\n\r\n"),
                "incomplete final chunk terminator"
            );
            return Ok(out);
        }
        anyhow::ensure!(data.len() >= size + 2, "truncated chunk payload");
        out.extend_from_slice(&data[..size]);
        anyhow::ensure!(&data[size..size + 2] == b"\r\n", "missing chunk CRLF");
        data = &data[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_http_content_length_and_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".to_vec();
        assert!(http_response_complete(&raw));
        let parsed = parse_http_response(raw).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, br#"{"ok":true}"#);

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec();
        assert!(http_response_complete(&chunked));
        let parsed_c = parse_http_response(chunked).unwrap();
        assert_eq!(parsed_c.status, 200);
        assert_eq!(parsed_c.body, b"hello world");

        let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort".to_vec();
        assert!(!http_response_complete(&partial));
        assert!(parse_http_response(partial).is_err());
    }

    #[test]
    fn probe_args_execs_distroless_binaries_directly_and_shells_pipelines() {
        assert_eq!(
            probe_args("/usr/local/bin/etcdctl --endpoints=http://127.0.0.1:2379 endpoint health"),
            vec![
                "/usr/local/bin/etcdctl",
                "--endpoints=http://127.0.0.1:2379",
                "endpoint",
                "health"
            ]
        );
        assert_eq!(
            probe_args("/bin/mv-kv probe --json"),
            vec!["/bin/mv-kv", "probe", "--json"]
        );
        assert_eq!(
            probe_args("psql -U postgres -c 'SELECT 1' | grep -qx 1"),
            vec!["sh", "-c", "psql -U postgres -c 'SELECT 1' | grep -qx 1"]
        );
    }
}
