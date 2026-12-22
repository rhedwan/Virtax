use anyhow::{Context, Result, anyhow};
use futures::StreamExt;
use multiverse_proto::multiverse::agent::v1::{
    ClearChaosRequest, ClearChaosResponse, FlowStatsRequest, FlowStatsResponse, QuiesceRequest,
    QuiesceResponse, SetChaosRequest, SetChaosResponse, StatusRequest, StatusResponse,
    UnquiesceRequest, UnquiesceResponse,
};
use prost::Message;
use virtax::{Client, Ended, Exec, MachineId, Written};

pub const AGENT_SERVICE: &str = "multiverse";

async fn unary_call<Req: Message, Resp: Message + Default>(
    client: &Client,
    machine_id: &MachineId,
    method: &str,
    req: &Req,
) -> Result<Resp> {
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
        let bytes = chunk.with_context(|| format!("stream chunk from {method} on {machine_id}"))?;
        response_bytes.extend_from_slice(&bytes);
    }

    Resp::decode(response_bytes.as_slice())
        .with_context(|| format!("decode response of {method} from {machine_id}"))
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
) -> Result<QuiesceResponse> {
    unary_call(
        client,
        machine_id,
        "/multiverse.agent.v1.Agent/Quiesce",
        &QuiesceRequest { timeout_ms },
    )
    .await
}

pub async fn unquiesce(client: &Client, machine_id: &MachineId) -> Result<UnquiesceResponse> {
    unary_call(
        client,
        machine_id,
        "/multiverse.agent.v1.Agent/Unquiesce",
        &UnquiesceRequest {},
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
    let mut code = 0i32;

    while let Some(item) = stream.next().await {
        match item? {
            Written::Output(b) => stdout.extend_from_slice(&b),
            Written::Errors(b) => stderr.extend_from_slice(&b),
            Written::Exited(Ended::Code(c)) => code = c,
            Written::Exited(Ended::Signal(_)) => code = 137,
            Written::Taken => return Err(anyhow!("exec session taken by another caller")),
            _ => {}
        }
    }

    Ok((
        code,
        String::from_utf8_lossy(&stdout).to_string(),
        String::from_utf8_lossy(&stderr).to_string(),
    ))
}
