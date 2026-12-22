use std::collections::HashMap;
use std::env;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_postgres::NoTls;

const HTTP_PORT: u16 = 8080;

struct AppTelemetry {
    pg_ok: bool,
    pg_backend_pid: i32,
    pg_rows: i64,
    pg_sum: i64,
    pg_rtt_ms: f64,
    pg_reconnects: u64,
    pg_queries: u64,
    pg_last_err: Option<String>,

    valkey_ok: bool,
    valkey_client_id: i64,
    valkey_hits: i64,
    valkey_rtt_ms: f64,
    valkey_reconnects: u64,
    valkey_ops: u64,
    valkey_last_err: Option<String>,
}

impl Default for AppTelemetry {
    fn default() -> Self {
        Self {
            pg_ok: false,
            pg_backend_pid: 0,
            pg_rows: 0,
            pg_sum: 0,
            pg_rtt_ms: 0.0,
            pg_reconnects: 0,
            pg_queries: 0,
            pg_last_err: Some("initializing".to_string()),
            valkey_ok: false,
            valkey_client_id: 0,
            valkey_hits: 0,
            valkey_rtt_ms: 0.0,
            valkey_reconnects: 0,
            valkey_ops: 0,
            valkey_last_err: Some("initializing".to_string()),
        }
    }
}

struct SharedState {
    telemetry: Mutex<AppTelemetry>,
    pg_client: Mutex<Option<Arc<tokio_postgres::Client>>>,
    valkey_conn: Mutex<Option<BufReader<TcpStream>>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("probe") => return run_probe().await,
        Some("order") => {
            let item = args.get(2).map(|s| s.as_str()).unwrap_or("widget");
            let amt = args.get(3).map(|s| s.as_str()).unwrap_or("50");
            return run_http_post(&format!("/order?item={item}&amount={amt}")).await;
        }
        Some("bad-migration") => return run_http_post("/bad-migration").await,
        _ => {}
    }

    run_server().await
}

async fn run_server() -> Result<()> {
    let pg_host = env::var("PG_HOST").unwrap_or_else(|_| "10.64.1.10".to_string());
    let pg_dsn = format!("host={pg_host} port=5432 user=app password=multiverse dbname=shop");
    let valkey_addr = env::var("VALKEY_ADDR").unwrap_or_else(|_| "10.64.1.11:6379".to_string());

    let shared = Arc::new(SharedState {
        telemetry: Mutex::new(AppTelemetry::default()),
        pg_client: Mutex::new(None),
        valkey_conn: Mutex::new(None),
    });

    // 1. Persistent Postgres worker (holds ONE pre-fork TCP connection; tracks backend PID + reconnects!)
    {
        let st = Arc::clone(&shared);
        let dsn = pg_dsn.clone();
        tokio::spawn(async move {
            let mut connected_once = false;
            loop {
                match tokio_postgres::connect(&dsn, NoTls).await {
                    Ok((client, connection)) => {
                        let client = Arc::new(client);
                        let conn_task = tokio::spawn(async move {
                            let _ = connection.await;
                        });

                        if connected_once {
                            st.telemetry.lock().await.pg_reconnects += 1;
                            eprintln!("[mv-webapp] Postgres RECONNECTED");
                        } else {
                            // Initialize seed schema on first connect only
                            let init_sql = "
                                CREATE TABLE IF NOT EXISTS orders (
                                    id SERIAL PRIMARY KEY,
                                    item TEXT NOT NULL,
                                    amount INT NOT NULL
                                );
                                INSERT INTO orders (item, amount)
                                SELECT v.item, v.amount
                                FROM (VALUES ('gpu-node', 100), ('nvme-pool', 100), ('ebpf-tap', 100)) AS v(item, amount)
                                WHERE NOT EXISTS (SELECT 1 FROM orders);
                            ";
                            if let Err(e) = client.batch_execute(init_sql).await {
                                eprintln!("[mv-webapp] Postgres schema init err: {e}");
                                conn_task.abort();
                                tokio::time::sleep(Duration::from_millis(400)).await;
                                continue;
                            }
                            connected_once = true;
                            eprintln!("[mv-webapp] Postgres CONNECTED persistent pool socket");
                        }

                        *st.pg_client.lock().await = Some(Arc::clone(&client));

                        // Keep querying on this exact same persistent TCP connection every 500ms!
                        let mut tick = tokio::time::interval(Duration::from_millis(500));
                        loop {
                            tick.tick().await;
                            let t0 = Instant::now();
                            let res = tokio::time::timeout(
                                Duration::from_secs(3),
                                client.query_one(
                                    "SELECT count(*)::bigint, coalesce(sum(amount), 0)::bigint, pg_backend_pid() FROM orders",
                                    &[],
                                ),
                            )
                            .await;
                            let rtt = t0.elapsed().as_secs_f64() * 1000.0;

                            match res {
                                Ok(Ok(row)) => {
                                    let rows: i64 = row.get(0);
                                    let sum: i64 = row.get(1);
                                    let pid: i32 = row.get(2);
                                    let mut t = st.telemetry.lock().await;
                                    t.pg_ok = true;
                                    t.pg_rows = rows;
                                    t.pg_sum = sum;
                                    t.pg_backend_pid = pid;
                                    t.pg_rtt_ms = rtt;
                                    t.pg_queries += 1;
                                    t.pg_last_err = None;
                                }
                                Ok(Err(e)) => {
                                    let msg = e.to_string();
                                    let is_closed = client.is_closed();
                                    let mut t = st.telemetry.lock().await;
                                    t.pg_ok = false;
                                    t.pg_last_err = Some(msg);
                                    if is_closed {
                                        break;
                                    }
                                }
                                Err(_) => {
                                    let mut t = st.telemetry.lock().await;
                                    t.pg_ok = false;
                                    t.pg_last_err = Some("timeout".to_string());
                                    if client.is_closed() {
                                        break;
                                    }
                                }
                            }
                        }

                        *st.pg_client.lock().await = None;
                        conn_task.abort();
                    }
                    Err(e) => {
                        st.telemetry.lock().await.pg_last_err = Some(format!("connect: {e}"));
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
            }
        });
    }

    // 2. Persistent Valkey worker (holds ONE pre-fork RESP TCP connection; tracks CLIENT ID + reconnects!)
    {
        let st = Arc::clone(&shared);
        let addr = valkey_addr.clone();
        tokio::spawn(async move {
            let mut connected_once = false;
            loop {
                match TcpStream::connect(&addr).await {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        let mut reader = BufReader::new(stream);

                        // Query Valkey CLIENT ID to prove identical TCP session survives across forks!
                        let cid = match resp_cmd_int(&mut reader, b"*2\r\n$6\r\nCLIENT\r\n$2\r\nID\r\n").await {
                            Ok(id) => id,
                            Err(e) => {
                                st.telemetry.lock().await.valkey_last_err = Some(e.to_string());
                                tokio::time::sleep(Duration::from_millis(400)).await;
                                continue;
                            }
                        };

                        if connected_once {
                            st.telemetry.lock().await.valkey_reconnects += 1;
                            eprintln!("[mv-webapp] Valkey RECONNECTED (cid={cid})");
                        } else {
                            connected_once = true;
                            eprintln!("[mv-webapp] Valkey CONNECTED persistent TCP (cid={cid})");
                        }

                        *st.valkey_conn.lock().await = Some(reader);

                        let mut tick = tokio::time::interval(Duration::from_millis(500));
                        loop {
                            tick.tick().await;
                            let t0 = Instant::now();
                            let op_res = {
                                let mut guard = st.valkey_conn.lock().await;
                                let Some(r) = guard.as_mut() else {
                                    break;
                                };
                                tokio::time::timeout(
                                    Duration::from_millis(1500),
                                    resp_cmd_int(r, b"*2\r\n$4\r\nINCR\r\n$11\r\norders:hits\r\n"),
                                )
                                .await
                            };
                            let rtt = t0.elapsed().as_secs_f64() * 1000.0;

                            match op_res {
                                Ok(Ok(hits)) => {
                                    let mut t = st.telemetry.lock().await;
                                    t.valkey_ok = true;
                                    t.valkey_client_id = cid;
                                    t.valkey_hits = hits;
                                    t.valkey_rtt_ms = rtt;
                                    t.valkey_ops += 1;
                                    t.valkey_last_err = None;
                                }
                                Ok(Err(e)) => {
                                    let mut t = st.telemetry.lock().await;
                                    t.valkey_ok = false;
                                    t.valkey_last_err = Some(e.to_string());
                                    *st.valkey_conn.lock().await = None;
                                    break;
                                }
                                Err(_) => {
                                    // Timeout (e.g. partition!) — keep socket alive so healing resumes it without reconnect!
                                    let mut t = st.telemetry.lock().await;
                                    t.valkey_ok = false;
                                    t.valkey_last_err = Some("timeout".to_string());
                                }
                            }
                        }
                    }
                    Err(e) => {
                        st.telemetry.lock().await.valkey_last_err = Some(format!("connect: {e}"));
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
            }
        });
    }

    // 3. Minimal HTTP API on 0.0.0.0:8080
    let listener = TcpListener::bind(("0.0.0.0", HTTP_PORT)).await?;
    eprintln!("[mv-webapp] HTTP API listening on 0.0.0.0:{HTTP_PORT}");
    loop {
        let (stream, _) = listener.accept().await?;
        let st = Arc::clone(&shared);
        tokio::spawn(async move {
            let _ = handle_http(st, stream).await;
        });
    }
}

async fn resp_cmd_int(reader: &mut BufReader<TcpStream>, cmd: &[u8]) -> Result<i64> {
    reader.get_mut().write_all(cmd).await?;
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Err(anyhow!("EOF from valkey"));
    }
    let trimmed = line.trim();
    if let Some(num) = trimmed.strip_prefix(':') {
        Ok(num.parse::<i64>()?)
    } else {
        Err(anyhow!("unexpected RESP reply: {trimmed}"))
    }
}

async fn handle_http(st: Arc<SharedState>, mut stream: TcpStream) -> Result<()> {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("/");
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let params: HashMap<&str, &str> = query.split('&').filter_map(|p| p.split_once('=')).collect();

    let (status, body) = match route {
        "/status" => {
            let t = st.telemetry.lock().await;
            let json = serde_json::json!({
                "pg_ok": t.pg_ok,
                "pg_backend_pid": t.pg_backend_pid,
                "pg_rows": t.pg_rows,
                "pg_sum": t.pg_sum,
                "pg_rtt_ms": (t.pg_rtt_ms * 10.0).round() / 10.0,
                "pg_reconnects": t.pg_reconnects,
                "pg_queries": t.pg_queries,
                "pg_last_err": t.pg_last_err,
                "valkey_ok": t.valkey_ok,
                "valkey_client_id": t.valkey_client_id,
                "valkey_hits": t.valkey_hits,
                "valkey_rtt_ms": (t.valkey_rtt_ms * 10.0).round() / 10.0,
                "valkey_reconnects": t.valkey_reconnects,
                "valkey_ops": t.valkey_ops,
                "valkey_last_err": t.valkey_last_err,
            });
            ("200 OK", json.to_string())
        }
        "/order" => {
            let item = params.get("item").copied().unwrap_or("widget").to_string();
            let amount: i32 = params
                .get("amount")
                .and_then(|v| v.parse().ok())
                .unwrap_or(50);
            let pg = st.pg_client.lock().await.clone();
            match pg {
                Some(client) => {
                    match client
                        .execute(
                            "INSERT INTO orders (item, amount) VALUES ($1, $2)",
                            &[&item, &amount],
                        )
                        .await
                    {
                        Ok(_) => ("200 OK", serde_json::json!({ "ok": true, "item": item, "amount": amount }).to_string()),
                        Err(e) => ("500 Internal Server Error", serde_json::json!({ "ok": false, "error": e.to_string() }).to_string()),
                    }
                }
                None => ("503 Service Unavailable", "{\"ok\":false,\"error\":\"no pg connection\"}".to_string()),
            }
        }
        "/bad-migration" => {
            let pg = st.pg_client.lock().await.clone();
            match pg {
                Some(client) => match client.batch_execute("DROP TABLE IF EXISTS orders;").await {
                    Ok(_) => {
                        let mut t = st.telemetry.lock().await;
                        t.pg_ok = false;
                        t.pg_last_err = Some("orders table dropped by bad migration".to_string());
                        ("200 OK", "{\"dropped\":true}".to_string())
                    }
                    Err(e) => ("500 Internal Server Error", serde_json::json!({ "error": e.to_string() }).to_string()),
                },
                None => ("503 Service Unavailable", "{\"error\":\"no pg connection\"}".to_string()),
            }
        }
        _ => ("404 Not Found", "{\"error\":\"not found\"}".to_string()),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    Ok(())
}

async fn run_probe() -> Result<()> {
    let mut s = TcpStream::connect(("127.0.0.1", HTTP_PORT)).await?;
    s.write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut raw = String::new();
    s.read_to_string(&mut raw).await?;
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or(&raw);
    let v: serde_json::Value = serde_json::from_str(body)?;

    let pg_ok = v["pg_ok"].as_bool().unwrap_or(false);
    let pg_pid = v["pg_backend_pid"].as_i64().unwrap_or(0);
    let pg_rows = v["pg_rows"].as_i64().unwrap_or(0);
    let pg_sum = v["pg_sum"].as_i64().unwrap_or(0);
    let pg_rtt = v["pg_rtt_ms"].as_f64().unwrap_or(0.0);
    let pg_rc = v["pg_reconnects"].as_u64().unwrap_or(0);
    let pg_err = v["pg_last_err"].as_str().unwrap_or("");

    let vk_ok = v["valkey_ok"].as_bool().unwrap_or(false);
    let vk_cid = v["valkey_client_id"].as_i64().unwrap_or(0);
    let vk_hits = v["valkey_hits"].as_i64().unwrap_or(0);
    let vk_rtt = v["valkey_rtt_ms"].as_f64().unwrap_or(0.0);
    let vk_rc = v["valkey_reconnects"].as_u64().unwrap_or(0);
    let vk_err = v["valkey_last_err"].as_str().unwrap_or("");

    let pg_str = if pg_ok {
        format!("pg=OK(pid={pg_pid} rows={pg_rows} sum={pg_sum} rtt={pg_rtt:.1}ms rc={pg_rc})")
    } else {
        format!("pg=ERR({pg_err} rc={pg_rc})")
    };
    let vk_str = if vk_ok {
        format!("valkey=OK(cid={vk_cid} hits={vk_hits} rtt={vk_rtt:.1}ms rc={vk_rc})")
    } else {
        format!("valkey=ERR({vk_err} rc={vk_rc})")
    };

    println!("{pg_str} | {vk_str}");
    if !pg_ok || !vk_ok {
        std::process::exit(1);
    }
    Ok(())
}

async fn run_http_post(path: &str) -> Result<()> {
    let mut s = TcpStream::connect(("127.0.0.1", HTTP_PORT)).await?;
    let req = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await?;
    let mut raw = String::new();
    s.read_to_string(&mut raw).await?;
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or(&raw);
    println!("{body}");
    Ok(())
}
