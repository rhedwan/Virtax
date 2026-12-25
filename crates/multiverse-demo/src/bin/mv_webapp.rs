use std::collections::{BTreeMap, HashMap};
use std::env;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use multiverse_demo::{
    Link, Probe, SocketIdentity, http_addr, instance_id, post, request, request_line, token,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::time::{sleep, timeout};
use tokio_postgres::{Client, Config, NoTls};

const RETRY: Duration = Duration::from_millis(400);
const TICK: Duration = Duration::from_millis(500);
const SEED: &str = "
    CREATE TABLE IF NOT EXISTS public.orders (
        id SERIAL PRIMARY KEY,
        item TEXT NOT NULL,
        amount INT NOT NULL
    );
    INSERT INTO public.orders (item, amount)
    SELECT v.item, v.amount
    FROM (VALUES ('gpu-node', 100), ('nvme-pool', 100), ('ebpf-tap', 100)) AS v(item, amount)
    WHERE NOT EXISTS (SELECT 1 FROM public.orders);";
const CHECK: &str = "
    SELECT count(*), coalesce(sum(amount), 0)::bigint,
           pg_backend_pid(), current_setting('multiverse.session'),
           coalesce(string_agg(item || ':' || amount, ',' ORDER BY id), '')
    FROM public.orders";

#[derive(Default, Clone, Serialize, Deserialize)]
struct Telemetry {
    #[serde(skip)]
    pg_socket: Option<SocketIdentity>,
    #[serde(skip)]
    valkey_socket: Option<SocketIdentity>,
    pg_ok: bool,
    pg_backend_pid: Option<i32>,
    pg_session: Option<String>,
    pg_rows: Option<i64>,
    pg_sum: Option<i64>,
    pg_orders: Option<String>,
    pg_rtt_ms: Option<f64>,
    pg_attempts: u64,
    pg_connects: u64,
    pg_reconnects: u64,
    pg_queries: u64,
    pg_failures: u64,
    pg_last_err: Option<String>,
    pg_sqlstate: Option<String>,
    valkey_ok: bool,
    valkey_client_id: Option<i64>,
    valkey_session: Option<String>,
    valkey_hits: Option<i64>,
    valkey_marker: Option<String>,
    valkey_rtt_ms: Option<f64>,
    valkey_attempts: u64,
    valkey_connects: u64,
    valkey_reconnects: u64,
    valkey_ops: u64,
    valkey_failures: u64,
    valkey_last_err: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct WebProbe {
    #[serde(flatten)]
    probe: Probe,
    #[serde(flatten)]
    telemetry: Telemetry,
}

impl Telemetry {
    fn status(&self, instance: &str) -> WebProbe {
        let mut links = BTreeMap::new();
        if let (Some(id), Some(socket)) = (&self.pg_session, &self.pg_socket) {
            links.insert(
                "db".to_owned(),
                Link {
                    id: id.clone(),
                    progress: self.pg_queries,
                    healthy: self.pg_ok,
                    socket: socket.clone(),
                    peer_instance: None,
                },
            );
        }
        if let (Some(id), Some(socket)) = (&self.valkey_session, &self.valkey_socket) {
            links.insert(
                "cache".to_owned(),
                Link {
                    id: id.clone(),
                    progress: self.valkey_ops,
                    healthy: self.valkey_ok,
                    socket: socket.clone(),
                    peer_instance: None,
                },
            );
        }
        let active = links.values().filter(|link| link.healthy).count();
        WebProbe {
            probe: Probe {
                schema_version: 1,
                node: env::var("MV_NODE_NAME").unwrap_or_else(|_| "webapp".into()),
                boot_branch: env::var("MV_BRANCH").ok(),
                instance: instance.to_owned(),
                ready: active == 2
                    && self.pg_backend_pid.is_some()
                    && self.valkey_client_id.is_some(),
                expected_peers: 2,
                active_peers: active,
                tcp_attempts: self.pg_attempts + self.valkey_attempts,
                tcp_connects: self.pg_connects + self.valkey_connects,
                tcp_reconnects: self.pg_reconnects + self.valkey_reconnects,
                successful_ops: self.pg_queries + self.valkey_ops,
                failed_ops: self.pg_failures + self.valkey_failures,
                links,
            },
            telemetry: self.clone(),
        }
    }

    fn pg_error(&mut self, error: &anyhow::Error) {
        self.pg_ok = false;
        self.pg_failures += 1;
        self.pg_last_err = Some(error.to_string());
        self.pg_sqlstate = error
            .downcast_ref::<tokio_postgres::Error>()
            .and_then(|e| e.code())
            .map(|c| c.code().to_owned());
        self.pg_rows = None;
        self.pg_sum = None;
        self.pg_orders = None;
    }

    fn cache_error(&mut self, message: String) {
        self.valkey_ok = false;
        self.valkey_failures += 1;
        self.valkey_last_err = Some(message);
    }
}

struct CacheWrite {
    marker: String,
    reply: oneshot::Sender<Result<()>>,
}

struct Shared {
    instance: String,
    telemetry: Mutex<Telemetry>,
    pg: Mutex<Option<Client>>,
    writes: mpsc::Sender<CacheWrite>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("probe") => run_probe(args.get(2).is_some_and(|a| a == "--json")).await,
        Some("order") => {
            let item = token(args.get(2).map_or("widget", String::as_str))?;
            let amt = args.get(3).map_or("50", String::as_str).parse::<i32>()?;
            post(&format!("/order?item={item}&amount={amt}")).await
        }
        Some("cache-set") => {
            post(&format!(
                "/cache-set?marker={}",
                token(args.get(2).context("expected marker")?)?
            ))
            .await
        }
        Some("bad-migration") => {
            post(&format!(
                "/bad-migration?run={}",
                token(args.get(2).context("expected disposable test run ID")?)?
            ))
            .await
        }
        Some("server") | None => run_server().await,
        _ => bail!("unknown command"),
    }
}

async fn run_server() -> Result<()> {
    let pg_host = env::var("PG_HOST").unwrap_or_else(|_| "10.64.1.10".into());
    let pg_port = env::var("PG_PORT")
        .unwrap_or_else(|_| "5432".into())
        .parse::<u16>()?;
    let addr = env::var("VALKEY_ADDR").unwrap_or_else(|_| "10.64.1.11:6379".into());
    let (writes, mut inbox) = mpsc::channel(8);
    let shared = Arc::new(Shared {
        instance: instance_id()?,
        telemetry: Mutex::new(Telemetry::default()),
        pg: Mutex::new(None),
        writes,
    });

    let db = shared.clone();
    tokio::spawn(async move {
        let mut seeded = false;
        loop {
            db.telemetry.lock().await.pg_attempts += 1;
            if let Err(error) = postgres_session(&db, (&pg_host, pg_port), &mut seeded).await {
                db.telemetry.lock().await.pg_error(&error);
            }
            *db.pg.lock().await = None;
            sleep(RETRY).await;
        }
    });
    let cache = shared.clone();
    tokio::spawn(async move {
        loop {
            cache.telemetry.lock().await.valkey_attempts += 1;
            if let Err(error) = valkey_session(&cache, &addr, &mut inbox).await {
                cache.telemetry.lock().await.cache_error(error.to_string());
            }
            sleep(RETRY).await;
        }
    });

    let listener = TcpListener::bind(http_addr()?).await?;
    loop {
        let (mut stream, addr) = listener.accept().await?;
        let st = shared.clone();
        tokio::spawn(async move {
            let result = timeout(
                Duration::from_secs(5),
                handle_http(&st, &mut stream, addr.ip().is_loopback()),
            )
            .await;
            let (status, body) = match result {
                Ok(Ok(body)) => ("200 OK", body),
                Ok(Err(e)) => (
                    "500 Internal Server Error",
                    serde_json::json!({"error":e.to_string()}).to_string(),
                ),
                Err(_) => ("504 Gateway Timeout", r#"{"error":"timeout"}"#.into()),
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            if let Err(e) = stream.write_all(response.as_bytes()).await {
                eprintln!("HTTP write: {e}");
            }
        });
    }
}

async fn postgres_session(st: &Shared, addr: (&str, u16), seeded: &mut bool) -> Result<()> {
    let stream = timeout(Duration::from_secs(8), TcpStream::connect(addr)).await??;
    let socket = SocketIdentity::capture(&stream)?;
    // Count TCP establishment even when the subsequent SQL handshake fails.
    let session = {
        let mut t = st.telemetry.lock().await;
        t.pg_socket = Some(socket);
        t.pg_session = None;
        t.pg_connects += 1;
        if t.pg_connects > 1 {
            t.pg_reconnects += 1;
        }
        format!("pg-{}-{}", st.instance, t.pg_connects)
    };
    stream.set_nodelay(true)?;
    let mut config = Config::new();
    config.user("app").password("multiverse").dbname("shop");
    let (client, connection) =
        timeout(Duration::from_secs(8), config.connect_raw(stream, NoTls)).await??;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("PostgreSQL connection: {e}");
        }
    });
    if !*seeded {
        timeout(Duration::from_secs(8), client.batch_execute(SEED)).await??;
        *seeded = true;
    }
    timeout(
        Duration::from_secs(3),
        client.query_one(
            "SELECT set_config('multiverse.session', $1, false)",
            &[&session],
        ),
    )
    .await??;
    *st.pg.lock().await = Some(client);
    loop {
        let start = Instant::now();
        let guard = st.pg.lock().await;
        let client = guard.as_ref().context("missing PostgreSQL client")?;
        let res = timeout(Duration::from_secs(3), client.query_one(CHECK, &[])).await;
        let mut t = st.telemetry.lock().await;
        match res {
            Ok(Ok(row)) => {
                let observed: String = row.try_get(3)?;
                ensure!(observed == session, "PostgreSQL session mismatch");
                t.pg_backend_pid = Some(row.try_get(2)?);
                t.pg_session = Some(observed);
                t.pg_rows = Some(row.try_get(0)?);
                t.pg_sum = Some(row.try_get(1)?);
                t.pg_orders = Some(row.try_get(4)?);
                t.pg_rtt_ms = Some(start.elapsed().as_secs_f64() * 1000.);
                t.pg_queries += 1;
                t.pg_ok = true;
                t.pg_last_err = None;
                t.pg_sqlstate = None;
            }
            Ok(Err(e)) if client.is_closed() => return Err(e.into()),
            Ok(Err(e)) => t.pg_error(&e.into()),
            Err(e) => t.pg_error(&e.into()),
        }
        drop(t);
        drop(guard);
        sleep(TICK).await;
    }
}

type Cache = BufReader<TcpStream>;

// Only the integer, simple string and bulk string replies used by this demo.
async fn command(reader: &mut Cache, args: &[&str]) -> Result<Option<String>> {
    use std::fmt::Write;
    let mut cmd = format!("*{}\r\n", args.len());
    for arg in args {
        write!(&mut cmd, "${}\r\n{arg}\r\n", arg.len())?;
    }
    reader.get_mut().write_all(cmd.as_bytes()).await?;
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let line = line
        .strip_suffix("\r\n")
        .context("incomplete RESP response")?;
    match line.as_bytes().first() {
        Some(b'+' | b':') => Ok(Some(line[1..].to_owned())),
        Some(b'$') => {
            if line == "$-1" {
                return Ok(None);
            }
            let n: usize = line[1..].parse()?;
            ensure!(n <= 4096, "unexpected bulk reply length");
            let mut bytes = vec![0; n + 2];
            reader.read_exact(&mut bytes).await?;
            ensure!(&bytes[n..] == b"\r\n", "bad RESP terminator");
            bytes.truncate(n);
            Ok(Some(String::from_utf8(bytes)?))
        }
        _ => bail!("unexpected RESP reply {line}"),
    }
}

struct CacheSample {
    client_id: i64,
    session: String,
    hits: i64,
    marker: Option<String>,
}

async fn sample(reader: &mut Cache, session: &str) -> Result<CacheSample> {
    let name = command(reader, &["CLIENT", "GETNAME"])
        .await?
        .context("missing client name")?;
    ensure!(name == session, "Valkey session mismatch");
    let client_id = command(reader, &["CLIENT", "ID"])
        .await?
        .context("missing client ID")?
        .parse()?;
    let hits = command(reader, &["INCR", "orders:hits"])
        .await?
        .context("missing count")?
        .parse()?;
    let marker = command(reader, &["GET", "orders:marker"]).await?;
    Ok(CacheSample {
        client_id,
        session: name,
        hits,
        marker,
    })
}

async fn valkey_session(
    st: &Shared,
    addr: &str,
    inbox: &mut mpsc::Receiver<CacheWrite>,
) -> Result<()> {
    let stream = timeout(Duration::from_secs(8), TcpStream::connect(addr)).await??;
    let session = {
        let mut t = st.telemetry.lock().await;
        t.valkey_socket = Some(SocketIdentity::capture(&stream)?);
        t.valkey_session = None;
        t.valkey_connects += 1;
        if t.valkey_connects > 1 {
            t.valkey_reconnects += 1;
        }
        format!("cache-{}-{}", st.instance, t.valkey_connects)
    };
    stream.set_nodelay(true)?;
    let mut reader = BufReader::new(stream);
    ensure!(
        timeout(
            Duration::from_secs(3),
            command(&mut reader, &["CLIENT", "SETNAME", &session])
        )
        .await??
        .as_deref()
            == Some("OK"),
        "Valkey refused CLIENT SETNAME"
    );
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = tick.tick() => (),
            write = inbox.recv() => {
                let write = write.context("marker channel closed")?;
                if write.reply.is_closed() { continue; }
                let result = timeout(Duration::from_secs(3),command(&mut reader,&["SET","orders:marker",&write.marker])).await??;
                ensure!(result.as_deref()==Some("OK"),"marker SET failed");
                let _ = write.reply.send(Ok(()));
            }
        }
        let start = Instant::now();
        let op = sample(&mut reader, &session);
        tokio::pin!(op);
        // Keep the original pending RESP request alive through a short partition.
        // Re-issuing it would consume the previous response as a new success.
        let sample = match timeout(Duration::from_millis(1500), &mut op).await {
            Ok(result) => result?,
            Err(_) => {
                st.telemetry.lock().await.cache_error("timeout".into());
                timeout(Duration::from_secs(30), op).await??
            }
        };
        let mut t = st.telemetry.lock().await;
        t.valkey_ok = true;
        t.valkey_session = Some(sample.session);
        t.valkey_client_id = Some(sample.client_id);
        t.valkey_rtt_ms = Some(start.elapsed().as_secs_f64() * 1000.);
        t.valkey_hits = Some(sample.hits);
        t.valkey_marker = sample.marker;
        t.valkey_ops += 1;
        t.valkey_last_err = None;
    }
}

async fn handle_http(st: &Shared, stream: &mut TcpStream, local: bool) -> Result<String> {
    let req = request_line(stream).await?;
    let mut parts = req.split_whitespace();
    let method = parts.next().context("missing method")?;
    let path = parts.next().context("missing path")?;
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let params: HashMap<_, _> = query.split('&').filter_map(|s| s.split_once('=')).collect();
    if route == "/status" {
        return Ok(serde_json::to_string(
            &st.telemetry.lock().await.status(&st.instance),
        )?);
    }
    if route == "/orders" && method == "GET" {
        let guard = st.pg.lock().await;
        let client = guard.as_ref().context("no PostgreSQL connection")?;
        let row = timeout(Duration::from_secs(3), client.query_one(CHECK, &[])).await??;
        let count: i64 = row.try_get(0)?;
        let sum: i64 = row.try_get(1)?;
        let orders: String = row.try_get(4)?;
        return Ok(serde_json::json!({
            "count": count,
            "sum": sum,
            "orders": orders,
        })
        .to_string());
    }
    // Payments live in a table the demo fills with millions of rows, so that
    // schema changes on it take long enough to matter (scripts/e2e-migration.sh).
    if route == "/payment" && method == "GET" {
        let account = params
            .get("account")
            .context("missing account")?
            .parse::<i32>()?;
        let guard = st.pg.lock().await;
        let client = guard.as_ref().context("no PostgreSQL connection")?;
        let row = client
            .query_one(
                "SELECT count(*), coalesce(sum(amount), 0)::bigint FROM public.payments WHERE account = $1",
                &[&account],
            )
            .await?;
        let count: i64 = row.try_get(0)?;
        let sum: i64 = row.try_get(1)?;
        return Ok(serde_json::json!({"account": account, "count": count, "sum": sum}).to_string());
    }
    ensure!(method == "POST", "expected POST");
    match route {
        "/payment" => {
            let account = params
                .get("account")
                .context("missing account")?
                .parse::<i32>()?;
            let amount = params
                .get("amount")
                .context("missing amount")?
                .parse::<i32>()?;
            let guard = st.pg.lock().await;
            let client = guard.as_ref().context("no PostgreSQL connection")?;
            let rows = client
                .execute(
                    "INSERT INTO public.payments (account, amount) VALUES ($1, $2)",
                    &[&account, &amount],
                )
                .await?;
            ensure!(rows == 1, "payment not inserted");
            Ok(serde_json::json!({"ok": true, "account": account, "amount": amount}).to_string())
        }
        "/order" => {
            let item = token(params.get("item").context("missing item")?)?;
            let amount = params
                .get("amount")
                .context("missing amount")?
                .parse::<i32>()?;
            let guard = st.pg.lock().await;
            let client = guard.as_ref().context("no PostgreSQL connection")?;
            let rows = client
                .execute(
                    "INSERT INTO public.orders (item,amount) VALUES ($1,$2)",
                    &[&item, &amount],
                )
                .await?;
            ensure!(rows == 1, "order not inserted");
            Ok(serde_json::json!({"ok":true,"item":item,"amount":amount}).to_string())
        }
        "/cache-set" => {
            let marker = token(params.get("marker").context("missing marker")?)?.to_owned();
            let (reply, rx) = oneshot::channel();
            st.writes
                .try_send(CacheWrite { marker, reply })
                .map_err(|_| anyhow!("cache unavailable"))?;
            rx.await??;
            Ok(r#"{"ok":true}"#.into())
        }
        "/bad-migration" => {
            ensure!(local, "local disposable demo only");
            let run = token(params.get("run").context("missing run ID")?)?;
            ensure!(
                run.starts_with("mv")
                    && run.len() >= 12
                    && env::var("MV_TEST_RUN").as_deref() == Ok(run),
                "not a disposable test run"
            );
            let mut guard = st.pg.lock().await;
            let tx = guard
                .as_mut()
                .context("no PostgreSQL connection")?
                .transaction()
                .await?;
            tx.batch_execute("LOCK TABLE public.orders IN ACCESS EXCLUSIVE MODE")
                .await?;
            let row = tx.query_one(CHECK, &[]).await?;
            let orders: String = row.try_get(4)?;
            ensure!(
                orders == format!("gpu-node:100,nvme-pool:100,ebpf-tap:100,{run}-1:101"),
                "refuse migration outside synthetic branch 1"
            );
            tx.batch_execute("DROP TABLE public.orders").await?;
            let dropped: bool = tx
                .query_one("SELECT to_regclass('public.orders') IS NULL", &[])
                .await?
                .try_get(0)?;
            ensure!(dropped, "orders table still present");
            tx.commit().await?;
            Ok(r#"{"dropped":true}"#.into())
        }
        _ => bail!("unknown route"),
    }
}

async fn run_probe(json: bool) -> Result<()> {
    let body = request("127.0.0.1", "/status").await?;
    let v: WebProbe = serde_json::from_str(&body)?;
    if json {
        println!("{body}");
    } else {
        let t = v.telemetry;
        let pg = if t.pg_ok {
            format!(
                "pg=OK(pid={} rows={} sum={} rtt={:.1}ms rc={})",
                t.pg_backend_pid.context("missing PID")?,
                t.pg_rows.context("missing rows")?,
                t.pg_sum.context("missing sum")?,
                t.pg_rtt_ms.context("missing PG latency")?,
                t.pg_reconnects
            )
        } else {
            format!(
                "pg=ERR({} rc={})",
                t.pg_last_err.as_deref().unwrap_or("initializing"),
                t.pg_reconnects
            )
        };
        let cache = if t.valkey_ok {
            format!(
                "valkey=OK(cid={} hits={} rtt={:.1}ms rc={})",
                t.valkey_client_id.context("missing client ID")?,
                t.valkey_hits.context("missing counter")?,
                t.valkey_rtt_ms.context("missing cache latency")?,
                t.valkey_reconnects
            )
        } else {
            format!(
                "valkey=ERR({} rc={})",
                t.valkey_last_err.as_deref().unwrap_or("initializing"),
                t.valkey_reconnects
            )
        };
        println!("{pg} | {cache}");
    }
    if !v.probe.ready {
        std::process::exit(1);
    }
    Ok(())
}
