use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::Local;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use multiverse_core::engine::{BranchLiveReport, CowMemorySummary, NodeLiveReport};
use multiverse_core::{ClusterBranch, ClusterState, MultiverseEngine};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Gauge, List, ListItem, ListState, Paragraph, Row, Sparkline, Table, Wrap,
};
use ratatui::{Frame, Terminal};
use tokio::sync::{Mutex, Notify, mpsc};

const SPARK_HISTORY: usize = 48;
const LOG_HISTORY: usize = 32;

pub struct TopOptions {
    pub probe_cmd: Option<String>,
    pub interval_ms: u64,
    pub render_once: bool,
    pub width: u16,
    pub height: u16,
}

#[derive(Clone)]
struct PollSnapshot {
    state: ClusterState,
    reports: Vec<BranchLiveReport>,
    cow: Vec<CowMemorySummary>,
    captured_at: Instant,
}

enum UiEvent {
    Poll(Result<PollSnapshot, String>),
    ActionFinished { ok: bool, msg: String },
}

#[derive(Clone, Copy)]
enum LogLevel {
    Info,
    Ok,
    Chaos,
    Error,
}

#[derive(Clone)]
struct LogEntry {
    ts: String,
    level: LogLevel,
    msg: String,
}

#[derive(Clone)]
struct TreeEntry {
    branch_name: String,
    prefix_art: String,
    generation: u32,
    subnet_cidr: String,
    vm_count: usize,
    flows: u32,
    rw_total: u64,
    drop_total: u64,
    chaos: Vec<String>,
}

#[derive(Default)]
struct RateTracker {
    last_rw: HashMap<String, (Instant, u64)>,
    last_drop: HashMap<String, (Instant, u64)>,
    rw_history: HashMap<String, VecDeque<u64>>,
    drop_history: HashMap<String, VecDeque<u64>>,
}

impl RateTracker {
    fn record(&mut self, branch: &str, now: Instant, rw_total: u64, drop_total: u64) -> (u64, u64) {
        let rw_rate = match self.last_rw.insert(branch.to_string(), (now, rw_total)) {
            Some((prev_t, prev_v)) => {
                let dt = now.duration_since(prev_t).as_secs_f64().max(0.1);
                (rw_total.saturating_sub(prev_v) as f64 / dt).round() as u64
            }
            None => 0,
        };
        let drop_rate = match self.last_drop.insert(branch.to_string(), (now, drop_total)) {
            Some((prev_t, prev_v)) => {
                let dt = now.duration_since(prev_t).as_secs_f64().max(0.1);
                (drop_total.saturating_sub(prev_v) as f64 / dt).round() as u64
            }
            None => 0,
        };

        let rw_q = self
            .rw_history
            .entry(branch.to_string())
            .or_insert_with(|| VecDeque::with_capacity(SPARK_HISTORY));
        if rw_q.len() >= SPARK_HISTORY {
            rw_q.pop_front();
        }
        rw_q.push_back(rw_rate);

        let dr_q = self
            .drop_history
            .entry(branch.to_string())
            .or_insert_with(|| VecDeque::with_capacity(SPARK_HISTORY));
        if dr_q.len() >= SPARK_HISTORY {
            dr_q.pop_front();
        }
        dr_q.push_back(drop_rate);

        (rw_rate, drop_rate)
    }

    fn rw_slice(&self, branch: &str) -> Vec<u64> {
        self.rw_history
            .get(branch)
            .map(|q| q.iter().copied().collect())
            .unwrap_or_default()
    }

    fn drop_slice(&self, branch: &str) -> Vec<u64> {
        self.drop_history
            .get(branch)
            .map(|q| q.iter().copied().collect())
            .unwrap_or_default()
    }
}

struct AppState {
    cluster_name: String,
    snapshot_count: usize,
    tree_entries: Vec<TreeEntry>,
    reports_by_branch: BTreeMap<String, BranchLiveReport>,
    snapshots_by_name: BTreeMap<String, String>, // snapshot_name -> source_branch
    cow: Vec<CowMemorySummary>,
    selected_branch_idx: usize,
    selected_node_idx: usize,
    probe_enabled: bool,
    probe_cmd: Option<String>,
    interval_ms: u64,
    rates: RateTracker,
    logs: VecDeque<LogEntry>,
    in_flight_action: Option<String>,
    spinner_tick: usize,
    last_poll_ok: Option<Instant>,
    fork_seq: u32,
}

impl AppState {
    fn new(opts: &TopOptions) -> Self {
        let mut s = Self {
            cluster_name: "loading...".to_string(),
            snapshot_count: 0,
            tree_entries: Vec::new(),
            reports_by_branch: BTreeMap::new(),
            snapshots_by_name: BTreeMap::new(),
            cow: Vec::new(),
            selected_branch_idx: 0,
            selected_node_idx: 0,
            probe_enabled: opts.probe_cmd.is_some(),
            probe_cmd: opts.probe_cmd.clone(),
            interval_ms: opts.interval_ms,
            rates: RateTracker::default(),
            logs: VecDeque::with_capacity(LOG_HISTORY),
            in_flight_action: None,
            spinner_tick: 0,
            last_poll_ok: None,
            fork_seq: 1,
        };
        s.push_log(
            LogLevel::Info,
            "Connected to Virtax Control API. Press [f] fork, [i] isolate, [l] loss+delay, [h] heal, [r] rewind.",
        );
        s
    }

    fn push_log(&mut self, level: LogLevel, msg: impl Into<String>) {
        if self.logs.len() >= LOG_HISTORY {
            self.logs.pop_front();
        }
        self.logs.push_back(LogEntry {
            ts: Local::now().format("%H:%M:%S").to_string(),
            level,
            msg: msg.into(),
        });
    }

    fn apply_poll(&mut self, snap: PollSnapshot) {
        let prev_selected_name = self.selected_branch_name().map(|s| s.to_string());

        self.cluster_name = snap.state.name.clone();
        self.snapshot_count = snap.state.snapshots.len();
        self.snapshots_by_name = snap
            .state
            .snapshots
            .iter()
            .map(|(k, v)| (k.clone(), v.source_branch.clone()))
            .collect();
        self.cow = snap.cow;
        self.last_poll_ok = Some(snap.captured_at);

        let mut report_map = BTreeMap::new();
        for r in snap.reports {
            let (_, tx_rw, rx_rw, dropped) = summarize_ebpf(&r);
            self.rates
                .record(&r.branch.name, snap.captured_at, tx_rw + rx_rw, dropped);
            report_map.insert(r.branch.name.clone(), r);
        }
        self.reports_by_branch = report_map;
        self.tree_entries = build_tree_entries(&snap.state, &self.reports_by_branch);

        // Preserve cursor selection by branch name across polls
        if let Some(prev) = prev_selected_name {
            if let Some(pos) = self
                .tree_entries
                .iter()
                .position(|e| e.branch_name == prev)
            {
                self.selected_branch_idx = pos;
            }
        }
        if self.selected_branch_idx >= self.tree_entries.len() && !self.tree_entries.is_empty() {
            self.selected_branch_idx = self.tree_entries.len() - 1;
        }
        self.clamp_node_selection();
    }

    fn selected_branch_name(&self) -> Option<&str> {
        self.tree_entries
            .get(self.selected_branch_idx)
            .map(|e| e.branch_name.as_str())
    }

    fn selected_report(&self) -> Option<&BranchLiveReport> {
        self.selected_branch_name()
            .and_then(|n| self.reports_by_branch.get(n))
    }

    fn selected_node_name(&self) -> Option<String> {
        self.selected_report()
            .and_then(|r| r.nodes.get(self.selected_node_idx))
            .map(|n| n.name.clone())
    }

    fn clamp_node_selection(&mut self) {
        let count = self.selected_report().map(|r| r.nodes.len()).unwrap_or(0);
        if count == 0 {
            self.selected_node_idx = 0;
        } else if self.selected_node_idx >= count {
            self.selected_node_idx = count - 1;
        }
    }

    fn move_branch(&mut self, delta: isize) {
        if self.tree_entries.is_empty() {
            return;
        }
        let len = self.tree_entries.len() as isize;
        let next = (self.selected_branch_idx as isize + delta).rem_euclid(len);
        self.selected_branch_idx = next as usize;
        self.clamp_node_selection();
    }

    fn cycle_node(&mut self, delta: isize) {
        let count = self.selected_report().map(|r| r.nodes.len()).unwrap_or(0);
        if count == 0 {
            return;
        }
        let next = (self.selected_node_idx as isize + delta).rem_euclid(count as isize);
        self.selected_node_idx = next as usize;
    }

    fn next_fork_name(&mut self, parent: &str) -> String {
        loop {
            let candidate = format!("{parent}-f{}", self.fork_seq);
            self.fork_seq += 1;
            if !self.reports_by_branch.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    fn total_live_vms(&self) -> usize {
        self.reports_by_branch
            .values()
            .flat_map(|r| r.nodes.iter())
            .filter(|n| !n.killed)
            .count()
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

pub async fn run(engine: MultiverseEngine, opts: TopOptions) -> Result<()> {
    let engine = Arc::new(engine);

    if opts.render_once {
        let mut app = AppState::new(&opts);
        let snap1 = fetch_poll(&engine, opts.probe_cmd.clone()).await?;
        app.apply_poll(snap1);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let snap2 = fetch_poll(&engine, opts.probe_cmd.clone()).await?;
        app.apply_poll(snap2);
        // Select first forked branch if present so sparkline & eBPF rewrite rate shine!
        if app.tree_entries.len() > 1 {
            app.selected_branch_idx = 1;
        }
        let rendered = render_headless_string(&app, opts.width, opts.height)?;
        println!("{rendered}");
        return Ok(());
    }

    // Install clean panic hook so terminal is never left in raw mode
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        orig_hook(info);
    }));

    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = AppState::new(&opts);
    let (tx, mut rx) = mpsc::unbounded_channel::<UiEvent>();
    let poll_notify = Arc::new(Notify::new());
    let probe_shared = Arc::new(Mutex::new(opts.probe_cmd.clone()));
    let action_lock = Arc::new(Mutex::new(()));

    // Background polling loop
    {
        let eng = Arc::clone(&engine);
        let tx_poll = tx.clone();
        let notify = Arc::clone(&poll_notify);
        let probe_cfg = Arc::clone(&probe_shared);
        let interval = Duration::from_millis(opts.interval_ms.max(400));
        tokio::spawn(async move {
            loop {
                let probe = probe_cfg.lock().await.clone();
                let res = fetch_poll(&eng, probe)
                    .await
                    .map_err(|e| format!("{e:#}"));
                if tx_poll.send(UiEvent::Poll(res)).is_err() {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = notify.notified() => {}
                }
            }
        });
    }

    let mut tick_interval = tokio::time::interval(Duration::from_millis(120));

    loop {
        terminal.draw(|frame| draw_ui(frame, &app))?;

        // Drain any pending async events
        while let Ok(ev) = rx.try_recv() {
            match ev {
                UiEvent::Poll(Ok(snap)) => app.apply_poll(snap),
                UiEvent::Poll(Err(err)) => {
                    app.push_log(LogLevel::Error, format!("Poll error: {err}"));
                }
                UiEvent::ActionFinished { ok, msg } => {
                    app.in_flight_action = None;
                    app.push_log(if ok { LogLevel::Ok } else { LogLevel::Error }, msg);
                    poll_notify.notify_one();
                }
            }
        }

        // Poll keyboard non-blockingly
        if event::poll(Duration::from_millis(40))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if key.code == KeyCode::Char('q')
                    || (key.code == KeyCode::Char('c')
                        && key.modifiers.contains(KeyModifiers::CONTROL))
                {
                    break;
                }

                match key.code {
                    KeyCode::Down => app.move_branch(1),
                    KeyCode::Up => app.move_branch(-1),
                    KeyCode::Char('[') | KeyCode::Left => app.cycle_node(-1),
                    KeyCode::Char(']') | KeyCode::Right => app.cycle_node(1),
                    KeyCode::Char('p') => {
                        app.probe_enabled = !app.probe_enabled;
                        let active_probe = if app.probe_enabled {
                            let cmd = app
                                .probe_cmd
                                .clone()
                                .unwrap_or_else(|| "/bin/mv-kv probe".to_string());
                            app.probe_cmd = Some(cmd.clone());
                            Some(cmd)
                        } else {
                            None
                        };
                        *probe_shared.lock().await = active_probe.clone();
                        app.push_log(
                            LogLevel::Info,
                            match active_probe {
                                Some(c) => format!("Live app probe enabled: {c}"),
                                None => "Live app probe paused".to_string(),
                            },
                        );
                        poll_notify.notify_one();
                    }
                    KeyCode::Char('f') => {
                        if app.in_flight_action.is_some() {
                            app.push_log(LogLevel::Info, "Another action is already in flight...");
                        } else if let Some(src) = app.selected_branch_name().map(|s| s.to_string())
                        {
                            let dst = app.next_fork_name(&src);
                            let label = format!("Forking {src} -> {dst}...");
                            app.in_flight_action = Some(label.clone());
                            app.push_log(LogLevel::Info, label);
                            spawn_action(
                                Arc::clone(&engine),
                                Arc::clone(&action_lock),
                                tx.clone(),
                                move |eng| async move {
                                    let rep = eng.fork(&src, vec![dst.clone()], None).await?;
                                    Ok(format!(
                                        "Forked {src} -> {dst} in {} ms (cut: {} ms, snap: {})",
                                        rep.total_ms,
                                        rep.snapshot.cut_duration_ms,
                                        rep.snapshot.name
                                    ))
                                },
                            );
                        }
                    }
                    KeyCode::Char('s') => {
                        if app.in_flight_action.is_some() {
                            app.push_log(LogLevel::Info, "Another action is already in flight...");
                        } else if let Some(src) = app.selected_branch_name().map(|s| s.to_string())
                        {
                            let label = format!("Capturing global cut of {src}...");
                            app.in_flight_action = Some(label.clone());
                            app.push_log(LogLevel::Info, label);
                            spawn_action(
                                Arc::clone(&engine),
                                Arc::clone(&action_lock),
                                tx.clone(),
                                move |eng| async move {
                                    let snap = eng.snapshot(&src, None).await?;
                                    Ok(format!(
                                        "Snapshot '{}' captured from {src} in {} ms",
                                        snap.name, snap.cut_duration_ms
                                    ))
                                },
                            );
                        }
                    }
                    KeyCode::Char('i') => {
                        if let (Some(branch), Some(node)) = (
                            app.selected_branch_name().map(|s| s.to_string()),
                            app.selected_node_name(),
                        ) {
                            let label = format!("Isolating {branch}/{node}...");
                            app.in_flight_action = Some(label.clone());
                            app.push_log(LogLevel::Chaos, label);
                            spawn_action(
                                Arc::clone(&engine),
                                Arc::clone(&action_lock),
                                tx.clone(),
                                move |eng| async move {
                                    eng.chaos_isolate(&branch, &node).await?;
                                    Ok(format!("Split-brain isolate active on {branch}/{node}"))
                                },
                            );
                        }
                    }
                    KeyCode::Char('l') => {
                        if let (Some(branch), Some(node)) = (
                            app.selected_branch_name().map(|s| s.to_string()),
                            app.selected_node_name(),
                        ) {
                            let label = format!("Injecting 25% loss + 80ms netem on {branch}/{node}...");
                            app.in_flight_action = Some(label.clone());
                            app.push_log(LogLevel::Chaos, label);
                            spawn_action(
                                Arc::clone(&engine),
                                Arc::clone(&action_lock),
                                tx.clone(),
                                move |eng| async move {
                                    eng.chaos_loss(&branch, &node, None, 25.0, None).await?;
                                    eng.chaos_latency(&branch, &node, 80, 20, 0.0).await?;
                                    Ok(format!(
                                        "Applied 25% eBPF loss + 80ms/20ms netem on {branch}/{node}"
                                    ))
                                },
                            );
                        }
                    }
                    KeyCode::Char('k') => {
                        if let (Some(branch), Some(node)) = (
                            app.selected_branch_name().map(|s| s.to_string()),
                            app.selected_node_name(),
                        ) {
                            let label = format!("Killing {branch}/{node}...");
                            app.in_flight_action = Some(label.clone());
                            app.push_log(LogLevel::Chaos, label);
                            spawn_action(
                                Arc::clone(&engine),
                                Arc::clone(&action_lock),
                                tx.clone(),
                                move |eng| async move {
                                    eng.chaos_kill(&branch, &node).await?;
                                    Ok(format!("Force-stopped {branch}/{node}"))
                                },
                            );
                        }
                    }
                    KeyCode::Char('h') => {
                        if let Some(branch) = app.selected_branch_name().map(|s| s.to_string()) {
                            let label = format!("Healing chaos on {branch}...");
                            app.in_flight_action = Some(label.clone());
                            app.push_log(LogLevel::Info, label);
                            spawn_action(
                                Arc::clone(&engine),
                                Arc::clone(&action_lock),
                                tx.clone(),
                                move |eng| async move {
                                    eng.chaos_heal(&branch).await?;
                                    Ok(format!("Healed all eBPF + netem chaos on {branch}"))
                                },
                            );
                        }
                    }
                    KeyCode::Char('r') => {
                        if app.in_flight_action.is_some() {
                            app.push_log(LogLevel::Info, "Another action is already in flight...");
                        } else if let Some(rep) = app.selected_report() {
                            let branch = rep.branch.name.clone();
                            let snap = rep.branch.parent_snapshot.clone().or_else(|| {
                                app.snapshots_by_name.keys().next_back().cloned()
                            });
                            if let Some(snap_name) = snap {
                                let label = format!("Rewinding {branch} -> {snap_name}...");
                                app.in_flight_action = Some(label.clone());
                                app.push_log(LogLevel::Info, label);
                                spawn_action(
                                    Arc::clone(&engine),
                                    Arc::clone(&action_lock),
                                    tx.clone(),
                                    move |eng| async move {
                                        let b = eng.rewind(&branch, &snap_name).await?;
                                        Ok(format!(
                                            "Rewound {branch} -> {snap_name} in {} ms ({})",
                                            b.fork_duration_ms.unwrap_or(0),
                                            b.subnet_cidr
                                        ))
                                    },
                                );
                            } else {
                                app.push_log(
                                    LogLevel::Error,
                                    "No snapshot available yet. Press [s] to capture one first.",
                                );
                            }
                        }
                    }
                    KeyCode::Char('d') => {
                        if app.in_flight_action.is_some() {
                            app.push_log(LogLevel::Info, "Another action is already in flight...");
                        } else if let Some(rep) = app.selected_report() {
                            if rep.branch.parent_branch.is_none() {
                                app.push_log(
                                    LogLevel::Error,
                                    "Refusing to destroy root branch from TUI (use `multiverse destroy --all`).",
                                );
                            } else {
                                let branch = rep.branch.name.clone();
                                let label = format!("Destroying branch {branch}...");
                                app.in_flight_action = Some(label.clone());
                                app.push_log(LogLevel::Info, label);
                                spawn_action(
                                    Arc::clone(&engine),
                                    Arc::clone(&action_lock),
                                    tx.clone(),
                                    move |eng| async move {
                                        eng.destroy_branch(&branch).await?;
                                        Ok(format!("Destroyed branch {branch}"))
                                    },
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        } else {
            tick_interval.tick().await;
            app.spinner_tick = app.spinner_tick.wrapping_add(1);
        }
    }

    Ok(())
}

fn spawn_action<F, Fut>(
    engine: Arc<MultiverseEngine>,
    lock: Arc<Mutex<()>>,
    tx: mpsc::UnboundedSender<UiEvent>,
    f: F,
) where
    F: FnOnce(Arc<MultiverseEngine>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<String>> + Send,
{
    tokio::spawn(async move {
        let _guard = lock.lock().await;
        match f(engine).await {
            Ok(msg) => {
                let _ = tx.send(UiEvent::ActionFinished { ok: true, msg });
            }
            Err(err) => {
                let _ = tx.send(UiEvent::ActionFinished {
                    ok: false,
                    msg: format!("Failed: {err:#}"),
                });
            }
        }
    });
}

async fn fetch_poll(engine: &MultiverseEngine, probe: Option<String>) -> Result<PollSnapshot> {
    let state = engine.store.load()?;
    let reports = engine.inspect_branches(vec![], probe).await?;
    let cow = engine.cow_memory_summary().await.unwrap_or_default();
    Ok(PollSnapshot {
        state,
        reports,
        cow,
        captured_at: Instant::now(),
    })
}

fn build_tree_entries(
    state: &ClusterState,
    reports: &BTreeMap<String, BranchLiveReport>,
) -> Vec<TreeEntry> {
    let mut out = Vec::new();
    let roots: Vec<&ClusterBranch> = state
        .branches
        .values()
        .filter(|b| b.parent_branch.is_none())
        .collect();
    for (i, root) in roots.iter().enumerate() {
        collect_tree(state, reports, root, "", i + 1 == roots.len(), true, &mut out);
    }
    out
}

fn collect_tree(
    state: &ClusterState,
    reports: &BTreeMap<String, BranchLiveReport>,
    branch: &ClusterBranch,
    prefix: &str,
    is_last: bool,
    is_root: bool,
    out: &mut Vec<TreeEntry>,
) {
    let connector = if is_root {
        "* "
    } else if is_last {
        "└─ "
    } else {
        "├─ "
    };

    let (flows, tx_rw, rx_rw, dropped) = reports
        .get(&branch.name)
        .map(summarize_ebpf)
        .unwrap_or((0, 0, 0, 0));

    out.push(TreeEntry {
        branch_name: branch.name.clone(),
        prefix_art: format!("{prefix}{connector}"),
        generation: branch.generation,
        subnet_cidr: branch.subnet_cidr.clone(),
        vm_count: branch.nodes.len(),
        flows,
        rw_total: tx_rw + rx_rw,
        drop_total: dropped,
        chaos: branch.active_chaos.clone(),
    });

    let child_prefix = if is_root {
        "  ".to_string()
    } else if is_last {
        format!("{prefix}   ")
    } else {
        format!("{prefix}│  ")
    };

    let children: Vec<&ClusterBranch> = state
        .branches
        .values()
        .filter(|b| b.parent_branch.as_deref() == Some(branch.name.as_str()))
        .collect();

    for (idx, child) in children.iter().enumerate() {
        collect_tree(
            state,
            reports,
            child,
            &child_prefix,
            idx + 1 == children.len(),
            false,
            out,
        );
    }
}

fn summarize_ebpf(r: &BranchLiveReport) -> (u32, u64, u64, u64) {
    let mut flows = 0u32;
    let mut tx_rw = 0u64;
    let mut rx_rw = 0u64;
    let mut dropped = 0u64;
    for n in &r.nodes {
        if let Some(st) = &n.status {
            flows += st.tracked_flows;
        }
        if let Some(fs) = &n.flow_stats {
            for p in &fs.peers {
                tx_rw += p.tx_rewritten;
                rx_rw += p.rx_rewritten;
                dropped += p.tx_dropped + p.rx_dropped;
            }
        }
    }
    (flows, tx_rw, rx_rw, dropped)
}

fn draw_ui(frame: &mut Frame, app: &AppState) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header + CoW RAM Gauge
            Constraint::Min(14),   // Main body
            Constraint::Length(2), // Hotkeys & status footer
        ])
        .split(frame.area());

    draw_header(frame, root[0], app);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(35), Constraint::Percentage(65)])
        .split(root[1]);

    draw_branch_tree(frame, body[0], app);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(52), // Node telemetry + probe table
            Constraint::Percentage(24), // Dual eBPF sparklines
            Constraint::Percentage(24), // Event log
        ])
        .split(body[1]);

    draw_node_table(frame, right[0], app);
    draw_sparklines(frame, right[1], app);
    draw_event_log(frame, right[2], app);
    draw_footer(frame, root[2], app);
}

fn draw_header(frame: &mut Frame, area: Rect, app: &AppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(area);

    let age = app
        .last_poll_ok
        .map(|t| format!("{:.1}s ago", t.elapsed().as_secs_f32()))
        .unwrap_or_else(|| "connecting".to_string());

    let title_line = Line::from(vec![
        Span::styled(
            " MULTIVERSE ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            &app.cluster_name,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "  │ {} br │ {} VMs │ {} snaps │ {}",
                app.tree_entries.len(),
                app.total_live_vms(),
                app.snapshot_count,
                age
            ),
            Style::default().fg(Color::Gray),
        ),
    ]);

    let header_left = Paragraph::new(title_line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                " Virtax Live Cluster Multiverse ",
                Style::default().fg(Color::Cyan),
            )),
    );
    frame.render_widget(header_left, cols[0]);

    let (alloc, phys, total, put_away, ratio) = app
        .cow
        .first()
        .map(|w| {
            (
                w.allocated_mib,
                w.physical_in_use_mib,
                w.total_mib.max(1),
                w.put_away_mib,
                w.sharing_ratio,
            )
        })
        .unwrap_or((0, 0, 1, 0, 1.0));

    let pct = ((phys as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as u16;
    let gauge_color = if ratio >= 2.0 {
        Color::Green
    } else if ratio >= 1.2 {
        Color::Cyan
    } else {
        Color::Yellow
    };

    let gauge = Gauge::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(Span::styled(
                    " virtax_host.ko CoW Memory Sharing ",
                    Style::default().fg(Color::Green),
                )),
        )
        .gauge_style(
            Style::default()
                .fg(gauge_color)
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .percent(pct)
        .label(format!(
            "{alloc} MiB alloc -> {phys} MiB phys ({ratio:.2}x CoW | swap {put_away} MiB)"
        ));
    frame.render_widget(gauge, cols[1]);
}

fn draw_branch_tree(frame: &mut Frame, area: Rect, app: &AppState) {
    let items: Vec<ListItem> = app
        .tree_entries
        .iter()
        .map(|e| {
            let gen_color = match e.generation {
                0 => Color::Cyan,
                1 => Color::Green,
                _ => Color::Magenta,
            };
            let (chaos_text, chaos_color) = if e.chaos.is_empty() {
                ("CLEAN".to_string(), Color::Green)
            } else {
                (e.chaos.join("+"), Color::Red)
            };

            let line1 = Line::from(vec![
                Span::styled(&e.prefix_art, Style::default().fg(Color::DarkGray)),
                Span::styled(
                    &e.branch_name,
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    format!("[G{}]", e.generation),
                    Style::default().fg(gen_color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(" {} ({} VMs)", e.subnet_cidr, e.vm_count),
                    Style::default().fg(Color::Gray),
                ),
            ]);

            let pad = " ".repeat(e.prefix_art.chars().count().min(12));
            let line2 = Line::from(vec![
                Span::raw(pad),
                Span::styled(
                    format!("flows={} rw={} drop={} ", e.flows, e.rw_total, e.drop_total),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    chaos_text,
                    Style::default()
                        .fg(chaos_color)
                        .add_modifier(Modifier::BOLD),
                ),
            ]);

            ListItem::new(vec![line1, line2])
        })
        .collect();

    let mut list_state = ListState::default();
    if !app.tree_entries.is_empty() {
        list_state.select(Some(app.selected_branch_idx));
    }

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    " Branch Genealogy DAG (↑/↓ select) ",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(24, 42, 58))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    frame.render_stateful_widget(list, area, &mut list_state);
}

fn draw_node_table(frame: &mut Frame, area: Rect, app: &AppState) {
    let Some(report) = app.selected_report() else {
        let empty = Paragraph::new("No active branches found. Run `multiverse up <manifest.toml>` first.")
            .block(Block::default().borders(Borders::ALL).title(" Nodes "));
        frame.render_widget(empty, area);
        return;
    };

    let target_name = app.selected_node_name().unwrap_or_default();
    let title = format!(
        " Branch '{}' │ {} │ G{} │ parent={} │ chaos target: [{}] ",
        report.branch.name,
        report.branch.subnet_cidr,
        report.branch.generation,
        report.branch.parent_branch.as_deref().unwrap_or("root"),
        target_name
    );

    let header = Row::new(vec![
        Cell::from("NODE"),
        Cell::from("IP"),
        Cell::from("FLW"),
        Cell::from("RW(t/r)"),
        Cell::from("DRP"),
        Cell::from("NETEM"),
        Cell::from("APP / SOCKET STATE"),
    ])
    .style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = report
        .nodes
        .iter()
        .enumerate()
        .map(|(idx, n)| node_to_row(n, idx == app.selected_node_idx))
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(11),
            Constraint::Length(3),
            Constraint::Length(9),
            Constraint::Length(5),
            Constraint::Length(9),
            Constraint::Min(31),
        ],
    )
    .column_spacing(1)
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Blue))
            .title(Span::styled(
                title,
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            )),
    );

    frame.render_widget(table, area);
}

fn node_to_row(n: &NodeLiveReport, is_target: bool) -> Row<'static> {
    let node_label = if is_target {
        format!("*{}", n.name)
    } else {
        format!(" {}", n.name)
    };

    if n.killed {
        return Row::new(vec![
            Cell::from(node_label).style(Style::default().fg(Color::Red)),
            Cell::from(n.ip.clone()),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("KILLED (stopped)").style(
                Style::default()
                    .fg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);
    }

    let flows = n
        .status
        .as_ref()
        .map(|s| s.tracked_flows.to_string())
        .unwrap_or_else(|| "?".to_string());
    let netem = n
        .status
        .as_ref()
        .map(|s| {
            if s.netem_spec == "none" {
                "none".to_string()
            } else {
                s.netem_spec
                    .replace("delay=", "")
                    .replace(" jitter=", "±")
                    .replace(" loss_ppm=0", "")
            }
        })
        .unwrap_or_else(|| "?".to_string());

    let (mut tx_rw, mut rx_rw, mut dropped) = (0u64, 0u64, 0u64);
    if let Some(fs) = &n.flow_stats {
        for p in &fs.peers {
            tx_rw += p.tx_rewritten;
            rx_rw += p.rx_rewritten;
            dropped += p.tx_dropped + p.rx_dropped;
        }
    }

    let (app_text, app_style) = if let Some(out) = &n.probe_stdout {
        let compact = compact_probe_line(out);
        let style = if n.probe_exit == Some(0) {
            if out.contains("role=Leader") {
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Cyan)
            }
        } else {
            Style::default()
                .fg(Color::Red)
                .add_modifier(Modifier::BOLD)
        };
        (compact, style)
    } else if let Some(st) = &n.status {
        let lo = st.loopback_ips.join(",");
        (
            format!("eBPF ok │ lo=[{lo}]"),
            Style::default().fg(Color::Green),
        )
    } else {
        ("agent unreachable".to_string(), Style::default().fg(Color::Red))
    };

    let drop_style = if dropped > 0 {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let name_style = if is_target {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };

    Row::new(vec![
        Cell::from(node_label).style(name_style),
        Cell::from(n.ip.clone()),
        Cell::from(flows),
        Cell::from(format!("{tx_rw}/{rx_rw}")).style(Style::default().fg(Color::Cyan)),
        Cell::from(dropped.to_string()).style(drop_style),
        Cell::from(netem).style(Style::default().fg(Color::Magenta)),
        Cell::from(app_text).style(app_style),
    ])
}

fn compact_probe_line(raw: &str) -> String {
    // Turn `role=Leader term=1 leader=node-1 quorum=true commit=44 sum=3000 hash=80d76b28 reconnects=0 ...`
    // into a crisp compact cell: `Leader T1 c=44 sum=3000 rc=0`
    let mut kv: HashMap<&str, &str> = HashMap::new();
    for tok in raw.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            kv.insert(k, v);
        }
    }
    if let (Some(role), Some(term), Some(commit), Some(sum), Some(rc)) = (
        kv.get("role"),
        kv.get("term"),
        kv.get("commit"),
        kv.get("sum"),
        kv.get("reconnects"),
    ) {
        let q = kv.get("quorum").copied().unwrap_or("?");
        let q_tag = if q == "true" { "OK" } else { "NO-Q" };
        let short_role = match *role {
            "Leader" => "LDR",
            "Follower" => "FLW",
            "Candidate" => "CND",
            other => other,
        };
        format!("{short_role} T{term} {q_tag} c={commit} sum={sum} rc={rc}")
    } else {
        raw.to_string()
    }
}

fn draw_sparklines(frame: &mut Frame, area: Rect, app: &AppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let bname = app.selected_branch_name().unwrap_or("");
    let rw_data = app.rates.rw_slice(bname);
    let drop_data = app.rates.drop_slice(bname);
    let rw_now = rw_data.last().copied().unwrap_or(0);
    let drop_now = drop_data.last().copied().unwrap_or(0);
    let (rw_tot, drop_tot) = app
        .selected_report()
        .map(|r| {
            let (_, tx, rx, dr) = summarize_ebpf(r);
            (tx + rx, dr)
        })
        .unwrap_or((0, 0));

    let rw_spark = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(Span::styled(
                    format!(" eBPF Rewritten: {rw_now} pkt/s (tot {rw_tot}) "),
                    Style::default().fg(Color::Cyan),
                )),
        )
        .data(&rw_data)
        .style(Style::default().fg(Color::Cyan));
    frame.render_widget(rw_spark, cols[0]);

    let drop_spark = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(Span::styled(
                    format!(" eBPF Chaos Drops: {drop_now} pkt/s (tot {drop_tot}) "),
                    Style::default().fg(Color::Red),
                )),
        )
        .data(&drop_data)
        .style(Style::default().fg(Color::Red));
    frame.render_widget(drop_spark, cols[1]);
}

fn draw_event_log(frame: &mut Frame, area: Rect, app: &AppState) {
    let max_lines = area.height.saturating_sub(2) as usize;
    let start = app.logs.len().saturating_sub(max_lines);
    let lines: Vec<Line> = app
        .logs
        .iter()
        .skip(start)
        .map(|entry| {
            let (tag, color) = match entry.level {
                LogLevel::Info => ("INFO ", Color::Cyan),
                LogLevel::Ok => ("OK   ", Color::Green),
                LogLevel::Chaos => ("CHAOS", Color::Yellow),
                LogLevel::Error => ("ERR  ", Color::Red),
            };
            Line::from(vec![
                Span::styled(format!("{} ", entry.ts), Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("[{tag}] "),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(&entry.msg),
            ])
        })
        .collect();

    let log_box = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(Span::styled(" Live Event Log ", Style::default().fg(Color::Gray))),
        );
    frame.render_widget(log_box, area);
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &AppState) {
    let spinner_chars = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
    let status_line = if let Some(act) = &app.in_flight_action {
        let ch = spinner_chars[app.spinner_tick % spinner_chars.len()];
        Line::from(vec![
            Span::styled(
                format!(" {ch} {act} "),
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("   (refresh: {}ms | probe: {})", app.interval_ms, if app.probe_enabled { "ON" } else { "OFF" }),
                Style::default().fg(Color::DarkGray),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(" [↑/↓]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(" Branch "),
            Span::styled("[[]/[]]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(" Node "),
            Span::styled("[f]", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::raw(" Fork "),
            Span::styled("[s]", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::raw(" Snap "),
            Span::styled("[i]", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
            Span::raw(" Isolate "),
            Span::styled("[l]", Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD)),
            Span::raw(" Loss+Delay "),
            Span::styled("[k]", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
            Span::raw(" Kill "),
            Span::styled("[h]", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::raw(" Heal "),
            Span::styled("[r]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(" Rewind "),
            Span::styled("[d]", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
            Span::raw(" Destroy "),
            Span::styled("[p]", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            Span::raw(if app.probe_enabled { " Probe:ON " } else { " Probe:OFF " }),
            Span::styled("[q]", Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
            Span::raw(" Quit"),
        ])
    };

    let footer = Paragraph::new(vec![
        status_line,
        Line::from(Span::styled(
            " Tip: run `multiverse top --probe \"/bin/mv-kv probe\"` for live consensus + 0-reconnect monitoring.",
            Style::default().fg(Color::DarkGray),
        )),
    ]);
    frame.render_widget(footer, area);
}

fn render_headless_string(app: &AppState, width: u16, height: u16) -> Result<String> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend)?;
    terminal.draw(|frame| draw_ui(frame, app))?;
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        let mut line = String::new();
        for x in 0..buf.area.width {
            line.push_str(buf[(x, y)].symbol());
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacts_mv_kv_probe_output() {
        let s = "role=Leader    term=2 leader=node-2 quorum=true  commit=36   sum=3000 hash=c9aebbf1 reconnects=0 frames=193/133";
        assert_eq!(compact_probe_line(s), "LDR T2 OK c=36 sum=3000 rc=0");
    }

    #[test]
    fn headless_render_does_not_panic_on_empty_state() {
        let opts = TopOptions {
            probe_cmd: None,
            interval_ms: 1500,
            render_once: true,
            width: 120,
            height: 30,
        };
        let app = AppState::new(&opts);
        let frame = render_headless_string(&app, 120, 30).unwrap();
        assert!(frame.contains("MULTIVERSE"));
        assert!(frame.contains("virtax_host.ko CoW Memory Sharing"));
    }
}
