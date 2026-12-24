use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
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
    worker_memory: Option<WorkerMemory>,
    captured_at: Instant,
}

enum UiEvent {
    Poll(Result<Box<PollSnapshot>, String>),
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
    hibernated: bool,
    stats: Option<(u32, u64, u64)>,
    chaos: Vec<String>,
}

#[derive(Clone, Default)]
struct WorkerMemory {
    assigned: u64,
    in_use: u64,
    total: u64,
    put_away: u64,
}

fn aggregate_workers(workers: &[CowMemorySummary]) -> Option<WorkerMemory> {
    if workers.is_empty() {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut memory = WorkerMemory::default();
    for w in workers {
        if w.worker_name.is_empty()
            || !names.insert(&w.worker_name)
            || w.total_mib == 0
            || w.physical_in_use_mib > w.total_mib
        {
            return None;
        }
        memory.assigned = memory.assigned.checked_add(w.allocated_mib)?;
        memory.in_use = memory.in_use.checked_add(w.physical_in_use_mib)?;
        memory.total = memory.total.checked_add(w.total_mib)?;
        memory.put_away = memory.put_away.checked_add(w.put_away_mib)?;
    }
    Some(memory)
}

#[derive(Default)]
struct Rates {
    previous: Option<(Instant, u64, u64)>,
    history: VecDeque<(u64, u64)>,
}

impl Rates {
    fn record(&mut self, now: Instant, rewritten: u64, dropped: u64) {
        let prev = self.previous.replace((now, rewritten, dropped));
        let sample = prev.and_then(|(t, rw, drop)| {
            let dt = now.checked_duration_since(t)?.as_secs_f64();
            if dt <= 0.0 {
                return None;
            }
            Some((
                (rewritten.checked_sub(rw)? as f64 / dt).round() as u64,
                (dropped.checked_sub(drop)? as f64 / dt).round() as u64,
            ))
        });
        if let Some(sample) = sample {
            if self.history.len() >= SPARK_HISTORY {
                self.history.pop_front();
            }
            self.history.push_back(sample);
        } else {
            self.history.clear();
        }
    }
}

struct AppState {
    cluster_name: String,
    snapshot_count: usize,
    tree_entries: Vec<TreeEntry>,
    reports_by_branch: BTreeMap<String, BranchLiveReport>,
    rewind_targets: BTreeMap<String, String>, // branch -> valid parent or latest own snapshot
    worker_memory: Option<WorkerMemory>,
    selected_branch_idx: usize,
    selected_node_idx: usize,
    probe_enabled: bool,
    probe_cmd: Option<String>,
    interval_ms: u64,
    rates: HashMap<String, Rates>, // Network IDs change during rewind.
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
            rewind_targets: BTreeMap::new(),
            worker_memory: None,
            selected_branch_idx: 0,
            selected_node_idx: 0,
            probe_enabled: opts.probe_cmd.is_some(),
            probe_cmd: opts.probe_cmd.clone(),
            interval_ms: opts.interval_ms,
            rates: HashMap::new(),
            logs: VecDeque::with_capacity(LOG_HISTORY),
            in_flight_action: None,
            spinner_tick: 0,
            last_poll_ok: None,
            fork_seq: 1,
        };
        s.push_log(
            LogLevel::Info,
            "Connected to Virtax Control API. Press [f] fork, [z] hibernate/wake, [i] isolate, [l] loss+delay, [h] heal, [r] rewind.",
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
        self.rewind_targets = rewind_targets(&snap.state);
        self.worker_memory = snap.worker_memory;
        self.last_poll_ok = Some(snap.captured_at);

        self.reports_by_branch = snap
            .reports
            .into_iter()
            .map(|r| (r.branch.name.clone(), r))
            .collect();
        self.tree_entries = build_tree_entries(&snap.state, &self.reports_by_branch);
        let mut active = BTreeSet::new();
        for entry in &self.tree_entries {
            if let Some((_, rewritten, dropped)) = entry.stats {
                let network = &self.reports_by_branch[&entry.branch_name].branch.network_id;
                active.insert(network.as_str());
                self.rates.entry(network.clone()).or_default().record(
                    snap.captured_at,
                    rewritten,
                    dropped,
                );
            }
        }
        self.rates.retain(|id, _| active.contains(id.as_str()));

        // Preserve cursor selection by branch name across polls
        if let Some(prev) = prev_selected_name
            && let Some(pos) = self.tree_entries.iter().position(|e| e.branch_name == prev)
        {
            self.selected_branch_idx = pos;
        }
        if self.selected_branch_idx >= self.tree_entries.len() && !self.tree_entries.is_empty() {
            self.selected_branch_idx = self.tree_entries.len() - 1;
        }
        self.clamp_node_selection();
    }

    fn poll_failed(&mut self, error: String) {
        self.worker_memory = None;
        self.reports_by_branch.clear();
        self.rates.clear();
        self.last_poll_ok = None;
        self.tree_entries.clear();
        self.push_log(LogLevel::Error, format!("Poll error: {error}"));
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
            .filter(|n| !n.killed && !n.hibernated)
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
                let res = fetch_poll(&eng, probe).await.map_err(|e| format!("{e:#}"));
                if tx_poll.send(UiEvent::Poll(res.map(Box::new))).is_err() {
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
                UiEvent::Poll(Ok(snap)) => app.apply_poll(*snap),
                UiEvent::Poll(Err(err)) => {
                    app.poll_failed(err);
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
                if app.in_flight_action.is_some()
                    && matches!(
                        key.code,
                        KeyCode::Char('q' | 'c' | 'i' | 'l' | 'k' | 'h' | 'z')
                    )
                {
                    app.push_log(
                        LogLevel::Error,
                        "Wait for the active operation before quitting or changing the cluster"
                            .to_string(),
                    );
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
                            let label = format!("Capturing checkpoint of {src}...");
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
                            let label =
                                format!("Injecting 25% loss + 80ms netem on {branch}/{node}...");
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
                            let snap = app.rewind_targets.get(&branch).cloned();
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
                                            b.fork_duration_ms.map_or_else(
                                                || "n/a".to_string(),
                                                |ms| ms.to_string()
                                            ),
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
                    KeyCode::Char('z') => {
                        if let Some(rep) = app.selected_report() {
                            let branch = rep.branch.name.clone();
                            let was_hib = rep.branch.hibernated;
                            let label = if was_hib {
                                format!("Waking hibernated branch {branch}...")
                            } else {
                                format!("Hibernating branch {branch} to pool...")
                            };
                            app.in_flight_action = Some(label.clone());
                            app.push_log(LogLevel::Info, label);
                            spawn_action(
                                Arc::clone(&engine),
                                Arc::clone(&action_lock),
                                tx.clone(),
                                move |eng| async move {
                                    if was_hib {
                                        let r = eng.wake(&branch).await?;
                                        Ok(format!(
                                            "Woke {branch} ({} VMs) in {} ms",
                                            r.nodes, r.total_ms
                                        ))
                                    } else {
                                        let r = eng.hibernate(&branch).await?;
                                        Ok(format!(
                                            "Hibernated {branch} ({} VMs) in {} ms (fs_sync={} ms)",
                                            r.nodes, r.total_ms, r.fs_sync_max_ms
                                        ))
                                    }
                                },
                            );
                        }
                    }
                    KeyCode::Char('d') => {
                        if app.in_flight_action.is_some() {
                            app.push_log(LogLevel::Info, "Another action is already in flight...");
                        } else if let Some(rep) = app.selected_report() {
                            if rep
                                .branch
                                .parent_branch
                                .as_ref()
                                .is_none_or(|p| p == &rep.branch.name)
                            {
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
    let captured_at = Instant::now();
    anyhow::ensure!(
        reports.len() == state.branches.len()
            && reports.iter().all(|r| state
                .branches
                .get(&r.branch.name)
                .is_some_and(|b| b.network_id == r.branch.network_id && b.owner == r.branch.owner)),
        "branch membership changed during poll"
    );
    let worker_memory =
        match tokio::time::timeout(Duration::from_secs(5), engine.cow_memory_summary()).await {
            Ok(Ok(workers)) => aggregate_workers(&workers),
            _ => None,
        };
    Ok(PollSnapshot {
        state,
        reports,
        worker_memory,
        captured_at,
    })
}

fn rewind_targets(state: &ClusterState) -> BTreeMap<String, String> {
    let mut latest = BTreeMap::new();
    for snapshot in state.snapshots.values() {
        let entry = latest.entry(&snapshot.source_branch).or_insert(snapshot);
        if entry.created_at < snapshot.created_at {
            *entry = snapshot;
        }
    }
    state
        .branches
        .values()
        .filter_map(|branch| {
            // A pruned snapshot name can be reused. A checkpoint made after
            // provisioning this branch cannot be its parent.
            let target = branch
                .parent_snapshot
                .as_ref()
                .and_then(|name| state.snapshots.get(name))
                .filter(|s| s.created_at <= branch.created_at)
                .or_else(|| latest.get(&branch.name).copied())?;
            Some((branch.name.clone(), target.name.clone()))
        })
        .collect()
}

// Rewind can refer to a former incarnation of the same branch. A deleted
// parent can also leave children behind. Walk each name once, then visit
// any disconnected cycles. Use an explicit stack and bounded indentation.
pub(super) fn branch_order(state: &ClusterState) -> Vec<(&ClusterBranch, String)> {
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut roots = Vec::new();
    for (name, branch) in &state.branches {
        match branch.parent_branch.as_deref() {
            None => roots.push((name.as_str(), "* ")),
            Some(p) if p == name => roots.push((name.as_str(), "↺ ")),
            Some(p) if !state.branches.contains_key(p) => roots.push((name.as_str(), "? ")),
            Some(p) => children.entry(p).or_default().push(name),
        }
    }
    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    for (root, marker) in roots
        .into_iter()
        .chain(state.branches.keys().map(|n| (n.as_str(), "↺ ")))
    {
        if visited.contains(root) {
            continue;
        }
        let mut stack = vec![(root, String::new(), marker)];
        while let Some((name, prefix, connector)) = stack.pop() {
            if !visited.insert(name) {
                continue;
            }
            out.push((&state.branches[name], format!("{prefix}{connector}")));
            if let Some(kids) = children.get(name) {
                let next = if prefix.chars().count() >= 12 {
                    "…  ".to_owned()
                } else if connector == "├─ " {
                    format!("{prefix}│  ")
                } else {
                    format!("{prefix}   ")
                };
                for (i, kid) in kids.iter().enumerate().rev() {
                    stack.push((
                        *kid,
                        next.clone(),
                        if i + 1 == kids.len() {
                            "└─ "
                        } else {
                            "├─ "
                        },
                    ));
                }
            }
        }
    }
    out
}

fn build_tree_entries(
    state: &ClusterState,
    reports: &BTreeMap<String, BranchLiveReport>,
) -> Vec<TreeEntry> {
    branch_order(state)
        .into_iter()
        .map(|(branch, prefix_art)| TreeEntry {
            branch_name: branch.name.clone(),
            prefix_art,
            generation: branch.generation,
            subnet_cidr: branch.subnet_cidr.clone(),
            vm_count: branch.nodes.len(),
            hibernated: branch.hibernated,
            stats: reports
                .get(&branch.name)
                .and_then(summarize_ebpf)
                .and_then(|(flows, tx, rx, drop)| Some((flows, tx.checked_add(rx)?, drop))),
            chaos: branch.active_chaos.clone(),
        })
        .collect()
}

fn node_counters(node: &NodeLiveReport) -> Option<(u64, u64, u64)> {
    let peers = &node.flow_stats.as_ref()?.peers;
    if peers.is_empty() || node.killed || !node.status.as_ref()?.ebpf_attached {
        return None;
    }
    let mut seen = BTreeSet::new();
    let (mut tx, mut rx, mut drop) = (0u64, 0u64, 0u64);
    for peer in peers {
        if !seen.insert(peer.peer_host) {
            return None;
        }
        tx = tx.checked_add(peer.tx_rewritten)?;
        rx = rx.checked_add(peer.rx_rewritten)?;
        drop = drop
            .checked_add(peer.tx_dropped)?
            .checked_add(peer.rx_dropped)?;
    }
    Some((tx, rx, drop))
}

pub(super) fn summarize_ebpf(r: &BranchLiveReport) -> Option<(u32, u64, u64, u64)> {
    if r.nodes.is_empty() || r.nodes.len() != r.branch.nodes.len() {
        return None;
    }
    let mut seen = BTreeSet::new();
    let (mut flows, mut tx, mut rx, mut drop) = (0u32, 0u64, 0u64, 0u64);
    for node in &r.nodes {
        if !seen.insert(&node.name) || r.branch.nodes.get(&node.name)?.machine_id != node.machine_id
        {
            return None;
        }
        let (t, r, d) = node_counters(node)?;
        flows = flows.checked_add(node.status.as_ref()?.tracked_flows)?;
        tx = tx.checked_add(t)?;
        rx = rx.checked_add(r)?;
        drop = drop.checked_add(d)?;
    }
    Some((flows, tx, rx, drop))
}

fn draw_ui(frame: &mut Frame, app: &AppState) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header and worker memory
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

    let status = match app.last_poll_ok {
        None => "live status unavailable".to_owned(),
        Some(t) => format!(
            "{} br │ {} VMs │ {} snaps │ {:.1}s ago",
            app.tree_entries.len(),
            app.total_live_vms(),
            app.snapshot_count,
            t.elapsed().as_secs_f32()
        ),
    };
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
        Span::styled(format!("  │ {status}"), Style::default().fg(Color::Gray)),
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

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(
            " Worker memory (MiB) ",
            Style::default().fg(Color::Cyan),
        ));
    let Some(memory) = &app.worker_memory else {
        frame.render_widget(
            Paragraph::new(" Worker telemetry unavailable")
                .block(block)
                .style(Style::default().fg(Color::Yellow)),
            cols[1],
        );
        return;
    };
    let gauge = Gauge::default()
        .block(block)
        .gauge_style(Style::default().fg(Color::Cyan).bg(Color::DarkGray))
        .ratio(memory.in_use as f64 / memory.total as f64)
        .label(format!(
            "{}/{} in use │ {} assigned │ {} put away",
            memory.in_use, memory.total, memory.assigned, memory.put_away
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
                ("".to_string(), Color::Gray)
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
                if e.hibernated {
                    Span::styled(
                        "[HIBERNATED 0 RAM] ".to_string(),
                        Style::default()
                            .fg(Color::Blue)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::styled(
                        match e.stats {
                            Some((flows, rw, drop)) => {
                                format!("flows={flows} rw={rw} drop={drop} ")
                            }
                            None => "eBPF unavailable ".to_string(),
                        },
                        Style::default().fg(Color::DarkGray),
                    )
                },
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
                    " Branches (↑/↓ select) ",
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
        let empty = Paragraph::new(if app.last_poll_ok.is_some() {
            "No active branches found. Run `multiverse up <manifest.toml>` first."
        } else {
            "Live telemetry unavailable"
        })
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
        .map(|(idx, n)| node_to_row(n, idx == app.selected_node_idx, app.probe_enabled))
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

fn node_to_row(n: &NodeLiveReport, is_target: bool, probe_enabled: bool) -> Row<'static> {
    let node_label = if is_target {
        format!("*{}", n.name)
    } else {
        format!(" {}", n.name)
    };

    if n.hibernated {
        return Row::new(vec![
            Cell::from(node_label).style(Style::default().fg(Color::Blue)),
            Cell::from(n.ip.clone()),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("HIBERNATED (0 worker RAM/CPU)").style(
                Style::default()
                    .fg(Color::Blue)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);
    }

    if n.killed {
        return Row::new(vec![
            Cell::from(node_label).style(Style::default().fg(Color::Red)),
            Cell::from(n.ip.clone()),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("-"),
            Cell::from("KILLED (stopped)")
                .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
        ]);
    }

    let flows = n
        .status
        .as_ref()
        .map(|s| s.tracked_flows.to_string())
        .unwrap_or_else(|| "n/a".to_string());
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
        .unwrap_or_else(|| "n/a".to_string());

    let counters = node_counters(n);
    let (rw_text, drop_text) = match counters {
        Some((tx, rx, drop)) => (format!("{tx}/{rx}"), drop.to_string()),
        None => ("n/a".to_owned(), "n/a".to_owned()),
    };
    let red = Style::default().fg(Color::Red).add_modifier(Modifier::BOLD);
    let (app_text, app_style) = match &n.status {
        None => ("agent unavailable".to_string(), red),
        Some(st) if !st.ebpf_attached => ("eBPF detached".to_string(), red),
        Some(st) if st.quiesced => (
            "traffic gate closed".to_string(),
            Style::default().fg(Color::Yellow),
        ),
        Some(st) if st.translation_errors > 0 || st.parse_errors > 0 => (
            format!(
                "TC errors txlat={} parse={}",
                st.translation_errors, st.parse_errors
            ),
            red,
        ),
        _ if n.error.is_some() => ("telemetry or probe error".to_string(), red),
        _ if probe_enabled => match (n.probe_exit, n.probe_stdout.as_deref()) {
            (Some(0), Some(out)) if !out.trim().is_empty() => {
                let color = if out.contains("role=Leader") {
                    Color::Green
                } else {
                    Color::Cyan
                };
                (compact_probe_line(out), Style::default().fg(color))
            }
            (Some(code), _) if code != 0 => (format!("probe exit {code}"), red),
            _ => ("probe unavailable".to_string(), red),
        },
        Some(st) => (
            format!("eBPF attached │ lo=[{}]", st.loopback_ips.join(",")),
            Style::default().fg(Color::Cyan),
        ),
    };
    let drop_style = if counters.is_some_and(|(_, _, drop)| drop > 0) {
        red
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
        Cell::from(rw_text).style(Style::default().fg(Color::Cyan)),
        Cell::from(drop_text).style(drop_style),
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
        let q_tag = match kv.get("quorum").copied() {
            Some("true") => "OK",
            Some("false") => "NO-Q",
            _ => "Q?",
        };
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

    let rates = app
        .selected_report()
        .and_then(|r| app.rates.get(&r.branch.network_id));
    let (rw_data, drop_data): (Vec<_>, Vec<_>) = rates
        .into_iter()
        .flat_map(|r| r.history.iter().copied())
        .unzip();
    let totals = app
        .tree_entries
        .get(app.selected_branch_idx)
        .and_then(|e| e.stats);
    let label = |name: &str, data: &[u64], total: Option<u64>| match (data.last(), total) {
        (Some(rate), Some(n)) => format!(" {name} {rate} pkt/s (total {n}) "),
        (None, Some(n)) => format!(" {name} n/a pkt/s (total {n}) "),
        _ => format!(" {name} unavailable "),
    };
    let rw_spark = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(Span::styled(
                    label("Rewritten", &rw_data, totals.map(|(_, rw, _)| rw)),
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
                    label("Chaos drops", &drop_data, totals.map(|(_, _, drop)| drop)),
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
                Span::styled(
                    format!("{} ", entry.ts),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    format!("[{tag}] "),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(&entry.msg),
            ])
        })
        .collect();

    let log_box = Paragraph::new(lines).wrap(Wrap { trim: true }).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                " Live Event Log ",
                Style::default().fg(Color::Gray),
            )),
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
                format!(
                    "   (refresh: {}ms | probe: {})",
                    app.interval_ms,
                    if app.probe_enabled { "ON" } else { "OFF" }
                ),
                Style::default().fg(Color::DarkGray),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                " [↑/↓]",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Branch "),
            Span::styled(
                "[[]/[]]",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Node "),
            Span::styled(
                "[f]",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Fork "),
            Span::styled(
                "[s]",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Snap "),
            Span::styled(
                "[i]",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Isolate "),
            Span::styled(
                "[l]",
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Loss+Delay "),
            Span::styled(
                "[k]",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Kill "),
            Span::styled(
                "[h]",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Heal "),
            Span::styled(
                "[r]",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Rewind "),
            Span::styled(
                "[z]",
                Style::default()
                    .fg(Color::Blue)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Hib/Wake "),
            Span::styled(
                "[d]",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Destroy "),
            Span::styled(
                "[p]",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(if app.probe_enabled {
                " Probe:ON "
            } else {
                " Probe:OFF "
            }),
            Span::styled(
                "[q]",
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" Quit"),
        ])
    };

    let footer = Paragraph::new(vec![
        status_line,
        Line::from(Span::styled(
            " Tip: run `multiverse top --probe \"/bin/mv-kv probe\"` for KV status and cumulative reconnect counts.",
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
        assert!(frame.contains("Worker memory (MiB)"));
        assert!(frame.contains("Worker telemetry unavailable"));
        assert!(frame.contains("Rewritten unavailable"));
        assert!(frame.contains("Chaos drops unavailable"));
        assert!(!frame.contains("0 pkt/s") && !frame.contains("CoW"));
    }

    fn state_with(branches: &[(&str, Option<&str>)]) -> ClusterState {
        let mut state = ClusterState::new(
            multiverse_core::TopologySpec::from_file(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../examples/kv-cluster.toml")
                    .as_path(),
            )
            .unwrap(),
        );
        for (name, parent) in branches {
            state.branches.insert(name.to_string(),serde_json::from_value(serde_json::json!({
                "name":name, "parent_branch":parent, "generation":0,"network_id":name,
                "subnet_cidr":"10.64.1.0/24","subnet_prefix":"10.64.1",
                "created_at":"2026-01-01T00:00:00Z",
                "nodes":{"a":{"name":"a","machine_id":"m","host_octet":10,"ip":"10.64.1.10","known_as":[]}}
            })).unwrap());
        }
        state
    }

    #[test]
    fn cycles_or_pruned_parents_cannot_hide_branches() {
        let state = state_with(&[
            ("main", None),
            ("fork", Some("main")),
            ("rewound", Some("rewound")),
            ("orphan", Some("retired")),
            ("a", Some("b")),
            ("b", Some("a")),
            ("c", Some("b")),
        ]);
        let order = branch_order(&state);
        assert_eq!(order.len(), state.branches.len());
        let prefixes: BTreeMap<_, _> = order
            .into_iter()
            .map(|(b, p)| (b.name.clone(), p))
            .collect();
        assert!(state.branches.keys().eq(prefixes.keys()));
        assert_eq!(prefixes["main"], "* ");
        assert_eq!(prefixes["orphan"], "? ");
        assert_eq!(prefixes["rewound"], "↺ ");
        assert_eq!(prefixes["a"], "↺ ");
        assert!(prefixes["fork"].contains("└─"));
    }

    #[test]
    fn rewind_only_falls_back_to_the_selected_branch_by_time() {
        let mut state = state_with(&[
            ("main", None),
            ("child", Some("main")),
            ("other", Some("main")),
        ]);
        state.branches.get_mut("child").unwrap().parent_snapshot = Some("future".to_string());
        for (name, branch, date) in [
            ("old", "main", "2025-12-01"),
            ("latest", "main", "2026-01-02"),
            ("future", "other", "2026-01-03"),
            ("zz", "other", "2026-01-04"),
        ] {
            state.snapshots.insert(name.into(),serde_json::from_value(serde_json::json!({
                "name":name,"source_branch":branch,"generation":0,"created_at":format!("{date}T00:00:00Z"),
                "cut_duration_ms":20,"points":{}
            })).unwrap());
        }
        let targets = rewind_targets(&state);
        assert_eq!(targets["main"], "latest");
        assert!(!targets.contains_key("child"));
        state.branches.get_mut("child").unwrap().parent_snapshot = Some("old".to_string());
        assert_eq!(rewind_targets(&state)["child"], "old");
    }

    #[test]
    fn rates_require_two_valid_samples_after_reset() {
        let now = Instant::now();
        let mut r = Rates::default();
        r.record(now, 100, 0);
        assert!(r.history.is_empty());
        r.record(now + Duration::from_secs(1), 120, 0);
        assert_eq!(r.history.back(), Some(&(20, 0)));
        r.record(now + Duration::from_secs(2), 90, 10);
        assert!(r.history.is_empty());
        r.record(now + Duration::from_secs(3), 90, 10);
        assert_eq!(r.history.back(), Some(&(0, 0)));
    }

    #[test]
    fn render_unavailable_partial_and_measured_zero_separately() {
        let state = state_with(&[("main", None)]);
        let opts = TopOptions {
            probe_cmd: Some("probe".into()),
            interval_ms: 500,
            render_once: true,
            width: 150,
            height: 32,
        };
        let mut app = AppState::new(&opts);
        let mut poll = PollSnapshot {
            reports: vec![BranchLiveReport {
                branch: state.branches["main"].clone(),
                nodes: vec![NodeLiveReport {
                    name: "a".into(),
                    machine_id: "m".into(),
                    ip: "10.64.1.10".into(),
                    host_octet: 10,
                    killed: false,
                    hibernated: false,
                    status: Some(Default::default()),
                    flow_stats: None,
                    probe_exit: None,
                    probe_stdout: None,
                    error: None,
                }],
            }],
            state,
            worker_memory: None,
            captured_at: Instant::now(),
        };
        poll.reports[0].nodes[0]
            .status
            .as_mut()
            .unwrap()
            .ebpf_attached = true;
        app.apply_poll(poll.clone());
        let frame = render_headless_string(&app, 150, 32).unwrap();
        assert!(frame.contains("eBPF unavailable") && frame.contains("probe unavailable"));
        assert!(frame.contains("n/a") && !frame.contains("0 pkt/s"));
        let node = &mut poll.reports[0].nodes[0];
        node.flow_stats = Some(Default::default());
        node.flow_stats
            .as_mut()
            .unwrap()
            .peers
            .push(Default::default());
        node.probe_exit = Some(2);
        node.probe_stdout = Some("role=Leader".into());
        assert_eq!(summarize_ebpf(&poll.reports[0]), Some((0, 0, 0, 0)));
        app.apply_poll(poll.clone());
        let frame = render_headless_string(&app, 150, 32).unwrap();
        assert!(frame.contains("probe exit 2") && frame.contains("n/a pkt/s"));
        poll.captured_at += Duration::from_secs(1);
        app.apply_poll(poll.clone());
        assert!(
            render_headless_string(&app, 150, 32)
                .unwrap()
                .contains("Rewritten 0 pkt/s")
        );
        poll.reports[0].nodes[0].status = None;
        app.apply_poll(poll.clone());
        let frame = render_headless_string(&app, 150, 32).unwrap();
        assert!(frame.contains("Rewritten unavailable") && frame.contains("agent unavailable"));
        assert!(app.rates.is_empty());
        app.poll_failed("timeout".into());
        assert!(
            render_headless_string(&app, 150, 32)
                .unwrap()
                .contains("Live telemetry unavailable")
        );
    }

    #[test]
    fn worker_readings_span_all_workers_and_reject_missing_or_duplicate_data() {
        let worker = CowMemorySummary {
            worker_name: "w".into(),
            total_mib: 1024,
            allocated_mib: 512,
            physical_in_use_mib: 256,
            put_away_mib: 0,
        };
        assert!(aggregate_workers(&[]).is_none());
        let mut workers = [worker.clone(), worker];
        assert!(aggregate_workers(&workers).is_none());
        workers[1].worker_name = "other".into();
        let total = aggregate_workers(&workers).unwrap();
        assert_eq!(
            (total.total, total.assigned, total.in_use),
            (2048, 1024, 512)
        );
    }

    #[test]
    fn hibernated_branch_renders_distinct_badge_and_excludes_live_vm_count() {
        let mut state = state_with(&[("main", None), ("parked", Some("main"))]);
        state.branches.get_mut("parked").unwrap().hibernated = true;
        let opts = TopOptions {
            probe_cmd: None,
            interval_ms: 1000,
            render_once: true,
            width: 140,
            height: 30,
        };
        let mut app = AppState::new(&opts);
        let reports = vec![
            BranchLiveReport {
                branch: state.branches["main"].clone(),
                nodes: vec![NodeLiveReport {
                    name: "a".into(),
                    machine_id: "m".into(),
                    ip: "10.64.1.10".into(),
                    host_octet: 10,
                    killed: false,
                    hibernated: false,
                    status: None,
                    flow_stats: None,
                    probe_exit: None,
                    probe_stdout: None,
                    error: None,
                }],
            },
            BranchLiveReport {
                branch: state.branches["parked"].clone(),
                nodes: vec![NodeLiveReport {
                    name: "a".into(),
                    machine_id: "m".into(),
                    ip: "10.64.1.10".into(),
                    host_octet: 10,
                    killed: false,
                    hibernated: true,
                    status: None,
                    flow_stats: None,
                    probe_exit: None,
                    probe_stdout: None,
                    error: None,
                }],
            },
        ];
        app.apply_poll(PollSnapshot {
            state,
            reports,
            worker_memory: None,
            captured_at: Instant::now(),
        });
        assert_eq!(app.total_live_vms(), 1);
        app.selected_branch_idx = 1;
        let frame = render_headless_string(&app, 140, 30).unwrap();
        assert!(frame.contains("[HIBERNATED 0 RAM]"));
        assert!(frame.contains("HIBERNATED (0 worker RAM/CPU)"));
    }
}
