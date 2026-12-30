use crate::metrics::StatusSnapshot;
use crate::probe::ProbeResult;
use anyhow::{anyhow, Context, Result};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Sparkline,
    Table, Tabs, Wrap,
};
use ratatui::Terminal;
use serde::Deserialize;
use std::io;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};

const POLL_INTERVAL: Duration = Duration::from_millis(1000);
const UI_TICK_INTERVAL: Duration = Duration::from_millis(100);
const TOAST_TTL: Duration = Duration::from_secs(5);
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_RESP_BYTES: u64 = 2 * 1024 * 1024;

const BG_DARK: Color = Color::Rgb(11, 17, 32);
const PANEL_BG: Color = Color::Rgb(17, 24, 39);
const BORDER_DIM: Color = Color::Rgb(51, 65, 85);
const TEXT_MAIN: Color = Color::Rgb(226, 232, 240);
const TEXT_MUTED: Color = Color::Rgb(148, 163, 184);
const ACCENT_CYAN: Color = Color::Rgb(34, 211, 238);
const ACCENT_EMERALD: Color = Color::Rgb(16, 185, 129);
const ACCENT_AMBER: Color = Color::Rgb(245, 158, 11);
const ACCENT_ROSE: Color = Color::Rgb(244, 63, 94);
const ACCENT_VIOLET: Color = Color::Rgb(167, 139, 250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Overview = 0,
    ForwardsAndDiag = 1,
    Logs = 2,
}

impl ActiveTab {
    pub fn index(self) -> usize {
        self as usize
    }

    pub fn next(self) -> Self {
        match self {
            ActiveTab::Overview => ActiveTab::ForwardsAndDiag,
            ActiveTab::ForwardsAndDiag => ActiveTab::Logs,
            ActiveTab::Logs => ActiveTab::Overview,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            ActiveTab::Overview => ActiveTab::Logs,
            ActiveTab::ForwardsAndDiag => ActiveTab::Overview,
            ActiveTab::Logs => ActiveTab::ForwardsAndDiag,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalKind {
    Token,
    Help,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub message: String,
    pub is_error: bool,
    expires_at: Instant,
}

#[allow(clippy::large_enum_variant)]
enum UiEvent {
    Status(std::result::Result<StatusSnapshot, String>),
    ProbeFinished { message: String, is_error: bool },
    SwitchFinished { message: String, is_error: bool },
    RotateFinished { message: String, is_error: bool },
}

#[derive(Deserialize)]
struct ControlApiResponse {
    ok: Option<bool>,
    message: Option<String>,
    error: Option<String>,
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

static PANIC_HOOK_INIT: std::sync::Once = std::sync::Once::new();

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        PANIC_HOOK_INIT.call_once(|| {
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let _ = disable_raw_mode();
                let mut out = io::stdout();
                let _ = execute!(out, LeaveAlternateScreen, crossterm::cursor::Show);
                prev(info);
            }));
        });

        enable_raw_mode().context("failed to enable terminal raw mode")?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(err).context("failed to enter alternate screen");
        }
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(err) => {
                let mut out = io::stdout();
                let _ = execute!(out, LeaveAlternateScreen);
                let _ = disable_raw_mode();
                return Err(err).context("failed to initialize ratatui terminal");
            }
        };
        let _ = terminal.hide_cursor();
        let _ = terminal.clear();
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

pub struct AppState {
    pub addr: String,
    pub snapshot: Option<StatusSnapshot>,
    pub connection_error: Option<String>,
    pub active_tab: ActiveTab,
    pub log_scroll: usize,
    pub log_list_state: ListState,
    pub modal: Option<ModalKind>,
    toast: Option<Toast>,
    probe_in_flight: bool,
    switch_in_flight: bool,
    rotate_in_flight: bool,
}

impl AppState {
    pub fn new(addr: String) -> Self {
        Self {
            addr,
            snapshot: None,
            connection_error: Some("Connecting to metrics endpoint...".to_string()),
            active_tab: ActiveTab::Overview,
            log_scroll: 0,
            log_list_state: ListState::default(),
            modal: None,
            toast: None,
            probe_in_flight: false,
            switch_in_flight: false,
            rotate_in_flight: false,
        }
    }

    pub fn from_snapshot(addr: impl Into<String>, snapshot: StatusSnapshot) -> Self {
        let mut app = Self {
            addr: addr.into(),
            snapshot: Some(snapshot),
            connection_error: None,
            active_tab: ActiveTab::Overview,
            log_scroll: 0,
            log_list_state: ListState::default(),
            modal: None,
            toast: None,
            probe_in_flight: false,
            switch_in_flight: false,
            rotate_in_flight: false,
        };
        app.clamp_log_scroll();
        app
    }

    pub fn set_toast(&mut self, message: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            message: message.into(),
            is_error,
            expires_at: Instant::now() + TOAST_TTL,
        });
    }

    fn active_toast(&mut self) -> Option<&Toast> {
        if let Some(t) = &self.toast {
            if Instant::now() >= t.expires_at {
                self.toast = None;
            }
        }
        self.toast.as_ref()
    }

    fn event_count(&self) -> usize {
        self.snapshot
            .as_ref()
            .map(|s| s.recent_events.len())
            .unwrap_or(0)
    }

    fn clamp_log_scroll(&mut self) {
        let total = self.event_count();
        if total == 0 {
            self.log_scroll = 0;
            self.log_list_state.select(None);
        } else {
            if self.log_scroll >= total {
                self.log_scroll = total - 1;
            }
            self.log_list_state.select(Some(self.log_scroll));
        }
    }

    fn is_exit_node(&self) -> bool {
        self.snapshot
            .as_ref()
            .map(|s| s.role.eq_ignore_ascii_case("exit"))
            .unwrap_or(false)
    }

    fn is_reverse_mode(&self) -> bool {
        self.snapshot
            .as_ref()
            .map(|s| s.tunnel_mode.eq_ignore_ascii_case("reverse"))
            .unwrap_or(false)
    }
}

pub fn render_snapshot_buffer(app: &mut AppState, width: u16, height: u16) -> Result<Buffer> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend)?;
    terminal.draw(|f| draw_ui(f, app))?;
    Ok(terminal.backend().buffer().clone())
}

fn normalize_host_port(addr: &str) -> String {
    let trimmed = addr.trim();
    let no_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    no_scheme.split('/').next().unwrap_or(no_scheme).to_string()
}

async fn raw_http_request(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String)> {
    let host_port = normalize_host_port(addr);
    let fut = async {
        let mut stream = TcpStream::connect(&host_port)
            .await
            .with_context(|| format!("connect {host_port}"))?;
        let payload = body.unwrap_or("");
        let req = if payload.is_empty() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            )
        };
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut buf = Vec::with_capacity(4096);
        stream
            .take(MAX_HTTP_RESP_BYTES)
            .read_to_end(&mut buf)
            .await?;
        let text = String::from_utf8_lossy(&buf);
        let (head, resp_body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| anyhow!("malformed HTTP response"))?;
        let status_code = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| anyhow!("missing HTTP status code"))?;
        Ok::<(u16, String), anyhow::Error>((status_code, resp_body.to_string()))
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("request timed out after {}s", timeout.as_secs()))?
}

async fn fetch_status(addr: &str) -> std::result::Result<StatusSnapshot, String> {
    let (status, body) = raw_http_request(addr, "GET", "/status", None, HTTP_TIMEOUT)
        .await
        .map_err(|e| e.to_string())?;
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    serde_json::from_str::<StatusSnapshot>(&body).map_err(|e| format!("invalid JSON: {e}"))
}

async fn trigger_probe(addr: String, tx: mpsc::Sender<UiEvent>, refresh: std::sync::Arc<Notify>) {
    let outcome = match raw_http_request(
        &addr,
        "POST",
        "/api/probe",
        Some("{}"),
        Duration::from_secs(22),
    )
    .await
    {
        Ok((200, body)) => match serde_json::from_str::<Vec<ProbeResult>>(&body) {
            Ok(results) => {
                let ok_count = results.iter().filter(|r| r.ok).count();
                let total = results.len();
                (
                    format!("Probe complete: {ok_count}/{total} transports healthy"),
                    ok_count == 0 && total > 0,
                )
            }
            Err(_) => ("Probe completed".to_string(), false),
        },
        Ok((code, body)) => {
            let msg = serde_json::from_str::<ControlApiResponse>(&body)
                .ok()
                .and_then(|r| r.error)
                .unwrap_or_else(|| format!("Probe failed (HTTP {code})"));
            (msg, true)
        }
        Err(e) => (format!("Probe error: {e}"), true),
    };

    let _ = tx
        .send(UiEvent::ProbeFinished {
            message: outcome.0,
            is_error: outcome.1,
        })
        .await;
    refresh.notify_one();
}

async fn post_control_action(
    addr: &str,
    path: &str,
    label: &str,
    default_ok: &str,
) -> (String, bool) {
    match raw_http_request(addr, "POST", path, Some("{}"), Duration::from_secs(22)).await {
        Ok((code, body)) => {
            if let Ok(parsed) = serde_json::from_str::<ControlApiResponse>(&body) {
                if code == 200 && parsed.ok.unwrap_or(true) {
                    (
                        parsed.message.unwrap_or_else(|| default_ok.to_string()),
                        false,
                    )
                } else {
                    (
                        parsed
                            .error
                            .or(parsed.message)
                            .unwrap_or_else(|| format!("{label} failed (HTTP {code})")),
                        true,
                    )
                }
            } else if code == 200 {
                (default_ok.to_string(), false)
            } else {
                (format!("{label} failed (HTTP {code})"), true)
            }
        }
        Err(e) => (format!("{label} error: {e}"), true),
    }
}

async fn trigger_switch(addr: String, tx: mpsc::Sender<UiEvent>, refresh: std::sync::Arc<Notify>) {
    let (message, is_error) =
        post_control_action(&addr, "/api/switch", "Switch", "Switched transport").await;
    let _ = tx.send(UiEvent::SwitchFinished { message, is_error }).await;
    refresh.notify_one();
}

async fn trigger_rotate(addr: String, tx: mpsc::Sender<UiEvent>, refresh: std::sync::Arc<Notify>) {
    let (message, is_error) =
        post_control_action(&addr, "/api/rotate", "Rotate", "Tunnel pool rotated").await;
    let _ = tx.send(UiEvent::RotateFinished { message, is_error }).await;
    refresh.notify_one();
}

pub async fn run_tui(addr: String) -> Result<()> {
    let mut guard = TerminalGuard::enter()?;
    let mut app = AppState::new(addr.clone());

    let (tx, mut rx) = mpsc::channel::<UiEvent>(32);
    let refresh_notify = std::sync::Arc::new(Notify::new());

    let poll_addr = addr.clone();
    let poll_tx = tx.clone();
    let poll_notify = std::sync::Arc::clone(&refresh_notify);
    let _poller = AbortOnDrop(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = poll_notify.notified() => {}
            }
            let res = fetch_status(&poll_addr).await;
            if poll_tx.send(UiEvent::Status(res)).await.is_err() {
                break;
            }
        }
    }));

    let mut ui_tick = tokio::time::interval(UI_TICK_INTERVAL);
    ui_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let result: Result<()> = loop {
        guard.terminal.draw(|f| draw_ui(f, &mut app))?;

        tokio::select! {
            _ = ui_tick.tick() => {
                let mut should_quit = false;
                while event::poll(Duration::ZERO)? {
                    if let Event::Key(key) = event::read()? {
                        if key.kind != KeyEventKind::Press {
                            continue;
                        }
                        if key.code == KeyCode::Char('c')
                            && key.modifiers.contains(KeyModifiers::CONTROL)
                        {
                            should_quit = true;
                            break;
                        }
                        match key.code {
                            KeyCode::Char('q') => {
                                should_quit = true;
                                break;
                            }
                            KeyCode::Esc => {
                                app.modal = None;
                            }
                            KeyCode::Char('t') => {
                                app.modal = if app.modal == Some(ModalKind::Token) {
                                    None
                                } else {
                                    Some(ModalKind::Token)
                                };
                            }
                            KeyCode::Char('?') => {
                                app.modal = if app.modal == Some(ModalKind::Help) {
                                    None
                                } else {
                                    Some(ModalKind::Help)
                                };
                            }
                            KeyCode::Char('1') if app.modal.is_none() => {
                                app.active_tab = ActiveTab::Overview;
                            }
                            KeyCode::Char('2') if app.modal.is_none() => {
                                app.active_tab = ActiveTab::ForwardsAndDiag;
                            }
                            KeyCode::Char('3') if app.modal.is_none() => {
                                app.active_tab = ActiveTab::Logs;
                            }
                            KeyCode::Tab if app.modal.is_none() => {
                                app.active_tab = app.active_tab.next();
                            }
                            KeyCode::BackTab if app.modal.is_none() => {
                                app.active_tab = app.active_tab.prev();
                            }
                            KeyCode::Up | KeyCode::Char('k')
                                if app.modal.is_none() && app.active_tab == ActiveTab::Logs =>
                            {
                                app.log_scroll = app.log_scroll.saturating_sub(1);
                                app.clamp_log_scroll();
                            }
                            KeyCode::Down | KeyCode::Char('j')
                                if app.modal.is_none() && app.active_tab == ActiveTab::Logs =>
                            {
                                let max_idx = app.event_count().saturating_sub(1);
                                if app.log_scroll < max_idx {
                                    app.log_scroll += 1;
                                }
                                app.clamp_log_scroll();
                            }
                            KeyCode::Home
                                if app.modal.is_none() && app.active_tab == ActiveTab::Logs =>
                            {
                                app.log_scroll = 0;
                                app.clamp_log_scroll();
                            }
                            KeyCode::End
                                if app.modal.is_none() && app.active_tab == ActiveTab::Logs =>
                            {
                                app.log_scroll = app.event_count().saturating_sub(1);
                                app.clamp_log_scroll();
                            }
                            KeyCode::Char('p') if app.modal.is_none() => {
                                if app.is_exit_node() {
                                    app.set_toast("Probe control is available on Entry node only", true);
                                } else if !app.probe_in_flight {
                                    app.probe_in_flight = true;
                                    app.set_toast("Probing all transports...", false);
                                    let addr_c = app.addr.clone();
                                    let tx_c = tx.clone();
                                    let n_c = std::sync::Arc::clone(&refresh_notify);
                                    tokio::spawn(async move {
                                        trigger_probe(addr_c, tx_c, n_c).await;
                                    });
                                }
                            }
                            KeyCode::Char('s') if app.modal.is_none() => {
                                if app.is_exit_node() {
                                    app.set_toast("Switch control is available on Entry node only", true);
                                } else if app.is_reverse_mode() {
                                    app.set_toast("Switch is controlled by Exit in reverse mode", true);
                                } else if !app.switch_in_flight {
                                    app.switch_in_flight = true;
                                    app.set_toast("Switching transport...", false);
                                    let addr_c = app.addr.clone();
                                    let tx_c = tx.clone();
                                    let n_c = std::sync::Arc::clone(&refresh_notify);
                                    tokio::spawn(async move {
                                        trigger_switch(addr_c, tx_c, n_c).await;
                                    });
                                }
                            }
                            KeyCode::Char('r') if app.modal.is_none() => {
                                if app.is_exit_node() {
                                    app.set_toast("Rotate control is available on Entry node only", true);
                                } else if app.is_reverse_mode() {
                                    app.set_toast("Pool rotate is controlled by Exit in reverse mode", true);
                                } else if !app.rotate_in_flight {
                                    app.rotate_in_flight = true;
                                    app.set_toast("Rotating tunnel pool...", false);
                                    let addr_c = app.addr.clone();
                                    let tx_c = tx.clone();
                                    let n_c = std::sync::Arc::clone(&refresh_notify);
                                    tokio::spawn(async move {
                                        trigger_rotate(addr_c, tx_c, n_c).await;
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                if should_quit {
                    break Ok(());
                }
            }
            Some(ev) = rx.recv() => {
                match ev {
                    UiEvent::Status(Ok(snap)) => {
                        app.snapshot = Some(snap);
                        app.connection_error = None;
                        app.clamp_log_scroll();
                    }
                    UiEvent::Status(Err(err)) => {
                        app.connection_error = Some(err);
                    }
                    UiEvent::ProbeFinished { message, is_error } => {
                        app.probe_in_flight = false;
                        app.set_toast(message, is_error);
                    }
                    UiEvent::SwitchFinished { message, is_error } => {
                        app.switch_in_flight = false;
                        app.set_toast(message, is_error);
                    }
                    UiEvent::RotateFinished { message, is_error } => {
                        app.rotate_in_flight = false;
                        app.set_toast(message, is_error);
                    }
                }
            }
        }
    };

    drop(_poller);
    drop(guard);
    result
}

fn format_uptime_compact(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn score_bar(score: u8) -> String {
    let filled = ((score as usize) * 8 / 100).min(8);
    let empty = 8 - filled;
    format!("{}{} {:>3}", "█".repeat(filled), "░".repeat(empty), score)
}

fn event_color(ev: &str) -> Color {
    let lower = ev.to_ascii_lowercase();
    if lower.contains("failover")
        || lower.contains("switched")
        || lower.contains("rotating")
        || lower.contains("hop")
    {
        ACCENT_AMBER
    } else if lower.contains("fail")
        || lower.contains("error")
        || lower.contains("cutoff")
        || lower.contains("down")
        || lower.contains("[err")
        || lower.contains("err:")
    {
        ACCENT_ROSE
    } else if lower.contains("warn") || lower.contains("switch") || lower.contains("rotate") {
        ACCENT_AMBER
    } else if lower.contains("ok") || lower.contains("connected") || lower.contains("healthy") {
        ACCENT_EMERALD
    } else {
        TEXT_MAIN
    }
}

fn pool_color(healthy: usize, size: usize) -> Color {
    if size == 0 {
        TEXT_MUTED
    } else if healthy >= size {
        ACCENT_EMERALD
    } else if healthy > 0 {
        ACCENT_AMBER
    } else {
        ACCENT_ROSE
    }
}

fn styled_block(title: impl Into<String>, accent: Color) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(BORDER_DIM))
        .style(Style::default().bg(PANEL_BG).fg(TEXT_MAIN))
        .title(Span::styled(
            format!(" {} ", title.into()),
            Style::default().fg(accent).add_modifier(Modifier::BOLD),
        ))
}

pub fn draw_ui(f: &mut ratatui::Frame<'_>, app: &mut AppState) {
    let area = f.area();
    f.render_widget(Block::default().style(Style::default().bg(BG_DARK)), area);

    let has_offline_banner = app.connection_error.is_some();
    let mut constraints = vec![Constraint::Length(4), Constraint::Length(1)];
    if has_offline_banner {
        constraints.push(Constraint::Length(3));
    }
    constraints.push(Constraint::Min(8));
    constraints.push(Constraint::Length(3));

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    let mut idx = 0;
    draw_header(f, root[idx], app);
    idx += 1;

    draw_tabs(f, root[idx], app);
    idx += 1;

    if let Some(err) = app.connection_error.clone() {
        draw_offline_banner(f, root[idx], &app.addr, &err);
        idx += 1;
    }

    let body_area = root[idx];
    idx += 1;

    match app.active_tab {
        ActiveTab::Overview => draw_overview_tab(f, body_area, app),
        ActiveTab::ForwardsAndDiag => draw_forwards_diag_tab(f, body_area, app),
        ActiveTab::Logs => draw_logs_tab(f, body_area, app),
    }

    draw_footer(f, root[idx], app);

    if let Some(modal) = app.modal {
        match modal {
            ModalKind::Token => draw_token_modal(f, area, app),
            ModalKind::Help => draw_help_modal(f, area),
        }
    }
}

fn draw_header(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let narrow = area.width < 104;
    let (
        role,
        mode,
        is_reverse,
        exit_host,
        backup_count,
        active,
        pool_healthy,
        pool_size,
        port_hop,
        socks5_enabled,
        socks5_port,
        socks5_auth,
        uptime,
        active_conns,
        total_conns,
        failovers,
        online,
    ) = match &app.snapshot {
        Some(snap) => {
            let role = if snap.role.is_empty() {
                "---".to_string()
            } else {
                snap.role.to_ascii_uppercase()
            };
            let mode = if snap.tunnel_mode.is_empty() {
                "DIRECT".to_string()
            } else {
                snap.tunnel_mode.to_ascii_uppercase()
            };
            let is_reverse = snap.tunnel_mode.eq_ignore_ascii_case("reverse");
            let active = match (snap.active_transport, snap.active_port) {
                (Some(t), Some(p)) => format!("{t}:{p}"),
                (Some(t), None) => t.to_string(),
                _ => "none".to_string(),
            };
            (
                role,
                mode,
                is_reverse,
                snap.active_exit_host.clone(),
                snap.backup_exits.len(),
                active,
                snap.pool_healthy,
                snap.pool_size,
                snap.port_hop_active,
                snap.socks5_enabled,
                snap.socks5_listen_port,
                snap.socks5_auth,
                format_uptime_compact(snap.uptime_secs),
                snap.active_conns,
                snap.total_conns,
                snap.failovers_total,
                app.connection_error.is_none(),
            )
        }
        None => (
            "---".to_string(),
            "---".to_string(),
            false,
            None,
            0,
            "---".to_string(),
            0,
            0,
            None,
            false,
            0,
            false,
            "0s".to_string(),
            0,
            0,
            0,
            false,
        ),
    };

    let status_dot = if online {
        Span::styled(
            "● ONLINE",
            Style::default()
                .fg(ACCENT_EMERALD)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            "● OFFLINE",
            Style::default()
                .fg(ACCENT_ROSE)
                .add_modifier(Modifier::BOLD),
        )
    };

    let role_color = if role == "ENTRY" {
        ACCENT_CYAN
    } else if role == "EXIT" {
        ACCENT_EMERALD
    } else {
        TEXT_MUTED
    };

    let mode_color = if is_reverse {
        ACCENT_VIOLET
    } else {
        role_color
    };

    // Line 1: Brand | Status | Role/Mode + Exit | Active transport
    let mut line1 = vec![Span::styled(
        format!(" HOPGUARD v{} ", env!("CARGO_PKG_VERSION")),
        Style::default()
            .fg(BG_DARK)
            .bg(ACCENT_CYAN)
            .add_modifier(Modifier::BOLD),
    )];

    if !narrow {
        line1.push(Span::styled(
            " SamNet Technologies ",
            Style::default().fg(TEXT_MUTED),
        ));
        line1.push(Span::styled("│ ", Style::default().fg(BORDER_DIM)));
    } else if area.width >= 90 {
        line1.push(Span::styled(" SamNet ", Style::default().fg(TEXT_MUTED)));
        line1.push(Span::styled("│ ", Style::default().fg(BORDER_DIM)));
    } else {
        line1.push(Span::styled(" │ ", Style::default().fg(BORDER_DIM)));
    }

    line1.push(status_dot);
    line1.push(Span::styled(" │ ", Style::default().fg(BORDER_DIM)));
    line1.push(Span::styled(
        role,
        Style::default().fg(role_color).add_modifier(Modifier::BOLD),
    ));
    line1.push(Span::styled("/", Style::default().fg(TEXT_MUTED)));
    line1.push(Span::styled(
        mode,
        Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
    ));

    if let Some(host) = exit_host {
        let arrow = if is_reverse { " ← " } else { " → " };
        line1.push(Span::styled(
            arrow,
            Style::default().fg(if is_reverse {
                ACCENT_VIOLET
            } else {
                TEXT_MUTED
            }),
        ));
        line1.push(Span::styled(host, Style::default().fg(TEXT_MAIN)));
    }

    line1.push(Span::styled(
        if narrow { " │ " } else { " │ Active: " },
        Style::default().fg(if narrow { BORDER_DIM } else { TEXT_MUTED }),
    ));
    line1.push(Span::styled(
        active,
        Style::default()
            .fg(ACCENT_EMERALD)
            .add_modifier(Modifier::BOLD),
    ));

    // Line 2: Pool | Hop | SOCKS5 (if enabled) | Backups (if non-empty) | Up | Conns | Failovers
    let mut line2 = vec![
        Span::styled(" Pool: ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            format!("{pool_healthy}/{pool_size}"),
            Style::default()
                .fg(pool_color(pool_healthy, pool_size))
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" │ Hop: ", Style::default().fg(TEXT_MUTED)),
    ];

    if let Some(hop_port) = port_hop {
        line2.push(Span::styled(
            format!(":{hop_port}"),
            Style::default()
                .fg(ACCENT_AMBER)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        line2.push(Span::styled("Static", Style::default().fg(TEXT_MUTED)));
    }

    if socks5_enabled {
        line2.push(Span::styled(" │ ", Style::default().fg(BORDER_DIM)));
        let s5_label = if narrow { "S5:" } else { "SOCKS5: " };
        line2.push(Span::styled(s5_label, Style::default().fg(TEXT_MUTED)));
        line2.push(Span::styled(
            format!(":{socks5_port}"),
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ));
        if socks5_auth {
            line2.push(Span::styled(
                if narrow { "[A]" } else { " [AUTH]" },
                Style::default()
                    .fg(ACCENT_EMERALD)
                    .add_modifier(Modifier::BOLD),
            ));
        }
    }

    if backup_count > 0 {
        line2.push(Span::styled(
            if narrow {
                " │ Bkp: "
            } else {
                " │ Backups: "
            },
            Style::default().fg(TEXT_MUTED),
        ));
        line2.push(Span::styled(
            backup_count.to_string(),
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ));
    }

    line2.push(Span::styled(" │ Up: ", Style::default().fg(TEXT_MUTED)));
    line2.push(Span::styled(uptime, Style::default().fg(TEXT_MAIN)));

    if narrow {
        line2.push(Span::styled(" │ C: ", Style::default().fg(TEXT_MUTED)));
        line2.push(Span::styled(
            active_conns.to_string(),
            Style::default().fg(ACCENT_CYAN),
        ));
        line2.push(Span::styled(" │ FO: ", Style::default().fg(TEXT_MUTED)));
    } else {
        line2.push(Span::styled(" │ Conns: ", Style::default().fg(TEXT_MUTED)));
        line2.push(Span::styled(
            format!("{active_conns}/{total_conns}"),
            Style::default().fg(ACCENT_CYAN),
        ));
        line2.push(Span::styled(
            " │ Failovers: ",
            Style::default().fg(TEXT_MUTED),
        ));
    }
    line2.push(Span::styled(
        failovers.to_string(),
        Style::default()
            .fg(if failovers > 0 {
                ACCENT_AMBER
            } else {
                TEXT_MAIN
            })
            .add_modifier(Modifier::BOLD),
    ));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT_CYAN))
        .style(Style::default().bg(PANEL_BG));

    f.render_widget(
        Paragraph::new(vec![Line::from(line1), Line::from(line2)]).block(block),
        area,
    );
}

fn draw_tabs(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let titles = vec![
        " [1] Overview ",
        " [2] Forwards & Diagnostics ",
        " [3] Events & Logs ",
    ];
    let tabs = Tabs::new(titles)
        .select(app.active_tab.index())
        .style(Style::default().fg(TEXT_MUTED).bg(PANEL_BG))
        .highlight_style(
            Style::default()
                .fg(BG_DARK)
                .bg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(" │ ", Style::default().fg(BORDER_DIM)));
    f.render_widget(tabs, area);
}

fn draw_offline_banner(f: &mut ratatui::Frame<'_>, area: Rect, addr: &str, err: &str) {
    let text = Line::from(vec![
        Span::styled(
            " CONNECTING / OFFLINE ",
            Style::default()
                .fg(BG_DARK)
                .bg(ACCENT_AMBER)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" Waiting for {addr} ({err})"),
            Style::default().fg(ACCENT_AMBER),
        ),
    ]);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT_AMBER))
        .style(Style::default().bg(PANEL_BG));
    f.render_widget(Paragraph::new(text).block(block), area);
}

fn draw_overview_tab(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
        .split(area);

    let middle = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows[0]);
    draw_transport_matrix(f, middle[0], app);
    draw_sparklines(f, middle[1], app);

    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(rows[1]);
    draw_forwards_and_traffic(f, bottom[0], app);
    draw_events(f, bottom[1], app);
}

fn draw_forwards_diag_tab(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Percentage(42),
            Constraint::Percentage(58),
        ])
        .split(area);

    draw_node_routing_bar(f, rows[0], app);
    draw_full_forwards_table(f, rows[1], app);
    draw_transport_diagnostics_table(f, rows[2], app);
}

fn draw_node_routing_bar(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let block = styled_block("Exit Topology & Control Mode", ACCENT_VIOLET);
    let Some(snap) = &app.snapshot else {
        f.render_widget(
            Paragraph::new("Waiting for node routing info...")
                .style(Style::default().fg(TEXT_MUTED))
                .block(block),
            area,
        );
        return;
    };

    let is_reverse = snap.tunnel_mode.eq_ignore_ascii_case("reverse");
    let is_exit = snap.role.eq_ignore_ascii_case("exit");
    let active_exit = snap.active_exit_host.as_deref().unwrap_or("none");
    let backups_str = if snap.backup_exits.is_empty() {
        "none".to_string()
    } else {
        snap.backup_exits.join(", ")
    };

    let ctrl_note = if is_exit {
        "Read-only (Exit node)"
    } else if is_reverse {
        "Switch/Rotate Exit-controlled"
    } else {
        "Entry-controlled"
    };

    let mut spans = vec![
        Span::styled(" Active Exit: ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            active_exit,
            Style::default()
                .fg(ACCENT_EMERALD)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" │ Backups: ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            backups_str,
            Style::default().fg(if snap.backup_exits.is_empty() {
                TEXT_MUTED
            } else {
                ACCENT_CYAN
            }),
        ),
    ];

    if area.width >= 96 {
        spans.push(Span::styled(
            " │ Control: ",
            Style::default().fg(TEXT_MUTED),
        ));
        spans.push(Span::styled(
            ctrl_note,
            Style::default().fg(if is_exit || is_reverse {
                ACCENT_AMBER
            } else {
                ACCENT_EMERALD
            }),
        ));
    }

    f.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
}

fn draw_full_forwards_table(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let (fw_count, socks5_on, http_on) = app
        .snapshot
        .as_ref()
        .map(|s| (s.forwards.len(), s.socks5_enabled, s.http_proxy_enabled))
        .unwrap_or((0, false, false));
    let mut extras = Vec::new();
    if socks5_on {
        extras.push("SOCKS5");
    }
    if http_on {
        extras.push("HTTP");
    }
    let title = if extras.is_empty() {
        format!("Forward Rules ({fw_count})")
    } else {
        format!("Forward Rules ({fw_count}) + {}", extras.join(" + "))
    };
    let block = styled_block(title, ACCENT_EMERALD);
    let Some(snap) = &app.snapshot else {
        f.render_widget(
            Paragraph::new("Waiting for telemetry from daemon...")
                .style(Style::default().fg(TEXT_MUTED))
                .block(block),
            area,
        );
        return;
    };

    if snap.forwards.is_empty() && !snap.socks5_enabled && !snap.http_proxy_enabled {
        f.render_widget(
            Paragraph::new("No forward rules configured.")
                .style(Style::default().fg(TEXT_MUTED))
                .block(block),
            area,
        );
        return;
    }

    let header = Row::new(vec![
        Cell::from("#"),
        Cell::from("Proto"),
        Cell::from("Listen Port"),
        Cell::from("Target Host:Port"),
    ])
    .style(
        Style::default()
            .fg(ACCENT_EMERALD)
            .add_modifier(Modifier::BOLD),
    );

    let mut rows: Vec<Row> = Vec::with_capacity(
        snap.forwards.len()
            + usize::from(snap.socks5_enabled)
            + usize::from(snap.http_proxy_enabled),
    );

    if snap.socks5_enabled {
        let auth_label = if snap.socks5_auth { "ON" } else { "OFF" };
        rows.push(Row::new(vec![
            Cell::from("S5").style(
                Style::default()
                    .fg(ACCENT_VIOLET)
                    .add_modifier(Modifier::BOLD),
            ),
            Cell::from("SOCKS5").style(
                Style::default()
                    .fg(ACCENT_VIOLET)
                    .add_modifier(Modifier::BOLD),
            ),
            Cell::from(format!(":{}", snap.socks5_listen_port))
                .style(Style::default().fg(TEXT_MAIN).add_modifier(Modifier::BOLD)),
            Cell::from(format!("Dynamic Exit (Auth: {auth_label})"))
                .style(Style::default().fg(ACCENT_CYAN)),
        ]));
    }

    if snap.http_proxy_enabled {
        let auth_label = if snap.http_proxy_auth { "ON" } else { "OFF" };
        rows.push(Row::new(vec![
            Cell::from("HP").style(
                Style::default()
                    .fg(ACCENT_AMBER)
                    .add_modifier(Modifier::BOLD),
            ),
            Cell::from("HTTP").style(
                Style::default()
                    .fg(ACCENT_AMBER)
                    .add_modifier(Modifier::BOLD),
            ),
            Cell::from(format!(":{}", snap.http_proxy_listen_port))
                .style(Style::default().fg(TEXT_MAIN).add_modifier(Modifier::BOLD)),
            Cell::from(format!("HTTP/CONNECT Exit (Auth: {auth_label})"))
                .style(Style::default().fg(ACCENT_CYAN)),
        ]));
    }

    for (i, fw) in snap.forwards.iter().enumerate() {
        rows.push(Row::new(vec![
            Cell::from((i + 1).to_string()).style(Style::default().fg(TEXT_MUTED)),
            Cell::from(fw.proto.to_string().to_ascii_uppercase()).style(
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Cell::from(format!(":{}", fw.listen_port))
                .style(Style::default().fg(TEXT_MAIN).add_modifier(Modifier::BOLD)),
            Cell::from(format!("{}:{}", fw.target_host, fw.target_port))
                .style(Style::default().fg(ACCENT_EMERALD)),
        ]));
    }

    let widths = [
        Constraint::Length(4),
        Constraint::Length(8),
        Constraint::Length(13),
        Constraint::Min(24),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .column_spacing(2);
    f.render_widget(table, area);
}

fn draw_transport_diagnostics_table(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let block = styled_block("Detailed Per-Transport Diagnostics", ACCENT_CYAN);
    let Some(snap) = &app.snapshot else {
        f.render_widget(
            Paragraph::new("Waiting for probe diagnostics...")
                .style(Style::default().fg(TEXT_MUTED))
                .block(block),
            area,
        );
        return;
    };

    if snap.transport_results.is_empty() {
        let msg = if snap.role.eq_ignore_ascii_case("exit") {
            "Exit node does not initiate probes. Run probes from the Entry node."
        } else {
            "No probe diagnostics recorded yet. Press [p] to probe all transports."
        };
        f.render_widget(
            Paragraph::new(msg)
                .style(Style::default().fg(TEXT_MUTED))
                .block(block),
            area,
        );
        return;
    }

    let header = Row::new(vec![
        Cell::from("Transport"),
        Cell::from("Port"),
        Cell::from("Acked/Sent"),
        Cell::from("Throughput"),
        Cell::from("Cutoff"),
        Cell::from("Diagnosis / Error"),
    ])
    .style(
        Style::default()
            .fg(ACCENT_CYAN)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = snap
        .transport_results
        .iter()
        .map(|tr| {
            let is_active = snap.active_transport == Some(tr.transport)
                && snap.active_port.is_none_or(|p| p == tr.port);
            let name = if is_active {
                format!("▶ {}", tr.transport)
            } else {
                format!("  {}", tr.transport)
            };

            let cutoff_text = tr
                .cutoff_at
                .map(|c| format!("@{c}"))
                .unwrap_or_else(|| "-".to_string());
            let cutoff_style = if tr.cutoff_at.is_some() {
                Style::default()
                    .fg(ACCENT_AMBER)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_MUTED)
            };

            let (diag_text, diag_color) = if let Some(n) = tr.cutoff_at {
                match tr.error.as_deref() {
                    Some(err) => (format!("GRAYLIST CUTOFF @{n} ({err})"), ACCENT_AMBER),
                    None => (format!("GRAYLIST CUTOFF @{n}"), ACCENT_AMBER),
                }
            } else if tr.ok && tr.error.is_none() {
                ("healthy".to_string(), ACCENT_EMERALD)
            } else if let Some(err) = tr.error.as_deref() {
                (err.to_string(), ACCENT_ROSE)
            } else {
                ("probe failed".to_string(), ACCENT_ROSE)
            };

            let row_style = if is_active {
                Style::default()
                    .bg(Color::Rgb(22, 42, 62))
                    .fg(TEXT_MAIN)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_MAIN)
            };

            Row::new(vec![
                Cell::from(name),
                Cell::from(tr.port.to_string()),
                Cell::from(format!("{}/{}", tr.frames_acked, tr.frames_sent)).style(
                    Style::default().fg(if tr.frames_acked == tr.frames_sent && tr.ok {
                        ACCENT_EMERALD
                    } else if tr.frames_acked > 0 {
                        ACCENT_AMBER
                    } else {
                        ACCENT_ROSE
                    }),
                ),
                Cell::from(format!("{:.2} Mbps", tr.throughput_mbps)),
                Cell::from(cutoff_text).style(cutoff_style),
                Cell::from(diag_text).style(Style::default().fg(diag_color)),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(12),
        Constraint::Length(6),
        Constraint::Length(11),
        Constraint::Length(12),
        Constraint::Length(8),
        Constraint::Min(24),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .column_spacing(1);
    f.render_widget(table, area);
}

fn draw_logs_tab(f: &mut ratatui::Frame<'_>, area: Rect, app: &mut AppState) {
    app.clamp_log_scroll();
    let total = app.event_count();
    let display_idx = if total == 0 { 0 } else { app.log_scroll + 1 };
    let title = format!("Event & Failover Log [{display_idx}/{total}]  (Up/Down, j/k, Home/End)");
    let block = styled_block(title, ACCENT_AMBER);

    let Some(snap) = &app.snapshot else {
        f.render_widget(
            Paragraph::new("Waiting for events...")
                .style(Style::default().fg(TEXT_MUTED))
                .block(block),
            area,
        );
        return;
    };

    if snap.recent_events.is_empty() {
        f.render_widget(
            Paragraph::new("No events recorded yet.")
                .style(Style::default().fg(TEXT_MUTED))
                .block(block),
            area,
        );
        return;
    }

    let items: Vec<ListItem> = snap
        .recent_events
        .iter()
        .rev()
        .map(|ev| {
            ListItem::new(Line::from(Span::styled(
                ev.as_str(),
                Style::default().fg(event_color(ev)),
            )))
        })
        .collect();

    let list = List::new(items)
        .block(block)
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(22, 42, 62))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    f.render_stateful_widget(list, area, &mut app.log_list_state);
}

fn draw_transport_matrix(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let block = styled_block("Transport Health Matrix", ACCENT_CYAN);
    let Some(snap) = &app.snapshot else {
        let p = Paragraph::new("Waiting for telemetry from daemon...")
            .style(Style::default().fg(TEXT_MUTED))
            .block(block);
        f.render_widget(p, area);
        return;
    };

    if snap.transport_results.is_empty() {
        let msg = if snap.role.eq_ignore_ascii_case("exit") {
            "Exit node awaits Entry/probe telemetry."
        } else {
            "No probe results recorded yet. Press [p] to probe all transports."
        };
        let p = Paragraph::new(msg)
            .style(Style::default().fg(TEXT_MUTED))
            .block(block);
        f.render_widget(p, area);
        return;
    }

    let header = Row::new(vec![
        Cell::from("Transport"),
        Cell::from("Port"),
        Cell::from("State"),
        Cell::from("Score"),
        Cell::from("P50/P95 ms"),
        Cell::from("Cutoff"),
    ])
    .style(
        Style::default()
            .fg(ACCENT_CYAN)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = snap
        .transport_results
        .iter()
        .map(|tr| {
            let is_active = snap.active_transport == Some(tr.transport)
                && snap.active_port.is_none_or(|p| p == tr.port);
            let name = if is_active {
                format!("▶ {}", tr.transport)
            } else {
                format!("  {}", tr.transport)
            };
            let state_cell = if tr.ok {
                Cell::from("OK").style(
                    Style::default()
                        .fg(ACCENT_EMERALD)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Cell::from("DOWN").style(
                    Style::default()
                        .fg(ACCENT_ROSE)
                        .add_modifier(Modifier::BOLD),
                )
            };

            let score_color = if !tr.ok {
                ACCENT_ROSE
            } else if tr.score >= 70 {
                ACCENT_EMERALD
            } else if tr.score >= 40 {
                ACCENT_AMBER
            } else {
                ACCENT_ROSE
            };

            let cutoff_text = tr
                .cutoff_at
                .map(|c| format!("@{c}"))
                .unwrap_or_else(|| "-".to_string());
            let cutoff_style = if tr.cutoff_at.is_some() {
                Style::default()
                    .fg(ACCENT_AMBER)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_MUTED)
            };

            let row_style = if is_active {
                Style::default()
                    .bg(Color::Rgb(22, 42, 62))
                    .fg(TEXT_MAIN)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_MAIN)
            };

            Row::new(vec![
                Cell::from(name),
                Cell::from(tr.port.to_string()),
                state_cell,
                Cell::from(score_bar(tr.score)).style(Style::default().fg(score_color)),
                Cell::from(format!("{:.1}/{:.1}", tr.p50_ms, tr.p95_ms)),
                Cell::from(cutoff_text).style(cutoff_style),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(12),
        Constraint::Length(6),
        Constraint::Length(6),
        Constraint::Length(13),
        Constraint::Length(12),
        Constraint::Min(7),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .column_spacing(1);
    f.render_widget(table, area);
}

fn tail_slice(data: &[u64], max_len: usize) -> &[u64] {
    &data[data.len().saturating_sub(max_len)..]
}

fn draw_sparklines(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let rtt_data: Vec<u64> = app
        .snapshot
        .as_ref()
        .map(|s| s.rtt_history.clone())
        .unwrap_or_default();
    let latest_rtt = rtt_data.last().copied().unwrap_or(0);
    let rtt_inner_w = chunks[0].width.saturating_sub(2) as usize;
    let rtt_slice = tail_slice(&rtt_data, rtt_inner_w);
    let rtt_title = format!("RTT History ({latest_rtt} ms)");
    let rtt_spark = Sparkline::default()
        .block(styled_block(rtt_title, ACCENT_CYAN))
        .data(rtt_slice)
        .style(Style::default().fg(ACCENT_CYAN).bg(PANEL_BG));
    f.render_widget(rtt_spark, chunks[0]);

    let rate_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[1]);

    let tx_data: Vec<u64> = app
        .snapshot
        .as_ref()
        .map(|s| s.tx_rate_history.clone())
        .unwrap_or_default();
    let rx_data: Vec<u64> = app
        .snapshot
        .as_ref()
        .map(|s| s.rx_rate_history.clone())
        .unwrap_or_default();

    let tx_now = tx_data.last().copied().unwrap_or(0);
    let rx_now = rx_data.last().copied().unwrap_or(0);

    let tx_inner_w = rate_chunks[0].width.saturating_sub(2) as usize;
    let rx_inner_w = rate_chunks[1].width.saturating_sub(2) as usize;
    let tx_slice = tail_slice(&tx_data, tx_inner_w);
    let rx_slice = tail_slice(&rx_data, rx_inner_w);

    let tx_spark = Sparkline::default()
        .block(styled_block(format!("TX ({tx_now} KB/s)"), ACCENT_EMERALD))
        .data(tx_slice)
        .style(Style::default().fg(ACCENT_EMERALD).bg(PANEL_BG));
    let rx_spark = Sparkline::default()
        .block(styled_block(format!("RX ({rx_now} KB/s)"), ACCENT_AMBER))
        .data(rx_slice)
        .style(Style::default().fg(ACCENT_AMBER).bg(PANEL_BG));

    f.render_widget(tx_spark, rate_chunks[0]);
    f.render_widget(rx_spark, rate_chunks[1]);
}

fn draw_forwards_and_traffic(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let block = styled_block("Forwards, SOCKS5 & Traffic", ACCENT_EMERALD);
    let Some(snap) = &app.snapshot else {
        f.render_widget(
            Paragraph::new("No forward rules loaded.")
                .style(Style::default().fg(TEXT_MUTED))
                .block(block),
            area,
        );
        return;
    };

    let inner_w = area.width.saturating_sub(4).max(8) as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled("Total TX: ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            format_bytes(snap.bytes_tx),
            Style::default()
                .fg(ACCENT_EMERALD)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" │ RX: ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            format_bytes(snap.bytes_rx),
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled("Probes: ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            snap.probes_ok.to_string(),
            Style::default()
                .fg(ACCENT_EMERALD)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("/", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            snap.probes_fail.to_string(),
            Style::default()
                .fg(if snap.probes_fail > 0 {
                    ACCENT_ROSE
                } else {
                    TEXT_MUTED
                })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" │ Pool: ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            format!("{}/{}", snap.pool_healthy, snap.pool_size),
            Style::default()
                .fg(pool_color(snap.pool_healthy, snap.pool_size))
                .add_modifier(Modifier::BOLD),
        ),
    ]));
    lines.push(Line::from(Span::styled(
        "─".repeat(inner_w),
        Style::default().fg(BORDER_DIM),
    )));

    if snap.socks5_enabled {
        let auth_str = if snap.socks5_auth { "ON" } else { "OFF" };
        lines.push(Line::from(vec![
            Span::styled(
                "SOCKS5 ",
                Style::default()
                    .fg(ACCENT_VIOLET)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(":{}", snap.socks5_listen_port),
                Style::default().fg(TEXT_MAIN).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" → ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!("Dynamic Exit (Auth: {auth_str})"),
                Style::default().fg(ACCENT_CYAN),
            ),
        ]));
    }

    if snap.http_proxy_enabled {
        let auth_str = if snap.http_proxy_auth { "ON" } else { "OFF" };
        lines.push(Line::from(vec![
            Span::styled(
                "HTTP   ",
                Style::default()
                    .fg(ACCENT_AMBER)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(":{}", snap.http_proxy_listen_port),
                Style::default().fg(TEXT_MAIN).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" → ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!("HTTP/CONNECT Exit (Auth: {auth_str})"),
                Style::default().fg(ACCENT_CYAN),
            ),
        ]));
    }

    if snap.forwards.is_empty() && !snap.socks5_enabled && !snap.http_proxy_enabled {
        lines.push(Line::from(Span::styled(
            "(no forward rules configured)",
            Style::default().fg(TEXT_MUTED),
        )));
    } else {
        for fw in &snap.forwards {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{:<4} ", fw.proto.to_string().to_ascii_uppercase()),
                    Style::default()
                        .fg(ACCENT_CYAN)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(":{}", fw.listen_port),
                    Style::default().fg(TEXT_MAIN).add_modifier(Modifier::BOLD),
                ),
                Span::styled(" → ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format!("{}:{}", fw.target_host, fw.target_port),
                    Style::default().fg(ACCENT_EMERALD),
                ),
            ]));
        }
    }

    let p = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
    f.render_widget(p, area);
}

fn draw_events(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let block = styled_block("Live Event & Failover Log", ACCENT_AMBER);
    let Some(snap) = &app.snapshot else {
        f.render_widget(
            Paragraph::new("Waiting for events...")
                .style(Style::default().fg(TEXT_MUTED))
                .block(block),
            area,
        );
        return;
    };

    if snap.recent_events.is_empty() {
        f.render_widget(
            Paragraph::new("No events recorded yet.")
                .style(Style::default().fg(TEXT_MUTED))
                .block(block),
            area,
        );
        return;
    }

    let items: Vec<ListItem> = snap
        .recent_events
        .iter()
        .rev()
        .map(|ev| {
            ListItem::new(Line::from(Span::styled(
                ev.as_str(),
                Style::default().fg(event_color(ev)),
            )))
        })
        .collect();

    let list = List::new(items).block(block);
    f.render_widget(list, area);
}

fn draw_footer(f: &mut ratatui::Frame<'_>, area: Rect, app: &mut AppState) {
    let is_exit = app.is_exit_node();
    let is_reverse = app.is_reverse_mode();
    let wide = area.width >= 104;

    let probe_key_style = if is_exit {
        Style::default().fg(TEXT_MUTED)
    } else {
        Style::default()
            .fg(ACCENT_CYAN)
            .add_modifier(Modifier::BOLD)
    };
    let probe_lbl_style = if is_exit {
        Style::default().fg(TEXT_MUTED)
    } else {
        Style::default().fg(TEXT_MAIN)
    };

    let sw_disabled = is_exit || is_reverse;
    let sw_key_style = if sw_disabled {
        Style::default().fg(TEXT_MUTED)
    } else {
        Style::default()
            .fg(ACCENT_CYAN)
            .add_modifier(Modifier::BOLD)
    };
    let sw_lbl_style = if sw_disabled {
        Style::default().fg(TEXT_MUTED)
    } else {
        Style::default().fg(TEXT_MAIN)
    };

    let toast_snapshot = app.active_toast().map(|t| (t.message.clone(), t.is_error));

    let spans = if let Some((msg, is_error)) = toast_snapshot {
        let color = if is_error {
            ACCENT_ROSE
        } else {
            ACCENT_EMERALD
        };
        if area.width >= 118 {
            vec![
                Span::styled(
                    format!(" ● {msg}"),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::styled("  │  ", Style::default().fg(BORDER_DIM)),
                Span::styled(
                    "[?]",
                    Style::default()
                        .fg(ACCENT_CYAN)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(" Help ", Style::default().fg(TEXT_MAIN)),
                Span::styled(
                    "[q]",
                    Style::default()
                        .fg(ACCENT_ROSE)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(" Quit", Style::default().fg(TEXT_MAIN)),
            ]
        } else {
            vec![
                Span::styled(
                    format!(" ● {msg} "),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::styled("│ ", Style::default().fg(BORDER_DIM)),
                Span::styled(
                    "[q]",
                    Style::default()
                        .fg(ACCENT_ROSE)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(" Quit", Style::default().fg(TEXT_MAIN)),
            ]
        }
    } else if wide {
        let mut s = vec![
            Span::styled(
                " [1-3/Tab]",
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Views  ", Style::default().fg(TEXT_MAIN)),
            Span::styled("[p]", probe_key_style),
            Span::styled(" Probe  ", probe_lbl_style),
            Span::styled("[s]", sw_key_style),
            Span::styled(" Switch  ", sw_lbl_style),
            Span::styled("[r]", sw_key_style),
            Span::styled(" Rotate  ", sw_lbl_style),
            Span::styled(
                "[t]",
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Token  ", Style::default().fg(TEXT_MAIN)),
            Span::styled(
                "[?]",
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Help  ", Style::default().fg(TEXT_MAIN)),
            Span::styled(
                "[q]",
                Style::default()
                    .fg(ACCENT_ROSE)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Quit", Style::default().fg(TEXT_MAIN)),
        ];
        if is_exit {
            s.push(Span::styled("  │ ", Style::default().fg(BORDER_DIM)));
            s.push(Span::styled(
                "Exit node (Entry controls)",
                Style::default().fg(ACCENT_AMBER),
            ));
        } else if is_reverse {
            s.push(Span::styled("  │ ", Style::default().fg(BORDER_DIM)));
            s.push(Span::styled(
                "Reverse (Exit controls s/r)",
                Style::default().fg(ACCENT_VIOLET),
            ));
        }
        s
    } else {
        // Compact 80-col layout (~72 chars total so [q] Quit NEVER clips)
        vec![
            Span::styled(
                " [1-3]",
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Tab ", Style::default().fg(TEXT_MAIN)),
            Span::styled("[p]", probe_key_style),
            Span::styled(" Probe ", probe_lbl_style),
            Span::styled("[s]", sw_key_style),
            Span::styled(" Switch ", sw_lbl_style),
            Span::styled("[r]", sw_key_style),
            Span::styled(" Rotate ", sw_lbl_style),
            Span::styled(
                "[t]",
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Token ", Style::default().fg(TEXT_MAIN)),
            Span::styled(
                "[?]",
                Style::default()
                    .fg(ACCENT_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Help ", Style::default().fg(TEXT_MAIN)),
            Span::styled(
                "[q]",
                Style::default()
                    .fg(ACCENT_ROSE)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Quit", Style::default().fg(TEXT_MAIN)),
        ]
    };

    let border_color = if app.toast.is_some() {
        if app.toast.as_ref().map(|t| t.is_error).unwrap_or(false) {
            ACCENT_ROSE
        } else {
            ACCENT_EMERALD
        }
    } else {
        BORDER_DIM
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(PANEL_BG));

    f.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let px = percent_x.min(100);
    let py = percent_y.min(100);
    let rem_y = 100u16.saturating_sub(py);
    let pad_y = rem_y / 2;
    let rem_x = 100u16.saturating_sub(px);
    let pad_x = rem_x / 2;

    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(pad_y),
            Constraint::Percentage(py),
            Constraint::Percentage(rem_y.saturating_sub(pad_y)),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(pad_x),
            Constraint::Percentage(px),
            Constraint::Percentage(rem_x.saturating_sub(pad_x)),
        ])
        .split(vert[1])[1]
}

fn draw_token_modal(f: &mut ratatui::Frame<'_>, area: Rect, app: &AppState) {
    let popup = centered_rect(80, 60, area);
    f.render_widget(Clear, popup);

    let is_reverse = app.is_reverse_mode();
    let subtitle = if is_reverse {
        "Reverse mode: paste this hg1:// token on your Exit node so it dials back:"
    } else {
        "Direct mode: paste this hg1:// token on your Entry node to pair with Exit:"
    };

    let token_str = app
        .snapshot
        .as_ref()
        .and_then(|s| s.pairing_token.as_deref())
        .unwrap_or("No pairing token reported by this node (hidden on non-loopback metrics bind).");

    let lines = vec![
        Line::from(Span::styled(subtitle, Style::default().fg(TEXT_MUTED))),
        Line::from(""),
        Line::from(Span::styled(
            token_str,
            Style::default()
                .fg(ACCENT_EMERALD)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Press [Esc] or [t] to close",
            Style::default().fg(ACCENT_CYAN),
        )),
    ];

    let title = if is_reverse {
        " Pairing Token — Reverse Mode (hg1://) "
    } else {
        " Pairing Token — Direct Mode (hg1://) "
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT_CYAN))
        .style(Style::default().bg(PANEL_BG).fg(TEXT_MAIN))
        .title(Span::styled(
            title,
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ));

    let p = Paragraph::new(lines)
        .block(block)
        .alignment(Alignment::Left)
        .wrap(Wrap { trim: true });
    f.render_widget(p, popup);
}

fn draw_help_modal(f: &mut ratatui::Frame<'_>, area: Rect) {
    let popup = centered_rect(78, 86, area);
    f.render_widget(Clear, popup);

    let spacious = popup.height >= 22;
    let mut lines = vec![
        Line::from(Span::styled(
            "Keyboard Controls",
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  1-3/Tab  Switch tabs   │  Up/Dn, j/k  Scroll logs"),
        Line::from("  p / s / r  Probe / Switch / Rotate (Entry Direct)"),
        Line::from("  t / ?    Token / Help  │  Esc Close  │  q/^C Quit"),
    ];

    if spacious {
        lines.push(Line::from(""));
    }

    lines.extend([
        Line::from(Span::styled(
            "Tunnel Modes, Multi-Exit & SOCKS5",
            Style::default()
                .fg(ACCENT_EMERALD)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  Direct (→)  Entry dials Exit; full Entry controls"),
        Line::from("  Reverse(←)  Exit dials Entry; Exit controls s/r"),
        Line::from("  Multi-Exit  Backup exits auto-failover on outage"),
        Line::from("  SOCKS5      Built-in :port proxy w/ optional AUTH"),
        Line::from("  Pool / Hop  Parallel mux pool & HMAC port-hopping"),
    ]);

    if spacious {
        lines.push(Line::from(""));
    }

    lines.extend([
        Line::from(Span::styled(
            "IRGFW Cutoff Indicators",
            Style::default()
                .fg(ACCENT_AMBER)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  -      Clean (all sustained probe frames echoed)"),
        Line::from("  @N     Stream severed after N frames (DPI cutoff)"),
        Line::from("  Score  0-100 health (pass rate, P95 RTT & Mbps)"),
    ]);

    if spacious {
        lines.push(Line::from(""));
    }

    lines.push(Line::from(Span::styled(
        "Press [Esc] or [?] to close",
        Style::default()
            .fg(ACCENT_CYAN)
            .add_modifier(Modifier::BOLD),
    )));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT_CYAN))
        .style(Style::default().bg(PANEL_BG).fg(TEXT_MAIN))
        .title(Span::styled(
            format!(" HopGuard v{} Help ", env!("CARGO_PKG_VERSION")),
            Style::default()
                .fg(ACCENT_CYAN)
                .add_modifier(Modifier::BOLD),
        ));

    let p = Paragraph::new(lines).block(block).wrap(Wrap { trim: true });
    f.render_widget(p, popup);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ForwardProto, ForwardRule, TransportKind};

    fn buffer_text(buf: &Buffer) -> String {
        let area = buf.area;
        let mut out = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn sample_snapshot(reverse: bool, pure_socks5: bool) -> StatusSnapshot {
        StatusSnapshot {
            role: "entry".to_string(),
            tunnel_mode: if reverse { "reverse" } else { "direct" }.to_string(),
            active_exit_host: Some("198.51.100.10".to_string()),
            backup_exits: vec!["198.51.100.20".to_string(), "198.51.100.30".to_string()],
            active_transport: Some(TransportKind::TcpTls),
            active_port: Some(8443),
            pool_size: 4,
            pool_healthy: 4,
            port_hop_active: Some(20412),
            socks5_enabled: true,
            socks5_listen_port: 1080,
            socks5_auth: true,
            http_proxy_enabled: true,
            http_proxy_listen_port: 8081,
            http_proxy_auth: true,
            last_probe: None,
            transport_results: vec![
                ProbeResult {
                    transport: TransportKind::TcpTls,
                    port: 8443,
                    ok: true,
                    frames_sent: 16,
                    frames_acked: 16,
                    cutoff_at: None,
                    p50_ms: 42.5,
                    p95_ms: 61.0,
                    throughput_mbps: 84.2,
                    score: 92,
                    error: None,
                },
                ProbeResult {
                    transport: TransportKind::Wss,
                    port: 443,
                    ok: false,
                    frames_sent: 16,
                    frames_acked: 8,
                    cutoff_at: Some(8),
                    p50_ms: 120.0,
                    p95_ms: 210.0,
                    throughput_mbps: 1.5,
                    score: 10,
                    error: Some("reset by peer".to_string()),
                },
            ],
            rtt_history: (1..=40).collect(),
            tx_rate_history: (10..=49).collect(),
            rx_rate_history: (20..=59).collect(),
            forwards: if pure_socks5 {
                vec![]
            } else {
                vec![ForwardRule {
                    listen_port: 8080,
                    target_host: "127.0.0.1".to_string(),
                    target_port: 80,
                    proto: ForwardProto::Tcp,
                }]
            },
            pairing_token: Some("hg1://eyJob3N0IjoiMTk4LjUxLjEwMC4xMCJ9".to_string()),
            uptime_secs: 745,
            active_conns: 5,
            total_conns: 42,
            rejected_conns: 0,
            bytes_tx: 10_485_760,
            bytes_rx: 52_428_800,
            failovers_total: 1,
            probes_ok: 12,
            probes_fail: 1,
            recent_events: vec![
                "[1700000001] Daemon started healthy".to_string(),
                "[1700000002] Manual failover: switched to tcp-tls:8443".to_string(),
                "[1700000003] IRGFW cutoff detected @8 on wss:443".to_string(),
            ],
        }
    }

    #[test]
    fn renders_all_tabs_and_modals_at_80x24_and_120x36() {
        for &(w, h) in &[(80u16, 24u16), (120u16, 36u16)] {
            let mut app = AppState::from_snapshot("127.0.0.1:9090", sample_snapshot(false, false));

            // Tab 1: Overview
            app.active_tab = ActiveTab::Overview;
            let buf = render_snapshot_buffer(&mut app, w, h).expect("overview render");
            let text = buffer_text(&buf);
            assert!(
                text.contains(env!("CARGO_PKG_VERSION")),
                "missing version at {w}x{h}"
            );
            assert!(text.contains("ONLINE"), "missing ONLINE at {w}x{h}");
            assert!(
                text.contains("tcp-tls:8443"),
                "missing active transport at {w}x{h}"
            );
            assert!(text.contains(":20412"), "missing hop port at {w}x{h}");
            assert!(text.contains(":1080"), "missing SOCKS5 port at {w}x{h}");
            assert!(text.contains("Quit"), "Quit clipped at {w}x{h}");
            assert!(
                text.contains("SOCKS5"),
                "missing SOCKS5 in forwards panel at {w}x{h}"
            );

            // Tab 2: Forwards & Diagnostics
            app.active_tab = ActiveTab::ForwardsAndDiag;
            let buf = render_snapshot_buffer(&mut app, w, h).expect("forwards tab render");
            let text = buffer_text(&buf);
            assert!(
                text.contains("198.51.100.10"),
                "missing active exit at {w}x{h}"
            );
            assert!(
                text.contains("198.51.100.20"),
                "missing backup exit at {w}x{h}"
            );
            assert!(
                text.contains("SOCKS5"),
                "missing SOCKS5 row in tab 2 at {w}x{h}"
            );
            assert!(
                text.contains("Dynamic Exit (Auth: ON)"),
                "missing SOCKS5 auth label at {w}x{h}"
            );

            // Tab 3: Events & Logs
            app.active_tab = ActiveTab::Logs;
            let buf = render_snapshot_buffer(&mut app, w, h).expect("logs tab render");
            let text = buffer_text(&buf);
            assert!(
                text.contains("Manual failover"),
                "missing event log line at {w}x{h}"
            );

            // Token Modal
            app.modal = Some(ModalKind::Token);
            let buf = render_snapshot_buffer(&mut app, w, h).expect("token modal render");
            let text = buffer_text(&buf);
            assert!(text.contains("hg1://"), "missing token in modal at {w}x{h}");
            assert!(
                text.contains("[Esc] or [t]"),
                "token close hint clipped at {w}x{h}"
            );

            // Help Modal
            app.modal = Some(ModalKind::Help);
            let buf = render_snapshot_buffer(&mut app, w, h).expect("help modal render");
            let text = buffer_text(&buf);
            assert!(
                text.contains("SOCKS5"),
                "missing SOCKS5 in help modal at {w}x{h}"
            );
            assert!(
                text.contains("Multi-Exit"),
                "missing Multi-Exit in help modal at {w}x{h}"
            );
            assert!(
                text.contains("Reverse"),
                "missing Reverse in help modal at {w}x{h}"
            );
            assert!(
                text.contains("[Esc] or [?]"),
                "help close hint clipped at {w}x{h}"
            );
        }
    }

    #[test]
    fn renders_reverse_mode_pure_socks5_and_offline_defaults() {
        // Pure SOCKS5 + Reverse mode
        let mut app = AppState::from_snapshot("127.0.0.1:9090", sample_snapshot(true, true));
        let buf = render_snapshot_buffer(&mut app, 120, 36).expect("reverse render");
        let text = buffer_text(&buf);
        assert!(text.contains("REVERSE"));
        assert!(text.contains("←"));
        assert!(text.contains("SOCKS5"));
        assert!(!text.contains("(no forward rules configured)"));

        // Offline default should render ---/--- and never ---/DIRECT
        let mut offline_app = AppState::new("127.0.0.1:9090".to_string());
        let buf = render_snapshot_buffer(&mut offline_app, 100, 30).expect("offline render");
        let text = buffer_text(&buf);
        assert!(text.contains("---/---"));
        assert!(!text.contains("---/DIRECT"));
        assert!(text.contains("OFFLINE"));
    }

    #[test]
    fn event_color_prioritizes_failover_as_amber_and_cutoff_as_rose() {
        assert_eq!(
            event_color("[123] Manual failover: switched to tcp-tls:8443"),
            ACCENT_AMBER
        );
        assert_eq!(
            event_color("[124] Rotating tunnel pool sessions"),
            ACCENT_AMBER
        );
        assert_eq!(
            event_color("[125] Port hop updated to :20412"),
            ACCENT_AMBER
        );
        assert_eq!(
            event_color("[126] IRGFW cutoff detected @8 on wss:443"),
            ACCENT_ROSE
        );
        assert_eq!(
            event_color("[127] Probe failed: connection refused"),
            ACCENT_ROSE
        );
        assert_eq!(
            event_color("[128] Transport tcp-tls:8443 healthy"),
            ACCENT_EMERALD
        );
    }

    #[test]
    fn tail_slice_returns_newest_samples() {
        let data: Vec<u64> = (1..=40).collect();
        assert_eq!(tail_slice(&data, 5), &[36, 37, 38, 39, 40]);
        assert_eq!(tail_slice(&data, 100), &data[..]);
        assert_eq!(tail_slice(&data, 0), &[] as &[u64]);
    }
}
