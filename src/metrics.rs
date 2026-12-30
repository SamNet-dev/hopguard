use crate::config::{strip_ipv6_brackets, ForwardRule, TransportKind};
use crate::probe::ProbeResult;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch, RwLock, Semaphore};

const MAX_HISTORY_SAMPLES: usize = 40;
const MAX_TRANSPORT_RESULTS: usize = 32;
const MAX_HTTP_REQ_BYTES: usize = 16 * 1024;
const WEBUI_HTML: &str = include_str!("webui.html");

#[derive(Debug)]
pub enum ControlCommand {
    ProbeNow(oneshot::Sender<Vec<ProbeResult>>),
    SwitchTransport(
        Option<TransportKind>,
        oneshot::Sender<std::result::Result<String, String>>,
    ),
    RotatePool(oneshot::Sender<std::result::Result<String, String>>),
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeStatus {
    pub role: String,
    pub tunnel_mode: String,
    pub active_exit_host: Option<String>,
    pub backup_exits: Vec<String>,
    pub active_transport: Option<TransportKind>,
    pub active_port: Option<u16>,
    pub pool_size: usize,
    pub pool_healthy: usize,
    pub port_hop_active: Option<u16>,
    pub socks5_enabled: bool,
    pub socks5_listen_port: u16,
    pub socks5_auth: bool,
    pub http_proxy_enabled: bool,
    pub http_proxy_listen_port: u16,
    pub http_proxy_auth: bool,
    pub last_probe: Option<ProbeResult>,
    pub transport_results: Vec<ProbeResult>,
    pub rtt_history: VecDeque<u64>,
    pub tx_rate_history: VecDeque<u64>,
    pub rx_rate_history: VecDeque<u64>,
    pub forwards: Vec<ForwardRule>,
    pub pairing_token: Option<String>,
    pub started_at_unix: u64,
    pub recent_events: VecDeque<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub role: String,
    #[serde(default)]
    pub tunnel_mode: String,
    #[serde(default)]
    pub active_exit_host: Option<String>,
    #[serde(default)]
    pub backup_exits: Vec<String>,
    pub active_transport: Option<TransportKind>,
    pub active_port: Option<u16>,
    #[serde(default)]
    pub pool_size: usize,
    #[serde(default)]
    pub pool_healthy: usize,
    #[serde(default)]
    pub port_hop_active: Option<u16>,
    #[serde(default)]
    pub socks5_enabled: bool,
    #[serde(default)]
    pub socks5_listen_port: u16,
    #[serde(default)]
    pub socks5_auth: bool,
    #[serde(default)]
    pub http_proxy_enabled: bool,
    #[serde(default)]
    pub http_proxy_listen_port: u16,
    #[serde(default)]
    pub http_proxy_auth: bool,
    pub last_probe: Option<ProbeResult>,
    pub transport_results: Vec<ProbeResult>,
    pub rtt_history: Vec<u64>,
    pub tx_rate_history: Vec<u64>,
    pub rx_rate_history: Vec<u64>,
    pub forwards: Vec<ForwardRule>,
    pub pairing_token: Option<String>,
    pub uptime_secs: u64,
    pub active_conns: u64,
    pub total_conns: u64,
    /// TCP connections refused by `[limits]` on Entry.
    #[serde(default)]
    pub rejected_conns: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub failovers_total: u64,
    pub probes_ok: u64,
    pub probes_fail: u64,
    pub recent_events: Vec<String>,
}

pub struct SharedMetrics {
    pub active_conns: AtomicU64,
    pub total_conns: AtomicU64,
    pub rejected_conns: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub failovers_total: AtomicU64,
    pub probes_ok: AtomicU64,
    pub probes_fail: AtomicU64,
    status: RwLock<RuntimeStatus>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn push_bounded(q: &mut VecDeque<u64>, val: u64) {
    if q.len() >= MAX_HISTORY_SAMPLES {
        q.pop_front();
    }
    q.push_back(val);
}

impl SharedMetrics {
    pub fn new(role: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            rejected_conns: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            failovers_total: AtomicU64::new(0),
            probes_ok: AtomicU64::new(0),
            probes_fail: AtomicU64::new(0),
            status: RwLock::new(RuntimeStatus {
                role: role.into(),
                tunnel_mode: "direct".to_string(),
                active_exit_host: None,
                backup_exits: Vec::new(),
                active_transport: None,
                active_port: None,
                pool_size: 0,
                pool_healthy: 0,
                port_hop_active: None,
                socks5_enabled: false,
                socks5_listen_port: 0,
                socks5_auth: false,
                http_proxy_enabled: false,
                http_proxy_listen_port: 0,
                http_proxy_auth: false,
                last_probe: None,
                transport_results: Vec::new(),
                rtt_history: VecDeque::with_capacity(MAX_HISTORY_SAMPLES),
                tx_rate_history: VecDeque::with_capacity(MAX_HISTORY_SAMPLES),
                rx_rate_history: VecDeque::with_capacity(MAX_HISTORY_SAMPLES),
                forwards: Vec::new(),
                pairing_token: None,
                started_at_unix: now_unix(),
                recent_events: VecDeque::with_capacity(32),
            }),
        })
    }

    pub async fn set_tunnel_mode(&self, mode: impl Into<String>) {
        let mut st = self.status.write().await;
        st.tunnel_mode = mode.into();
    }

    pub async fn set_active_exit_host(&self, host: Option<String>) {
        let mut st = self.status.write().await;
        st.active_exit_host = host;
    }

    pub async fn set_backup_exits(&self, backups: Vec<String>) {
        let mut st = self.status.write().await;
        st.backup_exits = backups;
    }

    pub async fn set_socks5_info(&self, enabled: bool, listen_port: u16, auth: bool) {
        let mut st = self.status.write().await;
        st.socks5_enabled = enabled;
        st.socks5_listen_port = listen_port;
        st.socks5_auth = auth;
    }

    pub async fn set_http_proxy_info(&self, enabled: bool, listen_port: u16, auth: bool) {
        let mut st = self.status.write().await;
        st.http_proxy_enabled = enabled;
        st.http_proxy_listen_port = listen_port;
        st.http_proxy_auth = auth;
    }

    pub async fn set_active_transport(&self, kind: Option<TransportKind>, port: Option<u16>) {
        let mut st = self.status.write().await;
        st.active_transport = kind;
        st.active_port = port;
    }

    pub async fn set_pool_status(&self, healthy: usize, total: usize) {
        let mut st = self.status.write().await;
        st.pool_healthy = healthy;
        st.pool_size = total;
    }

    pub async fn set_port_hop_active(&self, port: Option<u16>) {
        let mut st = self.status.write().await;
        st.port_hop_active = port;
    }

    pub async fn set_last_probe(&self, probe: ProbeResult) {
        if probe.ok {
            self.probes_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.probes_fail.fetch_add(1, Ordering::Relaxed);
        }
        let mut st = self.status.write().await;
        if let Some(existing) = st
            .transport_results
            .iter_mut()
            .find(|r| r.transport == probe.transport && r.port == probe.port)
        {
            *existing = probe.clone();
        } else {
            if st.transport_results.len() >= MAX_TRANSPORT_RESULTS {
                let excess = st.transport_results.len() + 1 - MAX_TRANSPORT_RESULTS;
                st.transport_results.drain(..excess);
            }
            st.transport_results.push(probe.clone());
        }
        st.last_probe = Some(probe);
    }

    pub async fn set_transport_results(&self, mut results: Vec<ProbeResult>) {
        if results.len() > MAX_TRANSPORT_RESULTS {
            results.truncate(MAX_TRANSPORT_RESULTS);
        }
        let mut st = self.status.write().await;
        st.transport_results = results;
    }

    /// Updates a port-hop probe entry by removing the previous hop port so `transport_results`
    /// and `/metrics` labels stay bounded across port-hop rotations.
    pub async fn replace_hop_probe_result(&self, old_port: u16, probe: ProbeResult) {
        if probe.ok {
            self.probes_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.probes_fail.fetch_add(1, Ordering::Relaxed);
        }
        let mut st = self.status.write().await;
        st.transport_results
            .retain(|r| !(r.transport == probe.transport && r.port == old_port));
        if let Some(existing) = st
            .transport_results
            .iter_mut()
            .find(|r| r.transport == probe.transport && r.port == probe.port)
        {
            *existing = probe.clone();
        } else {
            if st.transport_results.len() >= MAX_TRANSPORT_RESULTS {
                let excess = st.transport_results.len() + 1 - MAX_TRANSPORT_RESULTS;
                st.transport_results.drain(..excess);
            }
            st.transport_results.push(probe.clone());
        }
        st.last_probe = Some(probe);
    }

    pub async fn record_sample(&self, rtt_ms: u64, tx_kbps: u64, rx_kbps: u64) {
        let mut st = self.status.write().await;
        push_bounded(&mut st.rtt_history, rtt_ms);
        push_bounded(&mut st.tx_rate_history, tx_kbps);
        push_bounded(&mut st.rx_rate_history, rx_kbps);
    }

    /// Records a throughput & RTT sample reading `last_probe.p50_ms` under a single write lock
    /// without cloning the entire `StatusSnapshot`.
    pub async fn record_sample_from_last_probe(&self, tx_kbps: u64, rx_kbps: u64) {
        let mut st = self.status.write().await;
        let rtt_ms = st
            .last_probe
            .as_ref()
            .map(|p| p.p50_ms.max(0.0).round() as u64)
            .unwrap_or(0);
        push_bounded(&mut st.rtt_history, rtt_ms);
        push_bounded(&mut st.tx_rate_history, tx_kbps);
        push_bounded(&mut st.rx_rate_history, rx_kbps);
    }

    pub async fn set_forwards(&self, forwards: Vec<ForwardRule>) {
        let mut st = self.status.write().await;
        st.forwards = forwards;
    }

    pub async fn set_pairing_token(&self, token: Option<String>) {
        let mut st = self.status.write().await;
        st.pairing_token = token;
    }

    pub async fn push_event(&self, event: impl Into<String>) {
        let mut st = self.status.write().await;
        if st.recent_events.len() >= 32 {
            st.recent_events.pop_front();
        }
        st.recent_events
            .push_back(format!("[{}] {}", now_unix(), event.into()));
    }

    pub async fn snapshot(&self) -> StatusSnapshot {
        let st = self.status.read().await;
        StatusSnapshot {
            role: st.role.clone(),
            tunnel_mode: st.tunnel_mode.clone(),
            active_exit_host: st.active_exit_host.clone(),
            backup_exits: st.backup_exits.clone(),
            active_transport: st.active_transport,
            active_port: st.active_port,
            pool_size: st.pool_size,
            pool_healthy: st.pool_healthy,
            port_hop_active: st.port_hop_active,
            socks5_enabled: st.socks5_enabled,
            socks5_listen_port: st.socks5_listen_port,
            socks5_auth: st.socks5_auth,
            http_proxy_enabled: st.http_proxy_enabled,
            http_proxy_listen_port: st.http_proxy_listen_port,
            http_proxy_auth: st.http_proxy_auth,
            last_probe: st.last_probe.clone(),
            transport_results: st.transport_results.clone(),
            rtt_history: st.rtt_history.iter().copied().collect(),
            tx_rate_history: st.tx_rate_history.iter().copied().collect(),
            rx_rate_history: st.rx_rate_history.iter().copied().collect(),
            forwards: st.forwards.clone(),
            pairing_token: st.pairing_token.clone(),
            uptime_secs: now_unix().saturating_sub(st.started_at_unix),
            active_conns: self.active_conns.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
            rejected_conns: self.rejected_conns.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            failovers_total: self.failovers_total.load(Ordering::Relaxed),
            probes_ok: self.probes_ok.load(Ordering::Relaxed),
            probes_fail: self.probes_fail.load(Ordering::Relaxed),
            recent_events: st.recent_events.iter().cloned().collect(),
        }
    }

    pub async fn render_prometheus(&self) -> String {
        let snap = self.snapshot().await;
        let mut out = format!(
            "# HELP hopguard_active_conns Current active forwarded connections\n\
             # TYPE hopguard_active_conns gauge\n\
             hopguard_active_conns {}\n\
             # HELP hopguard_total_conns Total forwarded connections handled\n\
             # TYPE hopguard_total_conns counter\n\
             hopguard_total_conns {}\n\
             # HELP hopguard_rejected_conns TCP connections refused by [limits]\n\
             # TYPE hopguard_rejected_conns counter\n\
             hopguard_rejected_conns {}\n\
             # HELP hopguard_bytes_tx Total bytes transmitted through tunnel\n\
             # TYPE hopguard_bytes_tx counter\n\
             hopguard_bytes_tx {}\n\
             # HELP hopguard_bytes_rx Total bytes received through tunnel\n\
             # TYPE hopguard_bytes_rx counter\n\
             hopguard_bytes_rx {}\n\
             # HELP hopguard_failovers_total Total automatic transport failovers\n\
             # TYPE hopguard_failovers_total counter\n\
             hopguard_failovers_total {}\n\
             # HELP hopguard_probes_ok Successful sustained-flow probes\n\
             # TYPE hopguard_probes_ok counter\n\
             hopguard_probes_ok {}\n\
             # HELP hopguard_probes_fail Failed sustained-flow probes\n\
             # TYPE hopguard_probes_fail counter\n\
             hopguard_probes_fail {}\n\
             # HELP hopguard_pool_healthy Healthy parallel sessions in active tunnel pool\n\
             # TYPE hopguard_pool_healthy gauge\n\
             hopguard_pool_healthy {}\n\
             # HELP hopguard_transport_score Latest probe score per transport\n\
             # TYPE hopguard_transport_score gauge\n",
            snap.active_conns,
            snap.total_conns,
            snap.rejected_conns,
            snap.bytes_tx,
            snap.bytes_rx,
            snap.failovers_total,
            snap.probes_ok,
            snap.probes_fail,
            snap.pool_healthy
        );
        for tr in &snap.transport_results {
            out.push_str(&format!(
                "hopguard_transport_score{{transport=\"{}\",port=\"{}\"}} {}\n",
                tr.transport, tr.port, tr.score
            ));
        }
        out
    }
}

#[derive(Deserialize)]
struct SwitchRequestBody {
    transport: Option<TransportKind>,
}

struct HttpRequest {
    method: String,
    path: String,
    host: Option<String>,
    origin: Option<String>,
    sec_fetch_site: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

/// A web page can point its own domain at 127.0.0.1 (DNS rebinding) and then read this server as
/// "same origin". Its requests still carry that domain in `Host`, so only local names are trusted.
fn is_local_host_header(host: Option<&str>) -> bool {
    let Some(host) = host.map(str::trim) else {
        return true; // Browsers always send Host; minimal HTTP/1.0 tools may not.
    };
    if let Ok(sock) = host.parse::<SocketAddr>() {
        return sock.ip().is_loopback();
    }
    if let Ok(ip) = strip_ipv6_brackets(host).parse::<IpAddr>() {
        return ip.is_loopback();
    }
    let name = host.split(':').next().unwrap_or("");
    name.eq_ignore_ascii_case("localhost")
}

fn is_valid_api_post(req: &HttpRequest) -> std::result::Result<(), (&'static str, &'static str)> {
    if let Some(ref sfs) = req.sec_fetch_site {
        if sfs.eq_ignore_ascii_case("cross-site") {
            return Err((
                "HTTP/1.1 403 Forbidden",
                "{\"ok\":false,\"error\":\"cross-site request blocked\"}",
            ));
        }
    }
    if let Some(ref origin) = req.origin {
        let orig_host = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .and_then(|rest| rest.split('/').next())
            .unwrap_or("");
        match req.host.as_deref() {
            Some(h) if !orig_host.is_empty() && orig_host.eq_ignore_ascii_case(h) => {}
            _ => {
                return Err((
                    "HTTP/1.1 403 Forbidden",
                    "{\"ok\":false,\"error\":\"origin mismatch\"}",
                ));
            }
        }
    }
    let has_json_ct = req
        .content_type
        .as_deref()
        .map(|ct| ct.to_ascii_lowercase().starts_with("application/json"))
        .unwrap_or(false);
    if !has_json_ct {
        return Err((
            "HTTP/1.1 415 Unsupported Media Type",
            "{\"ok\":false,\"error\":\"Content-Type: application/json required\"}",
        ));
    }
    Ok(())
}

enum ReadHttpError {
    ClosedOrMalformed,
    PayloadTooLarge,
}

async fn read_http_request(
    socket: &mut tokio::net::TcpStream,
) -> std::result::Result<HttpRequest, ReadHttpError> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let mut scan_from = 0usize;
    let header_end = loop {
        let n = socket
            .read(&mut chunk)
            .await
            .map_err(|_| ReadHttpError::ClosedOrMalformed)?;
        if n == 0 {
            return Err(ReadHttpError::ClosedOrMalformed);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(rel) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            break scan_from + rel;
        }
        if buf.len() >= MAX_HTTP_REQ_BYTES {
            return Err(ReadHttpError::PayloadTooLarge);
        }
        scan_from = buf.len().saturating_sub(3);
    };

    let header_bytes = &buf[..header_end];
    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.lines();
    let first = lines.next().ok_or(ReadHttpError::ClosedOrMalformed)?;
    let mut parts = first.split_whitespace();
    let method = parts
        .next()
        .ok_or(ReadHttpError::ClosedOrMalformed)?
        .to_string();
    let path = parts
        .next()
        .ok_or(ReadHttpError::ClosedOrMalformed)?
        .to_string();

    let mut content_len = 0usize;
    let mut host = None;
    let mut origin = None;
    let mut sec_fetch_site = None;
    let mut content_type = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.trim().eq_ignore_ascii_case("content-length") {
                let parsed_len = val
                    .parse::<usize>()
                    .map_err(|_| ReadHttpError::ClosedOrMalformed)?;
                if parsed_len > MAX_HTTP_REQ_BYTES {
                    return Err(ReadHttpError::PayloadTooLarge);
                }
                content_len = parsed_len;
            } else if k.trim().eq_ignore_ascii_case("host") {
                host = Some(val.to_string());
            } else if k.trim().eq_ignore_ascii_case("origin") {
                origin = Some(val.to_string());
            } else if k.trim().eq_ignore_ascii_case("sec-fetch-site") {
                sec_fetch_site = Some(val.to_string());
            } else if k.trim().eq_ignore_ascii_case("content-type") {
                content_type = Some(val.to_string());
            }
        }
    }

    let body_start = header_end + 4;
    let target_len = body_start + content_len;
    while buf.len() < target_len {
        let n = socket
            .read(&mut chunk)
            .await
            .map_err(|_| ReadHttpError::ClosedOrMalformed)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HTTP_REQ_BYTES * 2 {
            return Err(ReadHttpError::PayloadTooLarge);
        }
    }

    let body = buf
        .get(body_start..target_len.min(buf.len()))
        .unwrap_or(&[])
        .to_vec();

    Ok(HttpRequest {
        method,
        path,
        host,
        origin,
        sec_fetch_site,
        content_type,
        body,
    })
}

async fn write_http_response(
    socket: &mut tokio::net::TcpStream,
    status_line: &str,
    content_type: &str,
    resp_body: &str,
) {
    let resp = format!(
        "{status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = socket.write_all(resp.as_bytes()).await;
        let _ = socket.flush().await;
    })
    .await;
}

pub async fn spawn_metrics_server(
    addr: &str,
    metrics: Arc<SharedMetrics>,
    control_tx: Option<mpsc::Sender<ControlCommand>>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<SocketAddr> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let conn_limit = Arc::new(Semaphore::new(64));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    let (mut socket, _) = match res {
                        Ok(pair) => pair,
                        Err(e) => {
                            tracing::warn!(error = %e, "metrics listener accept error; retrying");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                        continue;
                    };
                    let metrics = Arc::clone(&metrics);
                    let control_tx = control_tx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let req = match tokio::time::timeout(
                            Duration::from_secs(5),
                            read_http_request(&mut socket),
                        )
                        .await
                        {
                            Ok(Ok(req)) => req,
                            Ok(Err(ReadHttpError::PayloadTooLarge)) => {
                                write_http_response(
                                    &mut socket,
                                    "HTTP/1.1 413 Payload Too Large",
                                    "application/json",
                                    "{\"ok\":false,\"error\":\"request payload too large\"}",
                                )
                                .await;
                                return;
                            }
                            Ok(Err(ReadHttpError::ClosedOrMalformed)) | Err(_) => {
                                return;
                            }
                        };

                        let trusted_host = !bound.ip().is_loopback()
                            || is_local_host_header(req.host.as_deref());
                        let path = req.path.split('?').next().unwrap_or(&req.path);

                        let (status_line, content_type, resp_body) = match (req.method.as_str(), path) {
                            ("POST", _) if !trusted_host => (
                                "HTTP/1.1 403 Forbidden",
                                "application/json",
                                "{\"ok\":false,\"error\":\"open this dashboard as localhost or 127.0.0.1\"}".to_string(),
                            ),
                            ("GET", "/") => (
                                "HTTP/1.1 200 OK",
                                "text/html; charset=utf-8",
                                WEBUI_HTML.replace("__VERSION__", env!("CARGO_PKG_VERSION")),
                            ),
                            ("GET", "/health") => (
                                "HTTP/1.1 200 OK",
                                "application/json",
                                "{\"status\":\"ok\"}".to_string(),
                            ),
                            ("GET", "/status") => {
                                let mut snap = metrics.snapshot().await;
                                if !bound.ip().is_loopback() || !trusted_host {
                                    snap.pairing_token = None;
                                }
                                let json = serde_json::to_string_pretty(&snap)
                                    .unwrap_or_else(|_| "{}".to_string());
                                ("HTTP/1.1 200 OK", "application/json", json)
                            }
                            ("GET", "/metrics") => (
                                "HTTP/1.1 200 OK",
                                "text/plain; version=0.0.4",
                                metrics.render_prometheus().await,
                            ),
                            ("POST", "/api/probe") => {
                                if let Err((st, err_json)) = is_valid_api_post(&req) {
                                    (st, "application/json", err_json.to_string())
                                } else {
                                    match control_tx {
                                        Some(tx) => {
                                            let (reply_tx, reply_rx) = oneshot::channel();
                                            match tokio::time::timeout(
                                                Duration::from_secs(2),
                                                tx.send(ControlCommand::ProbeNow(reply_tx)),
                                            )
                                            .await
                                            {
                                                Ok(Ok(())) => {
                                                    match tokio::time::timeout(Duration::from_secs(20), reply_rx).await {
                                                        Ok(Ok(results)) => (
                                                            "HTTP/1.1 200 OK",
                                                            "application/json",
                                                            serde_json::to_string(&results).unwrap_or_else(|_| "[]".to_string()),
                                                        ),
                                                        Ok(Err(_)) | Err(_) => (
                                                            "HTTP/1.1 504 Gateway Timeout",
                                                            "application/json",
                                                            "{\"ok\":false,\"error\":\"probe timed out or handler dropped\"}".to_string(),
                                                        ),
                                                    }
                                                }
                                                Ok(Err(_)) => (
                                                    "HTTP/1.1 503 Service Unavailable",
                                                    "application/json",
                                                    "{\"ok\":false,\"error\":\"control channel closed\"}".to_string(),
                                                ),
                                                Err(_) => (
                                                    "HTTP/1.1 503 Service Unavailable",
                                                    "application/json",
                                                    "{\"ok\":false,\"error\":\"control channel busy\"}".to_string(),
                                                ),
                                            }
                                        }
                                        None => (
                                            "HTTP/1.1 400 Bad Request",
                                            "application/json",
                                            "{\"ok\":false,\"error\":\"probe control is only available on entry node\"}".to_string(),
                                        ),
                                    }
                                }
                            }
                            ("POST", "/api/switch") => {
                                if let Err((st, err_json)) = is_valid_api_post(&req) {
                                    (st, "application/json", err_json.to_string())
                                } else {
                                    let parsed_target = if req.body.is_empty() {
                                        Ok(None)
                                    } else {
                                        serde_json::from_slice::<SwitchRequestBody>(&req.body)
                                            .map(|b| b.transport)
                                            .map_err(|e| format!("invalid switch JSON payload: {e}"))
                                    };
                                    match (parsed_target, control_tx) {
                                        (Err(err), _) => (
                                            "HTTP/1.1 400 Bad Request",
                                            "application/json",
                                            serde_json::json!({ "ok": false, "error": err }).to_string(),
                                        ),
                                        (Ok(target), Some(tx)) => {
                                            let (reply_tx, reply_rx) = oneshot::channel();
                                            match tokio::time::timeout(
                                                Duration::from_secs(2),
                                                tx.send(ControlCommand::SwitchTransport(target, reply_tx)),
                                            )
                                            .await
                                            {
                                                Ok(Ok(())) => {
                                                    match tokio::time::timeout(Duration::from_secs(20), reply_rx).await {
                                                        Ok(Ok(Ok(msg))) => (
                                                            "HTTP/1.1 200 OK",
                                                            "application/json",
                                                            serde_json::json!({ "ok": true, "message": msg }).to_string(),
                                                        ),
                                                        Ok(Ok(Err(err))) => (
                                                            "HTTP/1.1 503 Service Unavailable",
                                                            "application/json",
                                                            serde_json::json!({ "ok": false, "error": err }).to_string(),
                                                        ),
                                                        Ok(Err(_)) | Err(_) => (
                                                            "HTTP/1.1 504 Gateway Timeout",
                                                            "application/json",
                                                            "{\"ok\":false,\"error\":\"switch timed out or handler dropped\"}".to_string(),
                                                        ),
                                                    }
                                                }
                                                Ok(Err(_)) => (
                                                    "HTTP/1.1 503 Service Unavailable",
                                                    "application/json",
                                                    "{\"ok\":false,\"error\":\"control channel closed\"}".to_string(),
                                                ),
                                                Err(_) => (
                                                    "HTTP/1.1 503 Service Unavailable",
                                                    "application/json",
                                                    "{\"ok\":false,\"error\":\"control channel busy\"}".to_string(),
                                                ),
                                            }
                                        }
                                        (Ok(_), None) => (
                                            "HTTP/1.1 400 Bad Request",
                                            "application/json",
                                            "{\"ok\":false,\"error\":\"switch control is only available on entry node\"}".to_string(),
                                        ),
                                    }
                                }
                            }
                            ("POST", "/api/rotate") => {
                                if let Err((st, err_json)) = is_valid_api_post(&req) {
                                    (st, "application/json", err_json.to_string())
                                } else {
                                    match control_tx {
                                        Some(tx) => {
                                            let (reply_tx, reply_rx) = oneshot::channel();
                                            match tokio::time::timeout(
                                                Duration::from_secs(2),
                                                tx.send(ControlCommand::RotatePool(reply_tx)),
                                            )
                                            .await
                                            {
                                                Ok(Ok(())) => {
                                                    match tokio::time::timeout(Duration::from_secs(20), reply_rx).await {
                                                        Ok(Ok(Ok(msg))) => (
                                                            "HTTP/1.1 200 OK",
                                                            "application/json",
                                                            serde_json::json!({ "ok": true, "message": msg }).to_string(),
                                                        ),
                                                        Ok(Ok(Err(err))) => (
                                                            "HTTP/1.1 503 Service Unavailable",
                                                            "application/json",
                                                            serde_json::json!({ "ok": false, "error": err }).to_string(),
                                                        ),
                                                        Ok(Err(_)) | Err(_) => (
                                                            "HTTP/1.1 504 Gateway Timeout",
                                                            "application/json",
                                                            "{\"ok\":false,\"error\":\"rotate timed out or handler dropped\"}".to_string(),
                                                        ),
                                                    }
                                                }
                                                Ok(Err(_)) => (
                                                    "HTTP/1.1 503 Service Unavailable",
                                                    "application/json",
                                                    "{\"ok\":false,\"error\":\"control channel closed\"}".to_string(),
                                                ),
                                                Err(_) => (
                                                    "HTTP/1.1 503 Service Unavailable",
                                                    "application/json",
                                                    "{\"ok\":false,\"error\":\"control channel busy\"}".to_string(),
                                                ),
                                            }
                                        }
                                        None => (
                                            "HTTP/1.1 400 Bad Request",
                                            "application/json",
                                            "{\"ok\":false,\"error\":\"rotate control is only available on entry node\"}".to_string(),
                                        ),
                                    }
                                }
                            }
                            _ => (
                                "HTTP/1.1 404 Not Found",
                                "text/plain",
                                "Not Found".to_string(),
                            ),
                        };

                        write_http_response(&mut socket, status_line, content_type, &resp_body).await;
                    });
                }
            }
        }
    });

    Ok(bound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    fn dummy_probe(port: u16, p50_ms: f64) -> ProbeResult {
        ProbeResult {
            transport: TransportKind::TcpTls,
            port,
            ok: true,
            frames_sent: 8,
            frames_acked: 8,
            cutoff_at: None,
            p50_ms,
            p95_ms: p50_ms + 2.0,
            throughput_mbps: 100.0,
            score: 100,
            error: None,
        }
    }

    #[tokio::test]
    async fn metrics_proxy_backup_fields_and_bounds() {
        let m = SharedMetrics::new("entry");
        m.set_backup_exits(vec!["203.0.113.20".to_string()]).await;
        m.set_socks5_info(true, 1080, true).await;

        for p in 0..45u16 {
            m.set_last_probe(dummy_probe(20000 + p, 12.6)).await;
        }
        m.record_sample_from_last_probe(512, 1024).await;

        let snap = m.snapshot().await;
        assert_eq!(snap.backup_exits, vec!["203.0.113.20".to_string()]);
        assert!(snap.socks5_enabled);
        assert_eq!(snap.socks5_listen_port, 1080);
        assert!(snap.socks5_auth);
        assert_eq!(snap.transport_results.len(), MAX_TRANSPORT_RESULTS);
        assert_eq!(snap.rtt_history, vec![13]);
        assert_eq!(snap.tx_rate_history, vec![512]);
        assert_eq!(snap.rx_rate_history, vec![1024]);
    }

    #[tokio::test]
    async fn metrics_http_strips_query_and_returns_413_on_oversize() {
        let m = SharedMetrics::new("entry");
        m.set_pairing_token(Some("hg1://secret".to_string())).await;
        let (tx, rx) = watch::channel(false);
        let bound = spawn_metrics_server("127.0.0.1:0", Arc::clone(&m), None, rx)
            .await
            .unwrap();

        // Query string stripped cleanly -> 200 OK
        let mut s = TcpStream::connect(bound).await.unwrap();
        s.write_all(
            format!("GET /status?t=12345 HTTP/1.1\r\nHost: {bound}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.contains("hg1://secret"));

        let mut page = TcpStream::connect(bound).await.unwrap();
        page.write_all(
            format!("GET / HTTP/1.1\r\nHost: {bound}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut html = String::new();
        page.read_to_string(&mut html).await.unwrap();
        assert!(html.contains(concat!("HopGuard v", env!("CARGO_PKG_VERSION"))));
        assert!(!html.contains("__VERSION__"));

        // Content-Length > MAX_HTTP_REQ_BYTES -> 413 Payload Too Large
        let mut s2 = TcpStream::connect(bound).await.unwrap();
        s2.write_all(
            format!(
                "POST /api/switch HTTP/1.1\r\nHost: {bound}\r\nContent-Type: application/json\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(
            resp2.starts_with("HTTP/1.1 413 Payload Too Large"),
            "got: {resp2}"
        );

        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn metrics_http_redacts_pairing_token_on_non_loopback() {
        let m = SharedMetrics::new("exit");
        m.set_pairing_token(Some("hg1://super-secret".to_string()))
            .await;
        let (tx, rx) = watch::channel(false);
        let bound = spawn_metrics_server("0.0.0.0:0", Arc::clone(&m), None, rx)
            .await
            .unwrap();

        let connect_addr = SocketAddr::from(([127, 0, 0, 1], bound.port()));
        let mut s = TcpStream::connect(connect_addr).await.unwrap();
        s.write_all(
            format!("GET /status HTTP/1.1\r\nHost: {connect_addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        let (_, body) = resp.split_once("\r\n\r\n").unwrap();
        let snap: StatusSnapshot = serde_json::from_str(body).unwrap();
        assert!(
            snap.pairing_token.is_none(),
            "expected pairing_token redacted on 0.0.0.0"
        );

        let _ = tx.send(true);
    }
}
