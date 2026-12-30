use crate::auth::ReplayCache;
use crate::config::{
    Config, ForwardProto, ForwardRule, ProbeConfig, TransportEndpoint, TransportKind, TunnelMode,
    MAX_TARGET_HOST_LEN,
};
use crate::http_proxy::{self, HttpProxyRequest};
use crate::limits::{DatagramThrottle, RateLimitedStream, TrafficLimiter};
use crate::metrics::{spawn_metrics_server, ControlCommand, SharedMetrics};
use crate::mux::{
    read_udp_frame, write_udp_frame, MuxClient, MuxStream, SessionFull, MAX_UDP_PAYLOAD,
    SOFT_MAX_STREAMS,
};
use crate::ops;
use crate::probe::{self, probe_endpoint, probe_existing_mux, ProbeResult};
use crate::socks5;
use crate::transport::{self, TransportAcceptor};
use anyhow::{anyhow, Context, Result};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{
    copy_bidirectional_with_sizes, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch, Mutex, RwLock, Semaphore};
use tokio::task::JoinHandle;

const MAX_UDP_PEERS: usize = 4096;
const COPY_BUF_SIZE: usize = 64 * 1024;
const PRE_AUTH_CONCURRENCY_LIMIT: usize = 256;
/// Sessions probed at once to confirm that a transport is failing before leaving it.
const FAILOVER_CONFIRM_PROBES: usize = 3;
/// Sessions a full pool may add on top of `pool.size` while the load lasts.
const MAX_EXTRA_SESSIONS: usize = 64;
/// Times one connection may look for a free stream in a full, growing pool.
const MAX_OPEN_ATTEMPTS: usize = 4;
const FAILOVER_ALL_FAILED_COOLDOWN: Duration = Duration::from_secs(2);
/// Must outlast Exit's worst case (6s DNS lookup + 10s connect) so clients get the real reason.
const SOCKS5_UPSTREAM_STATUS_TIMEOUT: Duration = Duration::from_secs(18);
const RULE_STOP_TIMEOUT: Duration = Duration::from_secs(5);

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

fn next_session_id() -> u64 {
    NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed)
}

struct ActiveConnGuard(Arc<SharedMetrics>);

impl ActiveConnGuard {
    fn new(metrics: Arc<SharedMetrics>) -> Self {
        metrics.active_conns.fetch_add(1, Ordering::Relaxed);
        metrics.total_conns.fetch_add(1, Ordering::Relaxed);
        Self(metrics)
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

struct UdpPeerGuard {
    peers: Arc<std::sync::Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
    peer: SocketAddr,
    tx: mpsc::Sender<Vec<u8>>,
}

impl Drop for UdpPeerGuard {
    fn drop(&mut self) {
        let mut guard = self
            .peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard
            .get(&self.peer)
            .map(|s| s.same_channel(&self.tx))
            .unwrap_or(false)
        {
            guard.remove(&self.peer);
        }
    }
}

/// Transparent stream wrapper that increments `SharedMetrics` live as bytes flow so
/// long-lived flows report accurate KB/s and RST/shutdown never loses byte accounting.
struct CountingStream<S> {
    inner: S,
    metrics: Arc<SharedMetrics>,
}

impl<S> CountingStream<S> {
    fn new(inner: S, metrics: Arc<SharedMetrics>) -> Self {
        Self { inner, metrics }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                self.metrics.bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.metrics
                    .bytes_tx
                    .fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct FailoverGate {
    last_all_failed: Option<Instant>,
    /// Pool generation that could not get another session, and when.
    last_grow_failed: Option<(u64, Instant)>,
}

#[derive(Clone)]
struct PooledSession {
    id: u64,
    mux: MuxClient,
    endpoint: TransportEndpoint,
    created_at: Instant,
}

#[derive(Clone)]
struct ActivePool {
    generation: u64,
    exit_host: String,
    kind: TransportKind,
    endpoint: TransportEndpoint,
    sessions: Vec<PooledSession>,
    rr_cursor: Arc<AtomicUsize>,
}

impl ActivePool {
    fn healthy_count(&self) -> usize {
        self.sessions.iter().filter(|s| !s.mux.is_closed()).count()
    }
}

#[derive(Clone, Copy)]
enum ForwardStreamKind {
    Tcp,
    Udp,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ForwardKey {
    listen_port: u16,
    proto: u8,
    target_host: String,
    target_port: u16,
}

impl ForwardKey {
    fn from_rule(rule: &ForwardRule) -> Self {
        let proto = match rule.proto {
            ForwardProto::Tcp => 0,
            ForwardProto::Udp => 1,
            ForwardProto::Both => 2,
        };
        Self {
            listen_port: rule.listen_port,
            proto,
            target_host: rule.target_host.clone(),
            target_port: rule.target_port,
        }
    }
}

struct ForwardRuleHandle {
    stop_tx: watch::Sender<bool>,
    resolved: ForwardRule,
    tcp_addr: Option<SocketAddr>,
    udp_addr: Option<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl ForwardRuleHandle {
    /// Stops the rule and waits until its sockets are closed, so the port can be bound again.
    async fn stop(self) {
        let _ = self.stop_tx.send(true);
        for task in self.tasks {
            if tokio::time::timeout(RULE_STOP_TIMEOUT, task).await.is_err() {
                tracing::warn!(
                    port = self.resolved.listen_port,
                    "forward listener did not stop in time"
                );
            }
        }
    }
}

#[derive(Clone)]
struct ForwardSpawnCtx {
    active_lock: Arc<RwLock<Option<ActivePool>>>,
    failover_mutex: Arc<Mutex<FailoverGate>>,
    generation_counter: Arc<AtomicU64>,
    live_cfg: Arc<std::sync::RwLock<Arc<Config>>>,
    psk: [u8; 32],
    metrics: Arc<SharedMetrics>,
    client_conn_sem: Arc<Semaphore>,
    limiter: Arc<TrafficLimiter>,
    shutdown_rx: watch::Receiver<bool>,
}

fn read_live_cfg(live_cfg: &std::sync::RwLock<Arc<Config>>) -> Arc<Config> {
    live_cfg.read().unwrap_or_else(|p| p.into_inner()).clone()
}

pub struct EntryHandle {
    pub bound_forwards: Vec<(u16, SocketAddr)>,
    pub bound_udp_forwards: Vec<(u16, SocketAddr)>,
    pub bound_socks5: Option<SocketAddr>,
    pub bound_http_proxy: Option<SocketAddr>,
    pub bound_reverse_transports: Vec<TransportEndpoint>,
    pub metrics_addr: SocketAddr,
    pub metrics: Arc<SharedMetrics>,
    pub control_tx: mpsc::Sender<ControlCommand>,
    pub limiter: Arc<TrafficLimiter>,
    startup_cfg: Arc<Config>,
    live_cfg: Arc<std::sync::RwLock<Arc<Config>>>,
    forward_registry: Arc<Mutex<HashMap<ForwardKey, ForwardRuleHandle>>>,
    forward_ctx: ForwardSpawnCtx,
    shutdown_tx: watch::Sender<bool>,
}

impl EntryHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Returns currently bound TCP forward listeners `(target_port, listen_addr)` including hot-reloaded rules.
    pub async fn current_bound_forwards(&self) -> Vec<(u16, SocketAddr)> {
        let reg = self.forward_registry.lock().await;
        reg.values()
            .filter_map(|h| h.tcp_addr.map(|addr| (h.resolved.target_port, addr)))
            .collect()
    }

    /// Zero-downtime hot-reload (`SIGHUP`): updates `backup_exits`, proxy credentials and pool
    /// settings, and diffs `[[forwards]]` without dropping unchanged forward listeners or any
    /// active TCP user tunnels. If a new forward cannot be bound, the previous forwards are
    /// restored and the running config stays as it was.
    pub async fn reload_config(&self, new_cfg: Config) -> Result<String> {
        new_cfg.validate()?;
        if !new_cfg.role.is_entry() {
            return Err(anyhow!("cannot reload entry with non-entry config"));
        }
        if new_cfg.mode != self.startup_cfg.mode {
            return Err(anyhow!("changing `mode` needs a restart"));
        }

        let desired_keys: HashSet<ForwardKey> =
            new_cfg.forwards.iter().map(ForwardKey::from_rule).collect();
        // Listeners keep the startup bind address, like every other listener on this node.
        let bind_ip = self.startup_cfg.bind_ip.as_deref();

        let mut reg = self.forward_registry.lock().await;
        let old_cfg = read_live_cfg(&self.live_cfg);
        let old_rules: Vec<ForwardRule> = old_cfg
            .forwards
            .iter()
            .filter(|r| !desired_keys.contains(&ForwardKey::from_rule(r)))
            .cloned()
            .collect();

        // Free removed ports first: an edited rule usually keeps its listen port.
        let mut removed = 0usize;
        for rule in &old_rules {
            if let Some(old) = reg.remove(&ForwardKey::from_rule(rule)) {
                old.stop().await;
                removed += 1;
            }
        }

        let mut added_keys = Vec::new();
        for rule in &new_cfg.forwards {
            let key = ForwardKey::from_rule(rule);
            if reg.contains_key(&key) {
                continue;
            }
            match spawn_forward_rule(&self.forward_ctx, bind_ip, rule).await {
                Ok(handle) => {
                    reg.insert(key.clone(), handle);
                    added_keys.push(key);
                }
                Err(e) => {
                    for key in added_keys {
                        if let Some(handle) = reg.remove(&key) {
                            handle.stop().await;
                        }
                    }
                    for rule in &old_rules {
                        match spawn_forward_rule(&self.forward_ctx, bind_ip, rule).await {
                            Ok(handle) => {
                                reg.insert(ForwardKey::from_rule(rule), handle);
                            }
                            Err(e) => tracing::error!(
                                port = rule.listen_port,
                                error = %e,
                                "could not restore forward after a failed reload"
                            ),
                        }
                    }
                    let resolved = reg.values().map(|h| h.resolved.clone()).collect();
                    self.metrics.set_forwards(resolved).await;
                    return Err(e.context("reload cancelled; previous forwards restored"));
                }
            }
        }
        let added = added_keys.len();
        let resolved_list: Vec<ForwardRule> = reg.values().map(|h| h.resolved.clone()).collect();
        *self.live_cfg.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(new_cfg.clone());
        drop(reg);

        self.metrics.set_forwards(resolved_list).await;
        self.metrics
            .set_backup_exits(new_cfg.backup_exits.clone())
            .await;
        self.metrics
            .set_socks5_info(
                self.startup_cfg.socks5.enabled,
                self.bound_socks5
                    .map(|a| a.port())
                    .unwrap_or(self.startup_cfg.socks5.listen_port),
                new_cfg.socks5.username.is_some(),
            )
            .await;
        self.metrics
            .set_http_proxy_info(
                self.startup_cfg.http_proxy.enabled,
                self.bound_http_proxy
                    .map(|a| a.port())
                    .unwrap_or(self.startup_cfg.http_proxy.listen_port),
                new_cfg.http_proxy.username.is_some(),
            )
            .await;

        let mut msg = format!(
            "hot-reloaded config (+{added}/-{removed} forwards, {} backup exits)",
            new_cfg.backup_exits.len()
        );
        let pending = restart_only_changes(&self.startup_cfg, &new_cfg);
        if pending.is_empty() {
            if let Ok(tok) = new_cfg.encode_token() {
                self.metrics.set_pairing_token(Some(tok)).await;
            }
        } else {
            msg.push_str(&format!("; restart to apply: {}", pending.join(", ")));
        }
        self.metrics.push_event(msg.clone()).await;
        Ok(msg)
    }
}

/// Changed settings that a reload cannot apply to a running node.
pub(super) fn restart_only_changes(old: &Config, new: &Config) -> Vec<&'static str> {
    let reverse = old.mode == TunnelMode::Reverse;
    let exit = old.role.is_exit();
    [
        ("psk", old.psk.trim() != new.psk.trim()),
        ("bind_ip", old.bind_ip != new.bind_ip),
        ("metrics_addr", old.metrics_addr != new.metrics_addr),
        ("alerts", old.alerts != new.alerts),
        ("port_hop", old.port_hop != new.port_hop),
        ("entry_host", exit && old.entry_host != new.entry_host),
        ("limits", !exit && old.limits != new.limits),
        (
            "transports",
            (exit || reverse) && old.transports != new.transports,
        ),
        ("pool.size", reverse && old.pool.size != new.pool.size),
        (
            "socks5",
            old.socks5.enabled != new.socks5.enabled
                || old.socks5.listen_port != new.socks5.listen_port
                || (exit && old.socks5.allow_private_targets != new.socks5.allow_private_targets),
        ),
        (
            "http_proxy",
            old.http_proxy.enabled != new.http_proxy.enabled
                || old.http_proxy.listen_port != new.http_proxy.listen_port
                || (exit
                    && old.http_proxy.allow_private_targets
                        != new.http_proxy.allow_private_targets),
        ),
    ]
    .into_iter()
    .filter_map(|(name, changed)| changed.then_some(name))
    .collect()
}

fn parse_bind_socket_addr(bind_ip: Option<&str>, port: u16) -> Result<SocketAddr> {
    let host = bind_ip.unwrap_or("0.0.0.0").trim().trim_matches(['[', ']']);
    let ip: IpAddr = host
        .parse()
        .map_err(|e| anyhow!("invalid bind_ip '{host}': {e}"))?;
    Ok(SocketAddr::new(ip, port))
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while let Ok(()) = rx.changed().await {
        if *rx.borrow() {
            break;
        }
    }
}

/// Fails over only when the pool is exhausted, mostly unhealthy, or failing persistently.
fn should_failover_after_probe_failure(
    target_size: usize,
    remaining_healthy: usize,
    consecutive_failures: u32,
    fail_threshold: u32,
) -> bool {
    if remaining_healthy == 0 {
        return true;
    }
    if consecutive_failures < fail_threshold {
        return false;
    }
    let target = target_size.max(1);
    remaining_healthy * 2 <= target || consecutive_failures >= fail_threshold.saturating_mul(4)
}

/// Probes a few other sessions at once to tell a few bad sessions from a throttled transport.
/// A throttled transport still accepts new sessions, so the pool looks full while no data flows.
async fn rest_of_pool_is_failing(
    pool: Option<&ActivePool>,
    probe_cfg: &ProbeConfig,
    shutdown_rx: &watch::Receiver<bool>,
) -> bool {
    let Some(pool) = pool else {
        return false;
    };
    let probes: Vec<_> = pool
        .sessions
        .iter()
        .filter(|s| !s.mux.is_closed())
        .take(FAILOVER_CONFIRM_PROBES)
        .map(|s| probe_existing_mux(&s.mux, s.endpoint.kind, s.endpoint.port, probe_cfg))
        .collect();
    let sampled = probes.len();
    let mut shutdown_wait = shutdown_rx.clone();
    let results = tokio::select! {
        _ = wait_shutdown(&mut shutdown_wait) => return false,
        r = futures::future::join_all(probes) => r,
    };
    let failed = results
        .iter()
        .filter(|r| !matches!(r, Ok(res) if res.ok))
        .count();
    failed * 2 > sampled
}

fn retire_mux_client(mux: MuxClient, mut shutdown_rx: watch::Receiver<bool>) {
    if mux.is_closed() {
        return;
    }
    tokio::spawn(async move {
        let max_drain = tokio::time::Instant::now() + Duration::from_secs(3600);
        loop {
            if mux.is_closed() || mux.is_unused() {
                break;
            }
            if tokio::time::Instant::now() >= max_drain {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                _ = wait_shutdown(&mut shutdown_rx) => break,
            }
        }
        drop(mux);
    });
}

fn retire_pool_sessions(sessions: Vec<PooledSession>, shutdown_rx: &watch::Receiver<bool>) {
    for sess in sessions {
        retire_mux_client(sess.mux, shutdown_rx.clone());
    }
}

fn configured_sni(cfg: &Config) -> String {
    cfg.transports
        .iter()
        .find_map(|ep| ep.sni.clone())
        .unwrap_or_else(|| "cdn.cloudflare.net".to_string())
}

fn hop_endpoint(cfg: &Config, port: u16) -> TransportEndpoint {
    TransportEndpoint {
        kind: TransportKind::TcpTls,
        port,
        ws_path: None,
        sni: Some(configured_sni(cfg)),
        ws_host: None,
    }
}

fn candidate_exit_hosts(cfg: &Config) -> Vec<String> {
    let mut hosts = Vec::new();
    if let Some(ref primary) = cfg.exit_host {
        let p = primary.trim();
        if !p.is_empty() {
            hosts.push(p.to_string());
        }
    }
    for b in &cfg.backup_exits {
        let trimmed = b.trim();
        if !trimmed.is_empty() && !hosts.iter().any(|h| h == trimmed) {
            hosts.push(trimmed.to_string());
        }
    }
    hosts
}

/// Clones `cfg.transports` and, if `cfg.port_hop.enabled`, appends the current deterministic
/// `TcpTls` hop endpoint while updating `metrics.port_hop_active`.
async fn effective_transports(
    cfg: &Config,
    psk: &[u8; 32],
    metrics: &SharedMetrics,
) -> (Vec<TransportEndpoint>, Option<u16>) {
    let mut list = cfg.transports.clone();
    if cfg.port_hop.enabled {
        let hop_port = cfg.port_hop.derive_port(psk, cfg.port_hop.current_window());
        if !list
            .iter()
            .any(|ep| ep.kind == TransportKind::TcpTls && ep.port == hop_port)
        {
            list.push(hop_endpoint(cfg, hop_port));
        }
        metrics.set_port_hop_active(Some(hop_port)).await;
        (list, Some(hop_port))
    } else {
        metrics.set_port_hop_active(None).await;
        (list, None)
    }
}

async fn dial_pool_session(
    exit_host: &str,
    endpoint: &TransportEndpoint,
    psk: &[u8; 32],
    cfg: &Config,
) -> Option<PooledSession> {
    let timeout = Duration::from_secs(cfg.probe.timeout_secs.max(1));
    let res = tokio::time::timeout(
        timeout,
        transport::connect_and_auth(exit_host, endpoint, psk),
    )
    .await;
    match res {
        Ok(Ok(stream)) => Some(PooledSession {
            id: next_session_id(),
            mux: MuxClient::spawn(stream, cfg.pool.split_send_size_bytes()),
            endpoint: endpoint.clone(),
            created_at: Instant::now(),
        }),
        Ok(Err(e)) => {
            tracing::debug!(
                exit_host = %exit_host,
                transport = %endpoint.kind,
                port = endpoint.port,
                error = %e,
                "entry pool dial failed"
            );
            None
        }
        Err(_) => {
            tracing::debug!(
                exit_host = %exit_host,
                transport = %endpoint.kind,
                port = endpoint.port,
                "entry pool dial timed out"
            );
            None
        }
    }
}

async fn build_active_pool(
    exit_host: &str,
    endpoint: TransportEndpoint,
    first_mux: MuxClient,
    psk: &[u8; 32],
    cfg: &Config,
    generation: u64,
) -> ActivePool {
    let target_size = cfg.pool.size.max(1);
    let mut sessions = Vec::with_capacity(target_size);
    sessions.push(PooledSession {
        id: next_session_id(),
        mux: first_mux,
        endpoint: endpoint.clone(),
        created_at: Instant::now(),
    });

    let extra = target_size.saturating_sub(1);
    if extra > 0 {
        let futs = (0..extra).map(|_| dial_pool_session(exit_host, &endpoint, psk, cfg));
        for sess in futures::future::join_all(futs).await.into_iter().flatten() {
            sessions.push(sess);
        }
    }

    ActivePool {
        generation,
        exit_host: exit_host.to_string(),
        kind: endpoint.kind,
        endpoint,
        sessions,
        rr_cursor: Arc::new(AtomicUsize::new(0)),
    }
}

async fn select_best_pool_on_host(
    exit_host: &str,
    cfg: &Config,
    psk: &[u8; 32],
    probe_cfg: &ProbeConfig,
    avoid_kind: Option<TransportKind>,
    metrics: &Arc<SharedMetrics>,
) -> Option<(ActivePool, ProbeResult)> {
    let (transports, _) = effective_transports(cfg, psk, metrics).await;
    let futs = transports.iter().enumerate().map(|(idx, ep)| async move {
        let (res, mux_opt) = probe_endpoint(
            exit_host,
            ep,
            psk,
            probe_cfg,
            cfg.pool.split_send_size_bytes(),
        )
        .await;
        (idx, ep.clone(), res, mux_opt)
    });

    let candidates = futures::future::join_all(futs).await;
    let mut all_results: Vec<ProbeResult> =
        candidates.iter().map(|(_, _, r, _)| r.clone()).collect();
    all_results.sort_by_key(|a| std::cmp::Reverse(a.score));
    metrics.set_transport_results(all_results).await;

    let mut healthy: Vec<(usize, TransportEndpoint, ProbeResult, MuxClient)> = candidates
        .into_iter()
        .filter_map(|(idx, ep, res, mux_opt)| {
            if res.ok {
                mux_opt.map(|mux| (idx, ep, res, mux))
            } else {
                None
            }
        })
        .collect();

    if healthy.is_empty() {
        return None;
    }

    healthy.sort_by(|a, b| {
        let a_avoid = avoid_kind == Some(a.1.kind);
        let b_avoid = avoid_kind == Some(b.1.kind);
        if a_avoid != b_avoid {
            return a_avoid.cmp(&b_avoid);
        }
        let score_diff = a.2.score.abs_diff(b.2.score);
        if score_diff <= 5 {
            a.0.cmp(&b.0)
        } else {
            b.2.score.cmp(&a.2.score)
        }
    });

    let (_, ep, res, first_mux) = healthy.remove(0);
    let pool = build_active_pool(exit_host, ep, first_mux, psk, cfg, 0).await;
    Some((pool, res))
}

/// Probes candidate Exit hosts (primary first or `preferred_host` first) and returns the
/// healthiest `ActivePool` across all configured Exits.
async fn select_best_pool_multi(
    cfg: &Config,
    psk: &[u8; 32],
    probe_cfg: &ProbeConfig,
    preferred_host: Option<&str>,
    avoid_kind: Option<TransportKind>,
    metrics: &Arc<SharedMetrics>,
) -> Option<(ActivePool, ProbeResult)> {
    let mut ordered_hosts = candidate_exit_hosts(cfg);
    if let Some(pref) = preferred_host {
        if let Some(pos) = ordered_hosts.iter().position(|h| h == pref) {
            let h = ordered_hosts.remove(pos);
            ordered_hosts.insert(0, h);
        }
    }

    for (idx, host) in ordered_hosts.iter().enumerate() {
        // Avoid the failing transport only on the host that just failed; backup exits start fresh.
        let avoid = if idx == 0 { avoid_kind } else { None };
        if let Some(found) =
            select_best_pool_on_host(host, cfg, psk, probe_cfg, avoid, metrics).await
        {
            return Some(found);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn perform_failover(
    active_lock: &Arc<RwLock<Option<ActivePool>>>,
    failover_mutex: &Arc<Mutex<FailoverGate>>,
    generation_counter: &Arc<AtomicU64>,
    failed_gen: Option<u64>,
    cfg: &Config,
    psk: &[u8; 32],
    metrics: &Arc<SharedMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
    reason: &str,
    keep_if_none: bool,
) -> Option<ActivePool> {
    let mut shutdown_wait = shutdown_rx.clone();
    let mut gate = tokio::select! {
        g = failover_mutex.lock() => g,
        _ = wait_shutdown(&mut shutdown_wait) => return None,
    };
    if *shutdown_rx.borrow() {
        return None;
    }

    let current_snap = {
        let guard = active_lock.read().await;
        guard.as_ref().map(|p| {
            (
                p.generation,
                p.exit_host.clone(),
                p.kind,
                p.healthy_count() > 0,
            )
        })
    };

    // If another task already established a healthy pool while we waited for the lock,
    // reuse it immediately instead of tearing down a brand-new healthy pool.
    if let Some((cur_gen, _, _, true)) = &current_snap {
        if failed_gen.is_none() || failed_gen != Some(*cur_gen) {
            return active_lock.read().await.clone();
        }
    }

    // Coalesce probe storms when all transports just failed.
    if (failed_gen.is_none() || current_snap.is_none() || keep_if_none)
        && gate
            .last_all_failed
            .map(|t| t.elapsed() < FAILOVER_ALL_FAILED_COOLDOWN)
            .unwrap_or(false)
    {
        return None;
    }

    let preferred_host = current_snap.as_ref().map(|(_, h, _, _)| h.as_str());
    let avoid_kind = current_snap.as_ref().map(|(_, _, k, _)| *k);
    let prev_host = current_snap.as_ref().map(|(_, h, _, _)| h.clone());

    let selected = if cfg.mode == TunnelMode::Reverse {
        None
    } else {
        tokio::select! {
            _ = wait_shutdown(&mut shutdown_wait) => return None,
            res = select_best_pool_multi(cfg, psk, &cfg.probe, preferred_host, avoid_kind, metrics) => res,
        }
    };

    match selected {
        Some((mut new_pool, probe_res)) => {
            gate.last_all_failed = None;
            new_pool.generation = generation_counter.fetch_add(1, Ordering::Relaxed);
            let old_pool = {
                let mut guard = active_lock.write().await;
                guard.replace(new_pool.clone())
            };
            let had_previous = old_pool.is_some();
            if let Some(old) = old_pool {
                retire_pool_sessions(old.sessions, shutdown_rx);
            }

            let switched_exit = prev_host
                .as_deref()
                .map(|p| p != new_pool.exit_host)
                .unwrap_or(false);

            metrics
                .set_active_exit_host(Some(new_pool.exit_host.clone()))
                .await;
            metrics
                .set_active_transport(Some(new_pool.kind), Some(new_pool.endpoint.port))
                .await;
            metrics
                .set_pool_status(new_pool.healthy_count(), cfg.pool.size.max(1))
                .await;
            metrics.set_last_probe(probe_res.clone()).await;

            if had_previous {
                metrics.failovers_total.fetch_add(1, Ordering::Relaxed);
                let host_tag = if switched_exit {
                    format!("exit {} via ", new_pool.exit_host)
                } else {
                    String::new()
                };
                let msg = format!(
                    "Failover ({reason}): switched to {host_tag}{} port {} ({}/{} pool, p95={:.1}ms, score={})",
                    new_pool.kind,
                    new_pool.endpoint.port,
                    new_pool.healthy_count(),
                    cfg.pool.size.max(1),
                    probe_res.p95_ms,
                    probe_res.score
                );
                tracing::warn!("{msg}");
                metrics.push_event(msg.clone()).await;
                ops::spawn_telegram_alert(&cfg.alerts, format!("[HopGuard] {msg}"));
            } else {
                let msg = format!(
                    "Connected to {} via {} port {} ({}/{} pool, p95={:.1}ms, score={})",
                    new_pool.exit_host,
                    new_pool.kind,
                    new_pool.endpoint.port,
                    new_pool.healthy_count(),
                    cfg.pool.size.max(1),
                    probe_res.p95_ms,
                    probe_res.score
                );
                tracing::info!("{msg}");
                metrics.push_event(msg).await;
            }

            Some(new_pool)
        }
        None => {
            gate.last_all_failed = Some(Instant::now());
            let still_works = |p: &ActivePool| p.healthy_count() > 0;
            if keep_if_none && active_lock.read().await.as_ref().is_some_and(still_works) {
                tracing::warn!("tunnel pool is full and no transport accepts new sessions");
                return None;
            }
            let old_pool = active_lock.write().await.take();
            if let Some(old) = old_pool {
                retire_pool_sessions(old.sessions, shutdown_rx);
            }
            metrics.set_active_exit_host(None).await;
            metrics.set_active_transport(None, None).await;
            metrics.set_pool_status(0, cfg.pool.size.max(1)).await;
            let msg = format!("Failover ({reason}) found no healthy transports; retrying");
            tracing::error!("{msg}");
            metrics.push_event(msg).await;
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_switch_transport(
    target: Option<TransportKind>,
    active_lock: &Arc<RwLock<Option<ActivePool>>>,
    failover_mutex: &Arc<Mutex<FailoverGate>>,
    generation_counter: &Arc<AtomicU64>,
    cfg: &Config,
    psk: &[u8; 32],
    metrics: &Arc<SharedMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) -> std::result::Result<String, String> {
    if cfg.mode == TunnelMode::Reverse {
        return Err("Switch transport is initiated by Exit in reverse mode".to_string());
    }
    let mut shutdown_wait = shutdown_rx.clone();
    let mut gate = tokio::select! {
        g = failover_mutex.lock() => g,
        _ = wait_shutdown(&mut shutdown_wait) => return Err("shutting down".to_string()),
    };

    let current_snap = {
        let guard = active_lock.read().await;
        guard.as_ref().map(|p| (p.exit_host.clone(), p.kind))
    };
    let active_host = current_snap
        .as_ref()
        .map(|(h, _)| h.clone())
        .or_else(|| candidate_exit_hosts(cfg).into_iter().next())
        .ok_or_else(|| "no exit_host configured".to_string())?;

    let selected = match target {
        Some(kind) => {
            let (transports, _) = effective_transports(cfg, psk, metrics).await;
            let matching: Vec<(usize, TransportEndpoint)> = transports
                .into_iter()
                .enumerate()
                .filter(|(_, ep)| ep.kind == kind)
                .collect();

            if matching.is_empty() {
                return Err(format!("no configured endpoints for transport {kind}"));
            }

            let futs = matching.into_iter().map(|(idx, ep)| {
                let host = active_host.clone();
                async move {
                    let (res, mux_opt) = probe_endpoint(
                        &host,
                        &ep,
                        psk,
                        &cfg.probe,
                        cfg.pool.split_send_size_bytes(),
                    )
                    .await;
                    (idx, ep, res, mux_opt)
                }
            });

            let candidates = futures::future::join_all(futs).await;
            let mut last_err: Option<String> = None;
            let mut healthy: Vec<(usize, TransportEndpoint, ProbeResult, MuxClient)> = Vec::new();

            for (idx, ep, res, mux_opt) in candidates {
                if res.ok {
                    if let Some(mux) = mux_opt {
                        healthy.push((idx, ep, res, mux));
                    }
                } else if let Some(err) = res.error {
                    last_err = Some(err);
                }
            }

            if healthy.is_empty() {
                let reason = last_err.unwrap_or_else(|| "probe failed".to_string());
                let msg = format!("Switch to {kind} failed: {reason}");
                metrics.push_event(msg.clone()).await;
                return Err(msg);
            }

            healthy.sort_by(|a, b| {
                let score_diff = a.2.score.abs_diff(b.2.score);
                if score_diff <= 5 {
                    a.0.cmp(&b.0)
                } else {
                    b.2.score.cmp(&a.2.score)
                }
            });

            let (_, ep, res, first_mux) = healthy.remove(0);
            let pool = build_active_pool(&active_host, ep, first_mux, psk, cfg, 0).await;
            Some((pool, res))
        }
        None => {
            let previous_kind = current_snap.as_ref().map(|(_, k)| *k);
            select_best_pool_multi(
                cfg,
                psk,
                &cfg.probe,
                Some(&active_host),
                previous_kind,
                metrics,
            )
            .await
        }
    };

    match selected {
        Some((mut new_pool, probe_res)) => {
            gate.last_all_failed = None;
            new_pool.generation = generation_counter.fetch_add(1, Ordering::Relaxed);
            let old_pool = {
                let mut guard = active_lock.write().await;
                guard.replace(new_pool.clone())
            };
            if let Some(old) = old_pool {
                retire_pool_sessions(old.sessions, shutdown_rx);
            }

            metrics
                .set_active_exit_host(Some(new_pool.exit_host.clone()))
                .await;
            metrics
                .set_active_transport(Some(new_pool.kind), Some(new_pool.endpoint.port))
                .await;
            metrics
                .set_pool_status(new_pool.healthy_count(), cfg.pool.size.max(1))
                .await;
            metrics.set_last_probe(probe_res.clone()).await;
            metrics.failovers_total.fetch_add(1, Ordering::Relaxed);

            let label = match target {
                Some(_) => "Manual switch",
                None => "Manual failover",
            };
            let msg = format!(
                "{label}: switched to {} ({} port {}, {}/{} pool, p95={:.1}ms, score={})",
                new_pool.exit_host,
                new_pool.kind,
                new_pool.endpoint.port,
                new_pool.healthy_count(),
                cfg.pool.size.max(1),
                probe_res.p95_ms,
                probe_res.score
            );
            tracing::info!("{msg}");
            metrics.push_event(msg.clone()).await;
            ops::spawn_telegram_alert(&cfg.alerts, format!("[HopGuard] {msg}"));
            Ok(msg)
        }
        None => {
            let msg = "Manual switch failed: no healthy transports available".to_string();
            tracing::warn!("{msg}");
            metrics.push_event(msg.clone()).await;
            Err(msg)
        }
    }
}

async fn handle_rotate_pool(
    active_lock: &Arc<RwLock<Option<ActivePool>>>,
    failover_mutex: &Arc<Mutex<FailoverGate>>,
    generation_counter: &Arc<AtomicU64>,
    cfg: &Config,
    psk: &[u8; 32],
    metrics: &Arc<SharedMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) -> std::result::Result<String, String> {
    if cfg.mode == TunnelMode::Reverse {
        return Err("Pool rotation is controlled by Exit in reverse mode".to_string());
    }
    let mut shutdown_wait = shutdown_rx.clone();
    let _guard = tokio::select! {
        g = failover_mutex.lock() => g,
        _ = wait_shutdown(&mut shutdown_wait) => return Err("shutting down".to_string()),
    };
    let current = active_lock.read().await.clone();
    let Some(pool) = current else {
        return Err("no active tunnel pool to rotate".to_string());
    };

    let target_size = cfg.pool.size.max(1);
    let futs =
        (0..target_size).map(|_| dial_pool_session(&pool.exit_host, &pool.endpoint, psk, cfg));
    let new_sessions: Vec<PooledSession> = futures::future::join_all(futs)
        .await
        .into_iter()
        .flatten()
        .collect();

    if new_sessions.is_empty() {
        let msg = format!(
            "Pool rotation failed: 0/{target_size} dials succeeded for {} port {}",
            pool.kind, pool.endpoint.port
        );
        tracing::warn!("{msg}");
        metrics.push_event(msg.clone()).await;
        return Err(msg);
    }

    let healthy = new_sessions.len();
    let old_sessions = {
        let mut guard = active_lock.write().await;
        if let Some(ref mut p) = *guard {
            p.generation = generation_counter.fetch_add(1, Ordering::Relaxed);
            std::mem::replace(&mut p.sessions, new_sessions)
        } else {
            return Err("active tunnel pool disappeared during rotation".to_string());
        }
    };

    retire_pool_sessions(old_sessions, shutdown_rx);
    metrics.set_pool_status(healthy, target_size).await;

    let msg = format!("Rotated tunnel pool ({healthy}/{target_size} healthy)");
    tracing::info!("{msg}");
    metrics.push_event(msg.clone()).await;
    Ok(msg)
}

enum PoolOpen {
    Opened(MuxStream, u64),
    /// At least one session works but has no free stream.
    Full,
    Failed,
}

async fn try_open_on_pool(
    pool: &ActivePool,
    target_host: &str,
    target_port: u16,
    kind: ForwardStreamKind,
) -> PoolOpen {
    let len = pool.sessions.len();
    if len == 0 {
        return PoolOpen::Failed;
    }
    let mut full = false;

    let start = pool.rr_cursor.fetch_add(1, Ordering::Relaxed);
    for offset in 0..len {
        let idx = (start + offset) % len;
        let sess = &pool.sessions[idx];
        if sess.mux.is_closed() {
            continue;
        }
        let res = match kind {
            ForwardStreamKind::Tcp => sess.mux.open_forward_stream(target_host, target_port).await,
            ForwardStreamKind::Udp => {
                sess.mux
                    .open_udp_forward_stream(target_host, target_port)
                    .await
            }
            ForwardStreamKind::Socks5 => {
                sess.mux.open_socks5_stream(target_host, target_port).await
            }
        };
        match res {
            Ok(stream) => return PoolOpen::Opened(stream, pool.generation),
            Err(e) => full |= e.is::<SessionFull>(),
        }
    }

    if full {
        PoolOpen::Full
    } else {
        PoolOpen::Failed
    }
}

enum Growth {
    /// The pool with only the sessions that the caller has not tried yet.
    Ready(ActivePool),
    AtCapacity,
    Failed,
}

/// Adds one session to a pool in which the caller could not open a stream on the `tried` ones.
/// `maintain_pool_slots` removes the extra sessions again when the load is gone.
async fn grow_full_pool(
    tried: &HashSet<u64>,
    active_lock: &RwLock<Option<ActivePool>>,
    failover_mutex: &Mutex<FailoverGate>,
    cfg: &Config,
    psk: &[u8; 32],
    metrics: &SharedMetrics,
) -> Growth {
    // One caller dials; the others wait here and then find the new session or the failure.
    let mut gate = failover_mutex.lock().await;
    let Some(mut pool) = active_lock.read().await.clone() else {
        return Growth::Failed;
    };
    let is_new = |s: &PooledSession| !tried.contains(&s.id);
    if pool
        .sessions
        .iter()
        .any(|s| is_new(s) && !s.mux.is_closed() && !s.mux.is_full())
    {
        pool.sessions.retain(is_new);
        return Growth::Ready(pool);
    }
    let target_size = cfg.pool.size.max(1);
    if pool.healthy_count() >= target_size + MAX_EXTRA_SESSIONS {
        tracing::warn!(
            sessions = pool.healthy_count(),
            "tunnel pool is full and cannot grow further"
        );
        return Growth::AtCapacity;
    }
    // Both are needed: each step can outlast the cooldown that the other one started.
    let cooling = |t: Instant| t.elapsed() < FAILOVER_ALL_FAILED_COOLDOWN;
    if gate.last_all_failed.is_some_and(cooling)
        || gate
            .last_grow_failed
            .is_some_and(|(generation, t)| generation == pool.generation && cooling(t))
    {
        return Growth::Failed;
    }
    // Some networks let a session log in and then cut or freeze it. Such a session must not reach
    // users, so it has to carry a probe first, as in a failover.
    let session = match dial_pool_session(&pool.exit_host, &pool.endpoint, psk, cfg).await {
        Some(s) => {
            let probe =
                probe_existing_mux(&s.mux, s.endpoint.kind, s.endpoint.port, &cfg.probe).await;
            (probe.is_ok_and(|p| p.ok) && !s.mux.is_closed()).then_some(s)
        }
        None => None,
    };
    let Some(session) = session else {
        gate.last_grow_failed = Some((pool.generation, Instant::now()));
        return Growth::Failed;
    };
    let mut grown = {
        let mut guard = active_lock.write().await;
        // The prober can drop the pool, but only holders of the mutex can replace it.
        let Some(current) = guard.as_mut() else {
            return Growth::Failed;
        };
        current.sessions.retain(|s| !s.mux.is_closed());
        current.sessions.push(session);
        current.clone()
    };
    metrics
        .set_pool_status(grown.healthy_count(), target_size)
        .await;
    tracing::info!(
        sessions = grown.sessions.len(),
        target_size,
        "all tunnel streams in use; added a pool session"
    );
    grown.sessions.retain(is_new);
    Growth::Ready(grown)
}

#[allow(clippy::too_many_arguments)]
async fn open_mux_stream_with_failover(
    active_lock: &Arc<RwLock<Option<ActivePool>>>,
    failover_mutex: &Arc<Mutex<FailoverGate>>,
    generation_counter: &Arc<AtomicU64>,
    cfg: &Config,
    psk: &[u8; 32],
    metrics: &Arc<SharedMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
    target_host: &str,
    target_port: u16,
    kind: ForwardStreamKind,
) -> Option<(MuxStream, u64)> {
    // A host the stream header cannot carry fails on every session. Refuse it here, or it would
    // look like a dead pool and tear down a healthy tunnel.
    if target_host.is_empty() || target_host.len() > MAX_TARGET_HOST_LEN {
        return None;
    }
    let mut rx = shutdown_rx.clone();
    tokio::select! {
        _ = wait_shutdown(&mut rx) => None,
        res = async {
            let mut pool_opt = active_lock.read().await.clone();
            let mut failed_gen = None;
            // Generation of the pool in which a session was full, so working.
            let mut full_gen = None;
            let mut tried = HashSet::new();
            let mut attempts = 0;
            while let Some(pool) = pool_opt.take() {
                failed_gen = Some(pool.generation);
                attempts += 1;
                match try_open_on_pool(&pool, target_host, target_port, kind).await {
                    PoolOpen::Opened(stream, generation) => return Some((stream, generation)),
                    PoolOpen::Full => full_gen = failed_gen,
                    // Only an added session failed; the full ones still work.
                    PoolOpen::Failed if full_gen == failed_gen => {}
                    PoolOpen::Failed => break,
                }
                // Busy is not broken: a failover here would move every user for nothing.
                if cfg.mode == TunnelMode::Reverse || attempts == MAX_OPEN_ATTEMPTS {
                    return None;
                }
                tried.extend(pool.sessions.iter().map(|s| s.id));
                match grow_full_pool(&tried, active_lock, failover_mutex, cfg, psk, metrics).await {
                    Growth::Ready(p) => pool_opt = Some(p),
                    Growth::AtCapacity => return None,
                    Growth::Failed => {}
                }
            }
            // Try the other transports, but keep a pool with full sessions if none works.
            let keep_if_none = full_gen.is_some() && full_gen == failed_gen;

            if cfg.mode == TunnelMode::Reverse {
                return None;
            }

            if let Some(recovered) = perform_failover(
                active_lock,
                failover_mutex,
                generation_counter,
                failed_gen,
                cfg,
                psk,
                metrics,
                shutdown_rx,
                "on-demand stream recovery",
                keep_if_none,
            )
            .await
            {
                if let PoolOpen::Opened(stream, generation) =
                    try_open_on_pool(&recovered, target_host, target_port, kind).await
                {
                    return Some((stream, generation));
                }
            }

            None
        } => res,
    }
}

#[allow(clippy::too_many_arguments)]
async fn maybe_transition_hop_port(
    cfg: &Config,
    psk: &[u8; 32],
    last_hop_port: &mut Option<u16>,
    active_lock: &Arc<RwLock<Option<ActivePool>>>,
    failover_mutex: &Arc<Mutex<FailoverGate>>,
    generation_counter: &Arc<AtomicU64>,
    metrics: &Arc<SharedMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) -> bool {
    if !cfg.port_hop.enabled || cfg.mode == TunnelMode::Reverse {
        return false;
    }

    let cur_win = cfg.port_hop.current_window();
    let new_hop_port = cfg.port_hop.derive_port(psk, cur_win);
    metrics.set_port_hop_active(Some(new_hop_port)).await;

    let Some(prev_port) = *last_hop_port else {
        *last_hop_port = Some(new_hop_port);
        return false;
    };
    if new_hop_port == prev_port {
        return false;
    }

    let current = active_lock.read().await.clone();
    let Some(pool) = current else {
        *last_hop_port = Some(new_hop_port);
        return false;
    };
    if pool.kind != TransportKind::TcpTls || pool.endpoint.port != prev_port {
        *last_hop_port = Some(new_hop_port);
        return false;
    }

    let mut shutdown_wait = shutdown_rx.clone();
    let _guard = tokio::select! {
        g = failover_mutex.lock() => g,
        _ = wait_shutdown(&mut shutdown_wait) => return false,
    };
    let still_on_prev = {
        let guard = active_lock.read().await;
        guard
            .as_ref()
            .map(|p| p.generation == pool.generation && p.endpoint.port == prev_port)
            .unwrap_or(false)
    };
    if !still_on_prev {
        return false;
    }

    let new_ep = hop_endpoint(cfg, new_hop_port);
    let (probe_res, mux_opt) = probe_endpoint(
        &pool.exit_host,
        &new_ep,
        psk,
        &cfg.probe,
        cfg.pool.split_send_size_bytes(),
    )
    .await;
    if probe_res.ok {
        if let Some(first_mux) = mux_opt {
            *last_hop_port = Some(new_hop_port);
            let new_gen = generation_counter.fetch_add(1, Ordering::Relaxed);
            let new_pool =
                build_active_pool(&pool.exit_host, new_ep, first_mux, psk, cfg, new_gen).await;
            let old_pool = {
                let mut guard = active_lock.write().await;
                guard.replace(new_pool.clone())
            };
            if let Some(old) = old_pool {
                retire_pool_sessions(old.sessions, shutdown_rx);
            }

            metrics
                .set_active_transport(Some(new_pool.kind), Some(new_pool.endpoint.port))
                .await;
            metrics
                .set_pool_status(new_pool.healthy_count(), cfg.pool.size.max(1))
                .await;
            metrics
                .replace_hop_probe_result(prev_port, probe_res.clone())
                .await;

            let msg = format!(
                "Port-hop rotated to tcp-tls port {new_hop_port} (window {cur_win}, {}/{} pool)",
                new_pool.healthy_count(),
                cfg.pool.size.max(1)
            );
            tracing::info!("{msg}");
            metrics.push_event(msg).await;
            return true;
        }
    }

    false
}

async fn maintain_pool_slots(
    cfg: &Config,
    psk: &[u8; 32],
    pool: &ActivePool,
    active_lock: &Arc<RwLock<Option<ActivePool>>>,
    failover_mutex: &Arc<Mutex<FailoverGate>>,
    metrics: &Arc<SharedMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let target_size = cfg.pool.size.max(1);
    let max_age = cfg.pool.max_session_age_secs;

    // Closed sessions carry nothing, so drop them first; the pool is then topped up below.
    let pool = {
        let mut guard = active_lock.write().await;
        match guard.as_mut() {
            Some(cur) if cur.generation == pool.generation => {
                cur.sessions.retain(|s| !s.mux.is_closed());
                cur.clone()
            }
            _ => return,
        }
    };
    let aged = |s: &PooledSession| max_age > 0 && s.created_at.elapsed().as_secs() >= max_age;
    // Sessions added by `grow_full_pool` go when they are idle or due for rotation, but only once
    // the load fits the configured size again with a quarter to spare.
    let surplus = |sessions: &[PooledSession]| {
        let load: usize = sessions.iter().map(|s| s.mux.active_streams()).sum();
        if load * 4 <= target_size * SOFT_MAX_STREAMS * 3 {
            sessions.len().saturating_sub(target_size)
        } else {
            0
        }
    };
    let extra = surplus(&pool.sessions);
    let replace_ids: Vec<u64> = pool
        .sessions
        .iter()
        .filter(|s| aged(s))
        .skip(extra)
        .map(|s| s.id)
        .collect();
    let missing = target_size.saturating_sub(pool.sessions.len());
    let total_needed = replace_ids.len() + missing;

    if total_needed == 0 && extra == 0 {
        metrics
            .set_pool_status(pool.healthy_count(), target_size)
            .await;
        return;
    }

    let futs =
        (0..total_needed).map(|_| dial_pool_session(&pool.exit_host, &pool.endpoint, psk, cfg));
    let mut shutdown_wait = shutdown_rx.clone();
    let mut replacements: Vec<PooledSession> = tokio::select! {
        _ = wait_shutdown(&mut shutdown_wait) => return,
        res = futures::future::join_all(futs) => res.into_iter().flatten().collect(),
    };

    if replacements.is_empty() && extra == 0 {
        let cur_healthy = active_lock
            .read()
            .await
            .as_ref()
            .map(|p| p.healthy_count())
            .unwrap_or(0);
        metrics.set_pool_status(cur_healthy, target_size).await;
        return;
    }

    let _guard = tokio::select! {
        g = failover_mutex.lock() => g,
        _ = wait_shutdown(&mut shutdown_wait) => {
            retire_pool_sessions(replacements, shutdown_rx);
            return;
        }
    };
    let mut retired = Vec::new();
    let mut rotated_count = 0usize;
    let mut updated_healthy = None;

    {
        let mut guard = active_lock.write().await;
        if let Some(ref mut cur_pool) = *guard {
            if cur_pool.generation == pool.generation {
                for id in replace_ids {
                    let slot = cur_pool.sessions.iter_mut().find(|s| s.id == id);
                    if let Some(slot) = slot {
                        if let Some(new_sess) = replacements.pop() {
                            retired.push(std::mem::replace(slot, new_sess));
                            rotated_count += 1;
                        }
                    }
                }
                while cur_pool.sessions.len() < target_size {
                    if let Some(new_sess) = replacements.pop() {
                        cur_pool.sessions.push(new_sess);
                        rotated_count += 1;
                    } else {
                        break;
                    }
                }
                // Checked again here: the dials above take time and the load may have changed.
                while surplus(&cur_pool.sessions) > 0 {
                    let unneeded = cur_pool
                        .sessions
                        .iter()
                        .position(|s| aged(s) || s.mux.active_streams() == 0);
                    let Some(pos) = unneeded else { break };
                    retired.push(cur_pool.sessions.remove(pos));
                }
                updated_healthy = Some(cur_pool.healthy_count());
            }
        }
    }

    retire_pool_sessions(retired, shutdown_rx);
    if !replacements.is_empty() {
        retire_pool_sessions(replacements, shutdown_rx);
    }

    if let Some(healthy) = updated_healthy {
        metrics.set_pool_status(healthy, target_size).await;
        if rotated_count > 0 {
            tracing::debug!(
                transport = %pool.kind,
                port = pool.endpoint.port,
                rotated = rotated_count,
                healthy,
                target_size,
                "maintained entry tunnel pool slots"
            );
        }
    }
}

pub async fn start_entry(cfg: Config) -> Result<EntryHandle> {
    cfg.validate()?;
    if !cfg.role.is_entry() {
        return Err(anyhow!("start_entry called with non-entry config"));
    }

    let psk = cfg.psk_bytes()?;
    let cfg = Arc::new(cfg);
    let live_cfg = Arc::new(std::sync::RwLock::new(Arc::clone(&cfg)));
    let limiter = TrafficLimiter::new(
        cfg.limits.max_conns_per_ip,
        cfg.limits.max_kbps_per_conn,
        cfg.limits.max_daily_gb,
    );
    let metrics = SharedMetrics::new("entry");
    metrics.set_tunnel_mode(cfg.mode.to_string()).await;
    metrics.set_forwards(cfg.forwards.clone()).await;
    metrics.set_backup_exits(cfg.backup_exits.clone()).await;
    if let Ok(tok) = cfg.encode_token() {
        metrics.set_pairing_token(Some(tok)).await;
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (control_tx, mut control_rx) = mpsc::channel::<ControlCommand>(32);
    let metrics_addr = spawn_metrics_server(
        &cfg.metrics_addr,
        Arc::clone(&metrics),
        Some(control_tx.clone()),
        shutdown_rx.clone(),
    )
    .await?;

    let active_lock: Arc<RwLock<Option<ActivePool>>> = Arc::new(RwLock::new(None));
    let failover_mutex = Arc::new(Mutex::new(FailoverGate {
        last_all_failed: None,
        last_grow_failed: None,
    }));
    let generation_counter = Arc::new(AtomicU64::new(1));
    let max_conns = if cfg.limits.max_conns == 0 {
        Semaphore::MAX_PERMITS
    } else {
        cfg.limits.max_conns.min(Semaphore::MAX_PERMITS)
    };
    tracing::info!(
        max_conns = cfg.limits.max_conns,
        "entry global client connection limit configured"
    );
    let client_conn_sem = Arc::new(Semaphore::new(max_conns));
    let mut bound_reverse_transports = Vec::new();
    let mut initial_hop_port = None;

    if cfg.mode == TunnelMode::Reverse {
        let replay_cache = Arc::new(ReplayCache::new());
        let pre_auth_sem = Arc::new(Semaphore::new(PRE_AUTH_CONCURRENCY_LIMIT));
        let target_size = cfg.pool.size.max(1);
        metrics.set_pool_status(0, target_size).await;

        for ep in &cfg.transports {
            let acceptor = TransportAcceptor::bind_on(cfg.bind_ip.as_deref(), ep).await?;
            let actual_port = acceptor.local_addr()?.port();
            let (listener, upgrader) = acceptor.into_parts();
            let upgrader = Arc::new(upgrader);
            let mut bound_ep = ep.clone();
            bound_ep.port = actual_port;
            bound_reverse_transports.push(bound_ep.clone());

            let active_lock = Arc::clone(&active_lock);
            let generation_counter = Arc::clone(&generation_counter);
            let metrics = Arc::clone(&metrics);
            let replay_cache = Arc::clone(&replay_cache);
            let pre_auth_sem = Arc::clone(&pre_auth_sem);
            let live_cfg = Arc::clone(&live_cfg);
            let shutdown_handle = shutdown_rx.clone();
            let mut rx = shutdown_rx.clone();

            tracing::info!(
                transport = %ep.kind,
                port = actual_port,
                "entry reverse-dial listener ready"
            );
            metrics
                .push_event(format!(
                    "reverse listener ready on {} port {actual_port}",
                    ep.kind
                ))
                .await;

            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = wait_shutdown(&mut rx) => break,
                        accept_res = listener.accept() => {
                            let (tcp, peer) = match accept_res {
                                Ok(v) => v,
                                Err(e) => {
                                    tracing::warn!(
                                        transport = %bound_ep.kind,
                                        port = bound_ep.port,
                                        error = %e,
                                        "entry reverse listener accept error; retrying"
                                    );
                                    tokio::select! {
                                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                        _ = wait_shutdown(&mut rx) => break,
                                    }
                                    continue;
                                }
                            };
                            let Ok(permit) = Arc::clone(&pre_auth_sem).try_acquire_owned() else {
                                tracing::warn!(
                                    peer = %peer,
                                    transport = %bound_ep.kind,
                                    "entry reverse pre-auth concurrency limit reached; dropping"
                                );
                                continue;
                            };
                            transport::configure_tcp_socket(&tcp);

                            let upgrader = Arc::clone(&upgrader);
                            let active_lock = Arc::clone(&active_lock);
                            let generation_counter = Arc::clone(&generation_counter);
                            let metrics = Arc::clone(&metrics);
                            let replay_cache = Arc::clone(&replay_cache);
                            let live_cfg = Arc::clone(&live_cfg);
                            let shutdown_handle = shutdown_handle.clone();
                            let mut task_rx = shutdown_handle.clone();
                            let ep_clone = bound_ep.clone();

                            tokio::spawn(async move {
                                let stream = tokio::select! {
                                    _ = wait_shutdown(&mut task_rx) => return,
                                    res = upgrader.upgrade_and_auth_with_replay(tcp, &psk, Some(&replay_cache)) => {
                                        match res {
                                            Ok(s) => s,
                                            Err(e) => {
                                                tracing::debug!(peer = %peer, transport = %ep_clone.kind, error = %e, "rejected reverse connection");
                                                return;
                                            }
                                        }
                                    }
                                };
                                drop(permit);
                                drop(upgrader);

                                if *task_rx.borrow() {
                                    return;
                                }

                                let new_sess = PooledSession {
                                    id: next_session_id(),
                                    mux: MuxClient::spawn(
                                        stream,
                                        read_live_cfg(&live_cfg).pool.split_send_size_bytes(),
                                    ),
                                    endpoint: ep_clone.clone(),
                                    created_at: Instant::now(),
                                };
                                let peer_ip = peer.ip().to_string();
                                let mut retired = Vec::new();
                                let healthy = {
                                    let mut guard = active_lock.write().await;
                                    match *guard {
                                        Some(ref mut pool) => {
                                            pool.sessions.retain(|s| !s.mux.is_closed());
                                            while pool.sessions.len() >= target_size {
                                                retired.push(pool.sessions.remove(0));
                                            }
                                            pool.sessions.push(new_sess);
                                            pool.exit_host = peer_ip.clone();
                                            pool.kind = ep_clone.kind;
                                            pool.endpoint = ep_clone.clone();
                                            pool.healthy_count()
                                        }
                                        None => {
                                            let gen = generation_counter.fetch_add(1, Ordering::Relaxed);
                                            *guard = Some(ActivePool {
                                                generation: gen,
                                                exit_host: peer_ip.clone(),
                                                kind: ep_clone.kind,
                                                endpoint: ep_clone.clone(),
                                                sessions: vec![new_sess],
                                                rr_cursor: Arc::new(AtomicUsize::new(0)),
                                            });
                                            1
                                        }
                                    }
                                };
                                retire_pool_sessions(retired, &shutdown_handle);

                                metrics.set_active_exit_host(Some(peer_ip.clone())).await;
                                metrics
                                    .set_active_transport(Some(ep_clone.kind), Some(ep_clone.port))
                                    .await;
                                metrics.set_pool_status(healthy, target_size).await;
                                metrics
                                    .push_event(format!(
                                        "Reverse tunnel connected from {peer_ip} via {} port {} ({healthy}/{target_size} pool)",
                                        ep_clone.kind, ep_clone.port
                                    ))
                                    .await;
                            });
                        }
                    }
                }
            });
        }
    } else {
        let (_, hop_opt) = effective_transports(&cfg, &psk, &metrics).await;
        initial_hop_port = hop_opt;
        if let Some((mut pool, probe_res)) =
            select_best_pool_multi(&cfg, &psk, &cfg.probe, None, None, &metrics).await
        {
            pool.generation = generation_counter.fetch_add(1, Ordering::Relaxed);
            let healthy = pool.healthy_count();
            let target_size = cfg.pool.size.max(1);
            metrics
                .set_active_exit_host(Some(pool.exit_host.clone()))
                .await;
            metrics
                .set_active_transport(Some(pool.kind), Some(pool.endpoint.port))
                .await;
            metrics.set_pool_status(healthy, target_size).await;
            metrics.set_last_probe(probe_res.clone()).await;
            let msg = format!(
                "Initial tunnel to {} via {} port {} ({healthy}/{target_size} pool, p95={:.1}ms, score={})",
                pool.exit_host, pool.kind, pool.endpoint.port, probe_res.p95_ms, probe_res.score
            );
            tracing::info!("{msg}");
            metrics.push_event(msg).await;
            *active_lock.write().await = Some(pool);
        } else {
            metrics.set_pool_status(0, cfg.pool.size.max(1)).await;
            tracing::warn!("No healthy Exit transport at startup; self-healing loop will retry");
            metrics
                .push_event("no healthy transport at startup; retrying in background")
                .await;
        }
    }

    // Background health probe, pool maintenance, port-hop rotation, & failover loop
    {
        let live_cfg = Arc::clone(&live_cfg);
        let initial_cfg = Arc::clone(&cfg);
        let active_lock = Arc::clone(&active_lock);
        let failover_mutex = Arc::clone(&failover_mutex);
        let generation_counter = Arc::clone(&generation_counter);
        let metrics = Arc::clone(&metrics);
        let shutdown_handle = shutdown_rx.clone();
        let mut rx = shutdown_rx.clone();

        tokio::spawn(async move {
            let interval_secs = initial_cfg.probe.interval_secs.max(1);
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;

            let mut hop_ticker =
                if initial_cfg.port_hop.enabled && initial_cfg.mode == TunnelMode::Direct {
                    let hop_check_secs = (initial_cfg.port_hop.interval_secs / 4).clamp(1, 15);
                    let mut t = tokio::time::interval(Duration::from_secs(hop_check_secs));
                    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    t.tick().await;
                    Some(t)
                } else {
                    None
                };

            let mut consecutive_failures: u32 = 0;
            let mut probe_session_cursor: usize = 0;
            let mut last_hop_port = initial_hop_port;

            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut rx) => {
                        let _ = active_lock.write().await.take();
                        break;
                    }
                    _ = async {
                        match hop_ticker.as_mut() {
                            Some(t) => { t.tick().await; }
                            None => futures::future::pending::<()>().await,
                        }
                    } => {
                        let cfg = read_live_cfg(&live_cfg);
                        if maybe_transition_hop_port(
                            &cfg,
                            &psk,
                            &mut last_hop_port,
                            &active_lock,
                            &failover_mutex,
                            &generation_counter,
                            &metrics,
                            &shutdown_handle,
                        ).await {
                            consecutive_failures = 0;
                            probe_session_cursor = 0;
                        }
                    }
                    _ = ticker.tick() => {
                        let cfg = read_live_cfg(&live_cfg);
                        if cfg.mode == TunnelMode::Reverse {
                            let target_size = cfg.pool.size.max(1);
                            let (picked, healthy_count) = {
                                let mut guard = active_lock.write().await;
                                if let Some(ref mut pool) = *guard {
                                    pool.sessions.retain(|s| !s.mux.is_closed());
                                    let len = pool.sessions.len();
                                    if len == 0 {
                                        *guard = None;
                                        (None, 0)
                                    } else {
                                        let idx = probe_session_cursor % len;
                                        probe_session_cursor = idx.wrapping_add(1);
                                        let sess = pool.sessions[idx].clone();
                                        pool.kind = sess.endpoint.kind;
                                        pool.endpoint = sess.endpoint.clone();
                                        (Some(sess), len)
                                    }
                                } else {
                                    (None, 0)
                                }
                            };
                            metrics.set_pool_status(healthy_count, target_size).await;
                            if let Some(sess) = picked {
                                metrics
                                    .set_active_transport(Some(sess.endpoint.kind), Some(sess.endpoint.port))
                                    .await;
                                let probe_res = tokio::select! {
                                    _ = wait_shutdown(&mut rx) => {
                                        let _ = active_lock.write().await.take();
                                        break;
                                    }
                                    r = probe_existing_mux(
                                        &sess.mux,
                                        sess.endpoint.kind,
                                        sess.endpoint.port,
                                        &cfg.probe,
                                    ) => r,
                                };
                                let failed = match probe_res {
                                    Ok(res) => {
                                        let ok = res.ok;
                                        metrics.set_last_probe(res).await;
                                        !ok
                                    }
                                    Err(_) => {
                                        metrics.probes_fail.fetch_add(1, Ordering::Relaxed);
                                        true
                                    }
                                };
                                if failed {
                                    let remaining = {
                                        let mut guard = active_lock.write().await;
                                        if let Some(ref mut pool) = *guard {
                                            if let Some(pos) = pool.sessions.iter().position(|s| s.id == sess.id) {
                                                let dead = pool.sessions.remove(pos);
                                                retire_mux_client(dead.mux, shutdown_handle.clone());
                                            }
                                            let rem = pool.healthy_count();
                                            if rem == 0 {
                                                *guard = None;
                                            }
                                            rem
                                        } else {
                                            0
                                        }
                                    };
                                    metrics.set_pool_status(remaining, target_size).await;
                                    if remaining == 0 {
                                        metrics.set_active_transport(None, None).await;
                                        metrics.set_active_exit_host(None).await;
                                    }
                                }
                            } else {
                                metrics.set_active_transport(None, None).await;
                                metrics.set_active_exit_host(None).await;
                            }
                            continue;
                        }

                        let current = active_lock.read().await.clone();
                        let failed_gen = current.as_ref().map(|p| p.generation);

                        let needs_failover = match current {
                            None => {
                                consecutive_failures = cfg.probe.fail_threshold;
                                Some("no active session".to_string())
                            }
                            Some(ref pool) => {
                                let len = pool.sessions.len();
                                let start = if len > 0 { probe_session_cursor % len } else { 0 };
                                let picked = (0..len).find_map(|offset| {
                                    let idx = (start + offset) % len;
                                    let s = &pool.sessions[idx];
                                    if !s.mux.is_closed() {
                                        Some((idx, s.clone()))
                                    } else {
                                        None
                                    }
                                });
                                match picked {
                                    None => {
                                        consecutive_failures = cfg.probe.fail_threshold;
                                        Some(format!("{} pool exhausted", pool.kind))
                                    }
                                    Some((idx, sess)) => {
                                        probe_session_cursor = idx.wrapping_add(1);
                                        let probe_out = tokio::select! {
                                            _ = wait_shutdown(&mut rx) => {
                                                let _ = active_lock.write().await.take();
                                                break;
                                            }
                                            r = probe_existing_mux(
                                                &sess.mux,
                                                sess.endpoint.kind,
                                                sess.endpoint.port,
                                                &cfg.probe,
                                            ) => r,
                                        };
                                        match probe_out {
                                            Ok(res) => {
                                                let ok = res.ok;
                                                let cutoff = res.cutoff_at;
                                                let err = res.error.clone();
                                                metrics.set_last_probe(res).await;
                                                if ok {
                                                    consecutive_failures = 0;
                                                    maintain_pool_slots(
                                                        &cfg,
                                                        &psk,
                                                        pool,
                                                        &active_lock,
                                                        &failover_mutex,
                                                        &metrics,
                                                        &shutdown_handle,
                                                    )
                                                    .await;
                                                    None
                                                } else {
                                                    consecutive_failures += 1;
                                                    let detail = cutoff
                                                        .map(|c| format!("cutoff@{c}"))
                                                        .or(err)
                                                        .unwrap_or_else(|| "probe failed".to_string());
                                                    let (remaining_healthy, updated_pool) = {
                                                        let mut guard = active_lock.write().await;
                                                        if let Some(ref mut cur_pool) = *guard {
                                                            if cur_pool.generation == pool.generation {
                                                                if let Some(pos) = cur_pool.sessions.iter().position(|s| s.id == sess.id) {
                                                                    let dead = cur_pool.sessions.remove(pos);
                                                                    retire_mux_client(dead.mux, shutdown_handle.clone());
                                                                }
                                                                (cur_pool.healthy_count(), Some(cur_pool.clone()))
                                                            } else {
                                                                (cur_pool.healthy_count(), None)
                                                            }
                                                        } else {
                                                            (0, None)
                                                        }
                                                    };
                                                    metrics
                                                        .set_pool_status(remaining_healthy, cfg.pool.size.max(1))
                                                        .await;
                                                    tracing::warn!(
                                                        transport = %pool.kind,
                                                        slot = idx,
                                                        remaining_healthy,
                                                        failures = consecutive_failures,
                                                        threshold = cfg.probe.fail_threshold,
                                                        detail = %detail,
                                                        "sustained probe failed; retired session"
                                                    );
                                                    if should_failover_after_probe_failure(
                                                        cfg.pool.size.max(1),
                                                        remaining_healthy,
                                                        consecutive_failures,
                                                        cfg.probe.fail_threshold,
                                                    ) || (consecutive_failures >= cfg.probe.fail_threshold
                                                        && rest_of_pool_is_failing(updated_pool.as_ref(), &cfg.probe, &shutdown_handle).await)
                                                    {
                                                        Some(detail)
                                                    } else {
                                                        if let Some(ref p) = updated_pool {
                                                            maintain_pool_slots(
                                                                &cfg,
                                                                &psk,
                                                                p,
                                                                &active_lock,
                                                                &failover_mutex,
                                                                &metrics,
                                                                &shutdown_handle,
                                                            )
                                                            .await;
                                                        }
                                                        None
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                consecutive_failures += 1;
                                                metrics.probes_fail.fetch_add(1, Ordering::Relaxed);
                                                let (remaining_healthy, updated_pool) = {
                                                    let mut guard = active_lock.write().await;
                                                    if let Some(ref mut cur_pool) = *guard {
                                                        if cur_pool.generation == pool.generation {
                                                            if let Some(pos) = cur_pool.sessions.iter().position(|s| s.id == sess.id) {
                                                                let dead = cur_pool.sessions.remove(pos);
                                                                retire_mux_client(dead.mux, shutdown_handle.clone());
                                                            }
                                                            (cur_pool.healthy_count(), Some(cur_pool.clone()))
                                                        } else {
                                                            (cur_pool.healthy_count(), None)
                                                        }
                                                    } else {
                                                        (0, None)
                                                    }
                                                };
                                                metrics
                                                    .set_pool_status(remaining_healthy, cfg.pool.size.max(1))
                                                    .await;
                                                tracing::warn!(
                                                    transport = %pool.kind,
                                                    slot = idx,
                                                    remaining_healthy,
                                                    failures = consecutive_failures,
                                                    error = %e,
                                                    "probe stream error; retired session"
                                                );
                                                if should_failover_after_probe_failure(
                                                    cfg.pool.size.max(1),
                                                    remaining_healthy,
                                                    consecutive_failures,
                                                    cfg.probe.fail_threshold,
                                                ) || (consecutive_failures >= cfg.probe.fail_threshold
                                                    && rest_of_pool_is_failing(updated_pool.as_ref(), &cfg.probe, &shutdown_handle).await)
                                                {
                                                    Some(e.to_string())
                                                } else {
                                                    if let Some(ref p) = updated_pool {
                                                        maintain_pool_slots(
                                                            &cfg,
                                                            &psk,
                                                            p,
                                                            &active_lock,
                                                            &failover_mutex,
                                                            &metrics,
                                                            &shutdown_handle,
                                                        )
                                                        .await;
                                                    }
                                                    None
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        };

                        if let Some(reason) = needs_failover {
                            if perform_failover(
                                &active_lock,
                                &failover_mutex,
                                &generation_counter,
                                failed_gen,
                                &cfg,
                                &psk,
                                &metrics,
                                &shutdown_handle,
                                &reason,
                                false,
                            )
                            .await
                            .is_some()
                            {
                                consecutive_failures = 0;
                                probe_session_cursor = 0;
                            }
                        }
                    }
                }
            }
        });
    }

    // Background control-plane command handler
    {
        let live_cfg = Arc::clone(&live_cfg);
        let active_lock = Arc::clone(&active_lock);
        let failover_mutex = Arc::clone(&failover_mutex);
        let generation_counter = Arc::clone(&generation_counter);
        let metrics = Arc::clone(&metrics);
        let shutdown_handle = shutdown_rx.clone();
        let mut rx = shutdown_rx.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut rx) => {
                        break;
                    }
                    cmd = control_rx.recv() => {
                        let Some(cmd) = cmd else {
                            break;
                        };
                        let cfg = read_live_cfg(&live_cfg);
                        let cmd_fut = async {
                            match cmd {
                                ControlCommand::ProbeNow(reply) => {
                                    if cfg.mode == TunnelMode::Reverse {
                                        let current = active_lock.read().await.clone();
                                        let mut results = Vec::new();
                                        if let Some(pool) = current {
                                            let mut seen_eps = HashSet::new();
                                            for sess in pool.sessions.iter().filter(|s| !s.mux.is_closed()) {
                                                let key = (sess.endpoint.kind, sess.endpoint.port);
                                                if !seen_eps.insert(key) {
                                                    continue;
                                                }
                                                if let Ok(r) = probe_existing_mux(
                                                    &sess.mux,
                                                    sess.endpoint.kind,
                                                    sess.endpoint.port,
                                                    &cfg.probe,
                                                ).await {
                                                    results.push(r);
                                                }
                                            }
                                        }
                                        metrics.set_transport_results(results.clone()).await;
                                        let _ = reply.send(results);
                                    } else {
                                        let active_host = active_lock
                                            .read()
                                            .await
                                            .as_ref()
                                            .map(|p| p.exit_host.clone())
                                            .or_else(|| candidate_exit_hosts(&cfg).into_iter().next())
                                            .unwrap_or_default();
                                        let (transports, _) = effective_transports(&cfg, &psk, &metrics).await;
                                        let results = probe::probe_all_transports(
                                            &active_host,
                                            &transports,
                                            &psk,
                                            &cfg.probe,
                                            cfg.pool.split_send_size_bytes(),
                                        )
                                        .await;
                                        metrics.set_transport_results(results.clone()).await;
                                        let _ = reply.send(results);
                                    }
                                }
                                ControlCommand::SwitchTransport(target, reply) => {
                                    let res = handle_switch_transport(
                                        target,
                                        &active_lock,
                                        &failover_mutex,
                                        &generation_counter,
                                        &cfg,
                                        &psk,
                                        &metrics,
                                        &shutdown_handle,
                                    )
                                    .await;
                                    let _ = reply.send(res);
                                }
                                ControlCommand::RotatePool(reply) => {
                                    let res = handle_rotate_pool(
                                        &active_lock,
                                        &failover_mutex,
                                        &generation_counter,
                                        &cfg,
                                        &psk,
                                        &metrics,
                                        &shutdown_handle,
                                    )
                                    .await;
                                    let _ = reply.send(res);
                                }
                            }
                        };
                        tokio::select! {
                            _ = wait_shutdown(&mut rx) => break,
                            _ = cmd_fut => {}
                        }
                    }
                }
            }
        });
    }

    // Background 2-second RTT and throughput sampler
    {
        let metrics = Arc::clone(&metrics);
        let mut rx = shutdown_rx.clone();

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;

            let mut prev_tx = metrics.bytes_tx.load(Ordering::Relaxed);
            let mut prev_rx = metrics.bytes_rx.load(Ordering::Relaxed);
            let mut last_tick = tokio::time::Instant::now();

            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut rx) => {
                        break;
                    }
                    _ = ticker.tick() => {
                        let now = tokio::time::Instant::now();
                        let elapsed_ms = (now.duration_since(last_tick).as_millis() as u64).max(1);
                        last_tick = now;

                        let cur_tx = metrics.bytes_tx.load(Ordering::Relaxed);
                        let cur_rx = metrics.bytes_rx.load(Ordering::Relaxed);
                        let delta_tx = cur_tx.saturating_sub(prev_tx);
                        let delta_rx = cur_rx.saturating_sub(prev_rx);
                        prev_tx = cur_tx;
                        prev_rx = cur_rx;

                        let tx_kbps = delta_tx.saturating_mul(1000) / elapsed_ms / 1024;
                        let rx_kbps = delta_rx.saturating_mul(1000) / elapsed_ms / 1024;

                        metrics.record_sample_from_last_probe(tx_kbps, rx_kbps).await;
                    }
                }
            }
        });
    }

    // Built-in optional authenticated SOCKS5 listener
    let mut bound_socks5 = None;
    if cfg.socks5.enabled {
        let socks_addr = parse_bind_socket_addr(cfg.bind_ip.as_deref(), cfg.socks5.listen_port)?;
        let listener = TcpListener::bind(socks_addr).await?;
        let actual_socks = listener.local_addr()?;
        bound_socks5 = Some(actual_socks);

        let active_lock = Arc::clone(&active_lock);
        let failover_mutex = Arc::clone(&failover_mutex);
        let generation_counter = Arc::clone(&generation_counter);
        let live_cfg = Arc::clone(&live_cfg);
        let metrics = Arc::clone(&metrics);
        let client_conn_sem = Arc::clone(&client_conn_sem);
        let limiter = Arc::clone(&limiter);
        let shutdown_handle = shutdown_rx.clone();
        let mut rx = shutdown_rx.clone();

        tracing::info!(listen = %actual_socks, "entry built-in SOCKS5 listener ready");
        metrics
            .push_event(format!("built-in SOCKS5 listening on {actual_socks}"))
            .await;

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut rx) => break,
                    accept_res = listener.accept() => {
                        let (mut inbound, peer) = match accept_res {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::warn!(error = %e, "entry SOCKS5 accept error; retrying");
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                    _ = wait_shutdown(&mut rx) => break,
                                }
                                continue;
                            }
                        };
                        let Ok(permit) = Arc::clone(&client_conn_sem).try_acquire_owned() else {
                            metrics.rejected_conns.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(peer = %peer, "entry SOCKS5 connection limit reached; dropping");
                            continue;
                        };
                        let ip_guard = match limiter.try_acquire_conn(peer.ip()) {
                            Ok(g) => g,
                            Err(rej) => {
                                metrics.rejected_conns.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(peer = %peer, reason = %rej, "entry SOCKS5 connection rejected by [limits]");
                                continue;
                            }
                        };
                        let _ = inbound.set_nodelay(true);
                        let active_lock = Arc::clone(&active_lock);
                        let failover_mutex = Arc::clone(&failover_mutex);
                        let generation_counter = Arc::clone(&generation_counter);
                        let cfg = read_live_cfg(&live_cfg);
                        let metrics = Arc::clone(&metrics);
                        let limiter = Arc::clone(&limiter);
                        let shutdown_handle = shutdown_handle.clone();
                        let mut conn_shutdown = shutdown_handle.clone();

                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ip_guard = ip_guard;
                            let auth_pair = cfg
                                .socks5
                                .username
                                .as_deref()
                                .zip(cfg.socks5.password.as_deref());
                            let neg_res = tokio::select! {
                                _ = wait_shutdown(&mut conn_shutdown) => return,
                                res = tokio::time::timeout(
                                    Duration::from_secs(10),
                                    socks5::negotiate_socks5(&mut inbound, auth_pair),
                                ) => res,
                            };
                            let Ok(Ok((target_host, target_port))) = neg_res else {
                                return;
                            };

                            let Some((mut mux_stream, _)) = open_mux_stream_with_failover(
                                &active_lock,
                                &failover_mutex,
                                &generation_counter,
                                &cfg,
                                &psk,
                                &metrics,
                                &shutdown_handle,
                                &target_host,
                                target_port,
                                ForwardStreamKind::Socks5,
                            )
                            .await
                            else {
                                tracing::debug!(peer = %peer, host = %target_host, port = target_port, "no healthy mux stream for socks5");
                                let _ = socks5::send_socks5_reply(&mut inbound, 0x05).await;
                                return;
                            };

                            // Wait for Exit's 1-byte RFC 1928 connect status reply before telling the client.
                            let mut rep_buf = [0u8; 1];
                            let status_res = tokio::select! {
                                _ = wait_shutdown(&mut conn_shutdown) => return,
                                res = tokio::time::timeout(
                                    SOCKS5_UPSTREAM_STATUS_TIMEOUT,
                                    mux_stream.read_exact(&mut rep_buf),
                                ) => res,
                            };
                            let rep = match status_res {
                                Ok(Ok(_)) => rep_buf[0],
                                Ok(Err(e)) => {
                                    tracing::debug!(
                                        peer = %peer,
                                        host = %target_host,
                                        port = target_port,
                                        error = %e,
                                        "socks5 upstream status read failed"
                                    );
                                    let _ = socks5::send_socks5_reply(&mut inbound, 0x05).await;
                                    return;
                                }
                                Err(_) => {
                                    tracing::debug!(
                                        peer = %peer,
                                        host = %target_host,
                                        port = target_port,
                                        "socks5 upstream status timed out"
                                    );
                                    let _ = socks5::send_socks5_reply(&mut inbound, 0x04).await;
                                    return;
                                }
                            };

                            if socks5::send_socks5_reply(&mut inbound, rep).await.is_err() {
                                return;
                            }
                            if rep != 0x00 {
                                return;
                            }

                            let _conn_guard = ActiveConnGuard::new(Arc::clone(&metrics));
                            let mut limited_inbound = RateLimitedStream::new(inbound, limiter);
                            let mut counted_mux = CountingStream::new(mux_stream, Arc::clone(&metrics));
                            tokio::select! {
                                _ = copy_bidirectional_with_sizes(
                                    &mut limited_inbound,
                                    &mut counted_mux,
                                    COPY_BUF_SIZE,
                                    COPY_BUF_SIZE,
                                ) => {}
                                _ = wait_shutdown(&mut conn_shutdown) => {}
                            }
                        });
                    }
                }
            }
        });
    }

    let actual_socks5_port = bound_socks5
        .map(|a| a.port())
        .unwrap_or(cfg.socks5.listen_port);
    metrics
        .set_socks5_info(
            cfg.socks5.enabled,
            actual_socks5_port,
            cfg.socks5.username.is_some(),
        )
        .await;

    // Built-in optional authenticated HTTP / HTTPS CONNECT proxy listener
    let mut bound_http_proxy = None;
    if cfg.http_proxy.enabled {
        let http_addr = parse_bind_socket_addr(cfg.bind_ip.as_deref(), cfg.http_proxy.listen_port)?;
        let listener = TcpListener::bind(http_addr).await?;
        let actual_http = listener.local_addr()?;
        bound_http_proxy = Some(actual_http);

        let active_lock = Arc::clone(&active_lock);
        let failover_mutex = Arc::clone(&failover_mutex);
        let generation_counter = Arc::clone(&generation_counter);
        let live_cfg_http = Arc::clone(&live_cfg);
        let metrics = Arc::clone(&metrics);
        let client_conn_sem = Arc::clone(&client_conn_sem);
        let limiter = Arc::clone(&limiter);
        let shutdown_handle = shutdown_rx.clone();
        let mut rx = shutdown_rx.clone();

        tracing::info!(listen = %actual_http, "entry built-in HTTP proxy listener ready");
        metrics
            .push_event(format!("built-in HTTP proxy listening on {actual_http}"))
            .await;

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut rx) => break,
                    accept_res = listener.accept() => {
                        let (mut inbound, peer) = match accept_res {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::warn!(error = %e, "entry HTTP proxy accept error; retrying");
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                    _ = wait_shutdown(&mut rx) => break,
                                }
                                continue;
                            }
                        };
                        let Ok(permit) = Arc::clone(&client_conn_sem).try_acquire_owned() else {
                            metrics.rejected_conns.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(peer = %peer, "entry HTTP proxy connection limit reached; dropping");
                            continue;
                        };
                        let ip_guard = match limiter.try_acquire_conn(peer.ip()) {
                            Ok(g) => g,
                            Err(rej) => {
                                metrics.rejected_conns.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(peer = %peer, reason = %rej, "entry HTTP proxy rejected by [limits]");
                                let _ = http_proxy::send_http_proxy_error(&mut inbound, 429, "Too Many Requests").await;
                                continue;
                            }
                        };
                        let _ = inbound.set_nodelay(true);
                        let active_lock = Arc::clone(&active_lock);
                        let failover_mutex = Arc::clone(&failover_mutex);
                        let generation_counter = Arc::clone(&generation_counter);
                        let cfg = read_live_cfg(&live_cfg_http);
                        let metrics = Arc::clone(&metrics);
                        let limiter = Arc::clone(&limiter);
                        let shutdown_handle = shutdown_handle.clone();
                        let mut conn_shutdown = shutdown_handle.clone();

                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ip_guard = ip_guard;
                            let auth_pair = cfg
                                .http_proxy
                                .username
                                .as_deref()
                                .zip(cfg.http_proxy.password.as_deref());
                            let req_res = tokio::select! {
                                _ = wait_shutdown(&mut conn_shutdown) => return,
                                res = http_proxy::negotiate_http_proxy(&mut inbound, auth_pair) => res,
                            };
                            let req = match req_res {
                                Ok(r) => r,
                                Err(e) => {
                                    tracing::debug!(peer = %peer, error = %e, "HTTP proxy negotiation failed");
                                    return;
                                }
                            };
                            let (target_host, target_port) = match &req {
                                HttpProxyRequest::Connect { target_host, target_port, .. }
                                | HttpProxyRequest::PlainHttp { target_host, target_port, .. } => {
                                    (target_host.clone(), *target_port)
                                }
                            };

                            let Some((mut mux_stream, _gen)) = open_mux_stream_with_failover(
                                &active_lock,
                                &failover_mutex,
                                &generation_counter,
                                &cfg,
                                &psk,
                                &metrics,
                                &shutdown_handle,
                                &target_host,
                                target_port,
                                ForwardStreamKind::Socks5,
                            )
                            .await
                            else {
                                let _ = http_proxy::send_http_proxy_error(&mut inbound, 502, "Bad Gateway").await;
                                return;
                            };

                            let mut status_byte = [0u8; 1];
                            let status_res = tokio::select! {
                                _ = wait_shutdown(&mut conn_shutdown) => return,
                                res = tokio::time::timeout(
                                    SOCKS5_UPSTREAM_STATUS_TIMEOUT,
                                    mux_stream.read_exact(&mut status_byte),
                                ) => res,
                            };
                            let rep = match status_res {
                                Ok(Ok(_)) => status_byte[0],
                                _ => {
                                    let _ = http_proxy::send_http_proxy_error(&mut inbound, 502, "Bad Gateway").await;
                                    return;
                                }
                            };

                            if rep != 0x00 {
                                let (code, reason) = http_proxy::http_status_for_exit_reply(rep);
                                let _ = http_proxy::send_http_proxy_error(&mut inbound, code, reason).await;
                                return;
                            }

                            let _conn_guard = ActiveConnGuard::new(Arc::clone(&metrics));
                            let mut counted_mux = CountingStream::new(mux_stream, Arc::clone(&metrics));

                            match req {
                                HttpProxyRequest::Connect { trailing_bytes, .. } => {
                                    if http_proxy::send_http_connect_established(&mut inbound).await.is_err() {
                                        return;
                                    }
                                    // Bytes the client sent along with its CONNECT headers.
                                    limiter.record_bytes(trailing_bytes.len() as u64);
                                    if !trailing_bytes.is_empty()
                                        && (counted_mux.write_all(&trailing_bytes).await.is_err()
                                            || counted_mux.flush().await.is_err())
                                    {
                                        return;
                                    }
                                }
                                HttpProxyRequest::PlainHttp { rewritten_head, trailing_bytes, .. } => {
                                    limiter.record_bytes((rewritten_head.len() + trailing_bytes.len()) as u64);
                                    if counted_mux.write_all(&rewritten_head).await.is_err() {
                                        return;
                                    }
                                    if !trailing_bytes.is_empty()
                                        && counted_mux.write_all(&trailing_bytes).await.is_err()
                                    {
                                        return;
                                    }
                                    if counted_mux.flush().await.is_err() {
                                        return;
                                    }
                                }
                            }

                            let mut limited_inbound = RateLimitedStream::new(inbound, limiter);
                            tokio::select! {
                                _ = copy_bidirectional_with_sizes(
                                    &mut limited_inbound,
                                    &mut counted_mux,
                                    COPY_BUF_SIZE,
                                    COPY_BUF_SIZE,
                                ) => {}
                                _ = wait_shutdown(&mut conn_shutdown) => {}
                            }
                        });
                    }
                }
            }
        });
    }

    let actual_http_proxy_port = bound_http_proxy
        .map(|a| a.port())
        .unwrap_or(cfg.http_proxy.listen_port);
    metrics
        .set_http_proxy_info(
            cfg.http_proxy.enabled,
            actual_http_proxy_port,
            cfg.http_proxy.username.is_some(),
        )
        .await;

    let forward_ctx = ForwardSpawnCtx {
        active_lock: Arc::clone(&active_lock),
        failover_mutex: Arc::clone(&failover_mutex),
        generation_counter: Arc::clone(&generation_counter),
        live_cfg: Arc::clone(&live_cfg),
        psk,
        metrics: Arc::clone(&metrics),
        client_conn_sem: Arc::clone(&client_conn_sem),
        limiter: Arc::clone(&limiter),
        shutdown_rx: shutdown_rx.clone(),
    };

    // Bind local forward rules (TCP and/or UDP) via the reloadable registry
    let mut bound_forwards = Vec::new();
    let mut bound_udp_forwards = Vec::new();
    let mut actual_forwards = Vec::with_capacity(cfg.forwards.len());
    let mut initial_registry = HashMap::new();
    for rule in &cfg.forwards {
        let handle = spawn_forward_rule(&forward_ctx, cfg.bind_ip.as_deref(), rule).await?;
        if let Some(addr) = handle.tcp_addr {
            bound_forwards.push((rule.target_port, addr));
        }
        if let Some(addr) = handle.udp_addr {
            bound_udp_forwards.push((rule.target_port, addr));
        }
        actual_forwards.push(handle.resolved.clone());
        initial_registry.insert(ForwardKey::from_rule(rule), handle);
    }
    metrics.set_forwards(actual_forwards).await;

    Ok(EntryHandle {
        bound_forwards,
        bound_udp_forwards,
        bound_socks5,
        bound_http_proxy,
        bound_reverse_transports,
        metrics_addr,
        metrics,
        control_tx,
        limiter,
        startup_cfg: cfg,
        live_cfg,
        forward_registry: Arc::new(Mutex::new(initial_registry)),
        forward_ctx,
        shutdown_tx,
    })
}

async fn spawn_forward_rule(
    ctx: &ForwardSpawnCtx,
    bind_ip: Option<&str>,
    rule: &ForwardRule,
) -> Result<ForwardRuleHandle> {
    let mut resolved_rule = rule.clone();
    let listen_addr = parse_bind_socket_addr(bind_ip, rule.listen_port)?;
    let mut tcp_listener = None;
    let mut udp_listener = None;

    // Bind everything before spawning, so a failed half of a `both` rule leaves nothing running.
    if matches!(rule.proto, ForwardProto::Tcp | ForwardProto::Both) {
        let listener = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("failed binding TCP forward on {listen_addr}"))?;
        resolved_rule.listen_port = listener.local_addr()?.port();
        tcp_listener = Some(listener);
    }
    if matches!(rule.proto, ForwardProto::Udp | ForwardProto::Both) {
        let socket = UdpSocket::bind(listen_addr)
            .await
            .with_context(|| format!("failed binding UDP forward on {listen_addr}"))?;
        if resolved_rule.listen_port == 0 {
            resolved_rule.listen_port = socket.local_addr()?.port();
        }
        udp_listener = Some(socket);
    }

    let mut tasks = Vec::new();
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut tcp_addr = None;
    let mut udp_addr = None;

    if let Some(listener) = tcp_listener {
        let bound_addr = listener.local_addr()?;
        tcp_addr = Some(bound_addr);

        let rule = rule.clone();
        let active_lock = Arc::clone(&ctx.active_lock);
        let failover_mutex = Arc::clone(&ctx.failover_mutex);
        let generation_counter = Arc::clone(&ctx.generation_counter);
        let live_cfg = Arc::clone(&ctx.live_cfg);
        let psk = ctx.psk;
        let metrics = Arc::clone(&ctx.metrics);
        let client_conn_sem = Arc::clone(&ctx.client_conn_sem);
        let limiter = Arc::clone(&ctx.limiter);
        let shutdown_handle = ctx.shutdown_rx.clone();
        let mut rx = ctx.shutdown_rx.clone();
        let mut rule_rx = stop_rx.clone();

        tracing::info!(
            listen = %bound_addr,
            target_host = %rule.target_host,
            target_port = rule.target_port,
            proto = "tcp",
            "entry forward listener ready"
        );

        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut rx) => break,
                    _ = wait_shutdown(&mut rule_rx) => break,
                    accept_res = listener.accept() => {
                        let (inbound, peer) = match accept_res {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::warn!(
                                    listen = %bound_addr,
                                    error = %e,
                                    "entry TCP forward accept error; retrying"
                                );
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                    _ = wait_shutdown(&mut rx) => break,
                                    _ = wait_shutdown(&mut rule_rx) => break,
                                }
                                continue;
                            }
                        };
                        let Ok(permit) = Arc::clone(&client_conn_sem).try_acquire_owned() else {
                            metrics.rejected_conns.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(
                                peer = %peer,
                                listen = %bound_addr,
                                "entry TCP forward connection limit reached; dropping"
                            );
                            continue;
                        };
                        let ip_guard = match limiter.try_acquire_conn(peer.ip()) {
                            Ok(g) => g,
                            Err(rej) => {
                                metrics.rejected_conns.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(
                                    peer = %peer,
                                    listen = %bound_addr,
                                    reason = %rej,
                                    "entry TCP forward rejected by [limits]"
                                );
                                continue;
                            }
                        };
                        let _ = inbound.set_nodelay(true);
                        let active_lock = Arc::clone(&active_lock);
                        let failover_mutex = Arc::clone(&failover_mutex);
                        let generation_counter = Arc::clone(&generation_counter);
                        let cfg = read_live_cfg(&live_cfg);
                        let metrics = Arc::clone(&metrics);
                        let limiter = Arc::clone(&limiter);
                        let target_host = rule.target_host.clone();
                        let target_port = rule.target_port;
                        let shutdown_handle = shutdown_handle.clone();
                        let mut conn_shutdown = shutdown_handle.clone();

                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ip_guard = ip_guard;
                            let Some((mux_stream, _gen)) = open_mux_stream_with_failover(
                                &active_lock,
                                &failover_mutex,
                                &generation_counter,
                                &cfg,
                                &psk,
                                &metrics,
                                &shutdown_handle,
                                &target_host,
                                target_port,
                                ForwardStreamKind::Tcp,
                            )
                            .await
                            else {
                                tracing::debug!(peer = %peer, "no healthy mux stream for entry forward");
                                return;
                            };

                            let _conn_guard = ActiveConnGuard::new(Arc::clone(&metrics));
                            let mut limited_inbound = RateLimitedStream::new(inbound, limiter);
                            let mut counted_mux = CountingStream::new(mux_stream, Arc::clone(&metrics));
                            tokio::select! {
                                _ = copy_bidirectional_with_sizes(
                                    &mut limited_inbound,
                                    &mut counted_mux,
                                    COPY_BUF_SIZE,
                                    COPY_BUF_SIZE,
                                ) => {}
                                _ = wait_shutdown(&mut conn_shutdown) => {}
                            }
                        });
                    }
                }
            }
        }));
    }

    if let Some(socket) = udp_listener {
        let bound_udp_addr = socket.local_addr()?;
        let mut udp_socket = Arc::new(socket);
        udp_addr = Some(bound_udp_addr);

        let rule = rule.clone();
        let active_lock = Arc::clone(&ctx.active_lock);
        let failover_mutex = Arc::clone(&ctx.failover_mutex);
        let generation_counter = Arc::clone(&ctx.generation_counter);
        let live_cfg = Arc::clone(&ctx.live_cfg);
        let psk = ctx.psk;
        let metrics = Arc::clone(&ctx.metrics);
        let limiter = Arc::clone(&ctx.limiter);
        let shutdown_handle = ctx.shutdown_rx.clone();
        let mut rx = ctx.shutdown_rx.clone();
        let mut rule_rx = stop_rx;

        tracing::info!(
            listen = %bound_udp_addr,
            target_host = %rule.target_host,
            target_port = rule.target_port,
            proto = "udp",
            "entry udp forward listener ready"
        );

        tasks.push(tokio::spawn(async move {
            let peers: Arc<std::sync::Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
                Arc::new(std::sync::Mutex::new(HashMap::new()));
            let mut buf = vec![0u8; MAX_UDP_PAYLOAD];

            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut rx) => break,
                    _ = wait_shutdown(&mut rule_rx) => break,
                    recv_res = udp_socket.recv_from(&mut buf) => {
                        let (n, peer) = match recv_res {
                            Ok(res) => res,
                            Err(e) => {
                                if e.kind() == std::io::ErrorKind::ConnectionReset
                                    || e.kind() == std::io::ErrorKind::Interrupted
                                    || e.kind() == std::io::ErrorKind::WouldBlock
                                {
                                    continue;
                                }
                                tracing::warn!(
                                    listen = %bound_udp_addr,
                                    error = %e,
                                    "entry UDP forward receive error; retrying"
                                );
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                    _ = wait_shutdown(&mut rx) => break,
                                    _ = wait_shutdown(&mut rule_rx) => break,
                                }
                                continue;
                            }
                        };

                        let mut datagram = buf[..n].to_vec();
                        let existing_tx = {
                            let guard = peers
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            guard.get(&peer).cloned()
                        };

                        if let Some(tx) = existing_tx {
                            match tx.try_send(datagram) {
                                Ok(()) => continue,
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    continue;
                                }
                                Err(mpsc::error::TrySendError::Closed(recovered)) => {
                                    datagram = recovered;
                                }
                            }
                        }

                        // Each client address (IP and port) counts as one connection for [limits].
                        let ip_guard = match limiter.try_acquire_conn(peer.ip()) {
                            Ok(g) => g,
                            Err(rej) => {
                                tracing::debug!(
                                    peer = %peer,
                                    listen = %bound_udp_addr,
                                    reason = %rej,
                                    "entry UDP forward rejected by [limits]"
                                );
                                continue;
                            }
                        };

                        let (tx, mut peer_rx) = {
                            let mut guard = peers
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            if guard.len() >= MAX_UDP_PEERS && !guard.contains_key(&peer) {
                                guard.retain(|_, sender| !sender.is_closed());
                                if guard.len() >= MAX_UDP_PEERS {
                                    tracing::warn!(limit = MAX_UDP_PEERS, "UDP NAT table full; dropping new peer");
                                    continue;
                                }
                            }
                            let (tx, peer_rx) = mpsc::channel::<Vec<u8>>(64);
                            let _ = tx.try_send(datagram);
                            guard.insert(peer, tx.clone());
                            (tx, peer_rx)
                        };

                        let peers = Arc::clone(&peers);
                        // Weak until the tunnel stream is open, so a removed rule can free its port.
                        let udp_socket = Arc::downgrade(&udp_socket);
                        let active_lock = Arc::clone(&active_lock);
                        let failover_mutex = Arc::clone(&failover_mutex);
                        let generation_counter = Arc::clone(&generation_counter);
                        let cfg = read_live_cfg(&live_cfg);
                        let metrics = Arc::clone(&metrics);
                        let target_host = rule.target_host.clone();
                        let target_port = rule.target_port;
                        let shutdown_handle = shutdown_handle.clone();
                        let mut peer_shutdown = shutdown_handle.clone();
                        let mut peer_rule_rx = rule_rx.clone();
                        let mut c2s_throttle = DatagramThrottle::new(Arc::clone(&limiter));
                        let mut s2c_throttle = DatagramThrottle::new(Arc::clone(&limiter));

                        tokio::spawn(async move {
                            let _ip_guard = ip_guard;
                            let _peer_guard = UdpPeerGuard {
                                peers,
                                peer,
                                tx,
                            };

                            let Some((mux_stream, _session_gen)) = open_mux_stream_with_failover(
                                &active_lock,
                                &failover_mutex,
                                &generation_counter,
                                &cfg,
                                &psk,
                                &metrics,
                                &shutdown_handle,
                                &target_host,
                                target_port,
                                ForwardStreamKind::Udp,
                            )
                            .await
                            else {
                                tracing::debug!(peer = %peer, "no healthy mux stream for entry udp forward");
                                return;
                            };
                            let Some(sock_rx) = udp_socket.upgrade() else {
                                return;
                            };

                            let _conn_guard = ActiveConnGuard::new(Arc::clone(&metrics));

                            let (mut mux_r, mut mux_w) = tokio::io::split(mux_stream);
                            let start = tokio::time::Instant::now();
                            let last_activity_ms = Arc::new(AtomicU64::new(0));
                            let last_c2s = Arc::clone(&last_activity_ms);
                            let last_s2c = Arc::clone(&last_activity_ms);
                            let metrics_tx = Arc::clone(&metrics);
                            let metrics_rx = Arc::clone(&metrics);

                            let c2s = async move {
                                while let Some(pkt) = peer_rx.recv().await {
                                    last_c2s.store(
                                        start.elapsed().as_millis() as u64,
                                        Ordering::Relaxed,
                                    );
                                    let len = pkt.len() as u64;
                                    c2s_throttle.admit(pkt.len()).await;
                                    if write_udp_frame(&mut mux_w, &pkt).await.is_err() {
                                        break;
                                    }
                                    metrics_tx.bytes_tx.fetch_add(len, Ordering::Relaxed);
                                }
                            };

                            let s2c = async move {
                                let mut frame_buf = Vec::with_capacity(2048);
                                while let Ok(n) = read_udp_frame(&mut mux_r, &mut frame_buf).await {
                                    s2c_throttle.admit(n).await;
                                    // One undeliverable datagram is packet loss, not the end of
                                    // the flow; the idle timer ends a flow that stays broken.
                                    if let Err(e) = sock_rx.send_to(&frame_buf[..n], peer).await {
                                        tracing::debug!(peer = %peer, error = %e, "entry udp send_to failed");
                                        continue;
                                    }
                                    last_s2c.store(
                                        start.elapsed().as_millis() as u64,
                                        Ordering::Relaxed,
                                    );
                                    metrics_rx.bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
                                }
                            };

                            let idle_fut = async move {
                                const IDLE_MS: u64 = 60_000;
                                loop {
                                    let last = last_activity_ms.load(Ordering::Relaxed);
                                    let elapsed = start.elapsed().as_millis() as u64;
                                    let since = elapsed.saturating_sub(last);
                                    if since >= IDLE_MS {
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(IDLE_MS - since)).await;
                                }
                            };

                            tokio::select! {
                                _ = c2s => {}
                                _ = s2c => {}
                                _ = idle_fut => {}
                                _ = wait_shutdown(&mut peer_shutdown) => {}
                                _ = wait_shutdown(&mut peer_rule_rx) => {}
                            }
                        });
                    }
                }
            }

            peers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();

            // Finish only when the port is really free: flows drop their socket handle on stop.
            while let Err(shared) = Arc::try_unwrap(udp_socket) {
                udp_socket = shared;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }));
    }

    Ok(ForwardRuleHandle {
        stop_tx,
        resolved: resolved_rule,
        tcp_addr,
        udp_addr,
        tasks,
    })
}

#[cfg(test)]
mod failover_gate_tests {
    use super::should_failover_after_probe_failure as gate;

    #[test]
    fn isolated_session_failure_does_not_fail_over_healthy_pool() {
        assert!(!gate(16, 15, 1, 2));
        assert!(!gate(16, 15, 2, 2));
        assert!(!gate(16, 14, 2, 2));
        assert!(!gate(16, 9, 2, 2));
    }

    #[test]
    fn half_pool_loss_after_threshold_triggers_failover() {
        assert!(!gate(16, 8, 1, 2));
        assert!(gate(16, 8, 2, 2));
        assert!(gate(16, 0, 0, 2));
        assert!(gate(2, 1, 1, 1));
        assert!(gate(1, 0, 0, 1));
    }

    #[test]
    fn prolonged_failure_streak_fails_over_even_if_refills_succeed() {
        assert!(!gate(16, 15, 7, 2));
        assert!(gate(16, 15, 8, 2));
        assert!(!gate(16, 15, 3, 1));
        assert!(gate(16, 15, 4, 1));
    }
}

#[cfg(test)]
mod full_pool_tests {
    use super::*;
    use crate::config::Role;
    use crate::engine::exit;

    fn node_cfg(role: &str, psk: &str, port: u16, target: u16) -> Config {
        toml::from_str(&format!(
            r#"
            role = "{role}"
            psk = "{psk}"
            exit_host = "127.0.0.1"
            metrics_addr = "127.0.0.1:0"
            [[transports]]
            kind = "tcp-mux"
            port = {port}
            [[forwards]]
            listen_port = 0
            target_host = "127.0.0.1"
            target_port = {target}
            proto = "tcp"
            [pool]
            size = 1
            [probe]
            interval_secs = 1
            frames = 4
            fail_threshold = 1
            "#
        ))
        .unwrap()
    }

    async fn hello_server() -> u16 {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = target.accept().await {
                let _ = sock.write_all(b"hello").await;
            }
        });
        port
    }

    async fn expect_hello(forward: SocketAddr) {
        let mut sock = tokio::net::TcpStream::connect(forward).await.unwrap();
        let mut buf = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(8), sock.read_exact(&mut buf))
            .await
            .expect("no reply through a full pool")
            .expect("connection refused by a full pool");
        assert_eq!(&buf, b"hello");
    }

    async fn sessions(entry: &EntryHandle) -> Vec<PooledSession> {
        let guard = entry.forward_ctx.active_lock.read().await;
        guard
            .as_ref()
            .map(|p| p.sessions.clone())
            .unwrap_or_default()
    }

    /// Waits for the first session and takes every user stream it has.
    async fn fill_first_session(entry: &EntryHandle) -> (PooledSession, Vec<MuxStream>) {
        while sessions(entry).await.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let first = sessions(entry).await[0].clone();
        let mut held = Vec::new();
        while held.len() < SOFT_MAX_STREAMS {
            held.push(first.mux.open_probe_stream().await.unwrap());
        }
        (first, held)
    }

    /// Passes the first tunnel session on, then refuses new ones.
    async fn one_session_relay(exit_port: u16) -> u16 {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut a, _) = relay.accept().await.unwrap();
            drop(relay);
            let mut b = tokio::net::TcpStream::connect(("127.0.0.1", exit_port))
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
        });
        port
    }

    /// Its peer never answers, so yamux opens no more streams after the 256 taken here.
    async fn stalled_session(
        endpoint: &TransportEndpoint,
    ) -> (PooledSession, (tokio::io::DuplexStream, Vec<MuxStream>)) {
        let (client, silent_peer) = tokio::io::duplex(1 << 20);
        let session = PooledSession {
            id: next_session_id(),
            mux: MuxClient::spawn(Box::new(client), None),
            endpoint: endpoint.clone(),
            created_at: Instant::now(),
        };
        let mut stuck = Vec::new();
        for _ in 0..256 {
            stuck.push(session.mux.open_probe_stream().await.unwrap());
        }
        (session, (silent_peer, stuck))
    }

    /// An added session that does not work says nothing about the full ones next to it.
    #[tokio::test]
    async fn full_pool_is_kept_when_the_added_session_fails() {
        let target_port = hello_server().await;
        let psk = crate::config::generate_psk_hex();
        let exit = exit::start_exit(node_cfg("exit", &psk, 0, target_port))
            .await
            .unwrap();
        let relay_port = one_session_relay(exit.bound_transports[0].port).await;
        let mut cfg = node_cfg("entry", &psk, relay_port, target_port);
        cfg.probe.interval_secs = 60;
        let entry = start_entry(cfg).await.unwrap();
        let (first, held) = fill_first_session(&entry).await;
        let (stalled, _peer) = stalled_session(&first.endpoint).await;
        let forward = entry.bound_forwards[0].1;

        // The client finds the pool full and waits here to grow it; the bad session comes first.
        let gate = entry.forward_ctx.failover_mutex.lock().await;
        let mut refused = tokio::net::TcpStream::connect(forward).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let lock = &entry.forward_ctx.active_lock;
        lock.write().await.as_mut().unwrap().sessions.push(stalled);
        drop(gate);

        let got = tokio::time::timeout(Duration::from_secs(12), refused.read(&mut [0u8; 1])).await;
        assert!(matches!(got, Ok(Ok(0) | Err(_))), "got: {got:?}");
        let kept = sessions(&entry).await;
        assert!(kept.iter().any(|s| s.id == first.id), "full pool dropped");

        drop(held);
        expect_hello(forward).await;
        assert_eq!(entry.metrics.failovers_total.load(Ordering::Relaxed), 0);
        entry.shutdown();
        exit.shutdown();
    }

    /// With nowhere else to go, the working sessions must stay and serve again when streams free up.
    #[tokio::test]
    async fn full_pool_is_kept_when_no_transport_takes_new_sessions() {
        let target_port = hello_server().await;
        let psk = crate::config::generate_psk_hex();
        let exit = exit::start_exit(node_cfg("exit", &psk, 0, target_port))
            .await
            .unwrap();
        let relay_port = one_session_relay(exit.bound_transports[0].port).await;
        let mut cfg = node_cfg("entry", &psk, relay_port, target_port);
        cfg.probe.interval_secs = 60;
        let entry = start_entry(cfg).await.unwrap();
        let (first, held) = fill_first_session(&entry).await;
        let forward = entry.bound_forwards[0].1;

        let mut refused = tokio::net::TcpStream::connect(forward).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(8), refused.read(&mut [0u8; 1])).await;
        assert!(matches!(got, Ok(Ok(0) | Err(_))), "got: {got:?}");
        assert_eq!(sessions(&entry).await[0].id, first.id);

        drop(held);
        expect_hello(forward).await;
        entry.shutdown();
        exit.shutdown();
    }

    /// One full and one stalled session: the client needs a new session, not endless retries.
    #[tokio::test]
    async fn full_and_stalled_sessions_still_get_a_new_one() {
        let target_port = hello_server().await;
        let psk = crate::config::generate_psk_hex();
        let exit = exit::start_exit(node_cfg("exit", &psk, 0, target_port))
            .await
            .unwrap();
        let mut cfg = node_cfg("entry", &psk, exit.bound_transports[0].port, target_port);
        cfg.probe.interval_secs = 60;
        let entry = start_entry(cfg).await.unwrap();
        let (first, _held) = fill_first_session(&entry).await;

        let (stalled, _peer) = stalled_session(&first.endpoint).await;
        let lock = &entry.forward_ctx.active_lock;
        lock.write().await.as_mut().unwrap().sessions.push(stalled);

        expect_hello(entry.bound_forwards[0].1).await;
        assert_eq!(sessions(&entry).await.len(), 3);
        assert_eq!(entry.metrics.failovers_total.load(Ordering::Relaxed), 0);

        // If others fill the new session first, the client must not go back to the stalled one.
        let mut _taken = Vec::new();
        let added = sessions(&entry).await[2].clone();
        while _taken.len() < SOFT_MAX_STREAMS {
            _taken.push(added.mux.open_probe_stream().await.unwrap());
        }
        let started = Instant::now();
        let tried: HashSet<u64> = sessions(&entry).await.iter().map(|s| s.id).collect();
        let ctx = &entry.forward_ctx;
        let cfg = read_live_cfg(&ctx.live_cfg);
        let growth = grow_full_pool(
            &tried,
            &ctx.active_lock,
            &ctx.failover_mutex,
            &cfg,
            &ctx.psk,
            &ctx.metrics,
        );
        let Growth::Ready(offered) = growth.await else {
            panic!("the pool did not grow");
        };
        assert!(offered.sessions.iter().all(|s| !tried.contains(&s.id)));
        assert_eq!(offered.sessions.len(), 1);
        assert!(started.elapsed() < Duration::from_secs(3));
        entry.shutdown();
        exit.shutdown();
    }

    #[derive(Clone, Copy)]
    enum AfterLogin {
        Cut,
        Freeze,
    }

    /// Passes the first tunnel session on. Later ones may log in and are then cut or frozen.
    /// Also returns the number of those.
    async fn login_only_relay(exit_port: u16, then: AfterLogin) -> (u16, Arc<AtomicUsize>) {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        let later = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&later);
        tokio::spawn(async move {
            let mut first = true;
            while let Ok((mut a, _)) = relay.accept().await {
                let pass_all = std::mem::replace(&mut first, false);
                if !pass_all {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                tokio::spawn(async move {
                    let mut b = tokio::net::TcpStream::connect(("127.0.0.1", exit_port))
                        .await
                        .unwrap();
                    if pass_all {
                        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                        return;
                    }
                    let mut buf = [0u8; 512];
                    for step in 0..3 {
                        let (from, to) = if step == 1 {
                            (&mut b, &mut a)
                        } else {
                            (&mut a, &mut b)
                        };
                        let n = from.read(&mut buf).await.unwrap_or(0);
                        let _ = to.write_all(&buf[..n]).await;
                    }
                    if matches!(then, AfterLogin::Freeze) {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                });
            }
        });
        (port, later)
    }

    /// Sessions that log in but carry nothing must not reach users, fill the pool or block the
    /// move to a transport that works.
    async fn many_clients_with_login_only_sessions(then: AfterLogin) {
        let target_port = hello_server().await;
        let psk = crate::config::generate_psk_hex();
        let mut exit_cfg = node_cfg("exit", &psk, 0, target_port);
        let mut ws = exit_cfg.transports[0].clone();
        ws.kind = TransportKind::WsMux;
        exit_cfg.transports.push(ws);
        let exit = exit::start_exit(exit_cfg).await.unwrap();
        let (relay_port, bad) = login_only_relay(exit.bound_transports[0].port, then).await;
        let mut cfg = node_cfg("entry", &psk, relay_port, target_port);
        cfg.probe.interval_secs = 60;
        // As long as the cooldown, so that a cooldown from before a slow probe is over after it.
        cfg.probe.timeout_secs = FAILOVER_ALL_FAILED_COOLDOWN.as_secs();
        let entry = start_entry(cfg.clone()).await.unwrap();
        let (first, held) = fill_first_session(&entry).await;
        let forward = entry.bound_forwards[0].1;

        // No other transport yet: clients are refused soon and the full session stays.
        let refused = (0..70).map(|_| async move {
            let mut sock = tokio::net::TcpStream::connect(forward).await.unwrap();
            let mut buf = [0u8; 1];
            let got = tokio::time::timeout(Duration::from_secs(10), sock.read(&mut buf)).await;
            assert!(matches!(got, Ok(Ok(0) | Err(_))), "got: {got:?}");
        });
        futures::future::join_all(refused).await;
        let ids: Vec<u64> = sessions(&entry).await.iter().map(|s| s.id).collect();
        assert_eq!(
            ids,
            [first.id],
            "sessions that carry nothing are in the pool"
        );
        let dials = bad.load(Ordering::Relaxed);
        assert!(dials <= 6, "{dials} dials for one full pool");

        // Nothing worked a moment ago, so the next client is refused without another try.
        let mut next = tokio::net::TcpStream::connect(forward).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(1), next.read(&mut [0u8; 1])).await;
        assert!(matches!(got, Ok(Ok(0) | Err(_))), "no cooldown: {got:?}");
        assert_eq!(bad.load(Ordering::Relaxed), dials);

        cfg.transports.push(exit.bound_transports[1].clone());
        entry.reload_config(cfg).await.unwrap();
        tokio::time::sleep(FAILOVER_ALL_FAILED_COOLDOWN).await;
        futures::future::join_all((0..70).map(|_| expect_hello(forward))).await;
        let snap = entry.metrics.snapshot().await;
        assert_eq!(snap.active_transport, Some(TransportKind::WsMux));
        assert_eq!(snap.failovers_total, 1);
        assert!(!first.mux.is_closed(), "streams in use were cut");
        drop(held);
        entry.shutdown();
        exit.shutdown();
    }

    #[tokio::test]
    async fn sessions_cut_after_login_do_not_block_a_failover() {
        many_clients_with_login_only_sessions(AfterLogin::Cut).await;
    }

    #[tokio::test]
    async fn sessions_frozen_after_login_do_not_block_a_failover() {
        many_clients_with_login_only_sessions(AfterLogin::Freeze).await;
    }

    /// If the path refuses new sessions, a full pool must still move to a transport that works.
    #[tokio::test]
    async fn full_pool_that_cannot_grow_moves_to_another_transport() {
        let target_port = hello_server().await;
        let psk = crate::config::generate_psk_hex();
        let mut exit_cfg = node_cfg("exit", &psk, 0, target_port);
        let mut ws = exit_cfg.transports[0].clone();
        ws.kind = TransportKind::WsMux;
        exit_cfg.transports.push(ws);
        let exit = exit::start_exit(exit_cfg).await.unwrap();

        let relay_port = one_session_relay(exit.bound_transports[0].port).await;
        let mut cfg = node_cfg("entry", &psk, relay_port, target_port);
        cfg.probe.interval_secs = 60;
        let entry = start_entry(cfg.clone()).await.unwrap();
        let (first, held) = fill_first_session(&entry).await;
        cfg.transports.push(exit.bound_transports[1].clone());
        entry.reload_config(cfg).await.unwrap();

        let forward = entry.bound_forwards[0].1;
        futures::future::join_all((0..8).map(|_| expect_hello(forward))).await;
        let snap = entry.metrics.snapshot().await;
        assert_eq!(snap.active_transport, Some(TransportKind::WsMux));
        assert_eq!(snap.failovers_total, 1);
        assert!(!first.mux.is_closed(), "streams in use were cut");
        drop(held);
        entry.shutdown();
        exit.shutdown();
    }

    /// A pool with no free streams is busy, not broken: it must get another session instead of a
    /// failover, and give the session back when the load is gone.
    #[tokio::test]
    async fn full_pool_grows_instead_of_failing_over() {
        let target_port = hello_server().await;
        let psk = crate::config::generate_psk_hex();
        let exit = exit::start_exit(node_cfg("exit", &psk, 0, target_port))
            .await
            .unwrap();
        let tunnel_port = exit.bound_transports[0].port;
        let cfg = node_cfg("entry", &psk, tunnel_port, target_port);
        assert_eq!(cfg.role, Role::Entry);
        let entry = start_entry(cfg).await.unwrap();
        let (first, held) = fill_first_session(&entry).await;
        let forward = entry.bound_forwards[0].1;
        futures::future::join_all((0..8).map(|_| expect_hello(forward))).await;

        // Let the prober look at the full session too.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let grown = sessions(&entry).await;
        assert_eq!(
            grown.len(),
            2,
            "eight waiting clients need one extra session"
        );
        assert_eq!(grown[0].id, first.id, "the full session was replaced");
        assert_eq!(entry.metrics.failovers_total.load(Ordering::Relaxed), 0);

        drop(held);
        tokio::time::timeout(Duration::from_secs(5), async {
            while sessions(&entry).await.len() > 1 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the extra session was kept without load");
        assert_eq!(entry.metrics.failovers_total.load(Ordering::Relaxed), 0);
        entry.shutdown();
        exit.shutdown();
    }
}
