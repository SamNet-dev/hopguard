use crate::auth::ReplayCache;
use crate::config::{
    Config, ForwardProto, ForwardRule, Socks5Config, TransportEndpoint, TransportKind, TunnelMode,
};
use crate::metrics::{spawn_metrics_server, SharedMetrics};
use crate::mux::{read_udp_frame, run_mux_server, write_udp_frame, StreamHeader, MAX_UDP_PAYLOAD};
use crate::probe::handle_probe_stream;
use crate::socks5;
use crate::transport::{self, BoxedStream, TransportAcceptor};
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{copy_bidirectional_with_sizes, AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};

const COPY_BUF_SIZE: usize = 64 * 1024;
const PRE_AUTH_CONCURRENCY_LIMIT: usize = 256;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HOP_LISTENER_GRACE: Duration = Duration::from_secs(15);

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

struct ReverseSessionGuard {
    live_sessions: Arc<AtomicUsize>,
    metrics: Arc<SharedMetrics>,
    pool_size: usize,
}

impl ReverseSessionGuard {
    async fn enter(
        live_sessions: Arc<AtomicUsize>,
        metrics: Arc<SharedMetrics>,
        pool_size: usize,
    ) -> Self {
        let healthy = live_sessions.fetch_add(1, Ordering::AcqRel) + 1;
        metrics.set_pool_status(healthy, pool_size).await;
        Self {
            live_sessions,
            metrics,
            pool_size,
        }
    }
}

impl Drop for ReverseSessionGuard {
    fn drop(&mut self) {
        self.live_sessions.fetch_sub(1, Ordering::AcqRel);
        let live_sessions = Arc::clone(&self.live_sessions);
        let metrics = Arc::clone(&self.metrics);
        let pool_size = self.pool_size;
        tokio::spawn(async move {
            let healthy = live_sessions.load(Ordering::Acquire);
            metrics.set_pool_status(healthy, pool_size).await;
            if healthy == 0 {
                metrics.set_active_transport(None, None).await;
            }
        });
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

type TransportShutdownMap = Arc<Mutex<HashMap<TransportKind, Vec<watch::Sender<bool>>>>>;

pub struct ExitHandle {
    pub bound_transports: Vec<TransportEndpoint>,
    pub active_hop_port: Option<u16>,
    pub metrics_addr: SocketAddr,
    pub metrics: Arc<SharedMetrics>,
    allowed_forwards: Arc<RwLock<Vec<ForwardRule>>>,
    shutdown_tx: watch::Sender<bool>,
    transport_shutdowns: TransportShutdownMap,
}

impl ExitHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Hot-reloads Exit's allowed `[[forwards]]` list without dropping any active mux sessions.
    pub async fn reload_config(&self, new_cfg: Config) -> Result<String> {
        new_cfg.validate()?;
        if !new_cfg.role.is_exit() {
            return Err(anyhow!("cannot reload exit with non-exit config"));
        }
        crate::mux::set_split_send_size(new_cfg.pool.split_send_size_bytes());
        let count = new_cfg.forwards.len();
        {
            let mut guard = self
                .allowed_forwards
                .write()
                .unwrap_or_else(|p| p.into_inner());
            *guard = new_cfg.forwards.clone();
        }
        self.metrics.set_forwards(new_cfg.forwards.clone()).await;
        self.metrics
            .set_backup_exits(new_cfg.backup_exits.clone())
            .await;
        let msg = format!("hot-reloaded exit allowlist ({count} forward rules)");
        self.metrics.push_event(msg.clone()).await;
        Ok(msg)
    }

    /// Shuts down all listeners and active mux sessions for `kind` (useful for testing failover).
    pub fn shutdown_transport(&self, kind: TransportKind) {
        let guard = self
            .transport_shutdowns
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(txs) = guard.get(&kind) {
            for tx in txs {
                let _ = tx.send(true);
            }
        }
    }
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

fn is_target_allowed(
    forwards: &RwLock<Vec<ForwardRule>>,
    host: &str,
    port: u16,
    is_udp: bool,
) -> bool {
    let guard = forwards.read().unwrap_or_else(|p| p.into_inner());
    guard.iter().any(|rule| {
        let proto_ok = match rule.proto {
            ForwardProto::Both => true,
            ForwardProto::Udp => is_udp,
            ForwardProto::Tcp => !is_udp,
        };
        proto_ok && rule.target_port == port && rule.target_host == host
    })
}

fn register_transport_shutdown(
    map: &TransportShutdownMap,
    kind: TransportKind,
    tx: watch::Sender<bool>,
) {
    let mut guard = map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let list = guard.entry(kind).or_default();
    list.retain(|existing| !existing.is_closed());
    list.push(tx);
}

#[derive(Clone)]
struct TransportLoopArgs {
    kind: TransportKind,
    port: u16,
    psk: [u8; 32],
    metrics: Arc<SharedMetrics>,
    allowed_forwards: Arc<RwLock<Vec<ForwardRule>>>,
    socks5_cfg: Arc<Socks5Config>,
    replay_cache: Arc<ReplayCache>,
    pre_auth_sem: Arc<Semaphore>,
    global_rx: watch::Receiver<bool>,
    listener_rx: watch::Receiver<bool>,
    session_rx: watch::Receiver<bool>,
}

async fn serve_authenticated_mux(
    stream: BoxedStream,
    metrics: Arc<SharedMetrics>,
    allowed_forwards: Arc<RwLock<Vec<ForwardRule>>>,
    socks5_cfg: Arc<Socks5Config>,
    mut global_rx: watch::Receiver<bool>,
    mut session_rx: watch::Receiver<bool>,
) -> Result<()> {
    let mux_global_rx = global_rx.clone();
    let mux_session_rx = session_rx.clone();

    let mux_fut = run_mux_server(stream, move |hdr, mut mux_stream| {
        let metrics = Arc::clone(&metrics);
        let allowed = Arc::clone(&allowed_forwards);
        let socks5_cfg = Arc::clone(&socks5_cfg);
        let mut stream_global_rx = mux_global_rx.clone();
        let mut stream_t_rx = mux_session_rx.clone();

        async move {
            if *stream_global_rx.borrow() || *stream_t_rx.borrow() {
                return;
            }
            match hdr {
                StreamHeader::Probe => {
                    tokio::select! {
                        _ = handle_probe_stream(mux_stream) => {}
                        _ = wait_shutdown(&mut stream_global_rx) => {}
                        _ = wait_shutdown(&mut stream_t_rx) => {}
                    }
                }
                StreamHeader::UdpForward {
                    target_host,
                    target_port,
                } => {
                    if !is_target_allowed(&allowed, &target_host, target_port, true) {
                        tracing::warn!(
                            host = %target_host,
                            port = target_port,
                            "exit rejected unauthorized UDP forward target"
                        );
                        return;
                    }
                    let _conn_guard = ActiveConnGuard::new(Arc::clone(&metrics));

                    let udp_res = tokio::select! {
                        _ = wait_shutdown(&mut stream_global_rx) => return,
                        _ = wait_shutdown(&mut stream_t_rx) => return,
                        res = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, async {
                            let mut addrs = tokio::net::lookup_host((target_host.as_str(), target_port)).await?;
                            let addr = addrs.next().ok_or_else(|| {
                                std::io::Error::new(
                                    std::io::ErrorKind::AddrNotAvailable,
                                    "DNS returned no addresses",
                                )
                            })?;
                            let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                            let udp = UdpSocket::bind(bind_addr).await?;
                            udp.connect(addr).await?;
                            Ok::<UdpSocket, std::io::Error>(udp)
                        }) => res,
                    };

                    let udp = match udp_res {
                        Ok(Ok(udp)) => Arc::new(udp),
                        Ok(Err(e)) => {
                            tracing::debug!(
                                host = %target_host,
                                port = target_port,
                                error = %e,
                                "exit udp resolve/bind/connect failed"
                            );
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(
                                host = %target_host,
                                port = target_port,
                                "exit udp connect timed out"
                            );
                            return;
                        }
                    };

                    let (mut mux_r, mut mux_w) = tokio::io::split(mux_stream);
                    let start = tokio::time::Instant::now();
                    let last_activity_ms = Arc::new(AtomicU64::new(0));
                    let last_c2s = Arc::clone(&last_activity_ms);
                    let last_s2c = Arc::clone(&last_activity_ms);
                    let metrics_tx = Arc::clone(&metrics);
                    let metrics_rx = Arc::clone(&metrics);
                    let udp_tx = Arc::clone(&udp);
                    let udp_rx = Arc::clone(&udp);

                    let c2s = async move {
                        let mut mux_buf = Vec::with_capacity(2048);
                        while let Ok(n) = read_udp_frame(&mut mux_r, &mut mux_buf).await {
                            last_c2s.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                            if udp_tx.send(&mux_buf[..n]).await.is_err() {
                                break;
                            }
                            metrics_tx.bytes_tx.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    };

                    let s2c = async move {
                        let mut udp_buf = vec![0u8; MAX_UDP_PAYLOAD];
                        loop {
                            match udp_rx.recv(&mut udp_buf).await {
                                Ok(n) => {
                                    last_s2c.store(
                                        start.elapsed().as_millis() as u64,
                                        Ordering::Relaxed,
                                    );
                                    if write_udp_frame(&mut mux_w, &udp_buf[..n]).await.is_err() {
                                        break;
                                    }
                                    metrics_rx.bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
                                }
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::ConnectionReset
                                            | std::io::ErrorKind::Interrupted
                                            | std::io::ErrorKind::WouldBlock
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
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
                        _ = wait_shutdown(&mut stream_global_rx) => {}
                        _ = wait_shutdown(&mut stream_t_rx) => {}
                    }
                }
                StreamHeader::Forward {
                    target_host,
                    target_port,
                } => {
                    if !is_target_allowed(&allowed, &target_host, target_port, false) {
                        tracing::warn!(
                            host = %target_host,
                            port = target_port,
                            "exit rejected unauthorized TCP forward target"
                        );
                        return;
                    }
                    let _conn_guard = ActiveConnGuard::new(Arc::clone(&metrics));

                    let connect_res = tokio::select! {
                        _ = wait_shutdown(&mut stream_global_rx) => return,
                        _ = wait_shutdown(&mut stream_t_rx) => return,
                        res = tokio::time::timeout(
                            UPSTREAM_CONNECT_TIMEOUT,
                            TcpStream::connect((target_host.as_str(), target_port)),
                        ) => res,
                    };

                    match connect_res {
                        Ok(Ok(upstream)) => {
                            let _ = upstream.set_nodelay(true);
                            let mut counted_upstream =
                                CountingStream::new(upstream, Arc::clone(&metrics));
                            tokio::select! {
                                _ = copy_bidirectional_with_sizes(
                                    &mut mux_stream,
                                    &mut counted_upstream,
                                    COPY_BUF_SIZE,
                                    COPY_BUF_SIZE,
                                ) => {}
                                _ = wait_shutdown(&mut stream_global_rx) => {}
                                _ = wait_shutdown(&mut stream_t_rx) => {}
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(
                                host = %target_host,
                                port = target_port,
                                error = %e,
                                "exit upstream connect failed"
                            );
                        }
                        Err(_) => {
                            tracing::debug!(
                                host = %target_host,
                                port = target_port,
                                "exit upstream connect timed out"
                            );
                        }
                    }
                }
                StreamHeader::Socks5Connect {
                    target_host,
                    target_port,
                } => {
                    if !socks5_cfg.enabled {
                        tracing::warn!(
                            host = %target_host,
                            port = target_port,
                            "exit rejected SOCKS5 stream while socks5.enabled = false"
                        );
                        let _ = tokio::time::timeout(Duration::from_secs(2), async {
                            let _ = mux_stream.write_all(&[0x02]).await;
                            let _ = mux_stream.flush().await;
                        })
                        .await;
                        return;
                    }
                    let _conn_guard = ActiveConnGuard::new(Arc::clone(&metrics));

                    let connect_res = tokio::select! {
                        _ = wait_shutdown(&mut stream_global_rx) => return,
                        _ = wait_shutdown(&mut stream_t_rx) => return,
                        res = socks5::connect_socks5_upstream(
                            &target_host,
                            target_port,
                            socks5_cfg.allow_private_targets,
                        ) => res,
                    };

                    match connect_res {
                        Ok(upstream) => {
                            let _ = upstream.set_nodelay(true);
                            let ack_ok = tokio::select! {
                                _ = wait_shutdown(&mut stream_global_rx) => false,
                                _ = wait_shutdown(&mut stream_t_rx) => false,
                                res = tokio::time::timeout(Duration::from_secs(4), async {
                                    mux_stream.write_all(&[0x00]).await?;
                                    mux_stream.flush().await
                                }) => matches!(res, Ok(Ok(()))),
                            };
                            if !ack_ok {
                                return;
                            }

                            let mut counted_upstream =
                                CountingStream::new(upstream, Arc::clone(&metrics));
                            tokio::select! {
                                _ = copy_bidirectional_with_sizes(
                                    &mut mux_stream,
                                    &mut counted_upstream,
                                    COPY_BUF_SIZE,
                                    COPY_BUF_SIZE,
                                ) => {}
                                _ = wait_shutdown(&mut stream_global_rx) => {}
                                _ = wait_shutdown(&mut stream_t_rx) => {}
                            }
                        }
                        Err(e) => {
                            let err_str = e.to_string();
                            tracing::debug!(
                                host = %target_host,
                                port = target_port,
                                error = %err_str,
                                "exit socks5 upstream connect failed"
                            );
                            let rep: u8 =
                                if err_str.contains("blocked") || err_str.contains("non-public") {
                                    0x02
                                } else {
                                    0x05
                                };
                            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                let _ = mux_stream.write_all(&[rep]).await;
                                let _ = mux_stream.flush().await;
                            })
                            .await;
                        }
                    }
                }
            }
        }
    });

    tokio::select! {
        res = mux_fut => res,
        _ = wait_shutdown(&mut global_rx) => Ok(()),
        _ = wait_shutdown(&mut session_rx) => Ok(()),
    }
}

/// Spawns the accept + upgrade + mux server loop for a bound `TransportAcceptor`.
/// Splits `TcpListener` from `TransportUpgrader` so listener shutdown frees the socket immediately.
fn spawn_transport_loop(acceptor: TransportAcceptor, mut args: TransportLoopArgs) {
    let (listener, upgrader) = acceptor.into_parts();
    let upgrader = Arc::new(upgrader);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = wait_shutdown(&mut args.global_rx) => {
                    break;
                }
                _ = wait_shutdown(&mut args.listener_rx) => {
                    tracing::warn!(transport = %args.kind, port = args.port, "exit transport listener shut down");
                    break;
                }
                accept_res = listener.accept() => {
                    let (tcp, peer) = match accept_res {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(
                                transport = %args.kind,
                                port = args.port,
                                error = %e,
                                "exit transport accept error; retrying"
                            );
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                _ = wait_shutdown(&mut args.global_rx) => break,
                                _ = wait_shutdown(&mut args.listener_rx) => break,
                            }
                            continue;
                        }
                    };
                    let Ok(permit) = Arc::clone(&args.pre_auth_sem).try_acquire_owned() else {
                        tracing::warn!(
                            peer = %peer,
                            transport = %args.kind,
                            "exit pre-auth concurrency limit reached; dropping connection"
                        );
                        continue;
                    };
                    transport::configure_tcp_socket(&tcp);

                    let upgrader = Arc::clone(&upgrader);
                    let metrics = Arc::clone(&args.metrics);
                    let allowed_forwards = Arc::clone(&args.allowed_forwards);
                    let socks5_cfg = Arc::clone(&args.socks5_cfg);
                    let replay_cache = Arc::clone(&args.replay_cache);
                    let mut sess_global_rx = args.global_rx.clone();
                    let mut sess_t_rx = args.session_rx.clone();
                    let psk = args.psk;
                    let kind = args.kind;

                    tokio::spawn(async move {
                        if *sess_global_rx.borrow() || *sess_t_rx.borrow() {
                            return;
                        }

                        let stream = tokio::select! {
                            _ = wait_shutdown(&mut sess_global_rx) => return,
                            _ = wait_shutdown(&mut sess_t_rx) => return,
                            res = upgrader.upgrade_and_auth_with_replay(tcp, &psk, Some(&replay_cache)) => {
                                match res {
                                    Ok(s) => s,
                                    Err(e) => {
                                        tracing::debug!(peer = %peer, transport = %kind, error = %e, "exit rejected connection");
                                        return;
                                    }
                                }
                            }
                        };
                        drop(permit);
                        drop(upgrader);

                        tracing::debug!(peer = %peer, transport = %kind, "exit authenticated mux session");
                        if let Err(e) = serve_authenticated_mux(
                            stream,
                            metrics,
                            allowed_forwards,
                            socks5_cfg,
                            sess_global_rx,
                            sess_t_rx,
                        )
                        .await
                        {
                            tracing::debug!(peer = %peer, transport = %kind, error = %e, "exit mux session ended");
                        }
                    });
                }
            }
        }
    });
}

struct HopListenerState {
    max_window: u64,
    listener_tx: watch::Sender<bool>,
    session_tx: watch::Sender<bool>,
}

fn hop_endpoint(sni: &str, port: u16) -> TransportEndpoint {
    TransportEndpoint {
        kind: TransportKind::TcpTls,
        port,
        ws_path: None,
        sni: Some(sni.to_string()),
        ws_host: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn bind_hop_listener(
    bind_ip: Option<&str>,
    port: u16,
    window: u64,
    hop_sni: &str,
    psk: [u8; 32],
    metrics: &Arc<SharedMetrics>,
    allowed_forwards: &Arc<RwLock<Vec<ForwardRule>>>,
    socks5_cfg: &Arc<Socks5Config>,
    replay_cache: &Arc<ReplayCache>,
    pre_auth_sem: &Arc<Semaphore>,
    global_rx: &watch::Receiver<bool>,
    transport_shutdowns: &TransportShutdownMap,
) -> Result<HopListenerState> {
    let ep = hop_endpoint(hop_sni, port);
    let acceptor = TransportAcceptor::bind_on(bind_ip, &ep).await?;
    let actual_port = acceptor.local_addr()?.port();

    let (listener_tx, listener_rx) = watch::channel(false);
    let (session_tx, session_rx) = watch::channel(false);
    register_transport_shutdown(
        transport_shutdowns,
        TransportKind::TcpTls,
        listener_tx.clone(),
    );
    register_transport_shutdown(
        transport_shutdowns,
        TransportKind::TcpTls,
        session_tx.clone(),
    );

    spawn_transport_loop(
        acceptor,
        TransportLoopArgs {
            kind: TransportKind::TcpTls,
            port: actual_port,
            psk,
            metrics: Arc::clone(metrics),
            allowed_forwards: Arc::clone(allowed_forwards),
            socks5_cfg: Arc::clone(socks5_cfg),
            replay_cache: Arc::clone(replay_cache),
            pre_auth_sem: Arc::clone(pre_auth_sem),
            global_rx: global_rx.clone(),
            listener_rx,
            session_rx,
        },
    );

    tracing::info!(
        transport = %TransportKind::TcpTls,
        port = actual_port,
        window,
        "exit port-hop listener bound"
    );

    Ok(HopListenerState {
        max_window: window,
        listener_tx,
        session_tx,
    })
}

pub async fn start_exit(cfg: Config) -> Result<ExitHandle> {
    cfg.validate()?;
    if !cfg.role.is_exit() {
        return Err(anyhow!("start_exit called with non-exit config"));
    }
    crate::mux::set_split_send_size(cfg.pool.split_send_size_bytes());

    let psk = cfg.psk_bytes()?;
    let metrics = SharedMetrics::new("exit");
    metrics.set_tunnel_mode(cfg.mode.to_string()).await;
    metrics.set_forwards(cfg.forwards.clone()).await;
    metrics.set_backup_exits(cfg.backup_exits.clone()).await;
    metrics
        .set_socks5_info(
            cfg.socks5.enabled,
            cfg.socks5.listen_port,
            cfg.socks5.username.is_some(),
        )
        .await;
    metrics
        .set_http_proxy_info(
            cfg.http_proxy.enabled,
            cfg.http_proxy.listen_port,
            cfg.http_proxy.username.is_some(),
        )
        .await;
    if let Ok(tok) = cfg.encode_token() {
        metrics.set_pairing_token(Some(tok)).await;
    }

    let allowed_forwards = Arc::new(RwLock::new(cfg.forwards.clone()));
    let socks5_cfg = Arc::new(Socks5Config {
        enabled: cfg.socks5.enabled || cfg.http_proxy.enabled,
        listen_port: cfg.socks5.listen_port,
        username: cfg.socks5.username.clone(),
        password: cfg.socks5.password.clone(),
        allow_private_targets: cfg.socks5.allow_private_targets
            || cfg.http_proxy.allow_private_targets,
    });
    let replay_cache = Arc::new(ReplayCache::new());
    let pre_auth_sem = Arc::new(Semaphore::new(PRE_AUTH_CONCURRENCY_LIMIT));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let metrics_addr = spawn_metrics_server(
        &cfg.metrics_addr,
        Arc::clone(&metrics),
        None,
        shutdown_rx.clone(),
    )
    .await?;

    let mut bound_transports = Vec::with_capacity(cfg.transports.len());
    let transport_shutdowns: Arc<Mutex<HashMap<TransportKind, Vec<watch::Sender<bool>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    if cfg.mode == TunnelMode::Reverse {
        let entry_host = cfg
            .entry_host
            .clone()
            .filter(|h| !h.trim().is_empty())
            .ok_or_else(|| anyhow!("entry_host is required in reverse mode"))?;
        let pool_size = cfg.pool.size.max(1);
        bound_transports.extend(cfg.transports.iter().cloned());

        let mut transport_channels: Vec<(TransportEndpoint, watch::Receiver<bool>)> =
            Vec::with_capacity(cfg.transports.len());
        for ep in &cfg.transports {
            let (t_tx, t_rx) = watch::channel(false);
            register_transport_shutdown(&transport_shutdowns, ep.kind, t_tx);
            transport_channels.push((ep.clone(), t_rx));
        }

        let live_sessions = Arc::new(AtomicUsize::new(0));
        metrics.set_pool_status(0, pool_size).await;
        metrics
            .push_event(format!(
                "exit reverse-dial mode targeting {entry_host} ({pool_size} coordinated workers)"
            ))
            .await;

        for worker_idx in 0..pool_size {
            let endpoints: Vec<(TransportEndpoint, watch::Receiver<bool>)> = transport_channels
                .iter()
                .map(|(ep, rx)| (ep.clone(), rx.clone()))
                .collect();
            let entry_host = entry_host.clone();
            let metrics = Arc::clone(&metrics);
            let allowed_forwards = Arc::clone(&allowed_forwards);
            let socks5_cfg = Arc::clone(&socks5_cfg);
            let live_sessions = Arc::clone(&live_sessions);
            let mut rx = shutdown_rx.clone();

            tokio::spawn(async move {
                if worker_idx > 0 {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(worker_idx as u64 * 50)) => {}
                        _ = wait_shutdown(&mut rx) => return,
                    }
                }

                let mut backoff = Duration::from_secs(1);
                let mut current_idx = 0usize;

                loop {
                    if *rx.borrow() {
                        break;
                    }

                    // Select the next transport whose shutdown flag is not set.
                    let num_eps = endpoints.len();
                    let Some(active_idx) = (0..num_eps)
                        .map(|offset| (current_idx + offset) % num_eps)
                        .find(|&idx| !*endpoints[idx].1.borrow())
                    else {
                        break;
                    };
                    current_idx = active_idx;

                    let ep = endpoints[current_idx].0.clone();
                    let mut t_rx = endpoints[current_idx].1.clone();

                    let dial_res = tokio::select! {
                        _ = wait_shutdown(&mut rx) => break,
                        _ = wait_shutdown(&mut t_rx) => {
                            current_idx = (current_idx + 1) % num_eps;
                            continue;
                        }
                        res = tokio::time::timeout(
                            UPSTREAM_CONNECT_TIMEOUT,
                            transport::connect_and_auth(&entry_host, &ep, &psk),
                        ) => res,
                    };

                    match dial_res {
                        Ok(Ok(stream)) => {
                            backoff = Duration::from_secs(1);
                            // Keep current_idx pinned to the transport that succeeded.
                            let _sess_guard = ReverseSessionGuard::enter(
                                Arc::clone(&live_sessions),
                                Arc::clone(&metrics),
                                pool_size,
                            )
                            .await;
                            tracing::info!(
                                entry = %entry_host,
                                transport = %ep.kind,
                                port = ep.port,
                                worker = worker_idx,
                                "exit reverse-dial connected"
                            );
                            metrics
                                .set_active_transport(Some(ep.kind), Some(ep.port))
                                .await;
                            metrics
                                .push_event(format!(
                                    "reverse-dial connected to {entry_host} via {} port {}",
                                    ep.kind, ep.port
                                ))
                                .await;

                            let _ = serve_authenticated_mux(
                                stream,
                                Arc::clone(&metrics),
                                Arc::clone(&allowed_forwards),
                                Arc::clone(&socks5_cfg),
                                rx.clone(),
                                t_rx.clone(),
                            )
                            .await;
                            drop(_sess_guard);

                            if *rx.borrow() {
                                break;
                            }
                            if *t_rx.borrow() {
                                current_idx = (current_idx + 1) % num_eps;
                                continue;
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(
                                entry = %entry_host,
                                transport = %ep.kind,
                                port = ep.port,
                                worker = worker_idx,
                                error = %e,
                                "exit reverse-dial failed; rotating transport"
                            );
                            current_idx = (current_idx + 1) % num_eps;
                        }
                        Err(_) => {
                            tracing::debug!(
                                entry = %entry_host,
                                transport = %ep.kind,
                                port = ep.port,
                                worker = worker_idx,
                                "exit reverse-dial timed out; rotating transport"
                            );
                            current_idx = (current_idx + 1) % num_eps;
                        }
                    }

                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = wait_shutdown(&mut rx) => break,
                        _ = wait_shutdown(&mut t_rx) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                }
            });
        }

        return Ok(ExitHandle {
            bound_transports,
            active_hop_port: None,
            metrics_addr,
            metrics,
            allowed_forwards,
            shutdown_tx,
            transport_shutdowns,
        });
    }

    for ep in &cfg.transports {
        let acceptor = TransportAcceptor::bind_on(cfg.bind_ip.as_deref(), ep).await?;
        let actual_port = acceptor.local_addr()?.port();
        let mut bound_ep = ep.clone();
        bound_ep.port = actual_port;
        bound_transports.push(bound_ep);

        let (t_tx, t_rx) = watch::channel(false);
        register_transport_shutdown(&transport_shutdowns, ep.kind, t_tx);

        let kind = ep.kind;
        tracing::info!(transport = %kind, port = actual_port, "exit transport listening");
        metrics
            .push_event(format!("exit listening on {kind} port {actual_port}"))
            .await;

        spawn_transport_loop(
            acceptor,
            TransportLoopArgs {
                kind,
                port: actual_port,
                psk,
                metrics: Arc::clone(&metrics),
                allowed_forwards: Arc::clone(&allowed_forwards),
                socks5_cfg: Arc::clone(&socks5_cfg),
                replay_cache: Arc::clone(&replay_cache),
                pre_auth_sem: Arc::clone(&pre_auth_sem),
                global_rx: shutdown_rx.clone(),
                listener_rx: t_rx.clone(),
                session_rx: t_rx,
            },
        );
    }

    let mut active_hop_port = None;
    if cfg.port_hop.enabled {
        let hop_sni = cfg
            .transports
            .iter()
            .find_map(|ep| ep.sni.clone())
            .unwrap_or_else(|| "cdn.cloudflare.net".to_string());
        let bind_ip = cfg.bind_ip.clone();
        let cur_win = cfg.port_hop.current_window();
        let cur_port = cfg.port_hop.derive_port(&psk, cur_win);
        let next_port = cfg.port_hop.derive_port(&psk, cur_win + 1);

        let mut active_listeners: HashMap<u16, HopListenerState> = HashMap::new();
        let cur_state = bind_hop_listener(
            bind_ip.as_deref(),
            cur_port,
            cur_win,
            &hop_sni,
            psk,
            &metrics,
            &allowed_forwards,
            &socks5_cfg,
            &replay_cache,
            &pre_auth_sem,
            &shutdown_rx,
            &transport_shutdowns,
        )
        .await?;
        active_listeners.insert(cur_port, cur_state);

        if next_port != cur_port {
            let next_state = bind_hop_listener(
                bind_ip.as_deref(),
                next_port,
                cur_win + 1,
                &hop_sni,
                psk,
                &metrics,
                &allowed_forwards,
                &socks5_cfg,
                &replay_cache,
                &pre_auth_sem,
                &shutdown_rx,
                &transport_shutdowns,
            )
            .await?;
            active_listeners.insert(next_port, next_state);
        } else if let Some(st) = active_listeners.get_mut(&cur_port) {
            st.max_window = cur_win + 1;
        }

        active_hop_port = Some(cur_port);
        metrics.set_port_hop_active(Some(cur_port)).await;
        metrics
            .push_event(format!(
                "exit port-hop active on tcp-tls port {cur_port} (next {next_port})"
            ))
            .await;

        let hop_cfg = cfg.port_hop.clone();
        let metrics = Arc::clone(&metrics);
        let allowed_forwards = Arc::clone(&allowed_forwards);
        let socks5_cfg = Arc::clone(&socks5_cfg);
        let replay_cache = Arc::clone(&replay_cache);
        let pre_auth_sem = Arc::clone(&pre_auth_sem);
        let transport_shutdowns = Arc::clone(&transport_shutdowns);
        let mut rx = shutdown_rx.clone();

        tokio::spawn(async move {
            let check_secs = (hop_cfg.interval_secs / 4).clamp(1, 15);
            let mut ticker = tokio::time::interval(Duration::from_secs(check_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;

            let mut last_win = cur_win;
            let mut grace_sessions: Vec<(u64, watch::Sender<bool>)> = Vec::new();

            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut rx) => {
                        break;
                    }
                    _ = ticker.tick() => {
                        let new_win = hop_cfg.current_window();
                        if new_win <= last_win {
                            continue;
                        }
                        last_win = new_win;

                        let new_cur_port = hop_cfg.derive_port(&psk, new_win);
                        let new_next_port = hop_cfg.derive_port(&psk, new_win + 1);

                        if let Some(st) = active_listeners.get_mut(&new_cur_port) {
                            st.max_window = st.max_window.max(new_win);
                        }
                        if let Some(st) = active_listeners.get_mut(&new_next_port) {
                            st.max_window = st.max_window.max(new_win + 1);
                        }

                        let expired_ports: Vec<u16> = active_listeners
                            .iter()
                            .filter(|(_, st)| st.max_window < new_win)
                            .map(|(p, _)| *p)
                            .collect();
                        for port in expired_ports {
                            if let Some(st) = active_listeners.remove(&port) {
                                if st.max_window + 1 == new_win {
                                    // Keep the previous window's listener alive briefly so Entry
                                    // nodes with minor NTP skew don't drop handshakes mid-rotation.
                                    let listener_tx = st.listener_tx;
                                    let mut grace_rx = rx.clone();
                                    tokio::spawn(async move {
                                        tokio::select! {
                                            _ = tokio::time::sleep(HOP_LISTENER_GRACE) => {}
                                            _ = wait_shutdown(&mut grace_rx) => {}
                                        }
                                        let _ = listener_tx.send(true);
                                    });
                                } else {
                                    let _ = st.listener_tx.send(true);
                                }
                                grace_sessions.push((st.max_window, st.session_tx));
                            }
                        }

                        grace_sessions.retain(|(exp_win, sess_tx)| {
                            if exp_win + 1 < new_win {
                                let _ = sess_tx.send(true);
                                false
                            } else {
                                true
                            }
                        });

                        if let std::collections::hash_map::Entry::Vacant(slot) =
                            active_listeners.entry(new_cur_port)
                        {
                            match bind_hop_listener(
                                bind_ip.as_deref(),
                                new_cur_port,
                                new_win,
                                &hop_sni,
                                psk,
                                &metrics,
                                &allowed_forwards,
                                &socks5_cfg,
                                &replay_cache,
                                &pre_auth_sem,
                                &rx,
                                &transport_shutdowns,
                            )
                            .await
                            {
                                Ok(st) => {
                                    slot.insert(st);
                                }
                                Err(e) => {
                                    tracing::warn!(port = new_cur_port, error = %e, "exit failed binding current hop port");
                                }
                            }
                        }

                        if new_next_port != new_cur_port {
                            if let std::collections::hash_map::Entry::Vacant(slot) =
                                active_listeners.entry(new_next_port)
                            {
                                match bind_hop_listener(
                                    bind_ip.as_deref(),
                                    new_next_port,
                                    new_win + 1,
                                    &hop_sni,
                                    psk,
                                    &metrics,
                                    &allowed_forwards,
                                    &socks5_cfg,
                                    &replay_cache,
                                    &pre_auth_sem,
                                    &rx,
                                    &transport_shutdowns,
                                )
                                .await
                                {
                                    Ok(st) => {
                                        slot.insert(st);
                                    }
                                    Err(e) => {
                                        tracing::warn!(port = new_next_port, error = %e, "exit failed binding next hop port");
                                    }
                                }
                            }
                        } else if let Some(st) = active_listeners.get_mut(&new_cur_port) {
                            st.max_window = st.max_window.max(new_win + 1);
                        }

                        metrics.set_port_hop_active(Some(new_cur_port)).await;
                        tracing::info!(
                            window = new_win,
                            port = new_cur_port,
                            next_port = new_next_port,
                            "exit port-hop rotated"
                        );
                        metrics
                            .push_event(format!(
                                "exit port-hop rotated to tcp-tls port {new_cur_port} (window {new_win})"
                            ))
                            .await;
                    }
                }
            }
        });
    }

    Ok(ExitHandle {
        bound_transports,
        active_hop_port,
        metrics_addr,
        metrics,
        allowed_forwards,
        shutdown_tx,
        transport_shutdowns,
    })
}
