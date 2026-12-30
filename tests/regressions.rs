//! End-to-end regression tests for bugs found while auditing v1.0.0.

use hopguard::config::{
    generate_psk_hex, AlertConfig, Config, ForwardProto, ForwardRule, HttpProxyConfig,
    LimitsConfig, PoolConfig, PortHopConfig, ProbeConfig, Role, Socks5Config, TransportEndpoint,
    TransportKind, TunnelMode,
};
use hopguard::engine::entry::{self, EntryHandle};
use hopguard::engine::exit::{self, ExitHandle};
use rand::Rng;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const STEP: Duration = Duration::from_secs(5);

async fn within<F: std::future::Future>(what: &str, fut: F) -> F::Output {
    tokio::time::timeout(STEP, fut)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"))
}

/// TCP server that prefixes everything it echoes with `tag`, so tests can tell servers apart.
async fn tcp_echo(tag: &'static str) -> u16 {
    let port = free_port().await;
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(tag.as_bytes()).await.is_err() {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

async fn udp_echo_on(addr: &str, tag: &'static str) -> u16 {
    let sock = UdpSocket::bind(addr).await.unwrap();
    let port = sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let mut out = tag.as_bytes().to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = sock.send_to(&out, peer).await;
        }
    });
    port
}

/// A port free for TCP and UDP, chosen below the range the OS hands out for port 0 and outgoing
/// connections, so tests running in parallel cannot take it first.
async fn free_port() -> u16 {
    loop {
        let port = rand::thread_rng().gen_range(10_000..32_000);
        let tcp = TcpListener::bind(("0.0.0.0", port)).await;
        let udp = UdpSocket::bind(("0.0.0.0", port)).await;
        if tcp.is_ok() && udp.is_ok() {
            return port;
        }
    }
}

fn rule(listen_port: u16, target_port: u16, proto: ForwardProto) -> ForwardRule {
    ForwardRule {
        listen_port,
        target_host: "127.0.0.1".to_string(),
        target_port,
        proto,
    }
}

fn cfg(role: Role, psk: &str, transports: Vec<TransportEndpoint>) -> Config {
    Config {
        role,
        psk: psk.to_string(),
        exit_host: Some("127.0.0.1".to_string()),
        transports,
        forwards: vec![],
        probe: ProbeConfig {
            interval_secs: 30,
            frames: 4,
            frame_size: 64,
            timeout_secs: 4,
            fail_threshold: 2,
        },
        pool: PoolConfig {
            size: 1,
            ..PoolConfig::default()
        },
        port_hop: PortHopConfig::default(),
        metrics_addr: "127.0.0.1:0".to_string(),
        alerts: AlertConfig::default(),
        mode: TunnelMode::Direct,
        backup_exits: vec![],
        entry_host: None,
        bind_ip: None,
        socks5: Socks5Config::default(),
        http_proxy: HttpProxyConfig::default(),
        limits: LimitsConfig::default(),
    }
}

fn tcp_mux(port: u16) -> Vec<TransportEndpoint> {
    vec![TransportEndpoint {
        kind: TransportKind::TcpMux,
        port,
        ws_path: None,
        sni: None,
        ws_host: None,
    }]
}

struct Pair {
    exit: ExitHandle,
    entry: EntryHandle,
    exit_cfg: Config,
    entry_cfg: Config,
}

impl Drop for Pair {
    fn drop(&mut self) {
        self.entry.shutdown();
        self.exit.shutdown();
    }
}

/// Starts an Exit and an Entry in this process; `tweak` edits both configs before they start.
async fn start_pair(tweak: impl Fn(&mut Config)) -> Pair {
    let psk = generate_psk_hex();
    let mut exit_cfg = cfg(Role::Exit, &psk, tcp_mux(0));
    tweak(&mut exit_cfg);
    let exit = exit::start_exit(exit_cfg.clone()).await.unwrap();
    let mut entry_cfg = cfg(Role::Entry, &psk, exit.bound_transports.clone());
    tweak(&mut entry_cfg);
    let entry = entry::start_entry(entry_cfg.clone()).await.unwrap();
    Pair {
        exit,
        entry,
        exit_cfg,
        entry_cfg,
    }
}

async fn tcp_ask(port: u16, msg: &str, want: &str) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(msg.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; want.len()];
    within("tcp echo", s.read_exact(&mut buf)).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&buf), want);
}

async fn udp_recv(sock: &UdpSocket) -> Option<String> {
    let mut buf = [0u8; 2048];
    match tokio::time::timeout(Duration::from_millis(700), sock.recv(&mut buf)).await {
        Ok(Ok(n)) => Some(String::from_utf8_lossy(&buf[..n]).into_owned()),
        _ => None,
    }
}

async fn udp_client(port: u16) -> UdpSocket {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(("127.0.0.1", port)).await.unwrap();
    sock
}

/// Relays one direction of a tcp-mux tunnel and records the size of every yamux DATA frame.
async fn relay_recording(
    mut r: OwnedReadHalf,
    mut w: OwnedWriteHalf,
    from_client: bool,
    sizes: Arc<Mutex<Vec<u32>>>,
) -> std::io::Result<()> {
    // PSK handshake: 29 bytes ending in the padding length, padding, 32-byte MAC; reply 48 bytes.
    let mut hello = vec![0u8; if from_client { 29 } else { 48 }];
    r.read_exact(&mut hello).await?;
    if from_client {
        let mut rest = vec![0u8; hello[28] as usize + 32];
        r.read_exact(&mut rest).await?;
        hello.extend(rest);
    }
    w.write_all(&hello).await?;

    loop {
        let mut header = [0u8; 12];
        r.read_exact(&mut header).await?;
        assert_eq!(header[0], 0, "lost yamux framing");
        w.write_all(&header).await?;
        if header[1] == 0 {
            let len = u32::from_be_bytes(header[8..].try_into().unwrap());
            sizes.lock().unwrap().push(len);
            let mut body = vec![0u8; len as usize];
            r.read_exact(&mut body).await?;
            w.write_all(&body).await?;
        }
    }
}

/// `pool.split_send_size_kib` must reach the wire, and each side must use its own value even when
/// Entry and Exit run in one process (the first version kept one process-wide setting).
#[tokio::test]
async fn split_send_size_reaches_the_wire_per_direction() {
    const TOTAL: usize = 4 * 1024 * 1024;
    // Upstream service: swallows 4 MiB, then sends 4 MiB back.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = upstream.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = upstream.accept().await {
            tokio::spawn(async move {
                let mut data = vec![7u8; TOTAL];
                if s.read_exact(&mut data).await.is_ok() {
                    let _ = s.write_all(&data).await;
                }
            });
        }
    });

    let psk = generate_psk_hex();
    let mut exit_cfg = cfg(Role::Exit, &psk, tcp_mux(0));
    exit_cfg.forwards = vec![rule(0, target, ForwardProto::Tcp)];
    exit_cfg.pool.split_send_size_kib = Some(64);
    let exit = exit::start_exit(exit_cfg).await.unwrap();
    let exit_port = exit.bound_transports[0].port;

    let wire = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wire_port = wire.local_addr().unwrap().port();
    let up = Arc::new(Mutex::new(Vec::new()));
    let down = Arc::new(Mutex::new(Vec::new()));
    let (up2, down2) = (Arc::clone(&up), Arc::clone(&down));
    tokio::spawn(async move {
        while let Ok((client, _)) = wire.accept().await {
            let server = TcpStream::connect(("127.0.0.1", exit_port)).await.unwrap();
            let (cr, cw) = client.into_split();
            let (sr, sw) = server.into_split();
            tokio::spawn(relay_recording(cr, sw, true, Arc::clone(&up2)));
            tokio::spawn(relay_recording(sr, cw, false, Arc::clone(&down2)));
        }
    });

    let mut entry_cfg = cfg(Role::Entry, &psk, tcp_mux(wire_port));
    entry_cfg.forwards = vec![rule(0, target, ForwardProto::Tcp)];
    entry_cfg.pool.split_send_size_kib = Some(4);
    let entry = entry::start_entry(entry_cfg).await.unwrap();

    let mut s = TcpStream::connect(entry.bound_forwards[0].1).await.unwrap();
    let mut data = vec![7u8; TOTAL];
    s.write_all(&data).await.unwrap();
    within("download", s.read_exact(&mut data)).await.unwrap();

    let max = |v: &Mutex<Vec<u32>>| v.lock().unwrap().iter().copied().max().unwrap();
    assert_eq!(max(&up), 4 * 1024, "Entry's own value must cap uploads");
    let biggest_down = max(&down);
    assert!(
        biggest_down > 16 * 1024 && biggest_down <= 64 * 1024,
        "Exit's own value must apply to downloads, got {biggest_down}"
    );
    entry.shutdown();
    exit.shutdown();
}

/// Editing a rule usually keeps its listen port. The new rule must be able to bind it, even while
/// the old UDP rule still has an active client.
#[tokio::test]
async fn reload_can_change_the_target_of_a_port_in_use() {
    let old_target = tcp_echo("old:").await;
    let new_target = tcp_echo("new:").await;
    udp_echo_on(&format!("127.0.0.1:{old_target}"), "old:").await;
    udp_echo_on(&format!("127.0.0.1:{new_target}"), "new:").await;
    let port = free_port().await;

    let pair = start_pair(|c| {
        c.forwards = vec![
            rule(port, old_target, ForwardProto::Both),
            rule(0, new_target, ForwardProto::Both),
        ]
    })
    .await;
    tcp_ask(port, "hi", "old:hi").await;
    let udp = udp_client(port).await;
    udp.send(b"hi").await.unwrap();
    assert_eq!(udp_recv(&udp).await.as_deref(), Some("old:hi"));

    let mut edited = pair.entry_cfg.clone();
    edited.forwards = vec![rule(port, new_target, ForwardProto::Both)];
    within("reload", pair.entry.reload_config(edited))
        .await
        .expect("reload of an edited rule");

    tcp_ask(port, "hi", "new:hi").await;
    udp.send(b"hi").await.unwrap();
    assert_eq!(udp_recv(&udp).await.as_deref(), Some("new:hi"));
}

/// A reload that cannot bind a new port must not leave the node half-changed.
#[tokio::test]
async fn failed_reload_keeps_the_previous_forwards() {
    let echo = tcp_echo("").await;
    let port = free_port().await;
    let taken = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let taken_port = taken.local_addr().unwrap().port();

    let pair = start_pair(|c| c.forwards = vec![rule(port, echo, ForwardProto::Tcp)]).await;
    let mut broken = pair.entry_cfg.clone();
    broken.backup_exits = vec!["203.0.113.7".to_string()];
    broken.forwards = vec![rule(taken_port, echo, ForwardProto::Tcp)];
    assert!(pair.entry.reload_config(broken).await.is_err());

    tcp_ask(port, "still here", "still here").await;
    let snap = pair.entry.metrics.snapshot().await;
    assert!(snap.backup_exits.is_empty());
    assert_eq!(snap.forwards[0].listen_port, port);
}

fn with_proxies(c: &mut Config) {
    c.socks5.enabled = true;
    c.socks5.listen_port = 0;
    c.socks5.allow_private_targets = true;
    c.http_proxy.enabled = true;
    c.http_proxy.listen_port = 0;
}

async fn proxy_exchange(proxy: SocketAddr, request: &str) -> String {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = within("proxy reply", s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// A single bad request must be answered with 400 and must not make Entry drop a healthy tunnel.
#[tokio::test]
async fn overlong_proxy_host_does_not_trigger_failover() {
    let pair = start_pair(with_proxies).await;
    let proxy = pair.entry.bound_http_proxy.unwrap();
    let host = "a".repeat(300);
    let reply = proxy_exchange(proxy, &format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n")).await;

    let failovers = pair.entry.metrics.failovers_total.load(Ordering::Relaxed);
    assert_eq!(failovers, 0, "a bad hostname tore down the tunnel pool");
    assert!(reply.starts_with("HTTP/1.1 400 "), "got: {reply:?}");
}

/// Only the first plain-HTTP request is rewritten, so the proxy must not keep the origin
/// connection open for a second one, which would carry the proxy password to that origin.
#[tokio::test]
async fn plain_http_proxy_asks_the_origin_to_close() {
    let origin = tcp_echo("").await;
    let pair = start_pair(with_proxies).await;
    let mut s = TcpStream::connect(pair.entry.bound_http_proxy.unwrap())
        .await
        .unwrap();
    let req = format!(
        "GET http://127.0.0.1:{origin}/a HTTP/1.1\r\nHost: x\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut seen = String::new();
    let mut buf = [0u8; 1024];
    while !seen.contains("\r\n\r\n") {
        let n = within("echoed request", s.read(&mut buf)).await.unwrap();
        assert!(n > 0, "closed early: {seen:?}");
        seen.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(seen.contains("\r\nConnection: close\r\n"), "{seen:?}");
}

/// Some clients send their first tunnel bytes in the same packet as the CONNECT headers.
#[tokio::test]
async fn http_connect_forwards_bytes_sent_with_the_headers() {
    let echo = tcp_echo("").await;
    let pair = start_pair(with_proxies).await;
    let mut s = TcpStream::connect(pair.entry.bound_http_proxy.unwrap())
        .await
        .unwrap();
    s.write_all(format!("CONNECT 127.0.0.1:{echo} HTTP/1.1\r\n\r\nearly").as_bytes())
        .await
        .unwrap();
    let want = "HTTP/1.1 200 Connection Established\r\n\r\nearly";
    let mut buf = vec![0u8; want.len()];
    within("early bytes", s.read_exact(&mut buf)).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&buf), want);
}

/// SOCKS5 must use reloaded credentials, as the HTTP proxy already did.
#[tokio::test]
async fn reload_applies_new_socks5_credentials() {
    let pair = start_pair(|c| {
        with_proxies(c);
        c.socks5.username = Some("sam".into());
        c.socks5.password = Some("old".into());
    })
    .await;
    let mut edited = pair.entry_cfg.clone();
    edited.socks5.password = Some("new".into());
    pair.entry.reload_config(edited).await.unwrap();

    for (pass, accepted) in [("new", true), ("old", false)] {
        let mut s = TcpStream::connect(pair.entry.bound_socks5.unwrap())
            .await
            .unwrap();
        s.write_all(&[5, 1, 2]).await.unwrap();
        let mut r = [0u8; 2];
        within("method", s.read_exact(&mut r)).await.unwrap();
        let mut auth = vec![1, 3];
        auth.extend_from_slice(b"sam");
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        s.write_all(&auth).await.unwrap();
        within("auth", s.read_exact(&mut r)).await.unwrap();
        assert_eq!(r[1] == 0, accepted, "password {pass:?}");
    }
}

/// Settings a reload cannot apply must be named, not silently ignored.
#[tokio::test]
async fn reload_reports_settings_that_need_a_restart() {
    let pair = start_pair(|_| {}).await;
    let mut edited = pair.entry_cfg.clone();
    edited.limits.max_daily_gb = 5;
    let msg = pair.entry.reload_config(edited).await.unwrap();
    assert!(msg.contains("restart to apply: limits"), "{msg}");

    let mut edited = pair.exit_cfg.clone();
    edited.socks5.enabled = true;
    let msg = pair.exit.reload_config(edited).await.unwrap();
    assert!(msg.contains("restart to apply: socks5"), "{msg}");

    let mut edited = pair.entry_cfg.clone();
    edited.mode = TunnelMode::Reverse;
    assert!(pair.entry.reload_config(edited).await.is_err());
}

/// `[limits]` must cover UDP forwards too, not only TCP.
#[tokio::test]
async fn limits_apply_to_udp_forwards() {
    let echo = udp_echo_on("127.0.0.1:0", "").await;
    let pair = start_pair(|c| {
        c.forwards = vec![rule(0, echo, ForwardProto::Udp)];
        c.limits.max_conns_per_ip = 1;
        c.limits.max_daily_gb = 1;
    })
    .await;
    let port = pair.entry.bound_udp_forwards[0].1.port();

    let first = udp_client(port).await;
    first.send(b"12345").await.unwrap();
    assert_eq!(udp_recv(&first).await.as_deref(), Some("12345"));
    let second = udp_client(port).await;
    second.send(b"nope").await.unwrap();
    assert_eq!(udp_recv(&second).await, None, "per-IP cap ignored for UDP");
    assert_eq!(pair.entry.limiter.daily_bytes_used(), 10);
}

/// On Linux a closed target port answers with ICMP "refused". The flow must survive it, so that a
/// restarting WireGuard or game server is reachable again as soon as it is back.
#[tokio::test]
async fn udp_flow_survives_a_restarting_target() {
    let target = free_port().await;
    let pair = start_pair(|c| c.forwards = vec![rule(0, target, ForwardProto::Udp)]).await;
    let sock = udp_client(pair.entry.bound_udp_forwards[0].1.port()).await;
    for _ in 0..3 {
        sock.send(b"anyone?").await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let flows = pair.exit.metrics.total_conns.load(Ordering::Relaxed);

    udp_echo_on(&format!("127.0.0.1:{target}"), "").await;
    sock.send(b"hello").await.unwrap();
    assert_eq!(udp_recv(&sock).await.as_deref(), Some("hello"));
    let flows_after = pair.exit.metrics.total_conns.load(Ordering::Relaxed);
    assert_eq!((flows, flows_after), (1, 1), "flow was torn down");
}

/// `[::1]` passes config validation, so it must also work.
#[tokio::test]
async fn bracketed_ipv6_target_host_works() {
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        return; // No IPv6 on this machine.
    };
    let target = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let _ = s.write_all(b"v6").await;
        }
    });
    let pair = start_pair(|c| {
        let mut r = rule(0, target, ForwardProto::Tcp);
        r.target_host = "[::1]".to_string();
        c.forwards = vec![r];
    })
    .await;
    let mut s = TcpStream::connect(pair.entry.bound_forwards[0].1)
        .await
        .unwrap();
    let mut buf = [0u8; 2];
    within("v6 greeting", s.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"v6");
}

/// A web page that rebinds its own domain to 127.0.0.1 must not read the pairing token (it holds
/// the PSK) or control the node.
#[tokio::test]
async fn dashboard_ignores_rebound_domains() {
    let pair = start_pair(|_| {}).await;
    let addr = pair.entry.metrics_addr;
    let port = addr.port();
    for (host, trusted) in [
        (format!("127.0.0.1:{port}"), true),
        ("localhost:9999".to_string(), true),
        (format!("[::1]:{port}"), true),
        (format!("evil.example:{port}"), false),
        ("localhost.evil.example".to_string(), false),
    ] {
        let get = format!("GET /status HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let status = proxy_exchange(addr, &get).await;
        assert_eq!(status.contains("hg1://"), trusted, "GET /status via {host}");
        let post = proxy_exchange(
            addr,
            &format!(
                "POST /api/rotate HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\
                 Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        )
        .await;
        let refused = post.starts_with("HTTP/1.1 403");
        assert_eq!(refused, !trusted, "POST via {host}: {post}");
    }
}

/// Bytes a throttled tunnel connection still passes: enough to log in, too few for a probe.
const THROTTLE_ALLOWANCE: usize = 1500;

/// Relays tunnel connections to `exit_port`. Connections for which `throttled(index)` is true
/// stay open but go silent after `THROTTLE_ALLOWANCE` more bytes, as a filtered path does.
async fn throttling_relay(
    exit_port: u16,
    throttled: impl Fn(usize) -> bool + Clone + Send + Sync + 'static,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut index = 0;
        while let Ok((client, _)) = listener.accept().await {
            let server = TcpStream::connect(("127.0.0.1", exit_port)).await.unwrap();
            let (client_r, client_w) = client.into_split();
            let (server_r, server_w) = server.into_split();
            for (mut r, mut w) in [(client_r, server_w), (server_r, client_w)] {
                let throttled = throttled.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut left = THROTTLE_ALLOWANCE;
                    while let Ok(n @ 1..) = r.read(&mut buf).await {
                        if throttled(index) {
                            if n > left {
                                std::future::pending::<()>().await;
                            }
                            left -= n;
                        }
                        if w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
            index += 1;
        }
    });
    port
}

/// An Exit behind `throttling_relay` and an Entry with a pool of four sessions probed each second.
async fn start_throttled_pair(
    throttled: impl Fn(usize) -> bool + Clone + Send + Sync + 'static,
) -> Pair {
    let psk = generate_psk_hex();
    let exit_cfg = cfg(Role::Exit, &psk, tcp_mux(0));
    let exit = exit::start_exit(exit_cfg.clone()).await.unwrap();
    let relay = throttling_relay(exit.bound_transports[0].port, throttled).await;
    let mut entry_cfg = cfg(Role::Entry, &psk, tcp_mux(relay));
    entry_cfg.pool.size = 4;
    entry_cfg.probe = ProbeConfig {
        interval_secs: 1,
        frames: 8,
        frame_size: 1024,
        timeout_secs: 1,
        fail_threshold: 2,
    };
    let entry = entry::start_entry(entry_cfg.clone()).await.unwrap();
    within("full pool", async {
        while entry.metrics.snapshot().await.pool_healthy < 4 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    Pair {
        exit,
        entry,
        exit_cfg,
        entry_cfg,
    }
}

/// A throttled path still accepts new sessions, so the pool refills and looks healthy. The node
/// must leave it soon after `fail_threshold` failures, not after four times as many.
#[tokio::test]
async fn throttled_transport_with_a_full_pool_fails_over_quickly() {
    let on = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&on);
    let pair = start_throttled_pair(move |_| flag.load(Ordering::Relaxed)).await;

    on.store(true, Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(12), async {
        while pair
            .entry
            .metrics
            .snapshot()
            .await
            .active_transport
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("still on the throttled transport");
}

/// Bad sessions are replaced one at a time while the rest of the pool keeps the transport.
#[tokio::test]
async fn a_few_bad_sessions_do_not_fail_over_a_healthy_pool() {
    let on = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&on);
    let pair =
        start_throttled_pair(move |i| (1..=2).contains(&i) && flag.load(Ordering::Relaxed)).await;

    on.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(8)).await;
    within("bad sessions replaced", async {
        while pair.entry.metrics.snapshot().await.pool_healthy < 4 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let snap = pair.entry.metrics.snapshot().await;
    assert_eq!(snap.failovers_total, 0, "events: {:?}", snap.recent_events);
    assert!(snap.probes_fail >= 1, "the bad sessions were never probed");
}

#[tokio::test]
async fn max_conns_refuses_extra_clients_and_frees_the_place() {
    let target = tcp_echo("").await;
    let listen = free_port().await;
    let pair = start_pair(|c| {
        c.forwards = vec![rule(listen, target, ForwardProto::Tcp)];
        c.limits.max_conns = 2;
    })
    .await;

    let mut held = Vec::new();
    for _ in 0..2 {
        let mut s = TcpStream::connect(("127.0.0.1", listen)).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        within("echo", s.read_exact(&mut buf)).await.unwrap();
        held.push(s);
    }

    let mut extra = TcpStream::connect(("127.0.0.1", listen)).await.unwrap();
    let got = within("refusal", extra.read(&mut [0u8; 1])).await;
    assert!(
        matches!(got, Ok(0) | Err(_)),
        "third client got in: {got:?}"
    );
    let snap = pair.entry.metrics.snapshot().await;
    assert_eq!(snap.rejected_conns, 1);
    let prometheus = pair.entry.metrics.render_prometheus().await;
    assert!(prometheus.contains("\nhopguard_rejected_conns 1\n"));

    drop(held);
    within("free place", async {
        loop {
            let mut s = TcpStream::connect(("127.0.0.1", listen)).await.unwrap();
            let mut buf = [0u8; 2];
            if s.write_all(b"hi").await.is_ok() && s.read_exact(&mut buf).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}
