use hopguard::config::{
    generate_psk_hex, AlertConfig, Config, ForwardProto, ForwardRule, HttpProxyConfig,
    LimitsConfig, PoolConfig, PortHopConfig, ProbeConfig, Role, Socks5Config, TransportEndpoint,
    TransportKind, TunnelMode,
};
use hopguard::engine::{entry, exit};
use hopguard::ops::RotatingFileWriter;
use hopguard::tui::{render_snapshot_buffer, ActiveTab, AppState, ModalKind};
use std::io::Write;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

fn fast_probe() -> ProbeConfig {
    ProbeConfig {
        interval_secs: 30,
        frames: 8,
        frame_size: 256,
        timeout_secs: 4,
        fail_threshold: 2,
    }
}

fn base_cfg(
    role: Role,
    psk: String,
    transports: Vec<TransportEndpoint>,
    forwards: Vec<ForwardRule>,
) -> Config {
    Config {
        role,
        psk,
        exit_host: Some("127.0.0.1".to_string()),
        transports,
        forwards,
        probe: fast_probe(),
        pool: PoolConfig {
            size: 4,
            max_session_age_secs: 300,
            split_send_size_kib: None,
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

/// 1. Simulates 200 completed TCP cycles + 40 abrupt client drops/resets to prove
/// zero `active_conns` counter drift, zero pool leaks, and live byte accounting.
#[tokio::test]
async fn sim_memory_and_conn_leak_200_cycles() {
    let echo = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let exit_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpTls,
            port: 0,
            ws_path: None,
            sni: Some("cdn.cloudflare.net".to_string()),
            ws_host: None,
        }],
        vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo.port(),
            proto: ForwardProto::Tcp,
        }],
    );
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let entry_cfg = base_cfg(
        Role::Entry,
        psk,
        exit_node.bound_transports.clone(),
        vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo.port(),
            proto: ForwardProto::Tcp,
        }],
    );
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let fwd_port = entry_node.bound_forwards[0].1.port();

    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();

    // 200 completed connect/transfer/close cycles (batched 10 at a time for speed)
    for _batch in 0..20 {
        let mut handles = Vec::with_capacity(10);
        for _ in 0..10 {
            let data = payload.clone();
            handles.push(tokio::spawn(async move {
                let mut c = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
                c.write_all(&data).await.unwrap();
                let mut rec = vec![0u8; data.len()];
                c.read_exact(&mut rec).await.unwrap();
                assert_eq!(rec, data);
                let _ = c.shutdown().await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    }

    // 40 abrupt drops right after writing partial data
    for _ in 0..40 {
        let mut c = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
        let _ = c.write_all(&payload[..512]).await;
        drop(c);
    }

    // Wait up to 4s for RAII Drop guards to return active_conns to 0 on BOTH nodes
    let mut clean = false;
    for _ in 0..80 {
        let es = entry_node.metrics.snapshot().await;
        let xs = exit_node.metrics.snapshot().await;
        if es.active_conns == 0 && xs.active_conns == 0 {
            clean = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let es = entry_node.metrics.snapshot().await;
    let xs = exit_node.metrics.snapshot().await;
    assert!(
        clean,
        "connection counter leaked: entry.active_conns={}, exit.active_conns={}",
        es.active_conns, xs.active_conns
    );
    assert_eq!(es.pool_healthy, 4, "pool degraded during 240-cycle stress");
    assert!(
        es.total_conns >= 240,
        "expected >=240 total_conns, got {}",
        es.total_conns
    );
    assert!(es.bytes_tx >= 200 * 4096);
    assert!(es.bytes_rx >= 200 * 4096);
    assert!(xs.bytes_tx > 0 && xs.bytes_rx > 0);

    entry_node.shutdown();
    exit_node.shutdown();
}

/// 2. Simulates Reverse-Dial Exit crash + dead-session pruning + clean Exit #2 reconnect
/// verifying pool stays strictly bounded at `pool.size` with zero churn leak.
#[tokio::test]
async fn sim_reverse_dial_reconnect_churn_no_leak() {
    let echo = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let mut entry_cfg = base_cfg(
        Role::Entry,
        psk.clone(),
        vec![
            TransportEndpoint {
                kind: TransportKind::TcpMux,
                port: 0,
                ws_path: None,
                sni: None,
                ws_host: None,
            },
            TransportEndpoint {
                kind: TransportKind::WsMux,
                port: 0,
                ws_path: Some("/ws/rev-sim".to_string()),
                sni: None,
                ws_host: None,
            },
        ],
        vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo.port(),
            proto: ForwardProto::Tcp,
        }],
    );
    entry_cfg.mode = TunnelMode::Reverse;
    entry_cfg.exit_host = None;
    entry_cfg.pool.size = 2;
    entry_cfg.probe.interval_secs = 1;

    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let rev_transports = entry_node.bound_reverse_transports.clone();
    let fwd_port = entry_node.bound_forwards[0].1.port();

    let make_exit = || {
        let mut cfg = base_cfg(
            Role::Exit,
            psk.clone(),
            rev_transports.clone(),
            vec![ForwardRule {
                listen_port: 0,
                target_host: "127.0.0.1".to_string(),
                target_port: echo.port(),
                proto: ForwardProto::Tcp,
            }],
        );
        cfg.mode = TunnelMode::Reverse;
        cfg.exit_host = None;
        cfg.entry_host = Some("127.0.0.1".to_string());
        cfg.pool.size = 2;
        cfg
    };

    // Start Exit #1
    let exit_1 = exit::start_exit(make_exit()).await.unwrap();
    let mut ready1 = false;
    for _ in 0..60 {
        if entry_node.metrics.snapshot().await.pool_healthy == 2 {
            ready1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready1,
        "Exit #1 failed to establish 2 reverse pool sessions"
    );

    // Verify 16 KiB echo over Exit #1
    let p1: Vec<u8> = (0..16384).map(|i| (i % 197) as u8).collect();
    let mut c1 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    c1.write_all(&p1).await.unwrap();
    let mut r1 = vec![0u8; p1.len()];
    c1.read_exact(&mut r1).await.unwrap();
    assert_eq!(r1, p1);
    drop(c1);

    // Crash/shutdown Exit #1 and confirm Entry prunes dead sessions to 0
    exit_1.shutdown();
    let mut pruned = false;
    for _ in 0..80 {
        if entry_node.metrics.snapshot().await.pool_healthy == 0 {
            pruned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        pruned,
        "Entry did not prune dead reverse sessions: pool_healthy={}",
        entry_node.metrics.snapshot().await.pool_healthy
    );

    // Start Exit #2 against the SAME live Entry
    let exit_2 = exit::start_exit(make_exit()).await.unwrap();
    let mut ready2 = false;
    for _ in 0..60 {
        if entry_node.metrics.snapshot().await.pool_healthy == 2 {
            ready2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready2, "Exit #2 failed to reconnect reverse pool");

    // Verify 32 KiB echo over Exit #2 and strictly bounded pool_healthy == 2
    let p2: Vec<u8> = (0..32768).map(|i| (i % 233) as u8).collect();
    let mut c2 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    c2.write_all(&p2).await.unwrap();
    let mut r2 = vec![0u8; p2.len()];
    c2.read_exact(&mut r2).await.unwrap();
    assert_eq!(r2, p2);
    drop(c2);

    tokio::time::sleep(Duration::from_millis(200)).await;
    let snap = entry_node.metrics.snapshot().await;
    assert_eq!(snap.pool_healthy, 2, "reverse pool leaked beyond pool.size");
    assert_eq!(snap.active_conns, 0);

    exit_2.shutdown();
    entry_node.shutdown();
}

/// 3. Simulates truthful SOCKS5 RFC 1928 replies: SSRF private-IP block (`0x02`)
/// and connection refused on closed port (`0x05`), never returning fake `0x00`.
#[tokio::test]
async fn sim_socks5_truthful_ssrf_block_and_unreachable_codes() {
    let echo = spawn_echo_server().await;

    // Case A: allow_private_targets = false -> loopback target MUST return 0x02
    let psk_a = generate_psk_hex();
    let socks_strict = Socks5Config {
        enabled: true,
        listen_port: 0,
        username: Some("sam".to_string()),
        password: Some("pass123".to_string()),
        allow_private_targets: false,
    };
    let mut exit_a_cfg = base_cfg(
        Role::Exit,
        psk_a.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        vec![],
    );
    exit_a_cfg.socks5 = socks_strict.clone();
    let exit_a = exit::start_exit(exit_a_cfg).await.unwrap();

    let mut entry_a_cfg = base_cfg(Role::Entry, psk_a, exit_a.bound_transports.clone(), vec![]);
    entry_a_cfg.socks5 = socks_strict;
    let entry_a = entry::start_entry(entry_a_cfg).await.unwrap();
    let port_a = entry_a.bound_socks5.unwrap().port();

    let mut c = TcpStream::connect(("127.0.0.1", port_a)).await.unwrap();
    c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut buf2 = [0u8; 2];
    c.read_exact(&mut buf2).await.unwrap();
    assert_eq!(buf2, [0x05, 0x02]);
    let mut auth = vec![0x01, 3];
    auth.extend_from_slice(b"sam");
    auth.push(7);
    auth.extend_from_slice(b"pass123");
    c.write_all(&auth).await.unwrap();
    c.read_exact(&mut buf2).await.unwrap();
    assert_eq!(buf2, [0x01, 0x00]);

    let pb = echo.port().to_be_bytes();
    c.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0], 0x05);
    assert_eq!(
        rep[1], 0x02,
        "expected truthful RFC 1928 0x02 (SSRF blocked), got 0x{:02x}",
        rep[1]
    );
    entry_a.shutdown();
    exit_a.shutdown();

    // Case B: allow_private_targets = true against closed port -> MUST return 0x05
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let psk_b = generate_psk_hex();
    let socks_open = Socks5Config {
        enabled: true,
        listen_port: 0,
        username: None,
        password: None,
        allow_private_targets: true,
    };
    let mut exit_b_cfg = base_cfg(
        Role::Exit,
        psk_b.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        vec![],
    );
    exit_b_cfg.socks5 = socks_open.clone();
    let exit_b = exit::start_exit(exit_b_cfg).await.unwrap();

    let mut entry_b_cfg = base_cfg(Role::Entry, psk_b, exit_b.bound_transports.clone(), vec![]);
    entry_b_cfg.socks5 = socks_open;
    let entry_b = entry::start_entry(entry_b_cfg).await.unwrap();
    let port_b = entry_b.bound_socks5.unwrap().port();

    let mut c2 = TcpStream::connect(("127.0.0.1", port_b)).await.unwrap();
    c2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    c2.read_exact(&mut buf2).await.unwrap();
    assert_eq!(buf2, [0x05, 0x00]);
    let cpb = closed_port.to_be_bytes();
    c2.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, cpb[0], cpb[1]])
        .await
        .unwrap();
    c2.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0], 0x05);
    assert_eq!(
        rep[1], 0x05,
        "expected truthful RFC 1928 0x05 (connection refused), got 0x{:02x}",
        rep[1]
    );

    entry_b.shutdown();
    exit_b.shutdown();
}

/// 4. High-concurrency stress benchmark: 64 concurrent TCP streams (64 KiB each = 8 MiB round-trip)
/// + 20 concurrent UDP peers (20 datagrams each = 400 datagrams) over pooled TcpTls.
#[tokio::test]
async fn sim_high_concurrency_64_tcp_and_20_udp_throughput_and_latency() {
    let tcp_echo = spawn_echo_server().await;
    let udp_echo = spawn_udp_echo_server().await;
    let psk = generate_psk_hex();

    let forwards = vec![
        ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: tcp_echo.port(),
            proto: ForwardProto::Tcp,
        },
        ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: udp_echo.port(),
            proto: ForwardProto::Udp,
        },
    ];

    let exit_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpTls,
            port: 0,
            ws_path: None,
            sni: Some("cdn.cloudflare.net".to_string()),
            ws_host: None,
        }],
        forwards.clone(),
    );
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let entry_cfg = base_cfg(
        Role::Entry,
        psk,
        exit_node.bound_transports.clone(),
        forwards,
    );
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let tcp_port = entry_node.bound_forwards[0].1.port();
    let udp_port = entry_node.bound_udp_forwards[0].1.port();

    let t0 = Instant::now();
    let mut tcp_handles = Vec::with_capacity(64);
    for id in 0..64u8 {
        tcp_handles.push(tokio::spawn(async move {
            let s0 = Instant::now();
            let payload: Vec<u8> = (0..65536)
                .map(|i| ((i + id as usize) % 251) as u8)
                .collect();
            let mut c = TcpStream::connect(("127.0.0.1", tcp_port)).await.unwrap();
            c.write_all(&payload).await.unwrap();
            let mut rec = vec![0u8; payload.len()];
            c.read_exact(&mut rec).await.unwrap();
            assert_eq!(rec, payload, "TCP stream {id} mismatch");
            let _ = c.shutdown().await;
            s0.elapsed().as_secs_f64() * 1000.0
        }));
    }

    let mut udp_handles = Vec::with_capacity(20);
    for peer_id in 0..20u8 {
        udp_handles.push(tokio::spawn(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut buf = [0u8; 1024];
            for seq in 0..20u8 {
                let mut pkt = vec![peer_id, seq];
                pkt.resize(512, peer_id ^ seq);
                sock.send_to(&pkt, ("127.0.0.1", udp_port)).await.unwrap();
                let (n, _) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
                    .await
                    .expect("UDP recv timed out")
                    .unwrap();
                assert_eq!(&buf[..n], &pkt[..], "UDP peer {peer_id} seq {seq} mismatch");
            }
        }));
    }

    let mut latencies_ms = Vec::with_capacity(64);
    for h in tcp_handles {
        latencies_ms.push(h.await.unwrap());
    }
    for h in udp_handles {
        h.await.unwrap();
    }
    let total_secs = t0.elapsed().as_secs_f64().max(0.001);
    latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let p50 = latencies_ms[latencies_ms.len() / 2];
    let p95 = latencies_ms[(latencies_ms.len() * 95) / 100];
    let total_mb = (64.0 * 65536.0 * 2.0) / (1024.0 * 1024.0);
    eprintln!(
        "[SIM BENCH] 64 TCP x 64KiB + 20 UDP peers x 20 pkts over TcpTls(pool=4): {:.2} MB/s | p50={:.1}ms p95={:.1}ms ({:.2}s)",
        total_mb / total_secs,
        p50,
        p95,
        total_secs
    );

    // Wait briefly for TCP connections to clean up (UDP NAT idle reaper runs on idle timeout, so verify TCP cleanup via new probe)
    tokio::time::sleep(Duration::from_millis(200)).await;
    let snap = entry_node.metrics.snapshot().await;
    assert!(snap.bytes_tx >= 64 * 65536);
    assert!(snap.bytes_rx >= 64 * 65536);

    entry_node.shutdown();
    exit_node.shutdown();
}

/// 5. Verifies server-side WebSocket path enforcement rejects wrong paths with HTTP 404.
#[tokio::test]
async fn sim_ws_path_enforcement_rejects_wrong_path() {
    let psk = generate_psk_hex();
    let exit_cfg = base_cfg(
        Role::Exit,
        psk,
        vec![TransportEndpoint {
            kind: TransportKind::WsMux,
            port: 0,
            ws_path: Some("/secret/ws/v1".to_string()),
            sni: None,
            ws_host: None,
        }],
        vec![],
    );
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();
    let ws_port = exit_node.bound_transports[0].port;

    let mut s = TcpStream::connect(("127.0.0.1", ws_port)).await.unwrap();
    let req = format!(
        "GET /wrong/path HTTP/1.1\r\nHost: 127.0.0.1:{ws_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp)).await;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 404"),
        "expected HTTP/1.1 404 for wrong ws_path, got: {resp_str}"
    );

    exit_node.shutdown();
}

/// 6. Simulates concurrent multi-task log rotation (`RotatingFileWriter`) + config conflict guards.
#[tokio::test]
async fn sim_concurrent_log_rotation_and_conflict_guards() {
    let uniq = format!(
        "hopguard_sim_rot_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(uniq);
    std::fs::create_dir_all(&dir).unwrap();
    let log_path = dir.join("hopguard.log");

    let writer = RotatingFileWriter::new(&log_path, 4096, 3).unwrap();
    let mut handles = Vec::new();
    for worker in 0..8 {
        let mut w = writer.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            for i in 0..50 {
                writeln!(
                    w,
                    "2026-12-12T20:00:00Z INFO worker={worker} seq={i} hopguard concurrent log rotation test payload"
                )
                .unwrap();
            }
            w.flush().unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert!(log_path.exists());
    assert!(dir.join("hopguard.log.1").exists());
    assert!(dir.join("hopguard.log.2").exists());
    assert!(
        !dir.join("hopguard.log.3").exists(),
        "log rotation exceeded max_files=3 total file budget"
    );

    // Config conflict guards
    let psk = generate_psk_hex();
    let mut self_loop = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpTls,
            port: 8443,
            ws_path: None,
            sni: Some("cdn.cloudflare.net".to_string()),
            ws_host: None,
        }],
        vec![ForwardRule {
            listen_port: 443,
            target_host: "127.0.0.1".to_string(),
            target_port: 8443,
            proto: ForwardProto::Tcp,
        }],
    );
    assert!(
        self_loop.validate().is_err(),
        "self-loop on 8443 must fail validation"
    );

    self_loop.forwards[0].target_port = 9090;
    self_loop.metrics_addr = "127.0.0.1:9090".to_string();
    assert!(
        self_loop.validate().is_err(),
        "metrics SSRF on 9090 must fail validation"
    );

    let mut dup_fwd = base_cfg(
        Role::Entry,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpTls,
            port: 8443,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        vec![
            ForwardRule {
                listen_port: 443,
                target_host: "127.0.0.1".to_string(),
                target_port: 10443,
                proto: ForwardProto::Tcp,
            },
            ForwardRule {
                listen_port: 443,
                target_host: "127.0.0.1".to_string(),
                target_port: 10444,
                proto: ForwardProto::Both,
            },
        ],
    );
    assert!(
        dup_fwd.validate().is_err(),
        "duplicate port 443 must fail validation"
    );

    dup_fwd.forwards.pop();
    dup_fwd.socks5 = Socks5Config {
        enabled: true,
        listen_port: 443,
        username: None,
        password: None,
        allow_private_targets: false,
    };
    assert!(
        dup_fwd.validate().is_err(),
        "SOCKS5 colliding with forward 443 must fail"
    );

    dup_fwd.socks5.enabled = false;
    dup_fwd.mode = TunnelMode::Reverse;
    dup_fwd.port_hop.enabled = true;
    assert!(
        dup_fwd.validate().is_err(),
        "Reverse + port_hop must fail validation"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// 7. Renders real live Entry+Exit+SOCKS5+backup_exits StatusSnapshot through `tui::render_snapshot_buffer`
/// across all 3 tabs + Token/Help modals at 120x36 and 80x24.
#[tokio::test]
async fn sim_tui_live_snapshot_rendering_all_states() {
    let echo = spawn_echo_server().await;
    let psk = generate_psk_hex();
    let socks = Socks5Config {
        enabled: true,
        listen_port: 0,
        username: Some("sam".to_string()),
        password: Some("strongpass".to_string()),
        allow_private_targets: true,
    };

    let mut exit_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![
            TransportEndpoint {
                kind: TransportKind::TcpTls,
                port: 0,
                ws_path: None,
                sni: Some("cdn.cloudflare.net".to_string()),
                ws_host: None,
            },
            TransportEndpoint {
                kind: TransportKind::Wss,
                port: 0,
                ws_path: Some("/ws/v1/stream".to_string()),
                sni: Some("api.github.com".to_string()),
                ws_host: None,
            },
        ],
        vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo.port(),
            proto: ForwardProto::Tcp,
        }],
    );
    exit_cfg.socks5 = socks.clone();
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let mut entry_cfg = base_cfg(
        Role::Entry,
        psk,
        exit_node.bound_transports.clone(),
        vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo.port(),
            proto: ForwardProto::Tcp,
        }],
    );
    entry_cfg.backup_exits = vec!["198.51.100.20".to_string()];
    entry_cfg.socks5 = socks;
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();

    // Send traffic so counters & live snapshot are populated
    let fwd_port = entry_node.bound_forwards[0].1.port();
    let mut c = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    c.write_all(b"live-tui-sim-check").await.unwrap();
    let mut rec = [0u8; 18];
    c.read_exact(&mut rec).await.unwrap();
    assert_eq!(&rec, b"live-tui-sim-check");
    drop(c);

    let snap = entry_node.metrics.snapshot().await;
    assert!(snap.socks5_enabled);
    assert_eq!(snap.backup_exits, vec!["198.51.100.20".to_string()]);

    let mut app = AppState::from_snapshot(entry_node.metrics_addr.to_string(), snap);
    for (w, h) in [(120u16, 36u16), (80u16, 24u16)] {
        for tab in [
            ActiveTab::Overview,
            ActiveTab::ForwardsAndDiag,
            ActiveTab::Logs,
        ] {
            app.active_tab = tab;
            app.modal = None;
            let buf = render_snapshot_buffer(&mut app, w, h).unwrap();
            let text: String = buf.content().iter().map(|c| c.symbol()).collect();
            assert!(
                text.contains("HOPGUARD"),
                "missing brand on {tab:?} at {w}x{h}"
            );
            assert!(
                text.contains("ONLINE"),
                "missing ONLINE on {tab:?} at {w}x{h}"
            );
            if tab != ActiveTab::Logs {
                assert!(
                    text.contains("SOCKS5"),
                    "missing SOCKS5 on {tab:?} at {w}x{h}"
                );
            }
        }
        app.active_tab = ActiveTab::Overview;
        for modal in [ModalKind::Token, ModalKind::Help] {
            app.modal = Some(modal);
            let buf = render_snapshot_buffer(&mut app, w, h).unwrap();
            let text: String = buf.content().iter().map(|c| c.symbol()).collect();
            assert!(text.contains("HOPGUARD"));
        }
    }

    entry_node.shutdown();
    exit_node.shutdown();
}

/// 8. Built-in Authenticated HTTP/HTTPS CONNECT & Plain HTTP Proxy E2E:
/// verifies 407 auth rejection, CONNECT 200 tunneling, Plain HTTP header rewrite, and truthful 403 SSRF block.
#[tokio::test]
async fn sim_builtin_http_connect_and_plain_http_proxy_e2e() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    let tcp_echo = spawn_echo_server().await;

    // Minimal plain-HTTP target server returning request line + confirming Proxy-Authorization was stripped
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if let Ok(n) = s.read(&mut buf).await {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let has_leak = req.to_ascii_lowercase().contains("proxy-authorization");
                    let body = format!(
                        "line={} leaked={}",
                        req.lines().next().unwrap_or(""),
                        has_leak
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    // Case A: allow_private_targets = true -> test 407, CONNECT 200 + 8 KiB echo, and Plain HTTP
    let psk = generate_psk_hex();
    let hp_cfg = HttpProxyConfig {
        enabled: true,
        listen_port: 0,
        username: Some("sam".to_string()),
        password: Some("httpsecret".to_string()),
        allow_private_targets: true,
    };

    let mut exit_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        vec![],
    );
    exit_cfg.http_proxy = hp_cfg.clone();
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let mut entry_cfg = base_cfg(Role::Entry, psk, exit_node.bound_transports.clone(), vec![]);
    entry_cfg.http_proxy = hp_cfg;
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let proxy_port = entry_node
        .bound_http_proxy
        .expect("bound http proxy")
        .port();

    // 1. Missing/wrong auth -> 407 Proxy Authentication Required
    let mut bad = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    bad.write_all(
        format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            tcp_echo.port(),
            tcp_echo.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp_bad = String::new();
    bad.read_to_string(&mut resp_bad).await.unwrap();
    assert!(
        resp_bad.starts_with("HTTP/1.1 407"),
        "expected 407 auth required, got: {resp_bad}"
    );

    // 2. Valid Basic Auth + CONNECT -> 200 Connection Established + 8 KiB echo
    let cred = B64.encode("sam:httpsecret");
    let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    c.write_all(
        format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {cred}\r\n\r\n",
            tcp_echo.port(),
            tcp_echo.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = [0u8; 39];
    c.read_exact(&mut head).await.unwrap();
    assert!(
        std::str::from_utf8(&head)
            .unwrap()
            .starts_with("HTTP/1.1 200"),
        "expected 200 Connection Established"
    );
    let payload: Vec<u8> = (0..8192).map(|i| (i % 233) as u8).collect();
    c.write_all(&payload).await.unwrap();
    let mut rec = vec![0u8; payload.len()];
    c.read_exact(&mut rec).await.unwrap();
    assert_eq!(rec, payload);
    drop(c);

    // 3. Plain HTTP GET proxy request -> rewrites URI & strips Proxy-Authorization
    let mut p = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    p.write_all(
        format!(
            "GET http://127.0.0.1:{http_port}/check?ok=1 HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nProxy-Authorization: Basic {cred}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut plain_resp = String::new();
    p.read_to_string(&mut plain_resp).await.unwrap();
    assert!(
        plain_resp.contains("line=GET /check?ok=1 HTTP/1.1"),
        "got: {plain_resp}"
    );
    assert!(
        plain_resp.contains("leaked=false"),
        "Proxy-Authorization leaked: {plain_resp}"
    );

    entry_node.shutdown();
    exit_node.shutdown();

    // Case B: allow_private_targets = false -> loopback CONNECT MUST return truthful 403 Forbidden
    let psk2 = generate_psk_hex();
    let hp_strict = HttpProxyConfig {
        enabled: true,
        listen_port: 0,
        username: None,
        password: None,
        allow_private_targets: false,
    };
    let mut exit2_cfg = base_cfg(
        Role::Exit,
        psk2.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        vec![],
    );
    exit2_cfg.http_proxy = hp_strict.clone();
    let exit2 = exit::start_exit(exit2_cfg).await.unwrap();
    let mut entry2_cfg = base_cfg(Role::Entry, psk2, exit2.bound_transports.clone(), vec![]);
    entry2_cfg.http_proxy = hp_strict;
    let entry2 = entry::start_entry(entry2_cfg).await.unwrap();
    let port2 = entry2.bound_http_proxy.unwrap().port();

    let mut ssrf = TcpStream::connect(("127.0.0.1", port2)).await.unwrap();
    ssrf.write_all(
        format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            tcp_echo.port(),
            tcp_echo.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp_ssrf = String::new();
    ssrf.read_to_string(&mut resp_ssrf).await.unwrap();
    assert!(
        resp_ssrf.starts_with("HTTP/1.1 403"),
        "expected truthful 403 SSRF Forbidden, got: {resp_ssrf}"
    );
    entry2.shutdown();
    exit2.shutdown();
}

/// 9. Verifies custom `--ws-host` (Cloudflare CDN / domain fronting) arrives verbatim as HTTP `Host:`.
#[tokio::test]
async fn sim_cloudflare_ws_host_header_e2e() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });

    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = hopguard::transport::ws::connect_ws_stream(
        tcp,
        "127.0.0.1",
        port,
        "/ws/cdn",
        false,
        Some("cdn.samnet-edge.example"),
    )
    .await;

    let raw_req = server.await.unwrap();
    let lower = raw_req.to_ascii_lowercase();
    assert!(
        lower.contains("host: cdn.samnet-edge.example\r\n"),
        "custom ws_host header missing from wire request:\n{raw_req}"
    );
    assert!(raw_req.starts_with("GET /ws/cdn HTTP/1.1\r\n"));
}

/// 10. Verifies `SIGHUP` zero-downtime hot-reload (`reload_config`) adds new forwards & backup_exits
/// without dropping an already-open active TCP stream on an existing forward rule.
#[tokio::test]
async fn sim_sighup_zero_downtime_hot_reload_forwards_and_backups_e2e() {
    let echo1 = spawn_echo_server().await;
    let echo2 = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let rule1 = ForwardRule {
        listen_port: 0,
        target_host: "127.0.0.1".to_string(),
        target_port: echo1.port(),
        proto: ForwardProto::Tcp,
    };

    let exit_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        vec![rule1.clone()],
    );
    let exit_node = exit::start_exit(exit_cfg.clone()).await.unwrap();

    let entry_cfg = base_cfg(
        Role::Entry,
        psk,
        exit_node.bound_transports.clone(),
        vec![rule1.clone()],
    );
    let entry_node = entry::start_entry(entry_cfg.clone()).await.unwrap();
    let fwd1_port = entry_node.bound_forwards[0].1.port();

    // Open a persistent stream over Forward #1 BEFORE hot-reload
    let mut persistent = TcpStream::connect(("127.0.0.1", fwd1_port)).await.unwrap();
    persistent.write_all(b"before-reload").await.unwrap();
    let mut r1 = [0u8; 13];
    persistent.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1, b"before-reload");

    // Hot-reload Exit & Entry to add Forward #2 and a new backup Exit while keeping Forward #1 intact
    let rule2 = ForwardRule {
        listen_port: 0,
        target_host: "127.0.0.1".to_string(),
        target_port: echo2.port(),
        proto: ForwardProto::Tcp,
    };
    let mut new_exit_cfg = exit_cfg;
    new_exit_cfg.forwards.push(rule2.clone());
    exit_node.reload_config(new_exit_cfg).await.unwrap();

    let mut new_entry_cfg = entry_cfg;
    new_entry_cfg.forwards.push(rule2);
    new_entry_cfg.backup_exits = vec!["198.51.100.99".to_string()];
    let msg = entry_node.reload_config(new_entry_cfg).await.unwrap();
    assert!(msg.contains("+1/-0"), "unexpected reload summary: {msg}");

    // 1. Existing persistent stream on Forward #1 MUST still be alive!
    persistent.write_all(b"after-reload!").await.unwrap();
    persistent.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1, b"after-reload!");
    drop(persistent);

    // 2. Newly hot-reloaded Forward #2 MUST immediately serve traffic!
    let bound_all = entry_node.current_bound_forwards().await;
    let fwd2_port = bound_all
        .iter()
        .find(|(tgt, _)| *tgt == echo2.port())
        .expect("newly reloaded forward #2 not bound")
        .1
        .port();
    let mut c2 = TcpStream::connect(("127.0.0.1", fwd2_port)).await.unwrap();
    c2.write_all(b"hello-from-hot-reloaded-rule").await.unwrap();
    let mut r2 = [0u8; 28];
    c2.read_exact(&mut r2).await.unwrap();
    assert_eq!(&r2, b"hello-from-hot-reloaded-rule");

    // 3. Live metrics reflect updated backup_exits and 2 forwards
    let snap = entry_node.metrics.snapshot().await;
    assert_eq!(snap.backup_exits, vec!["198.51.100.99".to_string()]);
    assert_eq!(snap.forwards.len(), 2);

    entry_node.shutdown();
    exit_node.shutdown();
}

/// 11. Verifies `[limits]` per-IP concurrent connection cap enforces rejection & RAII release on drop.
#[tokio::test]
async fn sim_per_ip_connection_limit_and_raii_release_e2e() {
    let echo = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let fwd = vec![ForwardRule {
        listen_port: 0,
        target_host: "127.0.0.1".to_string(),
        target_port: echo.port(),
        proto: ForwardProto::Tcp,
    }];
    let exit_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        fwd.clone(),
    );
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let mut entry_cfg = base_cfg(Role::Entry, psk, exit_node.bound_transports.clone(), fwd);
    entry_cfg.limits = LimitsConfig {
        max_conns_per_ip: 2,
        max_kbps_per_conn: 0,
        max_daily_gb: 0,
    };
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let fwd_port = entry_node.bound_forwards[0].1.port();

    // Hold 2 active connections open from 127.0.0.1
    let mut c1 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    let mut c2 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    c1.write_all(b"ping1").await.unwrap();
    c2.write_all(b"ping2").await.unwrap();
    let mut b = [0u8; 5];
    c1.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping1");
    c2.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping2");

    // 3rd concurrent connection from 127.0.0.1 must be immediately dropped by [limits]
    let mut c3 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    let _ = c3.write_all(b"ping3").await;
    let mut buf3 = [0u8; 16];
    let n3 = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut buf3))
        .await
        .expect("3rd connection should close quickly");
    assert!(
        matches!(n3, Ok(0) | Err(_)),
        "expected 3rd connection to be rejected by max_conns_per_ip=2, got {n3:?}"
    );
    drop(c3);

    // Drop c1 -> RAII IpConnGuard frees the slot immediately so a fresh connection succeeds
    drop(c1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c4 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    c4.write_all(b"ping4").await.unwrap();
    c4.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping4");

    drop(c2);
    drop(c4);
    entry_node.shutdown();
    exit_node.shutdown();
}

/// 12. Verifies pure-Rust ISO/IEC 18004 QR code generation for both SOCKS5 and HTTP proxy URIs.
#[tokio::test]
async fn sim_qr_code_generation_for_socks5_and_http_uris() {
    for uri in [
        "socks5://sam:StrongPass123@203.0.113.10:1080",
        "http://sam:StrongPass123@203.0.113.10:8081",
    ] {
        let matrix = hopguard::qr::encode_qr_matrix(uri).unwrap();
        assert!(matrix.len() >= 25 && matrix.len() <= 41);
        let lines = hopguard::qr::render_terminal_qr(uri).unwrap();
        assert!(!lines.is_empty());
        assert!(lines.iter().all(|l| l.chars().count() == matrix.len() + 4));
    }
}

/// 13. Reverse-Dial Mode + Built-in Authenticated SOCKS5 + Built-in Authenticated HTTP CONNECT Proxy combined!
#[tokio::test]
async fn sim_reverse_mode_with_builtin_socks5_and_http_proxy_e2e() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    let echo = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let s5 = Socks5Config {
        enabled: true,
        listen_port: 0,
        username: Some("sam".to_string()),
        password: Some("revpass".to_string()),
        allow_private_targets: true,
    };
    let hp = HttpProxyConfig {
        enabled: true,
        listen_port: 0,
        username: Some("sam".to_string()),
        password: Some("revpass".to_string()),
        allow_private_targets: true,
    };

    let mut entry_cfg = base_cfg(
        Role::Entry,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpTls,
            port: 0,
            ws_path: None,
            sni: Some("cdn.cloudflare.net".to_string()),
            ws_host: None,
        }],
        vec![],
    );
    entry_cfg.mode = TunnelMode::Reverse;
    entry_cfg.exit_host = None;
    entry_cfg.pool.size = 2;
    entry_cfg.socks5 = s5.clone();
    entry_cfg.http_proxy = hp.clone();
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();

    let mut exit_cfg = base_cfg(
        Role::Exit,
        psk,
        entry_node.bound_reverse_transports.clone(),
        vec![],
    );
    exit_cfg.mode = TunnelMode::Reverse;
    exit_cfg.exit_host = None;
    exit_cfg.entry_host = Some("127.0.0.1".to_string());
    exit_cfg.pool.size = 2;
    exit_cfg.socks5 = s5;
    exit_cfg.http_proxy = hp;
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    // Wait for reverse TLS pool to connect
    let mut ready = false;
    for _ in 0..80 {
        if entry_node.metrics.snapshot().await.pool_healthy >= 2 {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "reverse TLS pool never became ready");

    // 1. Authenticated SOCKS5 over Reverse-Dial
    let s5_port = entry_node.bound_socks5.unwrap().port();
    let mut c1 = TcpStream::connect(("127.0.0.1", s5_port)).await.unwrap();
    c1.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut b2 = [0u8; 2];
    c1.read_exact(&mut b2).await.unwrap();
    assert_eq!(b2, [0x05, 0x02]);
    let mut auth = vec![0x01, 3];
    auth.extend_from_slice(b"sam");
    auth.push(7);
    auth.extend_from_slice(b"revpass");
    c1.write_all(&auth).await.unwrap();
    c1.read_exact(&mut b2).await.unwrap();
    assert_eq!(b2, [0x01, 0x00]);
    let pb = echo.port().to_be_bytes();
    c1.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    c1.read_exact(&mut rep).await.unwrap();
    assert_eq!((rep[0], rep[1]), (0x05, 0x00));
    c1.write_all(b"reverse-socks5-works").await.unwrap();
    let mut rec = [0u8; 20];
    c1.read_exact(&mut rec).await.unwrap();
    assert_eq!(&rec, b"reverse-socks5-works");
    drop(c1);

    // 2. Authenticated HTTP CONNECT over Reverse-Dial
    let hp_port = entry_node.bound_http_proxy.unwrap().port();
    let cred = B64.encode("sam:revpass");
    let mut c2 = TcpStream::connect(("127.0.0.1", hp_port)).await.unwrap();
    c2.write_all(
        format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {cred}\r\n\r\n",
            echo.port(),
            echo.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = [0u8; 39];
    c2.read_exact(&mut head).await.unwrap();
    assert!(std::str::from_utf8(&head)
        .unwrap()
        .starts_with("HTTP/1.1 200"));
    c2.write_all(b"reverse-http-ok!").await.unwrap();
    let mut rec2 = [0u8; 16];
    c2.read_exact(&mut rec2).await.unwrap();
    assert_eq!(&rec2, b"reverse-http-ok!");

    exit_node.shutdown();
    entry_node.shutdown();
}

/// 14. Total Blackout & Automatic Self-Healing Recovery:
/// All Exits go dark -> clients fail fast without hanging -> Exit recovers -> Entry heals automatically.
#[tokio::test]
async fn sim_total_blackout_and_automatic_self_healing_recovery_e2e() {
    let echo = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let fast_probe = ProbeConfig {
        interval_secs: 1,
        frames: 6,
        frame_size: 256,
        timeout_secs: 2,
        fail_threshold: 1,
    };
    let fwd = vec![ForwardRule {
        listen_port: 0,
        target_host: "127.0.0.1".to_string(),
        target_port: echo.port(),
        proto: ForwardProto::Tcp,
    }];

    let mut exit1_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        fwd.clone(),
    );
    exit1_cfg.probe = fast_probe.clone();
    exit1_cfg.pool.size = 2;
    let exit1 = exit::start_exit(exit1_cfg).await.unwrap();
    let fixed_port = exit1.bound_transports[0].port;

    let mut entry_cfg = base_cfg(
        Role::Entry,
        psk.clone(),
        exit1.bound_transports.clone(),
        fwd.clone(),
    );
    entry_cfg.probe = fast_probe.clone();
    entry_cfg.pool.size = 2;
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let fwd_port = entry_node.bound_forwards[0].1.port();

    // Baseline works
    let mut c1 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    c1.write_all(b"pre-blackout").await.unwrap();
    let mut b = [0u8; 12];
    c1.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"pre-blackout");
    drop(c1);

    // Total blackout: shut down the only Exit
    exit1.shutdown();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Client during total blackout must fail cleanly within 5s (no indefinite hang)
    let mut c_dark = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    let _ = c_dark.write_all(b"during-blackout").await;
    let mut tmp = [0u8; 32];
    let dark_res = tokio::time::timeout(Duration::from_secs(5), c_dark.read(&mut tmp))
        .await
        .expect("client hung during total blackout");
    assert!(matches!(dark_res, Ok(0) | Err(_)));
    drop(c_dark);

    // Bring Exit back online on the exact same port
    let mut exit2_cfg = base_cfg(
        Role::Exit,
        psk,
        vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: fixed_port,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        fwd,
    );
    exit2_cfg.probe = fast_probe;
    exit2_cfg.pool.size = 2;
    let exit2 = exit::start_exit(exit2_cfg).await.unwrap();

    // Wait for Entry to self-heal automatically (after 2s failover cooldown + 1s probe tick)
    let mut healed = false;
    for _ in 0..80 {
        if let Ok(mut c) = TcpStream::connect(("127.0.0.1", fwd_port)).await {
            let payload: Vec<u8> = (0..16384).map(|i| (i % 241) as u8).collect();
            if c.write_all(&payload).await.is_ok() {
                let mut rec = vec![0u8; payload.len()];
                if tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut rec))
                    .await
                    .is_ok_and(|r| r.is_ok())
                    && rec == payload
                {
                    healed = true;
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(
        healed,
        "Entry failed to self-heal after total Exit blackout recovery"
    );

    entry_node.shutdown();
    exit2.shutdown();
}

/// 15. Full IPv6 `[::1]` Dual-Stack E2E: Exit + Entry bound on `::1`, TCP forward, UDP forward,
/// SOCKS5 IPv6 (`ATYP=0x04`), and HTTP `CONNECT [::1]:port`.
#[tokio::test]
async fn sim_ipv6_loopback_tcp_udp_socks5_and_http_connect_e2e() {
    let tcp_v6 = match TcpListener::bind("[::1]:0").await {
        Ok(l) => l,
        Err(_) => return, // Host lacks IPv6 loopback
    };
    let tcp_v6_port = tcp_v6.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_v6.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let udp_v6 = UdpSocket::bind("[::1]:0").await.unwrap();
    let udp_v6_port = udp_v6.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_v6.recv_from(&mut buf).await {
            let _ = udp_v6.send_to(&buf[..n], peer).await;
        }
    });

    let psk = generate_psk_hex();
    let fwds = vec![
        ForwardRule {
            listen_port: 0,
            target_host: "::1".to_string(),
            target_port: tcp_v6_port,
            proto: ForwardProto::Tcp,
        },
        ForwardRule {
            listen_port: 0,
            target_host: "::1".to_string(),
            target_port: udp_v6_port,
            proto: ForwardProto::Udp,
        },
    ];
    let s5 = Socks5Config {
        enabled: true,
        listen_port: 0,
        username: None,
        password: None,
        allow_private_targets: true,
    };
    let hp = HttpProxyConfig {
        enabled: true,
        listen_port: 0,
        username: None,
        password: None,
        allow_private_targets: true,
    };

    let mut exit_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpTls,
            port: 0,
            ws_path: None,
            sni: Some("localhost".to_string()),
            ws_host: None,
        }],
        fwds.clone(),
    );
    exit_cfg.exit_host = Some("::1".to_string());
    exit_cfg.bind_ip = Some("::1".to_string());
    exit_cfg.metrics_addr = "[::1]:0".to_string();
    exit_cfg.socks5 = s5.clone();
    exit_cfg.http_proxy = hp.clone();
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let mut entry_cfg = base_cfg(Role::Entry, psk, exit_node.bound_transports.clone(), fwds);
    entry_cfg.exit_host = Some("::1".to_string());
    entry_cfg.bind_ip = Some("::1".to_string());
    entry_cfg.metrics_addr = "[::1]:0".to_string();
    entry_cfg.socks5 = s5;
    entry_cfg.http_proxy = hp;
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();

    // 1. IPv6 TCP forward
    let mut tc = TcpStream::connect(entry_node.bound_forwards[0].1)
        .await
        .unwrap();
    tc.write_all(b"ipv6-tcp-ok").await.unwrap();
    let mut tb = [0u8; 11];
    tc.read_exact(&mut tb).await.unwrap();
    assert_eq!(&tb, b"ipv6-tcp-ok");
    drop(tc);

    // 2. IPv6 UDP forward
    let uc = UdpSocket::bind("[::1]:0").await.unwrap();
    uc.send_to(b"ipv6-udp-ok", entry_node.bound_udp_forwards[0].1)
        .await
        .unwrap();
    let mut ub = [0u8; 64];
    let (un, _) = tokio::time::timeout(Duration::from_secs(3), uc.recv_from(&mut ub))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ub[..un], b"ipv6-udp-ok");

    // 3. SOCKS5 IPv6 ATYP=0x04 CONNECT to ::1
    let mut sc = TcpStream::connect(entry_node.bound_socks5.unwrap())
        .await
        .unwrap();
    sc.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut m2 = [0u8; 2];
    sc.read_exact(&mut m2).await.unwrap();
    assert_eq!(m2, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x04];
    req.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    req.extend_from_slice(&tcp_v6_port.to_be_bytes());
    sc.write_all(&req).await.unwrap();
    let mut srep = [0u8; 10];
    sc.read_exact(&mut srep).await.unwrap();
    assert_eq!((srep[0], srep[1]), (0x05, 0x00));
    sc.write_all(b"ipv6-s5-ok").await.unwrap();
    let mut sb = [0u8; 10];
    sc.read_exact(&mut sb).await.unwrap();
    assert_eq!(&sb, b"ipv6-s5-ok");
    drop(sc);

    // 4. HTTP CONNECT [::1]:port
    let mut hc = TcpStream::connect(entry_node.bound_http_proxy.unwrap())
        .await
        .unwrap();
    hc.write_all(
        format!("CONNECT [::1]:{tcp_v6_port} HTTP/1.1\r\nHost: [::1]:{tcp_v6_port}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut hhead = [0u8; 39];
    hc.read_exact(&mut hhead).await.unwrap();
    assert!(std::str::from_utf8(&hhead)
        .unwrap()
        .starts_with("HTTP/1.1 200"));
    hc.write_all(b"ipv6-http-ok").await.unwrap();
    let mut hb = [0u8; 12];
    hc.read_exact(&mut hb).await.unwrap();
    assert_eq!(&hb, b"ipv6-http-ok");

    entry_node.shutdown();
    exit_node.shutdown();
}

/// 16. Hot-Reload removing an old forward rule (`+1/-1`) unbinds the removed port cleanly
/// while preserving active connections on unchanged rules.
#[tokio::test]
async fn sim_hot_reload_removes_old_forward_and_replaces_rule_e2e() {
    let echo1 = spawn_echo_server().await;
    let echo2 = spawn_echo_server().await;
    let echo3 = spawn_echo_server().await;
    let psk = generate_psk_hex();

    // Reserve explicit ports so ForwardKey matches identically
    let p1 = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let p2 = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let p3 = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    let r1 = ForwardRule {
        listen_port: p1,
        target_host: "127.0.0.1".to_string(),
        target_port: echo1.port(),
        proto: ForwardProto::Tcp,
    };
    let r2 = ForwardRule {
        listen_port: p2,
        target_host: "127.0.0.1".to_string(),
        target_port: echo2.port(),
        proto: ForwardProto::Tcp,
    };
    let r3 = ForwardRule {
        listen_port: p3,
        target_host: "127.0.0.1".to_string(),
        target_port: echo3.port(),
        proto: ForwardProto::Tcp,
    };

    let exit_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        vec![r1.clone(), r2.clone()],
    );
    let exit_node = exit::start_exit(exit_cfg.clone()).await.unwrap();
    let entry_cfg = base_cfg(
        Role::Entry,
        psk,
        exit_node.bound_transports.clone(),
        vec![r1, r2.clone()],
    );
    let entry_node = entry::start_entry(entry_cfg.clone()).await.unwrap();

    // Hold persistent stream on rule2
    let mut keep_alive = TcpStream::connect(("127.0.0.1", p2)).await.unwrap();
    keep_alive.write_all(b"still-up").await.unwrap();
    let mut kb = [0u8; 8];
    keep_alive.read_exact(&mut kb).await.unwrap();
    assert_eq!(&kb, b"still-up");

    // Hot-reload: remove r1, keep r2, add r3 (+1/-1)
    let mut new_exit = exit_cfg;
    new_exit.forwards = vec![r2.clone(), r3.clone()];
    exit_node.reload_config(new_exit).await.unwrap();

    let mut new_entry = entry_cfg;
    new_entry.forwards = vec![r2, r3];
    let summary = entry_node.reload_config(new_entry).await.unwrap();
    assert!(summary.contains("+1/-1"), "expected +1/-1, got: {summary}");

    // Give removed listener task a tick to drop its TcpListener
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Removed port p1 must refuse new connections
    assert!(
        TcpStream::connect(("127.0.0.1", p1)).await.is_err(),
        "removed forward port p1 still accepted connections"
    );

    // Unchanged rule2 active stream MUST remain alive
    keep_alive.write_all(b"survived").await.unwrap();
    keep_alive.read_exact(&mut kb).await.unwrap();
    assert_eq!(&kb, b"survived");
    drop(keep_alive);

    // Newly added rule3 must work immediately
    let mut c3 = TcpStream::connect(("127.0.0.1", p3)).await.unwrap();
    c3.write_all(b"new-rule3").await.unwrap();
    let mut b3 = [0u8; 9];
    c3.read_exact(&mut b3).await.unwrap();
    assert_eq!(&b3, b"new-rule3");

    entry_node.shutdown();
    exit_node.shutdown();
}

/// 17. Token-Bucket Rate Limiter (`max_kbps_per_conn`) throttles live transfers cleanly
/// with 100% byte integrity and zero stalls.
#[tokio::test]
async fn sim_rate_limited_stream_throttling_and_integrity_e2e() {
    let echo = spawn_echo_server().await;
    let psk = generate_psk_hex();
    let fwd = vec![ForwardRule {
        listen_port: 0,
        target_host: "127.0.0.1".to_string(),
        target_port: echo.port(),
        proto: ForwardProto::Tcp,
    }];

    let exit_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        fwd.clone(),
    );
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let mut entry_cfg = base_cfg(Role::Entry, psk, exit_node.bound_transports.clone(), fwd);
    entry_cfg.limits = LimitsConfig {
        max_conns_per_ip: 0,
        max_kbps_per_conn: 256, // 256 KiB/s cap
        max_daily_gb: 0,
    };
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let fwd_port = entry_node.bound_forwards[0].1.port();

    let payload: Vec<u8> = (0..384 * 1024).map(|i| (i % 251) as u8).collect();
    let t0 = Instant::now();
    let mut c = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    let send_data = payload.clone();
    let (mut cr, mut cw) = c.split();
    let writer = async move {
        cw.write_all(&send_data).await.unwrap();
        cw.shutdown().await.unwrap();
    };
    let mut rec = vec![0u8; payload.len()];
    let reader = async {
        cr.read_exact(&mut rec).await.unwrap();
    };
    tokio::join!(writer, reader);
    let elapsed = t0.elapsed();

    assert_eq!(rec, payload, "rate-limited payload corrupted");
    // Initial burst is 256 KiB; remaining 128 KiB at 256 KiB/s takes ~500ms (>= 250ms allowing timer jitter)
    assert!(
        elapsed >= Duration::from_millis(250),
        "rate limiter did not throttle 384 KiB at 256 KiB/s (elapsed={elapsed:?})"
    );

    entry_node.shutdown();
    exit_node.shutdown();
}

/// 18. Half-Closed TCP FIN Propagation (`shutdown(Write)` then read full 64 KiB response)
/// over BOTH `TcpTls` and `Wss` transports (matches HTTP/1.0, Git, and RPC protocols).
#[tokio::test]
async fn sim_half_closed_tcp_fin_propagation_over_tls_and_wss_e2e() {
    let response_body: Vec<u8> = (0..65536).map(|i| ((i * 7) % 251) as u8).collect();
    let resp_clone = response_body.clone();

    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_port = srv.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = srv.accept().await {
            let body = resp_clone.clone();
            tokio::spawn(async move {
                let mut req = Vec::new();
                // Wait strictly for client write-half EOF (TCP FIN) before replying!
                if s.read_to_end(&mut req).await.is_ok() && req.len() == 4096 {
                    let _ = s.write_all(&body).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    for kind in [TransportKind::TcpTls, TransportKind::Wss] {
        let psk = generate_psk_hex();
        let ep = TransportEndpoint {
            kind,
            port: 0,
            ws_path: Some("/ws/halfclose".to_string()),
            sni: Some("localhost".to_string()),
            ws_host: None,
        };
        let fwd = vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: srv_port,
            proto: ForwardProto::Tcp,
        }];
        let exit_node = exit::start_exit(base_cfg(Role::Exit, psk.clone(), vec![ep], fwd.clone()))
            .await
            .unwrap();
        let entry_node = entry::start_entry(base_cfg(
            Role::Entry,
            psk,
            exit_node.bound_transports.clone(),
            fwd,
        ))
        .await
        .unwrap();

        let mut c = TcpStream::connect(("127.0.0.1", entry_node.bound_forwards[0].1.port()))
            .await
            .unwrap();
        c.write_all(&vec![0xABu8; 4096]).await.unwrap();
        c.shutdown().await.unwrap(); // Half-close write side (TCP FIN)

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got))
            .await
            .expect("half-closed response timed out")
            .unwrap();
        assert_eq!(
            got, response_body,
            "half-closed response mismatch on {kind}"
        );

        entry_node.shutdown();
        exit_node.shutdown();
    }
}

/// 19. Large 4 MiB Continuous Stream + 100 x 1400-byte WireGuard/AmneziaWG MTU UDP Datagrams over `Wss`.
#[tokio::test]
async fn sim_large_4mib_stream_and_mtu_1400_udp_wireguard_simulation_e2e() {
    let tcp_echo = spawn_echo_server().await;
    let udp_echo = spawn_udp_echo_server().await;
    let psk = generate_psk_hex();

    let fwds = vec![
        ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: tcp_echo.port(),
            proto: ForwardProto::Tcp,
        },
        ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: udp_echo.port(),
            proto: ForwardProto::Udp,
        },
    ];
    let exit_node = exit::start_exit(base_cfg(
        Role::Exit,
        psk.clone(),
        vec![TransportEndpoint {
            kind: TransportKind::Wss,
            port: 0,
            ws_path: Some("/ws/bulk".to_string()),
            sni: Some("cdn.cloudflare.net".to_string()),
            ws_host: Some("cdn.cloudflare.net".to_string()),
        }],
        fwds.clone(),
    ))
    .await
    .unwrap();
    let entry_node = entry::start_entry(base_cfg(
        Role::Entry,
        psk,
        exit_node.bound_transports.clone(),
        fwds,
    ))
    .await
    .unwrap();

    let tcp_port = entry_node.bound_forwards[0].1.port();
    let udp_port = entry_node.bound_udp_forwards[0].1.port();

    // 4 MiB continuous stream over WSS
    let big: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let send_big = big.clone();
    let mut c = TcpStream::connect(("127.0.0.1", tcp_port)).await.unwrap();
    let (mut cr, mut cw) = c.split();
    let mut got = vec![0u8; big.len()];
    let w_fut = async move {
        cw.write_all(&send_big).await.unwrap();
        cw.shutdown().await.unwrap();
    };
    let r_fut = async {
        cr.read_exact(&mut got).await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(w_fut, r_fut);
    })
    .await
    .expect("4 MiB WSS stream timed out");
    assert_eq!(got, big, "4 MiB WSS payload mismatch");

    // 100 x 1400-byte WireGuard/AmneziaWG MTU UDP packets over WSS
    let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut ubuf = [0u8; 2048];
    for seq in 0..100u16 {
        let mut pkt = vec![0u8; 1400];
        pkt[0..2].copy_from_slice(&seq.to_be_bytes());
        for (i, b) in pkt.iter_mut().enumerate().skip(2) {
            *b = ((seq as usize + i) % 251) as u8;
        }
        u.send_to(&pkt, ("127.0.0.1", udp_port)).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), u.recv_from(&mut ubuf))
            .await
            .expect("1400B UDP packet timed out")
            .unwrap();
        assert_eq!(&ubuf[..n], &pkt[..], "1400B UDP mismatch at seq {seq}");
    }

    entry_node.shutdown();
    exit_node.shutdown();
}

/// 20. Hostile Fuzz / Malformed Traffic Wave against SOCKS5, HTTP Proxy, Metrics HTTP, and Exit Transports:
/// proves zero panics/crashes and unaffected healthy traffic immediately afterward.
#[tokio::test]
async fn sim_malformed_fuzz_attacks_do_not_crash_or_degrade_live_node_e2e() {
    let echo = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let fwds = vec![ForwardRule {
        listen_port: 0,
        target_host: "127.0.0.1".to_string(),
        target_port: echo.port(),
        proto: ForwardProto::Tcp,
    }];
    let s5 = Socks5Config {
        enabled: true,
        listen_port: 0,
        username: Some("sam".to_string()),
        password: Some("fuzzpass".to_string()),
        allow_private_targets: true,
    };
    let hp = HttpProxyConfig {
        enabled: true,
        listen_port: 0,
        username: Some("sam".to_string()),
        password: Some("fuzzpass".to_string()),
        allow_private_targets: true,
    };

    let mut exit_cfg = base_cfg(
        Role::Exit,
        psk.clone(),
        vec![
            TransportEndpoint {
                kind: TransportKind::TcpMux,
                port: 0,
                ws_path: None,
                sni: None,
                ws_host: None,
            },
            TransportEndpoint {
                kind: TransportKind::WsMux,
                port: 0,
                ws_path: Some("/ws/real".to_string()),
                sni: None,
                ws_host: None,
            },
        ],
        fwds.clone(),
    );
    exit_cfg.socks5 = s5.clone();
    exit_cfg.http_proxy = hp.clone();
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let mut entry_cfg = base_cfg(Role::Entry, psk, exit_node.bound_transports.clone(), fwds);
    entry_cfg.socks5 = s5;
    entry_cfg.http_proxy = hp;
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();

    let tcp_port = entry_node.bound_forwards[0].1.port();
    let s5_port = entry_node.bound_socks5.unwrap().port();
    let hp_port = entry_node.bound_http_proxy.unwrap().port();
    let metrics_port = entry_node.metrics_addr.port();
    let exit_tcpmux_port = exit_node.bound_transports[0].port;
    let exit_wsmux_port = exit_node.bound_transports[1].port;

    // 1. Garbage + invalid version on SOCKS5
    for garbage in [
        vec![0x04, 0x01, 0x00, 0x50],
        vec![0xFF, 0xFE, 0xFD, 0xFC, 0x00, 0x01],
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
    ] {
        let mut s = TcpStream::connect(("127.0.0.1", s5_port)).await.unwrap();
        let _ = s.write_all(&garbage).await;
        let _ = s.shutdown().await;
    }

    // 2. Oversized header (>16 KiB) on HTTP proxy -> 431
    let mut hp_big = TcpStream::connect(("127.0.0.1", hp_port)).await.unwrap();
    let huge_hdr = format!(
        "CONNECT example.com:443 HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
        "A".repeat(20_000)
    );
    let _ = hp_big.write_all(huge_hdr.as_bytes()).await;
    let mut hp_resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), hp_big.read_to_end(&mut hp_resp)).await;
    assert!(
        String::from_utf8_lossy(&hp_resp).starts_with("HTTP/1.1 431"),
        "expected 431 on oversized HTTP proxy header, got: {}",
        String::from_utf8_lossy(&hp_resp)
    );

    // 3. Invalid UTF-8 & truncated garbage on HTTP proxy
    for bad in [
        vec![0xFF, 0xFE, b'\r', b'\n', b'\r', b'\n'],
        b"BAD\r\n\r\n".to_vec(),
    ] {
        let mut s = TcpStream::connect(("127.0.0.1", hp_port)).await.unwrap();
        let _ = s.write_all(&bad).await;
        let _ = s.shutdown().await;
    }

    // 4. Oversized request on Metrics HTTP -> 413
    let mut m_big = TcpStream::connect(("127.0.0.1", metrics_port))
        .await
        .unwrap();
    let m_req = format!(
        "POST /api/switch HTTP/1.1\r\nHost: 127.0.0.1:{metrics_port}\r\nContent-Type: application/json\r\nContent-Length: 999999\r\n\r\n"
    );
    let _ = m_big.write_all(m_req.as_bytes()).await;
    let mut m_resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), m_big.read_to_end(&mut m_resp)).await;
    assert!(String::from_utf8_lossy(&m_resp).starts_with("HTTP/1.1 413"));

    // 5. Short HTTP/1.0 active probe on Exit TcpMux -> immediate 404 decoy
    let mut p_exit = TcpStream::connect(("127.0.0.1", exit_tcpmux_port))
        .await
        .unwrap();
    p_exit.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    let mut decoy = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), p_exit.read_to_end(&mut decoy))
        .await
        .expect("decoy probe hung")
        .unwrap();
    assert!(String::from_utf8_lossy(&decoy).starts_with("HTTP/1.1 404"));

    // 6. Wrong WS path on Exit WsMux -> 404
    let mut p_ws = TcpStream::connect(("127.0.0.1", exit_wsmux_port))
        .await
        .unwrap();
    p_ws.write_all(
        format!(
            "GET /fake HTTP/1.1\r\nHost: 127.0.0.1:{exit_wsmux_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut ws_resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), p_ws.read_to_end(&mut ws_resp)).await;
    assert!(String::from_utf8_lossy(&ws_resp).starts_with("HTTP/1.1 404"));

    // Immediately verify legitimate traffic still works flawlessly and active_conns == 0
    let mut good = TcpStream::connect(("127.0.0.1", tcp_port)).await.unwrap();
    good.write_all(b"post-fuzz-healthy").await.unwrap();
    let mut gb = [0u8; 17];
    good.read_exact(&mut gb).await.unwrap();
    assert_eq!(&gb, b"post-fuzz-healthy");
    drop(good);

    let mut clean = false;
    for _ in 0..40 {
        if entry_node.metrics.snapshot().await.active_conns == 0
            && exit_node.metrics.snapshot().await.active_conns == 0
        {
            clean = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(clean, "active_conns drifted after fuzz wave");

    entry_node.shutdown();
    exit_node.shutdown();
}

/// 21. Single-Server Client Mode E2E: Exit encodes `hg1://` pairing token -> local client decodes
/// with `into_client_config`, binds loopback SOCKS5 + HTTP CONNECT listeners, and forwards real
/// encrypted traffic directly to Exit without a second relay VPS.
#[tokio::test]
async fn sim_single_server_client_mode_direct_to_exit_e2e() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use hopguard::config::PairingToken;

    let echo = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let mut exit_cfg = base_cfg(
        Role::Exit,
        psk,
        vec![TransportEndpoint {
            kind: TransportKind::TcpTls,
            port: 0,
            ws_path: None,
            sni: Some("cdn.cloudflare.net".to_string()),
            ws_host: None,
        }],
        vec![ForwardRule {
            listen_port: 443,
            target_host: "127.0.0.1".to_string(),
            target_port: echo.port(),
            proto: ForwardProto::Tcp,
        }],
    );
    exit_cfg.socks5 = Socks5Config {
        enabled: true,
        listen_port: 1080,
        username: Some("client".to_string()),
        password: Some("onevpspass".to_string()),
        allow_private_targets: true,
    };
    let exit_node = exit::start_exit(exit_cfg.clone()).await.unwrap();

    // Update exit_cfg with bound transport port so pairing token carries real ephemeral port.
    exit_cfg.transports = exit_node.bound_transports.clone();
    let encoded_token = exit_cfg.encode_token().unwrap();
    let tok = PairingToken::decode(&encoded_token).unwrap();

    // Allocate two free loopback ports for local SOCKS5 & HTTP CONNECT listeners.
    let s5_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let s5_port = s5_l.local_addr().unwrap().port();
    drop(s5_l);
    let hp_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let hp_port = hp_l.local_addr().unwrap().port();
    drop(hp_l);

    let mut client_cfg = tok
        .into_client_config(s5_port, hp_port, None, false)
        .unwrap();
    client_cfg.metrics_addr = "127.0.0.1:0".to_string();
    assert_eq!(client_cfg.bind_ip.as_deref(), Some("127.0.0.1"));
    assert!(client_cfg.forwards.is_empty());

    let client_node = entry::start_entry(client_cfg).await.unwrap();
    let bound_s5 = client_node.bound_socks5.unwrap();
    let bound_hp = client_node.bound_http_proxy.unwrap();
    assert_eq!(bound_s5.ip().to_string(), "127.0.0.1");
    assert_eq!(bound_hp.ip().to_string(), "127.0.0.1");

    // 1. Authenticated SOCKS5 over 1-server client tunnel -> echo
    let mut s5 = TcpStream::connect(bound_s5).await.unwrap();
    s5.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut method = [0u8; 2];
    s5.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x02]);

    let mut auth_pkt = vec![0x01, b"client".len() as u8];
    auth_pkt.extend_from_slice(b"client");
    auth_pkt.push(b"onevpspass".len() as u8);
    auth_pkt.extend_from_slice(b"onevpspass");
    s5.write_all(&auth_pkt).await.unwrap();
    let mut auth_rep = [0u8; 2];
    s5.read_exact(&mut auth_rep).await.unwrap();
    assert_eq!(auth_rep, [0x01, 0x00]);

    let mut conn = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    conn.extend_from_slice(&echo.port().to_be_bytes());
    s5.write_all(&conn).await.unwrap();
    let mut rep = [0u8; 10];
    s5.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);

    s5.write_all(b"single-server-socks5-ok").await.unwrap();
    let mut rec = [0u8; 23];
    s5.read_exact(&mut rec).await.unwrap();
    assert_eq!(&rec, b"single-server-socks5-ok");
    drop(s5);

    // 2. Authenticated HTTP CONNECT over 1-server client tunnel -> echo
    let mut hp = TcpStream::connect(bound_hp).await.unwrap();
    let creds = B64.encode(b"client:onevpspass");
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Authorization: Basic {creds}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    hp.write_all(req.as_bytes()).await.unwrap();
    let mut hdr = vec![0u8; 512];
    let mut total = 0usize;
    loop {
        let n = hp.read(&mut hdr[total..]).await.unwrap();
        assert!(n > 0);
        total += n;
        if hdr[..total].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    assert!(String::from_utf8_lossy(&hdr[..total]).starts_with("HTTP/1.1 200"));

    hp.write_all(b"single-server-http-connect-ok")
        .await
        .unwrap();
    let mut hrec = [0u8; 29];
    hp.read_exact(&mut hrec).await.unwrap();
    assert_eq!(&hrec, b"single-server-http-connect-ok");
    drop(hp);

    client_node.shutdown();
    exit_node.shutdown();
}
