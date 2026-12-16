use hopguard::config::{
    generate_psk_hex, AlertConfig, Config, ForwardProto, ForwardRule, HttpProxyConfig,
    LimitsConfig, PoolConfig, PortHopConfig, ProbeConfig, Role, Socks5Config, TransportEndpoint,
    TransportKind, TunnelMode,
};
use hopguard::engine::{entry, exit};
use hopguard::metrics::StatusSnapshot;
use hopguard::mux::MuxClient;
use hopguard::probe::{run_sustained_probe, ProbeResult};
use hopguard::transport;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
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

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, String) {
    let target = SocketAddr::from(([127, 0, 0, 1], addr.port()));
    let mut stream = TcpStream::connect(target).await.unwrap();
    let body_str = body.unwrap_or("");
    let req = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {target}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
            body_str.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n")
    };
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, resp_body.to_string())
}

fn fast_probe_cfg() -> ProbeConfig {
    ProbeConfig {
        interval_secs: 30,
        frames: 8,
        frame_size: 256,
        timeout_secs: 4,
        fail_threshold: 2,
    }
}

#[tokio::test]
async fn test_all_transports_e2e_forwarding() {
    let echo_addr = spawn_echo_server().await;
    let payload: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();

    for kind in [
        TransportKind::TcpMux,
        TransportKind::WsMux,
        TransportKind::TcpTls,
        TransportKind::Wss,
    ] {
        let psk = generate_psk_hex();
        let exit_cfg = Config {
            role: Role::Exit,
            psk: psk.clone(),
            exit_host: Some("127.0.0.1".to_string()),
            transports: vec![TransportEndpoint {
                kind,
                port: 0,
                ws_path: Some("/ws/test".to_string()),
                sni: Some("localhost".to_string()),
                ws_host: None,
            }],
            forwards: vec![ForwardRule {
                listen_port: 0,
                target_host: "127.0.0.1".to_string(),
                target_port: echo_addr.port(),
                proto: ForwardProto::Tcp,
            }],
            probe: fast_probe_cfg(),
            pool: PoolConfig::default(),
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
        };

        let exit_node = exit::start_exit(exit_cfg).await.unwrap();

        let entry_cfg = Config {
            role: Role::Entry,
            psk,
            exit_host: Some("127.0.0.1".to_string()),
            transports: exit_node.bound_transports.clone(),
            forwards: vec![ForwardRule {
                listen_port: 0,
                target_host: "127.0.0.1".to_string(),
                target_port: echo_addr.port(),
                proto: ForwardProto::Tcp,
            }],
            probe: fast_probe_cfg(),
            pool: PoolConfig::default(),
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
        };

        let entry_node = entry::start_entry(entry_cfg).await.unwrap();
        let fwd_port = entry_node.bound_forwards[0].1.port();

        let mut client = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
        client.write_all(&payload).await.unwrap();
        let mut received = vec![0u8; payload.len()];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload, "mismatch on transport {kind}");
        let _ = client.shutdown().await;
        drop(client);

        for _ in 0..20 {
            if entry_node.metrics.snapshot().await.active_conns == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let snap = entry_node.metrics.snapshot().await;
        assert_eq!(snap.active_transport, Some(kind));
        assert!(snap.total_conns >= 1);
        assert!(snap.bytes_tx >= payload.len() as u64);
        assert!(snap.bytes_rx >= payload.len() as u64);

        entry_node.shutdown();
        exit_node.shutdown();
    }
}

#[tokio::test]
async fn test_concurrent_32_stream_tcp_flood() {
    let echo_addr = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let exit_cfg = Config {
        role: Role::Exit,
        psk: psk.clone(),
        exit_host: Some("127.0.0.1".to_string()),
        transports: vec![TransportEndpoint {
            kind: TransportKind::TcpTls,
            port: 0,
            ws_path: None,
            sni: Some("localhost".to_string()),
            ws_host: None,
        }],
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 3,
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
    };
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let entry_cfg = Config {
        role: Role::Entry,
        psk,
        exit_host: Some("127.0.0.1".to_string()),
        transports: exit_node.bound_transports.clone(),
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 3,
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
    };
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let fwd_port = entry_node.bound_forwards[0].1.port();

    let snap = entry_node.metrics.snapshot().await;
    assert_eq!(snap.pool_size, 3);
    assert_eq!(snap.pool_healthy, 3);

    let mut handles = Vec::with_capacity(32);
    for worker_id in 0..32u8 {
        handles.push(tokio::spawn(async move {
            let payload: Vec<u8> = (0..16384)
                .map(|i| worker_id.wrapping_add((i % 199) as u8))
                .collect();
            let mut stream = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            let mut got = vec![0u8; payload.len()];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, payload, "stream {worker_id} corruption");
            let _ = stream.shutdown().await;
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    let final_snap = entry_node.metrics.snapshot().await;
    assert!(final_snap.total_conns >= 32);

    entry_node.shutdown();
    exit_node.shutdown();
}

#[tokio::test]
async fn test_udp_e2e_forwarding() {
    let udp_echo = spawn_udp_echo_server().await;

    for kind in [TransportKind::TcpTls, TransportKind::Wss] {
        let psk = generate_psk_hex();
        let exit_cfg = Config {
            role: Role::Exit,
            psk: psk.clone(),
            exit_host: Some("127.0.0.1".to_string()),
            transports: vec![TransportEndpoint {
                kind,
                port: 0,
                ws_path: Some("/ws/udp".to_string()),
                sni: Some("localhost".to_string()),
                ws_host: None,
            }],
            forwards: vec![ForwardRule {
                listen_port: 0,
                target_host: "127.0.0.1".to_string(),
                target_port: udp_echo.port(),
                proto: ForwardProto::Udp,
            }],
            probe: fast_probe_cfg(),
            pool: PoolConfig::default(),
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
        };
        let exit_node = exit::start_exit(exit_cfg).await.unwrap();

        let entry_cfg = Config {
            role: Role::Entry,
            psk,
            exit_host: Some("127.0.0.1".to_string()),
            transports: exit_node.bound_transports.clone(),
            forwards: vec![ForwardRule {
                listen_port: 0,
                target_host: "127.0.0.1".to_string(),
                target_port: udp_echo.port(),
                proto: ForwardProto::Udp,
            }],
            probe: fast_probe_cfg(),
            pool: PoolConfig::default(),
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
        };
        let entry_node = entry::start_entry(entry_cfg).await.unwrap();
        let udp_fwd_port = entry_node.bound_udp_forwards[0].1.port();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(("127.0.0.1", udp_fwd_port)).await.unwrap();

        let mut recv_buf = [0u8; 2048];
        for i in 0..10 {
            let msg = format!("hopguard-udp-datagram-{i}-over-{kind}");
            client.send(msg.as_bytes()).await.unwrap();
            let n = tokio::time::timeout(Duration::from_secs(3), client.recv(&mut recv_buf))
                .await
                .expect("UDP echo timeout")
                .unwrap();
            assert_eq!(&recv_buf[..n], msg.as_bytes());
        }

        entry_node.shutdown();
        exit_node.shutdown();
    }
}

#[tokio::test]
async fn test_concurrent_10_peer_udp_nat_flood() {
    let udp_echo = spawn_udp_echo_server().await;
    let psk = generate_psk_hex();

    let exit_cfg = Config {
        role: Role::Exit,
        psk: psk.clone(),
        exit_host: Some("127.0.0.1".to_string()),
        transports: vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: udp_echo.port(),
            proto: ForwardProto::Udp,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 2,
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
    };
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let entry_cfg = Config {
        role: Role::Entry,
        psk,
        exit_host: Some("127.0.0.1".to_string()),
        transports: exit_node.bound_transports.clone(),
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: udp_echo.port(),
            proto: ForwardProto::Udp,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 2,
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
    };
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let udp_fwd_port = entry_node.bound_udp_forwards[0].1.port();

    let mut handles = Vec::with_capacity(10);
    for peer_id in 0..10 {
        handles.push(tokio::spawn(async move {
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.connect(("127.0.0.1", udp_fwd_port)).await.unwrap();
            let mut buf = [0u8; 1024];
            for seq in 0..20 {
                let msg = format!("peer-{peer_id}-seq-{seq}-payload");
                client.send(msg.as_bytes()).await.unwrap();
                let n = tokio::time::timeout(Duration::from_secs(4), client.recv(&mut buf))
                    .await
                    .expect("concurrent UDP peer echo timeout")
                    .unwrap();
                assert_eq!(&buf[..n], msg.as_bytes());
            }
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    entry_node.shutdown();
    exit_node.shutdown();
}

#[tokio::test]
async fn test_deterministic_port_hopping_e2e() {
    let echo_addr = spawn_echo_server().await;
    let psk = generate_psk_hex();
    let hop_cfg = PortHopConfig {
        enabled: true,
        base_port: 22000,
        span: 5000,
        interval_secs: 300,
    };

    let exit_cfg = Config {
        role: Role::Exit,
        psk: psk.clone(),
        exit_host: Some("127.0.0.1".to_string()),
        transports: vec![],
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 2,
            max_session_age_secs: 300,
            split_send_size_kib: None,
        },
        port_hop: hop_cfg.clone(),
        metrics_addr: "127.0.0.1:0".to_string(),
        alerts: AlertConfig::default(),
        mode: TunnelMode::Direct,
        backup_exits: vec![],
        entry_host: None,
        bind_ip: None,
        socks5: Socks5Config::default(),
        http_proxy: HttpProxyConfig::default(),
        limits: LimitsConfig::default(),
    };
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();
    assert!(exit_node.active_hop_port.is_some());

    let entry_cfg = Config {
        role: Role::Entry,
        psk,
        exit_host: Some("127.0.0.1".to_string()),
        transports: vec![],
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 2,
            max_session_age_secs: 300,
            split_send_size_kib: None,
        },
        port_hop: hop_cfg,
        metrics_addr: "127.0.0.1:0".to_string(),
        alerts: AlertConfig::default(),
        mode: TunnelMode::Direct,
        backup_exits: vec![],
        entry_host: None,
        bind_ip: None,
        socks5: Socks5Config::default(),
        http_proxy: HttpProxyConfig::default(),
        limits: LimitsConfig::default(),
    };
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();

    let snap = entry_node.metrics.snapshot().await;
    assert_eq!(snap.port_hop_active, exit_node.active_hop_port);
    assert_eq!(snap.active_transport, Some(TransportKind::TcpTls));
    assert_eq!(snap.active_port, exit_node.active_hop_port);

    let fwd_port = entry_node.bound_forwards[0].1.port();
    let payload = vec![0x5Au8; 8192];
    let mut client = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    client.write_all(&payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(got, payload);

    entry_node.shutdown();
    exit_node.shutdown();
}

#[tokio::test]
async fn test_pool_rotation_api_e2e() {
    let echo_addr = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let exit_cfg = Config {
        role: Role::Exit,
        psk: psk.clone(),
        exit_host: Some("127.0.0.1".to_string()),
        transports: vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 3,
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
    };
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let entry_cfg = Config {
        role: Role::Entry,
        psk,
        exit_host: Some("127.0.0.1".to_string()),
        transports: exit_node.bound_transports.clone(),
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 3,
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
    };
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let fwd_port = entry_node.bound_forwards[0].1.port();

    let mut c1 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    c1.write_all(b"pre-rotate").await.unwrap();
    let mut r1 = [0u8; 10];
    c1.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1, b"pre-rotate");

    let (code, body) =
        http_request(entry_node.metrics_addr, "POST", "/api/rotate", Some("{}")).await;
    assert_eq!(code, 200, "rotate response: {body}");
    assert!(body.contains("\"ok\":true"));

    let snap = entry_node.metrics.snapshot().await;
    assert_eq!(snap.pool_size, 3);
    assert_eq!(snap.pool_healthy, 3);

    let mut c2 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    c2.write_all(b"post-rotate").await.unwrap();
    let mut r2 = [0u8; 11];
    c2.read_exact(&mut r2).await.unwrap();
    assert_eq!(&r2, b"post-rotate");

    entry_node.shutdown();
    exit_node.shutdown();
}

#[tokio::test]
async fn test_anti_probing_decoy_response() {
    let psk = generate_psk_hex();
    let exit_cfg = Config {
        role: Role::Exit,
        psk,
        exit_host: Some("127.0.0.1".to_string()),
        transports: vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        forwards: vec![],
        probe: ProbeConfig::default(),
        pool: PoolConfig::default(),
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
    };

    let exit_node = exit::start_exit(exit_cfg).await.unwrap();
    let port = exit_node.bound_transports[0].port;

    let mut scanner = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    scanner
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();

    let mut resp = Vec::new();
    scanner.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.starts_with("HTTP/1.1 404 Not Found"),
        "expected HTTP 404 decoy, got: {text}"
    );
    assert!(text.contains("Not Found"));

    exit_node.shutdown();
}

#[tokio::test]
async fn test_sustained_flow_cutoff_detection() {
    let (mut client, mut middlebox) = tokio::io::duplex(65536);

    tokio::spawn(async move {
        let mut hdr = [0u8; 8];
        let mut buf = Vec::new();
        for _ in 0..6 {
            middlebox.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
            buf.resize(len, 0);
            middlebox.read_exact(&mut buf).await.unwrap();
            middlebox.write_all(&hdr).await.unwrap();
            middlebox.write_all(&buf).await.unwrap();
            middlebox.flush().await.unwrap();
        }
        drop(middlebox);
    });

    let res = run_sustained_probe(
        &mut client,
        TransportKind::TcpMux,
        9443,
        24,
        1024,
        Duration::from_secs(3),
    )
    .await;

    assert!(!res.ok);
    assert_eq!(res.frames_acked, 6);
    assert_eq!(res.cutoff_at, Some(6));
}

#[tokio::test]
async fn test_automatic_failover_on_transport_death() {
    let echo_addr = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let exit_cfg = Config {
        role: Role::Exit,
        psk: psk.clone(),
        exit_host: Some("127.0.0.1".to_string()),
        transports: vec![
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
                ws_path: Some("/ws/failover".to_string()),
                sni: None,
                ws_host: None,
            },
        ],
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: ProbeConfig {
            interval_secs: 1,
            frames: 8,
            frame_size: 256,
            timeout_secs: 2,
            fail_threshold: 1,
        },
        pool: PoolConfig::default(),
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
    };

    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let entry_cfg = Config {
        role: Role::Entry,
        psk,
        exit_host: Some("127.0.0.1".to_string()),
        transports: exit_node.bound_transports.clone(),
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: ProbeConfig {
            interval_secs: 1,
            frames: 8,
            frame_size: 256,
            timeout_secs: 2,
            fail_threshold: 1,
        },
        pool: PoolConfig::default(),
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
    };

    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let fwd_port = entry_node.bound_forwards[0].1.port();

    let initial_snap = entry_node.metrics.snapshot().await;
    assert_eq!(initial_snap.active_transport, Some(TransportKind::TcpMux));

    let mut c1 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    c1.write_all(b"before-failover").await.unwrap();
    let mut r1 = [0u8; 15];
    c1.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1, b"before-failover");
    drop(c1);

    exit_node.shutdown_transport(TransportKind::TcpMux);

    let mut switched = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let snap = entry_node.metrics.snapshot().await;
        if snap.active_transport == Some(TransportKind::WsMux) && snap.failovers_total >= 1 {
            switched = true;
            break;
        }
    }
    assert!(
        switched,
        "Entry did not fail over from TcpMux to WsMux in time"
    );

    let payload = vec![0xABu8; 16 * 1024];
    let mut c2 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    c2.write_all(&payload).await.unwrap();
    let mut r2 = vec![0u8; payload.len()];
    c2.read_exact(&mut r2).await.unwrap();
    assert_eq!(r2, payload);

    entry_node.shutdown();
    exit_node.shutdown();
}

#[tokio::test]
async fn test_web_dashboard_control_api_csrf_and_allowlist() {
    let echo_addr = spawn_echo_server().await;
    let forbidden_echo = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let exit_cfg = Config {
        role: Role::Exit,
        psk: psk.clone(),
        exit_host: Some("127.0.0.1".to_string()),
        transports: vec![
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
                ws_path: Some("/ws/api".to_string()),
                sni: None,
                ws_host: None,
            },
        ],
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Both,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 2,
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
    };
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    // 1. Direct mux stream to non-allowlisted target port must be rejected (EOF immediately).
    let psk_bytes = hex::decode(&psk).unwrap();
    let mut key = [0u8; 32];
    key.copy_from_slice(&psk_bytes);
    let stream = transport::connect_and_auth("127.0.0.1", &exit_node.bound_transports[0], &key)
        .await
        .unwrap();
    let mux = MuxClient::spawn(stream);
    let mut denied_stream = mux
        .open_forward_stream("127.0.0.1", forbidden_echo.port())
        .await
        .unwrap();
    let _ = denied_stream.write_all(b"should-not-pass").await;
    let mut buf = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(2), denied_stream.read_to_end(&mut buf))
        .await
        .expect("denied stream did not close")
        .unwrap();
    assert_eq!(n, 0, "expected unauthorized Exit target to be closed");
    drop(mux);

    // 2. Entry dashboard & control API + CSRF enforcement
    let entry_cfg = Config {
        role: Role::Entry,
        psk,
        exit_host: Some("127.0.0.1".to_string()),
        transports: exit_node.bound_transports.clone(),
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Both,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 2,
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
    };
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let api = entry_node.metrics_addr;

    let (code, html) = http_request(api, "GET", "/", None).await;
    assert_eq!(code, 200);
    assert!(html.contains("HopGuard"));
    assert!(html.contains("SamNet"));

    let (code, health) = http_request(api, "GET", "/health", None).await;
    assert_eq!(code, 200);
    assert!(health.contains("\"ok\""));

    let (code, status_json) = http_request(api, "GET", "/status", None).await;
    assert_eq!(code, 200);
    let snap: StatusSnapshot = serde_json::from_str(&status_json).unwrap();
    assert_eq!(snap.active_transport, Some(TransportKind::TcpMux));
    assert_eq!(snap.pool_healthy, 2);
    assert!(snap
        .pairing_token
        .as_deref()
        .unwrap_or("")
        .starts_with("hg1://"));

    let (code, prom) = http_request(api, "GET", "/metrics", None).await;
    assert_eq!(code, 200);
    assert!(prom.contains("hopguard_transport_score"));
    assert!(prom.contains("hopguard_pool_healthy"));

    let (code, probe_json) = http_request(api, "POST", "/api/probe", Some("{}")).await;
    assert_eq!(code, 200);
    let results: Vec<ProbeResult> = serde_json::from_str(&probe_json).unwrap();
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|r| r.ok));

    let (code, switch_json) = http_request(
        api,
        "POST",
        "/api/switch",
        Some("{\"transport\":\"ws-mux\"}"),
    )
    .await;
    assert_eq!(code, 200);
    assert!(switch_json.contains("\"ok\":true"));

    let (code, status_after) = http_request(api, "GET", "/status", None).await;
    assert_eq!(code, 200);
    let snap_after: StatusSnapshot = serde_json::from_str(&status_after).unwrap();
    assert_eq!(snap_after.active_transport, Some(TransportKind::WsMux));
    assert!(snap_after.failovers_total >= 1);

    // CSRF & JSON validation checks
    let (code_415, _) = http_request(api, "POST", "/api/switch", None).await;
    assert_eq!(code_415, 415);

    let target = SocketAddr::from(([127, 0, 0, 1], api.port()));
    let mut s = TcpStream::connect(target).await.unwrap();
    s.write_all(
        format!(
            "POST /api/probe HTTP/1.1\r\nHost: {target}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).await.unwrap();
    assert!(raw.starts_with("HTTP/1.1 403 Forbidden"), "got: {raw}");

    let (code_400, _) = http_request(api, "POST", "/api/switch", Some("{bad")).await;
    assert_eq!(code_400, 400);

    entry_node.shutdown();
    exit_node.shutdown();
}

#[tokio::test]
async fn test_multi_exit_failover_e2e() {
    let echo_addr = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let fast_failover_probe = ProbeConfig {
        interval_secs: 1,
        frames: 6,
        frame_size: 256,
        timeout_secs: 2,
        fail_threshold: 1,
    };

    let primary_cfg = Config {
        role: Role::Exit,
        psk: psk.clone(),
        exit_host: Some("127.0.0.1".to_string()),
        transports: vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_failover_probe.clone(),
        pool: PoolConfig::default(),
        port_hop: PortHopConfig::default(),
        metrics_addr: "127.0.0.1:0".to_string(),
        alerts: AlertConfig::default(),
        mode: TunnelMode::Direct,
        backup_exits: vec![],
        entry_host: None,
        bind_ip: Some("127.0.0.1".to_string()),
        socks5: Socks5Config::default(),
        http_proxy: HttpProxyConfig::default(),
        limits: LimitsConfig::default(),
    };
    let primary_exit = exit::start_exit(primary_cfg).await.unwrap();
    let shared_port = primary_exit.bound_transports[0].port;

    let backup_cfg = Config {
        role: Role::Exit,
        psk: psk.clone(),
        exit_host: Some("127.0.0.2".to_string()),
        transports: vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: shared_port,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_failover_probe.clone(),
        pool: PoolConfig::default(),
        port_hop: PortHopConfig::default(),
        metrics_addr: "127.0.0.1:0".to_string(),
        alerts: AlertConfig::default(),
        mode: TunnelMode::Direct,
        backup_exits: vec![],
        entry_host: None,
        bind_ip: Some("127.0.0.2".to_string()),
        socks5: Socks5Config::default(),
        http_proxy: HttpProxyConfig::default(),
        limits: LimitsConfig::default(),
    };
    let backup_exit = exit::start_exit(backup_cfg).await.unwrap();

    let entry_cfg = Config {
        role: Role::Entry,
        psk,
        exit_host: Some("127.0.0.1".to_string()),
        transports: primary_exit.bound_transports.clone(),
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_failover_probe,
        pool: PoolConfig::default(),
        port_hop: PortHopConfig::default(),
        metrics_addr: "127.0.0.1:0".to_string(),
        alerts: AlertConfig::default(),
        mode: TunnelMode::Direct,
        backup_exits: vec!["127.0.0.2".to_string()],
        entry_host: None,
        bind_ip: None,
        socks5: Socks5Config::default(),
        http_proxy: HttpProxyConfig::default(),
        limits: LimitsConfig::default(),
    };
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let fwd_port = entry_node.bound_forwards[0].1.port();

    // Traffic succeeds through primary Exit.
    let mut c1 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    let msg1 = b"via-primary-exit-0123456789";
    c1.write_all(msg1).await.unwrap();
    let mut r1 = vec![0u8; msg1.len()];
    c1.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1, msg1);
    drop(c1);

    let snap_before = entry_node.metrics.snapshot().await;
    assert_eq!(snap_before.active_exit_host.as_deref(), Some("127.0.0.1"));

    // Kill primary Exit and wait for Entry to auto-failover to backup Exit (127.0.0.2).
    primary_exit.shutdown();
    let mut failed_over = false;
    for _ in 0..120 {
        let s = entry_node.metrics.snapshot().await;
        if s.active_exit_host.as_deref() == Some("127.0.0.2") && s.failovers_total >= 1 {
            failed_over = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        failed_over,
        "entry did not fail over to backup exit 127.0.0.2: {:?}",
        entry_node.metrics.snapshot().await
    );

    // New connections must flow seamlessly through the backup Exit.
    let mut c2 = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    let payload: Vec<u8> = (0..4096).map(|i| (i % 239) as u8).collect();
    c2.write_all(&payload).await.unwrap();
    let mut r2 = vec![0u8; payload.len()];
    c2.read_exact(&mut r2).await.unwrap();
    assert_eq!(r2, payload);

    entry_node.shutdown();
    backup_exit.shutdown();
}

#[tokio::test]
async fn test_reverse_dial_mode_e2e() {
    let echo_addr = spawn_echo_server().await;
    let psk = generate_psk_hex();

    // In Reverse mode, Entry binds transport listeners and Exit dials Entry.
    let entry_cfg = Config {
        role: Role::Entry,
        psk: psk.clone(),
        exit_host: None,
        transports: vec![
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
                ws_path: Some("/ws/rev".to_string()),
                sni: None,
                ws_host: None,
            },
        ],
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 2,
            max_session_age_secs: 300,
            split_send_size_kib: None,
        },
        port_hop: PortHopConfig::default(),
        metrics_addr: "127.0.0.1:0".to_string(),
        alerts: AlertConfig::default(),
        mode: TunnelMode::Reverse,
        backup_exits: vec![],
        entry_host: None,
        bind_ip: None,
        socks5: Socks5Config::default(),
        http_proxy: HttpProxyConfig::default(),
        limits: LimitsConfig::default(),
    };
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    assert!(!entry_node.bound_reverse_transports.is_empty());

    let exit_cfg = Config {
        role: Role::Exit,
        psk,
        exit_host: None,
        transports: entry_node.bound_reverse_transports.clone(),
        forwards: vec![ForwardRule {
            listen_port: 0,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
            proto: ForwardProto::Tcp,
        }],
        probe: fast_probe_cfg(),
        pool: PoolConfig {
            size: 2,
            max_session_age_secs: 300,
            split_send_size_kib: None,
        },
        port_hop: PortHopConfig::default(),
        metrics_addr: "127.0.0.1:0".to_string(),
        alerts: AlertConfig::default(),
        mode: TunnelMode::Reverse,
        backup_exits: vec![],
        entry_host: Some("127.0.0.1".to_string()),
        bind_ip: None,
        socks5: Socks5Config::default(),
        http_proxy: HttpProxyConfig::default(),
        limits: LimitsConfig::default(),
    };
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    // Wait for Exit to dial Entry and register healthy pooled reverse sessions.
    let mut ready = false;
    for _ in 0..50 {
        let s = entry_node.metrics.snapshot().await;
        if s.pool_healthy >= 2 {
            ready = true;
            assert_eq!(s.tunnel_mode, "reverse");
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "reverse dial pool never became ready");

    let fwd_port = entry_node.bound_forwards[0].1.port();
    let mut client = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    let payload: Vec<u8> = (0..16384).map(|i| (i % 199) as u8).collect();
    client.write_all(&payload).await.unwrap();
    let mut received = vec![0u8; payload.len()];
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);

    exit_node.shutdown();
    entry_node.shutdown();
}

#[tokio::test]
async fn test_builtin_socks5_auth_and_forwarding_e2e() {
    let echo_addr = spawn_echo_server().await;
    let psk = generate_psk_hex();

    let socks5_cfg = Socks5Config {
        enabled: true,
        listen_port: 0,
        username: Some("sam".to_string()),
        password: Some("secret123".to_string()),
        allow_private_targets: true,
    };

    let exit_cfg = Config {
        role: Role::Exit,
        psk: psk.clone(),
        exit_host: Some("127.0.0.1".to_string()),
        transports: vec![TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 0,
            ws_path: None,
            sni: None,
            ws_host: None,
        }],
        forwards: vec![],
        probe: fast_probe_cfg(),
        pool: PoolConfig::default(),
        port_hop: PortHopConfig::default(),
        metrics_addr: "127.0.0.1:0".to_string(),
        alerts: AlertConfig::default(),
        mode: TunnelMode::Direct,
        backup_exits: vec![],
        entry_host: None,
        bind_ip: None,
        socks5: socks5_cfg.clone(),
        http_proxy: HttpProxyConfig::default(),
        limits: LimitsConfig::default(),
    };
    let exit_node = exit::start_exit(exit_cfg).await.unwrap();

    let entry_cfg = Config {
        role: Role::Entry,
        psk,
        exit_host: Some("127.0.0.1".to_string()),
        transports: exit_node.bound_transports.clone(),
        forwards: vec![],
        probe: fast_probe_cfg(),
        pool: PoolConfig::default(),
        port_hop: PortHopConfig::default(),
        metrics_addr: "127.0.0.1:0".to_string(),
        alerts: AlertConfig::default(),
        mode: TunnelMode::Direct,
        backup_exits: vec![],
        entry_host: None,
        bind_ip: None,
        socks5: socks5_cfg,
        http_proxy: HttpProxyConfig::default(),
        limits: LimitsConfig::default(),
    };
    let entry_node = entry::start_entry(entry_cfg).await.unwrap();
    let socks_port = entry_node
        .bound_socks5
        .expect("bound socks5 address")
        .port();

    // 1. Wrong password must be rejected with RFC 1929 auth failure [0x01, 0x01].
    let mut bad_client = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    bad_client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut method = [0u8; 2];
    bad_client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x02]);
    let mut auth_req = vec![0x01, 3];
    auth_req.extend_from_slice(b"sam");
    auth_req.push(5);
    auth_req.extend_from_slice(b"wrong");
    bad_client.write_all(&auth_req).await.unwrap();
    let mut auth_resp = [0u8; 2];
    bad_client.read_exact(&mut auth_resp).await.unwrap();
    assert_eq!(auth_resp, [0x01, 0x01]);
    drop(bad_client);

    // 2. Valid credentials + SOCKS5 CONNECT to 127.0.0.1:<echo_port> must relay 8 KB end-to-end.
    let mut good_client = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    good_client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    good_client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x02]);

    let mut good_auth = vec![0x01, 3];
    good_auth.extend_from_slice(b"sam");
    good_auth.push(9);
    good_auth.extend_from_slice(b"secret123");
    good_client.write_all(&good_auth).await.unwrap();
    good_client.read_exact(&mut auth_resp).await.unwrap();
    assert_eq!(auth_resp, [0x01, 0x00]);

    let port_bytes = echo_addr.port().to_be_bytes();
    let connect_req = [
        0x05,
        0x01,
        0x00,
        0x01,
        127,
        0,
        0,
        1,
        port_bytes[0],
        port_bytes[1],
    ];
    good_client.write_all(&connect_req).await.unwrap();
    let mut reply = [0u8; 10];
    good_client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x00);

    let payload: Vec<u8> = (0..8192).map(|i| (i % 241) as u8).collect();
    good_client.write_all(&payload).await.unwrap();
    let mut received = vec![0u8; payload.len()];
    good_client.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);

    entry_node.shutdown();
    exit_node.shutdown();
}
