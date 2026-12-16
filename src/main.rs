use anyhow::{anyhow, Context, Result};
use clap::{Args, Parser, Subcommand};
use hopguard::bot;
use hopguard::config::{
    default_transports, generate_psk_hex, parse_forward_rule, AlertConfig, Config, ForwardProto,
    ForwardRule, HttpProxyConfig, LimitsConfig, PairingToken, PoolConfig, PortHopConfig,
    ProbeConfig, Role, Socks5Config, TransportEndpoint, TransportKind, TunnelMode,
};
use hopguard::engine::{entry, exit};
use hopguard::ops;
use hopguard::probe::{format_probe_table, probe_all_transports, ProbeResult};
use hopguard::qr;
use hopguard::tui;
use rand::Rng;
use std::io::{BufRead, BufReader, ErrorKind, IsTerminal, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

const MIN_VALID_UTC_2025: u64 = 1_735_689_600; // 2025-01-01T00:00:00Z
const DEFAULT_FORWARD_TARGET_PORT: u16 = 10443;

#[derive(Parser)]
#[command(
    name = "hopguard",
    version,
    about = "Synchronized dual-hop tunnel and self-healing anti-censorship control plane"
)]
struct Cli {
    /// Enable built-in size-rotating file logging to this path
    #[arg(long, global = true, value_name = "PATH")]
    log_file: Option<PathBuf>,
    /// Maximum size in MiB per log file when --log-file is set
    #[arg(long, global = true, default_value_t = 10, value_name = "MB")]
    log_max_mb: u64,
    /// Maximum number of rotated log files to retain when --log-file is set
    #[arg(long, global = true, default_value_t = 5, value_name = "COUNT")]
    log_max_files: usize,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Interactive step-by-step setup wizard for Exit or Entry nodes
    #[command(visible_alias = "wizard")]
    Setup(SetupArgs),
    /// Generate server (Exit) or relay (Entry) configuration and pairing token
    Init {
        #[command(subcommand)]
        role: InitRole,
    },
    /// Run the HopGuard daemon using a TOML config file
    Run(RunArgs),
    /// Single-Server Client Mode: connect directly from your PC, laptop, or router to 1 Exit server
    #[command(visible_alias = "connect")]
    Client(ClientArgs),
    /// Run a non-ICMP sustained-flow probe across all configured transports
    Probe(ProbeArgs),
    /// Run end-to-end diagnostics (config, clock, sysctl, ports, probe, and advice)
    Doctor(ProbeArgs),
    /// Print an hg1:// pairing token from an existing Exit config
    Token(TokenArgs),
    /// Print shareable client URIs and scannable terminal QR codes for Built-in SOCKS5 / HTTP Proxy
    Qr(QrArgs),
    /// Print live status from a running HopGuard metrics endpoint
    Status(StatusArgs),
    /// Launch interactive terminal UI (TUI) for a running HopGuard node
    #[command(visible_alias = "top")]
    Ui(StatusArgs),
    /// Print or apply Linux kernel sysctl tuning (BBR, 16MB buffers, TFO)
    Tune(TuneArgs),
    /// Print or install a systemd unit for HopGuard
    Service(ServiceArgs),
}

#[derive(Args)]
struct SetupArgs {
    /// Output path for generated config.toml
    #[arg(long, short, default_value_os_t = default_setup_config_path())]
    output: PathBuf,
    /// Skip optional Linux sysctl tuning and systemd service installation prompts
    #[arg(long, alias = "skip-apply")]
    no_apply: bool,
}

#[derive(Subcommand)]
enum InitRole {
    /// Initialize an Exit (egress VPS) node and output an hg1:// pairing token
    #[command(visible_alias = "external")]
    Exit(Box<InitExitArgs>),
    /// Initialize an Entry relay node from an hg1:// pairing token
    #[command(visible_alias = "internal")]
    Entry(Box<InitEntryArgs>),
}

#[derive(Args)]
struct InitExitArgs {
    /// Public IP or domain of this Exit server (required when --mode direct)
    #[arg(long)]
    host: Option<String>,
    /// Tunnel dial direction: direct (Entry->Exit) or reverse (Exit->Entry)
    #[arg(long, default_value = "direct")]
    mode: String,
    /// Entry server IP/domain to dial when --mode reverse is used
    #[arg(long)]
    entry_host: Option<String>,
    /// Optional backup Exit server IPs/domains for automatic multi-Exit failover (repeatable)
    #[arg(long = "backup-exit", value_name = "HOST")]
    backup_exits: Vec<String>,
    /// Output path for generated config.toml
    #[arg(long, default_value_os_t = default_config_path("exit"))]
    output: PathBuf,
    /// Port forward rules in LISTEN:TARGET_PORT[/tcp|/udp|/both] or LISTEN:HOST:TARGET_PORT[/tcp|/udp|/both] format
    #[arg(long = "forward", value_name = "SPEC")]
    forwards: Vec<String>,
    /// Enable built-in SOCKS5 proxy on Entry listening on this port (e.g. 1080)
    #[arg(long)]
    socks5_port: Option<u16>,
    /// Optional SOCKS5 username (requires --socks5-pass)
    #[arg(long)]
    socks5_user: Option<String>,
    /// Optional SOCKS5 password (requires --socks5-user)
    #[arg(long)]
    socks5_pass: Option<String>,
    /// Enable built-in HTTP / HTTPS CONNECT proxy on Entry listening on this port (e.g. 8081)
    #[arg(long)]
    http_proxy_port: Option<u16>,
    /// Optional HTTP proxy username (requires --http-proxy-pass)
    #[arg(long)]
    http_proxy_user: Option<String>,
    /// Optional HTTP proxy password (requires --http-proxy-user)
    #[arg(long)]
    http_proxy_pass: Option<String>,
    /// Override TLS/WSS SNI domain
    #[arg(long)]
    sni: Option<String>,
    /// Custom HTTP Host header for ws-mux/wss (Cloudflare CDN / domain fronting)
    #[arg(long)]
    ws_host: Option<String>,
    /// Override tcp-tls tunnel transport listen port (default 8443)
    #[arg(long)]
    tls_port: Option<u16>,
    /// Override wss tunnel transport listen port (default 2053)
    #[arg(long)]
    wss_port: Option<u16>,
    /// Override ws-mux tunnel transport listen port (default 8080)
    #[arg(long)]
    ws_port: Option<u16>,
    /// Override tcp-mux tunnel transport listen port (default 9443)
    #[arg(long)]
    tcp_port: Option<u16>,
    /// Max concurrent client connections per IP (0 = unlimited)
    #[arg(long, default_value_t = 0)]
    max_conns_per_ip: usize,
    /// Max throughput per connection in KiB/s (0 = unlimited)
    #[arg(long, default_value_t = 0)]
    max_kbps_per_conn: u64,
    /// Max daily total bandwidth in GiB on Entry (0 = unlimited)
    #[arg(long, default_value_t = 0)]
    max_daily_gb: u64,
    /// Parallel mux sessions per active transport
    #[arg(long, default_value_t = 2)]
    pool_size: usize,
    /// Yamux frame split size in KiB (1-256)
    #[arg(long)]
    split_send_kib: Option<usize>,
    /// Enable deterministic HMAC-SHA256 port-hopping
    #[arg(long)]
    port_hop: bool,
    /// Base port for deterministic port-hopping
    #[arg(long, default_value_t = 20000)]
    hop_base_port: u16,
    /// Port range span for deterministic port-hopping
    #[arg(long, default_value_t = 1000)]
    hop_span: u16,
    /// Rotation interval in seconds for deterministic port-hopping
    #[arg(long, default_value_t = 300)]
    hop_interval: u64,
    /// Metrics bind address
    #[arg(long, default_value = "127.0.0.1:9090")]
    metrics_addr: String,
    /// Optional Telegram bot token for alerts and remote control
    #[arg(long)]
    telegram_token: Option<String>,
    /// Optional Telegram chat ID for alerts and remote control
    #[arg(long)]
    telegram_chat_id: Option<String>,
    /// Print config and pairing token without writing to disk
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct InitEntryArgs {
    /// Pairing token generated by `hopguard init exit`
    #[arg(long)]
    token: String,
    /// Output path for generated config.toml
    #[arg(long, default_value_os_t = default_config_path("entry"))]
    output: PathBuf,
    /// Optional backup Exit server IPs/domains for automatic multi-Exit failover (repeatable)
    #[arg(long = "backup-exit", value_name = "HOST")]
    backup_exits: Vec<String>,
    /// Override parallel mux sessions per active transport
    #[arg(long)]
    pool_size: Option<usize>,
    /// Override yamux frame split size in KiB (1-256)
    #[arg(long)]
    split_send_kib: Option<usize>,
    /// Override max concurrent connections per client IP (0 = unlimited)
    #[arg(long)]
    max_conns_per_ip: Option<usize>,
    /// Override max throughput per connection in KiB/s (0 = unlimited)
    #[arg(long)]
    max_kbps_per_conn: Option<u64>,
    /// Override max daily total bandwidth in GiB (0 = unlimited)
    #[arg(long)]
    max_daily_gb: Option<u64>,
    /// Metrics bind address
    #[arg(long, default_value = "127.0.0.1:9090")]
    metrics_addr: String,
    /// Optional Telegram bot token for alerts and remote control
    #[arg(long)]
    telegram_token: Option<String>,
    /// Optional Telegram chat ID for alerts and remote control
    #[arg(long)]
    telegram_chat_id: Option<String>,
    /// Print config without writing to disk
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct RunArgs {
    /// Path to config.toml
    #[arg(long, short, default_value_os_t = default_run_config_path())]
    config: PathBuf,
}

#[derive(Args)]
struct ClientArgs {
    /// Exit pairing token (hg1://...) for Single-Server Client Mode
    #[arg(value_name = "TOKEN")]
    token_pos: Option<String>,
    /// Exit pairing token (hg1://...) passed as a flag
    #[arg(long)]
    token: Option<String>,
    /// Run using an existing saved client config.toml instead of an inline token
    #[arg(long, short)]
    config: Option<PathBuf>,
    /// Local SOCKS5 listen port (0 to disable)
    #[arg(long, default_value_t = 1080)]
    socks5_port: u16,
    /// Local HTTP / HTTPS CONNECT proxy listen port (0 to disable)
    #[arg(long, default_value_t = 8080)]
    http_proxy_port: u16,
    /// Local IP to bind SOCKS5/HTTP listeners on (use 0.0.0.0 for LAN/OpenWrt router sharing)
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    /// Also bind any [[forwards]] encoded in the Exit pairing token locally
    #[arg(long)]
    keep_forwards: bool,
    /// Override parallel mux sessions per active transport
    #[arg(long)]
    pool_size: Option<usize>,
    /// Local metrics & Web UI bind address
    #[arg(long, default_value = "127.0.0.1:9090")]
    metrics_addr: String,
    /// Optionally save the generated client config.toml to this path
    #[arg(long)]
    save: Option<PathBuf>,
    /// Print generated client config without starting the tunnel
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct ProbeArgs {
    /// Path to an Entry (or Exit) config.toml
    #[arg(long, short)]
    config: Option<PathBuf>,
    /// Or probe directly using an hg1:// pairing token
    #[arg(long)]
    token: Option<String>,
}

#[derive(Args)]
struct TokenArgs {
    /// Path to Exit config.toml
    #[arg(long, short, default_value_os_t = default_run_config_path())]
    config: PathBuf,
    /// Override public IP or domain of the Exit server (Direct mode)
    #[arg(long)]
    host: Option<String>,
    /// Override public IP or domain of the Entry server (Reverse mode)
    #[arg(long)]
    entry_host: Option<String>,
}

#[derive(Args)]
struct QrArgs {
    /// Path to Entry or Exit config.toml
    #[arg(long, short, default_value_os_t = default_run_config_path())]
    config: PathBuf,
    /// Public IP or domain of your Entry server to embed in the client URI & QR code
    #[arg(long)]
    host: Option<String>,
}

#[derive(Args)]
struct StatusArgs {
    /// Metrics server address (host:port)
    #[arg(long, default_value = "127.0.0.1:9090")]
    addr: String,
}

#[derive(Args)]
struct TuneArgs {
    /// Write /etc/sysctl.d/99-hopguard.conf and run `sysctl -p` (Linux only)
    #[arg(long)]
    apply: bool,
}

#[derive(Args)]
struct ServiceArgs {
    /// Path to config.toml
    #[arg(long, default_value_os_t = default_run_config_path())]
    config: PathBuf,
    /// Path to hopguard binary
    #[arg(long, default_value = "/usr/local/bin/hopguard")]
    bin: String,
    /// Write /etc/systemd/system/hopguard.service and enable+start it (Linux only)
    #[arg(long)]
    apply: bool,
}

fn default_config_path(role: &str) -> PathBuf {
    if cfg!(target_os = "linux") {
        PathBuf::from("/etc/hopguard/config.toml")
    } else {
        PathBuf::from(format!("hopguard-{role}.toml"))
    }
}

fn default_run_config_path() -> PathBuf {
    if cfg!(target_os = "linux") {
        PathBuf::from("/etc/hopguard/config.toml")
    } else {
        PathBuf::from("config.toml")
    }
}

fn default_setup_config_path() -> PathBuf {
    if cfg!(unix) {
        PathBuf::from("/etc/hopguard/config.toml")
    } else {
        PathBuf::from("./hopguard.toml")
    }
}

fn init_logging(cli: &Cli) -> Result<()> {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    if let Some(ref log_path) = cli.log_file {
        let max_bytes = cli.log_max_mb.max(1).saturating_mul(1024 * 1024);
        let max_files = cli.log_max_files.max(1);
        let writer = ops::RotatingFileWriter::new(log_path, max_bytes, max_files)
            .with_context(|| format!("failed initializing log file {}", log_path.display()))?;
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_ansi(false)
            .with_writer(writer)
            .init();
    } else if std::env::var_os("JOURNAL_STREAM").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .without_time()
            .with_ansi(false)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }
    Ok(())
}

fn load_probe_config(args: ProbeArgs) -> Result<(Config, Option<PathBuf>)> {
    let (cfg, path) = match (args.token, args.config) {
        (Some(tok), _) => {
            let cfg = PairingToken::decode(&tok)?.into_entry_config();
            cfg.validate()?;
            (cfg, None)
        }
        (None, Some(path)) => {
            let cfg = Config::load(&path)?;
            (cfg, Some(path))
        }
        (None, None) => {
            let path = default_run_config_path();
            let cfg = Config::load(&path)?;
            (cfg, Some(path))
        }
    };
    hopguard::mux::set_split_send_size(cfg.pool.split_send_size_bytes());
    Ok((cfg, path))
}

fn build_probe_endpoints(
    cfg: &Config,
    psk: &[u8; 32],
    include_hop_port: bool,
) -> (Vec<TransportEndpoint>, Option<u16>) {
    let mut endpoints = cfg.transports.clone();
    let derived_hop = if cfg.port_hop.enabled {
        let hop_port = cfg.port_hop.derive_port(psk, cfg.port_hop.current_window());
        if include_hop_port && !endpoints.iter().any(|ep| ep.port == hop_port) {
            let sni = endpoints
                .iter()
                .find_map(|ep| ep.sni.clone())
                .or_else(|| Some("cdn.cloudflare.net".to_string()));
            endpoints.push(TransportEndpoint {
                kind: TransportKind::TcpTls,
                port: hop_port,
                ws_path: None,
                sni,
                ws_host: None,
            });
        }
        Some(hop_port)
    } else {
        None
    };
    (endpoints, derived_hop)
}

fn tag_ok() -> &'static str {
    if std::io::stdout().is_terminal() {
        "\x1b[32m[OK]\x1b[0m"
    } else {
        "[OK]"
    }
}

fn tag_warn() -> &'static str {
    if std::io::stdout().is_terminal() {
        "\x1b[33m[WARN]\x1b[0m"
    } else {
        "[WARN]"
    }
}

fn tag_fail() -> &'static str {
    if std::io::stdout().is_terminal() {
        "\x1b[31m[FAIL]\x1b[0m"
    } else {
        "[FAIL]"
    }
}

fn tag_info() -> &'static str {
    if std::io::stdout().is_terminal() {
        "\x1b[36m[INFO]\x1b[0m"
    } else {
        "[INFO]"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortStatus {
    Available,
    InUseByHopGuard,
    InUseOther,
    PermissionDenied,
    Error(String),
}

#[derive(Debug, Clone)]
struct PortCheckReport {
    label: String,
    proto: &'static str,
    addr: String,
    status: PortStatus,
}

fn format_bind_addr(host: &str, port: u16) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

async fn is_hopguard_metrics_running(metrics_addr: &str) -> bool {
    let addr = metrics_addr.to_string();
    let fut = async move {
        let mut stream = TcpStream::connect(&addr).await.ok()?;
        let req = format!("GET /status HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.ok()?;
        let mut buf = Vec::with_capacity(2048);
        stream.take(16 * 1024).read_to_end(&mut buf).await.ok()?;
        let resp = String::from_utf8_lossy(&buf);
        Some(
            resp.contains("200 OK")
                && (resp.contains("\"role\"") || resp.contains("\"transports\"")),
        )
    };
    matches!(
        tokio::time::timeout(Duration::from_millis(450), fut).await,
        Ok(Some(true))
    )
}

async fn check_local_port_bindings(
    cfg: &Config,
    derived_hop_port: Option<u16>,
) -> (bool, Vec<PortCheckReport>) {
    let hopguard_running = is_hopguard_metrics_running(&cfg.metrics_addr).await;
    let bind_host = cfg.bind_ip.as_deref().unwrap_or("0.0.0.0");

    let mut targets: Vec<(&'static str, String, String)> = Vec::new();

    match (cfg.role, cfg.mode) {
        (Role::Exit, TunnelMode::Direct) => {
            for ep in &cfg.transports {
                if ep.port != 0 {
                    targets.push((
                        "tcp",
                        format!("transport {}", ep.kind),
                        format_bind_addr(bind_host, ep.port),
                    ));
                }
            }
            if let Some(hp) = derived_hop_port {
                if hp != 0 && !cfg.transports.iter().any(|ep| ep.port == hp) {
                    targets.push((
                        "tcp",
                        "port-hop active".to_string(),
                        format_bind_addr(bind_host, hp),
                    ));
                }
            }
        }
        (Role::Entry, TunnelMode::Direct) => {
            for fwd in &cfg.forwards {
                if fwd.listen_port == 0 {
                    continue;
                }
                let label = format!("forward -> {}:{}", fwd.target_host, fwd.target_port);
                if matches!(fwd.proto, ForwardProto::Tcp | ForwardProto::Both) {
                    targets.push((
                        "tcp",
                        label.clone(),
                        format_bind_addr(bind_host, fwd.listen_port),
                    ));
                }
                if matches!(fwd.proto, ForwardProto::Udp | ForwardProto::Both) {
                    targets.push(("udp", label, format_bind_addr(bind_host, fwd.listen_port)));
                }
            }
            if cfg.socks5.enabled && cfg.socks5.listen_port != 0 {
                targets.push((
                    "tcp",
                    "built-in SOCKS5".to_string(),
                    format_bind_addr(bind_host, cfg.socks5.listen_port),
                ));
            }
        }
        (Role::Entry, TunnelMode::Reverse) => {
            for ep in &cfg.transports {
                if ep.port != 0 {
                    targets.push((
                        "tcp",
                        format!("reverse transport {}", ep.kind),
                        format_bind_addr(bind_host, ep.port),
                    ));
                }
            }
            for fwd in &cfg.forwards {
                if fwd.listen_port == 0 {
                    continue;
                }
                let label = format!("forward -> {}:{}", fwd.target_host, fwd.target_port);
                if matches!(fwd.proto, ForwardProto::Tcp | ForwardProto::Both) {
                    targets.push((
                        "tcp",
                        label.clone(),
                        format_bind_addr(bind_host, fwd.listen_port),
                    ));
                }
                if matches!(fwd.proto, ForwardProto::Udp | ForwardProto::Both) {
                    targets.push(("udp", label, format_bind_addr(bind_host, fwd.listen_port)));
                }
            }
            if cfg.socks5.enabled && cfg.socks5.listen_port != 0 {
                targets.push((
                    "tcp",
                    "built-in SOCKS5".to_string(),
                    format_bind_addr(bind_host, cfg.socks5.listen_port),
                ));
            }
        }
        (Role::Exit, TunnelMode::Reverse) => {}
    }

    if let Ok(sock) = cfg.metrics_addr.parse::<std::net::SocketAddr>() {
        if sock.port() != 0 {
            targets.push((
                "tcp",
                "metrics / Web UI".to_string(),
                cfg.metrics_addr.clone(),
            ));
        }
    }

    let mut reports = Vec::with_capacity(targets.len());
    for (proto, label, addr) in targets {
        let bind_res = if proto == "tcp" {
            TcpListener::bind(&addr).map(|_| ())
        } else {
            UdpSocket::bind(&addr).map(|_| ())
        };
        let status = match bind_res {
            Ok(()) => PortStatus::Available,
            Err(e) if e.kind() == ErrorKind::AddrInUse => {
                if hopguard_running {
                    PortStatus::InUseByHopGuard
                } else {
                    PortStatus::InUseOther
                }
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => PortStatus::PermissionDenied,
            Err(e) => PortStatus::Error(e.to_string()),
        };
        reports.push(PortCheckReport {
            label,
            proto,
            addr,
            status,
        });
    }

    (hopguard_running, reports)
}

fn print_port_check_reports(hopguard_running: bool, reports: &[PortCheckReport]) -> bool {
    let mut has_conflict = false;
    if hopguard_running {
        println!(
            "  {} Running HopGuard instance detected on metrics endpoint",
            tag_info()
        );
    }
    if reports.is_empty() {
        println!(
            "  {} No local inbound listener ports configured for this node",
            tag_info()
        );
        return false;
    }
    for rep in reports {
        match &rep.status {
            PortStatus::Available => {
                println!(
                    "  {} {} ({} {}) is available",
                    tag_ok(),
                    rep.label,
                    rep.proto.to_uppercase(),
                    rep.addr
                );
            }
            PortStatus::InUseByHopGuard => {
                println!(
                    "  {} {} ({} {}) is active (bound by running HopGuard)",
                    tag_ok(),
                    rep.label,
                    rep.proto.to_uppercase(),
                    rep.addr
                );
            }
            PortStatus::InUseOther => {
                has_conflict = true;
                println!(
                    "  {} {} ({} {}) is ALREADY IN USE by another process!",
                    tag_warn(),
                    rep.label,
                    rep.proto.to_uppercase(),
                    rep.addr
                );
            }
            PortStatus::PermissionDenied => {
                has_conflict = true;
                println!(
                    "  {} {} ({} {}) requires root or CAP_NET_BIND_SERVICE",
                    tag_warn(),
                    rep.label,
                    rep.proto.to_uppercase(),
                    rep.addr
                );
            }
            PortStatus::Error(err) => {
                has_conflict = true;
                println!(
                    "  {} {} ({} {}) bind check failed: {}",
                    tag_warn(),
                    rep.label,
                    rep.proto.to_uppercase(),
                    rep.addr,
                    err
                );
            }
        }
    }
    has_conflict
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(&cli)?;

    match cli.command {
        Commands::Setup(args) => {
            run_setup_wizard(args).await?;
        }
        Commands::Init { role } => match role {
            InitRole::Exit(args) => {
                let args = *args;
                let mut transports = default_transports();
                for (kind, override_port, flag_name) in [
                    (TransportKind::TcpTls, args.tls_port, "--tls-port"),
                    (TransportKind::Wss, args.wss_port, "--wss-port"),
                    (TransportKind::WsMux, args.ws_port, "--ws-port"),
                    (TransportKind::TcpMux, args.tcp_port, "--tcp-port"),
                ] {
                    if let Some(port) = override_port {
                        if port == 0 {
                            return Err(anyhow!("{flag_name} must be between 1 and 65535"));
                        }
                        if let Some(ep) = transports.iter_mut().find(|e| e.kind == kind) {
                            ep.port = port;
                        }
                    }
                }
                if let Some(sni) = args.sni {
                    for ep in &mut transports {
                        if ep.sni.is_some() {
                            ep.sni = Some(sni.clone());
                        }
                    }
                }
                if let Some(ws_host) = args.ws_host {
                    let h = ws_host.trim().to_string();
                    if !h.is_empty() {
                        for ep in &mut transports {
                            if matches!(ep.kind, TransportKind::WsMux | TransportKind::Wss) {
                                ep.ws_host = Some(h.clone());
                            }
                        }
                    }
                }
                let forwards = if args.forwards.is_empty()
                    && args.socks5_port.is_none()
                    && args.http_proxy_port.is_none()
                {
                    vec![ForwardRule {
                        listen_port: 443,
                        target_host: "127.0.0.1".to_string(),
                        target_port: DEFAULT_FORWARD_TARGET_PORT,
                        proto: ForwardProto::Tcp,
                    }]
                } else {
                    args.forwards
                        .iter()
                        .map(|s| parse_forward_rule(s))
                        .collect::<Result<Vec<_>>>()?
                };

                let mode: TunnelMode = args.mode.parse()?;
                let exit_host = args
                    .host
                    .map(|h| h.trim().to_string())
                    .filter(|h| !h.is_empty());
                let entry_host = args
                    .entry_host
                    .map(|h| h.trim().to_string())
                    .filter(|h| !h.is_empty());

                match mode {
                    TunnelMode::Direct => {
                        if exit_host.is_none() {
                            return Err(anyhow!(
                                "--host <PUBLIC_IP_OR_DOMAIN> is required in direct mode (or use --mode reverse --entry-host <ENTRY_IP>)"
                            ));
                        }
                    }
                    TunnelMode::Reverse => {
                        if entry_host.is_none() {
                            return Err(anyhow!(
                                "--entry-host <ENTRY_IP_OR_DOMAIN> is required when --mode reverse is used"
                            ));
                        }
                    }
                }

                let socks5 = match args.socks5_port {
                    Some(port) => Socks5Config {
                        enabled: true,
                        listen_port: port,
                        username: args.socks5_user,
                        password: args.socks5_pass,
                        allow_private_targets: false,
                    },
                    None => Socks5Config::default(),
                };
                let http_proxy = match args.http_proxy_port {
                    Some(port) => HttpProxyConfig {
                        enabled: true,
                        listen_port: port,
                        username: args.http_proxy_user,
                        password: args.http_proxy_pass,
                        allow_private_targets: false,
                    },
                    None => HttpProxyConfig::default(),
                };
                let limits = LimitsConfig {
                    max_conns_per_ip: args.max_conns_per_ip,
                    max_kbps_per_conn: args.max_kbps_per_conn,
                    max_daily_gb: args.max_daily_gb,
                };

                let psk = generate_psk_hex();
                let cfg = Config {
                    role: Role::Exit,
                    mode,
                    psk,
                    exit_host,
                    backup_exits: args.backup_exits,
                    entry_host,
                    bind_ip: None,
                    transports,
                    forwards,
                    socks5,
                    http_proxy,
                    limits,
                    probe: ProbeConfig::default(),
                    pool: PoolConfig {
                        size: args.pool_size,
                        split_send_size_kib: args.split_send_kib,
                        ..PoolConfig::default()
                    },
                    port_hop: PortHopConfig {
                        enabled: args.port_hop,
                        base_port: args.hop_base_port,
                        span: args.hop_span,
                        interval_secs: args.hop_interval,
                    },
                    metrics_addr: args.metrics_addr,
                    alerts: AlertConfig {
                        telegram_bot_token: args.telegram_token,
                        telegram_chat_id: args.telegram_chat_id,
                    },
                };
                cfg.validate()?;

                let token = cfg.encode_token()?;

                if args.dry_run {
                    println!("# --- Exit config (dry-run) ---");
                    println!("{}", toml::to_string_pretty(&cfg)?);
                } else {
                    cfg.save(&args.output)?;
                    println!("Wrote Exit config to {}", args.output.display());
                }
                println!("\nRun on your Entry server:");
                println!("  hopguard init entry --token \"{token}\"");
            }
            InitRole::Entry(args) => {
                let args = *args;
                let parsed = PairingToken::decode(&args.token)?;
                let mut cfg = parsed.into_entry_config();
                for backup in args.backup_exits {
                    let b = backup.trim().to_string();
                    if !b.is_empty() && !cfg.backup_exits.contains(&b) {
                        cfg.backup_exits.push(b);
                    }
                }
                if let Some(pool_size) = args.pool_size {
                    cfg.pool.size = pool_size;
                }
                if let Some(kib) = args.split_send_kib {
                    cfg.pool.split_send_size_kib = Some(kib);
                }
                if let Some(v) = args.max_conns_per_ip {
                    cfg.limits.max_conns_per_ip = v;
                }
                if let Some(v) = args.max_kbps_per_conn {
                    cfg.limits.max_kbps_per_conn = v;
                }
                if let Some(v) = args.max_daily_gb {
                    cfg.limits.max_daily_gb = v;
                }
                cfg.metrics_addr = args.metrics_addr;
                cfg.alerts = AlertConfig {
                    telegram_bot_token: args.telegram_token,
                    telegram_chat_id: args.telegram_chat_id,
                };
                cfg.validate()?;

                if args.dry_run {
                    println!("# --- Entry config (dry-run) ---");
                    println!("{}", toml::to_string_pretty(&cfg)?);
                } else {
                    cfg.save(&args.output)?;
                    println!("Wrote Entry config to {}", args.output.display());
                    println!(
                        "Start with: hopguard run --config {}",
                        args.output.display()
                    );
                }
            }
        },
        Commands::Run(args) => {
            let cfg = Config::load(&args.config)?;
            let alerts = cfg.alerts.clone();
            let (bot_shutdown_tx, bot_shutdown_rx) = watch::channel(false);

            match cfg.role {
                Role::Exit => {
                    let handle = exit::start_exit(cfg).await?;
                    bot::spawn_telegram_bot(
                        alerts,
                        Arc::clone(&handle.metrics),
                        None,
                        bot_shutdown_rx,
                    );
                    tracing::info!(metrics = %handle.metrics_addr, "hopguard exit running");
                    run_signal_loop_exit(&args.config, &handle).await;
                    let _ = bot_shutdown_tx.send(true);
                    handle.shutdown();
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Role::Entry => {
                    let handle = entry::start_entry(cfg).await?;
                    bot::spawn_telegram_bot(
                        alerts,
                        Arc::clone(&handle.metrics),
                        Some(handle.control_tx.clone()),
                        bot_shutdown_rx,
                    );
                    tracing::info!(metrics = %handle.metrics_addr, "hopguard entry running");
                    run_signal_loop_entry(&args.config, &handle).await;
                    let _ = bot_shutdown_tx.send(true);
                    handle.shutdown();
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
        Commands::Client(args) => {
            run_client_mode(args).await?;
        }
        Commands::Probe(args) => {
            let (cfg, _) = load_probe_config(args)?;
            if cfg.mode == TunnelMode::Reverse {
                println!("=== HopGuard Reverse-Mode Check ===");
                println!(
                    "  {} Mode is `reverse`: Exit dials Entry ({}), so Entry->Exit active probing does not apply.",
                    tag_info(),
                    cfg.entry_host.as_deref().unwrap_or("<not set>")
                );
                let ports: Vec<String> = cfg
                    .transports
                    .iter()
                    .map(|ep| format!("{}:{}/tcp", ep.kind, ep.port))
                    .collect();
                println!(
                    "  Reverse transport listeners on Entry: {}",
                    ports.join(", ")
                );
                let (running, reports) = check_local_port_bindings(&cfg, None).await;
                println!("\nLocal port check ({}):", cfg.role);
                let _ = print_port_check_reports(running, &reports);
                println!(
                    "\nTip: Run `hopguard doctor` for full config, clock, sysctl, and port checks, or `hopguard status` once running."
                );
                return Ok(());
            }

            let host = cfg
                .exit_host
                .as_deref()
                .filter(|h| !h.trim().is_empty())
                .ok_or_else(|| anyhow!("exit_host is required for direct-mode probe"))?;
            let psk = cfg.psk_bytes()?;
            let (endpoints, _) = build_probe_endpoints(&cfg, &psk, true);
            let results = probe_all_transports(host, &endpoints, &psk, &cfg.probe).await;
            print!("{}", format_probe_table(&results));
            if results.iter().all(|r| !r.ok) {
                return Err(anyhow!("all transports failed sustained-flow probe"));
            }
        }
        Commands::Doctor(args) => {
            run_doctor(args).await?;
        }
        Commands::Token(args) => {
            let mut cfg = Config::load(&args.config)?;
            if let Some(host) = args.host {
                let h = host.trim().to_string();
                if !h.is_empty() {
                    cfg.exit_host = Some(h);
                }
            }
            if let Some(entry_host) = args.entry_host {
                let h = entry_host.trim().to_string();
                if !h.is_empty() {
                    cfg.entry_host = Some(h);
                }
            }
            match cfg.mode {
                TunnelMode::Direct => {
                    if cfg
                        .exit_host
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        return Err(anyhow!(
                            "pass --host <IP_OR_DOMAIN> or set exit_host in config"
                        ));
                    }
                }
                TunnelMode::Reverse => {
                    if cfg
                        .entry_host
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        return Err(anyhow!(
                            "pass --entry-host <ENTRY_IP_OR_DOMAIN> or set entry_host in config for reverse mode"
                        ));
                    }
                }
            }
            let tok = cfg.encode_token()?;
            println!("{tok}");
        }
        Commands::Status(args) => {
            let fut = async {
                let mut stream = TcpStream::connect(&args.addr).await.with_context(|| {
                    format!("failed connecting to metrics endpoint {}", args.addr)
                })?;
                let req = format!(
                    "GET /status HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    args.addr
                );
                stream.write_all(req.as_bytes()).await?;
                let mut buf = Vec::with_capacity(4096);
                stream.take(2 * 1024 * 1024).read_to_end(&mut buf).await?;
                let resp = String::from_utf8_lossy(&buf);
                let body = resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(&resp);
                println!("{body}");
                Ok::<(), anyhow::Error>(())
            };
            tokio::time::timeout(Duration::from_secs(5), fut)
                .await
                .map_err(|_| anyhow!("status request timed out"))??;
        }
        Commands::Qr(args) => {
            let cfg = Config::load(&args.config)?;
            let host = args
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    cfg.entry_host
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("<ENTRY_IP>");
            print_client_qr_blocks(&cfg, host);
        }
        Commands::Ui(args) => {
            tui::run_tui(args.addr).await?;
        }
        Commands::Tune(args) => {
            let out = ops::apply_or_print_tune(args.apply)?;
            println!("{out}");
        }
        Commands::Service(args) => {
            let cfg_str = args.config.to_string_lossy();
            let out = ops::install_systemd_service(&args.bin, &cfg_str, args.apply)?;
            println!("{out}");
        }
    }

    Ok(())
}

async fn run_doctor(args: ProbeArgs) -> Result<()> {
    let (cfg, config_path) = load_probe_config(args)?;
    let psk = cfg.psk_bytes()?;
    let (endpoints, derived_hop_port) = build_probe_endpoints(&cfg, &psk, true);

    println!("=== HopGuard Doctor v{} ===", env!("CARGO_PKG_VERSION"));

    // 1. Config, Validation & File Permissions Check
    println!("\n[1/6] Config, Validation & Permissions Check");
    println!("  {} Config validation passed", tag_ok());
    println!("  Role         : {}", cfg.role);
    println!("  Mode         : {}", cfg.mode);
    match cfg.mode {
        TunnelMode::Direct => {
            println!(
                "  Exit host    : {}",
                cfg.exit_host.as_deref().unwrap_or("<not set>")
            );
            if !cfg.backup_exits.is_empty() {
                println!("  Backup exits : {}", cfg.backup_exits.join(", "));
            }
        }
        TunnelMode::Reverse => {
            println!(
                "  Entry host   : {}",
                cfg.entry_host.as_deref().unwrap_or("<not set>")
            );
        }
    }
    println!(
        "  Pool size    : {} (max session age {}s)",
        cfg.pool.size, cfg.pool.max_session_age_secs
    );
    if cfg.socks5.enabled {
        let auth_label = if cfg.socks5.username.is_some() {
            "auth enabled"
        } else {
            "no auth"
        };
        println!(
            "  SOCKS5       : enabled (:{}, {})",
            cfg.socks5.listen_port, auth_label
        );
    } else {
        println!("  SOCKS5       : disabled");
    }
    if !cfg.forwards.is_empty() {
        let fwds: Vec<String> = cfg
            .forwards
            .iter()
            .map(|f| {
                format!(
                    "{}:{}->:{}/{}",
                    f.listen_port, f.target_host, f.target_port, f.proto
                )
            })
            .collect();
        println!("  Forwards     : {}", fwds.join(", "));
    }
    if cfg.port_hop.enabled {
        let hop_port = derived_hop_port.unwrap_or(cfg.port_hop.base_port);
        println!(
            "  Port-Hop     : enabled (base={}, span={}, interval={}s, current_port={})",
            cfg.port_hop.base_port, cfg.port_hop.span, cfg.port_hop.interval_secs, hop_port
        );
    } else {
        println!("  Port-Hop     : disabled");
    }

    let mut perms_warn = false;
    if let Some(ref path) = config_path {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(path) {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    perms_warn = true;
                    println!(
                        "  {} Config file {} has loose permissions ({:04o}); contains PSK/secrets — run `chmod 600 {}`",
                        tag_warn(),
                        path.display(),
                        mode,
                        path.display()
                    );
                } else {
                    println!(
                        "  {} Config file {} permissions ({:04o})",
                        tag_ok(),
                        path.display(),
                        mode
                    );
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (&mut perms_warn, path);
            println!("  {} Config loaded from {}", tag_info(), path.display());
        }
    }

    // 2. System Clock UTC sanity check
    println!("\n[2/6] System Clock UTC Check");
    let clock_ok = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(dur) if dur.as_secs() >= MIN_VALID_UTC_2025 => {
            println!(
                "  {} UTC unix timestamp {} looks valid (PSK auth tolerance: +/-120s)",
                tag_ok(),
                dur.as_secs()
            );
            true
        }
        Ok(dur) => {
            println!(
                "  {} System UTC clock appears before 2025 (unix={}); PSK auth uses +/-120s window and will fail if clocks diverge!",
                tag_fail(),
                dur.as_secs()
            );
            false
        }
        Err(_) => {
            println!(
                "  {} System UTC clock is before 1970 UNIX_EPOCH; PSK auth uses +/-120s window and will fail!",
                tag_fail()
            );
            false
        }
    };

    // 3. Linux sysctl BBR / ulimit check
    println!("\n[3/6] Linux Sysctl BBR & Ulimit Check");
    let mut sysctl_warn = false;
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control") {
            Ok(cc) => {
                let cc = cc.trim();
                if cc == "bbr" {
                    println!("  {} tcp_congestion_control = bbr", tag_ok());
                } else {
                    println!(
                        "  {} tcp_congestion_control = {cc} (recommended: bbr; run `hopguard tune --apply`)",
                        tag_warn()
                    );
                    sysctl_warn = true;
                }
            }
            Err(e) => {
                println!(
                    "  {} Could not read tcp_congestion_control: {e}",
                    tag_warn()
                );
                sysctl_warn = true;
            }
        }
        match read_linux_nofile_soft_limit() {
            Some(limit) if limit >= 65535 => {
                println!("  {} Max open files soft limit = {limit}", tag_ok());
            }
            Some(limit) => {
                println!(
                    "  {} Max open files soft limit = {limit} (recommended >= 65535; systemd unit sets LimitNOFILE=1048576)",
                    tag_warn()
                );
                sysctl_warn = true;
            }
            None => {
                println!(
                    "  {} Could not determine Max open files limit from /proc/self/limits",
                    tag_info()
                );
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = &mut sysctl_warn;
        println!(
            "  {} Sysctl BBR and ulimit checks are Linux-only (skipping on {})",
            tag_info(),
            std::env::consts::OS
        );
    }

    // 4. Local port conflict / availability check
    println!("\n[4/6] Local Port Availability Check");
    let (hopguard_running, port_reports) = check_local_port_bindings(&cfg, derived_hop_port).await;
    let port_conflict = print_port_check_reports(hopguard_running, &port_reports);

    // 5. Connectivity / Live non-ICMP sustained-flow probe
    println!("\n[5/6] Connectivity & Sustained-Flow Probe");
    let results: Option<Vec<ProbeResult>> = if cfg.mode == TunnelMode::Reverse {
        let entry_h = cfg.entry_host.as_deref().unwrap_or("<not set>");
        let ports: Vec<String> = cfg
            .transports
            .iter()
            .map(|ep| format!("{}/tcp ({})", ep.port, ep.kind))
            .collect();
        println!(
            "  {} Reverse mode active: Exit dials Entry ({}) outbound — Entry->Exit probe is skipped by design.",
            tag_info(),
            entry_h
        );
        match cfg.role {
            Role::Entry => {
                println!(
                    "  {} Entry listens for incoming Exit dials on: {}",
                    tag_info(),
                    ports.join(", ")
                );
            }
            Role::Exit => {
                println!(
                    "  {} Exit dials Entry ({}) on: {}",
                    tag_info(),
                    entry_h,
                    ports.join(", ")
                );
            }
        }
        None
    } else {
        match cfg.exit_host.as_deref().filter(|h| !h.trim().is_empty()) {
            Some(host) => {
                let res = probe_all_transports(host, &endpoints, &psk, &cfg.probe).await;
                print!("{}", format_probe_table(&res));
                println!("\n  Per-transport diagnosis:");
                for r in &res {
                    if r.ok {
                        println!("    {} {}:{} -> HEALTHY", tag_ok(), r.transport, r.port);
                    } else if let Some(n) = r.cutoff_at {
                        println!(
                            "    {} {}:{} -> GRAYLIST CUTOFF after {n} frames — increase pool.size (e.g. 4) or switch transport",
                            tag_warn(),
                            r.transport,
                            r.port
                        );
                    } else {
                        println!(
                            "    {} {}:{} -> BLOCKED / UNREACHABLE ({})",
                            tag_fail(),
                            r.transport,
                            r.port,
                            r.error.as_deref().unwrap_or("timeout/error")
                        );
                    }
                }
                Some(res)
            }
            None => {
                println!(
                    "  {} No exit_host configured; pass --token hg1://... or set exit_host to run live probes.",
                    tag_info()
                );
                None
            }
        }
    };

    // 6. Overall actionable recommendation
    println!("\n[6/6] Actionable Recommendations");
    let mut actions = 0usize;
    if perms_warn {
        actions += 1;
        if let Some(ref path) = config_path {
            println!(
                "  {} Lock down config file permissions: `chmod 600 {}`",
                tag_warn(),
                path.display()
            );
        }
    }
    if !clock_ok {
        actions += 1;
        println!(
            "  {} Sync system UTC time via NTP (`timedatectl set-ntp true`) on both Entry and Exit.",
            tag_fail()
        );
    }
    if sysctl_warn {
        actions += 1;
        println!(
            "  {} Run `hopguard tune --apply` as root and ensure `LimitNOFILE=1048576` in systemd.",
            tag_warn()
        );
    }
    if port_conflict {
        actions += 1;
        println!(
            "  {} Resolve local port conflicts above (stop the conflicting daemon or change the port in config.toml).",
            tag_warn()
        );
    }

    if cfg.mode == TunnelMode::Reverse {
        if actions == 0 {
            println!(
                "  {} Reverse-mode configuration and local checks look healthy. Ensure Entry's firewall allows inbound TCP from Exit on the reverse transport ports.",
                tag_ok()
            );
        } else {
            println!(
                "  {} Ensure Entry's firewall allows inbound TCP from Exit on the reverse transport ports.",
                tag_info()
            );
        }
    } else {
        match &results {
            None => {
                println!(
                    "  {} Provide `exit_host` in config or pass `--token hg1://...` to verify end-to-end tunnel reachability.",
                    tag_info()
                );
            }
            Some(res) if res.is_empty() => {
                println!(
                    "  {} Configure at least one transport or enable port-hopping (`--port-hop`).",
                    tag_warn()
                );
            }
            Some(res) => {
                let healthy_count = res.iter().filter(|r| r.ok).count();
                let has_cutoff = res.iter().any(|r| r.cutoff_at.is_some());
                if healthy_count == res.len() {
                    println!(
                        "  {} All {healthy_count} transport(s) are HEALTHY. Ready for production traffic.",
                        tag_ok()
                    );
                } else if healthy_count > 0 {
                    if has_cutoff {
                        println!(
                            "  {} {healthy_count}/{} transport(s) healthy, but graylist cutoffs detected on others. Consider `--pool-size 4` or `--port-hop`.",
                            tag_warn(),
                            res.len()
                        );
                    } else {
                        println!(
                            "  {} {healthy_count}/{} transport(s) healthy. Entry will automatically select and fail over to healthy links.",
                            tag_ok(),
                            res.len()
                        );
                    }
                } else if has_cutoff {
                    println!(
                        "  {} All tested transports hit graylist cutoffs! Increase `pool.size` (e.g. 4), enable `--port-hop`, or change `--sni`.",
                        tag_fail()
                    );
                } else {
                    println!(
                        "  {} All transports are BLOCKED / UNREACHABLE. Check Exit firewall/security group, `exit_host`, pairing token/PSK, and UTC clock sync.",
                        tag_fail()
                    );
                }
            }
        }
    }

    Ok(())
}

struct Prompter {
    reader: Box<dyn BufRead>,
}

impl Prompter {
    fn open() -> Self {
        #[cfg(unix)]
        {
            if !std::io::stdin().is_terminal() {
                if let Ok(tty) = std::fs::File::open("/dev/tty") {
                    return Self {
                        reader: Box::new(BufReader::new(tty)),
                    };
                }
            }
        }
        Self {
            reader: Box::new(BufReader::new(std::io::stdin())),
        }
    }

    fn read_line(&mut self, prompt: &str) -> Result<String> {
        print!("{prompt}");
        std::io::stdout().flush()?;
        let mut buf = String::new();
        let n = self.reader.read_line(&mut buf)?;
        if n == 0 {
            return Err(anyhow!("interactive input closed (EOF)"));
        }
        Ok(buf.trim().to_string())
    }

    fn ask_yes_no(&mut self, prompt: &str, default_yes: bool) -> Result<bool> {
        let suffix = if default_yes { "[Y/n]" } else { "[y/N]" };
        loop {
            let ans = self.read_line(&format!("{prompt} {suffix}: "))?;
            if ans.is_empty() {
                return Ok(default_yes);
            }
            match ans.to_ascii_lowercase().as_str() {
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => println!("  Please enter y or n."),
            }
        }
    }

    fn ask_host(&mut self, prompt: &str) -> Result<String> {
        loop {
            let val = self.read_line(prompt)?;
            if val.is_empty() {
                println!("  Host/IP cannot be empty.");
                continue;
            }
            if val.chars().any(char::is_whitespace) || val.contains("://") || val.contains('/') {
                println!("  Enter a bare IP or domain (no http://, spaces, or slashes).");
                continue;
            }
            if val.parse::<std::net::IpAddr>().is_err()
                && !val.starts_with('[')
                && val.contains(':')
            {
                println!("  Do not include a :port suffix; enter only the IP or hostname.");
                continue;
            }
            return Ok(val);
        }
    }

    fn ask_port(&mut self, prompt: &str, default_port: u16) -> Result<u16> {
        loop {
            let raw = self.read_line(&format!("{prompt} [{default_port}]: "))?;
            if raw.is_empty() {
                return Ok(default_port);
            }
            match raw.parse::<u16>() {
                Ok(p) if p > 0 => return Ok(p),
                _ => println!("  Please enter a valid port number (1-65535)."),
            }
        }
    }

    fn ask_transport_ports(&mut self, transports: &mut [TransportEndpoint]) -> Result<()> {
        println!("  Configure tunnel transport ports (press Enter to keep each default):");
        for ep in transports.iter_mut() {
            let label = match ep.kind {
                TransportKind::TcpTls => "    tcp-tls port",
                TransportKind::Wss => "    wss port (Cloudflare CDN compatible)",
                TransportKind::WsMux => "    ws-mux port",
                TransportKind::TcpMux => "    tcp-mux port",
            };
            ep.port = self.ask_port(label, ep.port)?;
        }
        Ok(())
    }

    fn ask_pool_size(&mut self, default_size: usize) -> Result<usize> {
        loop {
            let raw = self.read_line(&format!(
                "  Pool size (1-16 parallel mux sessions; 4 recommended for strict DPI) [{default_size}]: "
            ))?;
            if raw.is_empty() {
                return Ok(default_size);
            }
            match raw.parse::<usize>() {
                Ok(n) if (1..=16).contains(&n) => return Ok(n),
                _ => println!("  Please enter a number between 1 and 16."),
            }
        }
    }

    fn ask_telegram(&mut self) -> Result<AlertConfig> {
        let token =
            self.read_line("  Optional Telegram Admin Bot token (press Enter to skip): ")?;
        if token.is_empty() {
            return Ok(AlertConfig::default());
        }
        loop {
            let chat_id = self.read_line("  Telegram Admin Chat ID (required for bot): ")?;
            if !chat_id.is_empty() {
                return Ok(AlertConfig {
                    telegram_bot_token: Some(token),
                    telegram_chat_id: Some(chat_id),
                });
            }
            println!("  Chat ID is required when a bot token is set (or press Ctrl+C to cancel).");
        }
    }

    fn ask_backup_exits(&mut self) -> Result<Vec<String>> {
        loop {
            let raw = self.read_line(
                "  Optional Backup Exit IP(s) for multi-Exit failover (comma-separated, Enter to skip): ",
            )?;
            if raw.is_empty() {
                return Ok(Vec::new());
            }
            let mut exits = Vec::new();
            let mut bad = false;
            for part in raw.split(',') {
                let h = part.trim();
                if h.is_empty() {
                    continue;
                }
                if h.chars().any(char::is_whitespace) || h.contains("://") || h.contains('/') {
                    println!("  Invalid backup Exit host '{h}' — use bare IP or hostname.");
                    bad = true;
                    break;
                }
                if !exits.contains(&h.to_string()) {
                    exits.push(h.to_string());
                }
            }
            if !bad {
                return Ok(exits);
            }
        }
    }

    fn ask_forward_rules(&mut self) -> Result<Vec<ForwardRule>> {
        println!("\n  Choose a relay preset (or custom):");
        println!("    [a] Xray / 3x-ui              (443 -> 127.0.0.1:10443/tcp)");
        println!("    [b] AmneziaWG / WireGuard     (51820 -> 127.0.0.1:51820/udp)");
        println!("    [c] Hysteria 2 / TrustTunnel  (443 -> 127.0.0.1:4443/both)");
        println!("    [d] MTProxyMax                (443 -> 127.0.0.1:8888/tcp)");
        println!(
            "    [e] Custom                    (LISTEN:TARGET[/tcp|udp|both], comma-separated)"
        );

        let mut rules = loop {
            let choice = self.read_line("  Preset [a/b/c/d/e] (default a): ")?;
            let c = if choice.is_empty() {
                "a".to_string()
            } else {
                choice.to_ascii_lowercase()
            };
            match c.as_str() {
                "a" => break vec![parse_forward_rule("443:10443/tcp")?],
                "b" => break vec![parse_forward_rule("51820:51820/udp")?],
                "c" => break vec![parse_forward_rule("443:4443/both")?],
                "d" => break vec![parse_forward_rule("443:8888/tcp")?],
                "e" => {
                    let parsed = self.ask_custom_forwards()?;
                    if !parsed.is_empty() {
                        break parsed;
                    }
                }
                _ => println!("  Please select a, b, c, d, or e."),
            }
        };

        if self.ask_yes_no("  Add additional custom forward rules?", false)? {
            let extra = self.ask_custom_forwards()?;
            rules.extend(extra);
        }
        Ok(rules)
    }

    fn ask_custom_forwards(&mut self) -> Result<Vec<ForwardRule>> {
        loop {
            let raw =
                self.read_line("  Enter forward rules (e.g. 443:10443/tcp, 51820:51820/udp): ")?;
            if raw.is_empty() {
                println!(
                    "  Please enter at least one rule (format: LISTEN:TARGET[/tcp|udp|both])."
                );
                continue;
            }
            let mut parsed = Vec::new();
            let mut err_msg = None;
            for spec in raw.split(',') {
                let s = spec.trim();
                if s.is_empty() {
                    continue;
                }
                match parse_forward_rule(s) {
                    Ok(rule) => parsed.push(rule),
                    Err(e) => {
                        err_msg = Some(e.to_string());
                        break;
                    }
                }
            }
            if let Some(msg) = err_msg {
                println!("  {} {msg}", tag_fail());
                continue;
            }
            if parsed.is_empty() {
                println!("  No valid forward rules entered.");
                continue;
            }
            return Ok(parsed);
        }
    }
}

fn generate_socks5_password(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = rng.gen_range(0..ALPHABET.len());
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn backup_existing_file(path: &Path) -> Result<Option<PathBuf>> {
    if !path.exists() {
        return Ok(None);
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut backup_os = path.as_os_str().to_os_string();
    backup_os.push(format!(".bak.{ts}"));
    let backup_path = PathBuf::from(backup_os);
    let data = std::fs::read(path).with_context(|| {
        format!(
            "failed reading existing config {} for backup",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&backup_path)
            .with_context(|| format!("failed creating backup {}", backup_path.display()))?;
        f.write_all(&data)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&backup_path, data)
            .with_context(|| format!("failed creating backup {}", backup_path.display()))?;
    }
    Ok(Some(backup_path))
}

#[cfg(target_os = "linux")]
fn is_linux_root() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut fields = rest.split_whitespace();
                let _real = fields.next();
                if let Some(effective) = fields.next() {
                    return effective == "0";
                }
            }
        }
    }
    false
}

async fn run_setup_wizard(args: SetupArgs) -> Result<()> {
    let mut p = Prompter::open();

    println!("======================================================================");
    println!(
        "  HopGuard v{} — Interactive Setup Wizard",
        env!("CARGO_PKG_VERSION")
    );
    println!("  Output config: {}", args.output.display());
    println!("======================================================================");

    // Step 1: Role
    #[derive(Clone, Copy)]
    enum WizardChoice {
        Exit,
        Entry,
        Client,
    }
    println!("\nStep 1: Select node role");
    println!("  [1] Exit   (External Server — outside restricted network)");
    println!("  [2] Entry  (Internal Server — 2-server relay for multiple users)");
    println!("  [3] Client (Single-Server Mode — run locally on PC / Laptop / Router against 1 Exit VPS)");
    let wizard_choice = loop {
        let choice = p.read_line("Choice [1/2/3] (default 1): ")?;
        match choice.to_ascii_lowercase().as_str() {
            "" | "1" | "exit" | "external" => break WizardChoice::Exit,
            "2" | "entry" | "internal" => break WizardChoice::Entry,
            "3" | "client" | "single" => break WizardChoice::Client,
            _ => println!("  Please enter 1 (Exit), 2 (Entry), or 3 (Client)."),
        }
    };

    let mut cfg = match wizard_choice {
        WizardChoice::Exit => {
            // Step 2: Mode
            println!("\nStep 2: Select tunnel dial mode");
            println!("  [1] Direct       (Entry -> Exit, recommended)");
            println!("  [2] Reverse-Dial (Exit -> Entry, for NAT / strict outbound-only Exit)");
            let mode = loop {
                let choice = p.read_line("Choice [1/2] (default 1): ")?;
                match choice.to_ascii_lowercase().as_str() {
                    "" | "1" | "direct" => break TunnelMode::Direct,
                    "2" | "reverse" | "rev" => break TunnelMode::Reverse,
                    _ => println!("  Please enter 1 (Direct) or 2 (Reverse-Dial)."),
                }
            };

            // Step 3: Public IP / Host
            println!("\nStep 3: Server address");
            let (exit_host, entry_host) = match mode {
                TunnelMode::Direct => {
                    let h = p.ask_host("  Exit server Public IP or domain: ")?;
                    (Some(h), None)
                }
                TunnelMode::Reverse => {
                    let h =
                        p.ask_host("  Entry server Public IP or domain (Exit will dial this): ")?;
                    (None, Some(h))
                }
            };

            // Step 4: Payload / Traffic Mode
            println!("\nStep 4: What should HopGuard carry?");
            println!("  [1] Built-in Authenticated SOCKS5 Proxy (Easiest — works immediately, no Xray/VPN needed)");
            println!("  [2] Transparent Relay for Existing Stack (Xray/3x-ui, AmneziaWG/WireGuard, Hysteria 2, MTProxyMax)");
            println!("  [3] Both Built-in SOCKS5 + Transparent Relay");
            let payload_choice = loop {
                let choice = p.read_line("Choice [1/2/3] (default 1): ")?;
                match choice.as_str() {
                    "" | "1" => break 1u8,
                    "2" => break 2u8,
                    "3" => break 3u8,
                    _ => println!("  Please enter 1, 2, or 3."),
                }
            };

            let socks5 = if payload_choice == 1 || payload_choice == 3 {
                println!("\n  Configure Built-in SOCKS5 Proxy (runs on Entry):");
                let port = p.ask_port("  SOCKS5 listen port", 1080)?;
                let user_in = p.read_line("  SOCKS5 username [hopguard]: ")?;
                let username = if user_in.is_empty() {
                    "hopguard".to_string()
                } else {
                    user_in
                };
                let pass_in = p.read_line(
                    "  SOCKS5 password (press Enter to auto-generate strong 16-char password): ",
                )?;
                let password = if pass_in.is_empty() {
                    let generated = generate_socks5_password(16);
                    println!("  {} Generated SOCKS5 password: {generated}", tag_ok());
                    generated
                } else {
                    pass_in
                };
                Socks5Config {
                    enabled: true,
                    listen_port: port,
                    username: Some(username),
                    password: Some(password),
                    allow_private_targets: false,
                }
            } else {
                Socks5Config::default()
            };

            let forwards = if payload_choice == 2 || payload_choice == 3 {
                p.ask_forward_rules()?
            } else {
                Vec::new()
            };

            // Step 5: Optional Resilience Upgrades
            println!("\nStep 5: Optional resilience upgrades");
            let backup_exits = if mode == TunnelMode::Direct {
                p.ask_backup_exits()?
            } else {
                Vec::new()
            };

            let port_hop = if mode == TunnelMode::Direct {
                let enabled = p.ask_yes_no(
                    "  Enable Deterministic Port-Hopping (HMAC-SHA256 rotation, TCP 20000-20999)?",
                    false,
                )?;
                PortHopConfig {
                    enabled,
                    ..PortHopConfig::default()
                }
            } else {
                PortHopConfig::default()
            };

            let mut transports = default_transports();
            if p.ask_yes_no(
                "  Customize tunnel transport ports (default 8443/2053/8080/9443 — useful if 8443/8080 is already in use)?",
                false,
            )? {
                p.ask_transport_ports(&mut transports)?;
            }

            let pool_size = p.ask_pool_size(2)?;
            let alerts = p.ask_telegram()?;

            Config {
                role: Role::Exit,
                mode,
                psk: generate_psk_hex(),
                exit_host,
                backup_exits,
                entry_host,
                bind_ip: None,
                transports,
                forwards,
                socks5,
                http_proxy: HttpProxyConfig::default(),
                limits: LimitsConfig::default(),
                probe: ProbeConfig::default(),
                pool: PoolConfig {
                    size: pool_size,
                    ..PoolConfig::default()
                },
                port_hop,
                metrics_addr: "127.0.0.1:9090".to_string(),
                alerts,
            }
        }
        WizardChoice::Entry => {
            // Step 2: Pairing token
            println!("\nStep 2: Paste pairing token from your Exit server");
            let mut entry_cfg = loop {
                let raw = p.read_line("  Pairing token (hg1://...): ")?;
                if raw.is_empty() {
                    println!(
                        "  Please paste the hg1://... pairing token generated on your Exit server."
                    );
                    continue;
                }
                match PairingToken::decode(&raw) {
                    Ok(tok) => {
                        let c = tok.into_entry_config();
                        println!(
                            "  {} Token verified (mode={}, transports={}, forwards={}, socks5={})",
                            tag_ok(),
                            c.mode,
                            c.transports.len(),
                            c.forwards.len(),
                            if c.socks5.enabled {
                                "enabled"
                            } else {
                                "disabled"
                            }
                        );
                        break c;
                    }
                    Err(e) => {
                        println!("  {} Invalid pairing token: {e}", tag_fail());
                        println!("  Please check that you copied the full hg1://... token and try again.");
                    }
                }
            };

            // Step 3: Optional upgrades
            println!("\nStep 3: Optional Entry upgrades");
            if entry_cfg.mode == TunnelMode::Direct {
                let extra_backups = p.ask_backup_exits()?;
                for b in extra_backups {
                    if !entry_cfg.backup_exits.contains(&b) {
                        entry_cfg.backup_exits.push(b);
                    }
                }
            }
            entry_cfg.pool.size = p.ask_pool_size(entry_cfg.pool.size)?;
            entry_cfg.alerts = p.ask_telegram()?;
            entry_cfg
        }
        WizardChoice::Client => {
            println!("\nStep 2: Paste pairing token from your single Exit server");
            let tok = loop {
                let raw = p.read_line("  Pairing token (hg1://...): ")?;
                if raw.is_empty() {
                    println!(
                        "  Please paste the hg1://... pairing token generated on your Exit server."
                    );
                    continue;
                }
                match PairingToken::decode(&raw) {
                    Ok(tok) if tok.mode == TunnelMode::Reverse => {
                        println!(
                            "  {} Reverse-mode Exit tokens cannot be used in Single-Server Client Mode; generate a Direct-mode Exit token.",
                            tag_fail()
                        );
                    }
                    Ok(tok) => {
                        println!(
                            "  {} Token verified (exit={}, transports={}, socks5_on_exit={})",
                            tag_ok(),
                            tok.exit_host,
                            tok.transports.len(),
                            tok.socks5.as_ref().map(|s| s.enabled).unwrap_or(false)
                                || tok.http_proxy.as_ref().map(|h| h.enabled).unwrap_or(false)
                        );
                        break tok;
                    }
                    Err(e) => {
                        println!("  {} Invalid pairing token: {e}", tag_fail());
                    }
                }
            };

            println!("\nStep 3: Local proxy listeners on this device / router");
            let bind_in = p.read_line(
                "  Bind IP [127.0.0.1 = this PC only, 0.0.0.0 = LAN/OpenWrt router] (default 127.0.0.1): ",
            )?;
            let bind_ip = if bind_in.trim().is_empty() {
                "127.0.0.1".to_string()
            } else {
                bind_in.trim().to_string()
            };
            let socks5_port = p.ask_port("  Local SOCKS5 listen port (0 to disable)", 1080)?;
            let http_port = p.ask_port("  Local HTTP/CONNECT proxy port (0 to disable)", 8080)?;
            let keep_forwards = !tok.forwards.is_empty()
                && p.ask_yes_no("  Also bind forwarded ports from Exit locally?", false)?;

            let mut client_cfg =
                tok.into_client_config(socks5_port, http_port, Some(bind_ip), keep_forwards)?;
            client_cfg.pool.size = p.ask_pool_size(client_cfg.pool.size)?;
            client_cfg
        }
    };

    // Preflight validation loop (never writes an invalid config)
    println!("\nPreflight: Validating configuration & checking local ports...");
    loop {
        match cfg.validate() {
            Ok(()) => {
                println!("  {} Configuration validation passed!", tag_ok());
                break;
            }
            Err(e) => {
                println!("  {} Configuration conflict: {e}", tag_fail());
                println!("  Choose what to adjust:");
                println!("    [1] Change SOCKS5 listen port");
                println!("    [2] Re-enter forward rules");
                println!(
                    "    [3] Change metrics bind address (currently {})",
                    cfg.metrics_addr
                );
                println!("    [4] Change Exit / Entry host");
                println!("    [5] Change tunnel transport ports");
                println!("    [6] Cancel setup");
                let fix = p.read_line("  Adjustment [1-6]: ")?;
                match fix.as_str() {
                    "1" => {
                        let port =
                            p.ask_port("  New SOCKS5 listen port", cfg.socks5.listen_port)?;
                        cfg.socks5.listen_port = port;
                    }
                    "2" => {
                        cfg.forwards = p.ask_custom_forwards()?;
                    }
                    "3" => {
                        let addr = p.read_line("  New metrics_addr (e.g. 127.0.0.1:9091): ")?;
                        if !addr.is_empty() {
                            cfg.metrics_addr = addr;
                        }
                    }
                    "4" => match cfg.mode {
                        TunnelMode::Direct => {
                            cfg.exit_host = Some(p.ask_host("  Exit Public IP or domain: ")?);
                        }
                        TunnelMode::Reverse => {
                            cfg.entry_host = Some(p.ask_host("  Entry Public IP or domain: ")?);
                        }
                    },
                    "5" => {
                        p.ask_transport_ports(&mut cfg.transports)?;
                    }
                    "6" => return Err(anyhow!("setup cancelled by user")),
                    _ => println!("  Please choose 1-6."),
                }
            }
        }
    }

    // Live local port availability check
    let psk = cfg.psk_bytes()?;
    let (_, derived_hop) = build_probe_endpoints(&cfg, &psk, false);
    let (hopguard_running, port_reports) = check_local_port_bindings(&cfg, derived_hop).await;
    let has_port_conflict = print_port_check_reports(hopguard_running, &port_reports);
    if has_port_conflict {
        println!(
            "  {} One or more local ports are already in use. Stop the conflicting service before starting HopGuard (or adjust the port in {}).",
            tag_warn(),
            args.output.display()
        );
    }

    // Safe config write with automatic timestamped backup
    if let Some(backup_path) = backup_existing_file(&args.output)? {
        println!(
            "  {} Backed up existing config to {}",
            tag_info(),
            backup_path.display()
        );
    }
    cfg.save(&args.output)?;
    println!("  {} Saved config to {}", tag_ok(), args.output.display());

    // Optional Linux root apply (sysctl BBR + systemd service + journald/logrotate)
    #[cfg(target_os = "linux")]
    if !args.no_apply && is_linux_root() {
        println!("\nSystem Integration (Linux root):");
        if p.ask_yes_no("  Apply Linux BBR kernel sysctl tuning now?", true)? {
            match ops::apply_sysctl_tuning() {
                Ok(msg) => println!("  {} {msg}", tag_ok()),
                Err(e) => println!(
                    "  {} Sysctl tuning skipped/partial ({e}); continuing...",
                    tag_warn()
                ),
            }
        }
        if p.ask_yes_no(
            "  Install and start hopguard.service (systemd + journald/logrotate)?",
            true,
        )? {
            let bin_path = std::env::current_exe()
                .ok()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "/usr/local/bin/hopguard".to_string());
            let cfg_str = args.output.to_string_lossy().to_string();
            match ops::install_systemd_service(&bin_path, &cfg_str, true) {
                Ok(msg) => {
                    for line in msg.lines() {
                        println!("  {} {line}", tag_ok());
                    }
                }
                Err(e) => {
                    println!("  {} Failed installing systemd service: {e}", tag_warn());
                }
            }
        }
    }

    // Crystal-clear final summary box
    println!("\n======================================================================");
    println!(
        "  HopGuard ({} / {} mode) Setup Complete!",
        cfg.role, cfg.mode
    );
    println!("======================================================================");
    println!("  Config file : {}", args.output.display());

    match cfg.role {
        Role::Exit => {
            let token = cfg.encode_token()?;
            println!("\n  [NEXT STEP] Run this exact command on your Entry server:");
            println!("    hopguard init entry --token \"{token}\"");

            println!("\n  [FIREWALL PORTS]");
            match cfg.mode {
                TunnelMode::Direct => {
                    let tr_ports: Vec<String> = cfg
                        .transports
                        .iter()
                        .map(|ep| format!("{}/tcp ({})", ep.port, ep.kind))
                        .collect();
                    println!("    Allow inbound on Exit : {}", tr_ports.join(", "));
                    if cfg.port_hop.enabled {
                        let end_port =
                            u32::from(cfg.port_hop.base_port) + u32::from(cfg.port_hop.span) - 1;
                        println!(
                            "    Allow port-hop range  : {}-{}/tcp",
                            cfg.port_hop.base_port, end_port
                        );
                    }
                }
                TunnelMode::Reverse => {
                    let tr_ports: Vec<String> = cfg
                        .transports
                        .iter()
                        .map(|ep| format!("{}/tcp ({})", ep.port, ep.kind))
                        .collect();
                    println!(
                        "    Exit inbound ports    : None required (Exit dials Entry outbound)"
                    );
                    println!(
                        "    Entry inbound ports   : {} (from Exit)",
                        tr_ports.join(", ")
                    );
                }
            }

            if cfg.socks5.enabled {
                println!("\n  [BUILT-IN SOCKS5 CREDENTIALS (available on Entry)]");
                println!("    Port     : {}/tcp", cfg.socks5.listen_port);
                let s5_uri =
                    if let (Some(u), Some(pw)) = (&cfg.socks5.username, &cfg.socks5.password) {
                        println!("    Username : {u}");
                        println!("    Password : {pw}");
                        format!("socks5://{u}:{pw}@<ENTRY_IP>:{}", cfg.socks5.listen_port)
                    } else {
                        format!("socks5://<ENTRY_IP>:{}", cfg.socks5.listen_port)
                    };
                println!("    URL      : {s5_uri}");
                println!("    QR code  : run `hopguard qr --config {} --host <ENTRY_IP>` to scan from phone", args.output.display());
            }
            if cfg.http_proxy.enabled {
                println!("\n  [BUILT-IN HTTP/CONNECT PROXY CREDENTIALS (available on Entry)]");
                println!("    Port     : {}/tcp", cfg.http_proxy.listen_port);
                if let (Some(u), Some(pw)) = (&cfg.http_proxy.username, &cfg.http_proxy.password) {
                    println!("    Username : {u}");
                    println!("    Password : {pw}");
                    println!(
                        "    URL      : http://{u}:{pw}@<ENTRY_IP>:{}",
                        cfg.http_proxy.listen_port
                    );
                } else {
                    println!(
                        "    URL      : http://<ENTRY_IP>:{}",
                        cfg.http_proxy.listen_port
                    );
                }
            }
            if !cfg.forwards.is_empty() {
                println!("\n  [TRANSPARENT RELAY FORWARDS (Entry -> Exit target)]");
                for f in &cfg.forwards {
                    println!(
                        "    Entry :{} ({}) -> Exit {}:{}",
                        f.listen_port, f.proto, f.target_host, f.target_port
                    );
                }
            }
            println!("\n  [USEFUL COMMANDS]");
            println!(
                "    Start daemon : hopguard run --config {}",
                args.output.display()
            );
            println!(
                "    Show token   : hopguard token --config {}",
                args.output.display()
            );
            println!(
                "    Diagnostics  : hopguard doctor --config {}",
                args.output.display()
            );
            println!("    Live TUI     : hopguard ui");
        }
        Role::Entry => {
            if cfg.socks5.enabled || cfg.http_proxy.enabled {
                let entry_addr = if cfg.bind_ip.as_deref() == Some("127.0.0.1") {
                    "127.0.0.1"
                } else {
                    cfg.entry_host
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("<THIS_ENTRY_IP>")
                };
                print_client_qr_blocks(&cfg, entry_addr);
            }
            if !cfg.forwards.is_empty() {
                println!("\n  [CLIENT CONNECTION — FORWARDED PORTS]");
                for f in &cfg.forwards {
                    println!(
                        "    Listen :{} ({}) -> Exit {}:{}",
                        f.listen_port, f.proto, f.target_host, f.target_port
                    );
                }
            }
            if cfg.mode == TunnelMode::Reverse {
                let tr_ports: Vec<String> = cfg
                    .transports
                    .iter()
                    .map(|ep| format!("{}/tcp ({})", ep.port, ep.kind))
                    .collect();
                println!("\n  [REVERSE MODE FIREWALL]");
                println!(
                    "    Allow inbound on Entry from Exit: {}",
                    tr_ports.join(", ")
                );
            }
            println!("\n  [USEFUL COMMANDS]");
            println!(
                "    Start daemon : hopguard run --config {}",
                args.output.display()
            );
            println!("    Live TUI     : hopguard ui");
            println!(
                "    Diagnostics  : hopguard doctor --config {}",
                args.output.display()
            );
            println!("    Status JSON  : hopguard status");
        }
    }
    println!("======================================================================");

    Ok(())
}

#[cfg(target_os = "linux")]
fn read_linux_nofile_soft_limit() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/limits").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Max open files") {
            let val = rest.split_whitespace().next()?;
            if val == "unlimited" {
                return Some(u64::MAX);
            }
            return val.parse::<u64>().ok();
        }
    }
    None
}

fn print_client_qr_blocks(cfg: &Config, host: &str) {
    let mut printed = false;
    if cfg.socks5.enabled {
        printed = true;
        let uri = if let (Some(u), Some(pw)) = (&cfg.socks5.username, &cfg.socks5.password) {
            format!("socks5://{u}:{pw}@{host}:{}", cfg.socks5.listen_port)
        } else {
            format!("socks5://{host}:{}", cfg.socks5.listen_port)
        };
        println!("\n  [CLIENT CONNECTION — BUILT-IN SOCKS5]");
        println!("    URL : {uri}");
        if let Ok(lines) = qr::render_terminal_qr(&uri) {
            println!("    Scan QR (v2rayNG / Shadowrocket / Hiddify / Nekobox):");
            for line in lines {
                println!("    {line}");
            }
        }
    }
    if cfg.http_proxy.enabled {
        printed = true;
        let uri = if let (Some(u), Some(pw)) = (&cfg.http_proxy.username, &cfg.http_proxy.password)
        {
            format!("http://{u}:{pw}@{host}:{}", cfg.http_proxy.listen_port)
        } else {
            format!("http://{host}:{}", cfg.http_proxy.listen_port)
        };
        println!("\n  [CLIENT CONNECTION — BUILT-IN HTTP/CONNECT PROXY]");
        println!("    URL : {uri}");
        if let Ok(lines) = qr::render_terminal_qr(&uri) {
            println!("    Scan QR:");
            for line in lines {
                println!("    {line}");
            }
        }
    }
    if !printed {
        println!(
            "No built-in SOCKS5 or HTTP proxy enabled in this config. Enable --socks5-port 1080 or --http-proxy-port 8081 to generate client QR codes."
        );
    }
}

async fn run_client_mode(args: ClientArgs) -> Result<()> {
    let mut cfg = match (
        &args.config,
        args.token.as_ref().or(args.token_pos.as_ref()),
    ) {
        (Some(_), Some(_)) => {
            return Err(anyhow!(
                "pass either an hg1:// pairing token OR --config <PATH>, not both"
            ));
        }
        (Some(cfg_path), None) => Config::load(cfg_path)?,
        (None, Some(raw_token)) => PairingToken::decode(raw_token)?.into_client_config(
            args.socks5_port,
            args.http_proxy_port,
            Some(args.bind.clone()),
            args.keep_forwards,
        )?,
        (None, None) => {
            return Err(anyhow!(
                "missing Exit pairing token: run `hopguard client \"hg1://...\"` or `hopguard client --config <PATH>`"
            ));
        }
    };

    if cfg.role != Role::Entry || cfg.mode != TunnelMode::Direct {
        return Err(anyhow!(
            "single-server client mode requires a direct-mode Entry/Client config"
        ));
    }
    if let Some(pool_size) = args.pool_size {
        cfg.pool.size = pool_size;
    }
    if args.config.is_none() || args.metrics_addr != "127.0.0.1:9090" {
        cfg.metrics_addr = args.metrics_addr.clone();
    }
    cfg.validate()?;

    if args.dry_run {
        println!("# --- Single-Server Client config (dry-run) ---");
        println!("{}", toml::to_string_pretty(&cfg)?);
        return Ok(());
    }

    if let Some(ref save_path) = args.save {
        cfg.save(save_path)?;
        println!("Saved client config to {}", save_path.display());
    }

    let handle = entry::start_entry(cfg.clone()).await?;
    let bind_display = cfg.bind_ip.as_deref().unwrap_or("127.0.0.1");

    println!("======================================================================");
    println!(
        "  HopGuard v{} — Single-Server Client Mode Running",
        env!("CARGO_PKG_VERSION")
    );
    println!("======================================================================");
    println!(
        "  Exit server   : {} (transports={}, pool={})",
        cfg.exit_host.as_deref().unwrap_or("?"),
        cfg.transports.len(),
        cfg.pool.size
    );
    if let Some(s5_addr) = handle.bound_socks5 {
        let auth_tag = if cfg.socks5.username.is_some() {
            " (auth enabled)"
        } else {
            ""
        };
        println!("  Local SOCKS5  : socks5://{s5_addr}{auth_tag}");
        if bind_display == "0.0.0.0" {
            println!(
                "                  (accessible across LAN on port {})",
                s5_addr.port()
            );
        }
    }
    if let Some(hp_addr) = handle.bound_http_proxy {
        let auth_tag = if cfg.http_proxy.username.is_some() {
            " (auth enabled)"
        } else {
            ""
        };
        println!("  Local HTTP    : http://{hp_addr}{auth_tag}");
    }
    for (idx, (_, addr)) in handle.bound_forwards.iter().enumerate() {
        if let Some(rule) = cfg.forwards.get(idx) {
            println!(
                "  Local Forward : {addr} ({}) -> Exit {}:{}",
                rule.proto, rule.target_host, rule.target_port
            );
        }
    }
    println!("  Web Dashboard : http://{}", handle.metrics_addr);
    println!(
        "  Live TUI      : hopguard ui --addr {}",
        handle.metrics_addr
    );
    println!("  Press Ctrl+C to stop.");
    println!("======================================================================");

    tracing::info!(
        metrics = %handle.metrics_addr,
        exit = %cfg.exit_host.as_deref().unwrap_or(""),
        "hopguard single-server client running"
    );

    if let Some(watch_path) = args.config.as_deref().or(args.save.as_deref()) {
        run_signal_loop_entry(watch_path, &handle).await;
    } else {
        wait_for_shutdown_signal().await;
    }

    handle.shutdown();
    tokio::time::sleep(Duration::from_millis(250)).await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_signal_loop_exit(config_path: &Path, handle: &exit::ExitHandle) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut sighup = signal(SignalKind::hangup()).expect("SIGHUP handler");
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = sigterm.recv() => break,
                _ = sighup.recv() => {
                    match Config::load(config_path) {
                        Ok(new_cfg) => match handle.reload_config(new_cfg).await {
                            Ok(msg) => tracing::info!("{msg}"),
                            Err(e) => tracing::warn!(error = %e, "SIGHUP exit reload rejected"),
                        },
                        Err(e) => tracing::warn!(path = %config_path.display(), error = %e, "SIGHUP failed reading config"),
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (config_path, handle);
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_signal_loop_entry(config_path: &Path, handle: &entry::EntryHandle) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut sighup = signal(SignalKind::hangup()).expect("SIGHUP handler");
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = sigterm.recv() => break,
                _ = sighup.recv() => {
                    match Config::load(config_path) {
                        Ok(new_cfg) => match handle.reload_config(new_cfg).await {
                            Ok(msg) => tracing::info!("{msg}"),
                            Err(e) => tracing::warn!(error = %e, "SIGHUP entry reload rejected"),
                        },
                        Err(e) => tracing::warn!(path = %config_path.display(), error = %e, "SIGHUP failed reading config"),
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (config_path, handle);
        let _ = tokio::signal::ctrl_c().await;
    }
}
