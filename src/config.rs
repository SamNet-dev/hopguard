use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    #[serde(alias = "iran")]
    Entry,
    #[serde(alias = "kharej")]
    Exit,
}

impl Role {
    pub fn is_entry(self) -> bool {
        self == Role::Entry
    }

    pub fn is_exit(self) -> bool {
        self == Role::Exit
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Role::Entry => write!(f, "entry"),
            Role::Exit => write!(f, "exit"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelMode {
    #[default]
    Direct,
    Reverse,
}

impl fmt::Display for TunnelMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelMode::Direct => write!(f, "direct"),
            TunnelMode::Reverse => write!(f, "reverse"),
        }
    }
}

impl FromStr for TunnelMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "direct" | "normal" => Ok(TunnelMode::Direct),
            "reverse" | "rev" => Ok(TunnelMode::Reverse),
            other => Err(anyhow!(
                "unknown tunnel mode: {other} (expected direct or reverse)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socks5Config {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_socks5_port")]
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private_targets: bool,
}

fn default_socks5_port() -> u16 {
    1080
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl Default for Socks5Config {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_port: default_socks5_port(),
            username: None,
            password: None,
            allow_private_targets: false,
        }
    }
}

/// Optional built-in authenticated HTTP / HTTPS CONNECT proxy running on Entry and exiting on Exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_http_proxy_port")]
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private_targets: bool,
}

fn default_http_proxy_port() -> u16 {
    8081
}

impl Default for HttpProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_port: default_http_proxy_port(),
            username: None,
            password: None,
            allow_private_targets: false,
        }
    }
}

fn default_max_conns() -> usize {
    2048
}

/// Optional global connection cap, per-IP connection cap, per-connection throughput cap, and daily UTC bandwidth cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitsConfig {
    /// Maximum concurrent TCP client connections across all Entry listeners (`0` = unlimited).
    /// UDP forwards have their own peer table limit.
    #[serde(default = "default_max_conns")]
    pub max_conns: usize,
    /// Maximum concurrent connections per client IP (`0` = unlimited).
    #[serde(default)]
    pub max_conns_per_ip: usize,
    /// Maximum throughput per connection in KiB/s (`0` = unlimited).
    #[serde(default)]
    pub max_kbps_per_conn: u64,
    /// Maximum total daily traffic in GiB across Entry (`0` = unlimited).
    #[serde(default)]
    pub max_daily_gb: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_conns: default_max_conns(),
            max_conns_per_ip: 0,
            max_kbps_per_conn: 0,
            max_daily_gb: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportKind {
    TcpMux,
    WsMux,
    TcpTls,
    Wss,
}

impl fmt::Display for TransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportKind::TcpMux => write!(f, "tcp-mux"),
            TransportKind::WsMux => write!(f, "ws-mux"),
            TransportKind::TcpTls => write!(f, "tcp-tls"),
            TransportKind::Wss => write!(f, "wss"),
        }
    }
}

impl FromStr for TransportKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp-mux" | "tcpmux" | "tcp" => Ok(TransportKind::TcpMux),
            "ws-mux" | "wsmux" | "ws" => Ok(TransportKind::WsMux),
            "tcp-tls" | "tcptls" | "tls" => Ok(TransportKind::TcpTls),
            "wss" => Ok(TransportKind::Wss),
            other => Err(anyhow!("unknown transport kind: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportEndpoint {
    pub kind: TransportKind,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Optional custom HTTP `Host:` header for `ws-mux`/`wss` (Cloudflare CDN / domain fronting).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_host: Option<String>,
}

impl TransportEndpoint {
    pub fn effective_ws_path(&self) -> &str {
        self.ws_path.as_deref().unwrap_or("/ws/v1/stream")
    }

    pub fn effective_sni(&self) -> &str {
        self.sni.as_deref().unwrap_or("cdn.cloudflare.net")
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardProto {
    #[default]
    Tcp,
    Udp,
    Both,
}

impl fmt::Display for ForwardProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ForwardProto::Tcp => write!(f, "tcp"),
            ForwardProto::Udp => write!(f, "udp"),
            ForwardProto::Both => write!(f, "both"),
        }
    }
}

impl FromStr for ForwardProto {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(ForwardProto::Tcp),
            "udp" => Ok(ForwardProto::Udp),
            "both" | "tcp+udp" | "all" => Ok(ForwardProto::Both),
            other => Err(anyhow!("unknown forward protocol: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardRule {
    pub listen_port: u16,
    #[serde(default = "default_target_host")]
    pub target_host: String,
    pub target_port: u16,
    #[serde(default)]
    pub proto: ForwardProto,
}

fn default_target_host() -> String {
    "127.0.0.1".to_string()
}

/// Parses `LISTEN:TARGET_PORT[/tcp|/udp|/both]` or `LISTEN:HOST:TARGET_PORT[/tcp|/udp|/both]` (supports IPv6 `[::1]`).
pub fn parse_forward_rule(spec: &str) -> Result<ForwardRule> {
    let (addr_part, proto) = match spec.rsplit_once('/') {
        Some((left, proto_str)) => (left, ForwardProto::from_str(proto_str)?),
        None => (spec, ForwardProto::Tcp),
    };

    let (left, target_str) = addr_part.rsplit_once(':').ok_or_else(|| {
        anyhow!("invalid --forward '{spec}': expected LISTEN:TARGET_PORT[/tcp|udp|both]")
    })?;
    let target_port: u16 = target_str.parse().context("invalid target port")?;

    if let Some((listen_str, host_raw)) = left.split_once(':') {
        let target_host = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw)
            .to_string();
        if target_host.trim().is_empty() {
            return Err(anyhow!("invalid --forward '{spec}': empty target_host"));
        }
        Ok(ForwardRule {
            listen_port: listen_str.parse().context("invalid listen port")?,
            target_host,
            target_port,
            proto,
        })
    } else {
        Ok(ForwardRule {
            listen_port: left.parse().context("invalid listen port")?,
            target_host: "127.0.0.1".to_string(),
            target_port,
            proto,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeConfig {
    #[serde(default = "default_probe_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_probe_frames")]
    pub frames: usize,
    #[serde(default = "default_probe_frame_size")]
    pub frame_size: usize,
    #[serde(default = "default_probe_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_fail_threshold")]
    pub fail_threshold: u32,
}

fn default_probe_interval() -> u64 {
    10
}
fn default_probe_frames() -> usize {
    24
}
fn default_probe_frame_size() -> usize {
    1024
}
fn default_probe_timeout() -> u64 {
    6
}
fn default_fail_threshold() -> u32 {
    2
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            interval_secs: default_probe_interval(),
            frames: default_probe_frames(),
            frame_size: default_probe_frame_size(),
            timeout_secs: default_probe_timeout(),
            fail_threshold: default_fail_threshold(),
        }
    }
}

/// Multi-connection tunnel pooling settings to mitigate per-flow packet/byte throttling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolConfig {
    #[serde(default = "default_pool_size")]
    pub size: usize,
    #[serde(default = "default_max_session_age")]
    pub max_session_age_secs: u64,
    /// Largest yamux DATA frame this node *sends*, in KiB (`1..=64`; unset = yamux default, 16 KiB).
    /// Exit's value shapes downloads and Entry's value shapes uploads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_send_size_kib: Option<usize>,
}

fn default_pool_size() -> usize {
    2
}

fn default_max_session_age() -> u64 {
    300
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            size: default_pool_size(),
            max_session_age_secs: default_max_session_age(),
            split_send_size_kib: None,
        }
    }
}

/// Relay copy buffers are 64 KiB, so a larger yamux split size could never take effect.
pub const MAX_SPLIT_SEND_SIZE_KIB: usize = 64;

fn validate_split_send_size(field: &str, kib: Option<usize>) -> Result<()> {
    match kib {
        Some(k) if !(1..=MAX_SPLIT_SEND_SIZE_KIB).contains(&k) => Err(anyhow!(
            "{field} must be between 1 and {MAX_SPLIT_SEND_SIZE_KIB}"
        )),
        _ => Ok(()),
    }
}

impl PoolConfig {
    pub fn split_send_size_bytes(&self) -> Option<usize> {
        self.split_send_size_kib.map(|kib| kib * 1024)
    }
}

/// Deterministic HMAC-SHA256 port-hopping configuration shared between Entry and Exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortHopConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_hop_base_port")]
    pub base_port: u16,
    #[serde(default = "default_hop_span")]
    pub span: u16,
    #[serde(default = "default_hop_interval")]
    pub interval_secs: u64,
}

fn default_hop_base_port() -> u16 {
    20000
}

fn default_hop_span() -> u16 {
    1000
}

fn default_hop_interval() -> u64 {
    300
}

impl Default for PortHopConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_port: default_hop_base_port(),
            span: default_hop_span(),
            interval_secs: default_hop_interval(),
        }
    }
}

impl PortHopConfig {
    pub fn active_window(&self, now_unix_secs: u64) -> u64 {
        let interval = self.interval_secs.max(10);
        now_unix_secs / interval
    }

    pub fn current_window(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.active_window(now)
    }

    pub fn derive_port(&self, psk: &[u8; 32], epoch_window: u64) -> u16 {
        derive_hop_port(psk, self.base_port, self.span, epoch_window)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_bot_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_chat_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub role: Role,
    #[serde(default)]
    pub mode: TunnelMode,
    pub psk: String,
    #[serde(
        default,
        alias = "kharej_host",
        skip_serializing_if = "Option::is_none"
    )]
    pub exit_host: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_exits: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_ip: Option<String>,
    pub transports: Vec<TransportEndpoint>,
    #[serde(default)]
    pub forwards: Vec<ForwardRule>,
    #[serde(default)]
    pub socks5: Socks5Config,
    #[serde(default)]
    pub http_proxy: HttpProxyConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub probe: ProbeConfig,
    #[serde(default)]
    pub pool: PoolConfig,
    #[serde(default)]
    pub port_hop: PortHopConfig,
    #[serde(default = "default_metrics_addr")]
    pub metrics_addr: String,
    #[serde(default)]
    pub alerts: AlertConfig,
}

fn default_metrics_addr() -> String {
    "127.0.0.1:9090".to_string()
}

/// Longest host name the mux stream header can carry (one length byte).
pub const MAX_TARGET_HOST_LEN: usize = 255;

/// Strips the brackets from an IPv6 literal such as `[::1]`, which the resolver does not accept.
pub fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn validate_host_str(field: &str, host: &str) -> Result<()> {
    if host.len() > MAX_TARGET_HOST_LEN {
        return Err(anyhow!(
            "invalid {field}: host must be at most {MAX_TARGET_HOST_LEN} bytes"
        ));
    }
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(anyhow!(
            "invalid {field}: host must be non-empty and contain no whitespace"
        ));
    }
    if host.contains("://") {
        return Err(anyhow!(
            "invalid {field} '{host}': URL schemes are not allowed; use a bare IP or hostname"
        ));
    }
    if host.contains('/') {
        return Err(anyhow!(
            "invalid {field} '{host}': path or CIDR suffix is not allowed"
        ));
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<Ipv6Addr>().with_context(|| {
            format!("invalid {field} '{host}': bracketed host must be a valid IPv6 address")
        })?;
        return Ok(());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if host.contains(':') {
        return Err(anyhow!(
            "invalid {field} '{host}': port suffixes are not allowed; specify ports separately"
        ));
    }
    Ok(())
}

fn parse_bind_ip(raw: &str) -> Result<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("invalid bind_ip: must not be empty"));
    }
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    inner
        .parse::<IpAddr>()
        .with_context(|| format!("invalid bind_ip '{raw}': expected a valid IPv4 or IPv6 address"))
}

fn is_local_target_host(host: &str, bind_ip: Option<IpAddr>) -> bool {
    let h = host.trim();
    let inner = h
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(h);
    if inner.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = inner.parse::<IpAddr>() {
        if ip.is_loopback() || ip.is_unspecified() || bind_ip == Some(ip) {
            return true;
        }
        if let IpAddr::V6(v6) = ip {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || v4.is_unspecified() || bind_ip == Some(IpAddr::V4(v4));
            }
        }
    }
    false
}

fn validate_port_hop_bounds(port_hop: &PortHopConfig) -> Result<()> {
    if !port_hop.enabled {
        return Ok(());
    }
    if port_hop.base_port == 0 {
        return Err(anyhow!("port_hop.base_port must be > 0 when enabled"));
    }
    if port_hop.span < 2 {
        return Err(anyhow!("port_hop.span must be >= 2 when enabled"));
    }
    if u32::from(port_hop.base_port) + u32::from(port_hop.span) > 65536 {
        return Err(anyhow!("port_hop.base_port + span exceeds 65535"));
    }
    if port_hop.interval_secs < 10 {
        return Err(anyhow!("port_hop.interval_secs must be >= 10 when enabled"));
    }
    Ok(())
}

fn validate_socks5_auth(socks5: &Socks5Config) -> Result<()> {
    match (
        socks5.username.as_deref().map(str::trim),
        socks5.password.as_deref().map(str::trim),
    ) {
        (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => Ok(()),
        (None, None) => Ok(()),
        _ => Err(anyhow!(
            "socks5.username and socks5.password must both be non-empty when configuring auth"
        )),
    }
}

fn validate_http_proxy_auth(http_proxy: &HttpProxyConfig) -> Result<()> {
    match (
        http_proxy.username.as_deref().map(str::trim),
        http_proxy.password.as_deref().map(str::trim),
    ) {
        (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => Ok(()),
        (None, None) => Ok(()),
        _ => Err(anyhow!(
            "http_proxy.username and http_proxy.password must both be non-empty when configuring auth"
        )),
    }
}

impl Config {
    pub fn psk_bytes(&self) -> Result<[u8; 32]> {
        let raw = hex::decode(self.psk.trim()).context("psk must be valid hex")?;
        if raw.len() != 32 {
            return Err(anyhow!(
                "psk must be 32 bytes (64 hex chars), got {} bytes",
                raw.len()
            ));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    }

    pub fn validate(&self) -> Result<()> {
        self.psk_bytes()?;

        if self.mode == TunnelMode::Reverse {
            if self.port_hop.enabled {
                return Err(anyhow!("port_hop is only supported in direct mode"));
            }
            if self.transports.is_empty() {
                return Err(anyhow!(
                    "at least one transport endpoint is required in reverse mode"
                ));
            }
        } else if self.transports.is_empty() && !self.port_hop.enabled {
            return Err(anyhow!(
                "at least one transport endpoint or port_hop is required"
            ));
        }

        if self.probe.interval_secs < 1 {
            return Err(anyhow!("probe.interval_secs must be >= 1"));
        }
        if self.probe.timeout_secs < 1 {
            return Err(anyhow!("probe.timeout_secs must be >= 1"));
        }
        if self.probe.fail_threshold < 1 {
            return Err(anyhow!("probe.fail_threshold must be >= 1"));
        }
        if self.probe.frames == 0 {
            return Err(anyhow!("probe.frames must be >= 1"));
        }
        if !(32..=256 * 1024).contains(&self.probe.frame_size) {
            return Err(anyhow!("probe.frame_size must be between 32 and 262144"));
        }
        if !(1..=16).contains(&self.pool.size) {
            return Err(anyhow!("pool.size must be between 1 and 16"));
        }
        validate_split_send_size("pool.split_send_size_kib", self.pool.split_send_size_kib)?;

        validate_port_hop_bounds(&self.port_hop)?;

        let metrics_sock = self
            .metrics_addr
            .parse::<SocketAddr>()
            .with_context(|| format!("invalid metrics_addr: {}", self.metrics_addr))?;
        let metrics_port = metrics_sock.port();

        let parsed_bind_ip = match &self.bind_ip {
            Some(raw) => Some(parse_bind_ip(raw)?),
            None => None,
        };

        if let Some(ref h) = self.exit_host {
            validate_host_str("exit_host", h)?;
        }
        if let Some(ref h) = self.entry_host {
            validate_host_str("entry_host", h)?;
        }
        for (idx, h) in self.backup_exits.iter().enumerate() {
            validate_host_str(&format!("backup_exits[{idx}]"), h)?;
        }

        match (self.role, self.mode) {
            (Role::Entry, TunnelMode::Direct) if self.exit_host.is_none() => {
                return Err(anyhow!(
                    "exit_host is required when role = \"entry\" and mode = \"direct\""
                ));
            }
            (Role::Exit, TunnelMode::Reverse) if self.entry_host.is_none() => {
                return Err(anyhow!(
                    "entry_host is required when role = \"exit\" and mode = \"reverse\""
                ));
            }
            _ => {}
        }

        validate_socks5_auth(&self.socks5)?;

        match (
            self.alerts.telegram_bot_token.as_deref().map(str::trim),
            self.alerts.telegram_chat_id.as_deref().map(str::trim),
        ) {
            (Some(t), Some(c)) if !t.is_empty() && !c.is_empty() => {}
            (None, None) => {}
            _ => {
                return Err(anyhow!(
                    "alerts.telegram_bot_token and alerts.telegram_chat_id must both be non-empty when configuring Telegram alerts"
                ));
            }
        }

        for (idx, fwd) in self.forwards.iter().enumerate() {
            validate_host_str(&format!("forwards[{idx}].target_host"), &fwd.target_host)?;
            if fwd.target_port == 0 {
                return Err(anyhow!("forwards[{idx}].target_port must be > 0"));
            }
        }

        // Port-conflict validation (port 0 is skipped to allow OS ephemeral ports in tests).
        let mut seen_transport_ports = HashSet::new();
        for (idx, ep) in self.transports.iter().enumerate() {
            if let Some(ref wh) = ep.ws_host {
                validate_host_str(&format!("transports[{idx}].ws_host"), wh)?;
            }
            if ep.port != 0 && !seen_transport_ports.insert(ep.port) {
                return Err(anyhow!(
                    "duplicate transport port {} in transports",
                    ep.port
                ));
            }
        }

        let hop_start = u32::from(self.port_hop.base_port);
        let hop_end = hop_start + u32::from(self.port_hop.span);
        if self.port_hop.enabled {
            for ep in &self.transports {
                if ep.port != 0 && (hop_start..hop_end).contains(&u32::from(ep.port)) {
                    return Err(anyhow!(
                        "transport port {} collides with port_hop range [{}..{})",
                        ep.port,
                        hop_start,
                        hop_end
                    ));
                }
            }
        }

        let mut seen_fwd_tcp = HashSet::new();
        let mut seen_fwd_udp = HashSet::new();
        for fwd in &self.forwards {
            if fwd.listen_port != 0 {
                let uses_tcp = matches!(fwd.proto, ForwardProto::Tcp | ForwardProto::Both);
                let uses_udp = matches!(fwd.proto, ForwardProto::Udp | ForwardProto::Both);
                if uses_tcp && !seen_fwd_tcp.insert(fwd.listen_port) {
                    return Err(anyhow!(
                        "duplicate TCP forward listen_port {}",
                        fwd.listen_port
                    ));
                }
                if uses_udp && !seen_fwd_udp.insert(fwd.listen_port) {
                    return Err(anyhow!(
                        "duplicate UDP forward listen_port {}",
                        fwd.listen_port
                    ));
                }
                if uses_tcp
                    && self.mode == TunnelMode::Reverse
                    && seen_transport_ports.contains(&fwd.listen_port)
                {
                    return Err(anyhow!(
                        "TCP forward listen_port {} collides with reverse transport listener port",
                        fwd.listen_port
                    ));
                }
            }
        }

        validate_http_proxy_auth(&self.http_proxy)?;

        if self.socks5.enabled && self.socks5.listen_port != 0 {
            let sp = self.socks5.listen_port;
            if seen_fwd_tcp.contains(&sp) {
                return Err(anyhow!(
                    "socks5.listen_port {} collides with TCP forward listen_port",
                    sp
                ));
            }
            if metrics_port != 0 && sp == metrics_port {
                return Err(anyhow!(
                    "socks5.listen_port {} collides with metrics_addr port {}",
                    sp,
                    metrics_port
                ));
            }
            if self.mode == TunnelMode::Reverse && seen_transport_ports.contains(&sp) {
                return Err(anyhow!(
                    "socks5.listen_port {} collides with reverse transport port",
                    sp
                ));
            }
        }

        if self.http_proxy.enabled && self.http_proxy.listen_port != 0 {
            let hp = self.http_proxy.listen_port;
            if seen_fwd_tcp.contains(&hp) {
                return Err(anyhow!(
                    "http_proxy.listen_port {} collides with TCP forward listen_port",
                    hp
                ));
            }
            if self.socks5.enabled && self.socks5.listen_port != 0 && hp == self.socks5.listen_port
            {
                return Err(anyhow!(
                    "http_proxy.listen_port {} collides with socks5.listen_port",
                    hp
                ));
            }
            if metrics_port != 0 && hp == metrics_port {
                return Err(anyhow!(
                    "http_proxy.listen_port {} collides with metrics_addr port {}",
                    hp,
                    metrics_port
                ));
            }
            if self.mode == TunnelMode::Reverse && seen_transport_ports.contains(&hp) {
                return Err(anyhow!(
                    "http_proxy.listen_port {} collides with reverse transport port",
                    hp
                ));
            }
        }

        if metrics_port != 0 {
            let binds_transports = matches!(
                (self.role, self.mode),
                (Role::Exit, TunnelMode::Direct) | (Role::Entry, TunnelMode::Reverse)
            );
            if binds_transports && seen_transport_ports.contains(&metrics_port) {
                return Err(anyhow!(
                    "metrics_addr port {} collides with transport listener port",
                    metrics_port
                ));
            }
            if self.role == Role::Exit
                && self.mode == TunnelMode::Direct
                && self.port_hop.enabled
                && (hop_start..hop_end).contains(&u32::from(metrics_port))
            {
                return Err(anyhow!(
                    "metrics_addr port {} collides with port_hop range [{}..{})",
                    metrics_port,
                    hop_start,
                    hop_end
                ));
            }
            if self.role == Role::Entry && seen_fwd_tcp.contains(&metrics_port) {
                return Err(anyhow!(
                    "metrics_addr port {} collides with TCP forward listen_port",
                    metrics_port
                ));
            }
        }

        // Exit self-loop & metrics SSRF protection for local/loopback TCP/Both forward targets.
        for fwd in &self.forwards {
            let uses_tcp = matches!(fwd.proto, ForwardProto::Tcp | ForwardProto::Both);
            if uses_tcp && is_local_target_host(&fwd.target_host, parsed_bind_ip) {
                if metrics_port != 0 && fwd.target_port == metrics_port {
                    return Err(anyhow!(
                        "forward target {}:{} collides with metrics_addr port {} (metrics SSRF blocked)",
                        fwd.target_host,
                        fwd.target_port,
                        metrics_port
                    ));
                }
                if self.mode == TunnelMode::Direct {
                    if seen_transport_ports.contains(&fwd.target_port) {
                        return Err(anyhow!(
                            "forward target {}:{} collides with transport listener port {} (exit self-loop blocked)",
                            fwd.target_host,
                            fwd.target_port,
                            fwd.target_port
                        ));
                    }
                    if self.port_hop.enabled
                        && (hop_start..hop_end).contains(&u32::from(fwd.target_port))
                    {
                        return Err(anyhow!(
                            "forward target {}:{} collides with port_hop range [{}..{}) (exit self-loop blocked)",
                            fwd.target_host,
                            fwd.target_port,
                            hop_start,
                            hop_end
                        ));
                    }
                }
            }
        }

        Ok(())
    }

    pub fn encode_token(&self) -> Result<String> {
        let host = self
            .exit_host
            .as_deref()
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_default()
            .to_string();
        if self.mode == TunnelMode::Direct && host.is_empty() {
            return Err(anyhow!(
                "exit_host is required to encode direct pairing token"
            ));
        }
        if self.mode == TunnelMode::Reverse
            && self
                .entry_host
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(anyhow!(
                "entry_host is required to encode reverse pairing token"
            ));
        }
        PairingToken {
            exit_host: host,
            mode: self.mode,
            backup_exits: self.backup_exits.clone(),
            entry_host: self.entry_host.clone(),
            psk: self.psk.clone(),
            transports: self.transports.clone(),
            forwards: self.forwards.clone(),
            socks5: if self.socks5.enabled {
                Some(self.socks5.clone())
            } else {
                None
            },
            http_proxy: if self.http_proxy.enabled {
                Some(self.http_proxy.clone())
            } else {
                None
            },
            limits: if self.limits != LimitsConfig::default() {
                Some(self.limits.clone())
            } else {
                None
            },
            pool: Some(self.pool.clone()),
            port_hop: if self.port_hop.enabled {
                Some(self.port_hop.clone())
            } else {
                None
            },
        }
        .encode()
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed reading config file {}", path.display()))?;
        let cfg: Config = toml::from_str(&text)
            .with_context(|| format!("failed parsing TOML config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let body = toml::to_string_pretty(self)?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)?;
            // `mode` only applies to new files; tighten an existing one before writing the PSK.
            if file.metadata()?.permissions().mode() & 0o077 != 0 {
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("failed restricting {} to 0600", path.display()))?;
            }
            file.set_len(0)?;
            file.write_all(body.as_bytes())?;
        }
        #[cfg(not(unix))]
        {
            fs::write(path, body)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingToken {
    #[serde(default, alias = "kharej_host")]
    pub exit_host: String,
    #[serde(default)]
    pub mode: TunnelMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_exits: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_host: Option<String>,
    pub psk: String,
    pub transports: Vec<TransportEndpoint>,
    #[serde(default)]
    pub forwards: Vec<ForwardRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5: Option<Socks5Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_proxy: Option<HttpProxyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<LimitsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<PoolConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_hop: Option<PortHopConfig>,
}

impl PairingToken {
    pub fn encode(&self) -> Result<String> {
        let json = serde_json::to_vec(self)?;
        let encoded = URL_SAFE_NO_PAD.encode(json);
        Ok(format!("hg1://{encoded}"))
    }

    pub fn decode(token: &str) -> Result<Self> {
        let trimmed = token.trim();
        let payload = trimmed
            .strip_prefix("hg1://")
            .ok_or_else(|| anyhow!("invalid pairing token: expected hg1:// prefix"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .context("invalid base64url in pairing token")?;
        let parsed: PairingToken =
            serde_json::from_slice(&bytes).context("invalid JSON in pairing token")?;

        let raw = hex::decode(parsed.psk.trim()).context("pairing token has invalid psk hex")?;
        if raw.len() != 32 {
            return Err(anyhow!("pairing token psk must be 32 bytes"));
        }

        let hop_enabled = parsed.port_hop.as_ref().map(|p| p.enabled).unwrap_or(false);
        if parsed.mode == TunnelMode::Reverse {
            if hop_enabled {
                return Err(anyhow!(
                    "pairing token invalid: port_hop is only supported in direct mode"
                ));
            }
            if parsed.transports.is_empty() {
                return Err(anyhow!("reverse pairing token has no transports"));
            }
            match parsed.entry_host.as_deref() {
                Some(h) => validate_host_str("pairing token entry_host", h)?,
                None => return Err(anyhow!("reverse pairing token missing entry_host")),
            }
            if !parsed.exit_host.is_empty() {
                validate_host_str("pairing token exit_host", &parsed.exit_host)?;
            }
        } else {
            if parsed.exit_host.trim().is_empty() {
                return Err(anyhow!("pairing token missing exit_host"));
            }
            validate_host_str("pairing token exit_host", &parsed.exit_host)?;
            if let Some(ref h) = parsed.entry_host {
                validate_host_str("pairing token entry_host", h)?;
            }
            if parsed.transports.is_empty() && !hop_enabled {
                return Err(anyhow!("pairing token has no transports"));
            }
        }

        for (idx, h) in parsed.backup_exits.iter().enumerate() {
            validate_host_str(&format!("pairing token backup_exits[{idx}]"), h)?;
        }

        if let Some(ref ph) = parsed.port_hop {
            validate_port_hop_bounds(ph)?;
        }

        let mut seen_transport_ports = HashSet::new();
        for (idx, ep) in parsed.transports.iter().enumerate() {
            if let Some(ref wh) = ep.ws_host {
                validate_host_str(&format!("pairing token transports[{idx}].ws_host"), wh)?;
            }
            if ep.port != 0 && !seen_transport_ports.insert(ep.port) {
                return Err(anyhow!(
                    "pairing token has duplicate transport port {}",
                    ep.port
                ));
            }
        }

        if let Some(ref ph) = parsed.port_hop {
            if ph.enabled {
                let hop_start = u32::from(ph.base_port);
                let hop_end = hop_start + u32::from(ph.span);
                for ep in &parsed.transports {
                    if ep.port != 0 && (hop_start..hop_end).contains(&u32::from(ep.port)) {
                        return Err(anyhow!(
                            "pairing token transport port {} collides with port_hop range [{}..{})",
                            ep.port,
                            hop_start,
                            hop_end
                        ));
                    }
                }
            }
        }

        let mut seen_fwd_tcp = HashSet::new();
        let mut seen_fwd_udp = HashSet::new();
        for (idx, fwd) in parsed.forwards.iter().enumerate() {
            validate_host_str(
                &format!("pairing token forwards[{idx}].target_host"),
                &fwd.target_host,
            )?;
            if fwd.target_port == 0 {
                return Err(anyhow!(
                    "pairing token forwards[{idx}].target_port must be > 0"
                ));
            }
            let uses_tcp = matches!(fwd.proto, ForwardProto::Tcp | ForwardProto::Both);
            let uses_udp = matches!(fwd.proto, ForwardProto::Udp | ForwardProto::Both);
            if fwd.listen_port != 0 {
                if uses_tcp && !seen_fwd_tcp.insert(fwd.listen_port) {
                    return Err(anyhow!(
                        "pairing token has duplicate TCP forward listen_port {}",
                        fwd.listen_port
                    ));
                }
                if uses_udp && !seen_fwd_udp.insert(fwd.listen_port) {
                    return Err(anyhow!(
                        "pairing token has duplicate UDP forward listen_port {}",
                        fwd.listen_port
                    ));
                }
                if uses_tcp
                    && parsed.mode == TunnelMode::Reverse
                    && seen_transport_ports.contains(&fwd.listen_port)
                {
                    return Err(anyhow!(
                        "pairing token TCP forward listen_port {} collides with reverse transport port",
                        fwd.listen_port
                    ));
                }
            }
            if uses_tcp
                && parsed.mode == TunnelMode::Direct
                && is_local_target_host(&fwd.target_host, None)
            {
                if seen_transport_ports.contains(&fwd.target_port) {
                    return Err(anyhow!(
                        "pairing token forward target {}:{} collides with transport port {}",
                        fwd.target_host,
                        fwd.target_port,
                        fwd.target_port
                    ));
                }
                if let Some(ref ph) = parsed.port_hop {
                    if ph.enabled {
                        let hop_start = u32::from(ph.base_port);
                        let hop_end = hop_start + u32::from(ph.span);
                        if (hop_start..hop_end).contains(&u32::from(fwd.target_port)) {
                            return Err(anyhow!(
                                "pairing token forward target {}:{} collides with port_hop range [{}..{})",
                                fwd.target_host,
                                fwd.target_port,
                                hop_start,
                                hop_end
                            ));
                        }
                    }
                }
            }
        }

        if let Some(ref s5) = parsed.socks5 {
            validate_socks5_auth(s5)?;
            if s5.enabled && s5.listen_port != 0 {
                if seen_fwd_tcp.contains(&s5.listen_port) {
                    return Err(anyhow!(
                        "pairing token socks5.listen_port {} collides with TCP forward listen_port",
                        s5.listen_port
                    ));
                }
                if parsed.mode == TunnelMode::Reverse
                    && seen_transport_ports.contains(&s5.listen_port)
                {
                    return Err(anyhow!(
                        "pairing token socks5.listen_port {} collides with reverse transport port",
                        s5.listen_port
                    ));
                }
            }
        }

        if let Some(ref hp) = parsed.http_proxy {
            validate_http_proxy_auth(hp)?;
            if hp.enabled && hp.listen_port != 0 {
                if seen_fwd_tcp.contains(&hp.listen_port) {
                    return Err(anyhow!(
                        "pairing token http_proxy.listen_port {} collides with TCP forward listen_port",
                        hp.listen_port
                    ));
                }
                if let Some(ref s5) = parsed.socks5 {
                    if s5.enabled && s5.listen_port != 0 && hp.listen_port == s5.listen_port {
                        return Err(anyhow!(
                            "pairing token http_proxy.listen_port {} collides with socks5.listen_port",
                            hp.listen_port
                        ));
                    }
                }
                if parsed.mode == TunnelMode::Reverse
                    && seen_transport_ports.contains(&hp.listen_port)
                {
                    return Err(anyhow!(
                        "pairing token http_proxy.listen_port {} collides with reverse transport port",
                        hp.listen_port
                    ));
                }
            }
        }

        if let Some(ref p) = parsed.pool {
            if !(1..=16).contains(&p.size) {
                return Err(anyhow!("pairing token pool.size must be between 1 and 16"));
            }
            validate_split_send_size(
                "pairing token pool.split_send_size_kib",
                p.split_send_size_kib,
            )?;
        }

        Ok(parsed)
    }

    pub fn into_entry_config(self) -> Config {
        Config {
            role: Role::Entry,
            mode: self.mode,
            psk: self.psk,
            exit_host: if self.exit_host.trim().is_empty() {
                None
            } else {
                Some(self.exit_host)
            },
            backup_exits: self.backup_exits,
            entry_host: self.entry_host,
            bind_ip: None,
            transports: self.transports,
            forwards: self.forwards,
            socks5: self.socks5.unwrap_or_default(),
            http_proxy: self.http_proxy.unwrap_or_default(),
            limits: self.limits.unwrap_or_default(),
            probe: ProbeConfig::default(),
            pool: self.pool.unwrap_or_default(),
            port_hop: self.port_hop.unwrap_or_default(),
            metrics_addr: default_metrics_addr(),
            alerts: AlertConfig::default(),
        }
    }

    /// Builds a local Single-Server Client Mode config that connects directly from a user's
    /// PC, laptop, or router to a single foreign Exit server without requiring a second relay VPS.
    pub fn into_client_config(
        self,
        socks5_port: u16,
        http_proxy_port: u16,
        bind_ip: Option<String>,
        keep_forwards: bool,
    ) -> Result<Config> {
        if self.mode == TunnelMode::Reverse {
            return Err(anyhow!(
                "single-server client mode requires a direct-mode Exit pairing token (mode = \"reverse\" is for 2-server Entry relays)"
            ));
        }

        let exit_supports_proxy = self.socks5.as_ref().map(|s| s.enabled).unwrap_or(false)
            || self.http_proxy.as_ref().map(|h| h.enabled).unwrap_or(false);

        let forwards = if keep_forwards {
            self.forwards.clone()
        } else {
            Vec::new()
        };

        if socks5_port == 0 && http_proxy_port == 0 && forwards.is_empty() {
            return Err(anyhow!(
                "client mode requires at least one active listener (--socks5-port, --http-proxy-port, or --keep-forwards)"
            ));
        }

        if (socks5_port > 0 || http_proxy_port > 0) && !exit_supports_proxy {
            return Err(anyhow!(
                "this Exit pairing token does not have built-in SOCKS5 or HTTP proxy enabled on the Exit server; initialize Exit with --socks5-port 1080 (or --http-proxy-port 8080), or pass --socks5-port 0 --http-proxy-port 0 --keep-forwards"
            ));
        }

        let mut cfg = self.into_entry_config();
        cfg.bind_ip = Some(
            bind_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1")
                .to_string(),
        );
        cfg.forwards = forwards;

        if socks5_port > 0 {
            cfg.socks5.enabled = true;
            cfg.socks5.listen_port = socks5_port;
        } else {
            cfg.socks5.enabled = false;
        }

        if http_proxy_port > 0 {
            cfg.http_proxy.enabled = true;
            cfg.http_proxy.listen_port = http_proxy_port;
        } else {
            cfg.http_proxy.enabled = false;
        }

        // The token may carry credentials for only one of the two proxies. Never leave the other
        // one open to the network: reuse the credentials on any non-loopback bind.
        let loopback_only = cfg
            .bind_ip
            .as_deref()
            .and_then(|ip| parse_bind_ip(ip).ok())
            .is_some_and(|ip| ip.is_loopback());
        if !loopback_only {
            if cfg.http_proxy.username.is_none() {
                cfg.http_proxy.username = cfg.socks5.username.clone();
                cfg.http_proxy.password = cfg.socks5.password.clone();
            } else if cfg.socks5.username.is_none() {
                cfg.socks5.username = cfg.http_proxy.username.clone();
                cfg.socks5.password = cfg.http_proxy.password.clone();
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }
}

/// Generates a fresh 32-byte pre-shared key encoded as 64 hex characters.
pub fn generate_psk_hex() -> String {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    hex::encode(key)
}

/// Default hardened transport stack covering TLS 1.3, WSS, WebSocket, and raw TCP.
pub fn default_transports() -> Vec<TransportEndpoint> {
    vec![
        TransportEndpoint {
            kind: TransportKind::TcpTls,
            port: 8443,
            ws_path: None,
            sni: Some("cdn.cloudflare.net".to_string()),
            ws_host: None,
        },
        TransportEndpoint {
            kind: TransportKind::Wss,
            port: 2053,
            ws_path: Some("/ws/v1/stream".to_string()),
            sni: Some("api.github.com".to_string()),
            ws_host: None,
        },
        TransportEndpoint {
            kind: TransportKind::WsMux,
            port: 8080,
            ws_path: Some("/assets/chunk".to_string()),
            sni: None,
            ws_host: None,
        },
        TransportEndpoint {
            kind: TransportKind::TcpMux,
            port: 9443,
            ws_path: None,
            sni: None,
            ws_host: None,
        },
    ]
}

/// Deterministically derives a port within `[base_port, base_port + span)` for a given epoch window
/// using `HMAC-SHA256(psk, epoch_window)`, enabling synchronized port-hopping between Entry and Exit.
pub fn derive_hop_port(psk: &[u8; 32], base_port: u16, span: u16, epoch_window: u64) -> u16 {
    if span <= 1 {
        return base_port;
    }
    let mut mac = <HmacSha256 as Mac>::new_from_slice(psk).expect("32-byte HMAC key");
    mac.update(b"hopguard-port-v1");
    mac.update(&epoch_window.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let offset = (val % u32::from(span)) as u16;
    base_port.saturating_add(offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_max_conns_default_and_override() {
        let mut cfg = base_valid_entry_config();
        assert_eq!(cfg.limits.max_conns, 2048);
        cfg.limits.max_conns = 8192;
        assert!(cfg.validate().is_ok());

        let omitted: LimitsConfig = toml::from_str("").unwrap();
        assert_eq!(omitted.max_conns, 2048);
        let custom: LimitsConfig = toml::from_str("max_conns = 8192").unwrap();
        assert_eq!(custom.max_conns, 8192);
        let unlimited: LimitsConfig = toml::from_str("max_conns = 0").unwrap();
        assert_eq!(unlimited.max_conns, 0);
    }

    #[test]
    fn mux_split_send_size_validation() {
        let mut cfg = base_valid_entry_config();
        cfg.pool.split_send_size_kib = Some(64);
        assert!(cfg.validate().is_ok());
        cfg.pool.split_send_size_kib = None;
        assert!(cfg.validate().is_ok());
        for bad in [0, 65, 256] {
            cfg.pool.split_send_size_kib = Some(bad);
            assert!(cfg.validate().is_err());
            assert!(PairingToken::decode(&cfg.encode_token().unwrap()).is_err());
        }
    }

    #[test]
    fn rejects_host_names_longer_than_the_stream_header_allows() {
        let mut cfg = base_valid_entry_config();
        cfg.forwards[0].target_host = "a".repeat(MAX_TARGET_HOST_LEN);
        assert!(cfg.validate().is_ok());
        cfg.forwards[0].target_host.push('a');
        assert!(cfg.validate().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn save_tightens_permissions_of_an_existing_file() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("hopguard-perm-{}.toml", std::process::id()));
        fs::write(&path, "x".repeat(20_000)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let cfg = base_valid_entry_config();
        cfg.save(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let loaded = Config::load(&path);
        fs::remove_file(&path).unwrap();
        assert_eq!(mode, 0o600);
        assert_eq!(loaded.unwrap(), cfg);
    }

    #[test]
    fn client_config_never_opens_an_unauthenticated_proxy_to_the_network() {
        let mut exit_cfg = base_valid_entry_config();
        exit_cfg.role = Role::Exit;
        exit_cfg.socks5.enabled = true;
        exit_cfg.socks5.username = Some("sam".to_string());
        exit_cfg.socks5.password = Some("secretpass".to_string());
        let tok = PairingToken::decode(&exit_cfg.encode_token().unwrap()).unwrap();
        let build = |bind: &str| {
            tok.clone()
                .into_client_config(1080, 8080, Some(bind.to_string()), false)
                .unwrap()
        };

        for bind in ["0.0.0.0", "192.168.1.10", "::"] {
            let cfg = build(bind);
            assert_eq!(cfg.http_proxy.username.as_deref(), Some("sam"), "{bind}");
            assert_eq!(cfg.http_proxy.password, cfg.socks5.password, "{bind}");
        }
        assert!(build("127.0.0.1").http_proxy.username.is_none());
    }

    #[test]
    fn pairing_token_roundtrip() {
        let token = PairingToken {
            exit_host: "203.0.113.10".to_string(),
            mode: TunnelMode::Direct,
            backup_exits: vec!["203.0.113.11".to_string()],
            entry_host: None,
            psk: generate_psk_hex(),
            transports: default_transports(),
            forwards: vec![ForwardRule {
                listen_port: 443,
                target_host: "127.0.0.1".to_string(),
                target_port: 10443,
                proto: ForwardProto::Both,
            }],
            socks5: Some(Socks5Config {
                enabled: true,
                listen_port: 1080,
                username: Some("sam".to_string()),
                password: Some("secret".to_string()),
                allow_private_targets: false,
            }),
            http_proxy: Some(HttpProxyConfig {
                enabled: true,
                listen_port: 8081,
                username: Some("sam".to_string()),
                password: Some("secret".to_string()),
                allow_private_targets: false,
            }),
            limits: Some(LimitsConfig {
                max_conns: 8192,
                max_conns_per_ip: 64,
                max_kbps_per_conn: 4096,
                max_daily_gb: 50,
            }),
            pool: Some(PoolConfig {
                size: 4,
                max_session_age_secs: 300,
                split_send_size_kib: Some(64),
            }),
            port_hop: Some(PortHopConfig {
                enabled: true,
                base_port: 25000,
                span: 500,
                interval_secs: 120,
            }),
        };

        let encoded = token.encode().expect("encode token");
        assert!(encoded.starts_with("hg1://"));
        let decoded = PairingToken::decode(&encoded).expect("decode token");
        assert_eq!(token, decoded);

        let entry_cfg = decoded.into_entry_config();
        assert!(entry_cfg.validate().is_ok());
        assert_eq!(entry_cfg.role, Role::Entry);
        assert_eq!(entry_cfg.pool.size, 4);
        assert_eq!(entry_cfg.pool.split_send_size_kib, Some(64));
        assert!(entry_cfg.port_hop.enabled);
    }

    #[test]
    fn forward_rule_parsing_supports_tcp_udp_both() {
        let r1 = parse_forward_rule("443:8443").unwrap();
        assert_eq!(r1.proto, ForwardProto::Tcp);
        assert_eq!(r1.target_host, "127.0.0.1");

        let r2 = parse_forward_rule("51820:10.0.0.2:51820/udp").unwrap();
        assert_eq!(r2.proto, ForwardProto::Udp);
        assert_eq!(r2.target_host, "10.0.0.2");
        assert_eq!(r2.target_port, 51820);

        let r3 = parse_forward_rule("8443:8443/both").unwrap();
        assert_eq!(r3.proto, ForwardProto::Both);

        let r4 = parse_forward_rule("443:[::1]:8443/tcp").unwrap();
        assert_eq!(r4.target_host, "::1");
        assert_eq!(r4.target_port, 8443);
    }

    #[test]
    fn deterministic_port_hop_is_consistent_and_bounded() {
        let psk = [0x42u8; 32];
        let p1 = derive_hop_port(&psk, 20000, 1000, 12345);
        let p2 = derive_hop_port(&psk, 20000, 1000, 12345);
        let p3 = derive_hop_port(&psk, 20000, 1000, 12346);
        assert_eq!(p1, p2);
        assert!((20000..21000).contains(&p1));
        assert!((20000..21000).contains(&p3));
        assert_ne!(p1, p3);
    }

    fn base_valid_entry_config() -> Config {
        Config {
            role: Role::Entry,
            mode: TunnelMode::Direct,
            psk: generate_psk_hex(),
            exit_host: Some("203.0.113.10".to_string()),
            backup_exits: vec!["2001:db8::1".to_string()],
            entry_host: None,
            bind_ip: Some("::1".to_string()),
            transports: default_transports(),
            forwards: vec![ForwardRule {
                listen_port: 443,
                target_host: "127.0.0.1".to_string(),
                target_port: 10443,
                proto: ForwardProto::Tcp,
            }],
            socks5: Socks5Config::default(),
            http_proxy: HttpProxyConfig::default(),
            limits: LimitsConfig::default(),
            probe: ProbeConfig::default(),
            pool: PoolConfig::default(),
            port_hop: PortHopConfig::default(),
            metrics_addr: default_metrics_addr(),
            alerts: AlertConfig::default(),
        }
    }

    #[test]
    fn validate_rejects_exit_self_loop() {
        let mut cfg = base_valid_entry_config();
        cfg.role = Role::Exit;
        cfg.forwards = vec![ForwardRule {
            listen_port: 443,
            target_host: "127.0.0.1".to_string(),
            target_port: 8443,
            proto: ForwardProto::Tcp,
        }];
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("self-loop"), "unexpected error: {err}");

        // Also reject self-loop targeting port_hop range on localhost.
        let mut hop_cfg = base_valid_entry_config();
        hop_cfg.role = Role::Exit;
        hop_cfg.port_hop = PortHopConfig {
            enabled: true,
            base_port: 25000,
            span: 100,
            interval_secs: 60,
        };
        hop_cfg.forwards = vec![ForwardRule {
            listen_port: 443,
            target_host: "localhost".to_string(),
            target_port: 25042,
            proto: ForwardProto::Both,
        }];
        let err2 = hop_cfg.validate().unwrap_err().to_string();
        assert!(err2.contains("self-loop"), "unexpected error: {err2}");
    }

    #[test]
    fn validate_rejects_metrics_ssrf_forward() {
        let mut cfg = base_valid_entry_config();
        cfg.forwards = vec![ForwardRule {
            listen_port: 443,
            target_host: "127.0.0.1".to_string(),
            target_port: 9090,
            proto: ForwardProto::Tcp,
        }];
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("metrics"), "unexpected error: {err}");
    }

    #[test]
    fn validate_rejects_duplicate_forward_ports() {
        let mut cfg = base_valid_entry_config();
        cfg.forwards = vec![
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
        ];
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("duplicate TCP forward"),
            "unexpected error: {err}"
        );

        // Distinct protocols (Tcp + Udp) on the same port should succeed.
        cfg.forwards[1].proto = ForwardProto::Udp;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_rejects_socks5_port_collisions() {
        let mut cfg = base_valid_entry_config();
        cfg.socks5 = Socks5Config {
            enabled: true,
            listen_port: 443,
            ..Socks5Config::default()
        };
        assert!(cfg.validate().is_err());

        cfg.socks5.listen_port = 9090;
        assert!(cfg.validate().is_err());

        cfg.mode = TunnelMode::Reverse;
        cfg.socks5.listen_port = 8443;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_reverse_with_port_hop() {
        let mut cfg = base_valid_entry_config();
        cfg.mode = TunnelMode::Reverse;
        cfg.port_hop.enabled = true;
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("port_hop is only supported in direct mode"),
            "unexpected error: {err}"
        );

        cfg.port_hop.enabled = false;
        cfg.transports.clear();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_bad_hosts_half_alerts_and_zero_probe_fields() {
        // Valid IPv6 exit_host and backup_exits succeed.
        let mut cfg = base_valid_entry_config();
        cfg.exit_host = Some("::1".to_string());
        cfg.backup_exits = vec!["2001:db8::1".to_string()];
        assert!(cfg.validate().is_ok());

        // Invalid backup_exits: scheme and unbracketed :port.
        let mut bad_scheme = base_valid_entry_config();
        bad_scheme.backup_exits = vec!["https://backup.example.com".to_string()];
        assert!(bad_scheme.validate().is_err());

        let mut bad_port = base_valid_entry_config();
        bad_port.backup_exits = vec!["backup.example.com:8443".to_string()];
        assert!(bad_port.validate().is_err());

        // Half-configured alerts.
        let mut half_alert = base_valid_entry_config();
        half_alert.alerts.telegram_bot_token = Some("123456:ABC".to_string());
        half_alert.alerts.telegram_chat_id = None;
        assert!(half_alert.validate().is_err());

        // Zero probe.fail_threshold / interval_secs / timeout_secs.
        let mut bad_probe = base_valid_entry_config();
        bad_probe.probe.fail_threshold = 0;
        assert!(bad_probe.validate().is_err());

        let mut bad_interval = base_valid_entry_config();
        bad_interval.probe.interval_secs = 0;
        assert!(bad_interval.validate().is_err());

        let mut bad_timeout = base_valid_entry_config();
        bad_timeout.probe.timeout_secs = 0;
        assert!(bad_timeout.validate().is_err());

        // Invalid bind_ip.
        let mut bad_bind = base_valid_entry_config();
        bad_bind.bind_ip = Some("not-an-ip".to_string());
        assert!(bad_bind.validate().is_err());

        // Zero target_port.
        let mut zero_target = base_valid_entry_config();
        zero_target.forwards[0].target_port = 0;
        assert!(zero_target.validate().is_err());
    }

    #[test]
    fn client_config_from_direct_exit_token_defaults_to_loopback_and_local_proxies() {
        let mut exit_cfg = base_valid_entry_config();
        exit_cfg.role = Role::Exit;
        exit_cfg.socks5 = Socks5Config {
            enabled: true,
            listen_port: 1080,
            username: Some("sam".to_string()),
            password: Some("secretpass".to_string()),
            allow_private_targets: false,
        };
        let encoded = exit_cfg.encode_token().unwrap();
        let tok = PairingToken::decode(&encoded).unwrap();

        let client_cfg = tok
            .clone()
            .into_client_config(1080, 8080, None, false)
            .unwrap();
        assert_eq!(client_cfg.role, Role::Entry);
        assert_eq!(client_cfg.bind_ip.as_deref(), Some("127.0.0.1"));
        assert!(client_cfg.socks5.enabled);
        assert_eq!(client_cfg.socks5.listen_port, 1080);
        assert_eq!(client_cfg.socks5.username.as_deref(), Some("sam"));
        assert!(client_cfg.http_proxy.enabled);
        assert_eq!(client_cfg.http_proxy.listen_port, 8080);
        assert!(client_cfg.forwards.is_empty());

        let with_fwd = tok
            .into_client_config(1081, 0, Some("0.0.0.0".to_string()), true)
            .unwrap();
        assert_eq!(with_fwd.bind_ip.as_deref(), Some("0.0.0.0"));
        assert_eq!(with_fwd.socks5.listen_port, 1081);
        assert!(!with_fwd.http_proxy.enabled);
        assert_eq!(with_fwd.forwards.len(), 1);
    }

    #[test]
    fn client_config_rejects_reverse_token_and_non_proxy_exit_token() {
        let mut rev_cfg = base_valid_entry_config();
        rev_cfg.role = Role::Exit;
        rev_cfg.mode = TunnelMode::Reverse;
        rev_cfg.exit_host = None;
        rev_cfg.entry_host = Some("entry.example.com".to_string());
        rev_cfg.socks5.enabled = true;
        rev_cfg.socks5.listen_port = 1080;
        let rev_tok = PairingToken::decode(&rev_cfg.encode_token().unwrap()).unwrap();
        let rev_err = rev_tok
            .into_client_config(1080, 8080, None, false)
            .unwrap_err()
            .to_string();
        assert!(
            rev_err.contains("direct-mode"),
            "unexpected error: {rev_err}"
        );

        let mut fwd_only_exit = base_valid_entry_config();
        fwd_only_exit.role = Role::Exit;
        fwd_only_exit.socks5.enabled = false;
        fwd_only_exit.http_proxy.enabled = false;
        let fwd_tok = PairingToken::decode(&fwd_only_exit.encode_token().unwrap()).unwrap();
        let proxy_err = fwd_tok
            .clone()
            .into_client_config(1080, 0, None, false)
            .unwrap_err()
            .to_string();
        assert!(
            proxy_err.contains("--socks5-port 1080"),
            "unexpected error: {proxy_err}"
        );

        let none_err = fwd_tok
            .clone()
            .into_client_config(0, 0, None, false)
            .unwrap_err()
            .to_string();
        assert!(
            none_err.contains("at least one active listener"),
            "unexpected error: {none_err}"
        );

        // With --socks5-port 0 --http-proxy-port 0 --keep-forwards, pure-forward Exit works.
        let keep_fwd_cfg = fwd_tok.into_client_config(0, 0, None, true).unwrap();
        assert!(!keep_fwd_cfg.socks5.enabled);
        assert!(!keep_fwd_cfg.http_proxy.enabled);
        assert_eq!(keep_fwd_cfg.forwards.len(), 1);
    }
}
