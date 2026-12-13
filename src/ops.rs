use crate::config::AlertConfig;
use anyhow::{anyhow, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

static LAST_ALERT_UNIX: AtomicU64 = AtomicU64::new(0);
static ALERT_CONCURRENCY: OnceLock<Arc<Semaphore>> = OnceLock::new();
const ALERT_COOLDOWN_SECS: u64 = 30;
const MAX_ALERT_CONCURRENCY: usize = 4;
const MAX_CURL_RESPONSE_BYTES: usize = 1024 * 1024;

pub const DEFAULT_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const DEFAULT_LOG_MAX_FILES: usize = 5;

fn alert_semaphore() -> &'static Arc<Semaphore> {
    ALERT_CONCURRENCY.get_or_init(|| Arc::new(Semaphore::new(MAX_ALERT_CONCURRENCY)))
}

pub const SYSCTL_PROFILE: &str = "\
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.somaxconn = 65535
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 1
";

fn escape_curl_config_value(val: &str) -> Result<String, String> {
    if val.contains('\r') || val.contains('\n') || val.contains('\0') {
        return Err("invalid control character in curl parameter".to_string());
    }
    let mut out = String::with_capacity(val.len() + 8);
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Invokes `curl` passing the URL and optional JSON body via stdin (`-K -`)
/// so bot tokens and pairing tokens never appear in process command-line arguments.
/// Response body size is strictly capped at 1 MiB.
pub async fn curl_via_stdin(
    url: &str,
    json_body: Option<&str>,
    max_time_secs: u64,
) -> std::result::Result<Vec<u8>, String> {
    let escaped_url = escape_curl_config_value(url)?;
    let mut cfg = format!("url = \"{escaped_url}\"\n");
    if let Some(body) = json_body {
        let escaped_body = escape_curl_config_value(body)?;
        cfg.push_str("header = \"Content-Type: application/json\"\n");
        cfg.push_str(&format!("data = \"{escaped_body}\"\n"));
    }

    let timeout_str = max_time_secs.max(1).to_string();
    let max_size_str = MAX_CURL_RESPONSE_BYTES.to_string();
    let mut child = tokio::process::Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            &timeout_str,
            "--max-filesize",
            &max_size_str,
            "-K",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("failed to spawn curl: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cfg.as_bytes())
            .await
            .map_err(|e| format!("failed writing curl stdin config: {e}"))?;
        let _ = stdin.shutdown().await;
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let read_stdout = async move {
        let mut buf = Vec::new();
        if let Some(out) = stdout_pipe {
            out.take((MAX_CURL_RESPONSE_BYTES as u64) + 1)
                .read_to_end(&mut buf)
                .await
                .map_err(|e| format!("curl stdout read error: {e}"))?;
        }
        Ok::<Vec<u8>, String>(buf)
    };

    let read_stderr = async move {
        let mut buf = Vec::new();
        if let Some(err) = stderr_pipe {
            let _ = err.take(16 * 1024).read_to_end(&mut buf).await;
        }
        buf
    };

    let (stdout_res, _stderr) = tokio::join!(read_stdout, read_stderr);
    let stdout = stdout_res?;
    if stdout.len() > MAX_CURL_RESPONSE_BYTES {
        let _ = child.kill().await;
        return Err("curl response exceeded 1 MiB limit".to_string());
    }

    let status = child
        .wait()
        .await
        .map_err(|e| format!("curl wait error: {e}"))?;

    if !status.success() {
        return Err(format!("curl exited with status {status}"));
    }
    Ok(stdout)
}

/// Applies Linux kernel sysctl tuning resiliently (safe on OpenVZ/LXC containers where some
/// kernel keys are read-only or `modprobe` is unavailable).
pub fn apply_sysctl_tuning() -> Result<String> {
    let conf_path = Path::new("/etc/sysctl.d/99-hopguard.conf");
    if let Some(parent) = conf_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(conf_path, SYSCTL_PROFILE)?;

    // Best-effort load tcp_bbr kernel module; ignore failure on containers/built-in kernels.
    let _ = Command::new("modprobe")
        .arg("tcp_bbr")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let conf_str = "/etc/sysctl.d/99-hopguard.conf";
    let primary = Command::new("sysctl")
        .args(["--ignore", "-p", conf_str])
        .output();

    let output = match primary {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            // Fall back to `sysctl -e -p` (supported by older procps and BusyBox).
            match Command::new("sysctl").args(["-e", "-p", conf_str]).output() {
                Ok(fb) => fb,
                Err(_) => out,
            }
        }
        Err(e) => {
            return Err(anyhow!("failed running sysctl: {e}"));
        }
    };

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let mut msg = format!("Applied sysctl tuning profile to {}", conf_path.display());
    if !stderr.is_empty() {
        tracing::warn!(
            warnings = %stderr,
            "sysctl skipped one or more read-only/unsupported keys"
        );
        msg.push_str(&format!(
            "\nWarnings (skipped read-only or unsupported keys):\n{stderr}"
        ));
    } else if !output.status.success() {
        tracing::warn!(
            status = %output.status,
            "sysctl exited non-zero; some keys may be read-only in this container"
        );
        msg.push_str(&format!(
            "\nWarning: sysctl exited with status {} (some keys may be read-only in containers)",
            output.status
        ));
    }
    Ok(msg)
}

pub fn apply_or_print_tune(apply: bool) -> Result<String> {
    if !apply || !cfg!(target_os = "linux") {
        let mut out = String::from(
            "# HopGuard Linux kernel tuning profile (/etc/sysctl.d/99-hopguard.conf)\n",
        );
        out.push_str(SYSCTL_PROFILE);
        if apply && !cfg!(target_os = "linux") {
            out.push_str(
                "\n# Note: --apply is only supported on Linux; printed profile instead.\n",
            );
        }
        return Ok(out);
    }

    apply_sysctl_tuning()
}

fn sanitize_systemd_arg(val: &str) -> Result<String> {
    if val.contains('\r') || val.contains('\n') || val.contains('\0') {
        return Err(anyhow!("invalid newline/NUL in systemd unit path"));
    }
    Ok(val.replace('"', "\\\""))
}

pub fn generate_systemd_unit(bin_path: &str, config_path: &str) -> Result<String> {
    let bin = sanitize_systemd_arg(bin_path)?;
    let cfg = sanitize_systemd_arg(config_path)?;
    Ok(format!(
        "[Unit]\n\
         Description=HopGuard Synchronized Dual-Hop Tunnel\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         StartLimitIntervalSec=60\n\
         StartLimitBurst=10\n\n\
         [Service]\n\
         Type=simple\n\
         Environment=RUST_LOG=info\n\
         ExecStart=\"{bin}\" run --config \"{cfg}\"\n\
         ExecReload=/bin/kill -HUP $MAINPID\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         TimeoutStopSec=15\n\
         KillSignal=SIGTERM\n\
         StandardOutput=journal\n\
         StandardError=journal\n\
         LogRateLimitIntervalSec=30s\n\
         LogRateLimitBurst=200\n\
         LimitNOFILE=1048576\n\
         MemoryMax=512M\n\
         TasksMax=4096\n\
         NoNewPrivileges=true\n\
         PrivateTmp=true\n\
         ProtectSystem=full\n\
         AmbientCapabilities=CAP_NET_BIND_SERVICE\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

/// Generates `/etc/systemd/journald.conf.d/99-hopguard.conf` to cap journal disk usage & retention.
pub fn generate_journald_conf() -> String {
    "# HopGuard journald log retention policy (/etc/systemd/journald.conf.d/99-hopguard.conf)\n\
     [Journal]\n\
     SystemMaxUse=200M\n\
     MaxRetentionSec=7day\n"
        .to_string()
}

/// Generates `/etc/logrotate.d/hopguard` for rotating `/var/log/hopguard/*.log`.
pub fn generate_logrotate_conf() -> String {
    "/var/log/hopguard/*.log {\n\
     \tdaily\n\
     \trotate 7\n\
     \tmaxsize 20M\n\
     \tcompress\n\
     \tdelaycompress\n\
     \tcopytruncate\n\
     \tmissingok\n\
     \tnotifempty\n\
     }\n"
    .to_string()
}

fn install_dropin_best_effort(path: &Path, content: &str) -> bool {
    if let Some(parent) = path.parent() {
        if !parent.exists() && fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    fs::write(path, content).is_ok()
}

pub fn install_systemd_service(bin_path: &str, config_path: &str, apply: bool) -> Result<String> {
    let unit = generate_systemd_unit(bin_path, config_path)?;
    if !apply || !cfg!(target_os = "linux") {
        return Ok(unit);
    }

    let unit_path = Path::new("/etc/systemd/system/hopguard.service");
    fs::write(unit_path, &unit)?;

    // Best-effort install journald retention & logrotate drop-ins.
    let journald_path = Path::new("/etc/systemd/journald.conf.d/99-hopguard.conf");
    let journald_ok = install_dropin_best_effort(journald_path, &generate_journald_conf());
    let logrotate_path = Path::new("/etc/logrotate.d/hopguard");
    let logrotate_ok = install_dropin_best_effort(logrotate_path, &generate_logrotate_conf());

    let reload = Command::new("systemctl").args(["daemon-reload"]).status()?;
    if !reload.success() {
        return Err(anyhow!("systemctl daemon-reload failed"));
    }
    let enable = Command::new("systemctl")
        .args(["enable", "--now", "hopguard.service"])
        .status()?;
    if !enable.success() {
        return Err(anyhow!("systemctl enable --now hopguard.service failed"));
    }

    let mut summary = format!("Installed and started {}", unit_path.display());
    if journald_ok {
        summary.push_str(&format!("\nInstalled {}", journald_path.display()));
    }
    if logrotate_ok {
        summary.push_str(&format!("\nInstalled {}", logrotate_path.display()));
    }
    Ok(summary)
}

fn rotated_log_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

struct RotatingFileState {
    path: PathBuf,
    max_bytes: u64,
    max_files: usize,
    current_size: u64,
    at_line_boundary: bool,
    file: Option<File>,
}

impl RotatingFileState {
    fn open_active(path: &Path) -> io::Result<(File, u64)> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok((file, len))
    }

    fn rotate(&mut self) -> io::Result<()> {
        // Close active handle before renaming (required on Windows).
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }

        let max_backups = self.max_files.saturating_sub(1);
        if max_backups == 0 {
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.path)?;
            self.file = Some(file);
            self.current_size = 0;
            self.at_line_boundary = true;
            return Ok(());
        }

        let oldest = rotated_log_path(&self.path, max_backups);
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }

        for idx in (2..=max_backups).rev() {
            let src = rotated_log_path(&self.path, idx - 1);
            let dst = rotated_log_path(&self.path, idx);
            if src.exists() {
                if dst.exists() {
                    let _ = fs::remove_file(&dst);
                }
                let _ = fs::rename(&src, &dst);
            }
        }

        if self.path.exists() {
            let first = rotated_log_path(&self.path, 1);
            if first.exists() {
                let _ = fs::remove_file(&first);
            }
            fs::rename(&self.path, &first)?;
        }

        let (file, len) = Self::open_active(&self.path)?;
        self.file = Some(file);
        self.current_size = len;
        self.at_line_boundary = true;
        Ok(())
    }
}

/// Thread-safe size-rotating file writer implementing both `std::io::Write` and
/// `tracing_subscriber::fmt::MakeWriter`.
///
/// Retains up to `max_files` total files on disk (the active log file plus up to
/// `max_files - 1` rotated `.1`, `.2`, ... archives) and rotates whenever writing
/// would exceed `max_bytes`.
#[derive(Clone)]
pub struct RotatingFileWriter {
    inner: Arc<Mutex<RotatingFileState>>,
}

impl RotatingFileWriter {
    pub fn new(path: impl Into<PathBuf>, max_bytes: u64, max_files: usize) -> io::Result<Self> {
        let path = path.into();
        let (file, current_size) = RotatingFileState::open_active(&path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(RotatingFileState {
                path,
                max_bytes: max_bytes.max(1),
                max_files: max_files.max(1),
                current_size,
                at_line_boundary: true,
                file: Some(file),
            })),
        })
    }

    pub fn with_defaults(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::new(path, DEFAULT_LOG_MAX_BYTES, DEFAULT_LOG_MAX_FILES)
    }
}

impl Write for RotatingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let should_rotate = state.current_size > 0
            && ((state.at_line_boundary
                && state.current_size.saturating_add(buf.len() as u64) > state.max_bytes)
                || state.current_size >= state.max_bytes.saturating_mul(2));
        if should_rotate {
            state.rotate()?;
        }
        if state.file.is_none() {
            let (file, len) = RotatingFileState::open_active(&state.path)?;
            state.file = Some(file);
            state.current_size = len;
            state.at_line_boundary = true;
        }
        let written = state
            .file
            .as_mut()
            .expect("rotating log file handle initialized")
            .write(buf)?;
        state.current_size = state.current_size.saturating_add(written as u64);
        if written > 0 {
            state.at_line_boundary = buf[..written].ends_with(b"\n");
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(ref mut f) = state.file {
            f.flush()?;
        }
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RotatingFileWriter {
    type Writer = RotatingFileWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Best-effort rate-limited Telegram notification passing secrets via stdin (`curl -K -`).
pub fn spawn_telegram_alert(alerts: &AlertConfig, message: String) {
    let (Some(token), Some(chat_id)) = (
        alerts.telegram_bot_token.clone(),
        alerts.telegram_chat_id.clone(),
    ) else {
        return;
    };
    let token = token.trim().to_string();
    let chat_id = chat_id.trim().to_string();
    if token.is_empty() || chat_id.is_empty() {
        return;
    }

    let Ok(permit) = Arc::clone(alert_semaphore()).try_acquire_owned() else {
        return;
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    loop {
        let prev = LAST_ALERT_UNIX.load(Ordering::Acquire);
        if prev != 0 && now.saturating_sub(prev) < ALERT_COOLDOWN_SECS {
            return;
        }
        if LAST_ALERT_UNIX
            .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break;
        }
    }

    tokio::spawn(async move {
        let _permit = permit;
        let url = format!("https://api.telegram.org/bot{token}/sendMessage");
        let payload = serde_json::json!({
            "chat_id": chat_id,
            "text": message,
        })
        .to_string();

        if let Err(e) = curl_via_stdin(&url, Some(&payload), 8).await {
            tracing::debug!(error = %e, "telegram alert delivery failed");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::fmt::MakeWriter;

    #[test]
    fn systemd_unit_and_log_retention_configs_contain_hardening_directives() {
        let unit = generate_systemd_unit("/usr/local/bin/hopguard", "/etc/hopguard/config.toml")
            .expect("generate systemd unit");
        for needle in [
            "Environment=RUST_LOG=info",
            "Restart=on-failure",
            "RestartSec=3",
            "StartLimitIntervalSec=60",
            "StartLimitBurst=10",
            "TimeoutStopSec=15",
            "KillSignal=SIGTERM",
            "StandardOutput=journal",
            "StandardError=journal",
            "LogRateLimitIntervalSec=30s",
            "LogRateLimitBurst=200",
            "LimitNOFILE=1048576",
            "MemoryMax=512M",
            "TasksMax=4096",
            "NoNewPrivileges=true",
            "PrivateTmp=true",
            "ProtectSystem=full",
        ] {
            assert!(
                unit.contains(needle),
                "missing directive {needle} in:\n{unit}"
            );
        }

        let journald = generate_journald_conf();
        assert!(journald.contains("SystemMaxUse=200M"));
        assert!(journald.contains("MaxRetentionSec=7day"));

        let logrotate = generate_logrotate_conf();
        for needle in [
            "/var/log/hopguard/*.log",
            "daily",
            "rotate 7",
            "maxsize 20M",
            "compress",
            "delaycompress",
            "copytruncate",
            "missingok",
            "notifempty",
        ] {
            assert!(
                logrotate.contains(needle),
                "missing {needle} in logrotate conf"
            );
        }
    }

    #[test]
    fn rotating_file_writer_rotates_and_caps_file_count() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hopguard_rot_test_{}_{}",
            std::process::id(),
            unique
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        let log_path = dir.join("hopguard.log");

        // Cap at 64 bytes per file and max 3 total files (active + .1 + .2).
        let writer = RotatingFileWriter::new(&log_path, 64, 3).expect("init rotating writer");
        for i in 0..12 {
            let mut w = writer.make_writer();
            writeln!(w, "entry-{i:02}-0123456789abcdef0123456789abcdef").expect("write log line");
            w.flush().expect("flush log line");
        }

        assert!(log_path.exists(), "active log file missing");
        assert!(rotated_log_path(&log_path, 1).exists(), "backup .1 missing");
        assert!(rotated_log_path(&log_path, 2).exists(), "backup .2 missing");
        assert!(
            !rotated_log_path(&log_path, 3).exists(),
            "backup .3 must not exist when max_files=3"
        );

        let files: Vec<_> = fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).collect();
        assert_eq!(files.len(), 3, "expected exactly 3 files on disk");

        let active_content = fs::read_to_string(&log_path).unwrap();
        assert!(
            active_content.contains("entry-11-"),
            "active log missing latest entry: {active_content}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
