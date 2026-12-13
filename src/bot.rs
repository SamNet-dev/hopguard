use crate::config::{AlertConfig, TransportKind};
use crate::metrics::{ControlCommand, SharedMetrics};
use crate::{ops, probe};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

const TELEGRAM_SAFE_CHARS: usize = 3900;
const INITIAL_BACKOFF_SECS: u64 = 5;
const MAX_BACKOFF_SECS: u64 = 300;
const MAX_CONCURRENT_COMMANDS: usize = 4;

fn next_backoff_secs(current: u64) -> u64 {
    current.saturating_mul(2).min(MAX_BACKOFF_SECS)
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

enum SendControlErr {
    Shutdown,
    Timeout,
    Closed,
}

async fn send_control_cmd(
    tx: &mpsc::Sender<ControlCommand>,
    cmd: ControlCommand,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), SendControlErr> {
    if *shutdown.borrow() {
        return Err(SendControlErr::Shutdown);
    }
    tokio::select! {
        _ = wait_shutdown(shutdown) => Err(SendControlErr::Shutdown),
        res = tokio::time::timeout(Duration::from_secs(2), tx.send(cmd)) => {
            match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(SendControlErr::Closed),
                Err(_) => Err(SendControlErr::Timeout),
            }
        }
    }
}

pub fn spawn_telegram_bot(
    alerts: AlertConfig,
    metrics: Arc<SharedMetrics>,
    control_tx: Option<mpsc::Sender<ControlCommand>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (Some(raw_token), Some(raw_chat_id)) = (alerts.telegram_bot_token, alerts.telegram_chat_id)
    else {
        return;
    };

    let token = raw_token.trim().to_string();
    let chat_id = raw_chat_id.trim().to_string();
    if token.is_empty() || chat_id.is_empty() {
        return;
    }

    tokio::spawn(async move {
        let mut offset: i64 = 0;
        let mut backoff_secs = INITIAL_BACKOFF_SECS;
        let started_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let cmd_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_COMMANDS));

        loop {
            if *shutdown.borrow() {
                break;
            }

            let url = format!(
                "https://api.telegram.org/bot{token}/getUpdates?offset={offset}&timeout=20"
            );

            let fetch_res = tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = ops::curl_via_stdin(&url, None, 25) => res,
            };

            let body = match fetch_res {
                Ok(b) => b,
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        backoff_secs,
                        "telegram getUpdates failed; backing off"
                    );
                    if sleep_with_shutdown(&mut shutdown, Duration::from_secs(backoff_secs)).await {
                        break;
                    }
                    backoff_secs = next_backoff_secs(backoff_secs);
                    continue;
                }
            };

            let parsed: serde_json::Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        backoff_secs,
                        "telegram getUpdates invalid JSON; backing off"
                    );
                    if sleep_with_shutdown(&mut shutdown, Duration::from_secs(backoff_secs)).await {
                        break;
                    }
                    backoff_secs = next_backoff_secs(backoff_secs);
                    continue;
                }
            };

            if !parsed.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                tracing::debug!(
                    backoff_secs,
                    "telegram getUpdates returned ok=false; backing off"
                );
                if sleep_with_shutdown(&mut shutdown, Duration::from_secs(backoff_secs)).await {
                    break;
                }
                backoff_secs = next_backoff_secs(backoff_secs);
                continue;
            }

            backoff_secs = INITIAL_BACKOFF_SECS;

            let Some(updates) = parsed.get("result").and_then(|v| v.as_array()) else {
                continue;
            };

            for update in updates {
                if let Some(update_id) = update.get("update_id").and_then(|v| v.as_i64()) {
                    offset = offset.max(update_id.saturating_add(1));
                }

                let Some(message) = update.get("message") else {
                    continue;
                };
                let msg_date = message.get("date").and_then(|v| v.as_i64()).unwrap_or(0);
                if msg_date < started_at_unix {
                    continue;
                }
                let Some(msg_chat_id) = extract_chat_id(message) else {
                    continue;
                };
                if msg_chat_id != chat_id {
                    continue;
                }

                let Some(text) = message.get("text").and_then(|v| v.as_str()) else {
                    continue;
                };

                let mut parts = text.split_whitespace();
                let Some(raw_cmd) = parts.next() else {
                    continue;
                };
                let cmd = raw_cmd
                    .split('@')
                    .next()
                    .unwrap_or(raw_cmd)
                    .to_ascii_lowercase();
                let arg = parts.next().map(str::to_string);

                let Ok(permit) = Arc::clone(&cmd_sem).try_acquire_owned() else {
                    tracing::warn!(
                        cmd = %cmd,
                        "telegram bot command concurrency limit reached; dropping command"
                    );
                    continue;
                };

                let token_clone = token.clone();
                let chat_id_clone = chat_id.clone();
                let metrics_clone = Arc::clone(&metrics);
                let control_tx_clone = control_tx.clone();
                let shutdown_clone = shutdown.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    handle_command(
                        &token_clone,
                        &chat_id_clone,
                        &cmd,
                        arg.as_deref(),
                        metrics_clone,
                        control_tx_clone,
                        shutdown_clone,
                    )
                    .await;
                });
            }
        }
    });
}

async fn sleep_with_shutdown(shutdown: &mut watch::Receiver<bool>, dur: Duration) -> bool {
    tokio::select! {
        res = shutdown.changed() => res.is_err() || *shutdown.borrow(),
        _ = tokio::time::sleep(dur) => false,
    }
}

fn extract_chat_id(message: &serde_json::Value) -> Option<String> {
    let id_val = message.get("chat")?.get("id")?;
    match id_val {
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        _ => None,
    }
}

async fn send_telegram_message(token: &str, chat_id: &str, text: &str, html: bool) {
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let clipped = if text.chars().count() > TELEGRAM_SAFE_CHARS {
        let mut s: String = text.chars().take(TELEGRAM_SAFE_CHARS).collect();
        s.push_str("\n...(truncated)");
        s
    } else {
        text.to_string()
    };

    let payload = if html {
        serde_json::json!({
            "chat_id": chat_id,
            "text": clipped,
            "parse_mode": "HTML",
        })
    } else {
        serde_json::json!({
            "chat_id": chat_id,
            "text": clipped,
        })
    }
    .to_string();

    if let Err(e) = ops::curl_via_stdin(&url, Some(&payload), 10).await {
        tracing::debug!(error = %e, "telegram sendMessage failed");
    }
}

async fn handle_command(
    token: &str,
    chat_id: &str,
    cmd: &str,
    arg: Option<&str>,
    metrics: Arc<SharedMetrics>,
    control_tx: Option<mpsc::Sender<ControlCommand>>,
    mut shutdown: watch::Receiver<bool>,
) {
    match cmd {
        "/start" | "/help" => {
            let help = "\
HopGuard Bot Commands:
/status - Show tunnel status, metrics, pool, and last probe
/probe - Run sustained-flow probe across transports (Entry only)
/switch [transport] - Failover or switch transport (tcp-mux, ws-mux, tcp-tls, wss) (Entry only)
/rotate - Rotate active Entry mux session pool (Entry only)
/token - Show hg1:// pairing token";
            send_telegram_message(token, chat_id, help, false).await;
        }
        "/status" => {
            let snap = metrics.snapshot().await;
            let active = match (snap.active_transport, snap.active_port) {
                (Some(t), Some(p)) => format!("{t}:{p}"),
                (Some(t), None) => t.to_string(),
                (None, _) => "none".to_string(),
            };
            let mut extra_lines = String::new();
            if snap.pool_size > 0 {
                extra_lines.push_str(&format!("\nPool: {}/{}", snap.pool_healthy, snap.pool_size));
            }
            if let Some(hop_port) = snap.port_hop_active {
                extra_lines.push_str(&format!("\nPort-Hop: :{hop_port}"));
            }
            let tx_mb = snap.bytes_tx as f64 / (1024.0 * 1024.0);
            let rx_mb = snap.bytes_rx as f64 / (1024.0 * 1024.0);
            let last_probe = match snap.last_probe {
                Some(p) => {
                    let state = if p.ok { "ok" } else { "fail" };
                    format!(
                        "{state} ({}:{}, p50={:.2}ms, p95={:.2}ms, score={})",
                        p.transport, p.port, p.p50_ms, p.p95_ms, p.score
                    )
                }
                None => "none".to_string(),
            };
            let uptime = format_uptime(snap.uptime_secs);
            let msg = format!(
                "HopGuard Status\n\
                 Role: {}\n\
                 Active: {}{}\n\
                 Uptime: {}\n\
                 Conns: {} active / {} total\n\
                 Traffic: TX {:.2} MB / RX {:.2} MB\n\
                 Failovers: {}\n\
                 Last probe: {}",
                snap.role,
                active,
                extra_lines,
                uptime,
                snap.active_conns,
                snap.total_conns,
                tx_mb,
                rx_mb,
                snap.failovers_total,
                last_probe
            );
            send_telegram_message(token, chat_id, &msg, false).await;
        }
        "/probe" => {
            let Some(tx) = control_tx else {
                send_telegram_message(
                    token,
                    chat_id,
                    "/probe is only available on the Entry node.",
                    false,
                )
                .await;
                return;
            };
            let (reply_tx, reply_rx) = oneshot::channel();
            match send_control_cmd(&tx, ControlCommand::ProbeNow(reply_tx), &mut shutdown).await {
                Ok(()) => {}
                Err(SendControlErr::Shutdown) => return,
                Err(SendControlErr::Timeout) => {
                    send_telegram_message(
                        token,
                        chat_id,
                        "Probe failed: control channel busy.",
                        false,
                    )
                    .await;
                    return;
                }
                Err(SendControlErr::Closed) => {
                    send_telegram_message(
                        token,
                        chat_id,
                        "Probe failed: control channel closed.",
                        false,
                    )
                    .await;
                    return;
                }
            }
            let wait_res = tokio::select! {
                _ = wait_shutdown(&mut shutdown) => return,
                res = tokio::time::timeout(Duration::from_secs(22), reply_rx) => res,
            };
            match wait_res {
                Ok(Ok(results)) => {
                    let table = probe::format_probe_table(&results);
                    let clipped_table: String =
                        table.chars().take(TELEGRAM_SAFE_CHARS - 20).collect();
                    let escaped = escape_html(&clipped_table);
                    let body = format!("<pre>{escaped}</pre>");
                    send_telegram_message(token, chat_id, &body, true).await;
                }
                Ok(Err(_)) => {
                    send_telegram_message(token, chat_id, "Probe failed: handler dropped.", false)
                        .await;
                }
                Err(_) => {
                    send_telegram_message(token, chat_id, "Probe timed out after 22s.", false)
                        .await;
                }
            }
        }
        "/switch" => {
            let Some(tx) = control_tx else {
                send_telegram_message(
                    token,
                    chat_id,
                    "/switch is only available on the Entry node.",
                    false,
                )
                .await;
                return;
            };
            let target = match arg {
                Some(s) => match TransportKind::from_str(s) {
                    Ok(k) => Some(k),
                    Err(_) => {
                        send_telegram_message(
                            token,
                            chat_id,
                            &format!(
                                "Unknown transport '{s}'. Valid: tcp-mux, ws-mux, tcp-tls, wss"
                            ),
                            false,
                        )
                        .await;
                        return;
                    }
                },
                None => None,
            };
            let (reply_tx, reply_rx) = oneshot::channel();
            match send_control_cmd(
                &tx,
                ControlCommand::SwitchTransport(target, reply_tx),
                &mut shutdown,
            )
            .await
            {
                Ok(()) => {}
                Err(SendControlErr::Shutdown) => return,
                Err(SendControlErr::Timeout) => {
                    send_telegram_message(
                        token,
                        chat_id,
                        "Switch failed: control channel busy.",
                        false,
                    )
                    .await;
                    return;
                }
                Err(SendControlErr::Closed) => {
                    send_telegram_message(
                        token,
                        chat_id,
                        "Switch failed: control channel closed.",
                        false,
                    )
                    .await;
                    return;
                }
            }
            let wait_res = tokio::select! {
                _ = wait_shutdown(&mut shutdown) => return,
                res = tokio::time::timeout(Duration::from_secs(22), reply_rx) => res,
            };
            match wait_res {
                Ok(Ok(Ok(msg))) => {
                    send_telegram_message(token, chat_id, &msg, false).await;
                }
                Ok(Ok(Err(err))) => {
                    send_telegram_message(token, chat_id, &format!("Switch failed: {err}"), false)
                        .await;
                }
                Ok(Err(_)) => {
                    send_telegram_message(token, chat_id, "Switch failed: handler dropped.", false)
                        .await;
                }
                Err(_) => {
                    send_telegram_message(token, chat_id, "Switch timed out after 22s.", false)
                        .await;
                }
            }
        }
        "/rotate" => {
            let Some(tx) = control_tx else {
                send_telegram_message(
                    token,
                    chat_id,
                    "/rotate is only available on the Entry node.",
                    false,
                )
                .await;
                return;
            };
            let (reply_tx, reply_rx) = oneshot::channel();
            match send_control_cmd(&tx, ControlCommand::RotatePool(reply_tx), &mut shutdown).await {
                Ok(()) => {}
                Err(SendControlErr::Shutdown) => return,
                Err(SendControlErr::Timeout) => {
                    send_telegram_message(
                        token,
                        chat_id,
                        "Rotate failed: control channel busy.",
                        false,
                    )
                    .await;
                    return;
                }
                Err(SendControlErr::Closed) => {
                    send_telegram_message(
                        token,
                        chat_id,
                        "Rotate failed: control channel closed.",
                        false,
                    )
                    .await;
                    return;
                }
            }
            let wait_res = tokio::select! {
                _ = wait_shutdown(&mut shutdown) => return,
                res = tokio::time::timeout(Duration::from_secs(22), reply_rx) => res,
            };
            match wait_res {
                Ok(Ok(Ok(msg))) => {
                    send_telegram_message(token, chat_id, &msg, false).await;
                }
                Ok(Ok(Err(err))) => {
                    send_telegram_message(token, chat_id, &format!("Rotate failed: {err}"), false)
                        .await;
                }
                Ok(Err(_)) => {
                    send_telegram_message(token, chat_id, "Rotate failed: handler dropped.", false)
                        .await;
                }
                Err(_) => {
                    send_telegram_message(token, chat_id, "Rotate timed out after 22s.", false)
                        .await;
                }
            }
        }
        "/token" => {
            let snap = metrics.snapshot().await;
            match snap.pairing_token {
                Some(tok) if !tok.trim().is_empty() => {
                    send_telegram_message(token, chat_id, &tok, false).await;
                }
                _ => {
                    send_telegram_message(
                        token,
                        chat_id,
                        "Pairing token is unavailable on this node.",
                        false,
                    )
                    .await;
                }
            }
        }
        _ => {}
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m {rem}s")
    } else if hours > 0 {
        format!("{hours}h {mins}m {rem}s")
    } else if mins > 0 {
        format!("{mins}m {rem}s")
    } else {
        format!("{rem}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_progression_is_exponential_and_bounded() {
        let mut b = INITIAL_BACKOFF_SECS;
        let mut seq = vec![b];
        for _ in 0..7 {
            b = next_backoff_secs(b);
            seq.push(b);
        }
        assert_eq!(seq, vec![5, 10, 20, 40, 80, 160, 300, 300]);
    }
}
