use crate::config::{ProbeConfig, TransportEndpoint, TransportKind};
use crate::mux::MuxClient;
use crate::transport;
use anyhow::{anyhow, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub transport: TransportKind,
    pub port: u16,
    pub ok: bool,
    pub frames_sent: usize,
    pub frames_acked: usize,
    pub cutoff_at: Option<usize>,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub throughput_mbps: f64,
    pub score: u8,
    pub error: Option<String>,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn compute_score(
    ok: bool,
    p95_ms: f64,
    throughput_mbps: f64,
    frames_acked: usize,
    frames: usize,
) -> u8 {
    if !ok {
        return ((frames_acked as f64 / frames.max(1) as f64) * 20.0) as u8;
    }
    let latency_penalty = (p95_ms / 15.0).min(45.0);
    let speed_bonus = (throughput_mbps.min(100.0) / 100.0) * 15.0;
    (85.0 - latency_penalty + speed_bonus).clamp(1.0, 100.0) as u8
}

/// Runs a non-ICMP sustained multi-frame flow probe over an established bidirectional stream.
/// Detects IRGFW-style packet-count graylist cutoffs (e.g., failing after 6-10 frames).
pub async fn run_sustained_probe<S>(
    stream: &mut S,
    transport: TransportKind,
    port: u16,
    frames: usize,
    frame_size: usize,
    timeout: Duration,
) -> ProbeResult
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let frame_size = frame_size.max(32);
    let frames = frames.max(1);
    let start_all = Instant::now();
    let mut rtts_ms = Vec::with_capacity(frames);
    let mut frames_acked = 0usize;
    let mut frame_buf = vec![0u8; 8 + frame_size];
    let mut echo_buf = vec![0u8; frame_size];
    let mut err_msg: Option<String> = None;

    let run = tokio::time::timeout(timeout, async {
        for seq in 0..frames {
            frame_buf[..4].copy_from_slice(&(seq as u32).to_be_bytes());
            frame_buf[4..8].copy_from_slice(&(frame_size as u32).to_be_bytes());
            rand::thread_rng().fill_bytes(&mut frame_buf[8..]);

            let t0 = Instant::now();
            if let Err(e) = stream.write_all(&frame_buf).await {
                err_msg = Some(format!("write frame failed at frame {seq}: {e}"));
                break;
            }
            if let Err(e) = stream.flush().await {
                err_msg = Some(format!("flush failed at frame {seq}: {e}"));
                break;
            }

            let mut resp_hdr = [0u8; 8];
            if let Err(e) = stream.read_exact(&mut resp_hdr).await {
                err_msg = Some(format!("read echo header failed at frame {seq}: {e}"));
                break;
            }
            let rseq = u32::from_be_bytes(resp_hdr[..4].try_into().unwrap()) as usize;
            let rlen = u32::from_be_bytes(resp_hdr[4..8].try_into().unwrap()) as usize;
            if rseq != seq || rlen != frame_size {
                err_msg = Some(format!(
                    "frame mismatch at {seq}: got seq={rseq}, len={rlen}"
                ));
                break;
            }
            if let Err(e) = stream.read_exact(&mut echo_buf).await {
                err_msg = Some(format!("read echo payload failed at frame {seq}: {e}"));
                break;
            }
            if echo_buf != frame_buf[8..] {
                err_msg = Some(format!("corrupted echo payload at frame {seq}"));
                break;
            }

            rtts_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            frames_acked += 1;
        }
    })
    .await;

    if run.is_err() && err_msg.is_none() {
        err_msg = Some(format!("probe timed out after {}ms", timeout.as_millis()));
    }

    let elapsed_secs = start_all.elapsed().as_secs_f64().max(0.000_001);
    let ok = frames_acked == frames && err_msg.is_none();
    let cutoff_at = if !ok && frames_acked > 0 && frames_acked < frames {
        Some(frames_acked)
    } else {
        None
    };

    rtts_ms.sort_by(|a, b| a.total_cmp(b));
    let p50_ms = percentile(&rtts_ms, 0.50);
    let p95_ms = percentile(&rtts_ms, 0.95);

    // Bidirectional bytes transferred (request + echo)
    let bytes_total = (frames_acked * (8 + frame_size) * 2) as f64;
    let throughput_mbps = (bytes_total * 8.0) / (elapsed_secs * 1_000_000.0);
    let score = compute_score(ok, p95_ms, throughput_mbps, frames_acked, frames);

    ProbeResult {
        transport,
        port,
        ok,
        frames_sent: (frames_acked + usize::from(!ok)).min(frames),
        frames_acked,
        cutoff_at,
        p50_ms,
        p95_ms,
        throughput_mbps,
        score,
        error: err_msg,
    }
}

const PROBE_FRAME_TIMEOUT: Duration = Duration::from_secs(15);

/// Server-side handler for `StreamHeader::Probe` streams: echoes every probe frame intact.
pub async fn handle_probe_stream<S>(mut stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut hdr = [0u8; 8];
    let mut frame_buf = Vec::new();

    loop {
        match tokio::time::timeout(PROBE_FRAME_TIMEOUT, stream.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let len = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
        if len > 256 * 1024 {
            break;
        }
        frame_buf.resize(8 + len, 0);
        frame_buf[..8].copy_from_slice(&hdr);
        match tokio::time::timeout(PROBE_FRAME_TIMEOUT, stream.read_exact(&mut frame_buf[8..]))
            .await
        {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let write_res = tokio::time::timeout(PROBE_FRAME_TIMEOUT, async {
            stream.write_all(&frame_buf).await?;
            stream.flush().await
        })
        .await;
        if !matches!(write_res, Ok(Ok(()))) {
            break;
        }
    }
}

/// Opens a fresh connection to `endpoint`, authenticates, opens a mux probe stream,
/// and runs the sustained-flow probe. Returns the ProbeResult (and keeps the MuxClient if ok).
pub async fn probe_endpoint(
    host: &str,
    endpoint: &TransportEndpoint,
    psk: &[u8; 32],
    cfg: &ProbeConfig,
) -> (ProbeResult, Option<MuxClient>) {
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    let connect_res =
        tokio::time::timeout(timeout, transport::connect_and_auth(host, endpoint, psk)).await;

    let stream = match connect_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return (
                ProbeResult {
                    transport: endpoint.kind,
                    port: endpoint.port,
                    ok: false,
                    frames_sent: 0,
                    frames_acked: 0,
                    cutoff_at: None,
                    p50_ms: 0.0,
                    p95_ms: 0.0,
                    throughput_mbps: 0.0,
                    score: 0,
                    error: Some(e.to_string()),
                },
                None,
            );
        }
        Err(_) => {
            return (
                ProbeResult {
                    transport: endpoint.kind,
                    port: endpoint.port,
                    ok: false,
                    frames_sent: 0,
                    frames_acked: 0,
                    cutoff_at: None,
                    p50_ms: 0.0,
                    p95_ms: 0.0,
                    throughput_mbps: 0.0,
                    score: 0,
                    error: Some("connect/auth timed out".to_string()),
                },
                None,
            );
        }
    };

    let mux = MuxClient::spawn(stream);
    let mut probe_stream = match tokio::time::timeout(timeout, mux.open_probe_stream()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return (
                ProbeResult {
                    transport: endpoint.kind,
                    port: endpoint.port,
                    ok: false,
                    frames_sent: 0,
                    frames_acked: 0,
                    cutoff_at: None,
                    p50_ms: 0.0,
                    p95_ms: 0.0,
                    throughput_mbps: 0.0,
                    score: 0,
                    error: Some(e.to_string()),
                },
                None,
            );
        }
        Err(_) => {
            return (
                ProbeResult {
                    transport: endpoint.kind,
                    port: endpoint.port,
                    ok: false,
                    frames_sent: 0,
                    frames_acked: 0,
                    cutoff_at: None,
                    p50_ms: 0.0,
                    p95_ms: 0.0,
                    throughput_mbps: 0.0,
                    score: 0,
                    error: Some("open probe stream timed out".to_string()),
                },
                None,
            );
        }
    };

    let result = run_sustained_probe(
        &mut probe_stream,
        endpoint.kind,
        endpoint.port,
        cfg.frames,
        cfg.frame_size,
        timeout,
    )
    .await;

    if result.ok {
        (result, Some(mux))
    } else {
        (result, None)
    }
}

/// Probes all configured transports concurrently and returns results sorted by score descending.
pub async fn probe_all_transports(
    host: &str,
    transports: &[TransportEndpoint],
    psk: &[u8; 32],
    cfg: &ProbeConfig,
) -> Vec<ProbeResult> {
    let futs = transports
        .iter()
        .map(|ep| probe_endpoint(host, ep, psk, cfg));
    let mut results: Vec<ProbeResult> = futures::future::join_all(futs)
        .await
        .into_iter()
        .map(|(r, _mux)| r)
        .collect();
    results.sort_by_key(|a| std::cmp::Reverse(a.score));
    results
}

/// Runs a single sustained probe on an already-connected `MuxClient`.
pub async fn probe_existing_mux(
    mux: &MuxClient,
    transport: TransportKind,
    port: u16,
    cfg: &ProbeConfig,
) -> Result<ProbeResult> {
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    let mut stream = tokio::time::timeout(timeout, mux.open_probe_stream())
        .await
        .map_err(|_| anyhow!("open_probe_stream timed out"))??;
    Ok(run_sustained_probe(
        &mut stream,
        transport,
        port,
        cfg.frames,
        cfg.frame_size,
        timeout,
    )
    .await)
}

pub fn format_probe_table(results: &[ProbeResult]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:<10} {:<6} {:<6} {:<10} {:<10} {:<8} {:<10} {:<6} {}\n",
        "TRANSPORT", "PORT", "OK", "ACKED", "CUTOFF", "P50(ms)", "P95(ms)", "SCORE", "DETAIL"
    ));
    out.push_str(&"-".repeat(86));
    out.push('\n');
    for r in results {
        let cutoff = r
            .cutoff_at
            .map(|c| format!("@{c}"))
            .unwrap_or_else(|| "-".to_string());
        let detail = r.error.as_deref().unwrap_or("healthy");
        out.push_str(&format!(
            "{:<10} {:<6} {:<6} {:<10} {:<10} {:<8.2} {:<10.2} {:<6} {}\n",
            r.transport.to_string(),
            r.port,
            if r.ok { "yes" } else { "NO" },
            format!("{}/{}", r.frames_acked, r.frames_sent),
            cutoff,
            r.p50_ms,
            r.p95_ms,
            r.score,
            detail
        ));
    }
    out
}
