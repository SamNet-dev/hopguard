use anyhow::{anyhow, Context, Result};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

type HmacSha256 = Hmac<Sha256>;

const MAGIC: [u8; 4] = *b"HG1\0";
const MAX_CLOCK_SKEW_SECS: u64 = 120;
const MAX_REPLAY_ENTRIES: usize = 65_536;
const REPLAY_PRUNE_INTERVAL: Duration = Duration::from_secs(10);
const MIN_PAD_LEN: usize = 8;
const MAX_PAD_LEN: usize = 71;
const DECOY_HTTP_404: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct ReplayCacheState {
    entries: HashMap<[u8; 16], u64>,
    last_prune: Instant,
}

/// Bounded in-memory replay cache preventing PSK handshake replays within the clock-skew window.
pub struct ReplayCache {
    state: Mutex<ReplayCacheState>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayCache {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(ReplayCacheState {
                entries: HashMap::new(),
                last_prune: Instant::now(),
            }),
        }
    }

    /// Returns `Ok(())` if `nonce` has not been seen inside the active replay window, or `Err` if replayed.
    pub fn check_and_insert(&self, nonce: [u8; 16], now: u64) -> Result<()> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let expiry_cutoff = now.saturating_sub(MAX_CLOCK_SKEW_SECS * 2 + 10);

        if let Some(prev_at) = guard.entries.get(&nonce) {
            if *prev_at >= expiry_cutoff {
                return Err(anyhow!("replayed client nonce"));
            }
        }

        let instant_now = Instant::now();
        let at_capacity = guard.entries.len() >= MAX_REPLAY_ENTRIES;
        if at_capacity
            || (!guard.entries.is_empty()
                && instant_now.duration_since(guard.last_prune) >= REPLAY_PRUNE_INTERVAL)
        {
            guard.entries.retain(|_, seen_at| *seen_at >= expiry_cutoff);
            guard.last_prune = instant_now;
        }

        if guard.entries.len() >= MAX_REPLAY_ENTRIES {
            return Err(anyhow!("replay cache full"));
        }

        guard.entries.insert(nonce, now);
        Ok(())
    }
}

fn update_binding(mac: &mut HmacSha256, tls_binding: Option<&[u8; 32]>) {
    match tls_binding {
        Some(hash) => {
            mac.update(&[0x01]);
            mac.update(hash);
        }
        None => {
            mac.update(&[0x00]);
        }
    }
}

fn compute_client_mac(
    psk: &[u8; 32],
    ts: u64,
    client_nonce: &[u8; 16],
    tls_binding: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(psk).expect("32-byte key");
    mac.update(&MAGIC);
    mac.update(&ts.to_be_bytes());
    mac.update(client_nonce);
    update_binding(&mut mac, tls_binding);
    mac.finalize().into_bytes().into()
}

fn compute_server_mac(
    psk: &[u8; 32],
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
    tls_binding: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(psk).expect("32-byte key");
    mac.update(client_nonce);
    mac.update(server_nonce);
    update_binding(&mut mac, tls_binding);
    mac.finalize().into_bytes().into()
}

/// Performs the mutual PSK challenge-response handshake on the client (Entry) side.
pub async fn client_handshake<S>(stream: &mut S, psk: &[u8; 32]) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    client_handshake_with_binding(stream, psk, None).await
}

/// Performs the mutual PSK challenge-response handshake bound to an optional TLS certificate SHA-256 hash.
pub async fn client_handshake_with_binding<S>(
    stream: &mut S,
    psk: &[u8; 32],
    tls_binding: Option<&[u8; 32]>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ts = now_unix_secs();
    let mut client_nonce = [0u8; 16];
    let mut pad_len_byte = [0u8; 1];
    rand::thread_rng().fill_bytes(&mut client_nonce);
    rand::thread_rng().fill_bytes(&mut pad_len_byte);
    let pad_len = (pad_len_byte[0] % 64) as usize + 8;

    let mut padding = vec![0u8; pad_len];
    rand::thread_rng().fill_bytes(&mut padding);

    let mac = compute_client_mac(psk, ts, &client_nonce, tls_binding);

    let mut msg = Vec::with_capacity(4 + 8 + 16 + 1 + pad_len + 32);
    msg.extend_from_slice(&MAGIC);
    msg.extend_from_slice(&ts.to_be_bytes());
    msg.extend_from_slice(&client_nonce);
    msg.push(pad_len as u8);
    msg.extend_from_slice(&padding);
    msg.extend_from_slice(&mac);

    stream
        .write_all(&msg)
        .await
        .context("failed sending auth hello")?;
    stream.flush().await.context("failed flushing auth hello")?;

    let mut resp = [0u8; 48];
    stream
        .read_exact(&mut resp)
        .await
        .context("failed reading server auth challenge")?;

    let mut server_nonce = [0u8; 16];
    server_nonce.copy_from_slice(&resp[..16]);
    let expected = compute_server_mac(psk, &client_nonce, &server_nonce, tls_binding);

    if expected.ct_eq(&resp[16..48]).unwrap_u8() != 1 {
        return Err(anyhow!("server PSK authentication failed"));
    }

    Ok(())
}

async fn send_decoy_and_fail<S>(stream: &mut S, reason: &str) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let _ = stream.write_all(DECOY_HTTP_404).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    Err(anyhow!("unauthorized probe rejected ({reason})"))
}

/// Performs the mutual PSK challenge-response handshake on the server (Exit) side.
pub async fn server_handshake<S>(stream: &mut S, psk: &[u8; 32]) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    server_handshake_with_binding(stream, psk, None, None).await
}

/// Performs the mutual PSK challenge-response handshake on the server (Exit) side
/// with optional TLS certificate channel binding and replay cache enforcement.
/// Unauthenticated or malformed probes receive a realistic HTTP 404 decoy response before closing.
pub async fn server_handshake_with_binding<S>(
    stream: &mut S,
    psk: &[u8; 32],
    tls_binding: Option<&[u8; 32]>,
    replay_cache: Option<&ReplayCache>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut magic = [0u8; 4];
    if stream.read_exact(&mut magic).await.is_err() {
        return send_decoy_and_fail(stream, "short magic").await;
    }

    if magic != MAGIC {
        return send_decoy_and_fail(stream, "invalid magic").await;
    }

    let mut header_rest = [0u8; 25];
    if stream.read_exact(&mut header_rest).await.is_err() {
        return send_decoy_and_fail(stream, "short header").await;
    }

    let ts = u64::from_be_bytes(header_rest[0..8].try_into().expect("8 bytes"));
    let now = now_unix_secs();
    if now.abs_diff(ts) > MAX_CLOCK_SKEW_SECS {
        return send_decoy_and_fail(stream, "timestamp skew").await;
    }

    let mut client_nonce = [0u8; 16];
    client_nonce.copy_from_slice(&header_rest[8..24]);
    let pad_len = header_rest[24] as usize;
    if !(MIN_PAD_LEN..=MAX_PAD_LEN).contains(&pad_len) {
        return send_decoy_and_fail(stream, "invalid pad length").await;
    }

    let mut rest = vec![0u8; pad_len + 32];
    if stream.read_exact(&mut rest).await.is_err() {
        return send_decoy_and_fail(stream, "short tail").await;
    }

    let expected = compute_client_mac(psk, ts, &client_nonce, tls_binding);
    if expected.ct_eq(&rest[pad_len..pad_len + 32]).unwrap_u8() != 1 {
        return send_decoy_and_fail(stream, "bad hmac").await;
    }

    if let Some(cache) = replay_cache {
        if cache.check_and_insert(client_nonce, now).is_err() {
            return send_decoy_and_fail(stream, "replayed handshake").await;
        }
    }

    let mut server_nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut server_nonce);
    let server_mac = compute_server_mac(psk, &client_nonce, &server_nonce, tls_binding);

    let mut resp = [0u8; 48];
    resp[..16].copy_from_slice(&server_nonce);
    resp[16..48].copy_from_slice(&server_mac);

    stream
        .write_all(&resp)
        .await
        .context("failed sending server auth ack")?;
    stream.flush().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn valid_handshake_succeeds() {
        let psk = [0x11u8; 32];
        let binding = [0xAAu8; 32];
        let cache = ReplayCache::new();
        let (mut client, mut server) = tokio::io::duplex(4096);
        let s = tokio::spawn(async move {
            server_handshake_with_binding(&mut server, &psk, Some(&binding), Some(&cache)).await
        });
        let c = tokio::spawn(async move {
            client_handshake_with_binding(&mut client, &psk, Some(&binding)).await
        });
        assert!(s.await.unwrap().is_ok());
        assert!(c.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn tls_binding_mismatch_fails_mitm_prevention() {
        let psk = [0x11u8; 32];
        let real_cert = [0xAAu8; 32];
        let mitm_cert = [0xBBu8; 32];
        let (mut client, mut server) = tokio::io::duplex(4096);
        let s = tokio::spawn(async move {
            server_handshake_with_binding(&mut server, &psk, Some(&real_cert), None).await
        });
        let c = tokio::spawn(async move {
            client_handshake_with_binding(&mut client, &psk, Some(&mitm_cert)).await
        });
        assert!(s.await.unwrap().is_err());
        assert!(c.await.unwrap().is_err());
    }

    #[test]
    fn replay_cache_rejects_duplicate_nonce() {
        let cache = ReplayCache::new();
        let nonce = [0x55u8; 16];
        let now = now_unix_secs();
        assert!(cache.check_and_insert(nonce, now).is_ok());
        assert!(cache.check_and_insert(nonce, now + 1).is_err());
    }

    #[tokio::test]
    async fn wrong_psk_sends_decoy_404() {
        let good = [0x11u8; 32];
        let bad = [0x22u8; 32];
        let (mut client, mut server) = tokio::io::duplex(4096);
        let s = tokio::spawn(async move { server_handshake(&mut server, &good).await });
        let c = tokio::spawn(async move { client_handshake(&mut client, &bad).await });
        assert!(s.await.unwrap().is_err());
        assert!(c.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn http_probe_receives_decoy_404() {
        let psk = [0x11u8; 32];
        let (mut client, mut server) = tokio::io::duplex(4096);
        let s = tokio::spawn(async move { server_handshake(&mut server, &psk).await });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert!(s.await.unwrap().is_err());
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 404 Not Found"));
    }

    #[tokio::test]
    async fn short_http_1_0_probe_gets_immediate_decoy_without_hanging() {
        let psk = [0x11u8; 32];
        let (mut client, mut server) = tokio::io::duplex(4096);
        let s = tokio::spawn(async move { server_handshake(&mut server, &psk).await });
        // 18-byte HTTP/1.0 probe without closing client write half
        client.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut buf))
            .await
            .expect("short HTTP probe must not hang waiting for 29 bytes")
            .unwrap();
        assert!(s.await.unwrap().is_err());
        assert_eq!(buf.as_slice(), DECOY_HTTP_404);
    }

    #[tokio::test]
    async fn invalid_pad_len_receives_decoy_404() {
        let psk = [0x11u8; 32];
        let (mut client, mut server) = tokio::io::duplex(4096);
        let s = tokio::spawn(async move { server_handshake(&mut server, &psk).await });
        let mut bad_hdr = Vec::with_capacity(29);
        bad_hdr.extend_from_slice(&MAGIC);
        bad_hdr.extend_from_slice(&now_unix_secs().to_be_bytes());
        bad_hdr.extend_from_slice(&[0x33u8; 16]);
        bad_hdr.push(200u8); // outside 8..=71
        client.write_all(&bad_hdr).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut buf))
            .await
            .expect("invalid pad_len should reject immediately")
            .unwrap();
        assert!(s.await.unwrap().is_err());
        assert_eq!(buf.as_slice(), DECOY_HTTP_404);
    }
}
