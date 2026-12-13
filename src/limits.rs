use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const BYTES_PER_GIB: u64 = 1024 * 1024 * 1024;
const SECS_PER_DAY: u64 = 86_400;

fn current_utc_day() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / SECS_PER_DAY)
        .unwrap_or(0)
}

/// Thread-safe per-IP active connection limiter and UTC daily bandwidth quota tracker.
#[derive(Debug)]
pub struct TrafficLimiter {
    max_conns_per_ip: usize,
    max_kbps_per_conn: u64,
    max_daily_bytes: u64,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    quota_day: AtomicU64,
    quota_bytes: AtomicU64,
}

/// RAII guard that releases a per-IP connection slot on drop.
pub struct IpConnGuard {
    limiter: Arc<TrafficLimiter>,
    ip: IpAddr,
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut map = self
            .limiter
            .per_ip
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(count) = map.get_mut(&self.ip) {
            if *count <= 1 {
                map.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitRejection {
    PerIpLimitExceeded { ip: IpAddr, max: usize },
    DailyQuotaExceeded { used_bytes: u64, limit_bytes: u64 },
}

impl std::fmt::Display for LimitRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LimitRejection::PerIpLimitExceeded { ip, max } => {
                write!(f, "per-IP connection limit exceeded for {ip} (max={max})")
            }
            LimitRejection::DailyQuotaExceeded {
                used_bytes,
                limit_bytes,
            } => write!(
                f,
                "daily bandwidth quota exceeded ({used_bytes} / {limit_bytes} bytes)"
            ),
        }
    }
}

impl TrafficLimiter {
    pub fn new(max_conns_per_ip: usize, max_kbps_per_conn: u64, max_daily_gb: u64) -> Arc<Self> {
        Arc::new(Self {
            max_conns_per_ip,
            max_kbps_per_conn,
            max_daily_bytes: max_daily_gb.saturating_mul(BYTES_PER_GIB),
            per_ip: Mutex::new(HashMap::new()),
            quota_day: AtomicU64::new(current_utc_day()),
            quota_bytes: AtomicU64::new(0),
        })
    }

    /// Test-friendly constructor taking an exact daily byte cap.
    pub fn with_daily_bytes(
        max_conns_per_ip: usize,
        max_kbps_per_conn: u64,
        max_daily_bytes: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_conns_per_ip,
            max_kbps_per_conn,
            max_daily_bytes,
            per_ip: Mutex::new(HashMap::new()),
            quota_day: AtomicU64::new(current_utc_day()),
            quota_bytes: AtomicU64::new(0),
        })
    }

    pub fn max_kbps_per_conn(&self) -> u64 {
        self.max_kbps_per_conn
    }

    pub fn max_conns_per_ip(&self) -> usize {
        self.max_conns_per_ip
    }

    pub fn max_daily_bytes(&self) -> u64 {
        self.max_daily_bytes
    }

    fn maybe_rollover_day(&self) {
        let today = current_utc_day();
        let stored = self.quota_day.load(Ordering::Relaxed);
        if today != stored
            && self
                .quota_day
                .compare_exchange(stored, today, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
        {
            self.quota_bytes.store(0, Ordering::Relaxed);
        }
    }

    pub fn record_bytes(&self, bytes: u64) {
        if self.max_daily_bytes == 0 || bytes == 0 {
            return;
        }
        self.maybe_rollover_day();
        self.quota_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn daily_bytes_used(&self) -> u64 {
        self.maybe_rollover_day();
        self.quota_bytes.load(Ordering::Relaxed)
    }

    pub fn check_daily_quota(&self) -> Result<(), LimitRejection> {
        if self.max_daily_bytes == 0 {
            return Ok(());
        }
        self.maybe_rollover_day();
        let used = self.quota_bytes.load(Ordering::Relaxed);
        if used >= self.max_daily_bytes {
            return Err(LimitRejection::DailyQuotaExceeded {
                used_bytes: used,
                limit_bytes: self.max_daily_bytes,
            });
        }
        Ok(())
    }

    /// Acquires a per-IP connection slot and checks daily bandwidth quota.
    /// Returns `Ok(None)` if `max_conns_per_ip == 0` (unlimited) and quota passes.
    pub fn try_acquire_conn(
        self: &Arc<Self>,
        ip: IpAddr,
    ) -> Result<Option<IpConnGuard>, LimitRejection> {
        self.check_daily_quota()?;
        if self.max_conns_per_ip == 0 {
            return Ok(None);
        }
        let mut map = self.per_ip.lock().unwrap_or_else(|p| p.into_inner());
        let entry = map.entry(ip).or_insert(0);
        if *entry >= self.max_conns_per_ip {
            return Err(LimitRejection::PerIpLimitExceeded {
                ip,
                max: self.max_conns_per_ip,
            });
        }
        *entry += 1;
        Ok(Some(IpConnGuard {
            limiter: Arc::clone(self),
            ip,
        }))
    }

    pub fn active_for_ip(&self, ip: IpAddr) -> usize {
        let map = self.per_ip.lock().unwrap_or_else(|p| p.into_inner());
        map.get(&ip).copied().unwrap_or(0)
    }
}

/// Lightweight per-connection token-bucket rate limiter & daily quota tracker.
/// Zero-overhead passthrough when `max_kbps == 0` and daily quota is disabled.
pub struct RateLimitedStream<S> {
    inner: S,
    limiter: Arc<TrafficLimiter>,
    bytes_per_sec: u64,
    read_tokens: f64,
    write_tokens: f64,
    last_read_refill: Instant,
    last_write_refill: Instant,
    read_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    write_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> RateLimitedStream<S> {
    pub fn new(inner: S, limiter: Arc<TrafficLimiter>) -> Self {
        let bytes_per_sec = limiter.max_kbps_per_conn().saturating_mul(1024);
        let initial_burst = (bytes_per_sec as f64).clamp(16.0 * 1024.0, 256.0 * 1024.0);
        let now = Instant::now();
        Self {
            inner,
            limiter,
            bytes_per_sec,
            read_tokens: initial_burst,
            write_tokens: initial_burst,
            last_read_refill: now,
            last_write_refill: now,
            read_sleep: None,
            write_sleep: None,
        }
    }

    fn refill(tokens: &mut f64, last: &mut Instant, bps: u64) {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(*last).as_secs_f64();
        *last = now;
        let max_burst = (bps as f64).clamp(16.0 * 1024.0, 256.0 * 1024.0);
        *tokens = (*tokens + elapsed * (bps as f64)).min(max_burst);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RateLimitedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.bytes_per_sec > 0 {
            if let Some(sleep) = me.read_sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => me.read_sleep = None,
                }
            }
            Self::refill(
                &mut me.read_tokens,
                &mut me.last_read_refill,
                me.bytes_per_sec,
            );
            if me.read_tokens < 1.0 {
                let deficit = 1.0 - me.read_tokens;
                let wait = Duration::from_secs_f64((deficit / me.bytes_per_sec as f64).max(0.005));
                let mut s = Box::pin(tokio::time::sleep(wait));
                let _ = s.as_mut().poll(cx);
                me.read_sleep = Some(s);
                return Poll::Pending;
            }
        }

        let before = buf.filled().len();
        let poll = Pin::new(&mut me.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                me.limiter.record_bytes(n as u64);
                if me.bytes_per_sec > 0 {
                    me.read_tokens -= n as f64;
                }
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RateLimitedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if me.bytes_per_sec > 0 {
            if let Some(sleep) = me.write_sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => me.write_sleep = None,
                }
            }
            Self::refill(
                &mut me.write_tokens,
                &mut me.last_write_refill,
                me.bytes_per_sec,
            );
            if me.write_tokens < 1.0 {
                let deficit = 1.0 - me.write_tokens;
                let wait = Duration::from_secs_f64((deficit / me.bytes_per_sec as f64).max(0.005));
                let mut s = Box::pin(tokio::time::sleep(wait));
                let _ = s.as_mut().poll(cx);
                me.write_sleep = Some(s);
                return Poll::Pending;
            }
        }

        let poll = Pin::new(&mut me.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                me.limiter.record_bytes(*n as u64);
                if me.bytes_per_sec > 0 {
                    me.write_tokens -= *n as f64;
                }
            }
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn per_ip_limit_enforces_and_releases_on_drop() {
        let limiter = TrafficLimiter::new(2, 0, 0);
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));

        let g1 = limiter.try_acquire_conn(ip1).unwrap().unwrap();
        let g2 = limiter.try_acquire_conn(ip1).unwrap().unwrap();
        assert_eq!(limiter.active_for_ip(ip1), 2);
        assert!(matches!(
            limiter.try_acquire_conn(ip1),
            Err(LimitRejection::PerIpLimitExceeded { max: 2, .. })
        ));

        // Distinct IP is unaffected
        let _g_other = limiter.try_acquire_conn(ip2).unwrap().unwrap();
        assert_eq!(limiter.active_for_ip(ip2), 1);

        drop(g1);
        assert_eq!(limiter.active_for_ip(ip1), 1);
        let _g3 = limiter.try_acquire_conn(ip1).unwrap().unwrap();
        drop(g2);
        drop(_g3);
        assert_eq!(limiter.active_for_ip(ip1), 0);
    }

    #[test]
    fn daily_quota_rejects_after_cap() {
        let limiter = TrafficLimiter::with_daily_bytes(0, 0, 1024);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(limiter.try_acquire_conn(ip).is_ok());
        limiter.record_bytes(1024);
        assert!(matches!(
            limiter.try_acquire_conn(ip),
            Err(LimitRejection::DailyQuotaExceeded {
                used_bytes: 1024,
                limit_bytes: 1024
            })
        ));
    }
}
