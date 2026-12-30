use crate::transport::BoxedStream;
use anyhow::{anyhow, Context, Result};
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

/// The session is healthy but has no free stream; use another session or add one.
#[derive(Debug, thiserror::Error)]
#[error("mux session at stream capacity")]
pub struct SessionFull;

/// One place in a session's stream count, taken before the stream is opened so that a burst of
/// opens cannot pass the limit together.
struct StreamSlot(Arc<AtomicUsize>);

impl StreamSlot {
    fn reserve(count: &Arc<AtomicUsize>, limit: usize) -> std::result::Result<Self, SessionFull> {
        let mut taken = count.load(Ordering::Relaxed);
        while taken < limit {
            match count.compare_exchange_weak(
                taken,
                taken + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(Self(Arc::clone(count))),
                Err(now) => taken = now,
            }
        }
        Err(SessionFull)
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Multiplexed stream wrapper that holds its place in the stream count of its `MuxClient`.
pub struct MuxStream {
    inner: Compat<yamux::Stream>,
    _slot: Option<StreamSlot>,
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const STREAM_TYPE_PROBE: u8 = 0x01;
const STREAM_TYPE_FORWARD: u8 = 0x02;
const STREAM_TYPE_UDP_FORWARD: u8 = 0x03;
const STREAM_TYPE_SOCKS5: u8 = 0x04;
pub const MAX_UDP_PAYLOAD: usize = 65507;
/// Streams per session for user traffic. The rest, up to `PROBE_MAX_STREAMS`, is for probes.
pub const SOFT_MAX_STREAMS: usize = 960;
const PROBE_MAX_STREAMS: usize = SOFT_MAX_STREAMS + 16;
/// Going over this closes the whole session. yamux counts a dropped stream until it has told the
/// peer, and Exit holds one until its connect attempt ends, so this is far above the limits here.
const YAMUX_MAX_NUM_STREAMS: usize = 4096;
/// yamux sets aside 256 KiB for each allowed stream; the rest lets busy streams grow their window.
const YAMUX_MAX_CONN_RECV_WINDOW: usize = YAMUX_MAX_NUM_STREAMS * 256 * 1024 + 256 * 1024 * 1024;
const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(4);
const CLOSE_CONN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamHeader {
    Probe,
    Forward {
        target_host: String,
        target_port: u16,
    },
    UdpForward {
        target_host: String,
        target_port: u16,
    },
    Socks5Connect {
        target_host: String,
        target_port: u16,
    },
}

impl StreamHeader {
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> Result<()> {
        match self {
            StreamHeader::Probe => {
                w.write_all(&[STREAM_TYPE_PROBE]).await?;
            }
            StreamHeader::Forward {
                target_host,
                target_port,
            } => {
                write_target_header(w, STREAM_TYPE_FORWARD, target_host, *target_port).await?;
            }
            StreamHeader::UdpForward {
                target_host,
                target_port,
            } => {
                write_target_header(w, STREAM_TYPE_UDP_FORWARD, target_host, *target_port).await?;
            }
            StreamHeader::Socks5Connect {
                target_host,
                target_port,
            } => {
                write_target_header(w, STREAM_TYPE_SOCKS5, target_host, *target_port).await?;
            }
        }
        w.flush().await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let mut kind = [0u8; 1];
        r.read_exact(&mut kind)
            .await
            .context("failed reading mux stream type")?;
        match kind[0] {
            STREAM_TYPE_PROBE => Ok(StreamHeader::Probe),
            STREAM_TYPE_FORWARD => {
                let (target_host, target_port) = read_target_header(r).await?;
                Ok(StreamHeader::Forward {
                    target_host,
                    target_port,
                })
            }
            STREAM_TYPE_UDP_FORWARD => {
                let (target_host, target_port) = read_target_header(r).await?;
                Ok(StreamHeader::UdpForward {
                    target_host,
                    target_port,
                })
            }
            STREAM_TYPE_SOCKS5 => {
                let (target_host, target_port) = read_target_header(r).await?;
                Ok(StreamHeader::Socks5Connect {
                    target_host,
                    target_port,
                })
            }
            other => Err(anyhow!("unknown mux stream type: 0x{other:02x}")),
        }
    }
}

async fn write_target_header<W: AsyncWrite + Unpin>(
    w: &mut W,
    tag: u8,
    target_host: &str,
    target_port: u16,
) -> Result<()> {
    let host_bytes = target_host.as_bytes();
    if host_bytes.len() > u8::MAX as usize {
        return Err(anyhow!("target_host too long"));
    }
    let mut buf = Vec::with_capacity(4 + host_bytes.len());
    buf.push(tag);
    buf.extend_from_slice(&target_port.to_be_bytes());
    buf.push(host_bytes.len() as u8);
    buf.extend_from_slice(host_bytes);
    w.write_all(&buf).await?;
    Ok(())
}

async fn read_target_header<R: AsyncRead + Unpin>(r: &mut R) -> Result<(String, u16)> {
    let mut meta = [0u8; 3];
    r.read_exact(&mut meta)
        .await
        .context("failed reading forward header")?;
    let target_port = u16::from_be_bytes([meta[0], meta[1]]);
    let host_len = meta[2] as usize;
    let mut host_bytes = vec![0u8; host_len];
    r.read_exact(&mut host_bytes)
        .await
        .context("failed reading forward host")?;
    let target_host = String::from_utf8(host_bytes).context("invalid UTF-8 target_host")?;
    Ok((target_host, target_port))
}

/// Writes a length-prefixed UDP datagram `[len: u16 BE | payload]` onto a multiplexed stream.
pub async fn write_udp_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(anyhow!("UDP payload exceeds max size ({})", payload.len()));
    }
    let mut frame = Vec::with_capacity(2 + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

/// Reads a length-prefixed UDP datagram `[len: u16 BE | payload]` from a multiplexed stream.
pub async fn read_udp_frame<R: AsyncRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> Result<usize> {
    let mut len_bytes = [0u8; 2];
    r.read_exact(&mut len_bytes)
        .await
        .context("failed reading UDP frame length")?;
    let len = u16::from_be_bytes(len_bytes) as usize;
    if len > MAX_UDP_PAYLOAD {
        return Err(anyhow!("invalid UDP frame length: {len}"));
    }
    buf.resize(len, 0);
    r.read_exact(buf)
        .await
        .context("failed reading UDP frame payload")?;
    Ok(len)
}

#[derive(Clone)]
pub struct MuxClient {
    open_tx:
        mpsc::Sender<oneshot::Sender<std::result::Result<yamux::Stream, yamux::ConnectionError>>>,
    closed: Arc<AtomicBool>,
    active_streams: Arc<AtomicUsize>,
}

/// Live-reloadable yamux split send size owned by one engine and read by each new mux session.
/// Kept per engine so an Entry and an Exit in the same process never overwrite each other.
#[derive(Clone, Debug, Default)]
pub struct SplitSendSize(Arc<AtomicUsize>);

impl SplitSendSize {
    pub fn new(bytes: Option<usize>) -> Self {
        Self(Arc::new(AtomicUsize::new(bytes.unwrap_or(0))))
    }

    pub fn set(&self, bytes: Option<usize>) {
        self.0.store(bytes.unwrap_or(0), Ordering::Relaxed);
    }

    pub fn get(&self) -> Option<usize> {
        Some(self.0.load(Ordering::Relaxed)).filter(|&b| b != 0)
    }
}

fn build_yamux_config(split_send_size: Option<usize>) -> yamux::Config {
    let mut cfg = yamux::Config::default();
    cfg.set_max_connection_receive_window(Some(YAMUX_MAX_CONN_RECV_WINDOW));
    cfg.set_max_num_streams(YAMUX_MAX_NUM_STREAMS);
    if let Some(split) = split_send_size {
        cfg.set_split_send_size(split);
    }
    cfg
}

impl MuxClient {
    /// Starts a client mux session. `split_send_size` caps the DATA frames it sends, in bytes
    /// (`None` = yamux default).
    pub fn spawn(stream: BoxedStream, split_send_size: Option<usize>) -> Self {
        let cfg = build_yamux_config(split_send_size);
        let mut conn = yamux::Connection::new(stream.compat(), cfg, yamux::Mode::Client);
        let (open_tx, mut open_rx) = mpsc::channel::<
            oneshot::Sender<std::result::Result<yamux::Stream, yamux::ConnectionError>>,
        >(128);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_flag = Arc::clone(&closed);
        let active_streams = Arc::new(AtomicUsize::new(0));

        tokio::spawn(async move {
            let mut pending_opens: VecDeque<
                oneshot::Sender<std::result::Result<yamux::Stream, yamux::ConnectionError>>,
            > = VecDeque::new();
            let mut open_closed = false;

            let should_close = futures::future::poll_fn(|cx| loop {
                while !open_closed {
                    match open_rx.poll_recv(cx) {
                        Poll::Ready(Some(reply_tx)) => pending_opens.push_back(reply_tx),
                        Poll::Ready(None) => open_closed = true,
                        Poll::Pending => break,
                    }
                }

                // Runs before new streams are opened: this is where yamux forgets dropped streams,
                // and an older Exit closes the session at 1024.
                loop {
                    match conn.poll_next_inbound(cx) {
                        Poll::Ready(Some(Ok(unexpected))) => drop(unexpected),
                        Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                            return Poll::Ready(false);
                        }
                        Poll::Pending => break,
                    }
                }

                let mut opened = false;
                while let Some(reply_tx) = pending_opens.pop_front() {
                    if reply_tx.is_closed() {
                        continue;
                    }
                    match conn.poll_new_outbound(cx) {
                        Poll::Ready(res) => {
                            let is_err = res.is_err();
                            let _ = reply_tx.send(res);
                            if is_err {
                                return Poll::Ready(false);
                            }
                            opened = true;
                        }
                        Poll::Pending => {
                            pending_opens.push_front(reply_tx);
                            break;
                        }
                    }
                }

                if open_closed && pending_opens.is_empty() {
                    return Poll::Ready(true);
                }
                // yamux must be polled again to listen to the streams just opened.
                if !opened {
                    return Poll::Pending;
                }
            })
            .await;

            if should_close {
                let _ = tokio::time::timeout(
                    CLOSE_CONN_TIMEOUT,
                    futures::future::poll_fn(|cx| conn.poll_close(cx)),
                )
                .await;
            }

            closed_flag.store(true, Ordering::SeqCst);
            for tx in pending_opens {
                let _ = tx.send(Err(yamux::ConnectionError::Closed));
            }
        });

        Self {
            open_tx,
            closed,
            active_streams,
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || self.open_tx.is_closed()
    }

    pub fn active_streams(&self) -> usize {
        self.active_streams.load(Ordering::Relaxed)
    }

    /// True when the session is healthy but cannot take another user stream.
    pub fn is_full(&self) -> bool {
        !self.is_closed() && self.active_streams() >= SOFT_MAX_STREAMS
    }

    /// True when this is the last handle to the session and no stream is open, so nobody can still
    /// open one. The driver task holds the other reference.
    pub fn is_unused(&self) -> bool {
        Arc::strong_count(&self.closed) <= 2 && self.active_streams() == 0
    }

    async fn open_raw_stream(&self, limit: usize) -> Result<MuxStream> {
        if self.is_closed() {
            return Err(anyhow!("mux session is closed"));
        }
        let slot = StreamSlot::reserve(&self.active_streams, limit)?;
        let (tx, rx) = oneshot::channel();
        self.open_tx
            .send(tx)
            .await
            .map_err(|_| anyhow!("mux driver closed"))?;
        let stream = rx
            .await
            .map_err(|_| anyhow!("mux driver dropped stream request"))?
            .map_err(|e| anyhow!("failed opening yamux outbound stream: {e}"))?;
        Ok(MuxStream {
            inner: stream.compat(),
            _slot: Some(slot),
        })
    }

    async fn open_stream_with_header(&self, header: StreamHeader) -> Result<MuxStream> {
        tokio::time::timeout(OPEN_STREAM_TIMEOUT, async {
            let limit = match header {
                StreamHeader::Probe => PROBE_MAX_STREAMS,
                _ => SOFT_MAX_STREAMS,
            };
            let mut s = self.open_raw_stream(limit).await?;
            header.write_to(&mut s).await?;
            Ok(s)
        })
        .await
        .map_err(|_| anyhow!("timed out opening mux stream"))?
    }

    pub async fn open_probe_stream(&self) -> Result<MuxStream> {
        self.open_stream_with_header(StreamHeader::Probe).await
    }

    pub async fn open_forward_stream(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<MuxStream> {
        self.open_stream_with_header(StreamHeader::Forward {
            target_host: target_host.to_string(),
            target_port,
        })
        .await
    }

    pub async fn open_udp_forward_stream(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<MuxStream> {
        self.open_stream_with_header(StreamHeader::UdpForward {
            target_host: target_host.to_string(),
            target_port,
        })
        .await
    }

    pub async fn open_socks5_stream(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<MuxStream> {
        self.open_stream_with_header(StreamHeader::Socks5Connect {
            target_host: target_host.to_string(),
            target_port,
        })
        .await
    }
}

/// Runs a server-side `yamux::Connection` loop, spawning `handler` for each incoming stream.
pub async fn run_mux_server<F, Fut>(
    stream: BoxedStream,
    split_send_size: Option<usize>,
    handler: F,
) -> Result<()>
where
    F: Fn(StreamHeader, MuxStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let cfg = build_yamux_config(split_send_size);
    let mut conn = yamux::Connection::new(stream.compat(), cfg, yamux::Mode::Server);
    let handler = Arc::new(handler);

    while let Some(res) = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {
        match res {
            Ok(inbound) => {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut stream = MuxStream {
                        inner: inbound.compat(),
                        _slot: None,
                    };
                    match tokio::time::timeout(
                        Duration::from_secs(5),
                        StreamHeader::read_from(&mut stream),
                    )
                    .await
                    {
                        Ok(Ok(hdr)) => {
                            // yamux acknowledges a stream with its first reply and allows only
                            // 256 unacknowledged ones. An empty write acknowledges it now, so
                            // slow or silent targets cannot block the session.
                            if stream.write(&[]).await.is_ok() {
                                handler(hdr, stream).await;
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(error = %e, "failed reading mux stream header");
                        }
                        Err(_) => {
                            tracing::debug!("timed out reading mux stream header");
                        }
                    }
                });
            }
            Err(e) => {
                return Err(anyhow!("yamux server connection error: {e}"));
            }
        }
    }

    Ok(())
}

#[allow(dead_code)]
pub async fn close_mux_connection<T: futures::io::AsyncRead + futures::io::AsyncWrite + Unpin>(
    mut conn: yamux::Connection<T>,
) {
    let _ = futures::future::poll_fn(|cx| conn.poll_close(cx)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> MuxClient {
        let (client, server) = tokio::io::duplex(1 << 20);
        tokio::spawn(run_mux_server(
            Box::new(server),
            None,
            |_, mut stream| async move {
                let _ = stream.read_to_end(&mut Vec::new()).await;
            },
        ));
        MuxClient::spawn(Box::new(client), None)
    }

    /// Going over the yamux stream limit closes the whole session and every stream on it.
    #[tokio::test]
    async fn a_burst_of_opens_never_closes_the_session() {
        let mux = session();
        let opens = (0..1500).map(|_| mux.open_forward_stream("127.0.0.1", 80));
        let results = futures::future::join_all(opens).await;

        let opened = results.iter().filter(|r| r.is_ok()).count();
        assert!(!mux.is_closed(), "the burst closed a session in use");
        assert_eq!(opened, SOFT_MAX_STREAMS);
        assert!(mux.is_full());
        assert!(results
            .iter()
            .filter_map(|r| r.as_ref().err())
            .all(|e| e.is::<SessionFull>()));

        // A full session is healthy, so probes must still get through.
        drop(
            mux.open_probe_stream()
                .await
                .expect("probe on a full session"),
        );

        // Replacing many streams at once must not count the dropped ones against the limit.
        let mut held = results;
        for _ in 0..5 {
            drop(held);
            assert_eq!(mux.active_streams(), 0);
            let opens = (0..900).map(|_| mux.open_forward_stream("127.0.0.1", 80));
            held = futures::future::join_all(opens).await;
            let error = held.iter().find_map(|r| r.as_ref().err());
            assert!(error.is_none(), "{error:?}");
        }
    }
}
