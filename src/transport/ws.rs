use crate::transport::BoxedStream;
use anyhow::{Context, Result};
use futures::{SinkExt, StreamExt};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, HOST, USER_AGENT};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_hdr_async_with_config, client_async_with_config, WebSocketStream};

const DUPLEX_BUF_SIZE: usize = 256 * 1024;
const READ_CHUNK_SIZE: usize = 32 * 1024;
const MAX_WS_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_WS_FRAME_BYTES: usize = 1024 * 1024;
const WS_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);

fn hardened_ws_config() -> WebSocketConfig {
    WebSocketConfig {
        max_message_size: Some(MAX_WS_MESSAGE_BYTES),
        max_frame_size: Some(MAX_WS_FRAME_BYTES),
        ..WebSocketConfig::default()
    }
}

struct WsDuplexStream {
    inner: DuplexStream,
    dropped: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
}

impl Drop for WsDuplexStream {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
    }
}

impl AsyncRead for WsDuplexStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for WsDuplexStream {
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

pub fn wrap_ws_stream<S>(ws: WebSocketStream<S>) -> BoxedStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (app_side, pump_side) = tokio::io::duplex(DUPLEX_BUF_SIZE);
    let (mut pump_read, mut pump_write) = tokio::io::split(pump_side);
    let (mut ws_sink, mut ws_stream) = ws.split();
    let flush_notify = Arc::new(Notify::new());
    let rx_flush_notify = Arc::clone(&flush_notify);
    let dropped = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());
    let task_dropped = Arc::clone(&dropped);
    let task_shutdown_notify = Arc::clone(&shutdown_notify);

    tokio::spawn(async move {
        let mut tx_task = tokio::spawn(async move {
            let mut buf = vec![0u8; READ_CHUNK_SIZE];
            loop {
                tokio::select! {
                    _ = flush_notify.notified() => {
                        if ws_sink.flush().await.is_err() {
                            break;
                        }
                    }
                    read_res = pump_read.read(&mut buf) => {
                        match read_res {
                            Ok(0) => {
                                let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, async {
                                    let _ = ws_sink.send(Message::Close(None)).await;
                                    let _ = ws_sink.flush().await;
                                })
                                .await;
                                break;
                            }
                            Ok(n) => {
                                if ws_sink.feed(Message::Binary(buf[..n].to_vec())).await.is_err() {
                                    break;
                                }
                                if ws_sink.flush().await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        let mut rx_task = tokio::spawn(async move {
            while let Some(msg) = ws_stream.next().await {
                match msg {
                    Ok(Message::Binary(data)) => {
                        if pump_write.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Ok(Message::Text(txt)) => {
                        if pump_write.write_all(txt.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    Ok(Message::Ping(_)) => {
                        // tungstenite queues a Pong internally; nudge tx_task to flush it.
                        rx_flush_notify.notify_one();
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => {}
                    Err(_) => break,
                }
            }
            let _ = pump_write.shutdown().await;
        });

        let wait_dropped = async {
            loop {
                let notified = task_shutdown_notify.notified();
                if task_dropped.load(Ordering::Acquire) {
                    break;
                }
                notified.await;
            }
        };

        tokio::select! {
            _ = wait_dropped => {
                // Allow brief grace for tx_task to flush a WS Close frame, then abort both unconditionally.
                let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, &mut tx_task).await;
                tx_task.abort();
                rx_task.abort();
            }
            _ = &mut tx_task => {
                // Allow brief grace for in-flight inbound frames after clean write close.
                let _ = tokio::time::timeout(Duration::from_millis(250), &mut rx_task).await;
                rx_task.abort();
            }
            _ = &mut rx_task => {
                tx_task.abort();
            }
        }
    });

    Box::new(WsDuplexStream {
        inner: app_side,
        dropped,
        shutdown_notify,
    })
}

pub async fn accept_ws_stream<S>(stream: S, expected_path: Option<&str>) -> Result<BoxedStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let expected = expected_path.map(|p| {
        if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        }
    });

    let ws = accept_hdr_async_with_config(
        stream,
        move |req: &Request, resp: Response| -> std::result::Result<Response, ErrorResponse> {
            if let Some(ref exp) = expected {
                if req.uri().path() != exp.as_str() {
                    let mut err = ErrorResponse::new(Some("Not Found".to_string()));
                    *err.status_mut() = StatusCode::NOT_FOUND;
                    return Err(err);
                }
            }
            Ok(resp)
        },
        Some(hardened_ws_config()),
    )
    .await
    .context("WebSocket server handshake failed")?;
    Ok(wrap_ws_stream(ws))
}

pub async fn connect_ws_stream<S>(
    stream: S,
    host: &str,
    port: u16,
    ws_path: &str,
    secure: bool,
    custom_host: Option<&str>,
) -> Result<BoxedStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let scheme = if secure { "wss" } else { "ws" };
    let path = if ws_path.starts_with('/') {
        ws_path.to_string()
    } else {
        format!("/{ws_path}")
    };
    let host_authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let uri = format!("{scheme}://{host_authority}:{port}{path}");
    let mut req = uri.into_client_request().context("invalid WebSocket URI")?;
    if let Some(ch) = custom_host.map(str::trim).filter(|s| !s.is_empty()) {
        let val = HeaderValue::from_str(ch).context("invalid custom ws_host header")?;
        req.headers_mut().insert(HOST, val);
    }
    req.headers_mut().insert(
        USER_AGENT,
        HeaderValue::from_static(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
        ),
    );
    let (ws, _) = client_async_with_config(req, stream, Some(hardened_ws_config()))
        .await
        .context("WebSocket client handshake failed")?;
    Ok(wrap_ws_stream(ws))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accept_ws_enforces_expected_path() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server =
            tokio::spawn(async move { accept_ws_stream(server_io, Some("/secret-ws")).await });
        let client = tokio::spawn(async move {
            connect_ws_stream(client_io, "127.0.0.1", 8080, "/wrong-path", false, None).await
        });
        assert!(server.await.unwrap().is_err());
        let client_err = client
            .await
            .unwrap()
            .err()
            .expect("client should fail with 404");
        assert!(
            format!("{client_err:#}").contains("404"),
            "expected HTTP 404 error, got: {client_err:#}"
        );

        let (client_io2, server_io2) = tokio::io::duplex(64 * 1024);
        let server2 =
            tokio::spawn(async move { accept_ws_stream(server_io2, Some("/secret-ws")).await });
        let client2 = tokio::spawn(async move {
            connect_ws_stream(client_io2, "127.0.0.1", 8080, "/secret-ws", false, None).await
        });
        assert!(server2.await.unwrap().is_ok());
        assert!(client2.await.unwrap().is_ok());
    }
}
