use crate::auth::{self, ReplayCache};
use crate::config::{TransportEndpoint, TransportKind};
use anyhow::{anyhow, Context, Result};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

pub mod tcp_mux;
pub mod tls;
pub mod ws;

const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;

/// Configures low-latency `TCP_NODELAY` and TCP keepalive (30s idle, 10s interval) on a transport socket.
pub fn configure_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = sock.set_tcp_keepalive(&keepalive);
}

#[derive(Clone)]
enum UpgraderInner {
    TcpMux,
    WsMux {
        ws_path: String,
    },
    TcpTls {
        acceptor: TlsAcceptor,
        cert_hash: [u8; 32],
    },
    Wss {
        acceptor: TlsAcceptor,
        cert_hash: [u8; 32],
        ws_path: String,
    },
}

/// Decoupled server-side transport upgrader & authenticator (independent of `TcpListener` lifetime).
#[derive(Clone)]
pub struct TransportUpgrader {
    inner: UpgraderInner,
}

impl TransportUpgrader {
    /// Completes transport framing (TLS / WebSocket) + mutual PSK authentication with replay protection
    /// and a strict pre-auth timeout.
    pub async fn upgrade_and_auth_with_replay(
        &self,
        tcp: TcpStream,
        psk: &[u8; 32],
        replay_cache: Option<&ReplayCache>,
    ) -> Result<BoxedStream> {
        configure_tcp_socket(&tcp);
        tokio::time::timeout(PRE_AUTH_TIMEOUT, async {
            let (mut stream, tls_binding): (BoxedStream, Option<[u8; 32]>) = match &self.inner {
                UpgraderInner::TcpMux => (Box::new(tcp), None),
                UpgraderInner::WsMux { ws_path } => (
                    ws::accept_ws_stream(tcp, Some(ws_path.as_str())).await?,
                    None,
                ),
                UpgraderInner::TcpTls {
                    acceptor,
                    cert_hash,
                } => {
                    let tls_stream = acceptor.accept(tcp).await.context("TLS accept failed")?;
                    (Box::new(tls_stream), Some(*cert_hash))
                }
                UpgraderInner::Wss {
                    acceptor,
                    cert_hash,
                    ws_path,
                } => {
                    let tls_stream = acceptor
                        .accept(tcp)
                        .await
                        .context("WSS TLS accept failed")?;
                    (
                        ws::accept_ws_stream(tls_stream, Some(ws_path.as_str())).await?,
                        Some(*cert_hash),
                    )
                }
            };

            auth::server_handshake_with_binding(
                &mut stream,
                psk,
                tls_binding.as_ref(),
                replay_cache,
            )
            .await?;
            Ok(stream)
        })
        .await
        .map_err(|_| anyhow!("pre-auth transport handshake timed out"))?
    }

    pub async fn upgrade_and_auth(&self, tcp: TcpStream, psk: &[u8; 32]) -> Result<BoxedStream> {
        self.upgrade_and_auth_with_replay(tcp, psk, None).await
    }
}

pub struct TransportAcceptor {
    listener: TcpListener,
    upgrader: TransportUpgrader,
}

impl TransportAcceptor {
    pub async fn bind(endpoint: &TransportEndpoint) -> Result<Self> {
        Self::bind_on(None, endpoint).await
    }

    pub async fn bind_on(bind_ip: Option<&str>, endpoint: &TransportEndpoint) -> Result<Self> {
        let host = bind_ip.unwrap_or("0.0.0.0").trim().trim_matches(['[', ']']);
        let ip: IpAddr = host
            .parse()
            .with_context(|| format!("invalid bind IP '{host}'"))?;
        let addr = SocketAddr::new(ip, endpoint.port);
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed binding {} on {addr}", endpoint.kind))?;

        let inner = match endpoint.kind {
            TransportKind::TcpMux => UpgraderInner::TcpMux,
            TransportKind::WsMux => UpgraderInner::WsMux {
                ws_path: endpoint.effective_ws_path().to_string(),
            },
            TransportKind::TcpTls => {
                let sni = endpoint.effective_sni().to_string();
                let (server_cfg, cert_hash) =
                    tokio::task::spawn_blocking(move || tls::build_server_tls_config(&sni))
                        .await
                        .context("TLS server config task failed")??;
                UpgraderInner::TcpTls {
                    acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
                    cert_hash,
                }
            }
            TransportKind::Wss => {
                let sni = endpoint.effective_sni().to_string();
                let (server_cfg, cert_hash) =
                    tokio::task::spawn_blocking(move || tls::build_server_tls_config(&sni))
                        .await
                        .context("WSS TLS server config task failed")??;
                UpgraderInner::Wss {
                    acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
                    cert_hash,
                    ws_path: endpoint.effective_ws_path().to_string(),
                }
            }
        };

        Ok(Self {
            listener,
            upgrader: TransportUpgrader { inner },
        })
    }

    pub fn into_parts(self) -> (TcpListener, TransportUpgrader) {
        (self.listener, self.upgrader)
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn accept_raw(&self) -> Result<(TcpStream, SocketAddr)> {
        let (stream, peer) = self.listener.accept().await?;
        configure_tcp_socket(&stream);
        Ok((stream, peer))
    }

    /// Completes transport framing (TLS / WebSocket) + mutual PSK authentication with replay protection
    /// and a strict pre-auth timeout.
    pub async fn upgrade_and_auth_with_replay(
        &self,
        tcp: TcpStream,
        psk: &[u8; 32],
        replay_cache: Option<&ReplayCache>,
    ) -> Result<BoxedStream> {
        self.upgrader
            .upgrade_and_auth_with_replay(tcp, psk, replay_cache)
            .await
    }

    pub async fn upgrade_and_auth(&self, tcp: TcpStream, psk: &[u8; 32]) -> Result<BoxedStream> {
        self.upgrader.upgrade_and_auth(tcp, psk).await
    }
}

/// Connects to an Exit endpoint using the specified transport and performs channel-bound mutual PSK authentication.
pub async fn connect_and_auth(
    host: &str,
    endpoint: &TransportEndpoint,
    psk: &[u8; 32],
) -> Result<BoxedStream> {
    let (mut stream, tls_binding): (BoxedStream, Option<[u8; 32]>) = match endpoint.kind {
        TransportKind::TcpMux => {
            let s = tcp_mux::connect_tcp(host, endpoint.port).await?;
            (Box::new(s), None)
        }
        TransportKind::WsMux => {
            let s = tcp_mux::connect_tcp(host, endpoint.port).await?;
            let ws = ws::connect_ws_stream(
                s,
                host,
                endpoint.port,
                endpoint.effective_ws_path(),
                false,
                endpoint.ws_host.as_deref(),
            )
            .await?;
            (ws, None)
        }
        TransportKind::TcpTls => {
            let s = tcp_mux::connect_tcp(host, endpoint.port).await?;
            let (tls_stream, cert_hash) = tls::connect_tls(s, endpoint.effective_sni()).await?;
            (Box::new(tls_stream), Some(cert_hash))
        }
        TransportKind::Wss => {
            let s = tcp_mux::connect_tcp(host, endpoint.port).await?;
            let (tls_stream, cert_hash) = tls::connect_tls(s, endpoint.effective_sni()).await?;
            let ws = ws::connect_ws_stream(
                tls_stream,
                endpoint.effective_sni(),
                endpoint.port,
                endpoint.effective_ws_path(),
                true,
                endpoint.ws_host.as_deref(),
            )
            .await?;
            (ws, Some(cert_hash))
        }
    };

    auth::client_handshake_with_binding(&mut stream, psk, tls_binding.as_ref()).await?;
    Ok(stream)
}
