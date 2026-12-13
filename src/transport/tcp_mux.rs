use anyhow::{Context, Result};
use tokio::net::TcpStream;

pub async fn connect_tcp(host: &str, port: u16) -> Result<TcpStream> {
    let stream = TcpStream::connect((host, port))
        .await
        .with_context(|| format!("TCP connect to {host}:{port} failed"))?;
    super::configure_tcp_socket(&stream);
    Ok(stream)
}
