use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const HTTP_PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpProxyRequest {
    /// HTTPS / arbitrary TCP tunnel (`CONNECT host:port HTTP/1.1`).
    Connect {
        target_host: String,
        target_port: u16,
    },
    /// Plain HTTP proxy request (`GET http://host[:port]/path HTTP/1.1`), carrying
    /// the rewritten origin-form HTTP request bytes ready to forward upstream.
    PlainHttp {
        target_host: String,
        target_port: u16,
        rewritten_head: Vec<u8>,
        trailing_bytes: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpProxyOutcome {
    Authorized(HttpProxyRequest),
    AuthRequired,
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

fn verify_basic_proxy_auth(headers: &str, expected_user: &str, expected_pass: &str) -> bool {
    for line in headers.split("\r\n").skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("proxy-authorization") {
                let v = val.trim();
                let mut parts = v.splitn(2, char::is_whitespace);
                let scheme = parts.next().unwrap_or("");
                let token = parts.next().unwrap_or("").trim();
                if !scheme.eq_ignore_ascii_case("basic") {
                    continue;
                }
                if let Ok(decoded) = BASE64_STD.decode(token) {
                    if let Ok(cred) = std::str::from_utf8(&decoded) {
                        if let Some((u, p)) = cred.split_once(':') {
                            if ct_eq_str(u, expected_user) && ct_eq_str(p, expected_pass) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> Result<(String, u16)> {
    let auth = authority.trim();
    if auth.is_empty() {
        return Err(anyhow!("empty HTTP proxy target authority"));
    }
    // Strip optional userinfo@
    let hostport = auth.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(auth);
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("unclosed IPv6 bracket in target"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().context("invalid IPv6 target port")?
        } else if tail.is_empty() {
            default_port.ok_or_else(|| anyhow!("missing port in CONNECT authority"))?
        } else {
            return Err(anyhow!("invalid IPv6 target authority"));
        };
        if host.is_empty() || port == 0 {
            return Err(anyhow!("invalid IPv6 target host or port"));
        }
        return Ok((host.to_string(), port));
    }

    if let Some((host, port_str)) = hostport.rsplit_once(':') {
        let port = port_str.parse::<u16>().context("invalid target port")?;
        if host.is_empty() || port == 0 || host.contains(char::is_whitespace) {
            return Err(anyhow!("invalid target host or port"));
        }
        return Ok((host.to_string(), port));
    }

    let port = default_port.ok_or_else(|| anyhow!("missing port in CONNECT authority"))?;
    if hostport.contains(char::is_whitespace) {
        return Err(anyhow!("invalid target host"));
    }
    Ok((hostport.to_string(), port))
}

/// Parses an HTTP proxy header block and enforces optional Basic Proxy-Authorization.
pub fn parse_http_proxy_head(
    head_str: &str,
    trailing: Vec<u8>,
    auth: Option<(&str, &str)>,
) -> Result<HttpProxyOutcome> {
    if let Some((u, p)) = auth {
        if !verify_basic_proxy_auth(head_str, u, p) {
            return Ok(HttpProxyOutcome::AuthRequired);
        }
    }

    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP proxy request"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or_else(|| anyhow!("missing HTTP method"))?;
    let uri = parts.next().ok_or_else(|| anyhow!("missing HTTP URI"))?;
    let version = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(anyhow!("unsupported HTTP version: {version}"));
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (target_host, target_port) = parse_authority(uri, None)?;
        return Ok(HttpProxyOutcome::Authorized(HttpProxyRequest::Connect {
            target_host,
            target_port,
        }));
    }

    // Plain HTTP absolute-URI proxy request: e.g. GET http://example.com:8080/path?q=1 HTTP/1.1
    let without_scheme = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("HTTP://"))
        .ok_or_else(|| anyhow!("plain HTTP proxy requires absolute http:// URI or CONNECT"))?;
    let (authority, path_part) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, "/"),
    };
    let (target_host, target_port) = parse_authority(authority, Some(80))?;

    // Rewrite request into standard origin-form, stripping hop-by-hop Proxy-* headers.
    let mut rewritten = String::with_capacity(head_str.len() + 32);
    rewritten.push_str(method);
    rewritten.push(' ');
    rewritten.push_str(path_part);
    rewritten.push(' ');
    rewritten.push_str(version);
    rewritten.push_str("\r\n");

    let mut has_host = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            let n = name.trim();
            if n.eq_ignore_ascii_case("proxy-authorization") {
                continue;
            }
            if n.eq_ignore_ascii_case("proxy-connection") {
                rewritten.push_str("Connection:");
                rewritten.push_str(val);
                rewritten.push_str("\r\n");
                continue;
            }
            if n.eq_ignore_ascii_case("host") {
                has_host = true;
            }
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    if !has_host {
        if target_port == 80 {
            rewritten.push_str(&format!("Host: {target_host}\r\n"));
        } else {
            rewritten.push_str(&format!("Host: {target_host}:{target_port}\r\n"));
        }
    }
    rewritten.push_str("\r\n");

    Ok(HttpProxyOutcome::Authorized(HttpProxyRequest::PlainHttp {
        target_host,
        target_port,
        rewritten_head: rewritten.into_bytes(),
        trailing_bytes: trailing,
    }))
}

/// Reads and negotiates an HTTP/HTTPS CONNECT proxy request from a client TCP stream.
pub async fn negotiate_http_proxy(
    stream: &mut TcpStream,
    auth: Option<(&str, &str)>,
) -> Result<HttpProxyRequest> {
    tokio::time::timeout(HTTP_PROXY_HANDSHAKE_TIMEOUT, async {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 2048];
        let mut scan_from = 0usize;
        let header_end = loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(anyhow!("HTTP proxy client closed before request headers"));
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > MAX_HTTP_HEADER_BYTES {
                let _ = send_http_proxy_error(stream, 431, "Request Header Fields Too Large").await;
                let mut drain = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_millis(50), async {
                    for _ in 0..16 {
                        match stream.read(&mut drain).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                })
                .await;
                return Err(anyhow!("HTTP proxy request headers too large"));
            }
            let search_start = scan_from.saturating_sub(3);
            if let Some(rel) = buf[search_start..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            {
                break search_start + rel;
            }
            scan_from = buf.len();
        };

        let head_str = std::str::from_utf8(&buf[..header_end])
            .context("HTTP proxy request headers are not valid UTF-8")?;
        let trailing = buf[header_end + 4..].to_vec();

        match parse_http_proxy_head(head_str, trailing, auth)? {
            HttpProxyOutcome::AuthRequired => {
                let resp = "HTTP/1.1 407 Proxy Authentication Required\r\n\
                            Proxy-Authenticate: Basic realm=\"HopGuard\"\r\n\
                            Content-Length: 0\r\n\
                            Connection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
                Err(anyhow!("HTTP proxy authentication failed"))
            }
            HttpProxyOutcome::Authorized(req) => Ok(req),
        }
    })
    .await
    .map_err(|_| anyhow!("HTTP proxy handshake timed out"))?
}

pub async fn send_http_connect_established(stream: &mut TcpStream) -> Result<()> {
    let resp = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    stream.write_all(resp).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn send_http_proxy_error(stream: &mut TcpStream, code: u16, reason: &str) -> Result<()> {
    let resp =
        format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

/// Maps an Exit RFC 1928 connect reply code into an HTTP proxy status code & reason.
pub fn http_status_for_exit_reply(rep: u8) -> (u16, &'static str) {
    match rep {
        0x00 => (200, "Connection Established"),
        0x02 => (403, "Forbidden"),
        0x03..=0x05 => (502, "Bad Gateway"),
        _ => (502, "Bad Gateway"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_parses_and_enforces_basic_auth() {
        let cred = BASE64_STD.encode("sam:secret123");
        let raw = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {cred}"
        );
        let ok = parse_http_proxy_head(&raw, vec![], Some(("sam", "secret123"))).unwrap();
        assert_eq!(
            ok,
            HttpProxyOutcome::Authorized(HttpProxyRequest::Connect {
                target_host: "example.com".to_string(),
                target_port: 443,
            })
        );

        let bad = parse_http_proxy_head(&raw, vec![], Some(("sam", "wrong"))).unwrap();
        assert_eq!(bad, HttpProxyOutcome::AuthRequired);

        let ipv6_raw =
            "CONNECT [2606:4700:4700::1111]:443 HTTP/1.1\r\nHost: [2606:4700:4700::1111]:443";
        let ok_v6 = parse_http_proxy_head(ipv6_raw, vec![], None).unwrap();
        assert_eq!(
            ok_v6,
            HttpProxyOutcome::Authorized(HttpProxyRequest::Connect {
                target_host: "2606:4700:4700::1111".to_string(),
                target_port: 443,
            })
        );
    }

    #[test]
    fn plain_http_rewrites_uri_and_strips_proxy_auth() {
        let cred = BASE64_STD.encode("sam:pw");
        let raw = format!(
            "GET http://example.org:8080/hello?x=1 HTTP/1.1\r\n\
             Host: example.org:8080\r\n\
             Proxy-Authorization: Basic {cred}\r\n\
             Proxy-Connection: keep-alive\r\n\
             User-Agent: test"
        );
        let out = parse_http_proxy_head(&raw, b"body".to_vec(), Some(("sam", "pw"))).unwrap();
        match out {
            HttpProxyOutcome::Authorized(HttpProxyRequest::PlainHttp {
                target_host,
                target_port,
                rewritten_head,
                trailing_bytes,
            }) => {
                assert_eq!(target_host, "example.org");
                assert_eq!(target_port, 8080);
                assert_eq!(trailing_bytes, b"body");
                let text = String::from_utf8(rewritten_head).unwrap();
                assert!(text.starts_with("GET /hello?x=1 HTTP/1.1\r\n"));
                assert!(!text.contains("Proxy-Authorization"));
                assert!(text.contains("Connection: keep-alive\r\n"));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}
