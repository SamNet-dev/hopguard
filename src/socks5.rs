use anyhow::{anyhow, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Negotiates SOCKS5 (RFC 1928) + optional username/password authentication (RFC 1929)
/// and returns the requested `(target_host, target_port)`.
/// The caller must send `send_socks5_reply(stream, 0x00)` once the remote stream opens.
pub async fn negotiate_socks5<S>(
    stream: &mut S,
    auth: Option<(&str, &str)>,
) -> Result<(String, u16)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ver_nmethods = [0u8; 2];
    stream
        .read_exact(&mut ver_nmethods)
        .await
        .context("failed reading SOCKS5 greeting")?;
    if ver_nmethods[0] != SOCKS_VERSION {
        return Err(anyhow!("unsupported SOCKS version: {}", ver_nmethods[0]));
    }
    let nmethods = ver_nmethods[1] as usize;
    if nmethods == 0 {
        return Err(anyhow!("SOCKS5 greeting offered 0 auth methods"));
    }
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    let required_method = if auth.is_some() {
        AUTH_USERPASS
    } else {
        AUTH_NONE
    };
    if !methods.contains(&required_method) {
        let _ = stream.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]).await;
        let _ = stream.flush().await;
        return Err(anyhow!("client did not offer required SOCKS5 auth method"));
    }

    stream.write_all(&[SOCKS_VERSION, required_method]).await?;
    stream.flush().await?;

    if let Some((expected_user, expected_pass)) = auth {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x01 {
            return Err(anyhow!("invalid RFC1929 subnegotiation version"));
        }
        let ulen = hdr[1] as usize;
        let mut user_bytes = vec![0u8; ulen];
        stream.read_exact(&mut user_bytes).await?;

        let mut plen_buf = [0u8; 1];
        stream.read_exact(&mut plen_buf).await?;
        let plen = plen_buf[0] as usize;
        let mut pass_bytes = vec![0u8; plen];
        stream.read_exact(&mut pass_bytes).await?;

        let user_ok = user_bytes.len() == expected_user.len()
            && user_bytes
                .as_slice()
                .ct_eq(expected_user.as_bytes())
                .unwrap_u8()
                == 1;
        let pass_ok = pass_bytes.len() == expected_pass.len()
            && pass_bytes
                .as_slice()
                .ct_eq(expected_pass.as_bytes())
                .unwrap_u8()
                == 1;

        if !(user_ok && pass_ok) {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            let _ = stream.flush().await;
            return Err(anyhow!("SOCKS5 authentication failed"));
        }
        stream.write_all(&[0x01, 0x00]).await?;
        stream.flush().await?;
    }

    let mut req_hdr = [0u8; 4];
    stream
        .read_exact(&mut req_hdr)
        .await
        .context("failed reading SOCKS5 request header")?;
    if req_hdr[0] != SOCKS_VERSION {
        return Err(anyhow!("invalid SOCKS5 request version"));
    }
    if req_hdr[1] != CMD_CONNECT {
        let _ = send_socks5_reply(stream, 0x07).await;
        return Err(anyhow!("unsupported SOCKS5 command: 0x{:02x}", req_hdr[1]));
    }

    let target_host = match req_hdr[3] {
        ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let dlen = len[0] as usize;
            if dlen == 0 {
                let _ = send_socks5_reply(stream, 0x01).await;
                return Err(anyhow!("empty SOCKS5 domain"));
            }
            let mut dom = vec![0u8; dlen];
            stream.read_exact(&mut dom).await?;
            String::from_utf8(dom).context("invalid UTF-8 domain in SOCKS5")?
        }
        ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        other => {
            let _ = send_socks5_reply(stream, 0x08).await;
            return Err(anyhow!("unsupported SOCKS5 address type: 0x{other:02x}"));
        }
    };

    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let target_port = u16::from_be_bytes(port_bytes);
    if target_port == 0 {
        let _ = send_socks5_reply(stream, 0x01).await;
        return Err(anyhow!("invalid SOCKS5 target port 0"));
    }

    Ok((target_host, target_port))
}

pub async fn send_socks5_reply<S>(stream: &mut S, rep: u8) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let reply = [SOCKS_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
    stream.write_all(&reply).await?;
    stream.flush().await?;
    Ok(())
}

/// Returns `true` only if `ip` is globally routable (blocking all RFC 6890 / IANA special
/// ranges, loopback, RFC1918, CGNAT, link-local, multicast, NAT64/6to4/Teredo/IPv4-mapped
/// private targets, and IPv6 ULA/site-local/documentation to prevent SSRF onto Exit's local network).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_this_network = oct[0] == 0; // 0.0.0.0/8
            let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64; // 100.64.0.0/10
            let is_ietf_protocol = oct[0] == 192 && oct[1] == 0 && oct[2] == 0; // 192.0.0.0/24
            let is_bench = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19); // 198.18.0.0/15
            let is_reserved = oct[0] >= 240; // 240.0.0.0/4 (incl. broadcast)
            !is_this_network
                && !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !is_cgnat
                && !is_ietf_protocol
                && !is_bench
                && !is_reserved
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg = v6.segments();
            // Deprecated IPv4-compatible ::/96 (RFC 4291)
            if seg[0..6] == [0; 6] {
                return false;
            }
            // IPv4-translated ::ffff:0:0:0/96 (RFC 2765 / SIIT)
            if seg[0..4] == [0; 4] && seg[4] == 0xffff && seg[5] == 0x0000 {
                return false;
            }
            // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052) — validate embedded IPv4
            if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0; 4] {
                let embedded = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    seg[6] as u8,
                    (seg[7] >> 8) as u8,
                    seg[7] as u8,
                );
                return is_public_ip(IpAddr::V4(embedded));
            }
            // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215)
            if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
                return false;
            }
            // Discard-Only 100::/64 (RFC 6666)
            if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
                return false;
            }
            // Teredo 2001::/32 (RFC 4380)
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return false;
            }
            // Benchmarking 2001:2::/48 (RFC 5180)
            if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000 {
                return false;
            }
            // Documentation 2001:db8::/32 (RFC 3849)
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return false;
            }
            // 6to4 2002::/16 (deprecated RFC 7526)
            if seg[0] == 0x2002 {
                return false;
            }
            // ULA fc00::/7
            let is_ula = (seg[0] & 0xfe00) == 0xfc00;
            // Link-local fe80::/10
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            // Deprecated site-local fec0::/10 (RFC 3879)
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            !is_ula && !is_link_local && !is_site_local
        }
    }
}

pub async fn connect_socks5_upstream(
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<TcpStream> {
    let addrs = tokio::time::timeout(Duration::from_secs(6), lookup_host((host, port)))
        .await
        .map_err(|_| anyhow!("DNS lookup timed out for {host}:{port}"))??;

    let mut chosen = Vec::new();
    for addr in addrs {
        if allow_private || is_public_ip(addr.ip()) {
            chosen.push(addr);
        }
    }
    if chosen.is_empty() {
        return Err(anyhow!(
            "blocked SOCKS5 target {host}:{port} (non-public or unresolvable IP)"
        ));
    }
    chosen.truncate(4);

    tokio::time::timeout(Duration::from_secs(10), async {
        let mut last_err = None;
        for addr in chosen {
            match tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Err(e)) => last_err = Some(anyhow!("connect {addr}: {e}")),
                Err(_) => last_err = Some(anyhow!("connect {addr}: timed out")),
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow!("failed connecting to {host}:{port}")))
    })
    .await
    .map_err(|_| anyhow!("connect timed out for {host}:{port}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_guard_blocks_private_and_loopback() {
        // IPv4 special / private ranges
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))));

        // IPv6 special / mapped / translated / tunnelled ranges
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_public_ip(IpAddr::V6(
            "::ffff:127.0.0.1".parse().unwrap()
        )));
        assert!(!is_public_ip(IpAddr::V6("::127.0.0.1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6(
            "::ffff:0:127.0.0.1".parse().unwrap()
        )));
        assert!(!is_public_ip(IpAddr::V6(
            "64:ff9b::169.254.169.254".parse().unwrap()
        )));
        assert!(!is_public_ip(IpAddr::V6("64:ff9b:1::1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6("100::1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6("2001::1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6("2001:db8::1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6("2002:7f00:1::1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6("fc00::1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6("fd00::1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(!is_public_ip(IpAddr::V6("fec0::1".parse().unwrap())));

        // Public IPs must remain allowed
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(is_public_ip(IpAddr::V6(
            "2606:4700:4700::1111".parse().unwrap()
        )));
        assert!(is_public_ip(IpAddr::V6("::ffff:1.1.1.1".parse().unwrap())));
    }
}
