# HopGuard Operations & Integration Guide

**Language / زبان:** **English** | **[🇮🇷 راهنمای فارسی (GUIDE.fa.md)](GUIDE.fa.md)** | **[🏠 README](../README.md)**

A fast, zero-fluff guide to deploying **HopGuard** in **3 minutes** across restrictive networks (**Iran, Russia, China, restrictive corporate/ISP firewalls, and global multi-hop routes**), pairing it with TCP/UDP proxy stacks, tuning pooling & port-hopping, and running live diagnostics.

---

## Table of Contents

1. [3-Minute Step-by-Step Setup (Exit + Entry)](#1-3-minute-step-by-step-setup-exit--entry)
2. [Pairing with Proxy & VPN Stacks](#2-pairing-with-proxy--vpn-stacks)
   - [Xray / 3x-ui (VLESS + REALITY / XHTTP)](#xray--3x-ui-vless--reality--xhttp)
   - [AmneziaWG 2.0 & WireGuard](#amneziawg-20--wireguard)
   - [Hysteria 2 & TrustTunnel (HTTP/3)](#hysteria-2--trusttunnel-http3)
   - [MTProxyMax](#mtproxymax)
3. [Defeating Strict DPI: Pool Size (`pool.size`) & Port-Hopping (`port_hop`)](#3-defeating-strict-dpi-pool-size-poolsize--port-hopping-port_hop)
4. [Running `hopguard doctor` & Reading Cutoff Diagnostics](#4-running-hopguard-doctor--reading-cutoff-diagnostics)
5. [3-Tab TUI, Web Dashboard (SSH Tunnel) & Telegram Admin Bot](#5-3-tab-tui-web-dashboard-ssh-tunnel--telegram-admin-bot)
6. [Troubleshooting & Security Checklist](#6-troubleshooting--security-checklist)
7. [Relay Mode vs Built-in SOCKS5, Multi-Exit Failover & Reverse-Dial](#7-relay-mode-vs-built-in-socks5-multi-exit-failover--reverse-dial)
8. [Built-in HTTP Proxy, Cloudflare WS Host, Hot-Reload, QR Codes & Limits](#8-built-in-http-proxy-cloudflare-ws-host-hot-reload-qr-codes--limits)
9. [Single-Server Client Mode (`hopguard client` — 1 Foreign VPS)](#9-single-server-client-mode-hopguard-client--1-foreign-vps)

---

## 1. 3-Minute Step-by-Step Setup (Dual-Server or Single-Server)

HopGuard works in **two deployment topologies**:
- **Dual-Server (`Exit + Entry`):** Connects your **Exit (External VPS)** to your **Entry (Internal VPS)** inside the restrictive network. Client apps connect to Entry.
- **Single-Server Client Mode (`hopguard client`):** Only have **1 foreign Exit VPS**? Run Exit on that VPS and run `hopguard client` straight on your **Windows PC, Linux machine, or LAN/OpenWrt router** (see [Section 9](#9-single-server-client-mode-hopguard-client--1-foreign-vps)).

```text
Dual-Server  : Client App  --->  Entry VPS        ==[ Pooled 4-Transport + Port-Hop ]==>  Exit VPS  --->  Target
Single-Server: Client App  --->  Local PC/Router  ==[ Pooled 4-Transport + Port-Hop ]==>  Exit VPS  --->  Internet
```

### Option A: 1-Line Interactive Installer & Setup Wizard (Fastest)

Run on **Exit (External Server)** first, then on **Entry (Internal Server)** (or choose **`[3] Client`** directly inside `hopguard setup` for Single-Server Client Mode):

```bash
curl -fsSL https://raw.githubusercontent.com/SamNet-dev/hopguard/main/scripts/install.sh | sudo bash
# Or run the built-in wizard directly if hopguard is already installed:
sudo hopguard setup
```

1. On **Exit**, choose `[1] Exit (External Server)`:
   - Pick **Direct** (`Entry -> Exit`, recommended) or **Reverse-Dial** (`Exit -> Entry`, for NAT/strict firewalls).
   - Pick what HopGuard should carry: **[1] Built-in Authenticated SOCKS5** (zero extra proxy needed — auto-generates a strong 16-char password), **[2] Transparent Relay Preset** (`Xray`/`3x-ui`, `AmneziaWG`/`WireGuard`, `Hysteria 2`, `MTProxyMax`, or custom), or **[3] Both**.
   - Optionally enter **Backup Exit IP(s)** for multi-Exit failover, enable **Deterministic Port-Hopping (`20000-20999/tcp`)**, **customize the 4 tunnel transport ports (`8443/2053/8080/9443`)** if any port is already in use, set **Pool size (`1–16`)**, and configure Telegram alerts.
   - The wizard runs preflight config validation and live local port-conflict checks, backs up any existing config, and prints your exact one-line Entry command + `hg1://` pairing token.

![Step 1 — HopGuard Interactive Setup Wizard](screenshots/01-setup-wizard.png)

2. On **Entry** (or local **Client**):
   - Choose `[2] Entry` (for a 2nd relay server) or `[3] Client` (for Single-Server Mode on your PC/router) and paste the `hg1://...` pairing token from Exit.
   - On Linux servers, the installer opens UFW ports (including custom transport ports, SOCKS5, forwards, and Reverse transports if enabled), applies container-safe BBR tuning, installs hardened `hopguard.service` + journald (`200M`/`7d`) & `logrotate` retention policies, and verifies `hopguard.service` is active.

### Option B: Manual CLI Setup

**Step 1 — On Exit (External Server):**
```bash
hopguard init exit \
  --host YOUR_EXIT_PUBLIC_IP \
  --forward 443:10443/tcp \
  --forward 51820:51820/udp \
  --output /etc/hopguard/config.toml

hopguard tune --apply
hopguard service --config /etc/hopguard/config.toml --apply
```
Copy the printed `hg1://...` token. (To reprint it later: `hopguard token --config /etc/hopguard/config.toml`.)

> **Customizing Tunnel Transport Ports (`8443` / `2053` / `8080` / `9443` already in use?):**
> Pass `--tls-port`, `--wss-port`, `--ws-port`, and/or `--tcp-port` on `hopguard init exit` (or answer `y` to the transport port prompt inside `hopguard setup`). Custom ports are embedded inside the `hg1://` pairing token automatically — both **Entry** and **`hopguard client`** sync them with zero extra flags:
> ```bash
> hopguard init exit \
>   --host YOUR_EXIT_PUBLIC_IP \
>   --tls-port 18443 --wss-port 12053 --ws-port 18080 --tcp-port 19443 \
>   --socks5-port 1080 --output /etc/hopguard/config.toml
> ```

**Step 2 — On Entry (Internal Server):**
```bash
hopguard init entry --token "hg1://PASTE_TOKEN_HERE" --output /etc/hopguard/config.toml
hopguard tune --apply
hopguard service --config /etc/hopguard/config.toml --apply
```

**Step 3 — Verify immediately from Entry:**
```bash
hopguard doctor
hopguard probe --config /etc/hopguard/config.toml
```

> **Firewall check:** On **Exit**, allow inbound TCP `8443`, `2053`, `8080`, `9443` (plus `20000:20999/tcp` if `port_hop` is enabled). On **Entry**, allow your client-facing `listen_port` rules (e.g. `443/tcp`, `51820/udp`).

---

## 2. Pairing with Proxy & VPN Stacks

HopGuard forwards TCP streams and UDP datagrams transparently without terminating your inner proxy encryption or TLS/REALITY handshake. Clients always point at **`ENTRY_PUBLIC_IP`**, while Exit relays to `127.0.0.1:<TARGET_PORT>`.

### Xray / 3x-ui (VLESS + REALITY / XHTTP)

> **Avoid port `8443` conflicts:** By default, HopGuard's `tcp-tls` transport listens on `0.0.0.0:8443` on Exit. Bind `Xray` / `3x-ui` to `127.0.0.1:10443` instead — **or** move HopGuard onto custom transport ports with `--tls-port 18443` (or inside `hopguard setup`).

1. **Exit (`3x-ui` / `Xray` inbound):**
   - Protocol: `VLESS`, Listen: `127.0.0.1`, Port: `10443`
   - Transport: `TCP` (with `REALITY`) or `XHTTP`
   - Keep `REALITY` `dest` / `serverNames` unchanged (e.g. `www.microsoft.com:443`).
2. **Exit (HopGuard):**
   ```bash
   hopguard init exit \
     --host EXIT_PUBLIC_IP \
     --forward 443:10443/tcp \
     --output /etc/hopguard/config.toml
   ```
   *(If your `XHTTP` setup also uses HTTP/3 QUIC on the same port, use `--forward 443:10443/both`.)*
3. **Client App (`v2rayNG` / `Nekoray` / `Hiddify` / `sing-box`):**
   - Set **Address (`server`)** to **`ENTRY_PUBLIC_IP`** (not Exit IP).
   - Set **Port** to **`443`**.
   - Keep the exact same UUID, `REALITY` public key (`pbk`), `shortId`, and `sni`.

### AmneziaWG 2.0 & WireGuard

WireGuard and AmneziaWG 2.0 are pure UDP protocols that often get throttled or blackholed on cross-border ISP links. HopGuard carries their datagrams inside the authenticated TCP/TLS/WSS mux tunnel:

1. **Exit (AmneziaWG / WireGuard listening on `127.0.0.1:51820/udp`):**
   ```bash
   hopguard init exit \
     --host EXIT_PUBLIC_IP \
     --forward 51820:51820/udp \
     --output /etc/hopguard/config.toml
   ```
2. **Client config:**
   ```ini
   Endpoint = ENTRY_PUBLIC_IP:51820
   ```
3. **MTU recommendation:** Because packets traverse an outer TLS/mux tunnel, set the client WireGuard/AWG interface MTU to **`1280`–`1360`** if large HTTPS pages stall.

### Hysteria 2 & TrustTunnel (HTTP/3)

Both Hysteria 2 and TrustTunnel can serve QUIC (UDP) and TCP masquerade/HTTP/2 on the same port. Use `/both`:

- **Hysteria 2** (listening on Exit `127.0.0.1:4443`):
  ```bash
  hopguard init exit --host EXIT_PUBLIC_IP --forward 443:4443/both
  ```
  Point Hysteria 2 clients at `ENTRY_PUBLIC_IP:443` while keeping `sni` matched to your Exit certificate.

- **TrustTunnel** (listening on Exit `127.0.0.1:10443`):
  ```bash
  hopguard init exit --host EXIT_PUBLIC_IP --forward 443:10443/both
  ```
  Point TrustTunnel clients at `ENTRY_PUBLIC_IP:443` while keeping TLS verification against Exit's domain/certificate.

### MTProxyMax

1. Run `MTProxyMax` on Exit bound to `127.0.0.1:8888` (with your Fake-TLS `ee...` secret).
2. Forward TCP on HopGuard Exit:
   ```bash
   hopguard init exit --host EXIT_PUBLIC_IP --forward 443:8888/tcp
   ```
3. Update your `tg://proxy` link to `server=ENTRY_PUBLIC_IP` and `port=443` with the same `secret`.

### Combining Multiple Stacks on One Tunnel

You can forward Xray, AmneziaWG 2.0, Hysteria 2, and MTProxyMax simultaneously:

```bash
hopguard init exit \
  --host EXIT_PUBLIC_IP \
  --forward 443:10443/tcp \
  --forward 51820:51820/udp \
  --forward 8444:4443/both \
  --forward 8888:8888/tcp \
  --output /etc/hopguard/config.toml
```

---

## 3. Defeating Strict DPI: Pool Size (`pool.size`) & Port-Hopping (`port_hop`)

Modern censors and ISP shapers (in Iran, Russia, China, and strict corporate networks) rarely rely on simple static IP blocks alone:
- **6–10 packet graylist cutoffs:** DPI allows TCP SYN and the first few handshake packets, then injects RST or blackholes the flow after ~6–10 packets.
- **Per-flow byte/time throttling:** Long-lived single connections are throttled after a few megabytes or minutes.
- **Port-level shaping:** Fixed destination ports (`8443`, `2053`, `8080`, `9443`) get rate-limited during peak filtering windows.

### Multi-Connection Pooling (`[pool]`)

Instead of pushing every client stream over one TCP connection, HopGuard opens `pool.size` parallel authenticated mux sessions per transport and rotates aged sessions automatically.

In `/etc/hopguard/config.toml`:
```toml
[pool]
size = 4                  # Valid range: 1..=16 (default: 2)
max_session_age_secs = 300 # Proactively rotate sessions every 5 minutes
split_send_size_kib = 64  # Optional. Valid range: 1..=64 (default: 16)
```

**When to adjust `pool.size`:**
- **`2` (default):** Clean or moderately filtered links.
- **`4`–`8`:** Links experiencing per-flow CDN throttling, high packet jitter on single flows, or heavy concurrent user load.
- **`8`–`16`:** Aggressive stateful shapers that throttle individual TCP sockets after a few hundred KB.

**When to set `split_send_size_kib` (`--split-send-kib`):** this is the largest chunk of data packed into one tunnel frame. A larger value uses less CPU and can speed up fast links; if the network is the bottleneck you will see no difference.
- It only affects what a node **sends**: the **Exit** value applies to downloads and the **Entry** value to uploads. The pairing token copies Exit's value to Entry.
- Values above `64` are rejected, because HopGuard never sends more than 64 KiB at once.
- `systemctl reload hopguard` applies it to **new** tunnel sessions only. In direct mode sessions rotate by themselves (`max_session_age_secs`). In reverse mode they do not, so the new value waits for the next reconnect: run `systemctl restart hopguard` to apply it now.

**Applying other pool changes:** run `systemctl restart hopguard` after editing `config.toml`, or trigger an immediate rotation via `/api/rotate` or Telegram `/rotate`.

### Deterministic Port-Hopping (`[port_hop]`)

When static transport ports are throttled or reset, enable synchronized HMAC-SHA256 port-hopping. Both **Exit** and **Entry** independently compute the exact same active port for the current time window using:
`HMAC-SHA256(psk, "hopguard-port-v1" || epoch_window)` inside `[base_port, base_port + span)`.

In `/etc/hopguard/config.toml` on **Exit**:
```toml
[port_hop]
enabled = true
base_port = 20000
span = 1000         # Valid: >= 2 and base_port + span <= 65536 (range 20000..21000)
interval_secs = 300 # Valid: >= 10 seconds
```

**3 rules when enabling `port_hop`:**
1. **Open the hop port range on Exit** in both UFW and your cloud provider's security group:
   ```bash
   sudo ufw allow 20000:20999/tcp
   ```
2. **Keep system clocks synced (NTP)** on both Exit and Entry (`timedatectl status`) so both nodes compute the same `epoch_window`.
3. **Re-apply the pairing token on Entry** after enabling `port_hop` on Exit (`hopguard token --config /etc/hopguard/config.toml` includes `port_hop` in the `hg1://` payload automatically), or copy the `[port_hop]` block to Entry's `config.toml` and restart both services.

---

## 4. Running `hopguard doctor` & Reading Cutoff Diagnostics

### Run `hopguard doctor`

Run 6-step automated diagnostics on **Entry** (or **Exit**) to check config validation, file permissions, UTC clock alignment, BBR/ulimit tuning, local port conflicts, and live sustained-flow transport health:

```bash
hopguard doctor
```

![Step 3 — HopGuard Doctor and Sustained Probe Diagnostics](screenshots/06-doctor-probe.png)

### Run `hopguard probe`

Test all configured transports from **Entry** with the non-ICMP sustained-flow prober (24 × 1 KB encrypted frames, `timeout_secs = 6`):

```bash
hopguard probe --config /etc/hopguard/config.toml
# Or test a pairing token before writing a config:
hopguard probe --token "hg1://..."
```

Example output:
```text
TRANSPORT  PORT   OK     ACKED      CUTOFF     P50(ms)  P95(ms)    SCORE  DETAIL
--------------------------------------------------------------------------------------
wss        2053   yes    24/24      -          48.10    54.22      96     healthy
tcp-tls    8443   NO     8/24       @8         0.00     0.00       6      read echo header failed at frame 8: unexpected eof
ws-mux     8080   yes    24/24      -          185.40   610.80     49     healthy
tcp-mux    9443   NO     0/24       -          0.00     0.00       0      connect/auth timed out
```

### How to Interpret Each Result

| Pattern | Columns | Diagnosis | What to Do |
| :--- | :--- | :--- | :--- |
| **Clean Link** | `OK=yes`, `ACKED=24/24`, `CUTOFF=-`, `P95 < 150ms`, `SCORE >= 75` | Handshake and sustained 24 KB flow pass cleanly. | Best primary transport. |
| **6–10 Packet Graylist Cutoff** | `OK=NO`, `ACKED=6/24..10/24`, `CUTOFF=@6..@10` | Classic DPI stateful reset right after initial handshake frames. | HopGuard disqualifies this transport and fails over to `wss` / `ws-mux`. Increase `pool.size`, try a different `--sni`, or enable `port_hop`. |
| **ISP Throttling / Congestion** | `OK=yes`, `ACKED=24/24`, `P95 > 400ms`, `SCORE 20..55` | Link survives 24 KB but suffers heavy queuing/rate-limiting. | Raise `pool.size` (e.g. `4`–`8`), apply `hopguard tune --apply` (BBR), or test `2053`/`8080`. |
| **Hard Block / Firewall Drop** | `OK=NO`, `ACKED=0/24`, `timed out` / `connection refused` | Exit firewall/cloud SG blocks the port, Exit service is stopped, or Entry ISP hard-blocks the port. | Check `systemctl status hopguard` and `ufw`/cloud SG on Exit first. |

---

## 5. 3-Tab TUI, Web Dashboard (SSH Tunnel) & Telegram Admin Bot

### 3-Tab Terminal UI (`ratatui`)

Attach to the local metrics endpoint (`127.0.0.1:9090`):
```bash
hopguard ui
# or alias:
hopguard top --addr 127.0.0.1:9090
```

- **Tab `[1]` Overview:** Live transport score matrix, pool health (`4/4`), active Exit & backup count, Built-in SOCKS5 status, RTT & TX/RX sparklines, forwards, and recent failover events.

![TUI Tab 1 — Live Overview](screenshots/02-tui-overview.png)

- **Tab `[2]` Forwards & Diagnostics:** Exit topology & control mode, Built-in SOCKS5 + TCP/UDP forward rules, and per-transport Acked/Sent, Mbps throughput, and cutoff diagnostics.

![TUI Tab 2 — Forwards, SOCKS5 & Transport Diagnostics](screenshots/03-tui-transports.png)

- **Tab `[3]` Events & Logs:** Scrollable (`Up/Down`, `j/k`, `Home/End`) color-coded audit log of probes, switches, pool rotations, and port hops.

![TUI Tab 3 — Live Event & Failover Log](screenshots/04-tui-logs.png)

- **Pairing Token Overlay (`[t]`):** Press `t` anytime to inspect and copy your node's `hg1://` pairing token (press `?` for the keyboard & cutoff reference).

![TUI Pairing Token Modal](screenshots/05-tui-token-modal.png)

### Web Dashboard via SSH Tunnel

`metrics_addr` defaults to `127.0.0.1:9090`. Always tunnel it over SSH instead of exposing port `9090` publicly (non-loopback binds automatically redact `pairing_token` from `/status`):

```bash
ssh -N -L 9090:127.0.0.1:9090 root@YOUR_ENTRY_OR_EXIT_IP
```

Then open **`http://127.0.0.1:9090/`** in your browser:

![HopGuard Live Embedded Web Dashboard](screenshots/07-web-dashboard.png)

| Endpoint | Method | Purpose |
| :--- | :---: | :--- |
| `/` | `GET` | Live Web Dashboard |
| `/health` | `GET` | `{"status":"ok"}` |
| `/status` | `GET` | Full JSON `StatusSnapshot` |
| `/metrics` | `GET` | Prometheus exposition (`hopguard_pool_healthy`, `hopguard_transport_score`, etc.) |
| `/api/probe` | `POST` | Run immediate sustained-flow probe across all transports *(Entry)* |
| `/api/switch` | `POST` | Switch transport (`{"transport":"wss"}` or `{}` for auto-best) *(Entry)* |
| `/api/rotate` | `POST` | Rotate active tunnel pool sessions *(Entry)* |

### Telegram Admin Bot

Set during `init` (`--telegram-token` and `--telegram-chat-id`) or edit `/etc/hopguard/config.toml`:

```toml
[alerts]
telegram_bot_token = "123456789:ABC..."
telegram_chat_id = "987654321"
```

Restart (`systemctl restart hopguard`), then message your bot:
- `/status` — Role, active transport & port, pool status, uptime, connections, TX/RX MB, failovers, last probe.
- `/probe` — Runs live sustained probe across transports *(Entry)*.
- `/switch [transport]` — Switches to `tcp-tls`, `wss`, `ws-mux`, `tcp-mux`, or auto-best *(Entry)*.
- `/rotate` — Rotates active pooled sessions *(Entry)*.
- `/token` — Prints the `hg1://...` pairing token.

---

## 6. Troubleshooting & Security Checklist

### Troubleshooting

1. **Service fails to start (`journalctl -u hopguard -n 50`)**
   - Check port conflicts on Exit (`8443`, `2053`, `8080`, `9443`, `9090`) or Entry (`listen_port`):
     `ss -tulpn | grep -E '443|8443|2053|8080|9443|9090'`
   - Validate config syntax and values (`pool.size` `1..=16`, `port_hop.span >= 2`, `exit_host` set on Entry).
2. **Entry connects but `hopguard probe` times out on all transports**
   - Verify `hopguard.service` is running on **Exit**.
   - Check **both** OS firewall (`ufw status`) and **Cloud Provider Security Group** (Hetzner, AWS, DigitalOcean, etc.) allow `8443`, `2053`, `8080`, `9443` TCP (and `20000:20999/tcp` if `port_hop` is enabled).
3. **`port_hop` stops connecting after rotation**
   - Check system clock skew between Entry and Exit (`date -u` / `timedatectl`); both must agree on the `interval_secs` epoch window.
   - Confirm `20000:20999/tcp` (or `[base_port, base_port + span)`) is open in UFW and Cloud SG on Exit.
4. **TCP works, UDP (`AmneziaWG` / `Hysteria 2` / `TrustTunnel`) fails**
   - Ensure the `[[forwards]]` entry has `proto = "udp"` or `proto = "both"` (omitting `/udp` defaults to `tcp`).
   - Confirm Entry UFW allows the UDP `listen_port` (`ufw allow 51820/udp`).
   - Confirm the target service on Exit is listening on UDP (`ss -ulpn`).
5. **Slow throughput or stalls**
   - Run `sudo hopguard tune --apply` on **both** servers and verify `sysctl net.ipv4.tcp_congestion_control` returns `bbr`.
   - Increase `pool.size` to `4`–`8` if per-flow throttling is suspected.

### Security Checklist

- [ ] **Keep `metrics_addr = "127.0.0.1:9090"`.** Never bind `0.0.0.0:9090` publicly — `/status` includes `pairing_token`, and `/api/probe`, `/api/switch`, `/api/rotate` control the node. Always use SSH port forwarding (`ssh -L 9090:127.0.0.1:9090 ...`) or `hopguard ui`.
- [ ] **Protect `/etc/hopguard` and `hg1://` tokens.** Keep directory mode `700` and `config.toml` mode `600`. Anyone holding the `hg1://` token possesses your 32-byte PSK.
- [ ] **Restrict `telegram_chat_id`** to your private admin chat ID only.
- [ ] **Bind upstream services on Exit to `127.0.0.1`** (`Xray`, `AmneziaWG`, `Hysteria 2`, `TrustTunnel`, `MTProxyMax`) so external scanners cannot probe or bypass HopGuard directly.
- [ ] **Log rotation & disk protection:** `hopguard service --apply` automatically installs `/etc/systemd/journald.conf.d/99-hopguard.conf` (`SystemMaxUse=200M`, `MaxRetentionSec=7day`), `/etc/logrotate.d/hopguard` (daily, 7 rotations, 20 MB max), and systemd `LogRateLimitBurst=200` + `MemoryMax=512M` + `TasksMax=4096`. For non-systemd / Docker / Windows runs, pass `--log-file /var/log/hopguard/hopguard.log --log-max-mb 10 --log-max-files 5` for built-in zero-leak size rotation.

---

## 7. Relay Mode vs Built-in SOCKS5, Multi-Exit Failover & Reverse-Dial

### Relay Mode vs Built-in SOCKS5 Mode

- **Transparent Relay Mode (`--forward`):** Use when you already run `Xray`/`3x-ui`, `AmneziaWG 2.0`, `WireGuard`, `Hysteria 2`, `TrustTunnel`, or `MTProxyMax` on Exit. Users connect to **Entry** using those exact same client apps and credentials — HopGuard adds transport multiplexing, pooling, and port-hopping underneath without changing inner protocols.
- **Built-in Authenticated SOCKS5 Mode (`--socks5-port 1080`):** Use when you want a zero-dependency proxy straight out of the box with nothing else installed on Exit:
  ```bash
  # On Exit:
  hopguard init exit \
    --host YOUR_EXIT_IP \
    --socks5-port 1080 \
    --socks5-user sam \
    --socks5-pass "STRONG_PASSWORD"
  ```
  Entry listens on `0.0.0.0:1080` (with RFC 1929 username/password auth) and Exit connects directly to public target hosts while blocking loopback/private SSRF targets (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`) by default.

### Multi-Exit Failover (`--backup-exit`)

Attach one or more backup Exit servers (running HopGuard Exit with the same PSK/`hg1://` pairing token or matching `config.toml`) so Entry automatically fails over to a healthy backup Exit if the primary Exit stalls or becomes unreachable:

```bash
# On Exit (or repeat --backup-exit for multiple backups):
hopguard init exit \
  --host PRIMARY_EXIT_IP \
  --backup-exit BACKUP_EXIT_1_IP \
  --backup-exit BACKUP_EXIT_2_IP \
  --forward 443:10443/tcp
```

You can also pass `--backup-exit` to `hopguard init entry` to append extra backup Exits locally. Both the 3-tab TUI and Web UI display the active Exit host alongside the tunnel role and mode.

### Reverse-Dial Mode (`--mode reverse`)

When ISP/national firewalls or NAT block connections initiated from Entry → Exit, switch to Reverse-Dial Mode so **Exit** dials out to **Entry**:

```bash
# 1. On Exit: configure Entry's public IP (--entry-host)
hopguard init exit \
  --host YOUR_EXIT_IP \
  --mode reverse \
  --entry-host YOUR_ENTRY_IP \
  --forward 443:10443/tcp

# 2. On Entry: paste the printed hg1:// token as usual
hopguard init entry --token "hg1://..."
```

Open ports `8443`, `2053`, `8080`, `9443` (plus client `--forward` / `--socks5-port` / `--http-proxy-port` ports) inbound on **Entry**, and start both services with `hopguard run --config /etc/hopguard/config.toml`.

---

## 8. Built-in HTTP Proxy, Cloudflare WS Host, Hot-Reload, QR Codes & Limits

### Built-in Authenticated HTTP/HTTPS `CONNECT` Proxy + Scannable QR Codes

Run an authenticated HTTP/HTTPS proxy alongside (or instead of) SOCKS5 with zero extra software on Exit:

```bash
hopguard init exit \
  --host YOUR_EXIT_IP \
  --socks5-port 1080 --socks5-user sam --socks5-pass "STRONG_PASS" \
  --http-proxy-port 8081 --http-proxy-user sam --http-proxy-pass "STRONG_PASS"
```

Print shareable URIs and scannable terminal QR codes on Entry (`v2rayNG`, `Shadowrocket`, `Hiddify`, `Nekobox`):

```bash
hopguard qr --config /etc/hopguard/config.toml --host YOUR_ENTRY_IP
```

### Cloudflare CDN / Domain-Fronted WebSocket `Host:` Header (`--ws-host`)

```bash
hopguard init exit \
  --host cdn.yourdomain.com \
  --ws-host cdn.yourdomain.com \
  --forward 443:10443/tcp
```

`--host` must be the **proxied (orange-cloud) domain**, because Entry connects to that name. With the server's real IP, traffic goes straight to Exit and skips the CDN.

> **Only `ws-mux` works through a CDN.** `wss` and `tcp-tls` check that they are talking to Exit's own TLS certificate. A CDN replaces that certificate, so HopGuard refuses the connection, exactly as it would refuse an interceptor. HopGuard then picks `ws-mux` by itself. The CDN port must be one it supports (`8080` is fine for Cloudflare).
>
> `ws-mux` does not encrypt traffic itself. Use it for traffic that is already encrypted, such as Xray, WireGuard or HTTPS.

### Zero-Downtime `SIGHUP` Hot-Reload

Edit `[[forwards]]` or `backup_exits` in `/etc/hopguard/config.toml` and reload live without dropping active user tunnels:

```bash
sudo systemctl reload hopguard
# or: sudo kill -HUP $(pidof hopguard)
```

- Reload Exit first when you add or change a forward: Exit only accepts targets from its own `[[forwards]]`.
- Active TCP connections stay up. Changing or removing a UDP forward ends the flows on that forward.
- On Entry, a reload also applies new SOCKS5 / HTTP proxy passwords and `[pool]` settings.
- If a new port cannot be opened, the reload is cancelled and the previous forwards keep running. Check `journalctl -u hopguard`.
- Settings that need a restart (such as `psk`, `[limits]`, `[port_hop]` or listen ports of the proxies) are named in the log line as `restart to apply: ...`.

### Global and Per-IP Connection Caps, Per-Connection Rate Limit & Daily Quota (`[limits]`)

```toml
[limits]
max_conns = 4096           # concurrent TCP connections on Entry, all listeners together (default 2048, 0 = unlimited)
max_conns_per_ip = 32      # 0 = unlimited
max_kbps_per_conn = 4096   # KiB/s per connection (0 = unlimited)
max_daily_gb = 100         # Total UTC daily GiB cap on Entry (0 = unlimited)
```

`max_conns` covers TCP forwards and both proxies. The other limits also cover UDP forwards. For UDP, each client address and port counts as one connection. The daily quota is checked when a connection opens, so one that is already open can go past it.

Raising `max_conns`:

- Update Exit as well as Entry. An older Exit can hold up a session once 256 of its connections wait for a target that has not answered.
- Each tunnel session carries up to 960 connections. When all sessions are full, Entry adds sessions on the same transport and removes them when the load drops, so you do not need to raise `pool.size` for this. In reverse mode Exit opens the sessions, so there the limit is `pool.size` x 960.
- Memory is the next limit. In a local test, 4000 light connections used about 240 MB on each server; busy downloads use more. The systemd unit stops the service at `MemoryMax=512M`, so raise that (`systemctl edit hopguard`) on servers with many thousands of connections.
- `hopguard_rejected_conns` in `/metrics` counts the TCP connections refused by `[limits]`. If it grows, a limit is too low or one client opens too many.

---

## 9. Single-Server Client Mode (`hopguard client` — 1 Foreign VPS)

Do you only have **one foreign Exit VPS** and no domestic relay server? **Single-Server Client Mode** runs HopGuard directly on your **Windows PC, Linux desktop, or LAN/OpenWrt router** (download prebuilt Windows `.exe` / Linux binaries from [Releases](https://github.com/SamNet-dev/hopguard/releases/latest)) and dials your single Exit VPS over all 4 self-healing transports (including any custom `--tls-port`/`--wss-port`/`--ws-port`/`--tcp-port`, Cloudflare CDN `--ws-host`, and `--port-hop`):

1. **On your single foreign Exit VPS**, initialize Exit with built-in proxies enabled:
   ```bash
   hopguard init exit \
     --host YOUR_EXIT_IP \
     --socks5-port 1080 --socks5-user sam --socks5-pass "STRONG_PASS" \
     --pool-size 4 --port-hop
   ```
   Copy the printed `hg1://...` pairing token (or re-print later via `hopguard token`).
2. **On your PC / Laptop / Router**, run `hopguard client`:
   ```bash
   # Linux — binds local 127.0.0.1:1080 (SOCKS5) and 127.0.0.1:8080 (HTTP/HTTPS CONNECT)
   hopguard client "hg1://PASTE_TOKEN_HERE"

   # Windows (PowerShell / CMD) — download hopguard-x86_64-pc-windows-msvc.exe from Releases
   .\hopguard-x86_64-pc-windows-msvc.exe client "hg1://PASTE_TOKEN_HERE"

   # Share with phones/devices on your home Wi-Fi or save config for auto-start:
   hopguard client "hg1://PASTE_TOKEN_HERE" --bind 0.0.0.0 --save client.toml
   hopguard client --config client.toml
   ```
   *(You can also choose `[3] Client (Single-Server Mode)` directly inside `hopguard setup`.)*
3. Point your browser, Windows/Linux system proxy, or app at **`127.0.0.1:1080` (SOCKS5)** or **`127.0.0.1:8080` (HTTP)** using username `sam` and your chosen password. (On `127.0.0.1` the HTTP proxy also works without a login; with `--bind 0.0.0.0` the login is always required.) Every packet between your computer and the Exit VPS travels inside HopGuard's encrypted TLS 1.3 / WSS / port-hopping tunnel.
