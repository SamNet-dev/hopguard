<div align="center">

```text
+===========================================================================+
|                                                                           |
|     _   _  ___  ____   ____ _   _   _    ____  ____                       |
|    | | | |/ _ \|  _ \ / ___| | | | / \  |  _ \|  _ \                      |
|    | |_| | | | | |_) | |  _| | | |/ _ \ | |_) | | | |                     |
|    |  _  | |_| |  __/| |_| | |_| / ___ \|  _ <| |_| |                     |
|    |_| |_|\___/|_|    \____|\___/_/   \_\_| \_\____/                      |
|                                                                           |
|      Synchronized Dual-Hop Tunnel & Self-Healing Anti-Censorship Plane    |
|                          SamNet Technologies                              |
+===========================================================================+
```

[![CI & Release](https://img.shields.io/github/actions/workflow/status/SamNet-dev/hopguard/release.yml?branch=main&label=CI%20%26%20Build&style=flat-square)](https://github.com/SamNet-dev/hopguard/actions/workflows/release.yml)
[![Release](https://img.shields.io/github/v/release/SamNet-dev/hopguard?style=flat-square&color=blue)](https://github.com/SamNet-dev/hopguard/releases)
[![Rust](https://img.shields.io/badge/rust-stable-orange?style=flat-square&logo=rust)](Cargo.toml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20(musl)%20%7C%20Windows-lightgrey?style=flat-square)](#-1-line-install)

**[Quickstart](#-2-step-quickstart)** • **[Setup Wizard](#-interactive-setup-wizard-zero-friction)** • **[Why HopGuard](#-why-hopguard-is-best-in-class)** • **[TUI & Web UI](#-tui--web-dashboard)** • **[CLI Reference](#-cli-reference)** • **[Full Ops Guide](docs/GUIDE.md)**

**Language / زبان:** **English** | **[🇮🇷 فارسی (README.fa.md)](README.fa.md)** | **[📘 راهنمای کامل فارسی (docs/GUIDE.fa.md)](docs/GUIDE.fa.md)**

<p align="center">
  <a href="https://packetspan.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SamNet-dev/SamNet-dev/main/assets/packetspan-dark.png">
      <img src="https://raw.githubusercontent.com/SamNet-dev/SamNet-dev/main/assets/packetspan-light.png" width="640" alt="PacketSpan: learn networking with free CCNA labs in your browser">
    </picture>
  </a>
  <br>
  <sub>From the maker of HopGuard: <a href="https://packetspan.com">packetspan.com</a> &nbsp;·&nbsp; <a href="https://packetspan.com/fa">نسخه فارسی</a></sub>
</p>

<br/>

![HopGuard 3-Tab Live TUI Overview](docs/screenshots/02-tui-overview.png)

</div>

---

## What is it?

**HopGuard** is a single-binary Rust tunnel and self-healing control plane supporting both **Dual-Server (Entry ⇄ Exit)** relays and **Single-Server Client Mode (`hopguard client` — 1 Foreign VPS + PC/Linux/Router)**, built for hostile and heavily filtered networks — including **Iran, Russia, China, restrictive corporate/ISP networks, and global multi-hop routing**.

Traditional port forwarders fail silently under modern Deep Packet Inspection (DPI):
- **6–10 packet graylist cutoffs** allow initial TCP SYN checks and then drop connections mid-handshake or mid-stream.
- **CDN & per-flow throttling** degrades or resets single long-lived TCP sessions after fixed byte or packet thresholds.
- **ICMP is blocked or deprioritized**, making `ping`-based health checks blind to real throughput collapse.
- **Active probing scanners** fingerprint bare relays and blacklist the server IP.
- **Raw UDP blocking/throttling** breaks WireGuard, AmneziaWG, and QUIC/HTTP3 across international links.

HopGuard eliminates all of these in one static binary:
1. **Entry (Internal Server)** and **Exit (External Server)** speak **4 multiplexed transports simultaneously** (`tcp-tls`, `wss`, `ws-mux`, `tcp-mux`) over `yamux` with mutual HMAC-SHA256 PSK authentication.
2. **Multi-Connection Pooling (`pool.size` 1–16)** spreads traffic across parallel mux sessions and rotates aged sessions (`max_session_age_secs = 300`), bypassing per-flow byte/packet cutoffs and CDN throttling.
3. **Deterministic Port-Hopping (`port_hop`)** rotates an additional synchronized tunnel port every `interval_secs` (`300s`) using `HMAC-SHA256(psk, epoch_window)` across a shared range (default `20000–20999`) with zero out-of-band signaling.
4. A **non-ICMP sustained-flow prober** sends 24 sequenced 1 KB frames inside an encrypted mux stream, catching exact `cutoff_at` packet drops, measuring `p50`/`p95` RTT and Mbps, and failing over atomically after `fail_threshold = 2`.
5. Unauthenticated probes and HTTP scanners receive a realistic `HTTP/1.1 404 Not Found` decoy before closing.
6. Full **TCP + UDP forwarding** (`/tcp`, `/udp`, `/both`), **3-tab `ratatui` TUI**, **`hopguard doctor`**, **embedded Web Dashboard**, **Prometheus metrics**, and **Telegram Admin Bot** ship built-in.

---

## Architecture

```text
+---------+       TCP / UDP        +------------------------+
|  Client | ---------------------> |  Entry                 |
| (Xray / |   443/tcp, 51820/udp   |  (Internal Server)     |
|  AWG2)  |                        +-----------+------------+
+---------+                                    |
                                               |
     +-----------------------------------------+-----------------------------------------+
     |          [ Pooled 4-Transport + Deterministic Port-Hopping Mux ]                  |
     |                                                                                   |
     |   1. tcp-tls (:8443)   TLS 1.3 + custom SNI          [pool: 1..16 sessions]       |
     |   2. wss     (:2053)   WebSocket over TLS 1.3        [pool: 1..16 sessions]       |
     |   3. ws-mux  (:8080)   WebSocket over TCP            [pool: 1..16 sessions]       |
     |   4. tcp-mux (:9443)   Raw yamux TCP                 [pool: 1..16 sessions]       |
     |   5. port_hop (opt.)   HMAC-SHA256(psk, epoch)       [e.g. 20000..20999/tcp]      |
     |                                                                                   |
     |   * Mutual HMAC-SHA256 PSK auth    * HTTP 404 decoy to active probers             |
     |   * 24x 1KB sustained probe / 10s  * Auto-failover + session rotation             |
     +-----------------------------------------+-----------------------------------------+
                                               |
                                               v
+---------+       TCP / UDP        +------------------------+
| Target  | <--------------------- |  Exit                  |
| Service |   127.0.0.1:10443/etc. |  (External Server)     |
+---------+                        +------------------------+
```

---

## Feature Matrix

| Capability | Details |
| :--- | :--- |
| **4 Simultaneous Transports** | `tcp-tls` (`8443`), `wss` (`2053`), `ws-mux` (`8080`), `tcp-mux` (`9443`) over `yamux` |
| **Multi-Connection Pooling** | `pool.size` (`1–16` parallel sessions per transport, default `2`) + `max_session_age_secs` (`300s`) rotation to defeat per-flow throttling and cutoffs |
| **Deterministic Port-Hopping** | `HMAC-SHA256(psk, epoch_window)` synchronized Entry/Exit port rotation across `[base_port, base_port + span)` (default `20000–20999`, `300s` interval) |
| **Non-ICMP Sustained Probe** | 24 × 1 KB sequenced echo frames; detects 6–10 packet graylist `cutoff_at`, `p50`/`p95` ms, Mbps, and `0–100` score |
| **Automatic Failover** | Parallel re-probe across all transports after `fail_threshold` (`2`) failed probes in a row, once the rest of the pool is confirmed to be failing too, or when no session is left; atomic swap |
| **Full TCP & UDP Forwarding** | `--forward LISTEN:TARGET[/tcp\|udp\|both]` or `LISTEN:HOST:TARGET[/tcp\|udp\|both]` (multiple rules) |
| **`hopguard doctor`** | Automated pre-flight and live cutoff/connectivity diagnostics across local config, transports, and link health |
| **3-Tab `ratatui` TUI** | `hopguard ui` (`top`) with 3 interactive views for tunnel health, pool/transports, forwards, and live events |
| **Embedded Web Dashboard** | Glassmorphism UI (`GET /`) plus `/health`, `/status`, `/metrics`, `/api/probe`, `/api/switch`, `/api/rotate` |
| **Telegram Admin Bot** | Failover push alerts + interactive `/status`, `/probe`, `/switch`, `/rotate`, `/token` commands |
| **Zero-Friction Pairing** | `hg1://` pairing token encodes `exit_host`, 32-byte PSK, transports, SNIs, forward rules, and `port_hop` |
| **Single-Server Client Mode** | `hopguard client "hg1://..."` connects a local Windows/Linux PC or router straight to 1 foreign Exit VPS (binds `127.0.0.1:1080` SOCKS5 & `:8080` HTTP) — no domestic relay VPS needed |
| **Active-Probe Decoy** | Unauthenticated or malformed connections receive `HTTP/1.1 404 Not Found` before disconnect |
| **Guided Setup Wizard** | `hopguard setup` (`wizard`) walks beginners through Exit/Entry, SOCKS5, presets, live port-conflict checks, and systemd install |
| **Built-in SOCKS5 & HTTP Proxy** | Authenticated RFC 1928/1929 SOCKS5 (`--socks5-port 1080`) + HTTP/HTTPS `CONNECT` proxy (`--http-proxy-port 8081`) with RFC 6890 SSRF blocking — zero external proxy needed |
| **Cloudflare CDN WS Fronting** | `--ws-host cdn.yourdomain.com` sets a custom HTTP `Host:` header so `ws-mux` can pass through Cloudflare/Arvan/Gcore |
| **Zero-Downtime `SIGHUP` Reload** | `systemctl reload hopguard` / `kill -HUP` live-updates `[[forwards]]` and `backup_exits` without dropping active user tunnels |
| **Terminal QR Codes (`hopguard qr`)** | Zero-dependency ISO/IEC 18004 Unicode half-block QR codes for `socks5://` and `http://` URIs (scan directly in `v2rayNG`, `Shadowrocket`, `Hiddify`, `Nekobox`) |
| **Global / Per-IP & Bandwidth Limits** | `[limits]` enforces `max_conns` (TCP connection cap for the whole Entry, default 2048), `max_conns_per_ip` (RAII leak-free), `max_kbps_per_conn` token-bucket throttling, and `max_daily_gb` UTC quota caps |
| **Multi-Exit & Reverse-Dial** | `--backup-exit` automatic cross-Exit failover + `--mode reverse` (`Exit → Entry`) for NAT/strict firewalls |
| **Log Rotation & Caps** | Built-in `--log-file` size rotation (10 MB × 5), systemd `MemoryMax=512M` / `TasksMax=4096`, journald (`200M` / `7d`), and `logrotate` |
| **Linux Kernel Tuning** | `hopguard tune --apply` writes `/etc/sysctl.d/99-hopguard.conf` (BBR, `fq`, 16 MB buffers, TFO, MTU probing; OpenVZ/LXC safe) |

---

## 1-Line Install

Run on both **Exit (External Server)** and **Entry (Internal Server)** Linux hosts (`x86_64` / `aarch64`):

```bash
curl -fsSL https://raw.githubusercontent.com/SamNet-dev/hopguard/main/scripts/install.sh | sudo bash
```

The interactive installer:
1. Downloads the static `musl` binary to `/usr/local/bin/hopguard` and verifies `SHA256SUMS.txt` (or builds from local source if `Cargo.toml` is present; use `--upgrade` to update safely without touching `config.toml`).
2. Launches the built-in **`hopguard setup`** wizard — prompting for **[1] Exit**, **[2] Entry**, or **[3] Client (1-Server Mode)**, Direct/Reverse mode, **Built-in SOCKS5** or **Xray/AmneziaWG/Hysteria 2/MTProxyMax** presets, **Backup Exit IPs**, optional **custom transport ports** (if `8443`/`8080` are already in use), **Pool size (`1–16`)**, **Port-Hopping (`20000:20999/tcp`)**, and optional Telegram alerts with live port-conflict validation.
3. Backs up any existing `/etc/hopguard/config.toml` (`chmod 600`), opens required UFW ports automatically (including SOCKS5, forwards, reverse transports, and exact hop range), and never aborts on OpenVZ/LXC sysctl limits.
4. Installs hardened `hopguard.service` (`MemoryMax=512M`, `LogRateLimitBurst=200`), journald (`200M` / `7d`) & `logrotate` policies, verifies `systemctl is-active hopguard`, and prints your copy-pasteable `hg1://` pairing command.

To upgrade or uninstall cleanly:

```bash
curl -fsSL https://raw.githubusercontent.com/SamNet-dev/hopguard/main/scripts/install.sh | sudo bash -s -- --upgrade
curl -fsSL https://raw.githubusercontent.com/SamNet-dev/hopguard/main/scripts/install.sh | sudo bash -s -- --uninstall
```

---

## Interactive Setup Wizard (Zero Friction)

Already have the `hopguard` binary? Run the interactive wizard and choose **`[1] Exit`**, **`[2] Entry`**, or **`[3] Client (Single-Server Mode)`** — including an optional prompt to **customize the 4 tunnel transport ports (`8443/2053/8080/9443`)** if `8443` or `8080` is already used by `3x-ui` or `nginx`:

```bash
hopguard setup
```

![HopGuard Interactive Setup Wizard](docs/screenshots/01-setup-wizard.png)

---

## 2-Step Quickstart

### Option A: Dual-Server Setup (Exit + Entry)

#### 1. On the Exit (External Server)
```bash
hopguard init exit --host YOUR_EXIT_IP --forward 443:10443/tcp --forward 51820:51820/udp
hopguard tune --apply
hopguard service --config /etc/hopguard/config.toml --apply
```

> **Port already in use (`8443` / `8080`)?** Override any transport port cleanly with `--tls-port`, `--wss-port`, `--ws-port`, `--tcp-port` (or inside `hopguard setup`). Custom ports encode automatically into the `hg1://` token:
> ```bash
> hopguard init exit --host YOUR_EXIT_IP --tls-port 18443 --wss-port 12053 --ws-port 18080 --tcp-port 19443 --socks5-port 1080
> ```

Copy the printed `hg1://...` pairing token, then:

#### 2. On the Entry (Internal Server)
```bash
hopguard init entry --token "hg1://..."
hopguard tune --apply
hopguard service --config /etc/hopguard/config.toml --apply
```

### Option B: Single-Server Client Mode (1 Foreign VPS — No Domestic Relay Needed)

Only have **1 foreign VPS**? Initialize **Exit** with built-in proxies enabled, then run `hopguard client` straight on your **Windows PC, Linux desktop, or LAN/OpenWrt router** (downloads available on [Releases](https://github.com/SamNet-dev/hopguard/releases/latest)):

```bash
# 1. On your single foreign Exit VPS:
hopguard init exit --host YOUR_EXIT_IP --socks5-port 1080 --socks5-user sam --socks5-pass "STRONG_PASS" --pool-size 4

# 2. On Windows or Linux (binds local 127.0.0.1:1080 SOCKS5 & 127.0.0.1:8080 HTTP):
hopguard client "hg1://PASTE_EXIT_TOKEN_HERE"
# Windows .exe: hopguard-x86_64-pc-windows-msvc.exe client "hg1://PASTE_EXIT_TOKEN_HERE"

# Or share with phones on Wi-Fi / LAN and save config for reuse:
hopguard client "hg1://PASTE_EXIT_TOKEN_HERE" --bind 0.0.0.0 --save client.toml
```

> **Verify the link from Entry:** run `hopguard doctor` and `hopguard probe --config /etc/hopguard/config.toml` to verify all 4 transports (and detect any 6–10 packet graylist cutoffs) before routing user traffic.

![HopGuard Doctor and Sustained Probe Output](docs/screenshots/06-doctor-probe.png)

---

## Why HopGuard Is Best-in-Class

Most tunnel deployments in censored networks force admins to glue together a raw forwarder, fragile bash cron watchdogs, manual UFW/sysctl scripts, and separate proxy servers. **HopGuard replaces the entire stack in a single static Rust binary.**

<details>
<summary><strong>Click to expand: Full Comparison vs. Backhaul, Rathole, WaterWall, GOST, wstunnel, frp &amp; Chisel</strong></summary>

<br/>

| Capability | **HopGuard** | Backhaul | Rathole | WaterWall | GOST | wstunnel | frp | Chisel |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **4 Simultaneous Transports + Auto-Failover** | **Built-in** | Manual / scripts | Single per config | Manual JSON graph | Manual chaining | WS/H2 only | Single | WS/SSH only |
| **Non-ICMP 6–10 Packet Cutoff Detection** | **Built-in (24×1KB)** | No | No | No | No | No | No | No |
| **Deterministic HMAC-SHA256 Port-Hopping** | **Built-in** | No | No | No | Scripted only | No | No | No |
| **Multi-Exit Automatic Failover (`--backup-exit`)** | **Built-in** | No | No | Manual | Manual | No | No | No |
| **Direct + Reverse-Dial Modes in One Binary** | **Built-in** | Reverse focus | Reverse only | Manual | Manual | Yes | Reverse only | Yes |
| **Built-in Auth SOCKS5 + HTTP `CONNECT` + SSRF Guard** | **Built-in** | No | No | Complex | Yes | Yes | Plugin | SOCKS5 only |
| **Cloudflare CDN Custom WS `Host:` Header** | **Built-in (`--ws-host`)** | Yes | No | Yes | Yes | Yes | Partial | Header flag |
| **Zero-Downtime `SIGHUP` Hot-Reload** | **Built-in** | No | Yes | No | Reload API | No | Reload cmd | No |
| **Per-IP Conn Cap + Per-Conn Rate + Daily Quota** | **Built-in (`[limits]`)** | No | No | No | Partial | No | Bandwidth | No |
| **Active-Probing HTTP 404 Decoy + WS Path Guard** | **Built-in** | No | No | Partial | No | Partial | No | No |
| **Terminal QR Codes (`hopguard qr`)** | **Built-in** | No | No | No | No | No | No | No |
| **3-Tab Live TUI + Embedded Web UI + Telegram Bot** | **All 3 Built-in** | External script | None | None | None | None | Basic Web | None |
| **6-Step `hopguard doctor` + `hopguard setup` Wizard** | **Built-in** | External script | None | None | None | None | None | None |
| **Built-in Log Rotation + Systemd/Journald Caps** | **Built-in** | External | External | External | External | External | Basic | None |

**What HopGuard gives you that other projects don't:**
- **vs. Backhaul:** Backhaul relies on external manager scripts (`BackhaulManager`) for TUI, alerts, and monitoring, has no automatic 4-transport failover, no non-ICMP sustained-flow graylist cutoff detection, no port-hopping, no multi-Exit failover, and no built-in SOCKS5/HTTP proxy.
- **vs. Rathole:** Rathole is lightweight and supports hot-reload, but locks each tunnel to one static transport/port with no DPI cutoff prober, no port-hopping, no multi-Exit failover, no built-in SOCKS5/HTTP proxy, and no TUI/Web/Telegram control plane.
- **vs. WaterWall:** WaterWall offers deep C++ low-level chaining, but requires complex hand-crafted JSON node graphs and ships no interactive setup wizard, no auto-scoring sustained prober, no TUI/Web dashboard, and no Telegram admin bot.
- **vs. GOST / wstunnel / frp / Chisel:** General-purpose tunneling tools lack DPI-specific 6–10 packet graylist cutoff detection, synchronized HMAC-SHA256 port-hopping, active-probe HTTP 404 decoys, one-token `hg1://` pairing, and a unified 3-tab TUI + Web Dashboard + Telegram control plane.

</details>

---

## Tunnel Modes, Built-in Proxies & Production Controls

HopGuard solves cross-border connectivity in **both** models — with or without external proxy software:

1. **Transparent Relay Mode (`--forward LISTEN:TARGET[/tcp|udp|both]`):** HopGuard does **not** force a client protocol — it carries your existing stack (`Xray` / `3x-ui`, `AmneziaWG 2.0`, `WireGuard`, `Hysteria 2`, `TrustTunnel`, `MTProxyMax`, SSH) over pooled, port-hopping authenticated links with zero inner config changes.
2. **Built-in Authenticated SOCKS5 & HTTP/HTTPS `CONNECT` Proxy (`--socks5-port 1080`, `--http-proxy-port 8081`):** No external proxy needed on Exit. Entry exposes authenticated SOCKS5 and/or HTTP `CONNECT` endpoints and dials public destinations from Exit with RFC 6890 SSRF blocking enabled by default:
   ```bash
   hopguard init exit --host YOUR_EXIT_IP \
     --socks5-port 1080 --socks5-user sam --socks5-pass "STRONG_PASS" \
     --http-proxy-port 8081 --http-proxy-user sam --http-proxy-pass "STRONG_PASS"
   # Print scannable phone QR codes on Entry:
   hopguard qr --config /etc/hopguard/config.toml --host YOUR_ENTRY_IP
   ```
3. **Cloudflare CDN / Domain-Fronted WebSockets (`--ws-host`):** Route `ws-mux` through Cloudflare (or Arvan/Gcore) by using your proxied domain as the Exit host:
   ```bash
   hopguard init exit --host cdn.yourdomain.com --ws-host cdn.yourdomain.com --forward 443:10443/tcp
   ```
   Only `ws-mux` can cross a CDN (`wss` and `tcp-tls` insist on Exit's own certificate), and it does not encrypt by itself, so carry already-encrypted traffic such as Xray or WireGuard. See [the guide](docs/GUIDE.md#cloudflare-cdn--domain-fronted-websocket-host-header---ws-host).
4. **Multi-Exit Failover (`--backup-exit IP`):** Pass one or more `--backup-exit` hosts so Entry automatically migrates traffic to a healthy backup Exit if the primary server goes dark or gets blackholed:
   ```bash
   hopguard init exit --host PRIMARY_IP --backup-exit BACKUP_1_IP --backup-exit BACKUP_2_IP --forward 443:10443/tcp
   ```
5. **Reverse-Dial Mode (`--mode reverse`):** When firewalls or NAT block Entry → Exit connections, Exit actively dials out to Entry (`--entry-host YOUR_ENTRY_IP`):
   ```bash
   hopguard init exit --mode reverse --entry-host YOUR_ENTRY_IP --forward 443:10443/tcp
   ```
6. **Zero-Downtime Hot-Reload (`SIGHUP`) & Traffic Limits (`[limits]`):**
   - Edit `[[forwards]]` or `backup_exits` in `/etc/hopguard/config.toml` and run `sudo systemctl reload hopguard` (`kill -HUP`) — unchanged tunnels stay alive with zero dropped users.
   - Protect shared servers with `--max-conns-per-ip 32 --max-kbps-per-conn 4096 --max-daily-gb 100`.
7. **Single-Server Client Mode (1 Foreign VPS — No Domestic Relay Needed):**
   - Only have 1 foreign VPS? Run Exit with built-in proxies (`hopguard init exit --host YOUR_EXIT_IP --socks5-port 1080 --socks5-user sam --socks5-pass "STRONG_PASS"`) and connect straight from your PC, laptop, or OpenWrt/Linux router over HopGuard's encrypted TLS/WSS/Cloudflare/Port-Hopping tunnel:
     ```bash
     # Windows / Linux — binds 127.0.0.1:1080 (SOCKS5) & 127.0.0.1:8080 (HTTP):
     hopguard client "hg1://PASTE_EXIT_TOKEN_HERE"
     # Or share across your LAN / OpenWrt router:
     hopguard client "hg1://PASTE_EXIT_TOKEN_HERE" --bind 0.0.0.0 --save client.toml
     ```

---

## TUI & Web Dashboard

HopGuard ships two real-time control planes bound by default to `127.0.0.1:9090`:

### 3-Tab Terminal UI (`ratatui`)
```bash
hopguard ui
# or using the alias:
hopguard top --addr 127.0.0.1:9090
```
Provides a 3-tab live console showing active transport, pool health (`pool_healthy / pool_size`), active hop port, Built-in SOCKS5 status, backup Exits, RTT & TX/RX sparklines, per-transport probe scores, forward rules, and live event logs with keyboard shortcuts (`[p]` Probe, `[s]` Switch, `[r]` Rotate, `[t]` Pairing Token, `[?]` Help).

| Overview (`[1]`) | Forwards, SOCKS5 & Diagnostics (`[2]`) |
| :---: | :---: |
| ![TUI Overview](docs/screenshots/02-tui-overview.png) | ![TUI Forwards and Diagnostics](docs/screenshots/03-tui-transports.png) |

| Live Event & Failover Log (`[3]`) | Pairing Token Modal (`[t]`) |
| :---: | :---: |
| ![TUI Event Log](docs/screenshots/04-tui-logs.png) | ![TUI Pairing Token Modal](docs/screenshots/05-tui-token-modal.png) |

### Embedded Web Dashboard & REST API
Open `http://127.0.0.1:9090/` locally, or forward it securely over SSH from your workstation:

```bash
ssh -L 9090:127.0.0.1:9090 root@YOUR_SERVER_IP
```

![HopGuard Embedded Web Dashboard](docs/screenshots/07-web-dashboard.png)

| Endpoint | Method | Purpose |
| :--- | :---: | :--- |
| `/` | `GET` | Embedded live Web Dashboard (`webui.html`) |
| `/health` | `GET` | Liveness check (`{"status":"ok"}`) |
| `/status` | `GET` | Full JSON `StatusSnapshot` (active transport, pool state, `port_hop_active`, probe scores, RTT/rate history, counters) |
| `/metrics` | `GET` | Prometheus text exposition (`text/plain; version=0.0.4`) |
| `/api/probe` | `POST` | Trigger immediate sustained-flow probe across all transports *(Entry node)* |
| `/api/switch` | `POST` | Switch transport (`{"transport":"wss"}` or `{}` for best score) *(Entry node)* |
| `/api/rotate` | `POST` | Rotate active tunnel pool sessions *(Entry node)* |

---

## Telegram Admin Bot

Pass `--telegram-token` and `--telegram-chat-id` during `init` (or configure `[alerts]` in `/etc/hopguard/config.toml`) to receive automatic failover alerts and manage the tunnel from Telegram:

| Command | Action |
| :--- | :--- |
| `/status` | Reports node role, active transport & port, pool health, uptime, active/total connections, TX/RX bytes, and failovers |
| `/probe` | Runs a live sustained-flow probe across all transports and returns the scored table *(Entry node)* |
| `/switch [transport]` | Switches to `tcp-tls`, `wss`, `ws-mux`, `tcp-mux`, or auto-selects the healthiest link *(Entry node)* |
| `/rotate` | Rotates active pooled tunnel sessions *(Entry node)* |
| `/token` | Prints the `hg1://...` pairing token for onboarding another Entry node |

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `hopguard setup [--output PATH] [--no-apply]` | Interactive guided wizard for Exit/Entry, SOCKS5, relay presets, live port checks, and service install (alias: `wizard`) |
| `hopguard init exit [--host IP] [--mode direct\|reverse] [--entry-host IP] [--backup-exit IP]... [--forward SPEC]... [--tls-port PORT --wss-port PORT --ws-port PORT --tcp-port PORT] [--socks5-port PORT --socks5-user U --socks5-pass P] [--http-proxy-port PORT --http-proxy-user U --http-proxy-pass P] [--sni DOMAIN] [--ws-host DOMAIN] [--max-conns N] [--max-conns-per-ip N] [--max-kbps-per-conn KBPS] [--max-daily-gb GB] [--pool-size N] [--split-send-kib KIB] [--port-hop] [--hop-base-port PORT] [--hop-span SPAN] [--hop-interval SECS] [--metrics-addr ADDR] [--telegram-token TOK --telegram-chat-id ID] [--output PATH] [--dry-run]` | Generate Exit (External Server) config and `hg1://` pairing token |
| `hopguard init entry --token <hg1://...> [--backup-exit IP]... [--pool-size N] [--split-send-kib KIB] [--max-conns N] [--max-conns-per-ip N] [--max-kbps-per-conn KBPS] [--max-daily-gb GB] [--metrics-addr ADDR] [--telegram-token TOK --telegram-chat-id ID] [--output PATH] [--dry-run]` | Generate Entry (Internal Server) config from `hg1://` pairing token |
| `hopguard [--log-file PATH --log-max-mb 10 --log-max-files 5] run --config <PATH>` | Run the HopGuard daemon (`entry` or `exit`; supports `SIGHUP` zero-downtime hot-reload) |
| `hopguard client <hg1://...> [--socks5-port 1080] [--http-proxy-port 8080] [--bind 127.0.0.1] [--pool-size N] [--split-send-kib KIB] [--keep-forwards] [--save PATH] [--dry-run]` | Single-Server Client Mode: connect PC/laptop/router directly to 1 Exit VPS without a 2nd relay server (alias: `connect`) |
| `hopguard qr [--config PATH] [--host ENTRY_IP]` | Print shareable `socks5://` / `http://` client URIs and scannable terminal QR codes |
| `hopguard ui [--addr 127.0.0.1:9090]` | Launch 3-tab `ratatui` TUI connected to metrics endpoint (alias: `top`) |
| `hopguard doctor [--config PATH \| --token hg1://...]` | Run 6-step automated config, clock, BBR, local port-conflict, and cutoff diagnostics |
| `hopguard probe [--config PATH \| --token hg1://...]` | Run a non-ICMP sustained-flow probe across all configured transports |
| `hopguard token [--config PATH] [--host IP] [--entry-host IP]` | Print the `hg1://` pairing token from an existing config |
| `hopguard status [--addr 127.0.0.1:9090]` | Fetch and print JSON `StatusSnapshot` from the metrics endpoint |
| `hopguard tune [--apply]` | Print or apply `/etc/sysctl.d/99-hopguard.conf` (BBR, `fq`, 16 MB buffers, TFO, MTU probing) |
| `hopguard service [--config PATH] [--bin PATH] [--apply]` | Print or install hardened `hopguard.service` (`ExecReload=HUP`, `MemoryMax=512M`) + journald & `logrotate` drop-ins |

---

## Prometheus Metrics

Scrape `http://127.0.0.1:9090/metrics`:

```prometheus
hopguard_active_conns                     # gauge   - Current active forwarded connections
hopguard_total_conns                      # counter - Total forwarded connections handled
hopguard_bytes_tx                         # counter - Total bytes transmitted through tunnel
hopguard_bytes_rx                         # counter - Total bytes received through tunnel
hopguard_failovers_total                  # counter - Total automatic transport failovers
hopguard_probes_ok                        # counter - Successful sustained-flow probes
hopguard_probes_fail                      # counter - Failed sustained-flow probes
hopguard_pool_healthy                     # gauge   - Healthy parallel sessions in active tunnel pool
hopguard_transport_score{transport,port}  # gauge   - Latest 0-100 probe score per transport
```

---

## Full Operations Guide

See **[docs/GUIDE.md](docs/GUIDE.md)** for a 3-minute step-by-step walkthrough and production recipes:
- Step-by-step **Exit (External)** + **Entry (Internal)** deployment
- Pairing with **Xray / 3x-ui** (`VLESS + REALITY / XHTTP`)
- Pairing with UDP stacks (**AmneziaWG 2.0**, **WireGuard**, **Hysteria 2**, **TrustTunnel** HTTP/3)
- Pairing with **MTProxyMax**
- Tuning **Pool Size (`pool.size`)** and **Deterministic Port-Hopping (`port_hop`)** for strict DPI & 6-packet cutoffs
- Running **`hopguard doctor`** and interpreting cutoff diagnostics
- Using the **3-tab TUI**, **Web Dashboard via SSH tunnel**, **Telegram Admin Bot**, and security hardening

---

<div align="center">
Built by <strong>SamNet Technologies</strong> • Licensed under the <a href="LICENSE">Apache License 2.0</a> (attribution to <strong>SamNet Technologies</strong> required on all copies and forks)
</div>
