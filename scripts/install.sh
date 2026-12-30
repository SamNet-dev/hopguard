#!/usr/bin/env bash
set -euo pipefail

INSTALL_BIN="/usr/local/bin/hopguard"
CONFIG_DIR="/etc/hopguard"
CONFIG_FILE="${CONFIG_DIR}/config.toml"
SERVICE_FILE="/etc/systemd/system/hopguard.service"
SYSCTL_FILE="/etc/sysctl.d/99-hopguard.conf"
JOURNALD_DROPIN="/etc/systemd/journald.conf.d/99-hopguard.conf"
LOGROTATE_FILE="/etc/logrotate.d/hopguard"
REPO="${HOPGUARD_REPO:-SamNet-dev/hopguard}"

ACTION="install"
ASSUME_YES="false"

# Non-interactive CLI options
OPT_ROLE=""
OPT_MODE="direct"
OPT_HOST=""
OPT_ENTRY_HOST=""
OPT_BACKUP_EXITS=()
OPT_SOCKS5_PORT=""
OPT_SOCKS5_USER=""
OPT_SOCKS5_PASS=""
OPT_HTTP_PROXY_PORT=""
OPT_HTTP_PROXY_USER=""
OPT_HTTP_PROXY_PASS=""
OPT_FORWARDS=()
OPT_TOKEN=""
OPT_SNI=""
OPT_WS_HOST=""
OPT_MAX_CONNS=""
OPT_MAX_CONNS_PER_IP=""
OPT_MAX_KBPS_PER_CONN=""
OPT_MAX_DAILY_GB=""
OPT_POOL_SIZE=""
OPT_SPLIT_SEND_KIB=""
OPT_PORT_HOP="false"
OPT_TG_TOKEN=""
OPT_TG_CHAT_ID=""

print_banner() {
  cat <<'EOF'
+----------------------------------------------------------------------+
|                                                                      |
|   _   _  ___  ____   ____ _   _   _    ____  ____                    |
|  | | | |/ _ \|  _ \ / ___| | | | / \  |  _ \|  _ \                   |
|  | |_| | | | | |_) | |  _| | | |/ _ \ | |_) | | | |                  |
|  |  _  | |_| |  __/| |_| | |_| / ___ \|  _ <| |_| |                  |
|  |_| |_|\___/|_|    \____|\___/_/   \_\_| \_\____/                   |
|                                                                      |
|        SamNet Technologies — Universal Dual-Hop Anti-Censorship      |
+----------------------------------------------------------------------+
EOF
}

usage() {
  cat <<'EOF'
Usage: sudo bash install.sh [OPTIONS]

Modes:
  (no --role)            Launch interactive `hopguard setup` wizard
  --upgrade              Upgrade binary cleanly and restart hopguard.service (keeps config.toml)
  --uninstall            Stop service and remove HopGuard binary, config, service, and sysctl profile

Non-Interactive Install Options:
  --role <exit|entry>    Node role (enables non-interactive mode)
  --mode <direct|reverse> Tunnel mode for Exit (default: direct)
  --host <IP_OR_DOMAIN>  Exit public IP or domain (Direct mode)
  --entry-host <HOST>    Entry public IP or domain (Reverse mode)
  --backup-exit <HOST>   Backup Exit IP/domain for multi-Exit failover (repeatable)
  --socks5-port <PORT>   Enable built-in SOCKS5 proxy on Entry (e.g. 1080)
  --socks5-user <USER>   SOCKS5 username (requires --socks5-pass)
  --socks5-pass <PASS>   SOCKS5 password (requires --socks5-user)
  --http-proxy-port <P>  Enable built-in HTTP/HTTPS CONNECT proxy on Entry (e.g. 8081)
  --http-proxy-user <U>  HTTP proxy username (requires --http-proxy-pass)
  --http-proxy-pass <P>  HTTP proxy password (requires --http-proxy-user)
  --forward <SPEC>       Forward rule LISTEN:TARGET[/tcp|udp|both] (repeatable; default 443:10443/tcp)
  --token <hg1://...>    Pairing token from Exit server (required for --role entry)
  --sni <DOMAIN>         Override TLS/WSS SNI domain (Exit)
  --ws-host <DOMAIN>     Custom HTTP Host header for ws-mux/wss (CDNs: ws-mux only)
  --max-conns <N>        Max concurrent client connections on Entry (default: 2048, 0 = unlimited)
  --max-conns-per-ip <N> Max concurrent connections per client IP (0 = unlimited)
  --max-kbps-per-conn <K> Max throughput per connection in KiB/s (0 = unlimited)
  --max-daily-gb <GB>    Max daily UTC bandwidth quota in GiB (0 = unlimited)
  --pool-size <1-16>     Parallel mux sessions per transport (default: 2)
  --split-send-kib <1-64> Largest tunnel frame this node sends, in KiB (default: 16)
  --port-hop             Enable deterministic port-hopping (Direct Exit only)
  --telegram-token <TOK> Optional Telegram Admin Bot token
  --telegram-chat-id <ID> Optional Telegram Admin Chat ID

General Options:
  -y, --yes              Skip interactive confirmation prompts (for --uninstall)
  -h, --help             Show this help message
EOF
}

prompt() {
  local msg="$1"
  local var_name="$2"
  if [[ -t 0 ]]; then
    read -rp "${msg}" "${var_name}"
  elif [[ -e /dev/tty ]]; then
    read -rp "${msg}" "${var_name}" </dev/tty
  else
    read -rp "${msg}" "${var_name}"
  fi
}

require_arg() {
  local flag="$1"
  local remaining="$2"
  if [[ "${remaining}" -lt 2 ]]; then
    echo "[!] Missing value for ${flag}" >&2
    usage
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --uninstall)
      ACTION="uninstall"
      shift
      ;;
    --upgrade)
      ACTION="upgrade"
      shift
      ;;
    --role)
      require_arg "$1" "$#"
      OPT_ROLE="$2"
      shift 2
      ;;
    --mode)
      require_arg "$1" "$#"
      OPT_MODE="$2"
      shift 2
      ;;
    --host)
      require_arg "$1" "$#"
      OPT_HOST="$2"
      shift 2
      ;;
    --entry-host)
      require_arg "$1" "$#"
      OPT_ENTRY_HOST="$2"
      shift 2
      ;;
    --backup-exit)
      require_arg "$1" "$#"
      OPT_BACKUP_EXITS+=("$2")
      shift 2
      ;;
    --socks5-port)
      require_arg "$1" "$#"
      OPT_SOCKS5_PORT="$2"
      shift 2
      ;;
    --socks5-user)
      require_arg "$1" "$#"
      OPT_SOCKS5_USER="$2"
      shift 2
      ;;
    --socks5-pass)
      require_arg "$1" "$#"
      OPT_SOCKS5_PASS="$2"
      shift 2
      ;;
    --http-proxy-port)
      require_arg "$1" "$#"
      OPT_HTTP_PROXY_PORT="$2"
      shift 2
      ;;
    --http-proxy-user)
      require_arg "$1" "$#"
      OPT_HTTP_PROXY_USER="$2"
      shift 2
      ;;
    --http-proxy-pass)
      require_arg "$1" "$#"
      OPT_HTTP_PROXY_PASS="$2"
      shift 2
      ;;
    --forward)
      require_arg "$1" "$#"
      OPT_FORWARDS+=("$2")
      shift 2
      ;;
    --token)
      require_arg "$1" "$#"
      OPT_TOKEN="$2"
      shift 2
      ;;
    --sni)
      require_arg "$1" "$#"
      OPT_SNI="$2"
      shift 2
      ;;
    --ws-host)
      require_arg "$1" "$#"
      OPT_WS_HOST="$2"
      shift 2
      ;;
    --max-conns)
      require_arg "$1" "$#"
      OPT_MAX_CONNS="$2"
      shift 2
      ;;
    --max-conns-per-ip)
      require_arg "$1" "$#"
      OPT_MAX_CONNS_PER_IP="$2"
      shift 2
      ;;
    --max-kbps-per-conn)
      require_arg "$1" "$#"
      OPT_MAX_KBPS_PER_CONN="$2"
      shift 2
      ;;
    --max-daily-gb)
      require_arg "$1" "$#"
      OPT_MAX_DAILY_GB="$2"
      shift 2
      ;;
    --pool-size)
      require_arg "$1" "$#"
      OPT_POOL_SIZE="$2"
      shift 2
      ;;
    --split-send-kib)
      require_arg "$1" "$#"
      OPT_SPLIT_SEND_KIB="$2"
      shift 2
      ;;
    --port-hop)
      OPT_PORT_HOP="true"
      shift
      ;;
    --telegram-token)
      require_arg "$1" "$#"
      OPT_TG_TOKEN="$2"
      shift 2
      ;;
    --telegram-chat-id)
      require_arg "$1" "$#"
      OPT_TG_CHAT_ID="$2"
      shift 2
      ;;
    -y|--yes)
      ASSUME_YES="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[!] Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

print_banner

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[!] Please run as root (e.g. sudo bash scripts/install.sh)" >&2
  exit 1
fi

do_uninstall() {
  echo ""
  echo "The following HopGuard components will be removed:"
  echo "  - systemd service:  ${SERVICE_FILE} (stopped & disabled)"
  echo "  - journald drop-in: ${JOURNALD_DROPIN}"
  echo "  - logrotate config: ${LOGROTATE_FILE}"
  echo "  - sysctl profile:   ${SYSCTL_FILE}"
  echo "  - config dir:       ${CONFIG_DIR}"
  echo "  - binary:           ${INSTALL_BIN}"
  echo ""

  if [[ "${ASSUME_YES}" != "true" ]]; then
    local confirm=""
    prompt "Proceed with uninstall? [y/N]: " confirm
    case "${confirm}" in
      y|Y|yes|YES) ;;
      *)
        echo "[*] Uninstall cancelled."
        exit 0
        ;;
    esac
  fi

  if command -v systemctl >/dev/null 2>&1; then
    if systemctl list-unit-files 2>/dev/null | grep -q "^hopguard\.service"; then
      echo "[*] Stopping and disabling hopguard.service..."
      systemctl stop hopguard.service >/dev/null 2>&1 || true
      systemctl disable hopguard.service >/dev/null 2>&1 || true
    fi
  fi

  if [[ -f "${SERVICE_FILE}" ]]; then
    rm -f "${SERVICE_FILE}"
    echo "[+] Removed ${SERVICE_FILE}"
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
  fi

  if [[ -f "${JOURNALD_DROPIN}" ]]; then
    rm -f "${JOURNALD_DROPIN}"
    echo "[+] Removed ${JOURNALD_DROPIN}"
  fi

  if [[ -f "${LOGROTATE_FILE}" ]]; then
    rm -f "${LOGROTATE_FILE}"
    echo "[+] Removed ${LOGROTATE_FILE}"
  fi

  if [[ -f "${SYSCTL_FILE}" ]]; then
    rm -f "${SYSCTL_FILE}"
    echo "[+] Removed ${SYSCTL_FILE}"
    if command -v sysctl >/dev/null 2>&1; then
      sysctl --system >/dev/null 2>&1 || true
    fi
  fi

  if [[ -d "${CONFIG_DIR}" ]]; then
    rm -rf "${CONFIG_DIR}"
    echo "[+] Removed ${CONFIG_DIR}"
  fi

  if [[ -f "${INSTALL_BIN}" ]]; then
    rm -f "${INSTALL_BIN}"
    echo "[+] Removed ${INSTALL_BIN}"
  fi

  echo ""
  echo "[+] HopGuard has been uninstalled."
}

if [[ "${ACTION}" == "uninstall" ]]; then
  do_uninstall
  exit 0
fi

# Verify curl is available up front when not building from a local Rust checkout
if ! (command -v cargo >/dev/null 2>&1 && [[ -f "Cargo.toml" ]]); then
  if ! command -v curl >/dev/null 2>&1; then
    echo "[!] curl is required to download HopGuard releases." >&2
    echo "    Install curl first (e.g. apt-get update && apt-get install -y curl, or dnf/yum install -y curl)." >&2
    exit 1
  fi
fi

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
  aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
  *)
    echo "[!] Unsupported architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

install_binary() {
  local force_download="$1"
  if [[ ! -x "${INSTALL_BIN}" ]] || [[ "${force_download}" == "true" ]] || [[ "${HOPGUARD_FORCE_INSTALL:-0}" == "1" ]]; then
    if command -v cargo >/dev/null 2>&1 && [[ -f "Cargo.toml" ]]; then
      echo "[*] Building hopguard from local source..."
      cargo build --release --locked
      install -m 0755 target/release/hopguard "${INSTALL_BIN}"
    else
      if ! command -v curl >/dev/null 2>&1; then
        echo "[!] curl is required to download HopGuard." >&2
        exit 1
      fi
      local base_url="https://github.com/${REPO}/releases/latest/download"
      local url="${base_url}/hopguard-${TARGET}"
      local sums_url="${base_url}/SHA256SUMS.txt"
      echo "[*] Downloading hopguard (${TARGET}) from ${url}..."
      local tmp_dir=""
      tmp_dir="$(mktemp -d)"
      trap 'rm -rf "${tmp_dir:-}"' EXIT
      curl -fsSL "${url}" -o "${tmp_dir}/hopguard-${TARGET}"
      curl -fsSL "${sums_url}" -o "${tmp_dir}/SHA256SUMS.txt"
      if command -v sha256sum >/dev/null 2>&1; then
        grep -E "[[:space:]]hopguard-${TARGET}$" "${tmp_dir}/SHA256SUMS.txt" > "${tmp_dir}/target.sha256" || true
        if [[ ! -s "${tmp_dir}/target.sha256" ]]; then
          echo "[!] Missing checksum entry for hopguard-${TARGET} in SHA256SUMS.txt" >&2
          exit 1
        fi
        (cd "${tmp_dir}" && sha256sum -c target.sha256)
      else
        echo "[!] Warning: sha256sum is not available; skipping SHA256 verification of downloaded binary." >&2
      fi
      install -m 0755 "${tmp_dir}/hopguard-${TARGET}" "${INSTALL_BIN}"
      rm -rf "${tmp_dir}"
      trap - EXIT
    fi
    echo "[+] Installed binary to ${INSTALL_BIN}"
  else
    echo "[*] Using existing binary at ${INSTALL_BIN}"
  fi
}

verify_service_active() {
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "[!] systemctl not found; cannot verify service status." >&2
    return 0
  fi
  sleep 1
  if ! systemctl is-active --quiet hopguard; then
    echo "" >&2
    echo "[!] ERROR: hopguard.service failed to stay active!" >&2
    echo "[!] Recent logs (journalctl -u hopguard -n 30 --no-pager):" >&2
    journalctl -u hopguard -n 30 --no-pager >&2 || true
    exit 1
  fi
  echo "[+] Verified hopguard.service is active and running."
}

if [[ "${ACTION}" == "upgrade" ]]; then
  echo "[*] Upgrading HopGuard binary (existing ${CONFIG_FILE} will NOT be modified)..."
  install_binary "true"
  echo "[*] Installed version: $("${INSTALL_BIN}" --version 2>/dev/null || echo unknown)"
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet hopguard.service; then
    echo "[*] Restarting active hopguard.service..."
    systemctl restart hopguard.service
    verify_service_active
  else
    echo "[*] hopguard.service is not currently active; binary upgraded without starting service."
  fi
  echo "[+] Upgrade complete."
  exit 0
fi

install_binary "false"

mkdir -p "${CONFIG_DIR}"
chmod 700 "${CONFIG_DIR}"

ufw_is_active() {
  command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"
}

ufw_allow_rule() {
  local rule="$1"
  if ufw allow "${rule}" >/dev/null 2>&1; then
    echo "    ufw allow ${rule}"
  else
    echo "    [!] ufw allow ${rule} skipped/failed; continuing"
  fi
}

ufw_open_port() {
  local port="$1"
  local proto="$2"
  case "${proto}" in
    tcp)
      ufw_allow_rule "${port}/tcp"
      ;;
    udp)
      ufw_allow_rule "${port}/udp"
      ;;
    both)
      ufw_allow_rule "${port}/tcp"
      ufw_allow_rule "${port}/udp"
      ;;
  esac
}

get_top_toml_string() {
  local cfg="$1"
  local key="$2"
  awk -v k="${key}" '
    {
      line = $0
      sub(/#.*/, "", line)
      gsub(/^[ \t]+|[ \t]+$/, "", line)
      if (line ~ /^\[/) { exit }
      if (line ~ ("^" k "[ \t]*=")) {
        sub("^" k "[ \t]*=[ \t]*", "", line)
        gsub(/^"|"$/, "", line)
        print line
        exit
      }
    }
  ' "${cfg}"
}

open_ufw_transports() {
  local cfg="$1"
  local in_tr=0
  local port=""

  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%%#*}"
    line="$(printf '%s\n' "${line}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [[ "${line}" == "[[transports]]" ]]; then
      if [[ "${in_tr}" -eq 1 && -n "${port}" && "${port}" != "0" ]]; then
        ufw_open_port "${port}" tcp
      fi
      in_tr=1
      port=""
      continue
    fi
    if [[ "${line}" == \[* ]]; then
      if [[ "${in_tr}" -eq 1 && -n "${port}" && "${port}" != "0" ]]; then
        ufw_open_port "${port}" tcp
      fi
      in_tr=0
      continue
    fi
    if [[ "${in_tr}" -eq 1 && "${line}" =~ ^port[[:space:]]*=[[:space:]]*([0-9]+) ]]; then
      port="${BASH_REMATCH[1]}"
    fi
  done < "${cfg}"

  if [[ "${in_tr}" -eq 1 && -n "${port}" && "${port}" != "0" ]]; then
    ufw_open_port "${port}" tcp
  fi
}

open_ufw_forwards() {
  local cfg="$1"
  local in_fwd=0
  local port=""
  local proto="tcp"

  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%%#*}"
    line="$(printf '%s\n' "${line}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [[ "${line}" == "[[forwards]]" ]]; then
      if [[ "${in_fwd}" -eq 1 && -n "${port}" && "${port}" != "0" ]]; then
        ufw_open_port "${port}" "${proto}"
      fi
      in_fwd=1
      port=""
      proto="tcp"
      continue
    fi
    if [[ "${line}" == \[* ]]; then
      if [[ "${in_fwd}" -eq 1 && -n "${port}" && "${port}" != "0" ]]; then
        ufw_open_port "${port}" "${proto}"
      fi
      in_fwd=0
      continue
    fi
    if [[ "${in_fwd}" -eq 1 ]]; then
      if [[ "${line}" =~ ^listen_port[[:space:]]*=[[:space:]]*([0-9]+) ]]; then
        port="${BASH_REMATCH[1]}"
      elif [[ "${line}" =~ ^proto[[:space:]]*=[[:space:]]*\"([^\"]+)\" ]]; then
        proto="${BASH_REMATCH[1]}"
      fi
    fi
  done < "${cfg}"

  if [[ "${in_fwd}" -eq 1 && -n "${port}" && "${port}" != "0" ]]; then
    ufw_open_port "${port}" "${proto}"
  fi
}

open_ufw_socks5() {
  local cfg="$1"
  local in_s5=0
  local enabled="false"
  local port="1080"

  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%%#*}"
    line="$(printf '%s\n' "${line}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [[ "${line}" == "[socks5]" ]]; then
      in_s5=1
      continue
    fi
    if [[ "${line}" == \[* ]]; then
      in_s5=0
      continue
    fi
    if [[ "${in_s5}" -eq 1 ]]; then
      if [[ "${line}" =~ ^enabled[[:space:]]*=[[:space:]]*(true|false) ]]; then
        enabled="${BASH_REMATCH[1]}"
      elif [[ "${line}" =~ ^listen_port[[:space:]]*=[[:space:]]*([0-9]+) ]]; then
        port="${BASH_REMATCH[1]}"
      fi
    fi
  done < "${cfg}"

  if [[ "${enabled}" == "true" && -n "${port}" && "${port}" != "0" ]]; then
    ufw_allow_rule "${port}/tcp"
  fi
}

open_ufw_http_proxy() {
  local cfg="$1"
  local in_hp=0
  local enabled="false"
  local port="8081"

  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%%#*}"
    line="$(printf '%s\n' "${line}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [[ "${line}" == "[http_proxy]" ]]; then
      in_hp=1
      continue
    fi
    if [[ "${line}" == \[* ]]; then
      in_hp=0
      continue
    fi
    if [[ "${in_hp}" -eq 1 ]]; then
      if [[ "${line}" =~ ^enabled[[:space:]]*=[[:space:]]*(true|false) ]]; then
        enabled="${BASH_REMATCH[1]}"
      elif [[ "${line}" =~ ^listen_port[[:space:]]*=[[:space:]]*([0-9]+) ]]; then
        port="${BASH_REMATCH[1]}"
      fi
    fi
  done < "${cfg}"

  if [[ "${enabled}" == "true" && -n "${port}" && "${port}" != "0" ]]; then
    ufw_allow_rule "${port}/tcp"
  fi
}

open_ufw_port_hop() {
  local cfg="$1"
  local in_ph=0
  local enabled="false"
  local base_port="20000"
  local span="1000"

  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%%#*}"
    line="$(printf '%s\n' "${line}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [[ "${line}" == "[port_hop]" ]]; then
      in_ph=1
      continue
    fi
    if [[ "${line}" == \[* ]]; then
      in_ph=0
      continue
    fi
    if [[ "${in_ph}" -eq 1 ]]; then
      if [[ "${line}" =~ ^enabled[[:space:]]*=[[:space:]]*(true|false) ]]; then
        enabled="${BASH_REMATCH[1]}"
      elif [[ "${line}" =~ ^base_port[[:space:]]*=[[:space:]]*([0-9]+) ]]; then
        base_port="${BASH_REMATCH[1]}"
      elif [[ "${line}" =~ ^span[[:space:]]*=[[:space:]]*([0-9]+) ]]; then
        span="${BASH_REMATCH[1]}"
      fi
    fi
  done < "${cfg}"

  if [[ "${enabled}" == "true" && "${base_port}" -gt 0 && "${span}" -ge 2 ]]; then
    local end_port=$((base_port + span - 1))
    echo "[*] Opening Deterministic Port-Hopping range (${base_port}:${end_port}/tcp)..."
    ufw_allow_rule "${base_port}:${end_port}/tcp"
  fi
}

configure_ufw_from_config() {
  local cfg="$1"
  local role="$2"
  local mode="$3"

  if ! ufw_is_active; then
    return 0
  fi

  echo ""
  if [[ "${role}" == "exit" ]]; then
    if [[ "${mode}" == "reverse" ]]; then
      echo "[*] UFW is active — Reverse Exit dials Entry outbound; no inbound ports required on Exit."
    else
      echo "[*] UFW is active — opening Direct Exit transport ports from ${cfg}..."
      open_ufw_transports "${cfg}"
      open_ufw_port_hop "${cfg}"
    fi
  elif [[ "${role}" == "entry" ]]; then
    case "$(get_top_toml_string "${cfg}" "bind_ip")" in
      127.*|::1|"[::1]")
        echo "[*] UFW is active — this node only listens on this machine; no ports opened."
        return 0
        ;;
    esac
    echo "[*] UFW is active — opening Entry ports from ${cfg}..."
    open_ufw_forwards "${cfg}"
    open_ufw_socks5 "${cfg}"
    open_ufw_http_proxy "${cfg}"
    if [[ "${mode}" == "reverse" ]]; then
      echo "[*] Reverse mode Entry — opening reverse transport ports for Exit dial-in..."
      open_ufw_transports "${cfg}"
    fi
  fi
}

backup_config_if_exists() {
  if [[ -f "${CONFIG_FILE}" ]]; then
    local ts=""
    ts="$(date +%s)"
    local backup="${CONFIG_FILE}.bak.${ts}"
    install -m 0600 "${CONFIG_FILE}" "${backup}"
    echo "[*] Backed up existing config to ${backup}"
  fi
}

ROLE_NAME=""
MODE_NAME="direct"

if [[ -z "${OPT_ROLE}" ]]; then
  # Interactive mode: delegate to HopGuard's built-in Rust setup wizard
  echo ""
  echo "[*] Launching interactive HopGuard setup wizard..."
  if [[ -t 0 ]]; then
    "${INSTALL_BIN}" setup --output "${CONFIG_FILE}" --no-apply
  elif [[ -e /dev/tty ]]; then
    "${INSTALL_BIN}" setup --output "${CONFIG_FILE}" --no-apply </dev/tty
  else
    echo "[!] No interactive TTY available. Pass --role exit|entry with CLI flags (see --help)." >&2
    exit 1
  fi
  chmod 600 "${CONFIG_FILE}"
  ROLE_NAME="$(get_top_toml_string "${CONFIG_FILE}" "role")"
  MODE_NAME="$(get_top_toml_string "${CONFIG_FILE}" "mode")"
  MODE_NAME="${MODE_NAME:-direct}"
else
  # Non-interactive mode via CLI flags
  ROLE_LOWER="$(printf '%s' "${OPT_ROLE}" | tr '[:upper:]' '[:lower:]')"
  case "${ROLE_LOWER}" in
    exit|external)
      ROLE_NAME="exit"
      MODE_NAME="$(printf '%s' "${OPT_MODE}" | tr '[:upper:]' '[:lower:]')"
      INIT_CMD=("${INSTALL_BIN}" init exit --mode "${MODE_NAME}" --output "${CONFIG_FILE}")
      if [[ -n "${OPT_HOST}" ]]; then
        INIT_CMD+=(--host "${OPT_HOST}")
      elif [[ "${MODE_NAME}" == "direct" ]]; then
        # Auto-detect public IPv4 if --host omitted in direct mode
        if command -v curl >/dev/null 2>&1; then
          DETECTED_IP="$(curl -fsS -4 --max-time 5 https://api.ipify.org 2>/dev/null || curl -fsS -4 --max-time 5 https://ifconfig.me 2>/dev/null || true)"
          if [[ "${DETECTED_IP}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            OPT_HOST="${DETECTED_IP}"
            INIT_CMD+=(--host "${OPT_HOST}")
          fi
        fi
        if [[ -z "${OPT_HOST}" ]]; then
          echo "[!] --host <PUBLIC_IP_OR_DOMAIN> is required for --role exit in direct mode." >&2
          exit 1
        fi
      fi
      if [[ -n "${OPT_ENTRY_HOST}" ]]; then
        INIT_CMD+=(--entry-host "${OPT_ENTRY_HOST}")
      fi
      if [[ "${#OPT_BACKUP_EXITS[@]}" -gt 0 ]]; then
        for b in "${OPT_BACKUP_EXITS[@]}"; do
          INIT_CMD+=(--backup-exit "${b}")
        done
      fi
      if [[ -n "${OPT_SOCKS5_PORT}" ]]; then
        INIT_CMD+=(--socks5-port "${OPT_SOCKS5_PORT}")
      fi
      if [[ -n "${OPT_SOCKS5_USER}" ]]; then
        INIT_CMD+=(--socks5-user "${OPT_SOCKS5_USER}")
      fi
      if [[ -n "${OPT_SOCKS5_PASS}" ]]; then
        INIT_CMD+=(--socks5-pass "${OPT_SOCKS5_PASS}")
      fi
      if [[ -n "${OPT_HTTP_PROXY_PORT}" ]]; then
        INIT_CMD+=(--http-proxy-port "${OPT_HTTP_PROXY_PORT}")
      fi
      if [[ -n "${OPT_HTTP_PROXY_USER}" ]]; then
        INIT_CMD+=(--http-proxy-user "${OPT_HTTP_PROXY_USER}")
      fi
      if [[ -n "${OPT_HTTP_PROXY_PASS}" ]]; then
        INIT_CMD+=(--http-proxy-pass "${OPT_HTTP_PROXY_PASS}")
      fi
      if [[ "${#OPT_FORWARDS[@]}" -gt 0 ]]; then
        for f in "${OPT_FORWARDS[@]}"; do
          INIT_CMD+=(--forward "${f}")
        done
      elif [[ -z "${OPT_SOCKS5_PORT}" && -z "${OPT_HTTP_PROXY_PORT}" ]]; then
        INIT_CMD+=(--forward "443:10443/tcp")
      fi
      if [[ -n "${OPT_SNI}" ]]; then
        INIT_CMD+=(--sni "${OPT_SNI}")
      fi
      if [[ -n "${OPT_WS_HOST}" ]]; then
        INIT_CMD+=(--ws-host "${OPT_WS_HOST}")
      fi
      if [[ -n "${OPT_MAX_CONNS}" ]]; then
        INIT_CMD+=(--max-conns "${OPT_MAX_CONNS}")
      fi
      if [[ -n "${OPT_MAX_CONNS_PER_IP}" ]]; then
        INIT_CMD+=(--max-conns-per-ip "${OPT_MAX_CONNS_PER_IP}")
      fi
      if [[ -n "${OPT_MAX_KBPS_PER_CONN}" ]]; then
        INIT_CMD+=(--max-kbps-per-conn "${OPT_MAX_KBPS_PER_CONN}")
      fi
      if [[ -n "${OPT_MAX_DAILY_GB}" ]]; then
        INIT_CMD+=(--max-daily-gb "${OPT_MAX_DAILY_GB}")
      fi
      if [[ -n "${OPT_POOL_SIZE}" ]]; then
        INIT_CMD+=(--pool-size "${OPT_POOL_SIZE}")
      fi
      if [[ -n "${OPT_SPLIT_SEND_KIB}" ]]; then
        INIT_CMD+=(--split-send-kib "${OPT_SPLIT_SEND_KIB}")
      fi
      if [[ "${OPT_PORT_HOP}" == "true" ]]; then
        INIT_CMD+=(--port-hop)
      fi
      if [[ -n "${OPT_TG_TOKEN}" ]]; then
        INIT_CMD+=(--telegram-token "${OPT_TG_TOKEN}")
      fi
      if [[ -n "${OPT_TG_CHAT_ID}" ]]; then
        INIT_CMD+=(--telegram-chat-id "${OPT_TG_CHAT_ID}")
      fi

      backup_config_if_exists
      echo ""
      "${INIT_CMD[@]}"
      chmod 600 "${CONFIG_FILE}"
      ;;
    entry|internal)
      ROLE_NAME="entry"
      if [[ -z "${OPT_TOKEN}" ]]; then
        echo "[!] --token \"hg1://...\" is required for --role entry." >&2
        exit 1
      fi
      INIT_CMD=("${INSTALL_BIN}" init entry --token "${OPT_TOKEN}" --output "${CONFIG_FILE}")
      if [[ "${#OPT_BACKUP_EXITS[@]}" -gt 0 ]]; then
        for b in "${OPT_BACKUP_EXITS[@]}"; do
          INIT_CMD+=(--backup-exit "${b}")
        done
      fi
      if [[ -n "${OPT_POOL_SIZE}" ]]; then
        INIT_CMD+=(--pool-size "${OPT_POOL_SIZE}")
      fi
      if [[ -n "${OPT_SPLIT_SEND_KIB}" ]]; then
        INIT_CMD+=(--split-send-kib "${OPT_SPLIT_SEND_KIB}")
      fi
      if [[ -n "${OPT_MAX_CONNS}" ]]; then
        INIT_CMD+=(--max-conns "${OPT_MAX_CONNS}")
      fi
      if [[ -n "${OPT_MAX_CONNS_PER_IP}" ]]; then
        INIT_CMD+=(--max-conns-per-ip "${OPT_MAX_CONNS_PER_IP}")
      fi
      if [[ -n "${OPT_MAX_KBPS_PER_CONN}" ]]; then
        INIT_CMD+=(--max-kbps-per-conn "${OPT_MAX_KBPS_PER_CONN}")
      fi
      if [[ -n "${OPT_MAX_DAILY_GB}" ]]; then
        INIT_CMD+=(--max-daily-gb "${OPT_MAX_DAILY_GB}")
      fi
      if [[ -n "${OPT_TG_TOKEN}" ]]; then
        INIT_CMD+=(--telegram-token "${OPT_TG_TOKEN}")
      fi
      if [[ -n "${OPT_TG_CHAT_ID}" ]]; then
        INIT_CMD+=(--telegram-chat-id "${OPT_TG_CHAT_ID}")
      fi

      backup_config_if_exists
      echo ""
      "${INIT_CMD[@]}"
      chmod 600 "${CONFIG_FILE}"
      MODE_NAME="$(get_top_toml_string "${CONFIG_FILE}" "mode")"
      MODE_NAME="${MODE_NAME:-direct}"
      ;;
    *)
      echo "[!] Invalid --role '${OPT_ROLE}' (expected exit or entry)" >&2
      exit 1
      ;;
  esac
fi

configure_ufw_from_config "${CONFIG_FILE}" "${ROLE_NAME}" "${MODE_NAME}"

echo ""
echo "[*] Applying Linux kernel sysctl tuning (BBR + 16MB buffers + TFO)..."
"${INSTALL_BIN}" tune --apply || echo "[!] Warning: sysctl tuning skipped/partial (container/kernel limit); continuing..."

echo "[*] Installing and starting systemd service..."
"${INSTALL_BIN}" service --config "${CONFIG_FILE}" --bin "${INSTALL_BIN}" --apply
if command -v systemctl >/dev/null 2>&1; then
  systemctl restart hopguard.service
fi
verify_service_active

SERVER_IP=""
if [[ "${ROLE_NAME}" == "exit" ]]; then
  SERVER_IP="$(get_top_toml_string "${CONFIG_FILE}" "exit_host")"
fi
if [[ -z "${SERVER_IP}" ]] && command -v curl >/dev/null 2>&1; then
  SERVER_IP="$(curl -fsS -4 --max-time 4 https://api.ipify.org 2>/dev/null || true)"
fi
if [[ ! "${SERVER_IP}" =~ ^[0-9A-Za-z._:-]+$ ]]; then
  SERVER_IP="YOUR_SERVER_IP"
fi

if [[ -f "${0:-}" ]]; then
  UNINSTALL_CMD="sudo bash $0 --uninstall"
else
  UNINSTALL_CMD="curl -fsSL https://raw.githubusercontent.com/${REPO}/main/scripts/install.sh | sudo bash -s -- --uninstall"
fi

echo ""
echo "======================================================================"
echo " HopGuard (${ROLE_NAME} / ${MODE_NAME} mode) is installed and running!"
echo "======================================================================"
if [[ "${ROLE_NAME}" == "exit" ]]; then
  PAIRING_TOKEN="$("${INSTALL_BIN}" token --config "${CONFIG_FILE}" 2>/dev/null || true)"
  if [[ -n "${PAIRING_TOKEN}" ]]; then
    echo ""
    echo "  Pairing Token (copy to Entry server):"
    echo "    ${PAIRING_TOKEN}"
    echo ""
    echo "  Run on your Entry server:"
    echo "    hopguard init entry --token \"${PAIRING_TOKEN}\""
    echo ""
  fi
fi
echo "  Live TUI (3-tab): hopguard ui"
echo "  Diagnostics:      hopguard doctor"
echo "  Web Dashboard:    http://127.0.0.1:9090/"
echo "    (Remote SSH):   ssh -L 9090:127.0.0.1:9090 root@${SERVER_IP}"
echo "  Status JSON:      hopguard status"
if [[ "${ROLE_NAME}" == "entry" ]]; then
  echo "  Run Probe:        hopguard probe --config ${CONFIG_FILE}"
else
  echo "  Show Token:       hopguard token --config ${CONFIG_FILE}"
fi
echo "  Service Logs:     journalctl -u hopguard -f"
echo "  Uninstall:        ${UNINSTALL_CMD}"
echo "======================================================================"
