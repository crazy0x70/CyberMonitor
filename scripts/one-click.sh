#!/usr/bin/env bash
# CyberMonitor 一键脚本（Linux systemd / macOS launchd）。
#
#   bash one-click.sh                                  交互菜单
#   bash one-click.sh install-server   [--listen :25012] [--data-dir DIR] [--version V] [--mirror auto|cnb|github]
#   bash one-click.sh install-agent    --server-url URL --agent-token TOKEN
#                                      [--node-id ID] [--net-iface IFACE] [--disable-update] [--version V] [--mirror auto|cnb|github]
#   bash one-click.sh reconnect-agent  --node-id ID --agent-token TOKEN
#                                      [--server-url URL] [--net-iface IFACE] [--disable-update] [--version V] [--mirror auto|cnb|github]
#   bash one-click.sh upgrade-server   [--version V] [--mirror auto|cnb|github]
#   bash one-click.sh upgrade-agent    [--version V] [--mirror auto|cnb|github]
#   bash one-click.sh uninstall-server [--keep-data]
#   bash one-click.sh uninstall-agent
#
# Linux 需要 root（非 root 时自动通过 sudo 提权）。macOS 用 sudo 运行安装系统级服务（开机自启），
# 不用 sudo 安装到当前用户（登录自启）。
set -euo pipefail

REPO="crazy0x70/CyberMonitor"
_HAS_SERVER_INSTALL_DIR="${SERVER_INSTALL_DIR:+1}"
_HAS_LEGACY_INSTALL_DIR="${INSTALL_DIR:+1}"
_HAS_SERVER_CONF_DIR="${SERVER_CONF_DIR:+1}"
_HAS_LEGACY_CONF_DIR="${CONF_DIR:+1}"
_HAS_AGENT_INSTALL_DIR="${AGENT_INSTALL_DIR:+1}"
_HAS_AGENT_STATE_DIR="${AGENT_STATE_DIR:+1}"
_HAS_AGENT_CONF_DIR="${AGENT_CONF_DIR:+1}"
_HAS_LEGACY_AGENT_INSTALL_DIR="${LEGACY_AGENT_INSTALL_DIR:+1}"
_HAS_LEGACY_AGENT_CONF_DIR="${LEGACY_AGENT_CONF_DIR:+1}"
_HAS_LAUNCHD_DIR="${LAUNCHD_DIR:+1}"
_HAS_LOG_DIR="${LOG_DIR:+1}"

SERVER_INSTALL_DIR="${SERVER_INSTALL_DIR:-${INSTALL_DIR:-/opt/CyberMonitor}}"
SERVER_CONF_DIR="${SERVER_CONF_DIR:-${CONF_DIR:-/etc/cybermonitor}}"
AGENT_INSTALL_DIR="${AGENT_INSTALL_DIR:-/usr/local/lib/cybermonitor-agent}"
AGENT_STATE_DIR="${AGENT_STATE_DIR:-/var/lib/cybermonitor-agent}"
AGENT_CONF_DIR="${AGENT_CONF_DIR:-/etc/cybermonitor-agent}"
LEGACY_AGENT_INSTALL_DIR="${LEGACY_AGENT_INSTALL_DIR:-}"
LEGACY_AGENT_CONF_DIR="${LEGACY_AGENT_CONF_DIR:-}"
SYSTEMD_DIR="${SYSTEMD_SERVICE_DIR:-/etc/systemd/system}"
LAUNCHD_DIR="${LAUNCHD_DIR:-/Library/LaunchDaemons}"
LAUNCHD_DOMAIN="system"
LOG_DIR="${LOG_DIR:-/var/log}"
LABEL_PREFIX="io.github.crazy0x70.cyber-monitor"
DEFAULT_LISTEN=":25012"
MIRROR="${CM_MIRROR:-auto}"
OS=""
ARCH=""

validate_mirror() {
  local raw="${1:-auto}"
  raw="$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]')"
  case "${raw}" in
    "" | auto) printf '%s\n' "auto" ;;
    cnb | github) printf '%s\n' "${raw}" ;;
    *) die "不支持的镜像源: $1（仅支持 auto / cnb / github）" ;;
  esac
}

die() {
  echo "错误: $*" >&2
  exit 1
}

usage() {
  local script_path="${BASH_SOURCE[0]:-}"
  if [[ -n "${script_path}" && -f "${script_path}" && -r "${script_path}" ]]; then
    sed -n '3,16p' "${script_path}" 2>/dev/null | sed 's/^# \{0,1\}//' || true
    return
  fi
  cat <<'EOF'

  bash one-click.sh                                  交互菜单
  bash one-click.sh install-server   [--listen :25012] [--data-dir DIR] [--version V] [--mirror auto|cnb|github]
  bash one-click.sh install-agent    --server-url URL --agent-token TOKEN
                                     [--node-id ID] [--net-iface IFACE] [--disable-update] [--version V] [--mirror auto|cnb|github]
  bash one-click.sh reconnect-agent  --node-id ID --agent-token TOKEN
                                     [--server-url URL] [--net-iface IFACE] [--disable-update] [--version V] [--mirror auto|cnb|github]
  bash one-click.sh upgrade-server   [--version V] [--mirror auto|cnb|github]
  bash one-click.sh upgrade-agent    [--version V] [--mirror auto|cnb|github]
  bash one-click.sh uninstall-server [--keep-data]
  bash one-click.sh uninstall-agent

Linux 需要 root（非 root 时自动通过 sudo 提权）。macOS 用 sudo 运行安装系统级服务（开机自启），
不用 sudo 安装到当前用户（登录自启）。
EOF
}

init_platform() {
  case "$(uname -s)" in
    Linux) OS="linux" ;;
    Darwin) OS="darwin" ;;
    *) die "不支持的系统: $(uname -s)" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) ARCH="amd64" ;;
    aarch64 | arm64) ARCH="arm64" ;;
    armv7l | armv7) ARCH="armv7" ;;
    *) die "不支持的架构: $(uname -m)" ;;
  esac
  command -v curl >/dev/null 2>&1 || die "请先安装 curl"
  if [[ "${OS}" == "linux" ]]; then
    [[ "$(id -u)" -eq 0 ]] || die "请使用 root 运行"
    command -v systemctl >/dev/null 2>&1 || die "未检测到 systemd"
    [[ -n "${_HAS_LEGACY_AGENT_INSTALL_DIR}" ]] || LEGACY_AGENT_INSTALL_DIR="${SERVER_INSTALL_DIR}"
    [[ -n "${_HAS_LEGACY_AGENT_CONF_DIR}" ]] || LEGACY_AGENT_CONF_DIR="${SERVER_CONF_DIR}"
  elif [[ "$(id -u)" -eq 0 ]]; then
    # macOS 系统级服务（LaunchDaemon）：Agent 独立隔离，不写入 /opt/CyberMonitor。
    [[ -n "${_HAS_AGENT_INSTALL_DIR}" ]] || AGENT_INSTALL_DIR="/usr/local/lib/cybermonitor-agent"
    [[ -n "${_HAS_AGENT_STATE_DIR}" ]] || AGENT_STATE_DIR="/Library/Application Support/CyberMonitorAgent"
    [[ -n "${_HAS_AGENT_CONF_DIR}" ]] || AGENT_CONF_DIR="/Library/Application Support/CyberMonitorAgent"
    [[ -n "${_HAS_LEGACY_AGENT_INSTALL_DIR}" ]] || LEGACY_AGENT_INSTALL_DIR="${SERVER_INSTALL_DIR}"
    [[ -n "${_HAS_LEGACY_AGENT_CONF_DIR}" ]] || LEGACY_AGENT_CONF_DIR="${SERVER_CONF_DIR}"
  else
    # macOS 用户级服务（LaunchAgent）：默认安装在 ~/Library/Application Support，避免污染 $HOME。
    if [[ -z "${_HAS_SERVER_INSTALL_DIR}" && -z "${_HAS_LEGACY_INSTALL_DIR}" ]]; then
      if [[ -x "${HOME}/CyberMonitor/cyber-monitor-server" || -f "${HOME}/CyberMonitor/etc/server.conf" || -f "${HOME}/CyberMonitor/data/state.json" ]]; then
        SERVER_INSTALL_DIR="${HOME}/CyberMonitor"
        if [[ -z "${_HAS_SERVER_CONF_DIR}" && -z "${_HAS_LEGACY_CONF_DIR}" ]]; then
          SERVER_CONF_DIR="${HOME}/CyberMonitor/etc"
        fi
      else
        SERVER_INSTALL_DIR="${HOME}/Library/Application Support/CyberMonitor"
        if [[ -z "${_HAS_SERVER_CONF_DIR}" && -z "${_HAS_LEGACY_CONF_DIR}" ]]; then
          SERVER_CONF_DIR="${HOME}/Library/Application Support/CyberMonitor/etc"
        fi
      fi
    elif [[ -z "${_HAS_SERVER_CONF_DIR}" && -z "${_HAS_LEGACY_CONF_DIR}" ]]; then
      SERVER_CONF_DIR="${SERVER_INSTALL_DIR}/etc"
    fi
    local agent_base="${HOME}/Library/Application Support/CyberMonitorAgent"
    [[ -n "${_HAS_AGENT_INSTALL_DIR}" ]] || AGENT_INSTALL_DIR="${agent_base}/bin"
    [[ -n "${_HAS_AGENT_STATE_DIR}" ]] || AGENT_STATE_DIR="${agent_base}"
    [[ -n "${_HAS_AGENT_CONF_DIR}" ]] || AGENT_CONF_DIR="${agent_base}/etc"
    [[ -n "${_HAS_LEGACY_AGENT_INSTALL_DIR}" ]] || LEGACY_AGENT_INSTALL_DIR="${HOME}/CyberMonitor"
    [[ -n "${_HAS_LEGACY_AGENT_CONF_DIR}" ]] || LEGACY_AGENT_CONF_DIR="${HOME}/CyberMonitor/etc"
    [[ -n "${_HAS_LAUNCHD_DIR}" ]] || LAUNCHD_DIR="${HOME}/Library/LaunchAgents"
    LAUNCHD_DOMAIN="gui/$(id -u)"
    [[ -n "${_HAS_LOG_DIR}" ]] || LOG_DIR="${HOME}/Library/Logs"
  fi
}

component_install_dir() {
  if [[ "$1" == "agent" ]]; then
    printf '%s\n' "${AGENT_INSTALL_DIR}"
  else
    printf '%s\n' "${SERVER_INSTALL_DIR}"
  fi
}

component_conf_dir() {
  if [[ "$1" == "agent" ]]; then
    printf '%s\n' "${AGENT_CONF_DIR}"
  else
    printf '%s\n' "${SERVER_CONF_DIR}"
  fi
}

component_bin_path() {
  printf '%s/cyber-monitor-%s\n' "$(component_install_dir "$1")" "$1"
}

component_conf_path() {
  printf '%s/%s.conf\n' "$(component_conf_dir "$1")" "$1"
}

agent_node_id_file() {
  printf '%s/node-id\n' "${AGENT_STATE_DIR}"
}

agent_token_file() {
  printf '%s/agent-token\n' "${AGENT_STATE_DIR}"
}

default_data_dir() {
  printf '%s/data\n' "${SERVER_INSTALL_DIR}"
}

# ---------- 路径校验与安全防线 ----------

normalize_path() {
  local p="${1:-}"
  while [[ "${p}" != "/" && "${p}" == */ ]]; do
    p="${p%/}"
  done
  printf '%s\n' "${p}"
}

canonical_dir_path() {
  local p="$1"
  if [[ -d "${p}" ]]; then
    (cd -P -- "${p}" 2>/dev/null && pwd -P) || normalize_path "${p}"
  else
    normalize_path "${p}"
  fi
}

same_normalized_path() {
  local a b
  a="$(normalize_path "${1:-}")"
  b="$(normalize_path "${2:-}")"
  [[ -n "${a}" && "${a}" == "${b}" ]]
}

path_is_same_or_descendant() {
  local path="$1" base="$2"
  [[ -n "${path}" && -n "${base}" ]] || return 1
  [[ "${path}" == "${base}" || "${path}" == "${base}/"* ]]
}

is_protected_system_path() {
  local p
  p="$(normalize_path "${1:-}")"
  case "${p}" in
    "" | "/" | "." | ".." | "../"* | *"/.." | *"/../"* | \
    "/bin" | "/sbin" | "/lib" | "/lib64" | "/boot" | "/dev" | "/proc" | "/sys" | "/run" | \
    "/tmp" | "/private" | "/private/tmp" | "/private/var" | "/private/etc" | \
    "/opt" | "/usr" | "/usr/bin" | "/usr/lib" | "/usr/local" | "/usr/local/lib" | "/usr/local/bin" | "/usr/local/etc" | \
    "/var" | "/var/lib" | "/var/log" | "/etc" | "/root" | "/home" | "/Users" | \
    "/Library" | "/Library/Application Support" | "/Library/LaunchDaemons" | "/Library/LaunchAgents" | \
    "/System" | "/Applications")
      return 0
      ;;
  esac
  if [[ -n "${HOME:-}" ]]; then
    local home_variant norm_home real_home
    norm_home="$(normalize_path "${HOME}")"
    real_home=""
    if [[ -d "${HOME}" ]]; then
      real_home="$(canonical_dir_path "${HOME}")"
    fi
    for home_variant in "${norm_home}" "${real_home}"; do
      [[ -n "${home_variant}" ]] || continue
      case "${p}" in
        "${home_variant}" | \
        "${home_variant}/Library" | \
        "${home_variant}/Library/Application Support" | \
        "${home_variant}/Library/LaunchAgents" | \
        "${home_variant}/Library/Logs")
          return 0
          ;;
      esac
    done
  fi
  return 1
}

is_shared_or_server_path() {
  local p
  p="$(normalize_path "${1:-}")"
  case "${p}" in
    "/opt/CyberMonitor" | "/etc/cybermonitor")
      return 0
      ;;
  esac
  if [[ -n "${HOME:-}" ]]; then
    local home_variant norm_home real_home
    norm_home="$(normalize_path "${HOME}")"
    real_home=""
    if [[ -d "${HOME}" ]]; then
      real_home="$(canonical_dir_path "${HOME}")"
    fi
    for home_variant in "${norm_home}" "${real_home}"; do
      [[ -n "${home_variant}" ]] || continue
      case "${p}" in
        "${home_variant}/CyberMonitor" | "${home_variant}/CyberMonitor/etc" | \
        "${home_variant}/Library/Application Support/CyberMonitor" | \
        "${home_variant}/Library/Application Support/CyberMonitor/etc")
          return 0
          ;;
      esac
    done
  fi
  local ref norm_ref real_ref
  for ref in "${SERVER_INSTALL_DIR}" "${SERVER_CONF_DIR}" "${LEGACY_AGENT_INSTALL_DIR}" "${LEGACY_AGENT_CONF_DIR}"; do
    [[ -n "${ref}" ]] || continue
    norm_ref="$(normalize_path "${ref}")"
    if path_is_same_or_descendant "${p}" "${norm_ref}" || path_is_same_or_descendant "${norm_ref}" "${p}"; then
      return 0
    fi
    if [[ -d "${ref}" ]]; then
      real_ref="$(canonical_dir_path "${ref}")"
      if path_is_same_or_descendant "${p}" "${real_ref}" || path_is_same_or_descendant "${real_ref}" "${p}"; then
        return 0
      fi
    fi
  done
  return 1
}

dir_has_server_indicators() {
  local dir="$1"
  [[ -d "${dir}" ]] || return 1
  local item
  for item in "${dir}"/cyber-monitor-server* "${dir}"/bin/cyber-monitor-server*; do
    if [[ -e "${item}" || -L "${item}" ]]; then
      return 0
    fi
  done
  if [[ -e "${dir}/state.json" || -L "${dir}/state.json" || \
        -e "${dir}/server.conf" || -L "${dir}/server.conf" || \
        -e "${dir}/etc/server.conf" || -L "${dir}/etc/server.conf" || \
        -e "${dir}/data" || -L "${dir}/data" ]]; then
    return 0
  fi
  return 1
}

is_safe_agent_dir_to_remove() {
  local raw="${1:-}" dir real_dir
  [[ -n "${raw}" ]] || return 1
  [[ "${raw}" == /* ]] || return 1
  case "${raw}" in
    */.. | */../*) return 1 ;;
  esac
  dir="$(normalize_path "${raw}")"
  if [[ -L "${raw}" || -L "${dir}" ]]; then
    return 1
  fi
  if is_protected_system_path "${dir}" || is_shared_or_server_path "${dir}"; then
    return 1
  fi
  if [[ -d "${dir}" ]]; then
    real_dir="$(canonical_dir_path "${dir}")"
    if is_protected_system_path "${real_dir}" || is_shared_or_server_path "${real_dir}"; then
      return 1
    fi
    if dir_has_server_indicators "${real_dir}"; then
      return 1
    fi
  fi
  return 0
}

ensure_private_dir() {
  local dir="$1"
  [[ -n "${dir}" ]] || return 1
  mkdir -p "${dir}"
  if ! is_protected_system_path "${dir}"; then
    chmod 700 "${dir}"
  fi
}

is_known_agent_state_basename() {
  case "$(basename -- "$1")" in
    node-id | .cybermonitor-node-id | agent-token | .cybermonitor-agent-token)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

remove_single_file_if_exists() {
  local f="${1:-}"
  [[ -n "${f}" ]] || return 1
  if [[ -f "${f}" || -L "${f}" ]]; then
    rm -f -- "${f}"
    return 0
  fi
  return 1
}

remove_exact_agent_files_in_dir() {
  local dir
  dir="$(normalize_path "${1:-}")"
  [[ -n "${dir}" && -d "${dir}" && ! -L "${dir}" ]] || return 0
  if is_protected_system_path "${dir}"; then
    return 0
  fi
  rm -f -- \
    "${dir}/cyber-monitor-agent" \
    "${dir}/cyber-monitor-agent.backup" \
    "${dir}/node-id" \
    "${dir}/agent-token" \
    "${dir}/.cybermonitor-node-id" \
    "${dir}/.cybermonitor-agent-token" \
    "${dir}/agent.conf"
}

safe_remove_agent_dir() {
  local raw="${1:-}" dir
  [[ -n "${raw}" ]] || return 0
  dir="$(normalize_path "${raw}")"
  if [[ ! -e "${raw}" && ! -L "${raw}" && ! -e "${dir}" && ! -L "${dir}" ]]; then
    return 0
  fi
  if is_safe_agent_dir_to_remove "${raw}"; then
    rm -rf -- "${dir}"
  else
    echo "警告: 拒绝递归删除受保护或包含服务端数据的目录: ${dir}（仅清理已知 Agent 文件）" >&2
    remove_exact_agent_files_in_dir "${dir}"
  fi
}

cleanup_legacy_agent_files() {
  local mode="$1"
  shift
  local cur_bin cur_conf cur_id_file cur_token_file
  cur_bin="$(component_bin_path agent)"
  cur_conf="$(component_conf_path agent)"
  cur_id_file="$(agent_node_id_file)"
  cur_token_file="$(agent_token_file)"

  local legacy_install_dir legacy_conf_dir
  legacy_install_dir="$(normalize_path "${LEGACY_AGENT_INSTALL_DIR}")"
  legacy_conf_dir="$(normalize_path "${LEGACY_AGENT_CONF_DIR}")"

  local removed_any="0"

  # 先清理旧配置目录（如 macOS 下的 ~/CyberMonitor/etc）及额外状态文件，再清理旧安装目录，避免残留空目录。
  if [[ -n "${legacy_conf_dir}" && -d "${legacy_conf_dir}" && ! -L "${legacy_conf_dir}" ]]; then
    local legacy_conf="${legacy_conf_dir}/agent.conf"
    local skip_conf="0"
    if [[ "${mode}" == "migrate" ]] && same_normalized_path "${legacy_conf}" "${cur_conf}"; then
      skip_conf="1"
    fi
    if [[ "${skip_conf}" == "0" ]]; then
      if remove_single_file_if_exists "${legacy_conf}"; then
        removed_any="1"
        if ! is_protected_system_path "${legacy_conf_dir}" &&
           ! dir_has_server_indicators "${legacy_conf_dir}"; then
          rmdir -- "${legacy_conf_dir}" 2>/dev/null || true
        fi
      fi
    fi
  fi

  local extra norm_extra
  for extra in \
    "${cur_id_file}" \
    "${cur_token_file}" \
    "${AGENT_STATE_DIR}/.cybermonitor-node-id" \
    "${AGENT_STATE_DIR}/.cybermonitor-agent-token" \
    "$@"; do
    [[ -n "${extra}" ]] || continue
    norm_extra="$(normalize_path "${extra}")"
    if [[ -f "${norm_extra}" && ! -L "${norm_extra}" ]] && is_known_agent_state_basename "${norm_extra}"; then
      rm -f -- "${norm_extra}"
      removed_any="1"
    fi
  done
  if [[ -n "${AGENT_STATE_DIR}" && -d "${AGENT_STATE_DIR}" && ! -L "${AGENT_STATE_DIR}" ]] &&
     ! is_protected_system_path "${AGENT_STATE_DIR}" &&
     ! is_shared_or_server_path "${AGENT_STATE_DIR}" &&
     ! dir_has_server_indicators "${AGENT_STATE_DIR}"; then
    rmdir -- "${AGENT_STATE_DIR}" 2>/dev/null || true
  fi
  if [[ "${OS}" == "darwin" && -f "${cur_conf}" && ! -L "${cur_conf}" ]]; then
    rm -f -- "${cur_conf}"
    if ! is_protected_system_path "${AGENT_CONF_DIR}" && ! dir_has_server_indicators "${AGENT_CONF_DIR}"; then
      rmdir -- "${AGENT_CONF_DIR}" 2>/dev/null || true
    fi
  fi

  if [[ -n "${legacy_install_dir}" && -d "${legacy_install_dir}" && ! -L "${legacy_install_dir}" ]]; then
    local f
    for f in \
      "${legacy_install_dir}/cyber-monitor-agent" \
      "${legacy_install_dir}/cyber-monitor-agent.backup" \
      "${legacy_install_dir}/.cybermonitor-node-id" \
      "${legacy_install_dir}/.cybermonitor-agent-token"; do
      if [[ "${mode}" == "migrate" ]] && same_normalized_path "${f}" "${cur_bin}"; then
        continue
      fi
      if remove_single_file_if_exists "${f}"; then
        removed_any="1"
      fi
    done
    if [[ "${removed_any}" == "1" ]] &&
       ! is_protected_system_path "${legacy_install_dir}" &&
       ! dir_has_server_indicators "${legacy_install_dir}"; then
      rmdir -- "${legacy_install_dir}" 2>/dev/null || true
    fi
  fi
}

# ---------- 版本与下载 ----------

extract_release_tag() {
  local url="${1:-}" tag=""
  url="${url%%#*}"
  url="${url%%\?*}"
  while [[ "${url}" == */ ]]; do
    url="${url%/}"
  done
  case "${url}" in
    */releases/tag/*)
      tag="${url#*/releases/tag/}"
      ;;
    *)
      return 1
      ;;
  esac
  if [[ -z "${tag}" || "${tag}" == "latest" || "${tag}" == */* || "${tag}" == *[[:space:]]* ]]; then
    return 1
  fi
  printf '%s\n' "${tag}"
}

extract_location_header() {
  printf '%s\n' "$1" | awk '
    {
      line = $0
      sub(/\r$/, "", line)
      if (tolower(line) ~ /^location:[ \t\r\n]*/) {
        sub(/^[^:]*:[ \t\r\n]*/, "", line)
        sub(/[ \t\r\n]+$/, "", line)
        loc = line
      }
    }
    END { if (loc != "") print loc }
  '
}

resolve_github_version() {
  local connect_timeout="${1:-5}" max_timeout="${2:-10}"
  local version="" headers="" location="" effective_url=""

  # Tier 1: 单跳 GET 提取 Location 响应头（避免 HEAD 被边缘限流，且不消耗 API 配额）。
  headers="$(curl -fsS --connect-timeout "${connect_timeout}" --max-time "${max_timeout}" \
    -H "User-Agent: CyberMonitor-Installer" \
    -D - -o /dev/null "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
  if [[ -n "${headers}" ]]; then
    location="$(extract_location_header "${headers}")"
    if [[ -n "${location}" ]]; then
      version="$(extract_release_tag "${location}" || true)"
    fi
  fi

  # Tier 2: 透明代理场景下跟随重定向 GET 并校验最终 URL。
  if [[ -z "${version}" ]]; then
    effective_url="$(curl -fsSL --connect-timeout "${connect_timeout}" --max-time "${max_timeout}" \
      -H "User-Agent: CyberMonitor-Installer" \
      -r 0-0 -o /dev/null -w '%{url_effective}' \
      "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
    if [[ -n "${effective_url}" ]]; then
      version="$(extract_release_tag "${effective_url}" || true)"
    fi
  fi

  # Tier 3: GitHub REST API 回退。
  if [[ -z "${version}" ]]; then
    local api_tmp="" api_code=""
    api_tmp="$(mktemp "${TMPDIR:-/tmp}/cybermonitor-release.XXXXXX")"
    api_code="$(curl -sSL --connect-timeout "${connect_timeout}" --max-time "${max_timeout}" \
      -H "Accept: application/vnd.github+json" \
      -H "User-Agent: CyberMonitor-Installer" \
      -o "${api_tmp}" -w '%{http_code}' \
      "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null || true)"
    if [[ "${api_code}" == "200" ]]; then
      version="$(read_json_string_field "${api_tmp}" "tag_name" || true)"
      if [[ -z "${version}" || "${version}" == "latest" || "${version}" == */* || "${version}" == *[[:space:]]* ]]; then
        version=""
      fi
    fi
    rm -f "${api_tmp}"
  fi

  [[ -n "${version}" && "${version}" != "latest" ]] || return 1
  printf '%s\n' "${version}"
}

resolve_cnb_version() {
  local version="" headers="" location=""
  headers="$(curl -fsS --connect-timeout 5 --max-time 10 \
    -H "User-Agent: CyberMonitor-Installer" \
    -D - -o /dev/null "https://cnb.cool/${REPO}/-/releases/latest" 2>/dev/null || true)"
  if [[ -n "${headers}" ]]; then
    location="$(extract_location_header "${headers}")"
    if [[ -n "${location}" ]]; then
      version="$(extract_release_tag "${location}" || true)"
    fi
  fi

  if [[ -z "${version}" ]]; then
    local api_tmp="" api_code="" tag_ref=""
    api_tmp="$(mktemp "${TMPDIR:-/tmp}/cybermonitor-cnb-release.XXXXXX")"
    api_code="$(curl -sSL --connect-timeout 5 --max-time 12 \
      -H "Accept: application/vnd.cnb.web+json" \
      -H "User-Agent: CyberMonitor-Installer" \
      -o "${api_tmp}" -w '%{http_code}' \
      "https://cnb.cool/${REPO}/-/releases/latest" 2>/dev/null || true)"
    if [[ "${api_code}" == "200" ]]; then
      tag_ref="$(read_json_string_field "${api_tmp}" "tag_ref" || true)"
      version="${tag_ref#refs/tags/}"
      if [[ -z "${version}" || "${version}" == "latest" || "${version}" == */* || "${version}" == *[[:space:]]* ]]; then
        version=""
      fi
    fi
    rm -f "${api_tmp}"
  fi

  [[ -n "${version}" && "${version}" != "latest" ]] || return 1
  printf '%s\n' "${version}"
}

resolve_version() {
  local version="${1:-}"
  if [[ -z "${version}" || "${version}" == "latest" ]]; then
    version=""
    case "${MIRROR}" in
      cnb)
        version="$(resolve_cnb_version || true)"
        [[ -n "${version}" ]] || version="$(resolve_github_version 5 10 || true)"
        ;;
      github)
        version="$(resolve_github_version 5 12 || true)"
        ;;
      *)
        version="$(resolve_github_version 4 8 || true)"
        [[ -n "${version}" ]] || version="$(resolve_cnb_version || true)"
        ;;
    esac
    if [[ -z "${version}" || "${version}" == "latest" ]]; then
      die "无法获取最新版本（GitHub/CNB 访问受限或触发限流），请稍后重试或追加 --version 指定版本"
    fi
  fi
  [[ "${version}" == v* ]] || version="v${version}"
  echo "${version}"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  else
    die "未找到 sha256sum 或 shasum，无法校验下载文件"
  fi
}

# download_binary server|agent VERSION：下载、校验后原子替换对应组件安装目录下的程序。
download_binary() {
  local type="$1" version="$2"
  local install_dir
  install_dir="$(component_install_dir "${type}")"
  local asset="cyber-monitor-${type}-${OS}-${ARCH}"
  local gh_base="https://github.com/${REPO}/releases/download/${version}"
  local cnb_base="https://cnb.cool/${REPO}/-/releases/download/${version}"
  local bases=()
  case "${MIRROR}" in
    cnb) bases=("${cnb_base}" "${gh_base}") ;;
    github) bases=("${gh_base}") ;;
    *) bases=("${gh_base}" "${cnb_base}") ;;
  esac
  local target="${install_dir}/cyber-monitor-${type}"
  local tmp expected base last_base="" ok="0"
  mkdir -p "${install_dir}"
  tmp="$(mktemp "${install_dir}/.download.XXXXXX")"
  for base in "${bases[@]}"; do
    last_base="${base}"
    echo "下载 ${asset} ${version} (${base}) ..."
    if ! curl -fL --connect-timeout 8 --speed-time 20 --speed-limit 1024 --progress-bar "${base}/${asset}" -o "${tmp}"; then
      rm -f "${tmp}"
      tmp="$(mktemp "${install_dir}/.download.XXXXXX")"
      if [[ "${#bases[@]}" -gt 1 && "${base}" != "${bases[${#bases[@]}-1]}" ]]; then
        echo "当前源下载失败，尝试切换备用镜像源..." >&2
      fi
      continue
    fi
    expected="$(curl -fsSL --connect-timeout 8 --max-time 20 "${base}/SHA256SUMS" | awk -v a="${asset}" '{
      h = tolower($1)
      n = $2
      sub(/\r$/, "", n)
      sub(/^\*/, "", n)
      sub(/^\.\//, "", n)
      if (n == a && length(h) == 64 && h ~ /^[0-9a-f]+$/) { print h; exit }
    }')" || true
    if [[ -n "${expected}" && "$(sha256_of "${tmp}")" == "${expected}" ]]; then
      ok="1"
      break
    fi
    rm -f "${tmp}"
    tmp="$(mktemp "${install_dir}/.download.XXXXXX")"
    if [[ "${#bases[@]}" -gt 1 && "${base}" != "${bases[${#bases[@]}-1]}" ]]; then
      echo "当前源校验失败，尝试切换备用镜像源..." >&2
    fi
  done
  if [[ "${ok}" != "1" ]]; then
    rm -f "${tmp}"
    die "下载或校验失败: ${last_base}/${asset}"
  fi
  chmod 755 "${tmp}"
  mv -f "${tmp}" "${target}"
}

# ---------- 配置文件（KEY=VALUE，每行一项） ----------

# write_secret_file FILE VALUE：以 0600 权限原子写入单行密钥/标识文件（父目录 0700）。
write_secret_file() {
  local file="$1" value="$2" dir tmp
  dir="$(dirname "${file}")"
  ensure_private_dir "${dir}"
  tmp="$(mktemp "${dir}/.$(basename "${file}").XXXXXX")"
  (
    umask 077
    printf '%s\n' "${value}" >"${tmp}"
    chmod 600 "${tmp}"
  ) || {
    rm -f "${tmp}"
    return 1
  }
  mv -f "${tmp}" "${file}"
}

read_secret_file() {
  local file="$1" val="" bom=""
  [[ -f "${file}" ]] || return 0
  bom="$(printf '\357\273\277')"
  val="$(awk 'NR == 1 { gsub(/\r/, ""); print; exit }' "${file}")"
  val="${val#${bom}}"
  val="$(printf '%s\n' "${val}" | awk '{ gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, ""); print; exit }')"
  printf '%s\n' "${val}"
}

# write_conf FILE KEY=VALUE...：Linux 写 systemd EnvironmentFile 的引号格式，macOS 写原值，均以 0600 原子落盘。
write_conf() {
  local file="$1" dir tmp
  shift
  dir="$(dirname "${file}")"
  mkdir -p "${dir}"
  tmp="$(mktemp "${dir}/.$(basename "${file}").XXXXXX")"
  (
    umask 077
    : >"${tmp}"
    chmod 600 "${tmp}"
    local pair key value
    for pair in "$@"; do
      key="${pair%%=*}"
      value="${pair#*=}"
      if [[ "${OS}" == "linux" ]]; then
        value="${value//\\/\\\\}"
        value="${value//\"/\\\"}"
        value="${value//\$/\\\$}"
        printf '%s="%s"\n' "${key}" "${value}" >>"${tmp}"
      else
        printf '%s=%s\n' "${key}" "${value}" >>"${tmp}"
      fi
    done
  ) || {
    rm -f "${tmp}"
    return 1
  }
  mv -f "${tmp}" "${file}"
}

read_conf() {
  local file="$1" key="$2" value=""
  [[ -f "${file}" ]] || return 0
  value="$(awk -v k="${key}=" 'index($0, k) == 1 { sub(/\r$/, ""); print substr($0, length(k) + 1); exit }' "${file}")"
  if [[ "${#value}" -ge 2 && "${value}" == \"*\" ]]; then
    value="${value:1:${#value}-2}"
    value="${value//\\\$/\$}"
    value="${value//\\\"/\"}"
    value="${value//\\\\/\\}"
  fi
  printf '%s\n' "${value}"
}

find_existing_agent_conf() {
  local new_conf legacy_conf
  new_conf="$(component_conf_path agent)"
  legacy_conf="${LEGACY_AGENT_CONF_DIR}/agent.conf"
  if [[ -f "${new_conf}" ]]; then
    printf '%s\n' "${new_conf}"
  elif [[ -n "${LEGACY_AGENT_CONF_DIR}" && -f "${legacy_conf}" ]]; then
    printf '%s\n' "${legacy_conf}"
  fi
}

read_plist_env() {
  local plist="$1" key="$2"
  [[ -f "${plist}" ]] || return 0
  awk -v k="<key>${key}</key><string>" '
    {
      pos = index($0, k)
      if (pos > 0) {
        rest = substr($0, pos + length(k))
        end = index(rest, "</string>")
        if (end > 0) {
          val = substr(rest, 1, end - 1)
          gsub(/&lt;/, "<", val)
          gsub(/&gt;/, ">", val)
          gsub(/&amp;/, "\\&", val)
          print val
          exit
        }
      }
    }
  ' "${plist}"
}

read_agent_setting() {
  local conf="$1" key="$2" val=""
  if [[ -n "${conf}" && -f "${conf}" ]]; then
    val="$(read_conf "${conf}" "${key}")"
  fi
  if [[ -z "${val}" && "${OS}" == "darwin" ]]; then
    val="$(read_plist_env "${LAUNCHD_DIR}/${LABEL_PREFIX}-agent.plist" "${key}")"
  fi
  printf '%s\n' "${val}"
}

read_extra_agent_conf_keys() {
  local file="$1"
  [[ -f "${file}" ]] || return 0
  awk -F= '/^[A-Za-z_][A-Za-z0-9_]*=/ {
    k = $1
    if (k != "CM_SERVER_URL" && k != "CM_NODE_ID_FILE" && k != "CM_AGENT_TOKEN_FILE" &&
        k != "CM_AGENT_TOKEN" && k != "CM_NET_IFACE" && k != "CM_DISABLE_UPDATE" && k != "CM_NODE_ID" && k != "CM_MIRROR") {
      print k
    }
  }' "${file}"
}

read_extra_agent_setting_keys() {
  local conf="$1"
  if [[ -n "${conf}" && -f "${conf}" ]]; then
    read_extra_agent_conf_keys "${conf}"
    return 0
  fi
  if [[ "${OS}" == "darwin" ]]; then
    local plist="${LAUNCHD_DIR}/${LABEL_PREFIX}-agent.plist"
    [[ -f "${plist}" ]] || return 0
    awk '
      /<key>EnvironmentVariables<\/key>/ { wait_dict = 1; next }
      wait_dict && /<dict>/ { in_env = 1; wait_dict = 0; next }
      in_env && /<\/dict>/ { exit }
      in_env {
        if (match($0, /<key>[A-Za-z_][A-Za-z0-9_]*<\/key><string>/)) {
          k = substr($0, RSTART + 5, RLENGTH - 5 - 14)
          if (k != "CM_SERVER_URL" && k != "CM_NODE_ID_FILE" && k != "CM_AGENT_TOKEN_FILE" &&
              k != "CM_AGENT_TOKEN" && k != "CM_NET_IFACE" && k != "CM_DISABLE_UPDATE" && k != "CM_NODE_ID" && k != "CM_MIRROR") {
            print k
          }
        }
      }
    ' "${plist}"
  fi
}

read_extra_server_conf_keys() {
  local file="$1"
  [[ -f "${file}" ]] || return 0
  awk -F= '/^[A-Za-z_][A-Za-z0-9_]*=/ {
    k = $1
    if (k != "CM_LISTEN" && k != "CM_DATA_DIR" && k != "CM_MIRROR" && k != "CM_ADMIN_PASS") {
      print k
    }
  }' "${file}"
}

read_json_string_field() {
  local file="$1" field="$2"
  [[ -f "${file}" ]] || return 0
  awk -v key="\"${field}\"" '
    {
      line = $0
      while ((pos = index(line, key)) > 0) {
        rest = substr(line, pos + length(key))
        if (match(rest, /^[ \t\r\n]*:[ \t\r\n]*"[^"]*"/)) {
          val = substr(rest, RSTART, RLENGTH)
          sub(/^[ \t\r\n]*:[ \t\r\n]*"/, "", val)
          sub(/"$/, "", val)
          print val
          exit
        }
        line = rest
      }
    }
  ' "${file}"
}

# ---------- 服务管理 ----------

xml_escape() {
  local v="$1"
  v="${v//&/&amp;}"
  v="${v//</&lt;}"
  v="${v//>/&gt;}"
  printf '%s' "${v}"
}

# write_service server|agent KEY=VALUE...：写入配置文件与服务定义，然后（重新）启动服务。
write_service() {
  local type="$1"
  shift
  local bin conf
  bin="$(component_bin_path "${type}")"
  conf="$(component_conf_path "${type}")"
  if [[ "${type}" != "agent" || "${OS}" == "linux" ]]; then
    if [[ "${type}" == "agent" ]]; then
      ensure_private_dir "$(component_conf_dir agent)"
    fi
    write_conf "${conf}" "$@"
  fi
  if [[ "${OS}" == "linux" ]]; then
    local env_file_val="${conf}" exec_start_val="${bin}"
    if [[ "${env_file_val}" == *[[:space:]]* ]]; then
      env_file_val="\"${env_file_val}\""
    fi
    if [[ "${exec_start_val}" == *[[:space:]]* ]]; then
      exec_start_val="\"${exec_start_val}\""
    fi
    mkdir -p "${SYSTEMD_DIR}"
    cat >"${SYSTEMD_DIR}/cyber-monitor-${type}.service" <<EOF
[Unit]
Description=CyberMonitor ${type}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${env_file_val}
ExecStart=${exec_start_val}
Restart=always
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "cyber-monitor-${type}" >/dev/null 2>&1
    systemctl restart "cyber-monitor-${type}"
    return
  fi
  local label="${LABEL_PREFIX}-${type}"
  local plist="${LAUNCHD_DIR}/${label}.plist"
  local log="${LOG_DIR}/cybermonitor-${type}.log"
  local env="" pair
  for pair in "$@"; do
    env+="    <key>$(xml_escape "${pair%%=*}")</key><string>$(xml_escape "${pair#*=}")</string>"$'\n'
  done
  mkdir -p "${LAUNCHD_DIR}" "${LOG_DIR}"
  (
    umask 077
    cat >"${plist}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${label}</string>
  <key>ProgramArguments</key><array><string>$(xml_escape "${bin}")</string></array>
  <key>EnvironmentVariables</key>
  <dict>
${env}  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$(xml_escape "${log}")</string>
  <key>StandardErrorPath</key><string>$(xml_escape "${log}")</string>
</dict>
</plist>
EOF
    chmod 600 "${plist}"
    [[ "$(id -u)" -ne 0 ]] || chown 0:0 "${plist}"
  )
  launchctl bootout "${LAUNCHD_DOMAIN}" "${plist}" >/dev/null 2>&1 || true
  # bootout 是异步的，旧实例未卸载完时 bootstrap 会失败，稍等重试。
  local i
  for i in 1 2 3 4 5; do
    launchctl bootstrap "${LAUNCHD_DOMAIN}" "${plist}" 2>/dev/null && return
    sleep 1
  done
  launchctl bootstrap "${LAUNCHD_DOMAIN}" "${plist}"
}

restart_service() {
  local type="$1"
  if [[ "${OS}" == "linux" ]]; then
    systemctl restart "cyber-monitor-${type}"
  else
    launchctl kickstart -k "${LAUNCHD_DOMAIN}/${LABEL_PREFIX}-${type}"
  fi
}

remove_service() {
  local type="$1"
  if [[ "${OS}" == "linux" ]]; then
    systemctl disable --now "cyber-monitor-${type}" >/dev/null 2>&1 || true
    rm -f "${SYSTEMD_DIR}/cyber-monitor-${type}.service"
    systemctl daemon-reload
  else
    local plist="${LAUNCHD_DIR}/${LABEL_PREFIX}-${type}.plist"
    launchctl bootout "${LAUNCHD_DOMAIN}" "${plist}" >/dev/null 2>&1 || true
    rm -f "${plist}" "${LOG_DIR}/cybermonitor-${type}.log"
  fi
}

agent_service_needs_rewrite() {
  local bin conf
  bin="$(component_bin_path agent)"
  conf="$(component_conf_path agent)"
  if [[ "${OS}" == "linux" ]]; then
    local unit="${SYSTEMD_DIR}/cyber-monitor-agent.service"
    [[ -f "${conf}" && -f "${unit}" ]] || return 0
    grep -Fq "ExecStart=${bin}" "${unit}" || grep -Fq "ExecStart=\"${bin}\"" "${unit}" || return 0
    grep -Fq "EnvironmentFile=${conf}" "${unit}" || grep -Fq "EnvironmentFile=\"${conf}\"" "${unit}" || return 0
    grep -Fq "CM_NODE_ID=" "${conf}" || return 0
    grep -Fq "CM_AGENT_TOKEN=" "${conf}" || return 0
    if grep -Fq "CM_NODE_ID_FILE=" "${conf}" || grep -Fq "CM_AGENT_TOKEN_FILE=" "${conf}"; then
      return 0
    fi
  else
    local plist="${LAUNCHD_DIR}/${LABEL_PREFIX}-agent.plist"
    [[ -f "${plist}" ]] || return 0
    grep -Fq "<string>$(xml_escape "${bin}")</string>" "${plist}" || return 0
    grep -Fq "<key>CM_NODE_ID</key>" "${plist}" || return 0
    grep -Fq "<key>CM_AGENT_TOKEN</key>" "${plist}" || return 0
    if grep -Fq "<key>CM_NODE_ID_FILE</key>" "${plist}" || grep -Fq "<key>CM_AGENT_TOKEN_FILE</key>" "${plist}"; then
      return 0
    fi
  fi
  return 1
}

# ---------- Server ----------

install_server() {
  local listen="$1" data_dir="$2" version i
  local conf
  conf="$(component_conf_path server)"
  # 重装时沿用已有配置，避免端口和数据目录被默认值覆盖。
  [[ -n "${listen}" ]] || listen="$(read_conf "${conf}" CM_LISTEN)"
  [[ -n "${data_dir}" ]] || data_dir="$(read_conf "${conf}" CM_DATA_DIR)"
  listen="${listen:-${DEFAULT_LISTEN}}"
  data_dir="${data_dir:-$(default_data_dir)}"
  version="$(resolve_version "$3")"

  local admin_pass=""
  if [[ ! -f "${data_dir}/state.json" ]]; then
    admin_pass="$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
  fi
  mkdir -p "${data_dir}"
  download_binary server "${version}"
  local server_env=("CM_LISTEN=${listen}" "CM_DATA_DIR=${data_dir}")
  local cur_mirror="" effective_mirror=""
  cur_mirror="$(read_conf "${conf}" CM_MIRROR)"
  if [[ "${MIRROR}" == "cnb" || "${MIRROR}" == "github" ]]; then
    effective_mirror="${MIRROR}"
  elif [[ -n "${cur_mirror}" ]]; then
    effective_mirror="${cur_mirror}"
  fi
  [[ -z "${effective_mirror}" ]] || server_env+=("CM_MIRROR=${effective_mirror}")
  if [[ -f "${conf}" ]]; then
    local extra_key extra_val
    while IFS= read -r extra_key; do
      [[ -n "${extra_key}" ]] || continue
      extra_val="$(read_conf "${conf}" "${extra_key}")"
      server_env+=("${extra_key}=${extra_val}")
    done < <(read_extra_server_conf_keys "${conf}")
  fi
  if [[ -z "${admin_pass}" ]]; then
    write_service server "${server_env[@]}"
  else
    write_service server "${server_env[@]}" "CM_ADMIN_PASS=${admin_pass}"
    # 首次启动写出 state.json 后，去掉配置里的明文密码再重启。
    for i in $(seq 1 30); do
      [[ -f "${data_dir}/state.json" ]] && break
      sleep 1
    done
    write_service server "${server_env[@]}"
  fi
  for i in $(seq 1 10); do
    curl -fs -o /dev/null "http://127.0.0.1:${listen##*:}/api/v1/health" && break
    sleep 1
  done

  local admin_path="" admin_user=""
  if [[ -f "${data_dir}/state.json" ]]; then
    admin_path="$(read_json_string_field "${data_dir}/state.json" "admin_path")"
    admin_user="$(read_json_string_field "${data_dir}/state.json" "admin_user")"
  fi
  echo
  echo "CyberMonitor Server ${version} 已安装并启动"
  echo "  状态页:   http://<服务器IP>:${listen##*:}/"
  [[ -z "${admin_path}" ]] || echo "  管理后台: http://<服务器IP>:${listen##*:}/${admin_path#/}"
  [[ -z "${admin_user}" ]] || echo "  用户名:   ${admin_user}"
  if [[ -n "${admin_pass}" ]]; then
    echo "  密码:     ${admin_pass}（只显示这一次，请登录后修改）"
  fi
  echo "  数据目录: ${data_dir}"
}

uninstall_server() {
  local keep_data="$1"
  local server_conf server_dir data_dir norm_data_dir norm_default_data
  server_conf="$(component_conf_path server)"
  server_dir="$(normalize_path "${SERVER_INSTALL_DIR}")"
  data_dir="$(read_conf "${server_conf}" CM_DATA_DIR)"
  data_dir="${data_dir:-$(default_data_dir)}"
  norm_data_dir="$(normalize_path "${data_dir}")"
  norm_default_data="$(normalize_path "$(default_data_dir)")"
  remove_service server
  # 仅当服务端目录中不存在共存的旧版 Agent 二进制时才清理通用更新临时目录。
  if [[ -n "${server_dir}" && -d "${server_dir}" && ! -L "${server_dir}" && ! -e "${server_dir}/cyber-monitor-agent" ]]; then
    rm -rf -- "${server_dir}"/.cm-update-* "${server_dir}"/.download.*
  fi
  rm -f -- \
    "${server_dir}/cyber-monitor-server" \
    "${server_dir}/cyber-monitor-server.backup" \
    "${server_conf}"
  if [[ "${keep_data}" == "1" ]]; then
    echo "已保留数据目录: ${data_dir}"
  elif [[ "${norm_data_dir}" == "${norm_default_data}" ]]; then
    if [[ -n "${norm_data_dir}" && "${norm_data_dir}" != "/" && ! -L "${data_dir}" && ! -L "${norm_data_dir}" ]] &&
       ! is_protected_system_path "${norm_data_dir}"; then
      rm -rf -- "${norm_data_dir}"
    fi
  else
    echo "自定义数据目录未删除，如不再需要请手动删除: ${data_dir}"
  fi
  rmdir -- "${SERVER_CONF_DIR}" "${server_dir}" 2>/dev/null || true
  echo "已卸载 CyberMonitor Server"
}

# ---------- Agent ----------

# 尽力安装 smartmontools 以支持硬盘 SMART 通电时间与累计读写采集；失败不阻塞 Agent 安装或升级。
ensure_smartmontools() {
  if command -v smartctl >/dev/null 2>&1 ||
    [[ -x /opt/homebrew/sbin/smartctl ]] || [[ -x /opt/homebrew/bin/smartctl ]] ||
    [[ -x /usr/local/sbin/smartctl ]] || [[ -x /usr/local/bin/smartctl ]]; then
    return 0
  fi
  echo "正在尝试安装 smartmontools（用于采集硬盘 SMART 信息，失败不影响 Agent 运行）..."
  if [[ "${OS}" == "linux" ]]; then
    if command -v apt-get >/dev/null 2>&1; then
      (DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends smartmontools) </dev/null ||
        echo "警告: 安装 smartmontools 失败，将继续使用基础硬盘信息" >&2
    elif command -v dnf >/dev/null 2>&1; then
      dnf install -y -q smartmontools </dev/null || echo "警告: 安装 smartmontools 失败，将继续使用基础硬盘信息" >&2
    elif command -v yum >/dev/null 2>&1; then
      yum install -y -q smartmontools </dev/null || echo "警告: 安装 smartmontools 失败，将继续使用基础硬盘信息" >&2
    elif command -v apk >/dev/null 2>&1; then
      apk add --no-cache smartmontools </dev/null || echo "警告: 安装 smartmontools 失败，将继续使用基础硬盘信息" >&2
    elif command -v pacman >/dev/null 2>&1; then
      pacman -Sy --noconfirm --needed smartmontools </dev/null || echo "警告: 安装 smartmontools 失败，将继续使用基础硬盘信息" >&2
    elif command -v zypper >/dev/null 2>&1; then
      zypper --non-interactive install -y smartmontools </dev/null || echo "警告: 安装 smartmontools 失败，将继续使用基础硬盘信息" >&2
    else
      echo "警告: 未识别的包管理器，跳过 smartmontools 安装" >&2
    fi
  elif [[ "${OS}" == "darwin" ]]; then
    local brew_bin=""
    brew_bin="$(command -v brew 2>/dev/null || true)"
    if [[ -z "${brew_bin}" ]]; then
      for candidate in /opt/homebrew/bin/brew /usr/local/bin/brew; do
        if [[ -x "${candidate}" ]]; then
          brew_bin="${candidate}"
          break
        fi
      done
    fi
    if [[ -n "${brew_bin}" ]]; then
      if [[ "$(id -u)" -ne 0 ]]; then
        HOMEBREW_NO_AUTO_UPDATE=1 NONINTERACTIVE=1 "${brew_bin}" install smartmontools </dev/null || echo "警告: brew 安装 smartmontools 失败，将继续使用基础硬盘信息" >&2
      elif [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
        sudo -H -u "${SUDO_USER}" env HOMEBREW_NO_AUTO_UPDATE=1 NONINTERACTIVE=1 "${brew_bin}" install smartmontools </dev/null || echo "警告: brew 安装 smartmontools 失败，将继续使用基础硬盘信息" >&2
      fi
    fi
  fi
  return 0
}

validate_node_id() {
  local id="$1"
  local ws=$' \t\r\n\v\f'
  while [[ -n "${id}" && "${ws}" == *"${id:0:1}"* ]]; do
    id="${id:1}"
  done
  while [[ -n "${id}" && "${ws}" == *"${id:${#id}-1:1}"* ]]; do
    id="${id:0:${#id}-1}"
  done
  [[ -n "${id}" ]] || die "无效的节点 ID: 不能为空"
  if [[ "${id}" == "." || "${id}" == ".." ]]; then
    die "无效的节点 ID: 不能为 . 或 .."
  fi
  if [[ "${id}" == */* || "${id}" == *\\* ]]; then
    die "无效的节点 ID: 不能包含路径分隔符 / 或 \\"
  fi
  local byte_len stripped_len
  byte_len="$(printf '%s' "${id}" | wc -c | tr -d ' \t\r\n\v\f')"
  stripped_len="$(printf '%s' "${id}" | LC_ALL=C tr -d '\000-\037\177' | wc -c | tr -d ' \t\r\n\v\f')"
  if [[ "${stripped_len}" -ne "${byte_len}" ]]; then
    die "无效的节点 ID: 不能包含控制字符"
  fi
  if [[ "${byte_len}" -gt 128 ]]; then
    die "无效的节点 ID: 长度不能超过 128 字节"
  fi
  printf '%s\n' "${id}"
}

urlencode() {
  local LC_ALL=C
  local raw="$1" i ch hex
  local len="${#raw}"
  for ((i = 0; i < len; i++)); do
    ch="${raw:i:1}"
    case "${ch}" in
      [A-Za-z0-9._~-]) printf '%s' "${ch}" ;;
      *)
        printf -v hex '%02X' "'${ch}"
        printf '%%%s' "${hex#${hex%??}}"
        ;;
    esac
  done
}

request_node_token() {
  local server_url="$1" token="$2" node_id="$3"
  local encoded_id reg_tmp http_code node_token err_msg
  encoded_id="$(urlencode "${node_id}")"
  reg_tmp="$(mktemp "${TMPDIR:-/tmp}/cybermonitor-register.XXXXXX")"
  http_code="$(curl -sS --connect-timeout 5 --max-time 15 \
    -X POST \
    -H "X-AGENT-TOKEN: ${token}" \
    --data "" \
    -o "${reg_tmp}" -w '%{http_code}' \
    "${server_url}/api/v1/agent/register?node_id=${encoded_id}" || true)"
  if [[ "${http_code}" == "200" ]]; then
    node_token="$(read_json_string_field "${reg_tmp}" "agent_token" || true)"
    rm -f "${reg_tmp}"
    [[ -n "${node_token}" ]] || die "注册失败：服务端未返回节点凭据"
    printf '%s\n' "${node_token}"
    return 0
  fi
  err_msg="$(read_json_string_field "${reg_tmp}" "error" || true)"
  rm -f "${reg_tmp}"
  case "${http_code}" in
    "" | 000)
      die "注册失败：无法连接 Server（${server_url}），请检查网络、防火墙与 Server 地址"
      ;;
    401 | 403)
      die "注册失败（HTTP ${http_code}${err_msg:+: ${err_msg}}）：Agent Token 无效，请检查管理后台配置"
      ;;
    429)
      die "注册失败（HTTP 429${err_msg:+: ${err_msg}}）：注册请求触发限流，请稍后重试"
      ;;
    *)
      die "注册失败（HTTP ${http_code}${err_msg:+: ${err_msg}}），请检查 Server 地址与 Agent Token"
      ;;
  esac
}

read_first_existing_secret() {
  local candidate val
  for candidate in "$@"; do
    [[ -n "${candidate}" && -f "${candidate}" ]] || continue
    val="$(read_secret_file "${candidate}")"
    if [[ -n "${val}" ]]; then
      printf '%s\n' "${val}"
      return 0
    fi
  done
  return 0
}

install_agent() {
  local server_url="$1" token="$2" node_id="$3" net_iface="$4" disable_update="$5" version
  local src_conf="" old_id_file="" old_token_file="" cur_net_iface="" cur_disable_update="" cur_node_id=""
  src_conf="$(find_existing_agent_conf)"
  [[ -n "${server_url}" ]] || server_url="$(read_agent_setting "${src_conf}" CM_SERVER_URL)"
  cur_net_iface="$(read_agent_setting "${src_conf}" CM_NET_IFACE)"
  cur_disable_update="$(read_agent_setting "${src_conf}" CM_DISABLE_UPDATE)"
  cur_node_id="$(read_agent_setting "${src_conf}" CM_NODE_ID)"
  old_id_file="$(read_agent_setting "${src_conf}" CM_NODE_ID_FILE)"
  old_token_file="$(read_agent_setting "${src_conf}" CM_AGENT_TOKEN_FILE)"
  while [[ "${server_url}" == */ ]]; do
    server_url="${server_url%/}"
  done
  [[ -n "${server_url}" ]] || die "缺少 --server-url"
  [[ -n "${token}" ]] || die "缺少 --agent-token"

  local id_file legacy_id_file=""
  id_file="$(agent_node_id_file)"
  if [[ -n "${LEGACY_AGENT_INSTALL_DIR}" ]]; then
    legacy_id_file="${LEGACY_AGENT_INSTALL_DIR}/.cybermonitor-node-id"
  fi

  if [[ -n "${node_id}" ]]; then
    node_id="$(validate_node_id "${node_id}")"
  elif [[ -n "${cur_node_id}" ]]; then
    node_id="$(validate_node_id "${cur_node_id}")"
  else
    node_id="$(read_first_existing_secret "${id_file}" "${old_id_file}" "${legacy_id_file}")"
    if [[ -n "${node_id}" ]]; then
      node_id="$(validate_node_id "${node_id}")"
    fi
  fi
  if [[ -z "${node_id}" ]]; then
    node_id="node-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  fi
  version="$(resolve_version "$6")"

  # 用接入 Token 换取本节点专属凭据，不落地任何 node-id / agent-token 状态文件。
  local node_token
  node_token="$(request_node_token "${server_url}" "${token}" "${node_id}")"

  download_binary agent "${version}"
  ensure_smartmontools

  local effective_net_iface="${net_iface:-${cur_net_iface}}"
  local effective_disable_update="${cur_disable_update}"
  if [[ "${disable_update}" == "1" ]]; then
    effective_disable_update="1"
  fi
  local effective_mirror="" cur_mirror=""
  cur_mirror="$(read_agent_setting "${src_conf}" CM_MIRROR)"
  if [[ "${MIRROR}" == "cnb" || "${MIRROR}" == "github" ]]; then
    effective_mirror="${MIRROR}"
  elif [[ -n "${cur_mirror}" ]]; then
    effective_mirror="${cur_mirror}"
  fi
  local env=("CM_SERVER_URL=${server_url}" "CM_NODE_ID=${node_id}" "CM_AGENT_TOKEN=${node_token}")
  [[ -z "${effective_net_iface}" ]] || env+=("CM_NET_IFACE=${effective_net_iface}")
  [[ -z "${effective_disable_update}" ]] || env+=("CM_DISABLE_UPDATE=${effective_disable_update}")
  [[ -z "${effective_mirror}" ]] || env+=("CM_MIRROR=${effective_mirror}")
  local extra_key extra_val
  while IFS= read -r extra_key; do
    [[ -n "${extra_key}" ]] || continue
    extra_val="$(read_agent_setting "${src_conf}" "${extra_key}")"
    env+=("${extra_key}=${extra_val}")
  done < <(read_extra_agent_setting_keys "${src_conf}")

  write_service agent "${env[@]}"
  cleanup_legacy_agent_files migrate "${old_id_file}" "${old_token_file}"
  echo
  echo "CyberMonitor Agent ${version} 已安装并启动"
  echo "  Node ID: ${node_id}"
}

reconnect_agent() {
  local server_url="$1" token="$2" node_id="$3" net_iface="$4" disable_update="$5" version="$6"
  [[ -n "${node_id}" ]] || die "缺少 --node-id"
  node_id="$(validate_node_id "${node_id}")"
  [[ -n "${token}" ]] || die "缺少 --agent-token"

  local src_conf=""
  src_conf="$(find_existing_agent_conf)"
  [[ -n "${server_url}" ]] || server_url="$(read_agent_setting "${src_conf}" CM_SERVER_URL)"
  while [[ "${server_url}" == */ ]]; do
    server_url="${server_url%/}"
  done
  [[ -n "${server_url}" ]] || die "缺少 --server-url（未检测到已安装的 Agent 配置）"

  local new_bin legacy_bin=""
  new_bin="$(component_bin_path agent)"
  if [[ -n "${LEGACY_AGENT_INSTALL_DIR}" ]]; then
    legacy_bin="${LEGACY_AGENT_INSTALL_DIR}/cyber-monitor-agent"
  fi
  if [[ ! -x "${new_bin}" && ( -z "${legacy_bin}" || ! -x "${legacy_bin}" ) ]]; then
    install_agent "${server_url}" "${token}" "${node_id}" "${net_iface}" "${disable_update}" "${version}"
    return
  fi

  local node_token
  node_token="$(request_node_token "${server_url}" "${token}" "${node_id}")"

  if [[ ! -x "${new_bin}" && -n "${legacy_bin}" && -x "${legacy_bin}" ]]; then
    mkdir -p "${AGENT_INSTALL_DIR}"
    local tmp_bin
    tmp_bin="$(mktemp "${AGENT_INSTALL_DIR}/.migrate.XXXXXX")"
    cp -p "${legacy_bin}" "${tmp_bin}"
    chmod 755 "${tmp_bin}"
    mv -f "${tmp_bin}" "${new_bin}"
  fi

  local cur_net_iface cur_disable_update cur_id_file cur_token_file
  cur_net_iface="$(read_agent_setting "${src_conf}" CM_NET_IFACE)"
  cur_disable_update="$(read_agent_setting "${src_conf}" CM_DISABLE_UPDATE)"
  cur_id_file="$(read_agent_setting "${src_conf}" CM_NODE_ID_FILE)"
  cur_token_file="$(read_agent_setting "${src_conf}" CM_AGENT_TOKEN_FILE)"

  local effective_net_iface="${net_iface:-${cur_net_iface}}"
  local effective_disable_update="${cur_disable_update}"
  if [[ "${disable_update}" == "1" ]]; then
    effective_disable_update="1"
  fi
  local effective_mirror="" cur_mirror=""
  cur_mirror="$(read_agent_setting "${src_conf}" CM_MIRROR)"
  if [[ "${MIRROR}" == "cnb" || "${MIRROR}" == "github" ]]; then
    effective_mirror="${MIRROR}"
  elif [[ -n "${cur_mirror}" ]]; then
    effective_mirror="${cur_mirror}"
  fi
  local env=("CM_SERVER_URL=${server_url}" "CM_NODE_ID=${node_id}" "CM_AGENT_TOKEN=${node_token}")
  [[ -z "${effective_net_iface}" ]] || env+=("CM_NET_IFACE=${effective_net_iface}")
  [[ -z "${effective_disable_update}" ]] || env+=("CM_DISABLE_UPDATE=${effective_disable_update}")
  [[ -z "${effective_mirror}" ]] || env+=("CM_MIRROR=${effective_mirror}")
  local extra_key extra_val
  while IFS= read -r extra_key; do
    [[ -n "${extra_key}" ]] || continue
    extra_val="$(read_agent_setting "${src_conf}" "${extra_key}")"
    env+=("${extra_key}=${extra_val}")
  done < <(read_extra_agent_setting_keys "${src_conf}")
  write_service agent "${env[@]}"
  cleanup_legacy_agent_files migrate "${cur_id_file}" "${cur_token_file}"
  echo
  echo "CyberMonitor Agent 已重新绑定并重启"
  echo "  Node ID: ${node_id}"
}

uninstall_agent() {
  local new_conf legacy_conf="" f
  local extra_files=()
  new_conf="$(component_conf_path agent)"
  if [[ -n "${LEGACY_AGENT_CONF_DIR}" ]]; then
    legacy_conf="${LEGACY_AGENT_CONF_DIR}/agent.conf"
  fi
  for f in \
    "$(read_agent_setting "${new_conf}" CM_NODE_ID_FILE)" \
    "$(read_agent_setting "${new_conf}" CM_AGENT_TOKEN_FILE)" \
    "$([[ -n "${legacy_conf}" ]] && read_conf "${legacy_conf}" CM_NODE_ID_FILE || true)" \
    "$([[ -n "${legacy_conf}" ]] && read_conf "${legacy_conf}" CM_AGENT_TOKEN_FILE || true)"; do
    [[ -n "${f}" ]] && extra_files+=("${f}")
  done

  remove_service agent
  safe_remove_agent_dir "${AGENT_INSTALL_DIR}"
  safe_remove_agent_dir "${AGENT_CONF_DIR}"
  safe_remove_agent_dir "${AGENT_STATE_DIR}"
  cleanup_legacy_agent_files uninstall ${extra_files[@]+"${extra_files[@]}"}
  echo "已卸载 CyberMonitor Agent"
}

# ---------- 升级 ----------

upgrade_server() {
  local bin version conf cur_mirror listen data_dir
  bin="$(component_bin_path server)"
  [[ -x "${bin}" ]] || die "未找到已安装的 server: ${bin}"
  version="$(resolve_version "$1")"
  download_binary server "${version}"
  conf="$(component_conf_path server)"
  cur_mirror="$(read_conf "${conf}" CM_MIRROR)"
  if [[ ( "${MIRROR}" == "cnb" || "${MIRROR}" == "github" ) && "${cur_mirror}" != "${MIRROR}" && -f "${conf}" ]]; then
    listen="$(read_conf "${conf}" CM_LISTEN)"
    data_dir="$(read_conf "${conf}" CM_DATA_DIR)"
    listen="${listen:-${DEFAULT_LISTEN}}"
    data_dir="${data_dir:-$(default_data_dir)}"
    local server_env=("CM_LISTEN=${listen}" "CM_DATA_DIR=${data_dir}" "CM_MIRROR=${MIRROR}")
    local extra_key extra_val
    while IFS= read -r extra_key; do
      [[ -n "${extra_key}" ]] || continue
      extra_val="$(read_conf "${conf}" "${extra_key}")"
      server_env+=("${extra_key}=${extra_val}")
    done < <(read_extra_server_conf_keys "${conf}")
    write_service server "${server_env[@]}"
  else
    restart_service server
  fi
  echo "CyberMonitor server 已升级到 ${version}"
}

upgrade_agent() {
  local new_bin legacy_bin="" has_new="0" has_legacy="0" version
  new_bin="$(component_bin_path agent)"
  if [[ -n "${LEGACY_AGENT_INSTALL_DIR}" ]]; then
    legacy_bin="${LEGACY_AGENT_INSTALL_DIR}/cyber-monitor-agent"
  fi
  [[ -x "${new_bin}" ]] && has_new="1"
  if [[ -n "${legacy_bin}" && -x "${legacy_bin}" ]]; then
    has_legacy="1"
  fi
  [[ "${has_new}" == "1" || "${has_legacy}" == "1" ]] || die "未找到已安装的 agent: ${new_bin}"

  version="$(resolve_version "$1")"
  download_binary agent "${version}"
  ensure_smartmontools

  local src_conf=""
  src_conf="$(find_existing_agent_conf)"

  local cur_server_url cur_net_iface cur_disable_update cur_id_file cur_token_file cur_node_id cur_token cur_mirror
  cur_server_url="$(read_agent_setting "${src_conf}" CM_SERVER_URL)"
  cur_net_iface="$(read_agent_setting "${src_conf}" CM_NET_IFACE)"
  cur_disable_update="$(read_agent_setting "${src_conf}" CM_DISABLE_UPDATE)"
  cur_id_file="$(read_agent_setting "${src_conf}" CM_NODE_ID_FILE)"
  cur_token_file="$(read_agent_setting "${src_conf}" CM_AGENT_TOKEN_FILE)"
  cur_node_id="$(read_agent_setting "${src_conf}" CM_NODE_ID)"
  cur_token="$(read_agent_setting "${src_conf}" CM_AGENT_TOKEN)"
  cur_mirror="$(read_agent_setting "${src_conf}" CM_MIRROR)"

  local id_file token_file legacy_id_file="" legacy_token_file=""
  id_file="$(agent_node_id_file)"
  token_file="$(agent_token_file)"
  if [[ -n "${LEGACY_AGENT_INSTALL_DIR}" ]]; then
    legacy_id_file="${LEGACY_AGENT_INSTALL_DIR}/.cybermonitor-node-id"
    legacy_token_file="${LEGACY_AGENT_INSTALL_DIR}/.cybermonitor-agent-token"
  fi

  if [[ -z "${cur_node_id}" ]]; then
    cur_node_id="$(read_first_existing_secret "${id_file}" "${cur_id_file}" "${legacy_id_file}")"
    [[ -z "${cur_node_id}" ]] || cur_node_id="$(validate_node_id "${cur_node_id}")"
  fi
  if [[ -z "${cur_token}" ]]; then
    cur_token="$(read_first_existing_secret "${token_file}" "${cur_token_file}" "${legacy_token_file}")"
  fi

  local need_rewrite="0"
  if [[ "${has_legacy}" == "1" ]] && ! same_normalized_path "${LEGACY_AGENT_INSTALL_DIR}" "${AGENT_INSTALL_DIR}"; then
    need_rewrite="1"
  fi
  if [[ -n "${cur_id_file}" || -n "${cur_token_file}" ]] || agent_service_needs_rewrite; then
    need_rewrite="1"
  fi
  if [[ ( "${MIRROR}" == "cnb" || "${MIRROR}" == "github" ) && "${cur_mirror}" != "${MIRROR}" ]]; then
    need_rewrite="1"
  fi

  local skip_legacy_cleanup="0"
  if [[ "${need_rewrite}" == "1" ]]; then
    if [[ -n "${cur_server_url}" && -n "${cur_token}" ]]; then
      local effective_mirror=""
      if [[ "${MIRROR}" == "cnb" || "${MIRROR}" == "github" ]]; then
        effective_mirror="${MIRROR}"
      elif [[ -n "${cur_mirror}" ]]; then
        effective_mirror="${cur_mirror}"
      fi
      local env=("CM_SERVER_URL=${cur_server_url}" "CM_AGENT_TOKEN=${cur_token}")
      [[ -z "${cur_node_id}" ]] || env+=("CM_NODE_ID=${cur_node_id}")
      [[ -z "${cur_net_iface}" ]] || env+=("CM_NET_IFACE=${cur_net_iface}")
      [[ -z "${cur_disable_update}" ]] || env+=("CM_DISABLE_UPDATE=${cur_disable_update}")
      [[ -z "${effective_mirror}" ]] || env+=("CM_MIRROR=${effective_mirror}")
      local extra_key extra_val
      while IFS= read -r extra_key; do
        [[ -n "${extra_key}" ]] || continue
        extra_val="$(read_agent_setting "${src_conf}" "${extra_key}")"
        env+=("${extra_key}=${extra_val}")
      done < <(read_extra_agent_setting_keys "${src_conf}")
      write_service agent "${env[@]}"
    else
      skip_legacy_cleanup="1"
      echo "警告: 未检测到完整 Agent 凭据，已跳过服务配置迁移与旧版状态文件清理；服务仍按原配置重启" >&2
      restart_service agent
    fi
  else
    restart_service agent
  fi
  if [[ "${skip_legacy_cleanup}" == "0" ]]; then
    cleanup_legacy_agent_files migrate "${cur_id_file}" "${cur_token_file}"
  fi
  echo "CyberMonitor agent 已升级到 ${version}"
}

upgrade() {
  if [[ "$1" == "agent" ]]; then
    upgrade_agent "$2"
  else
    upgrade_server "$2"
  fi
}

# ---------- 入口 ----------

ask() {
  local prompt="$1" default="${2:-}" answer=""
  if [[ ! -t 0 && -r /dev/tty ]]; then
    read -r -p "${prompt}" answer </dev/tty || true
  else
    read -r -p "${prompt}" answer || true
  fi
  echo "${answer:-${default}}"
}

menu() {
  echo "CyberMonitor 一键脚本"
  echo "  1) 安装 Server        2) 安装 Agent"
  echo "  3) 升级 Server        4) 升级 Agent"
  echo "  5) 卸载 Server        6) 卸载 Agent"
  echo "  7) 重连已有节点（切换 Node ID）"
  echo "  0) 退出"
  case "$(ask '请选择: ')" in
    1)
      install_server "$(ask "监听地址 [${DEFAULT_LISTEN}]: ")" "$(ask "数据目录 [$(default_data_dir)]: ")" ""
      ;;
    2)
      local url token node_id_input
      url="$(ask 'Server 地址（例如 http://1.2.3.4:25012）: ')"
      token="$(ask 'Agent Token: ')"
      node_id_input="$(ask '节点 ID（可选，重装恢复请填原 Node ID，留空自动生成）: ')"
      install_agent "${url}" "${token}" "${node_id_input}" "" "0" ""
      ;;
    3) upgrade server "" ;;
    4) upgrade agent "" ;;
    5)
      local keep="0"
      [[ "$(ask '保留数据目录? [y/N]: ')" =~ ^[Yy] ]] && keep="1"
      uninstall_server "${keep}"
      ;;
    6) uninstall_agent ;;
    7)
      local existing_conf default_url="" url token node_id_input
      existing_conf="$(find_existing_agent_conf)"
      default_url="$(read_agent_setting "${existing_conf}" CM_SERVER_URL)"
      if [[ -n "${default_url}" ]]; then
        url="$(ask "Server 地址 [${default_url}]: " "${default_url}")"
      else
        url="$(ask 'Server 地址（例如 http://1.2.3.4:25012）: ')"
      fi
      token="$(ask 'Agent Token: ')"
      node_id_input="$(ask '原节点 Node ID: ')"
      reconnect_agent "${url}" "${token}" "${node_id_input}" "" "0" ""
      ;;
    0) exit 0 ;;
    *) die "无效选项" ;;
  esac
}

need_value() {
  [[ -n "${2:-}" && "${2}" != --* ]] || die "$1 需要参数"
}

main() {
  local orig_args=("$@")
  local pre_idx=0 pre_cmd=""
  while [[ "${pre_idx}" -lt "${#orig_args[@]}" ]]; do
    case "${orig_args[${pre_idx}]}" in
      -h | --help)
        usage
        return
        ;;
      --mirror)
        if [[ $((pre_idx + 1)) -lt "${#orig_args[@]}" && -n "${orig_args[$((pre_idx + 1))]}" && "${orig_args[$((pre_idx + 1))]}" != --* ]]; then
          MIRROR="${orig_args[$((pre_idx + 1))]}"
        else
          die "--mirror 需要参数"
        fi
        pre_idx=$((pre_idx + 2))
        ;;
      --listen | --data-dir | --version | --server-url | --agent-token | --node-id | --net-iface)
        pre_idx=$((pre_idx + 2))
        ;;
      --disable-update | --keep-data | -*)
        pre_idx=$((pre_idx + 1))
        ;;
      *)
        if [[ -z "${pre_cmd}" ]]; then
          pre_cmd="${orig_args[${pre_idx}]}"
          if [[ "${pre_cmd}" == "help" ]]; then
            usage
            return
          fi
        fi
        pre_idx=$((pre_idx + 1))
        ;;
    esac
  done
  MIRROR="$(validate_mirror "${MIRROR}")"

  if [[ "$(uname -s)" == "Linux" && "$(id -u)" -ne 0 ]]; then
    command -v sudo >/dev/null 2>&1 || die "请使用 root 运行"
    local script_path="${BASH_SOURCE[0]:-}"
    if [[ -n "${script_path}" && -f "${script_path}" && -r "${script_path}" ]]; then
      exec sudo env "CM_MIRROR=${MIRROR}" bash "${script_path}" ${orig_args[@]+"${orig_args[@]}"}
    fi
    command -v curl >/dev/null 2>&1 || die "请先安装 curl"
    local script_urls=()
    if [[ -n "${CYBERMONITOR_SCRIPT_URL:-}" ]]; then
      script_urls=("${CYBERMONITOR_SCRIPT_URL}")
    else
      local gh_script="https://raw.githubusercontent.com/${REPO}/main/scripts/one-click.sh"
      local cnb_script="https://cnb.cool/${REPO}/-/git/raw/main/scripts/one-click.sh"
      case "${MIRROR}" in
        cnb) script_urls=("${cnb_script}" "${gh_script}") ;;
        github) script_urls=("${gh_script}") ;;
        *) script_urls=("${gh_script}" "${cnb_script}") ;;
      esac
    fi
    local script_body="" script_url=""
    for script_url in "${script_urls[@]}"; do
      script_body="$(curl -fsSL --connect-timeout 5 --max-time 15 "${script_url}" 2>/dev/null || true)"
      [[ -n "${script_body}" ]] && break
    done
    [[ -n "${script_body}" ]] || die "无法下载安装脚本，请检查网络或指定 --mirror cnb"
    printf '%s\n' "${script_body}" | sudo env "CM_MIRROR=${MIRROR}" bash -s -- ${orig_args[@]+"${orig_args[@]}"}
    return $?
  fi
  init_platform

  local cmd="" listen="" data_dir="" version="" server_url="" token="" node_id="" net_iface="" disable_update="0" keep_data="0"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --listen) need_value "$@"; listen="$2"; shift 2 ;;
      --data-dir) need_value "$@"; data_dir="$2"; shift 2 ;;
      --version) need_value "$@"; version="$2"; shift 2 ;;
      --mirror) need_value "$@"; MIRROR="$(validate_mirror "$2")"; shift 2 ;;
      --server-url) need_value "$@"; server_url="$2"; shift 2 ;;
      --agent-token) need_value "$@"; token="$2"; shift 2 ;;
      --node-id) need_value "$@"; node_id="$2"; shift 2 ;;
      --net-iface) need_value "$@"; net_iface="$2"; shift 2 ;;
      --disable-update) disable_update="1"; shift ;;
      --keep-data) keep_data="1"; shift ;;
      -*) die "未知参数: $1" ;;
      *)
        if [[ -z "${cmd}" ]]; then
          cmd="$1"
          shift
        else
          die "未知参数: $1"
        fi
        ;;
    esac
  done

  case "${cmd}" in
    "" | install | remove | uninstall) menu ;;
    install-server) install_server "${listen}" "${data_dir}" "${version}" ;;
    install-agent) install_agent "${server_url}" "${token}" "${node_id}" "${net_iface}" "${disable_update}" "${version}" ;;
    reconnect-agent) reconnect_agent "${server_url}" "${token}" "${node_id}" "${net_iface}" "${disable_update}" "${version}" ;;
    upgrade-server) upgrade server "${version}" ;;
    upgrade-agent) upgrade agent "${version}" ;;
    uninstall-server) uninstall_server "${keep_data}" ;;
    uninstall-agent) uninstall_agent ;;
    *)
      usage
      exit 1
      ;;
  esac
}

main "$@"
