#!/usr/bin/env bash
# CyberMonitor 一键脚本（Linux systemd / macOS launchd）。
#
#   bash one-click.sh                                  交互菜单
#   bash one-click.sh install-server   [--listen :25012] [--data-dir DIR] [--version V]
#   bash one-click.sh install-agent    --server-url URL --agent-token TOKEN
#                                      [--node-id ID] [--net-iface IFACE] [--disable-update] [--version V]
#   bash one-click.sh reconnect-agent  --node-id ID --agent-token TOKEN
#                                      [--server-url URL] [--net-iface IFACE] [--disable-update] [--version V]
#   bash one-click.sh upgrade-server   [--version V]
#   bash one-click.sh upgrade-agent    [--version V]
#   bash one-click.sh uninstall-server [--keep-data]
#   bash one-click.sh uninstall-agent
#
# Linux 需要 root（非 root 时自动通过 sudo 提权）。macOS 用 sudo 运行安装系统级服务（开机自启），
# 不用 sudo 安装到当前用户（登录自启）。
set -euo pipefail

REPO="crazy0x70/CyberMonitor"
_HAS_INSTALL_DIR="${INSTALL_DIR:+1}"
_HAS_CONF_DIR="${CONF_DIR:+1}"
_HAS_LAUNCHD_DIR="${LAUNCHD_DIR:+1}"
_HAS_LOG_DIR="${LOG_DIR:+1}"
INSTALL_DIR="${INSTALL_DIR:-/opt/CyberMonitor}"
CONF_DIR="${CONF_DIR:-/etc/cybermonitor}"
SYSTEMD_DIR="${SYSTEMD_SERVICE_DIR:-/etc/systemd/system}"
LAUNCHD_DIR="${LAUNCHD_DIR:-/Library/LaunchDaemons}"
LAUNCHD_DOMAIN="system"
LOG_DIR="${LOG_DIR:-/var/log}"
LABEL_PREFIX="io.github.crazy0x70.cyber-monitor"
DEFAULT_LISTEN=":25012"
OS=""
ARCH=""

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
  bash one-click.sh install-server   [--listen :25012] [--data-dir DIR] [--version V]
  bash one-click.sh install-agent    --server-url URL --agent-token TOKEN
                                     [--node-id ID] [--net-iface IFACE] [--disable-update] [--version V]
  bash one-click.sh reconnect-agent  --node-id ID --agent-token TOKEN
                                     [--server-url URL] [--net-iface IFACE] [--disable-update] [--version V]
  bash one-click.sh upgrade-server   [--version V]
  bash one-click.sh upgrade-agent    [--version V]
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
  elif [[ "$(id -u)" -ne 0 ]]; then
    [[ -n "${_HAS_INSTALL_DIR}" ]] || INSTALL_DIR="${HOME}/CyberMonitor"
    [[ -n "${_HAS_CONF_DIR}" ]] || CONF_DIR="${HOME}/CyberMonitor/etc"
    [[ -n "${_HAS_LAUNCHD_DIR}" ]] || LAUNCHD_DIR="${HOME}/Library/LaunchAgents"
    LAUNCHD_DOMAIN="gui/$(id -u)"
    [[ -n "${_HAS_LOG_DIR}" ]] || LOG_DIR="${HOME}/Library/Logs"
  fi
}

default_data_dir() {
  echo "${INSTALL_DIR}/data"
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

resolve_version() {
  local version="${1:-}"
  if [[ -z "${version}" || "${version}" == "latest" ]]; then
    version=""
    local headers="" location="" effective_url=""

    # Tier 1: 单跳 GET 提取 Location 响应头（避免 HEAD 被边缘限流，且不消耗 API 配额）。
    headers="$(curl -fsS --connect-timeout 5 --max-time 10 \
      -H "User-Agent: CyberMonitor-Installer" \
      -D - -o /dev/null "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
    if [[ -n "${headers}" ]]; then
      location="$(printf '%s\n' "${headers}" | awk '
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
      ')"
      if [[ -n "${location}" ]]; then
        version="$(extract_release_tag "${location}" || true)"
      fi
    fi

    # Tier 2: 透明代理场景下跟随重定向 GET 并校验最终 URL。
    if [[ -z "${version}" ]]; then
      effective_url="$(curl -fsSL --connect-timeout 5 --max-time 12 \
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
      api_code="$(curl -sSL --connect-timeout 5 --max-time 15 \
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
      if [[ -z "${version}" && "${api_code}" == "404" ]]; then
        die "仓库还没有发布版本"
      fi
    fi

    if [[ -z "${version}" || "${version}" == "latest" ]]; then
      die "无法获取最新版本（GitHub 访问受限或触发限流），请稍后重试或追加 --version 指定版本"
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

# download_binary server|agent VERSION：下载、校验后原子替换 INSTALL_DIR 下的程序。
download_binary() {
  local type="$1" version="$2"
  local asset="cyber-monitor-${type}-${OS}-${ARCH}"
  local base="https://github.com/${REPO}/releases/download/${version}"
  local target="${INSTALL_DIR}/cyber-monitor-${type}"
  local tmp expected
  mkdir -p "${INSTALL_DIR}"
  tmp="$(mktemp "${INSTALL_DIR}/.download.XXXXXX")"
  echo "下载 ${asset} ${version} ..."
  if ! curl -fL --progress-bar "${base}/${asset}" -o "${tmp}"; then
    rm -f "${tmp}"
    die "下载失败: ${base}/${asset}"
  fi
  expected="$(curl -fsSL "${base}/SHA256SUMS" | awk -v a="${asset}" '{
    h = tolower($1)
    n = $2
    sub(/\r$/, "", n)
    sub(/^\*/, "", n)
    sub(/^\.\//, "", n)
    if (n == a && length(h) == 64 && h ~ /^[0-9a-f]+$/) { print h; exit }
  }')" || true
  if [[ -z "${expected}" || "$(sha256_of "${tmp}")" != "${expected}" ]]; then
    rm -f "${tmp}"
    die "校验失败: ${asset}"
  fi
  chmod 755 "${tmp}"
  mv -f "${tmp}" "${target}"
}

# ---------- 配置文件（KEY=VALUE，每行一项） ----------

# write_secret_file FILE VALUE：以 0600 权限原子写入单行密钥/标识文件。
write_secret_file() {
  local file="$1" value="$2" dir tmp
  dir="$(dirname "${file}")"
  mkdir -p "${dir}"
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
  value="$(awk -v k="${key}=" 'index($0, k) == 1 { print substr($0, length(k) + 1); exit }' "${file}")"
  if [[ "${#value}" -ge 2 && "${value}" == \"*\" ]]; then
    value="${value:1:${#value}-2}"
    value="${value//\\\$/\$}"
    value="${value//\\\"/\"}"
    value="${value//\\\\/\\}"
  fi
  printf '%s\n' "${value}"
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
  local bin="${INSTALL_DIR}/cyber-monitor-${type}"
  local conf="${CONF_DIR}/${type}.conf"
  write_conf "${conf}" "$@"
  if [[ "${OS}" == "linux" ]]; then
    cat >"${SYSTEMD_DIR}/cyber-monitor-${type}.service" <<EOF
[Unit]
Description=CyberMonitor ${type}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${conf}
ExecStart=${bin}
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

# ---------- Server ----------

install_server() {
  local listen="$1" data_dir="$2" version i
  local conf="${CONF_DIR}/server.conf"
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
  if [[ -z "${admin_pass}" ]]; then
    write_service server "CM_LISTEN=${listen}" "CM_DATA_DIR=${data_dir}"
  else
    write_service server "CM_LISTEN=${listen}" "CM_DATA_DIR=${data_dir}" "CM_ADMIN_PASS=${admin_pass}"
    # 首次启动写出 state.json 后，去掉配置里的明文密码再重启。
    for i in $(seq 1 30); do
      [[ -f "${data_dir}/state.json" ]] && break
      sleep 1
    done
    write_service server "CM_LISTEN=${listen}" "CM_DATA_DIR=${data_dir}"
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
  local data_dir
  data_dir="$(read_conf "${CONF_DIR}/server.conf" CM_DATA_DIR)"
  data_dir="${data_dir:-$(default_data_dir)}"
  remove_service server
  rm -rf "${INSTALL_DIR}"/.cm-update-* "${INSTALL_DIR}"/.download.*
  rm -f "${INSTALL_DIR}/cyber-monitor-server" "${INSTALL_DIR}/cyber-monitor-server.backup" "${CONF_DIR}/server.conf"
  if [[ "${keep_data}" == "1" ]]; then
    echo "已保留数据目录: ${data_dir}"
  elif [[ "${data_dir}" == "$(default_data_dir)" ]]; then
    rm -rf "${data_dir}"
  else
    echo "自定义数据目录未删除，如不再需要请手动删除: ${data_dir}"
  fi
  rmdir "${CONF_DIR}" "${INSTALL_DIR}" 2>/dev/null || true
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

install_agent() {
  local server_url="$1" token="$2" node_id="$3" net_iface="$4" disable_update="$5" version
  [[ -n "${server_url}" ]] || server_url="$(read_conf "${CONF_DIR}/agent.conf" CM_SERVER_URL)"
  while [[ "${server_url}" == */ ]]; do
    server_url="${server_url%/}"
  done
  [[ -n "${server_url}" ]] || die "缺少 --server-url"
  [[ -n "${token}" ]] || die "缺少 --agent-token"
  local id_file="${INSTALL_DIR}/.cybermonitor-node-id"
  local token_file="${INSTALL_DIR}/.cybermonitor-agent-token"
  if [[ -n "${node_id}" ]]; then
    node_id="$(validate_node_id "${node_id}")"
  elif [[ -f "${id_file}" ]]; then
    local bom
    bom="$(printf '\357\273\277')"
    node_id="$(awk 'NR == 1 { gsub(/\r/, ""); print; exit }' "${id_file}")"
    node_id="${node_id#${bom}}"
    node_id="$(printf '%s\n' "${node_id}" | awk '{ gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, ""); print; exit }')"
    if [[ -n "${node_id}" ]]; then
      node_id="$(validate_node_id "${node_id}")"
    fi
  fi
  if [[ -z "${node_id}" ]]; then
    node_id="node-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  fi
  version="$(resolve_version "$6")"

  # 用接入 Token 换取本节点专属凭据。
  local node_token
  node_token="$(request_node_token "${server_url}" "${token}" "${node_id}")"

  download_binary agent "${version}"
  ensure_smartmontools
  write_secret_file "${id_file}" "${node_id}"
  write_secret_file "${token_file}" "${node_token}"
  local env=("CM_SERVER_URL=${server_url}" "CM_NODE_ID_FILE=${id_file}" "CM_AGENT_TOKEN_FILE=${token_file}")
  [[ -z "${net_iface}" ]] || env+=("CM_NET_IFACE=${net_iface}")
  [[ "${disable_update}" != "1" ]] || env+=("CM_DISABLE_UPDATE=1")
  write_service agent "${env[@]}"
  echo
  echo "CyberMonitor Agent ${version} 已安装并启动"
  echo "  Node ID: ${node_id}"
}

reconnect_agent() {
  local server_url="$1" token="$2" node_id="$3" net_iface="$4" disable_update="$5" version="$6"
  [[ -n "${node_id}" ]] || die "缺少 --node-id"
  node_id="$(validate_node_id "${node_id}")"
  [[ -n "${token}" ]] || die "缺少 --agent-token"

  local conf="${CONF_DIR}/agent.conf"
  [[ -n "${server_url}" ]] || server_url="$(read_conf "${conf}" CM_SERVER_URL)"
  while [[ "${server_url}" == */ ]]; do
    server_url="${server_url%/}"
  done
  [[ -n "${server_url}" ]] || die "缺少 --server-url（未检测到已安装的 Agent 配置）"

  if [[ ! -x "${INSTALL_DIR}/cyber-monitor-agent" ]]; then
    install_agent "${server_url}" "${token}" "${node_id}" "${net_iface}" "${disable_update}" "${version}"
    return
  fi

  local id_file="${INSTALL_DIR}/.cybermonitor-node-id"
  local token_file="${INSTALL_DIR}/.cybermonitor-agent-token"
  local node_token
  node_token="$(request_node_token "${server_url}" "${token}" "${node_id}")"

  write_secret_file "${id_file}" "${node_id}"
  write_secret_file "${token_file}" "${node_token}"

  local cur_server_url="" cur_net_iface="" cur_disable_update="" cur_id_file="" cur_token_file="" cur_explicit_id=""
  local need_rewrite="0"
  if [[ ! -f "${conf}" ]]; then
    need_rewrite="1"
  else
    cur_server_url="$(read_conf "${conf}" CM_SERVER_URL)"
    cur_net_iface="$(read_conf "${conf}" CM_NET_IFACE)"
    cur_disable_update="$(read_conf "${conf}" CM_DISABLE_UPDATE)"
    cur_id_file="$(read_conf "${conf}" CM_NODE_ID_FILE)"
    cur_token_file="$(read_conf "${conf}" CM_AGENT_TOKEN_FILE)"
    cur_explicit_id="$(read_conf "${conf}" CM_NODE_ID)"
    if [[ "${server_url}" != "${cur_server_url}" ]] ||
      [[ -n "${net_iface}" && "${net_iface}" != "${cur_net_iface}" ]] ||
      [[ "${disable_update}" == "1" && "${cur_disable_update}" != "1" ]] ||
      [[ "${cur_id_file}" != "${id_file}" ]] ||
      [[ "${cur_token_file}" != "${token_file}" ]] ||
      [[ -n "${cur_explicit_id}" ]]; then
      need_rewrite="1"
    fi
  fi
  if [[ "${OS}" == "linux" && ! -f "${SYSTEMD_DIR}/cyber-monitor-agent.service" ]]; then
    need_rewrite="1"
  elif [[ "${OS}" == "darwin" && ! -f "${LAUNCHD_DIR}/${LABEL_PREFIX}-agent.plist" ]]; then
    need_rewrite="1"
  fi

  if [[ "${need_rewrite}" == "1" ]]; then
    local effective_net_iface="${net_iface:-${cur_net_iface}}"
    local effective_disable_update="${cur_disable_update}"
    if [[ "${disable_update}" == "1" ]]; then
      effective_disable_update="1"
    fi
    local env=("CM_SERVER_URL=${server_url}" "CM_NODE_ID_FILE=${id_file}" "CM_AGENT_TOKEN_FILE=${token_file}")
    [[ -z "${effective_net_iface}" ]] || env+=("CM_NET_IFACE=${effective_net_iface}")
    [[ -z "${effective_disable_update}" ]] || env+=("CM_DISABLE_UPDATE=${effective_disable_update}")
    write_service agent "${env[@]}"
  else
    restart_service agent
  fi
  echo
  echo "CyberMonitor Agent 已重新绑定并重启"
  echo "  Node ID: ${node_id}"
}

uninstall_agent() {
  remove_service agent
  rm -rf "${INSTALL_DIR}"/.cm-update-* "${INSTALL_DIR}"/.download.*
  rm -f "${INSTALL_DIR}/cyber-monitor-agent" "${INSTALL_DIR}/cyber-monitor-agent.backup" "${CONF_DIR}/agent.conf" \
    "${INSTALL_DIR}/.cybermonitor-node-id" "${INSTALL_DIR}/.cybermonitor-agent-token"
  rmdir "${CONF_DIR}" "${INSTALL_DIR}" 2>/dev/null || true
  echo "已卸载 CyberMonitor Agent"
}

# ---------- 升级 ----------

upgrade() {
  local type="$1" version
  [[ -x "${INSTALL_DIR}/cyber-monitor-${type}" ]] || die "未找到已安装的 ${type}: ${INSTALL_DIR}/cyber-monitor-${type}"
  version="$(resolve_version "$2")"
  download_binary "${type}" "${version}"
  if [[ "${type}" == "agent" ]]; then
    ensure_smartmontools
  fi
  restart_service "${type}"
  echo "CyberMonitor ${type} 已升级到 ${version}"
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
      local default_url url token node_id_input
      default_url="$(read_conf "${CONF_DIR}/agent.conf" CM_SERVER_URL)"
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
  local cmd="${1:-}"
  [[ $# -eq 0 ]] || shift
  case "${cmd}" in
    -h | --help | help)
      usage
      return
      ;;
  esac
  if [[ "$(uname -s)" == "Linux" && "$(id -u)" -ne 0 ]]; then
    command -v sudo >/dev/null 2>&1 || die "请使用 root 运行"
    local script_path="${BASH_SOURCE[0]:-}"
    if [[ -n "${script_path}" && -f "${script_path}" && -r "${script_path}" ]]; then
      exec sudo bash "${script_path}" ${orig_args[@]+"${orig_args[@]}"}
    fi
    command -v curl >/dev/null 2>&1 || die "请先安装 curl"
    local script_url="${CYBERMONITOR_SCRIPT_URL:-https://raw.githubusercontent.com/${REPO}/main/scripts/one-click.sh}"
    curl -fsSL "${script_url}" | sudo bash -s -- ${orig_args[@]+"${orig_args[@]}"}
    return $?
  fi
  init_platform

  local listen="" data_dir="" version="" server_url="" token="" node_id="" net_iface="" disable_update="0" keep_data="0"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --listen) need_value "$@"; listen="$2"; shift 2 ;;
      --data-dir) need_value "$@"; data_dir="$2"; shift 2 ;;
      --version) need_value "$@"; version="$2"; shift 2 ;;
      --server-url) need_value "$@"; server_url="$2"; shift 2 ;;
      --agent-token) need_value "$@"; token="$2"; shift 2 ;;
      --node-id) need_value "$@"; node_id="$2"; shift 2 ;;
      --net-iface) need_value "$@"; net_iface="$2"; shift 2 ;;
      --disable-update) disable_update="1"; shift ;;
      --keep-data) keep_data="1"; shift ;;
      *) die "未知参数: $1" ;;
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
