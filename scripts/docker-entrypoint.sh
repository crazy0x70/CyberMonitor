#!/bin/sh
# 容器入口：以 root 启动时准备时区、数据目录权限与 docker.sock 组，然后降权到 cm 用户运行。
set -eu

BINARY_PATH="/app/cyber-monitor"
RUNTIME_USER="${CM_RUNTIME_USER:-cm}"
runtime_uid="${RUNTIME_USER%%:*}"
runtime_gid=""
case "${RUNTIME_USER}" in
	*:*) runtime_gid="${RUNTIME_USER#*:}" ;;
esac
if [ -n "${runtime_gid}" ]; then
	runtime_owner="${runtime_uid}:${runtime_gid}"
else
	runtime_primary_gid="$(id -g "${runtime_uid}" 2>/dev/null || printf '%s' "${runtime_uid}")"
	runtime_owner="${runtime_uid}:${runtime_primary_gid}"
fi

if [ "${1:-}" = "docker-recreate-helper" ]; then
	exec "${BINARY_PATH}" "$@"
fi

if [ "$(id -u)" -ne 0 ]; then
	exec "${BINARY_PATH}" "$@"
fi

if [ -n "${TZ:-}" ]; then
	case "${TZ}" in
		/* | *..*) ;;
		*)
			if [ -f "/usr/share/zoneinfo/${TZ}" ] && [ -w /etc ]; then
				ln -snf "/usr/share/zoneinfo/${TZ}" /etc/localtime 2>/dev/null || true
				printf '%s\n' "${TZ}" >/etc/timezone 2>/dev/null || true
			fi
			;;
	esac
fi

case "${RUNTIME_USER}" in
	root | 0 | root:root | root:0 | 0:0 | 0:root)
		exec "${BINARY_PATH}" "$@"
		;;
esac

normalize_path() {
	p="$1"
	while [ "${p}" != "/" ] && [ "${p%/}" != "${p}" ]; do
		p="${p%/}"
	done
	printf '%s' "${p}"
}

is_unsafe_dir() {
	case "$1" in
		"" | "/" | "." | ".." | "../"* | *"/.." | *"/../"* | \
		"/etc" | "/usr" | "/var" | "/var/lib" | "/opt" | "/root" | "/home" | \
		"/bin" | "/sbin" | "/lib" | "/lib64" | \
		"/proc" | "/sys" | "/dev" | "/run" | "/tmp" | "/host" | "/host/"*)
			return 0
			;;
		*)
			return 1
			;;
	esac
}

# 让运行用户拥有目录：只改属主不对的条目，避免每次启动重写整个历史数据目录。
own_dir() {
	dir="$(normalize_path "$1")"
	if is_unsafe_dir "${dir}"; then
		return
	fi
	mkdir -p "${dir}"
	find "${dir}" ! -user "${runtime_uid}" -exec chown -h "${runtime_owner}" {} +
}

# 仅在目录已存在且可写时调整属主，确保 --read-only 只读根文件系统容器仍能正常启动。
own_dir_if_writable() {
	dir="$(normalize_path "$1")"
	if [ -z "${dir}" ] || is_unsafe_dir "${dir}" || [ ! -d "${dir}" ]; then
		return 0
	fi
	if [ ! -w "${dir}" ]; then
		return 0
	fi
	find "${dir}" ! -user "${runtime_uid}" -exec chown -h "${runtime_owner}" {} + 2>/dev/null || true
}

# 仅为凭据/节点 ID 文件准备父目录并仅调整目标文件属主，避免对 /etc 或 /var/lib 等父目录递归 chown。
own_file() {
	file="$(normalize_path "$1")"
	if [ -z "${file}" ] || is_unsafe_dir "${file}"; then
		return
	fi
	parent="$(normalize_path "$(dirname "${file}")")"
	if [ -n "${parent}" ] && ! is_unsafe_dir "${parent}"; then
		mkdir -p "${parent}" 2>/dev/null || true
		chown "${runtime_owner}" "${parent}" 2>/dev/null || true
	fi
	if [ -e "${file}" ] || [ -L "${file}" ]; then
		chown -h "${runtime_owner}" "${file}" 2>/dev/null || true
	fi
}

own_dir_if_writable "/app"
if [ -d "/var/lib/cybermonitor-agent" ]; then
	own_dir_if_writable "/var/lib/cybermonitor-agent"
	chmod 0700 "/var/lib/cybermonitor-agent" 2>/dev/null || true
fi
if [ -d "/state" ]; then
	own_dir_if_writable "/state"
fi
own_dir "${CM_DATA_DIR:-}"
if [ -n "${CM_NODE_ID_FILE:-}" ]; then own_file "${CM_NODE_ID_FILE}"; fi
if [ -n "${CM_AGENT_TOKEN_FILE:-}" ]; then own_file "${CM_AGENT_TOKEN_FILE}"; fi

# Docker 托管更新：把运行用户加入 docker.sock 的属组；只读根文件系统或带 :gid / 数字 UID 时回退为 uid:gid 传给 gosu/su-exec。
exec_user="${RUNTIME_USER}"
socket="${CM_DOCKER_SOCKET:-/var/run/docker.sock}"
if [ "${CM_ENABLE_DOCKER_UPDATE:-0}" = "1" ] && [ -S "${socket}" ]; then
	gid="$(stat -c '%g' "${socket}")"
	added_group="0"
	if [ -z "${runtime_gid}" ] && [ -w /etc/group ]; then
		group="$(awk -F: -v gid="${gid}" '$3 == gid { print $1; exit }' /etc/group)"
		if [ -z "${group}" ]; then
			group="dockerhost-${gid}"
			if command -v groupadd >/dev/null 2>&1; then
				groupadd --gid "${gid}" --system "${group}" 2>/dev/null || \
					group="$(awk -F: -v gid="${gid}" '$3 == gid { print $1; exit }' /etc/group)"
			else
				addgroup -g "${gid}" -S "${group}" 2>/dev/null || \
					group="$(awk -F: -v gid="${gid}" '$3 == gid { print $1; exit }' /etc/group)"
			fi
		fi
		if [ -n "${group}" ]; then
			if command -v usermod >/dev/null 2>&1; then
				if usermod -aG "${group}" "${runtime_uid}" 2>/dev/null; then
					added_group="1"
				fi
			elif addgroup "${runtime_uid}" "${group}" 2>/dev/null; then
				added_group="1"
			fi
		fi
	fi
	if [ "${added_group}" != "1" ] && [ -n "${gid}" ]; then
		exec_user="${runtime_uid}:${gid}"
	fi
	sock_mode="$(stat -c '%a' "${socket}" 2>/dev/null || true)"
	case "${sock_mode}" in
		[0-7][0-7][0-7]|[0-7][0-7][0-7][0-7])
			if [ "$(( (0${sock_mode} & 060) != 060 && (0${sock_mode} & 006) != 006 ))" -eq 1 ]; then
				echo "警告: ${socket} 权限为 ${sock_mode}（组用户不可读写），降权运行用户 ${exec_user} 将无法调用 Docker API；请修正宿主机 docker.sock 组权限或设置 CM_RUNTIME_USER=root" >&2
			fi
			;;
	esac
fi

if command -v gosu >/dev/null 2>&1; then
	exec gosu "${exec_user}" "${BINARY_PATH}" "$@"
fi
exec su-exec "${exec_user}" "${BINARY_PATH}" "$@"
