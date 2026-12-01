#!/bin/sh
# 容器入口：以 root 启动时准备时区、数据目录权限与 docker.sock 组，然后降权到 cm 用户运行。
set -eu

BINARY_PATH="/app/cyber-monitor"
RUNTIME_USER="${CM_RUNTIME_USER:-cm}"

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
			if [ -f "/usr/share/zoneinfo/${TZ}" ]; then
				ln -snf "/usr/share/zoneinfo/${TZ}" /etc/localtime
				printf '%s\n' "${TZ}" >/etc/timezone
			fi
			;;
	esac
fi

if [ "${RUNTIME_USER}" = "root" ] || [ "${RUNTIME_USER}" = "0" ]; then
	exec "${BINARY_PATH}" "$@"
fi

normalize_path() {
	p="$1"
	while [ "${p}" != "/" ] && [ "${p%/}" != "${p}" ]; do
		p="${p%/}"
	done
	printf '%s' "${p}"
}

is_unsafe_dir() {
	case "$1" in
		"" | "/" | "." | ".." | \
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
	find "${dir}" ! -user "${RUNTIME_USER}" -exec chown -h "${RUNTIME_USER}:${RUNTIME_USER}" {} +
}

# 仅为凭据/节点 ID 文件准备父目录并仅调整目标文件属主，避免对 /etc 或 /var/lib 等父目录递归 chown。
own_file() {
	file="$(normalize_path "$1")"
	if [ -z "${file}" ] || is_unsafe_dir "${file}"; then
		return
	fi
	parent="$(normalize_path "$(dirname "${file}")")"
	if [ -n "${parent}" ] && ! is_unsafe_dir "${parent}"; then
		mkdir -p "${parent}"
		chown "${RUNTIME_USER}:${RUNTIME_USER}" "${parent}" 2>/dev/null || true
	fi
	if [ -e "${file}" ] || [ -L "${file}" ]; then
		chown -h "${RUNTIME_USER}:${RUNTIME_USER}" "${file}" 2>/dev/null || true
	fi
}

own_dir "${CM_DATA_DIR:-}"
if [ -n "${CM_NODE_ID_FILE:-}" ]; then own_file "${CM_NODE_ID_FILE}"; fi
if [ -n "${CM_AGENT_TOKEN_FILE:-}" ]; then own_file "${CM_AGENT_TOKEN_FILE}"; fi

# Docker 托管更新：把运行用户加入 docker.sock 的属组。
socket="${CM_DOCKER_SOCKET:-/var/run/docker.sock}"
if [ "${CM_ENABLE_DOCKER_UPDATE:-0}" = "1" ] && [ -S "${socket}" ]; then
	gid="$(stat -c '%g' "${socket}")"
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
			usermod -aG "${group}" "${RUNTIME_USER}" 2>/dev/null || true
		else
			addgroup "${RUNTIME_USER}" "${group}" 2>/dev/null || true
		fi
	fi
fi

if command -v gosu >/dev/null 2>&1; then
	exec gosu "${RUNTIME_USER}" "${BINARY_PATH}" "$@"
fi
exec su-exec "${RUNTIME_USER}" "${BINARY_PATH}" "$@"
