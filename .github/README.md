<div align="center">
  <img src="../docs/icon.svg" width="72" height="72" alt="CyberMonitor" />
  <h1>CyberMonitor</h1>
  <p>Lightweight, self-hosted server monitoring in a single binary — zero external database, real-time status page &amp; admin console, stateless zero-file agents.</p>
  <p>
    <a href="https://github.com/crazy0x70/CyberMonitor/releases"><img src="https://img.shields.io/github/v/release/crazy0x70/CyberMonitor?style=flat-square&color=0ea5e9" alt="Latest Release" /></a>
    <a href="https://cnb.cool/crazy0x70/CyberMonitor"><img src="https://img.shields.io/badge/CNB-China%20Mirror-f97316?style=flat-square" alt="CNB Mirror" /></a>
    <a href="https://github.com/crazy0x70/CyberMonitor/pkgs/container/cyber-monitor-server"><img src="https://img.shields.io/badge/GHCR-docker-2496ed?style=flat-square&logo=docker&logoColor=white" alt="Docker GHCR" /></a>
    <a href="../LICENSE"><img src="https://img.shields.io/github/license/crazy0x70/CyberMonitor?style=flat-square" alt="License" /></a>
  </p>
  <p><strong>English</strong> · <a href="./README_zh-CN.md">简体中文</a></p>
</div>

## Architecture

<p align="center">
  <img src="../docs/dataflow-en.svg" width="100%" alt="CyberMonitor Architecture and Data Flow" />
</p>

- **Tiered Cadence**: 1s system & GPU sampling, async ICMP / TCP probes, and low-frequency disk SMART sweeps (default `7d`), never blocking heartbeats.
- **Single-Port Transport**: Web UI, WebSocket, and Agent telemetry share `:25012` — preferring binary gRPC with automatic fallback to HTTP.
- **Zero-DB Storage & Zero-File Agent**: State and embedded TSDB live in `data/`; agents resolve identity purely in memory with zero host state files.

**Platforms**: Linux (`amd64` / `arm64` / `armv7`), macOS (`Intel` / `Apple Silicon`), Windows (`x64`; Agent also `arm64`), plus FreeBSD binaries on [Releases](https://github.com/crazy0x70/CyberMonitor/releases).

## Quick Start

> **Mainland China Mirror**: Full Chinese instructions, CNB-hosted scripts (`--mirror cnb`), releases, and anonymous Docker images (`docker.cnb.cool/crazy0x70/cybermonitor/{server,agent}:latest`) are mirrored at [cnb.cool/crazy0x70/CyberMonitor](https://cnb.cool/crazy0x70/CyberMonitor).

### 1. Deploy Server

**Linux / macOS** (auto-`sudo` on Linux; pass `sudo bash -s --` on macOS for a system daemon)

```bash
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- install-server
```

**Windows (Administrator PowerShell)**

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
& ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing 'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'))) `
  install-server
```

**Docker Run**

```bash
docker run -d \
  --name cyber-monitor-server \
  --restart always \
  -p 25012:25012 \
  -v "$PWD/data:/data" \
  ghcr.io/crazy0x70/cyber-monitor-server:latest

# Print initial username & one-time password
docker logs cyber-monitor-server
# Print randomized admin console path
sudo grep -o '"admin_path": *"[^"]*"' data/state.json
```

**Docker Compose** (all optional settings are pre-filled and commented in [server-example.yml](../server-example.yml) — just uncomment what you need)

```bash
curl -fsSLO https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/server-example.yml
docker compose -f server-example.yml up -d
```

### 2. Connect Agents

Open **Nodes → Quick Agent onboarding** in the admin console to copy a pre-filled install or node-recovery command (includes a `GitHub` / `CNB` source toggle):

**Linux / macOS**

```bash
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- install-agent \
    --server-url 'http://YOUR_SERVER:25012' \
    --agent-token 'YOUR_TOKEN'
```

**Windows (Administrator PowerShell)**

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
& ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing 'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'))) `
  install-agent `
  -ServerUrl 'http://YOUR_SERVER:25012' `
  -AgentToken 'YOUR_TOKEN'
```

**Docker Run (Linux Hosts)**

```bash
docker run -d \
  --name cyber-monitor-agent \
  --restart always \
  --network host \
  --pid host \
  -v /:/host:ro,rslave \
  -v /proc:/host/proc:ro \
  -v /sys:/host/sys:ro \
  -v /etc:/host/etc:ro \
  -e CM_SERVER_URL='http://YOUR_SERVER:25012' \
  -e CM_AGENT_TOKEN='YOUR_TOKEN' \
  ghcr.io/crazy0x70/cyber-monitor-agent:latest
```

**Docker Compose (Linux Hosts)** (all optional settings & disk SMART blocks are pre-written in [agent-example.yml](../agent-example.yml))

```bash
curl -fsSLO https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/agent-example.yml
CM_SERVER_URL='http://YOUR_SERVER:25012' \
CM_AGENT_TOKEN='YOUR_TOKEN' \
docker compose -f agent-example.yml up -d
```

> Pin a `Node ID` or reconnect after OS reinstall: append `--node-id` / `-NodeId` / `-e CM_NODE_ID`, or rebind an installed host service with `reconnect-agent --node-id 'YOUR_NODE_ID' --agent-token 'YOUR_TOKEN'`.

## Upgrade & Uninstall

- **Admin Console 1-Click Update (Recommended)**: Upgrade Server under **Settings → System info** and batch-upgrade **Linux / macOS / Windows / Docker** agents via **Nodes → Update all** (auto-falls back to CNB mirror if GitHub is unreachable; Docker agents update in-place without `docker.sock`; Docker Server recreation see [server-example.yml](../server-example.yml)).

```bash
# Linux / macOS (omit args for interactive menu; pin with --version vX.Y.Z)
SCRIPT='https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh'
curl -fsSL "$SCRIPT" | bash -s -- upgrade-server                # Upgrade Server (use upgrade-agent for Agent)
curl -fsSL "$SCRIPT" | bash -s -- uninstall-agent               # Uninstall Agent (Server untouched)
curl -fsSL "$SCRIPT" | bash -s -- uninstall-server --keep-data  # Uninstall Server (omit --keep-data to delete data/)
```

> On Windows Administrator PowerShell, run `one-click.ps1` with `upgrade-server` / `upgrade-agent` / `uninstall-agent` / `uninstall-server -KeepData`.

---

<details>
<summary><strong>Configuration &amp; Paths Reference</strong></summary>

- **Linux / macOS (system)**: Server in `/opt/CyberMonitor` (`data/`, `/etc/cybermonitor/server.conf`); Agent in `/usr/local/lib/cybermonitor-agent` (credentials in systemd `agent.conf` / launchd plist, zero state files).
- **macOS (user) / Windows**: `~/Library/Application Support/CyberMonitor{,Agent}` and `C:\ProgramData\CyberMonitor{,Agent}`.
- **Data directory (`data/`)**: `state.json` (config & profiles), `history/{network,resource,offline}/` (embedded TSDB), `server.log`.

### Server Flags & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `-listen` | `CM_LISTEN` | `:25012` | Admin / unified listen address |
| `-public-listen` | `CM_PUBLIC_LISTEN` | — | Optional separate public status & agent ingress port |
| `-data-dir` | `CM_DATA_DIR` | `./data` (`/data` in Docker) | State and time-series directory |
| `-admin-user` | `CM_ADMIN_USER` | `admin` | Initial admin username |
| `-admin-pass` | `CM_ADMIN_PASS` | Random | Initial admin password (first start only) |
| `-admin-path` | `CM_ADMIN_PATH` | Random | Custom admin console path |
| `-jwt-secret` | `CM_JWT_SECRET` | Random | JWT signing secret |
| `-agent-token` | `CM_AGENT_TOKEN` | Random | Bootstrap registration token |
| `-trust-proxy-headers` | `CM_TRUST_PROXY_HEADERS` | `false` | Trust `X-Forwarded-*` headers behind proxies |
| `-reset-password` | — | `false` | Reset admin password, print credentials, and exit |
| `-version` | — | `false` | Print version info and exit |

> **Docker / Runtime Variables (Shared)**: `TZ` (timezone, e.g. `Asia/Shanghai`), `GOMEMLIMIT` (Go GC soft limit, image default `300MiB`), `CM_MIRROR` (`auto` / `cnb` / `github`), `CM_DEPLOY_MODE` (`docker` / `binary`), `CM_ENABLE_DOCKER_UPDATE` (`1` + `/var/run/docker.sock` for container-recreation updates), `CM_DOCKER_SOCKET`, `CM_RUNTIME_USER` (`cm`; set `root` for SMART), `CM_CONTAINER_ID`.

### Agent Flags & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `-server-url` | `CM_SERVER_URL` | *(required)* | Server ingress URL (prefers gRPC, falls back to HTTP) |
| `-agent-token` | `CM_AGENT_TOKEN` | — | Bootstrap token or per-node credential |
| `-node-id` | `CM_NODE_ID` | Auto (host fingerprint) | Explicit fixed node ID |
| `-node-name` | `CM_NODE_NAME` | System hostname | Reported node name |
| `-node-alias` / `-node-group` | `CM_NODE_ALIAS` / `CM_NODE_GROUP` | — | Initial display alias and group on first report |
| `-interval` | `CM_INTERVAL` | `1s` | Sampling and reporting interval |
| `-net-iface` | `CM_NET_IFACE` | Auto | Comma-separated network interfaces to track |
| `-net-tests` / `-test-interval` | `CM_NET_TESTS` / `CM_TEST_INTERVAL` | — / `5s` | Local probe targets and interval |
| `-allow-private-remote-tests` | `CM_ALLOW_PRIVATE_REMOTE_TESTS` | `false` | Allow remote probes resolving to private IPs |
| `-disable-update` | `CM_DISABLE_UPDATE` | `false` | Disable remote self-updates |
| `-host-root` | `CM_HOST_ROOT` | `/host` | Mounted host root inside Docker |
| `-node-id-file` / `-agent-token-file` | `CM_NODE_ID_FILE` / `CM_AGENT_TOKEN_FILE` | — | Optional legacy file-based credential compatibility |
| `-version` | — | `false` | Print version info and exit |

</details>

<details>
<summary><strong>Reverse Proxy (Nginx HTTPS + gRPC + WebSocket)</strong></summary>

```nginx
server {
    listen 443 ssl http2;
    server_name monitor.example.com;
    # ssl_certificate /path/to/fullchain.pem;
    # ssl_certificate_key /path/to/privkey.pem;

    location /cyber_monitor.agentrpc.AgentService/ {
        grpc_pass grpc://127.0.0.1:25012;
    }

    location / {
        proxy_pass http://127.0.0.1:25012;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Enable `CM_TRUST_PROXY_HEADERS=true` on the server and set agents' `--server-url` to `https://monitor.example.com`.

</details>

<details>
<summary><strong>FAQ</strong></summary>

1. **Reset password**: Stop the server, run `sudo /opt/CyberMonitor/cyber-monitor-server -reset-password -data-dir /opt/CyberMonitor/data`, and restart.
2. **ICMP shows no latency**: Requires `root` or `CAP_NET_RAW`; use TCP probes in unprivileged environments.
3. **Docker disk SMART**: Uncomment the pre-filled SMART block in [agent-example.yml](../agent-example.yml) — `user: "0:0"`, `CM_RUNTIME_USER: "root"`, `cap_add` (`SYS_RAWIO`, plus `SYS_ADMIN` for NVMe), and `devices` mappings (e.g. `/dev/sda:/dev/sda`, `/dev/nvme0:/dev/nvme0`; or `/dev:/dev:ro` + `device_cgroup_rules` for multi-disk auto-discovery).
4. **Notification blocked as private IP**: SSRF protection rejects private/reserved ranges (including fake-ip proxies); enable **Allow private network addresses** in that channel's drawer.
5. **Server migration**: Copy the full `data/` directory to preserve history and secrets; **Export configuration** intentionally redacts secrets.

</details>

## Build from Source

```bash
npm --prefix internal/server/web/admin ci && npm --prefix internal/server/web/admin run build:admin
go build -o dist/cyber-monitor-server ./cmd/server
go build -o dist/cyber-monitor-agent ./cmd/agent
```

## License

Released under the [Apache-2.0](../LICENSE) License.
