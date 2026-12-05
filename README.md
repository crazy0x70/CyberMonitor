<div align="center">
  <img src="./docs/icon.svg" width="72" height="72" alt="CyberMonitor" />
  <h1>CyberMonitor</h1>
  <p>Lightweight, self-hosted server monitoring. A single server binary embeds both the public status page and the admin console with zero external database dependencies—all state and time-series history reside in a single data directory.</p>
  <p><strong>English</strong> · <a href="./README_zh-CN.md">简体中文</a></p>
</div>

## Features

- **Real-Time Status Page**: Updates node status, CPU, memory, disk, GPU, and network throughput every second. Includes utilization-based progress bar coloring, multi-keyword hardware and cross-locale search (`/`), TCP / ICMP latency and packet-loss charts (`1H` / `1D` / `1W` with optional spike clipping), light/dark themes, and English/Chinese UI.
- **Hardware & SMART Telemetry**: Automatically detects host virtualization (`KVM`, `Xen`, `LXC`, `VMware`, `Hyper-V`, etc.) with manual admin override and bare-metal suppression. Clickable detail dialogs expose per-disk model, media type, capacity, SMART power-on hours, and cumulative/live R/W, alongside GPU model, dedicated/shared memory, engine utilization, temperature, power draw, and driver metadata.
- **Unified Admin Console**: Central dashboard featuring online rate, active alerts, aggregate network throughput, control-server load, full-width node overview, and resource hotspots. Supports hierarchical groups/tags, expiry & renewal tracking, monthly traffic quotas, per-node disk SMART intervals (`1d` / `1w` / `1m`), and per-node probe assignments.
- **Multi-Metric Alerting & Notifications**: Windowed rules across CPU, memory, disk, GPU, bandwidth, connection counts, probe latency/loss, offline state, expiry, and traffic quotas. Delivers structured alert and recovery notices via Telegram (with interactive `/status` and `/ai` bot commands), Feishu, DingTalk, WeCom, Slack, Bark, and SMTP email.
- **AI Operations Assistant**: Reasons over live hardware/SMART/GPU snapshots and `1H` / `1D` / `7D` resource and network time-series summaries through OpenAI and OpenAI-compatible APIs.
- **One-Click Fleet Updates**: Upgrade the control server and all connected agents directly from the admin console (supported on Linux, macOS, and Docker deployments with Docker socket access).
- **Low Overhead & Hardened Access**: ~35 MB idle server memory footprint with direct OS counter collection. Includes randomized admin path, GitHub / OIDC SSO, Cloudflare Turnstile verification, and brute-force lockout.

**Supported Platforms**: Linux (`amd64`, `arm64`, `armv7`), macOS (`Intel`, `Apple Silicon`), and Windows (`x64`; Agent also supports `arm64`). FreeBSD binaries are published on the [Releases](https://github.com/crazy0x70/CyberMonitor/releases) page.

## Architecture & Data Flow

<p align="center">
  <img src="./docs/dataflow-en.svg" width="100%" alt="CyberMonitor Architecture and Data Flow" />
</p>

- **Tiered Collection Cadence**: Agents sample live system and GPU counters every second, execute ICMP / TCP probes asynchronously on background workers, and run physical disk & SMART sweeps on a configurable low-frequency schedule (default `7d`; configurable to `1d` / `7d` / `30d`) so slow hardware probes never block 1s heartbeats.
- **Single-Port Transport**: Agents enroll with a bootstrap token to obtain an isolated per-node credential and communicate over a single port (default `25012`), preferring gRPC with automatic fallback to plain HTTP when traversing proxies without gRPC support.
- **Zero-Dependency Local Storage**: Configuration, node profiles, and traffic quota counters are persisted in `data/state.json`, while probe metrics, resource trends, and offline sessions are stored in embedded TSDB directories under `data/history/`. Backing up or migrating only requires copying the `data/` directory.

## Quick Start

### 1. Deploy the Server

#### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- install-server
```

Upon completion, the installer prints the status page URL, randomized admin console path, admin username, and one-time initial password. Change the password immediately after first sign-in.

- Default listen address is `:25012`. Override with `--listen :8080` and `--data-dir /path`.
- On Linux, non-root users are automatically elevated via `sudo`, while `root` runs directly without requiring `sudo`. On macOS, omitting `sudo` installs a user-scoped service under `~/CyberMonitor/` (pipe to `sudo bash -s --` for a system-wide service).

#### Windows (Administrator PowerShell)

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
& ([scriptblock]::Create((
  Invoke-RestMethod -UseBasicParsing `
    'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
))) install-server
```

#### Docker

```bash
docker run -d --name cyber-monitor-server --restart=always \
  -p 25012:25012 \
  -v "$PWD/data:/data" \
  ghcr.io/crazy0x70/cyber-monitor-server:latest

# View initial admin username and one-time password
docker logs cyber-monitor-server
# View the randomized admin console path
sudo grep -o '"admin_path": *"[^"]*"' data/state.json
```

See [server-example.yml](./server-example.yml) for a complete Docker Compose configuration.

### 2. Enroll Monitored Nodes (Agent)

Open **Nodes** in the admin console and click the pre-filled command in the **Quick Agent onboarding** panel to copy it:

#### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- install-agent \
    --server-url 'http://YOUR_SERVER:25012' \
    --agent-token 'YOUR_TOKEN'
```

#### Windows (Administrator PowerShell)

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
& ([scriptblock]::Create((
  Invoke-RestMethod -UseBasicParsing `
    'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
))) install-agent `
  -ServerUrl 'http://YOUR_SERVER:25012' `
  -AgentToken 'YOUR_TOKEN'
```

#### Docker (Linux Hosts)

```bash
docker run -d --name cyber-monitor-agent --restart=always \
  --net=host --pid=host \
  -v /:/host:ro \
  -v "$PWD/agent-state:/state" \
  -e CM_SERVER_URL='http://YOUR_SERVER:25012' \
  -e CM_AGENT_TOKEN='YOUR_TOKEN' \
  -e CM_NODE_ID_FILE='/state/.cybermonitor-node-id' \
  -e CM_AGENT_TOKEN_FILE='/state/.cybermonitor-agent-token' \
  ghcr.io/crazy0x70/cyber-monitor-agent:latest
```

The node appears in both the status page and admin console within seconds. See [agent-example.yml](./agent-example.yml) for a full Compose file including persistent state volumes and optional SMART permissions. For Linux script installs, non-root users are elevated via `sudo` automatically while `root` runs directly without requiring `sudo`.

- **Pin a fixed `Node ID`**: To assign a fixed custom ID at initial deployment, add `-e CM_NODE_ID='YOUR_NODE_ID'` to the command above (or uncomment `CM_NODE_ID` in [agent-example.yml](./agent-example.yml)).
- **Identity precedence & persistence**: The Agent resolves node identity in order: `CM_NODE_ID` > `CM_NODE_ID_FILE` > host fingerprint (`/host`). When both `CM_NODE_ID` and `CM_NODE_ID_FILE` are configured, `CM_NODE_ID` is automatically synced into the state file so the node keeps its identity across container recreations and image upgrades.

#### Reconnect an Existing Node After OS Reinstall

When reinstalling an OS or rebinding a host to an existing registered node (preserving its config, groups, alerts, traffic quotas, and time-series history), reuse the node's original `Node ID`:

- **Admin Console One-Click Copy (Recommended)**: Pick the existing node from the selector in **Nodes → Quick Agent onboarding**, or open the offline node's detail drawer to copy its pre-filled reconnect command.

- **Linux / macOS**:

  ```bash
  # Fresh install on a reinstalled host bound to an existing Node ID
  curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
    | bash -s -- install-agent \
      --server-url 'http://YOUR_SERVER:25012' \
      --agent-token 'YOUR_TOKEN' \
      --node-id 'YOUR_NODE_ID'

  # Rebind an already-installed Agent to an existing Node ID
  # Omit --server-url to reuse the existing config; if not yet installed or
  # changing the server address, append: --server-url 'http://YOUR_SERVER:25012'
  curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
    | bash -s -- reconnect-agent \
      --node-id 'YOUR_NODE_ID' \
      --agent-token 'YOUR_TOKEN'
  ```

- **Windows (Administrator PowerShell)**:

  ```powershell
  # Fresh install on a reinstalled host bound to an existing Node ID
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
  & ([scriptblock]::Create((
    Invoke-RestMethod -UseBasicParsing `
      'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
  ))) install-agent `
    -ServerUrl 'http://YOUR_SERVER:25012' `
    -AgentToken 'YOUR_TOKEN' `
    -NodeId 'YOUR_NODE_ID'

  # Rebind an already-installed Agent to an existing Node ID
  # Omit -ServerUrl to reuse the existing config; if not yet installed or
  # changing the server address, append: -ServerUrl 'http://YOUR_SERVER:25012'
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
  & ([scriptblock]::Create((
    Invoke-RestMethod -UseBasicParsing `
      'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
  ))) reconnect-agent `
    -NodeId 'YOUR_NODE_ID' `
    -AgentToken 'YOUR_TOKEN'
  ```

- **Docker (Fixed Node ID / OS Reinstall or Host Migration Recovery)**: Find the existing node's `Node ID` in **Nodes** or its **Node detail drawer**, then start the container with `-e CM_NODE_ID='YOUR_NODE_ID'`, `-e CM_AGENT_TOKEN='YOUR_TOKEN'`, and the persistent state volume `-v "$PWD/agent-state:/state"` (with `CM_NODE_ID_FILE` and `CM_AGENT_TOKEN_FILE`). `CM_NODE_ID` takes highest precedence and is automatically synced into `CM_NODE_ID_FILE`; the Agent exchanges `CM_AGENT_TOKEN` for that node's dedicated token (automatically refreshing and replacing `/state` even if it previously held another node's token), preserving all config, groups, alerts, traffic quotas, and historical charts.

  `docker run`:

  ```bash
  # If an older container exists on this host, remove it first:
  # docker rm -f cyber-monitor-agent
  docker run -d --name cyber-monitor-agent --restart=always \
    --net=host --pid=host \
    -v /:/host:ro \
    -v "$PWD/agent-state:/state" \
    -e CM_SERVER_URL='http://YOUR_SERVER:25012' \
    -e CM_AGENT_TOKEN='YOUR_TOKEN' \
    -e CM_NODE_ID='YOUR_NODE_ID' \
    -e CM_NODE_ID_FILE='/state/.cybermonitor-node-id' \
    -e CM_AGENT_TOKEN_FILE='/state/.cybermonitor-agent-token' \
    ghcr.io/crazy0x70/cyber-monitor-agent:latest
  ```

  `docker compose` (using [agent-example.yml](./agent-example.yml)):

  ```bash
  # 1. Uncomment and set in agent-example.yml: CM_NODE_ID: "YOUR_NODE_ID"
  # 2. Start or recreate the container (set CM_VERSION to latest or e.g. v0.9.5)
  CM_VERSION=latest \
  CM_SERVER_URL='http://YOUR_SERVER:25012' \
  CM_AGENT_TOKEN='YOUR_TOKEN' \
    docker compose -f agent-example.yml up -d --force-recreate
  ```

- **Standalone Binary**: Pass `-node-id` when launching the binary directly:

  ```bash
  ./cyber-monitor-agent \
    -server-url 'http://YOUR_SERVER:25012' \
    -agent-token 'YOUR_TOKEN' \
    -node-id 'YOUR_NODE_ID'
  ```

## Upgrade & Uninstall

### Upgrade

1. **Admin Console One-Click Update (Recommended)**:
   - Update the server under **Settings → System info**.
   - Update all connected agents via **Update all** on the **Nodes** page.
   - Supported on Linux, macOS, and Docker containers with Docker socket access (see [server-example.yml](./server-example.yml)). For Windows, use the upgrade script below.
2. **Script Upgrade** (preserves configuration and history):

   ```bash
   # Linux / macOS (replace upgrade-server with upgrade-agent to upgrade the Agent)
   curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
     | bash -s -- upgrade-server

   # Upgrade to a specific version
   curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
     | bash -s -- upgrade-server --version v1.2.3
   ```

   ```powershell
   # Windows (Administrator PowerShell; replace upgrade-server with upgrade-agent for the Agent)
   [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
   & ([scriptblock]::Create((
     Invoke-RestMethod -UseBasicParsing `
       'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
   ))) upgrade-server
   ```

3. **Docker Image Upgrade**:
   - Keep your original `-v "$PWD/data:/data"` volume and environment variables when upgrading the server.
   - Keep `-v "$PWD/agent-state:/state"` (with `CM_NODE_ID_FILE` and `CM_AGENT_TOKEN_FILE`) or `-e CM_NODE_ID` when upgrading the Agent so it retains the same node identity across image upgrades:

   ```bash
   # Upgrade the server (preserve your original data volume and env vars)
   docker pull ghcr.io/crazy0x70/cyber-monitor-server:latest
   docker rm -f cyber-monitor-server
   docker run -d --name cyber-monitor-server --restart=always \
     -p 25012:25012 \
     -v "$PWD/data:/data" \
     ghcr.io/crazy0x70/cyber-monitor-server:latest

   # Upgrade the Agent (keep the state volume + CM_NODE_ID_FILE, or pass -e CM_NODE_ID)
   docker pull ghcr.io/crazy0x70/cyber-monitor-agent:latest
   docker rm -f cyber-monitor-agent
   docker run -d --name cyber-monitor-agent --restart=always \
     --net=host --pid=host \
     -v /:/host:ro \
     -v "$PWD/agent-state:/state" \
     -e CM_SERVER_URL='http://YOUR_SERVER:25012' \
     -e CM_AGENT_TOKEN='YOUR_TOKEN' \
     -e CM_NODE_ID_FILE='/state/.cybermonitor-node-id' \
     -e CM_AGENT_TOKEN_FILE='/state/.cybermonitor-agent-token' \
     ghcr.io/crazy0x70/cyber-monitor-agent:latest
   ```

### Uninstall

```bash
# Linux / macOS: uninstall the Agent
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- uninstall-agent

# Linux / macOS: uninstall the server (removes the data directory)
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- uninstall-server

# Linux / macOS: uninstall the server (preserves the data directory)
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- uninstall-server --keep-data
```

```powershell
# Windows (Administrator PowerShell): uninstall the Agent
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
& ([scriptblock]::Create((
  Invoke-RestMethod -UseBasicParsing `
    'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
))) uninstall-agent

# Windows (Administrator PowerShell): uninstall the server (keeps data; omit -KeepData to delete)
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
& ([scriptblock]::Create((
  Invoke-RestMethod -UseBasicParsing `
    'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
))) uninstall-server `
  -KeepData
```

Omitting arguments launches an interactive menu covering all lifecycle operations (you can also download `one-click.sh` or `one-click.ps1` locally if you prefer running them as standalone files).

## Directory Layout & Configuration

### Installation Paths

| Component | Linux / macOS (System) | macOS (User) | Windows |
|---|---|---|---|
| Binaries | `/opt/CyberMonitor/` | `~/CyberMonitor/` | `C:\ProgramData\CyberMonitor\` |
| Data directory | `/opt/CyberMonitor/data/` | `~/CyberMonitor/data/` | `C:\ProgramData\CyberMonitor\data\` |
| Service config | `/etc/cybermonitor/*.conf` | `~/CyberMonitor/etc/*.conf` | Windows Service parameters |
| Server log | `data/server.log` (also in **Logs**) | Same | Same |

### Data Directory Layout

| Path | Description |
|---|---|
| `data/state.json` | Settings, node profiles, alert rules, and traffic quota counters |
| `data/history/network/` | Probe latency, packet loss, and availability time-series (TSDB) |
| `data/history/resource/` | CPU, memory, and network history (retention configurable as `1` / `7` / `30` days under **Settings → System info**) |
| `data/history/offline/` | Node offline and recovery session records |

### Server Flags & Environment Variables

For script installations, edit `/etc/cybermonitor/server.conf` and restart the service. Run with `-h` for the built-in help text.

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `-listen` | `CM_LISTEN` | `:25012` | Admin / unified listen address (bare port numbers are auto-prefixed with `:`) |
| `-public-listen` | `CM_PUBLIC_LISTEN` | — | Optional separate listen address/port for the public status page and agent ingress |
| `-data-dir` | `CM_DATA_DIR` | `./data` (`/data` in Docker) | State (`state.json`) and time-series storage directory |
| `-admin-user` | `CM_ADMIN_USER` | `admin` | Initial admin username (applied when initializing `state.json`) |
| `-admin-pass` | `CM_ADMIN_PASS` | Random | Initial admin password (applied on first start when `state.json` does not exist) |
| `-admin-path` | `CM_ADMIN_PATH` | Random | Custom admin console path |
| `-jwt-secret` | `CM_JWT_SECRET` | Random | JWT signing secret for admin sessions |
| `-agent-token` | `CM_AGENT_TOKEN` | Random | Bootstrap registration token for onboarding agents |
| `-trust-proxy-headers` | `CM_TRUST_PROXY_HEADERS` | `false` | Trust `X-Forwarded-*` headers from a reverse proxy (enable when behind Nginx/Caddy) |
| `-reset-password` | — | `false` | Reset the stored admin password in `-data-dir` and print the new credentials, then exit |
| `-version` | — | `false` | Print version, commit, and build time, then exit |

> **Docker runtime variables (Server & Agent)**: `CM_DEPLOY_MODE` (`docker` / `binary`), `CM_ENABLE_DOCKER_UPDATE` (`1` to opt-in to Docker-managed one-click updates with `/var/run/docker.sock` mounted), `CM_DOCKER_SOCKET` (default `/var/run/docker.sock`), `CM_RUNTIME_USER` (entrypoint runtime user, default `cm`; set `root` for host SMART access), and `CM_CONTAINER_ID` (optional container ID override).

### Agent Flags & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `-server-url` | `CM_SERVER_URL` | *(required)* | Control server public ingress URL (prefers gRPC, falls back to HTTP with periodic gRPC recovery) |
| `-agent-token` | `CM_AGENT_TOKEN` | — | Bootstrap registration token (exchanged for an isolated per-node token on enrollment) |
| `-agent-token-file` | `CM_AGENT_TOKEN_FILE` | `~/.cybermonitor-agent-token` | Persistence file for the node's dedicated token (`0600`) |
| `-node-id` | `CM_NODE_ID` | Auto | Explicit stable node ID (overrides `-node-id-file` and host fingerprint; also persisted to `-node-id-file` when configured for OS reinstall recovery) |
| `-node-id-file` | `CM_NODE_ID_FILE` | `~/.cybermonitor-node-id` | Persistence file for the node ID (`0600`) |
| `-node-name` | `CM_NODE_NAME` | System hostname | Node name reported to the server |
| `-node-alias` | `CM_NODE_ALIAS` | — | Initial display alias (seeded on first report; server-managed afterward) |
| `-node-group` | `CM_NODE_GROUP` | — | Initial node group (seeded on first report if matching a configured group) |
| `-interval` | `CM_INTERVAL` | `1s` | Metrics collection and reporting interval |
| `-net-iface` | `CM_NET_IFACE` | Auto | Comma-separated list of network interfaces to measure (overrides automatic virtual-interface filtering) |
| `-net-tests` | `CM_NET_TESTS` | — | Local network probe targets (comma-separated: `host[:port]`, `icmp:host`, `tcp:host[:port]`, `Name@target`, or `"Name target"`; fallback when server has none configured) |
| `-test-interval` | `CM_TEST_INTERVAL` | `5s` | Default network probe interval |
| `-allow-private-remote-tests` | `CM_ALLOW_PRIVATE_REMOTE_TESTS` | `false` | Allow server-pushed network probe targets resolving to private/reserved IPs |
| `-disable-update` | `CM_DISABLE_UPDATE` | `false` | Reject remote update instructions issued by the server |
| `-host-root` | `CM_HOST_ROOT` | `/host` | Mounted host root path inside Docker containers (`-v /:/host:ro`) |
| `-version` | — | `false` | Print version, commit, and build time, then exit |

## Reverse Proxy

Agents connect over HTTP/2 gRPC and fall back to standard HTTP automatically; all traffic shares one port. Example Nginx + HTTPS configuration:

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

Enable `CM_TRUST_PROXY_HEADERS=true` on the server and point agents' `--server-url` to `https://monitor.example.com`.

## FAQ

1. **Q: How do I reset a forgotten admin password?**<br>
   **A:** Stop the server service, run `-reset-password`, and start it again. The terminal prints the newly generated password and active admin path:

   ```bash
   sudo systemctl stop cyber-monitor-server
   sudo /opt/CyberMonitor/cyber-monitor-server -reset-password -data-dir /opt/CyberMonitor/data
   sudo systemctl start cyber-monitor-server
   ```

2. **Q: Why do ICMP probes report no latency data?**<br>
   **A:** ICMP requires raw sockets. Run the agent as `root` (default with the install script) or grant the binary `CAP_NET_RAW`. Use TCP probes in unprivileged environments.

3. **Q: Why does a Docker agent register as a new node after recreating the container?**<br>
   **A:** Without persistent state files, recreating a container discards its internal state. Mount `-v "$PWD/agent-state:/state"` together with `CM_NODE_ID_FILE='/state/.cybermonitor-node-id'` and `CM_AGENT_TOKEN_FILE='/state/.cybermonitor-agent-token'` (alongside `-v /:/host:ro` as a stable host-fingerprint fallback; see [agent-example.yml](./agent-example.yml)), or explicitly pin the identity with `-e CM_NODE_ID='YOUR_NODE_ID'`.

4. **Q: How do I enable physical disk SMART telemetry inside a Docker agent?**<br>
   **A:** Non-root containers cannot query host block devices. To collect SMART power-on hours and lifetime I/O, follow the commented options in [agent-example.yml](./agent-example.yml): mount `-v /dev:/dev:ro`, run with `CM_RUNTIME_USER=root` (or `user: "0:0"`), and add `SYS_RAWIO` (`SYS_ADMIN` is also required by Linux NVMe ioctls).

5. **Q: How do I work around an agent failing to reach a CDN or server over IPv6?**<br>
   **A:** Fix host IPv6 routing, or pin the server hostname to an IPv4 address using `--add-host monitor.example.com:<ipv4>` (Docker) or `/etc/hosts` (host installs).

6. **Q: Can I deploy the public status page on a separate static host?**<br>
   **A:** Yes. Upload `internal/server/web/public/` to any static hosting provider and update `<meta name="cm-api-base">` in `index.html` to point to your CyberMonitor server URL.

7. **Q: Why does a notification fail with a private/reserved address policy error?**<br>
   **A:** To prevent SSRF, the server blocks outbound notification targets resolving to private or reserved IP ranges. This commonly occurs when a fake-ip proxy (Clash, Surge, OpenClash) maps domains to `198.18.0.0/15`, or when targeting internal services (self-hosted Bark, internal Telegram Bot API, private SMTP). Enable **Allow private network addresses** inside that channel's drawer under **Alerts → Channels**.

8. **Q: How is the "Duration" parameter evaluated in alert rules?**<br>
   **A:** Duration is evaluated as a sliding window ratio rather than a strictly unbroken streak: a rule fires when over ~`70%` of samples in the window exceed the threshold and recovers once that share drops below ~`30%`. The hysteresis band in between prevents flapping alerts. Selecting **Immediately** evaluates every individual sample.

9. **Q: What is the recommended way to migrate to a new server, and what does Export Configuration include?**<br>
   **A:** Copying the entire `data/` directory preserves all history, tokens, and secrets. If you use **Settings → System info → Configuration backup → Export configuration**, sensitive credentials (webhooks, bot tokens, SMTP passwords, OAuth secrets, chat IDs, and recipients) are intentionally redacted; upon import on a fresh server, channels or OAuth providers missing secrets are automatically disabled until you re-enter their credentials.

10. **Q: Why does the onboarding command show `localhost` or `127.0.0.1`?**<br>
    **A:** When **Agent endpoint** is blank, the console derives a temporary URL from your current browser origin (never persisted). If you access the console via loopback, reverse proxy, or an internal address unreachable by agents, configure a reachable **Agent endpoint** under **Settings → Agent onboarding**. In split-port mode (`-public-listen`), the suggestion automatically uses the status page port.

11. **Q: How do I reconnect a server to its existing node after reinstalling the OS without losing configuration or history?**<br>
    **A:** In the admin console, select the existing node under **Nodes → Quick Agent onboarding** or copy the one-click reconnect command from the offline node's detail drawer. You can also pass the original `Node ID` manually: on Linux/macOS run `one-click.sh install-agent ... --node-id <ID>` or `one-click.sh reconnect-agent --node-id <ID> --agent-token <TOKEN>` (also available in interactive menu options `2` / `7`); on Windows run `one-click.ps1 install-agent ... -NodeId <ID>` or `one-click.ps1 reconnect-agent -NodeId <ID> -AgentToken <TOKEN>`; for Docker mount `-v "$PWD/agent-state:/state"` with `CM_NODE_ID_FILE='/state/.cybermonitor-node-id'`, `CM_AGENT_TOKEN_FILE='/state/.cybermonitor-agent-token'`, `-e CM_AGENT_TOKEN='<TOKEN>'`, and `-e CM_NODE_ID='<ID>'` (see [Reconnect an Existing Node After OS Reinstall](#reconnect-an-existing-node-after-os-reinstall) above); for standalone binaries pass `-node-id '<ID>'`.

## Build from Source

Requires Go (version specified in `go.mod` or newer) and Node.js (current LTS). Because the admin console is embedded into the server binary via `go:embed`, build the frontend first:

```bash
npm --prefix internal/server/web/admin ci
npm --prefix internal/server/web/admin run build:admin
go build -o dist/cyber-monitor-server ./cmd/server
go build -o dist/cyber-monitor-agent ./cmd/agent
```

For local admin UI development, run `npm --prefix internal/server/web/admin run dev` (serves on port `3000`).

## License

Released under the [MIT](./LICENSE) License.
