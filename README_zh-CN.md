<div align="center">
  <img src="./docs/icon.svg" width="72" height="72" alt="CyberMonitor" />
  <h1>CyberMonitor</h1>
  <p>轻量级自托管服务器监控系统。单二进制主控端内嵌公开状态页与管理后台，无需外部数据库，所有配置与时序历史均持久化于单一数据目录。</p>
  <p><a href="./README.md">English</a> · <strong>简体中文</strong></p>
</div>

## 功能特性

- **实时公开状态页**：秒级刷新在线状态、CPU、内存、磁盘、GPU 与网络吞吐；支持占用率阈值变色进度条、多关键词硬件与跨语言快速搜索（`/`）、TCP / ICMP 延迟与丢包曲线（`1 小时` / `1 天` / `1 周`，支持削峰开关），内置深浅色主题与中英文界面。
- **硬件与 SMART 深度遥测**：自动识别宿主机虚拟化架构（KVM、Xen、LXC、VMware、Hyper-V 等，支持后台纠正与物理机隐藏）；点击展开项可查看多硬盘型号、类型、容量、SMART 通电时间及累计/实时读写，以及 GPU 型号、显存、共享内存、引擎占用、温度、功耗与驱动版本。
- **集中化管理后台**：总览面板集成在线率、活跃告警、实时网络概览、主控负载、全宽节点概览与资源热点；支持多级分组与标签、到期续费追踪、月度流量配额统计、节点级硬盘检测周期（`1 天` / `1 周` / `1 个月`）及按节点下发探测任务。
- **多维规则告警与通知**：覆盖 CPU、内存、磁盘、GPU、带宽、连接数、探测延迟/丢包、节点离线、到期与流量配额；支持 Telegram（含交互式查询与 AI 诊断命令）、飞书、钉钉、企业微信、Slack、Bark 及 SMTP 邮件推送结构化告警与恢复通知。
- **AI 运维诊断**：结合节点实时硬件状态、SMART/GPU 摘要及最近 `1 小时` / `1 天` / `1 周` 资源与网络时序历史，通过自然语言快速排查集群异常。
- **在线一键升级**：支持在管理后台统一更新服务端与全部 Agent（Linux、macOS 及授权访问 Docker Socket 的容器部署）。
- **低开销与安全加固**：服务端空闲内存约 35 MB，Agent 直采系统计数器；内置随机后台路径、GitHub / OIDC 单点登录、Cloudflare Turnstile 人机验证与登录防爆破锁定。

**支持平台**：Linux（`amd64`、`arm64`、`armv7`）、macOS（`Intel`、`Apple Silicon`）、Windows（`x64`；Agent 另支持 `arm64`）。FreeBSD 二进制包可在 [Releases](https://github.com/crazy0x70/CyberMonitor/releases) 页面获取。

## 架构与数据流

<p align="center">
  <img src="./docs/dataflow-zh.svg" width="100%" alt="CyberMonitor 系统架构与数据流图" />
</p>

- **分级采集，低开销运行**：Agent 以 1 秒周期采集系统与 GPU 实时计数器，以独立后台协程执行 ICMP / TCP 探测，并按节点配置周期（默认 1 周，可设为 1 天或 1 个月）异步扫描物理硬盘与 SMART 数据，互不阻塞。
- **单端口协议协商**：服务端与 Agent 复用同一端口（默认 `25012`）；Agent 首次通过引导 Token 注册换取节点独立凭据，通信优先走 gRPC，在反代不支持 gRPC 时自动回退至 HTTP。
- **零依赖本地存储**：配置、节点档案与流量配额落盘于 `data/state.json`，探测延迟、资源趋势与离线事件分别写入 `data/history/` 下的嵌入式时序库，备份与迁移仅需复制数据目录。

## 快速开始

### 1. 部署服务端

#### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- install-server
```

安装完成后，终端将输出公开状态页地址、随机管理后台路径、管理员账号及一次性初始密码，请首次登录后及时修改密码。

- 默认监听 `:25012`，可通过 `--listen :8080` 指定端口、通过 `--data-dir /path` 指定数据目录。
- Linux 下非 root 用户会自动通过 `sudo` 提权，`root` 用户无需 `sudo` 可直接运行；macOS 省略 `sudo` 时将安装为用户级服务（`~/CyberMonitor/`），如需系统级服务请通过 `sudo bash -s --` 执行。

#### Windows（以管理员身份运行 PowerShell）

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

# 查看初始管理员账号与一次性密码
docker logs cyber-monitor-server
# 查看随机生成的管理后台路径
sudo grep -o '"admin_path": *"[^"]*"' data/state.json
```

Docker Compose 完整示例见 [server-example.yml](./server-example.yml)。

### 2. 接入监控节点（Agent）

登录管理后台并进入 **节点管理**，在 **Agent 快速接入** 面板中点击即可复制已预填服务端地址与引导 Token 的接入命令：

#### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- install-agent \
    --server-url 'http://YOUR_SERVER:25012' \
    --agent-token 'YOUR_TOKEN'
```

#### Windows（以管理员身份运行 PowerShell）

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
& ([scriptblock]::Create((
  Invoke-RestMethod -UseBasicParsing `
    'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
))) install-agent `
  -ServerUrl 'http://YOUR_SERVER:25012' `
  -AgentToken 'YOUR_TOKEN'
```

#### Docker（Linux 宿主机）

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

部署完成后数秒内即可在公开状态页与管理后台查看该节点。Compose 完整配置（含持久化状态卷与可选 SMART 权限配置）见 [agent-example.yml](./agent-example.yml)。Linux 脚本部署时非 root 用户会自动通过 `sudo` 提权，`root` 用户无需 `sudo` 可直接运行。

- **固定 `Node ID`**：首次部署即可在上方命令中追加 `-e CM_NODE_ID='YOUR_NODE_ID'`（或在 [agent-example.yml](./agent-example.yml) 中取消 `CM_NODE_ID` 注释）为节点指定自定义固定 ID。
- **身份优先级与持久化**：Agent 解析节点身份的优先级为 `CM_NODE_ID` > `CM_NODE_ID_FILE` > 宿主机指纹（`/host`）。同时配置 `CM_NODE_ID` 与 `CM_NODE_ID_FILE` 时，Agent 会自动将 `CM_NODE_ID` 同步写入状态文件，容器重建或升级后仍保持同一节点身份。

#### 重装系统 / 重连已有节点

若服务器重装系统或需要重新绑定到已注册节点（保留原有节点配置、分组、告警、流量配额与历史趋势），可直接复用该节点的 `Node ID`：

- **管理后台一键复制（推荐）**：在 **节点管理 → Agent 快速接入** 中选择目标已有节点，或打开对应离线节点的 **节点详情抽屉** 复制重装恢复命令（自动附带原 `Node ID`）。

- **Linux / macOS**：

  ```bash
  # 重装系统后全新安装并绑定原 Node ID
  curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
    | bash -s -- install-agent \
      --server-url 'http://YOUR_SERVER:25012' \
      --agent-token 'YOUR_TOKEN' \
      --node-id 'YOUR_NODE_ID'

  # 已有 Agent 切换/重绑 Node ID
  # 已安装时可省略 --server-url；未安装或需更改主控地址时追加：
  # --server-url 'http://YOUR_SERVER:25012'
  curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
    | bash -s -- reconnect-agent \
      --node-id 'YOUR_NODE_ID' \
      --agent-token 'YOUR_TOKEN'
  ```

- **Windows（以管理员身份运行 PowerShell）**：

  ```powershell
  # 重装系统后全新安装并绑定原 Node ID
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
  & ([scriptblock]::Create((
    Invoke-RestMethod -UseBasicParsing `
      'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
  ))) install-agent `
    -ServerUrl 'http://YOUR_SERVER:25012' `
    -AgentToken 'YOUR_TOKEN' `
    -NodeId 'YOUR_NODE_ID'

  # 已有 Agent 切换/重绑 Node ID
  # 已安装时可省略 -ServerUrl；未安装或需更改主控地址时追加：
  # -ServerUrl 'http://YOUR_SERVER:25012'
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
  & ([scriptblock]::Create((
    Invoke-RestMethod -UseBasicParsing `
      'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
  ))) reconnect-agent `
    -NodeId 'YOUR_NODE_ID' `
    -AgentToken 'YOUR_TOKEN'
  ```

- **Docker（固定 Node ID / 重装系统或迁移恢复）**：在管理后台 **节点管理** 或目标节点的 **节点详情抽屉** 中找到原 `Node ID`，启动容器时传入 `-e CM_NODE_ID='YOUR_NODE_ID'`、`-e CM_AGENT_TOKEN='YOUR_TOKEN'` 与持久化状态卷 `-v "$PWD/agent-state:/state"`（配合 `CM_NODE_ID_FILE` 与 `CM_AGENT_TOKEN_FILE`）。`CM_NODE_ID` 优先级最高且会自动同步写入 `CM_NODE_ID_FILE`，Agent 会用 `CM_AGENT_TOKEN` 自动换取并落盘该节点的专属凭据（即使 `/state` 中先前存有其他节点的旧凭据，也会在鉴权刷新时自动重新注册替换），完整保留原有配置、分组、告警、流量配额与历史曲线。

  `docker run`：

  ```bash
  # 若本机已有旧容器，先执行：docker rm -f cyber-monitor-agent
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

  `docker compose`（使用 [agent-example.yml](./agent-example.yml)）：

  ```bash
  # 1. 先在 agent-example.yml 中取消注释并填入：CM_NODE_ID: "YOUR_NODE_ID"
  # 2. 启动或重建容器（CM_VERSION 可设为 latest 或指定版本如 v0.9.5）
  CM_VERSION=latest \
  CM_SERVER_URL='http://YOUR_SERVER:25012' \
  CM_AGENT_TOKEN='YOUR_TOKEN' \
    docker compose -f agent-example.yml up -d --force-recreate
  ```

- **独立二进制**：直接运行 Agent 二进制时通过 `-node-id` 传入原节点 ID：

  ```bash
  ./cyber-monitor-agent \
    -server-url 'http://YOUR_SERVER:25012' \
    -agent-token 'YOUR_TOKEN' \
    -node-id 'YOUR_NODE_ID'
  ```

## 升级与卸载

### 升级

1. **管理后台一键升级（推荐）**：
   - 在 **基础设置 → 系统信息** 中检测并升级服务端；
   - 在 **节点管理** 中点击 **全部更新** 批量升级所有 Agent。
   - 适用于 Linux、macOS 及已挂载 Docker Socket 的容器部署（参见 [server-example.yml](./server-example.yml)）；Windows 节点请使用下方脚本升级。
2. **脚本升级**（自动保留现有配置与历史数据）：

   ```bash
   # Linux / macOS（升级 Agent 将 upgrade-server 替换为 upgrade-agent）
   curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
     | bash -s -- upgrade-server

   # 升级至指定版本
   curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
     | bash -s -- upgrade-server --version v1.2.3
   ```

   ```powershell
   # Windows（以管理员身份运行 PowerShell；升级 Agent 替换为 upgrade-agent）
   [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
   & ([scriptblock]::Create((
     Invoke-RestMethod -UseBasicParsing `
       'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
   ))) upgrade-server
   ```

3. **Docker 镜像升级**：
   - 升级服务端时保持原有 `-v "$PWD/data:/data"` 数据卷与环境变量；
   - 升级 Agent 时务必保留 `-v "$PWD/agent-state:/state"`（配合 `CM_NODE_ID_FILE` 与 `CM_AGENT_TOKEN_FILE`）或 `-e CM_NODE_ID`，确保跨镜像升级保持同一节点身份：

   ```bash
   # 升级服务端（保留原数据卷与环境变量）
   docker pull ghcr.io/crazy0x70/cyber-monitor-server:latest
   docker rm -f cyber-monitor-server
   docker run -d --name cyber-monitor-server --restart=always \
     -p 25012:25012 \
     -v "$PWD/data:/data" \
     ghcr.io/crazy0x70/cyber-monitor-server:latest

   # 升级 Agent（保留状态卷与 CM_NODE_ID_FILE，或同时传入原 -e CM_NODE_ID）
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

### 卸载

```bash
# Linux / macOS：卸载 Agent
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- uninstall-agent

# Linux / macOS：卸载服务端（同时删除数据目录）
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- uninstall-server

# Linux / macOS：卸载服务端（保留数据目录）
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- uninstall-server --keep-data
```

```powershell
# Windows（以管理员身份运行 PowerShell）：卸载 Agent
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
& ([scriptblock]::Create((
  Invoke-RestMethod -UseBasicParsing `
    'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
))) uninstall-agent

# Windows（以管理员身份运行 PowerShell）：卸载服务端（保留数据目录；移除 -KeepData 则同时删除）
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
& ([scriptblock]::Create((
  Invoke-RestMethod -UseBasicParsing `
    'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'
))) uninstall-server `
  -KeepData
```

不带参数直接运行将进入交互式管理菜单（如需离线反复使用，也可将 `one-click.sh` 或 `one-click.ps1` 下载至本地执行）。

## 目录结构与配置参数

### 安装路径

| 类别 | Linux / macOS（系统级） | macOS（用户级） | Windows |
|---|---|---|---|
| 可执行程序 | `/opt/CyberMonitor/` | `~/CyberMonitor/` | `C:\ProgramData\CyberMonitor\` |
| 数据目录 | `/opt/CyberMonitor/data/` | `~/CyberMonitor/data/` | `C:\ProgramData\CyberMonitor\data\` |
| 服务配置 | `/etc/cybermonitor/*.conf` | `~/CyberMonitor/etc/*.conf` | Windows 服务参数 |
| 运行日志 | `data/server.log`（后台 **日志查看** 可读） | 同左 | 同左 |

### 数据目录结构

| 路径 | 用途说明 |
|---|---|
| `data/state.json` | 系统设置、节点档案、告警规则与流量配额计数 |
| `data/history/network/` | 探测延迟、丢包率与可用性时序数据（TSDB） |
| `data/history/resource/` | CPU、内存与网络资源历史（可在 **基础设置 → 系统信息** 选择保留 `1` / `7` / `30` 天） |
| `data/history/offline/` | 节点离线与恢复事件记录 |

### 服务端参数与环境变量

脚本部署时可编辑 `/etc/cybermonitor/server.conf` 并重启服务；运行 `-h` 可查看内置参数说明。

| 启动参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `-listen` | `CM_LISTEN` | `:25012` | 管理端及未拆分端口时的统一监听地址（仅填端口号会自动补 `:`） |
| `-public-listen` | `CM_PUBLIC_LISTEN` | — | 可选：将公开状态页与 Agent 接入拆至独立端口，便于仅在内网开放管理后台 |
| `-data-dir` | `CM_DATA_DIR` | `./data`（Docker 为 `/data`） | 配置（`state.json`）与时序历史存储目录 |
| `-admin-user` | `CM_ADMIN_USER` | `admin` | 初始管理员用户名（首次初始化 `state.json` 时生效） |
| `-admin-pass` | `CM_ADMIN_PASS` | 随机生成 | 初始管理员密码（仅首次启动且尚无 `state.json` 时生效） |
| `-admin-path` | `CM_ADMIN_PATH` | 随机生成 | 自定义管理后台访问路径 |
| `-jwt-secret` | `CM_JWT_SECRET` | 随机生成 | 管理后台会话 JWT 签名密钥 |
| `-agent-token` | `CM_AGENT_TOKEN` | 随机生成 | Agent 引导注册 Token |
| `-trust-proxy-headers` | `CM_TRUST_PROXY_HEADERS` | `false` | 信任反向代理传递的 `X-Forwarded-*` 请求头（反代场景获取真实客户端 IP 需开启） |
| `-reset-password` | — | `false` | 重置 `-data-dir` 中的管理员密码并打印新凭据后退出 |
| `-version` | — | `false` | 输出版本号、Commit 与构建时间后退出 |

> **Docker 运行时环境变量（Server & Agent 通用）**：`CM_DEPLOY_MODE`（`docker` / `binary`）、`CM_ENABLE_DOCKER_UPDATE`（设为 `1` 并挂载 `/var/run/docker.sock` 时启用后台一键更新容器）、`CM_DOCKER_SOCKET`（默认 `/var/run/docker.sock`）、`CM_RUNTIME_USER`（容器入口运行用户，默认 `cm`；采集宿主机 SMART 时需设为 `root`）、`CM_CONTAINER_ID`（可选：手动指定当前容器 ID）。

### Agent 参数与环境变量

| 启动参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `-server-url` | `CM_SERVER_URL` | *（必填）* | 主控服务端公开接入地址（优先 gRPC，失败自动回退 HTTP 并周期性探测恢复） |
| `-agent-token` | `CM_AGENT_TOKEN` | — | 引导注册 Token（首次注册后自动换取并持久化节点专属 Token） |
| `-agent-token-file` | `CM_AGENT_TOKEN_FILE` | `~/.cybermonitor-agent-token` | 节点专属 Token 持久化文件路径（`0600`） |
| `-node-id` | `CM_NODE_ID` | 自动生成 | 显式指定固定节点 ID（优先级高于 `-node-id-file` 与宿主机指纹；配合 `-node-id-file` 使用时会同步落盘，便于重装恢复） |
| `-node-id-file` | `CM_NODE_ID_FILE` | `~/.cybermonitor-node-id` | 节点 ID 持久化文件路径（`0600`） |
| `-node-name` | `CM_NODE_NAME` | 宿主机名 | 上报给服务端的节点名称 |
| `-node-alias` | `CM_NODE_ALIAS` | — | 初始节点显示名称（首次上报时写入，后续由管理后台维护） |
| `-node-group` | `CM_NODE_GROUP` | — | 初始节点分组（首次上报且命中已有分组时生效） |
| `-interval` | `CM_INTERVAL` | `1s` | 指标采集与上报间隔 |
| `-net-iface` | `CM_NET_IFACE` | 自动识别 | 仅统计指定网卡流量（逗号分隔，覆盖默认虚拟网卡过滤） |
| `-net-tests` | `CM_NET_TESTS` | — | 本地网络探测目标（逗号分隔：`host[:port]`、`icmp:host`、`tcp:host[:port]`、`名称@目标` 或 `"名称 目标"`；服务端未配置探测项时生效） |
| `-test-interval` | `CM_TEST_INTERVAL` | `5s` | 默认网络探测周期 |
| `-allow-private-remote-tests` | `CM_ALLOW_PRIVATE_REMOTE_TESTS` | `false` | 允许服务端下发解析至内网或保留网段的探测目标 |
| `-disable-update` | `CM_DISABLE_UPDATE` | `false` | 拒绝服务端下发的远程自动更新指令 |
| `-host-root` | `CM_HOST_ROOT` | `/host` | Docker 容器内宿主机根目录挂载点（对应 `-v /:/host:ro`） |
| `-version` | — | `false` | 输出版本号、Commit 与构建时间后退出 |

## 反向代理配置

Agent 优先通过 HTTP/2 gRPC 上报，若代理未开启 gRPC 则自动回退为普通 HTTP，所有流量共享同一端口。以下为 Nginx + HTTPS 参考配置：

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

配置反向代理后，请为服务端启用 `CM_TRUST_PROXY_HEADERS=true`，并将 Agent 的 `--server-url` 指向 `https://monitor.example.com`。

## 常见问题（FAQ）

1. **Q：忘记管理员密码如何重置？**<br>
   **A：** 停止服务端进程，执行 `-reset-password` 参数重置后再启动，终端会打印新密码与当前管理后台路径：

   ```bash
   sudo systemctl stop cyber-monitor-server
   sudo /opt/CyberMonitor/cyber-monitor-server -reset-password -data-dir /opt/CyberMonitor/data
   sudo systemctl start cyber-monitor-server
   ```

2. **Q：为什么 ICMP 探测没有延迟数据？**<br>
   **A：** ICMP 探测依赖原始套接字（Raw Socket）。请以 `root` 权限运行 Agent（一键脚本默认配置），或为 Agent 二进制授予 `CAP_NET_RAW` 能力；非特权环境可使用 TCP 探测替代。

3. **Q：Docker 部署的 Agent 重建容器后为什么会识别为新节点？**<br>
   **A：** 未持久化状态文件时，容器重建会导致容器内部状态丢失。请挂载持久化状态卷 `-v "$PWD/agent-state:/state"` 并设置 `CM_NODE_ID_FILE='/state/.cybermonitor-node-id'` 与 `CM_AGENT_TOKEN_FILE='/state/.cybermonitor-agent-token'`（同时挂载 `-v /:/host:ro` 作为宿主机指纹回退，完整示例见 [agent-example.yml](./agent-example.yml)），或显式传入 `-e CM_NODE_ID='YOUR_NODE_ID'` 固定节点身份。

4. **Q：Docker 部署的 Agent 如何采集物理硬盘 SMART 信息？**<br>
   **A：** 容器默认以非特权用户运行，无法直接访问宿主机块设备。如需采集通电时长等 SMART 数据，请参考 [agent-example.yml](./agent-example.yml) 挂载 `-v /dev:/dev:ro`，设置 `CM_RUNTIME_USER=root`（或 `user: "0:0"`），并授予 `SYS_RAWIO`（NVMe 硬盘另需 `SYS_ADMIN`）权限。

5. **Q：Agent 通过 IPv6 连接 CDN 或主控端超时如何处理？**<br>
   **A：** 请修复宿主机 IPv6 路由，或将服务端域名固定解析至可用 IPv4 地址：Docker 容器可通过 `--add-host monitor.example.com:<IPv4>` 指定，宿主机部署可写入 `/etc/hosts`。

6. **Q：如何将公开状态页独立部署至静态托管服务？**<br>
   **A：** 将 `internal/server/web/public/` 目录上传至任意静态托管平台，并将 `index.html` 中的 `<meta name="cm-api-base">` 修改为主控服务端地址即可。

7. **Q：通知测试或推送失败，提示「目标 … 是内网/保留地址，已被安全策略拒绝」如何解决？**<br>
   **A：** 出于 SSRF 防护，服务端默认拒绝解析至内网或保留网段的通知目标。若宿主机运行了 Clash / Surge / OpenClash 等 fake-ip 代理（将域名解析至 `198.18.0.0/15`），或目标本身为内网自建服务（如自建 Bark、自建 Telegram Bot API、内网 SMTP），请在 **通知告警 → 渠道设置** 的对应渠道抽屉中开启 **允许内网地址**。

8. **Q：告警规则中的「持续时间」是如何判定的？**<br>
   **A：** 持续时间基于滑动时间窗口统计而非严格连续越限：窗口内越限占比超过约 `70%` 时触发告警，降至约 `30%` 以下时触发恢复；中间区域为滞回带，保持当前状态以抑制阈值附近抖动导致的重复通知。选择 **立即** 时则按单次采样即时判定。

9. **Q：如何将服务端迁移至新服务器？导出配置包含哪些内容？**<br>
   **A：** 推荐直接复制整个 `data/` 目录以完整保留所有历史数据与凭据。若使用 **基础设置 → 系统信息 → 配置备份 → 导出配置**，导出文件会自动脱敏并清除密钥（Webhook、Bot Token、SMTP 密码、OAuth Secret、会话 ID 与收件地址等）；在新服务端导入后，缺密的通知渠道与 OAuth 登录会自动停用，需前往对应页面补全凭据后重新启用。

10. **Q：节点接入命令中的地址显示为 `localhost` 或 `127.0.0.1` 怎么办？**<br>
    **A：** 未配置 **Agent 对接地址** 时，后台会临时借用当前浏览器的访问地址生成接入命令（不落盘）。若通过反代、本机回环或内网地址访问后台导致被控节点无法连通，请在 **基础设置 → 接入配置** 中填写节点可达的 **Agent 对接地址**。启用分端口模式（`-public-listen`）时，建议地址自动采用状态页端口。

11. **Q：服务器重装系统后，如何用原 Node ID 重新连接已有节点而不丢失历史与配置？**<br>
    **A：** 在管理后台 **节点管理 → Agent 快速接入** 中选择目标已有节点，或打开该离线节点的 **节点详情抽屉** 一键复制重装恢复命令执行即可；也可手动指定原 `Node ID`：Linux/macOS 使用 `one-click.sh install-agent ... --node-id <ID>` 或 `one-click.sh reconnect-agent --node-id <ID> --agent-token <TOKEN>`（交互菜单选项 `2` / `7` 均支持），Windows 使用 `one-click.ps1 install-agent ... -NodeId <ID>` 或 `one-click.ps1 reconnect-agent -NodeId <ID> -AgentToken <TOKEN>`，Docker 挂载 `-v "$PWD/agent-state:/state"` 并配置 `CM_NODE_ID_FILE='/state/.cybermonitor-node-id'`、`CM_AGENT_TOKEN_FILE='/state/.cybermonitor-agent-token'`、`-e CM_AGENT_TOKEN='<TOKEN>'` 与 `-e CM_NODE_ID='<ID>'`（详见上方 [重装系统 / 重连已有节点](#重装系统--重连已有节点)），独立二进制传入 `-node-id '<ID>'`。

## 从源码构建

构建环境需安装 Go（版本不低于 `go.mod` 要求）与 Node.js（当前 LTS）。管理后台前端资源通过 `go:embed` 嵌入服务端二进制，须先构建前端：

```bash
npm --prefix internal/server/web/admin ci
npm --prefix internal/server/web/admin run build:admin
go build -o dist/cyber-monitor-server ./cmd/server
go build -o dist/cyber-monitor-agent ./cmd/agent
```

开发管理后台时，可执行 `npm --prefix internal/server/web/admin run dev` 启动本地开发服务器（默认监听 `3000` 端口）。

## 许可证

本项目基于 [MIT](./LICENSE) 许可证开源。
