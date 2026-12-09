<div align="center">
  <img src="../docs/icon.svg" width="72" height="72" alt="CyberMonitor" />
  <h1>CyberMonitor</h1>
  <p>轻量级自托管服务器监控系统 —— 单二进制内嵌实时状态页与管理后台，零外部数据库依赖，无状态零残留 Agent。</p>
  <p>
    <a href="https://github.com/crazy0x70/CyberMonitor/releases"><img src="https://img.shields.io/github/v/release/crazy0x70/CyberMonitor?style=flat-square&color=0ea5e9" alt="Latest Release" /></a>
    <a href="https://cnb.cool/crazy0x70/CyberMonitor"><img src="https://img.shields.io/badge/CNB-%E5%9B%BD%E5%86%85%E9%95%9C%E5%83%8F-f97316?style=flat-square" alt="CNB Mirror" /></a>
    <a href="https://github.com/crazy0x70/CyberMonitor/pkgs/container/cyber-monitor-server"><img src="https://img.shields.io/badge/GHCR-docker-2496ed?style=flat-square&logo=docker&logoColor=white" alt="Docker GHCR" /></a>
    <a href="../LICENSE"><img src="https://img.shields.io/github/license/crazy0x70/CyberMonitor?style=flat-square" alt="License" /></a>
  </p>
  <p><a href="./README.md">English</a> · <strong>简体中文</strong></p>
</div>

## 架构概览

<p align="center">
  <img src="../docs/dataflow-zh.svg" width="100%" alt="CyberMonitor 系统架构与数据流图" />
</p>

- **分级异步采集**：1s 系统与 GPU 指标、独立协程 ICMP / TCP 探测、低频物理硬盘 SMART 扫描（默认 `7d`），互不阻塞。
- **单端口自协商**：Web、WebSocket 与 Agent 遥测共用 `:25012`，优先二进制 gRPC，反代不支持时自动回退 HTTP。
- **零外部存储与零残留 Agent**：服务端配置与嵌入式 TSDB 统一存于 `data/`；Agent 仅在内存中解析身份，不落盘本地状态文件。

**支持平台**：Linux（`amd64` / `arm64` / `armv7`）、macOS（`Intel` / `Apple Silicon`）、Windows（`x64`；Agent 另含 `arm64`），FreeBSD 二进制见 [Releases](https://github.com/crazy0x70/CyberMonitor/releases)。

## 快速开始

> **中国大陆加速**：CNB 国内镜像（`--mirror cnb` 脚本、全平台 Release 与免登录双架构镜像 `docker.cnb.cool/crazy0x70/cybermonitor/{server,agent}:latest`）见 [cnb.cool/crazy0x70/CyberMonitor](https://cnb.cool/crazy0x70/CyberMonitor)。

### 1. 部署服务端

**Linux / macOS**（Linux 非 root 自动 `sudo`；macOS 加 `sudo bash -s --` 安装系统级服务）

```bash
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- install-server
```

**Windows（管理员 PowerShell）**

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
  -e TZ=Asia/Shanghai \
  ghcr.io/crazy0x70/cyber-monitor-server:latest

# 查看首次生成的管理员账号与一次性密码
docker logs cyber-monitor-server
# 查看随机管理后台访问路径
sudo grep -o '"admin_path": *"[^"]*"' data/state.json
```

**Docker Compose**（所有可选参数均已预置注释，见 [server-example.yml](../server-example.yml)，按需取消注释即可）

```bash
curl -fsSLO https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/server-example.yml
docker compose -f server-example.yml up -d
```

### 2. 接入监控节点（Agent）

登录后台进入 **节点管理 → Agent 快速接入**，一键复制预填接入或旧节点恢复命令（支持切换 `GitHub` / `CNB (国内)` 源）：

**Linux / macOS**

```bash
curl -fsSL https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh \
  | bash -s -- install-agent \
    --server-url 'http://YOUR_SERVER:25012' \
    --agent-token 'YOUR_TOKEN'
```

**Windows（管理员 PowerShell）**

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
& ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing 'https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1'))) `
  install-agent `
  -ServerUrl 'http://YOUR_SERVER:25012' `
  -AgentToken 'YOUR_TOKEN'
```

**Docker Run（Linux 宿主机）**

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
  -e TZ=Asia/Shanghai \
  -e CM_SERVER_URL='http://YOUR_SERVER:25012' \
  -e CM_AGENT_TOKEN='YOUR_TOKEN' \
  ghcr.io/crazy0x70/cyber-monitor-agent:latest
```

**Docker Compose（Linux 宿主机）**（全部可选参数与硬盘 SMART 权限均已预置注释，见 [agent-example.yml](../agent-example.yml)）

```bash
curl -fsSLO https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/agent-example.yml
CM_SERVER_URL='http://YOUR_SERVER:25012' \
CM_AGENT_TOKEN='YOUR_TOKEN' \
docker compose -f agent-example.yml up -d
```

> 固定节点身份或重装系统恢复历史数据：追加 `--node-id` / `-NodeId` / `-e CM_NODE_ID`；已安装宿主机原地重绑可将子命令换为 `reconnect-agent --node-id 'YOUR_NODE_ID' --agent-token 'YOUR_TOKEN'`。

## 升级与卸载

- **管理后台一键更新（推荐）**：在 **基础设置 → 系统信息** 升级服务端，在 **节点管理 → 全部更新** 批量升级 **Linux / macOS / Windows / Docker** 节点（GitHub 不可达时自动回退 CNB 源；Docker Agent 容器内原地热更新无需 `docker.sock`，Docker 服务端见 [server-example.yml](../server-example.yml)）。

```bash
# Linux / macOS（不带参数进入交互菜单；支持 --version vX.Y.Z）
SCRIPT='https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh'
curl -fsSL "$SCRIPT" | bash -s -- upgrade-server                # 升级服务端（Agent 换为 upgrade-agent）
curl -fsSL "$SCRIPT" | bash -s -- uninstall-agent               # 卸载 Agent（不影响服务端）
curl -fsSL "$SCRIPT" | bash -s -- uninstall-server --keep-data  # 卸载服务端（去掉 --keep-data 同时删 data/）
```

> Windows 管理员 PowerShell 使用 `one-click.ps1` 并传入 `upgrade-server` / `upgrade-agent` / `uninstall-agent` / `uninstall-server -KeepData`。

---

<details>
<summary><strong>配置参数与路径参考</strong></summary>

- **Linux / macOS 系统级路径**：服务端 `/opt/CyberMonitor`（数据 `data/`、配置 `/etc/cybermonitor/server.conf`）；Agent `/usr/local/lib/cybermonitor-agent`（凭据存于 systemd `agent.conf` / launchd plist，零状态文件）。
- **macOS 用户级 / Windows 路径**：分别位于 `~/Library/Application Support/CyberMonitor{,Agent}` 与 `C:\ProgramData\CyberMonitor{,Agent}`。
- **数据目录 `data/`**：`state.json`（配置与节点档案）、`history/{network,resource,offline}/`（嵌入式 TSDB 时序数据）、`server.log`。

### 服务端参数与环境变量

| 启动参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `-listen` | `CM_LISTEN` | `:25012` | 管理端及未拆分时的统一监听地址 |
| `-public-listen` | `CM_PUBLIC_LISTEN` | — | 可选：将公开状态页与 Agent 接入拆至独立端口 |
| `-data-dir` | `CM_DATA_DIR` | `./data`（Docker `/data`） | 配置与时序数据目录 |
| `-admin-user` | `CM_ADMIN_USER` | `admin` | 首次初始化管理员用户名 |
| `-admin-pass` | `CM_ADMIN_PASS` | 随机生成 | 首次初始化管理员密码 |
| `-admin-path` | `CM_ADMIN_PATH` | 随机生成 | 管理后台访问路径 |
| `-jwt-secret` | `CM_JWT_SECRET` | 随机生成 | 会话 JWT 签名密钥 |
| `-agent-token` | `CM_AGENT_TOKEN` | 随机生成 | Agent 引导注册 Token |
| `-trust-proxy-headers` | `CM_TRUST_PROXY_HEADERS` | `false` | 信任反代 `X-Forwarded-*` 头 |
| `-reset-password` | — | `false` | 重置管理员密码并打印新凭据后退出 |
| `-version` | — | `false` | 输出版本信息后退出 |

> **Docker / 运行时变量（通用）**：`TZ`（时区，如 `Asia/Shanghai`）、`GOMEMLIMIT`（Go GC 软上限，镜像默认 `300MiB`）、`CM_MIRROR`（`auto` / `cnb` / `github`）、`CM_DEPLOY_MODE`（`docker` / `binary`）、`CM_ENABLE_DOCKER_UPDATE`（设为 `1` 并挂载 `/var/run/docker.sock` 开启容器重建更新）、`CM_DOCKER_SOCKET`、`CM_RUNTIME_USER`（默认 `cm`，SMART 采集需 `root`）、`CM_CONTAINER_ID`。

### Agent 参数与环境变量

| 启动参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `-server-url` | `CM_SERVER_URL` | *（必填）* | 主控公开接入地址（优先 gRPC，自动回退 HTTP） |
| `-agent-token` | `CM_AGENT_TOKEN` | — | 引导 Token 或节点专属凭据 |
| `-node-id` | `CM_NODE_ID` | 宿主机指纹派生 | 显式固定节点 ID |
| `-node-name` | `CM_NODE_NAME` | 宿主机名 | 上报节点名称 |
| `-node-alias` / `-node-group` | `CM_NODE_ALIAS` / `CM_NODE_GROUP` | — | 首次上报写入初始显示名与分组 |
| `-interval` | `CM_INTERVAL` | `1s` | 采集与上报间隔 |
| `-net-iface` | `CM_NET_IFACE` | 自动识别 | 指定统计网卡（逗号分隔） |
| `-net-tests` / `-test-interval` | `CM_NET_TESTS` / `CM_TEST_INTERVAL` | — / `5s` | 本地探测目标与周期 |
| `-allow-private-remote-tests` | `CM_ALLOW_PRIVATE_REMOTE_TESTS` | `false` | 允许服务端下发内网探测目标 |
| `-disable-update` | `CM_DISABLE_UPDATE` | `false` | 禁止远程自动更新 |
| `-host-root` | `CM_HOST_ROOT` | `/host` | Docker 宿主机根目录挂载点 |
| `-node-id-file` / `-agent-token-file` | `CM_NODE_ID_FILE` / `CM_AGENT_TOKEN_FILE` | — | 可选：旧版文件凭据兼容 |
| `-version` | — | `false` | 输出版本信息后退出 |

</details>

<details>
<summary><strong>反向代理（Nginx HTTPS + gRPC + WebSocket）</strong></summary>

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

开启服务端 `CM_TRUST_PROXY_HEADERS=true`，并将 Agent `--server-url` 设为 `https://monitor.example.com`。

</details>

<details>
<summary><strong>常见问题（FAQ）</strong></summary>

1. **忘记密码**：停止服务后执行 `sudo /opt/CyberMonitor/cyber-monitor-server -reset-password -data-dir /opt/CyberMonitor/data` 再重启。
2. **ICMP 无延迟**：需 `root` 或 `CAP_NET_RAW` 能力，非特权环境请改用 TCP 探测。
3. **Docker 采集硬盘 SMART**：参考 [agent-example.yml](../agent-example.yml) 中已写好的注释块，取消注释 `user: "0:0"`、`CM_RUNTIME_USER: "root"`、`cap_add`（`SYS_RAWIO`，NVMe 另需 `SYS_ADMIN`）以及 `devices` 磁盘映射（如 `/dev/sda:/dev/sda`、`/dev/nvme0:/dev/nvme0`；多盘自动发现亦可改用 `/dev:/dev:ro` + `device_cgroup_rules`）。
4. **通知报内网地址被拒绝**：SSRF 策略默认拦截内网/保留网段（含 fake-ip 代理），在对应通知渠道抽屉开启 **允许内网地址** 即可。
5. **服务端迁移**：完整迁移请直接复制整个 `data/` 目录；后台 **导出配置** 会脱敏清除密钥，导入后需补全渠道密钥再启用。

</details>

## 从源码构建

```bash
npm --prefix internal/server/web/admin ci && npm --prefix internal/server/web/admin run build:admin
go build -o dist/cyber-monitor-server ./cmd/server
go build -o dist/cyber-monitor-agent ./cmd/agent
```

## 许可证

基于 [Apache-2.0](../LICENSE) 许可证开源。
