export type AgentInstallMirror = "github" | "cnb";

const GITHUB_UNIX_SCRIPT_URL =
  "https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.sh";
const CNB_UNIX_SCRIPT_URL =
  "https://cnb.cool/crazy0x70/CyberMonitor/-/git/raw/main/scripts/one-click.sh";
const GITHUB_WINDOWS_SCRIPT_URL =
  "https://raw.githubusercontent.com/crazy0x70/CyberMonitor/main/scripts/one-click.ps1";
const CNB_WINDOWS_SCRIPT_URL =
  "https://cnb.cool/crazy0x70/CyberMonitor/-/git/raw/main/scripts/one-click.ps1";

const sanitizeCommandArg = (value: string) =>
  String(value).replace(/[\r\n\0]+/g, "").trim();

export function buildAgentInstallCommand(
  endpoint: string,
  token: string,
  nodeId?: string,
  mirror: AgentInstallMirror = "github",
) {
  const normalizedEndpoint = sanitizeCommandArg(endpoint);
  if (!normalizedEndpoint) return "";
  const normalizedToken = sanitizeCommandArg(token) || "<YOUR_AGENT_TOKEN>";
  const normalizedNodeId = typeof nodeId === "string" ? sanitizeCommandArg(nodeId) : "";

  // POSIX 单引号转义：把内部的 ' 变成 '\'' （先闭合、插入转义后的引号、再重开）。
  // 注意必须用普通字符串字面量，模板字面量里的 \' 会被 JS 当成转义的引号，
  // 实际替成 '''，生成的命令会提前断引号。
  const escapeShell = (value: string) => `'${String(value).replace(/'/g, "'\\''")}'`;
  const safeEndpoint = escapeShell(normalizedEndpoint);
  const safeToken = escapeShell(normalizedToken);
  const nodeIdFlag = normalizedNodeId ? ` --node-id ${escapeShell(normalizedNodeId)}` : "";
  const scriptUrl = mirror === "cnb" ? CNB_UNIX_SCRIPT_URL : GITHUB_UNIX_SCRIPT_URL;
  const mirrorFlag = mirror === "cnb" ? " --mirror cnb" : "";
  // 通过管道直接流式执行，避免在交互式 SSH 会话中注入 set -e / trap 导致异常断开，也不落地临时脚本。
  // Linux 非 root 会由 one-click.sh 自动通过 sudo 提权，root（含无 sudo 的精简 VPS）可直接运行。
  return `curl -fsSL ${scriptUrl} | bash -s -- install-agent${mirrorFlag} --server-url ${safeEndpoint} --agent-token ${safeToken}${nodeIdFlag}`;
}

// 推断出的对接地址可能只有本机可达（localhost / 回环），面板要额外给出提示。
// 解析失败按「非回环」处理，避免误报。
export function isLoopbackAgentHost(endpoint: string): boolean {
  const raw = endpoint.trim();
  if (!raw) return false;
  let hostname: string;
  try {
    hostname = new URL(raw).hostname;
  } catch {
    return false;
  }
  // URL.hostname 对 IPv6 保留方括号，统一去掉并转小写再比较。
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host) return false;
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "::1" || host === "0:0:0:0:0:0:0:1" || host === "::" || host === "0.0.0.0") {
    return true;
  }
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!ipv4) return false;
  if (ipv4[1] !== "127") return false;
  return ipv4.slice(1).every((part) => Number(part) <= 255);
}

export function buildAgentWindowsInstallCommand(
  endpoint: string,
  token: string,
  nodeId?: string,
  mirror: AgentInstallMirror = "github",
) {
  const normalizedEndpoint = sanitizeCommandArg(endpoint);
  if (!normalizedEndpoint) return "";
  const normalizedToken = sanitizeCommandArg(token) || "<YOUR_AGENT_TOKEN>";
  const normalizedNodeId = typeof nodeId === "string" ? sanitizeCommandArg(nodeId) : "";

  // PowerShell 将 ASCII 单引号与 U+2018/2019/201A/201B 弯引号均视为单引号定界符，需一并双写转义。
  const escapePwsh = (value: string) =>
    String(value).replace(/['\u2018\u2019\u201A\u201B]/g, "$&$&");
  const safeEndpoint = escapePwsh(normalizedEndpoint);
  const safeToken = escapePwsh(normalizedToken);
  const nodeIdFlag = normalizedNodeId ? ` -NodeId '${escapePwsh(normalizedNodeId)}'` : "";
  const scriptUrl = mirror === "cnb" ? CNB_WINDOWS_SCRIPT_URL : GITHUB_WINDOWS_SCRIPT_URL;
  const mirrorFlag = mirror === "cnb" ? " -Mirror cnb" : "";
  // 内联开启 TLS 1.2 兼容 Windows PowerShell 5.1，内存执行不落地临时文件，也不修改当前终端的 $ErrorActionPreference。
  return `[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; & ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing '${scriptUrl}'))) install-agent${mirrorFlag} -ServerUrl '${safeEndpoint}' -AgentToken '${safeToken}'${nodeIdFlag}`;
}
