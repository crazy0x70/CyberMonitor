import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Badge, Banner, Button, LayerCard, Tabs } from "@cloudflare/kumo";
import { WarningCircleIcon } from "@phosphor-icons/react";
import { AdminMeter } from "@/components/admin-meter";
import { AdminPageHeader } from "@/components/admin-page-header";
import { AdminPanel } from "@/components/admin-panel";
import { AdminDataTable, type AdminDataTableColumn } from "@/components/admin-data-table";
import { adminGroupedCardRowClass } from "@/components/admin-section-panel";
import { isLoopbackAgentHost } from "@/lib/agent-install";
import {
  fetchProbesOverview,
  fetchSystemStatus,
  type AdminSocketStatus,
} from "@/lib/admin-api";
import type {
  NodeView,
  ProbeNodeOverview,
  ProbeOverviewRange,
  ProbesOverviewResponse,
  SettingsView,
  SystemStatusView,
} from "@/lib/admin-types";
import {
  formatBinaryBytes,
  formatUptimeZh,
  nodeDiskPercent,
  resolveNodeId,
  resolveNodeName,
  type AdminPage,
  compareNodeDisplayName,
} from "@/lib/admin-format";
import { cn } from "@/lib/utils";

type Page = AdminPage;

export interface DashboardProps {
  settings: SettingsView | null;
  nodes: NodeView[];
  // 是否已拿到一次权威节点结果；false 时不显示零节点引导，避免已有节点时闪现。
  nodesLoaded: boolean;
  onNavigate: (page: Page, section?: string | null) => void;
  // 实时连接状态由 App 的 connectAdminSocket onStatus 驱动；页头「实时」指示
  // 与断线时的降级文案都按它渲染，否则断线时会继续显示健康态。
  liveStatus: AdminSocketStatus;
}

// F7 刷新策略（evolution_log §5 F7 第 5 条）：system/status 每 10s、probes/overview
// 每 60s；document.hidden 时暂停，切回前台立即补拉一次。
const SYSTEM_STATUS_POLL_MS = 10_000;
const PROBES_OVERVIEW_POLL_MS = 60_000;

// F7 首页行距：与 adminPageShellClass 同宽限，行距收紧到 24px（信息密度高于设置页）。
const dashboardShellClass =
  "mx-auto w-full max-w-[1200px] space-y-6 text-kumo-default";

// =====================================================================
// F7 前端派生（纯函数，evolution_log §5 F7 测试第 3 条）：
// 全部不触碰组件状态，输入 nodes / targets 快照即可复算。
// =====================================================================

export interface DashboardNodeKpis {
  total: number;
  online: number;
  onlineRatePct: number | null;
}

// 在线率：无节点时比率为 null（界面显示「--」）。A-10：「离线率」与在线率互为
// 补数、信息重复，已删除（含其计算字段）。
export function deriveDashboardNodeKpis(nodes: readonly NodeView[]): DashboardNodeKpis {
  const total = nodes.length;
  const online = nodes.filter((node) => node.status === "online").length;
  return {
    total,
    online,
    onlineRatePct: total > 0 ? (online / total) * 100 : null,
  };
}

export interface DashboardTrafficKpis {
  txBytesPerSec: number;
  rxBytesPerSec: number;
  totalBytesPerSec: number;
}

// 流量概览：汇总当前所有在线节点的实时上行 / 下行字节速率。
export function deriveDashboardTrafficKpis(nodes: readonly NodeView[]): DashboardTrafficKpis {
  let txBytesPerSec = 0;
  let rxBytesPerSec = 0;
  for (const node of nodes) {
    if (node.status !== "online") {
      continue;
    }
    const net = node.stats?.network;
    const tx = Number(net?.tx_bytes_per_sec);
    const rx = Number(net?.rx_bytes_per_sec);
    if (Number.isFinite(tx) && tx > 0) {
      txBytesPerSec += tx;
    }
    if (Number.isFinite(rx) && rx > 0) {
      rxBytesPerSec += rx;
    }
  }
  return {
    txBytesPerSec,
    rxBytesPerSec,
    totalBytesPerSec: txBytesPerSec + rxBytesPerSec,
  };
}

export type DashboardResourceMetric = "cpu" | "mem" | "disk";

export interface DashboardResourceHotspot {
  nodeId: string;
  nodeName: string;
  metric: DashboardResourceMetric;
  valuePct: number;
}

// 资源热点：在线节点的 CPU / 内存 / 磁盘（B-06 D-02：磁盘 = Σ已用 / Σ总量，
// 服务器总硬盘口径）使用率 ≥ threshold 的指标各占一行，按当前值降序；离线节点跳过，
// 避免最后一次上报的陈旧高占用长期霸占热点榜。
export function deriveDashboardResourceHotspots(
  nodes: readonly NodeView[],
  threshold = 80,
): DashboardResourceHotspot[] {
  const hotspots: DashboardResourceHotspot[] = [];
  for (const node of nodes) {
    if (node.status !== "online") {
      continue;
    }
    const stats = node.stats;
    if (!stats) {
      continue;
    }
    const nodeId = stats.node_id || stats.node_name || "";
    const nodeName = resolveNodeName(node) || nodeId;
    const cpuPct = Number(stats.cpu?.usage_percent);
    if (Number.isFinite(cpuPct) && cpuPct >= threshold) {
      hotspots.push({ nodeId, nodeName, metric: "cpu", valuePct: cpuPct });
    }
    const memPct = Number(stats.memory?.used_percent);
    if (Number.isFinite(memPct) && memPct >= threshold) {
      hotspots.push({ nodeId, nodeName, metric: "mem", valuePct: memPct });
    }
    // B-06：磁盘改用总硬盘口径（nodeDiskPercent），不再取最满分区。
    const diskPct = nodeDiskPercent(stats);
    if (diskPct != null && diskPct >= threshold) {
      hotspots.push({ nodeId, nodeName, metric: "disk", valuePct: diskPct });
    }
  }
  return hotspots.sort(
    (a, b) =>
      b.valuePct - a.valuePct ||
      a.nodeId.localeCompare(b.nodeId) ||
      a.metric.localeCompare(b.metric),
  );
}

export interface NodeHealthRow {
  nodeId: string;
  nodeName: string;
  online: boolean;
  cpuPct: number | null;
  memPct: number | null;
  diskPct: number | null;
  txBytesPerSec: number;
  rxBytesPerSec: number;
  uptimeSec: number;
  samples: number;
  availabilityPct?: number;
}

// deriveNodeHealthRows 生成全宽「节点健康度」表行：
// 覆盖所有节点（含离线及未配置探测目标的节点），将主机资源健康（CPU / 内存 / 磁盘 /
// 实时带宽 / 运行时长）与探测可用率合为一张总览表。
// 排序：离线节点优先 -> 探测可用率异常优先 -> 资源最高占用率降序 -> 节点名称自然序。
export function deriveNodeHealthRows(
  overviewNodes: readonly ProbeNodeOverview[],
  nodes: readonly NodeView[],
): NodeHealthRow[] {
  const overviewById = new Map(overviewNodes.map((item) => [item.node_id, item]));
  const rows: NodeHealthRow[] = [];
  for (const node of nodes) {
    const nodeId = resolveNodeId(node);
    if (!nodeId) {
      continue;
    }
    const stats = node.stats;
    const overview = overviewById.get(nodeId);
    const online = node.status === "online";
    const cpuRaw = Number(stats?.cpu?.usage_percent);
    const memRaw = Number(stats?.memory?.used_percent);
    const diskPct = stats ? nodeDiskPercent(stats) : null;
    const txRaw = Number(stats?.network?.tx_bytes_per_sec);
    const rxRaw = Number(stats?.network?.rx_bytes_per_sec);
    rows.push({
      nodeId,
      nodeName: resolveNodeName(node),
      online,
      cpuPct: online && Number.isFinite(cpuRaw) ? cpuRaw : null,
      memPct: online && Number.isFinite(memRaw) ? memRaw : null,
      diskPct: online && diskPct != null && Number.isFinite(diskPct) ? diskPct : null,
      txBytesPerSec: online && Number.isFinite(txRaw) && txRaw > 0 ? txRaw : 0,
      rxBytesPerSec: online && Number.isFinite(rxRaw) && rxRaw > 0 ? rxRaw : 0,
      uptimeSec: Number(stats?.uptime_sec || 0),
      samples: overview?.samples ?? 0,
      availabilityPct: overview?.availability_pct,
    });
  }
  return rows.sort((a, b) => {
    if (a.online !== b.online) {
      return a.online ? 1 : -1;
    }
    const aAvail = a.samples > 0 && a.availabilityPct != null ? a.availabilityPct : 100;
    const bAvail = b.samples > 0 && b.availabilityPct != null ? b.availabilityPct : 100;
    if (aAvail !== bAvail) {
      return aAvail - bAvail;
    }
    const aPeak = Math.max(a.cpuPct ?? 0, a.memPct ?? 0, a.diskPct ?? 0);
    const bPeak = Math.max(b.cpuPct ?? 0, b.memPct ?? 0, b.diskPct ?? 0);
    if (aPeak !== bPeak) {
      return bPeak - aPeak;
    }
    return compareNodeDisplayName(a.nodeName, b.nodeName);
  });
}

// =====================================================================
// 显示格式化（纯函数）
// =====================================================================

// 百分比：保留一位小数，整数值省略小数位（100%、99.5%）；无数据显示「--」。
export function formatDashboardPercent(value: number | null | undefined) {
  if (value == null || !Number.isFinite(value)) {
    return "--";
  }
  return `${Number(value.toFixed(1))}%`;
}

function formatDashboardClock(date: Date) {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function formatByteRate(bytesPerSec: number | null | undefined) {
  const value = Number(bytesPerSec || 0);
  if (!Number.isFinite(value) || value <= 0) {
    return "0 B/s";
  }
  return `${formatBinaryBytes(value)}/s`;
}

function resourceUsageToneClass(value: number | null | undefined) {
  if (value == null || !Number.isFinite(value)) {
    return "text-kumo-subtle";
  }
  if (value >= 85) {
    return "text-kumo-danger font-semibold";
  }
  if (value >= 60) {
    return "text-kumo-warning font-medium";
  }
  return "text-kumo-default";
}

// 可用率配色（F7：<95% danger，<99% warn，≥99% 常规）。
function availabilityToneClass(value: number | undefined) {
  if (value == null || !Number.isFinite(value)) {
    return "text-kumo-default";
  }
  if (value < 95) {
    return "text-kumo-danger";
  }
  if (value < 99) {
    return "text-kumo-warning";
  }
  return "text-kumo-default";
}

const RESOURCE_METRIC_META: Record<
  DashboardResourceMetric,
  { label: string; indicatorClass: string }
> = {
  cpu: {
    label: "CPU",
    indicatorClass: "from-kumo-info via-kumo-info to-kumo-info",
  },
  mem: {
    label: "内存",
    indicatorClass: "from-kumo-success via-kumo-success to-kumo-success",
  },
  disk: {
    label: "磁盘",
    indicatorClass: "from-kumo-warning via-kumo-warning to-kumo-warning",
  },
};

const PROBE_HOT_LEVEL_PCT = 90;

const PROBE_RANGE_OPTIONS: ReadonlyArray<{ value: ProbeOverviewRange; label: string }> = [
  { value: "1h", label: "1 小时" },
  { value: "24h", label: "24 小时" },
];

// =====================================================================
// KPI 卡（F7 第一行）：数字 22px/600 UI 字体 + tabular-nums（A-08 规则，
// 计数和百分比不用 data-text）；在线率下方带 3px 细条。
// =====================================================================

function DashboardKpiCard({
  label,
  value,
  sub,
  barTone,
  barPct,
  valueClassName,
  onClick,
  className,
}: {
  label: string;
  value: string;
  sub: ReactNode;
  barTone?: "ok" | "danger";
  barPct?: number | null;
  // A-10：数字颜色覆盖（如「告警中」数值 > 0 时用 danger）。
  valueClassName?: string;
  // A-10：整卡可点击（如跳转告警策略页）。
  onClick?: () => void;
  className?: string;
}) {
  const cardClass = cn(
    "flex min-w-0 flex-col gap-2 px-4 py-3.5 text-left",
    onClick &&
      "cursor-pointer outline-none transition-[background-color,box-shadow] duration-150 hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand",
    className,
  );
  const content = (
    <>
      <span className="truncate text-xs font-medium text-kumo-subtle">
        {label}
      </span>
      <span
        className={cn(
          "text-[22px] font-semibold leading-none tracking-[-0.015em] tabular-nums text-kumo-strong",
          valueClassName,
        )}
      >
        {value}
      </span>
      {barTone ? (
        <span className="h-[3px] w-full overflow-hidden rounded-full bg-kumo-fill">
          <span
            className={cn(
              "block h-full w-full origin-left rounded-full transition-transform duration-200 ease-out",
              barTone === "ok" ? "bg-kumo-success" : "bg-kumo-danger",
            )}
            style={{
              transform: `scaleX(${Math.min(100, Math.max(0, barPct ?? 0)) / 100})`,
            }}
          />
        </span>
      ) : null}
      <span className="text-xs leading-relaxed text-kumo-subtle tabular-nums">{sub}</span>
    </>
  );

  if (onClick) {
    return (
      <LayerCard
        render={<button type="button" onClick={onClick} />}
        className={cardClass}
      >
        {content}
      </LayerCard>
    );
  }

  return <LayerCard className={cardClass}>{content}</LayerCard>;
}

// 估算节点名展示宽度（px）：用于将列标题「节点名称」在左对齐的最长节点名宽度内居中。
function estimateNodeNameBlockWidthPx(rows: readonly NodeHealthRow[]): number {
  let maxTextPx = 0;
  for (const row of rows) {
    let px = 0;
    for (const ch of row.nodeName) {
      const code = ch.codePointAt(0) ?? 0;
      if (code > 0x2e80) {
        px += 14;
      } else if (ch === " " || ch === "-" || ch === "." || ch === "i" || ch === "l" || ch === "1") {
        px += 5.5;
      } else if (code >= 65 && code <= 90) {
        px += 9.5;
      } else {
        px += 8;
      }
    }
    if (px > maxTextPx) {
      maxTextPx = px;
    }
  }
  // 含 6px 状态圆点 + 8px 间距 + 轻微余量，上限 260px 避免超长名挤压其它列。
  return Math.round(Math.min(260, Math.max(84, maxTextPx + 22)));
}

// =====================================================================
// 节点概览表（全宽 12 列，无内部纵向滚动条）：
// 节点名称 | CPU | 内存 | 磁盘 | 实时带宽 | 运行时长 | 在线率
// =====================================================================

function buildNodeOverviewColumns(
  nodeBlockWidthPx: number,
): ReadonlyArray<AdminDataTableColumn<NodeHealthRow>> {
  return [
    {
      key: "node",
      label: (
        <span
          className="inline-block text-center"
          style={{ width: `${nodeBlockWidthPx}px`, maxWidth: "100%" }}
        >
          节点名称
        </span>
      ),
      align: "left",
      render: (row) => (
        <span
          className="flex items-center gap-2 text-left text-sm font-medium text-kumo-default"
          style={{ maxWidth: `${nodeBlockWidthPx}px` }}
          title={row.nodeName}
          data-admin-i18n-skip=""
        >
          <span
            aria-hidden="true"
            className={cn(
              "size-1.5 shrink-0 rounded-full",
              row.online ? "bg-kumo-success" : "bg-kumo-interact",
            )}
          />
          <span className="truncate">{row.nodeName}</span>
        </span>
      ),
    },
    {
      key: "cpu",
      label: "CPU",
      align: "center",
      render: (row) => (
        <span className={cn("text-[13px] tabular-nums", resourceUsageToneClass(row.cpuPct))}>
          {row.cpuPct == null ? "—" : formatDashboardPercent(row.cpuPct)}
        </span>
      ),
    },
    {
      key: "mem",
      label: "内存",
      align: "center",
      render: (row) => (
        <span className={cn("text-[13px] tabular-nums", resourceUsageToneClass(row.memPct))}>
          {row.memPct == null ? "—" : formatDashboardPercent(row.memPct)}
        </span>
      ),
    },
    {
      key: "disk",
      label: "磁盘",
      align: "center",
      render: (row) => (
        <span className={cn("text-[13px] tabular-nums", resourceUsageToneClass(row.diskPct))}>
          {row.diskPct == null ? "—" : formatDashboardPercent(row.diskPct)}
        </span>
      ),
    },
    {
      key: "bandwidth",
      label: "实时带宽",
      align: "center",
      render: (row) => (
        <span className="text-[13px] tabular-nums text-kumo-subtle">
          {row.online
            ? `↑ ${formatByteRate(row.txBytesPerSec)} · ↓ ${formatByteRate(row.rxBytesPerSec)}`
            : "—"}
        </span>
      ),
    },
    {
      key: "uptime",
      label: "运行时长",
      align: "center",
      render: (row) =>
        row.online ? (
          <span className="text-[13px] tabular-nums text-kumo-subtle">
            {formatUptimeZh(row.uptimeSec)}
          </span>
        ) : (
          <Badge variant="error">离线</Badge>
        ),
    },
    {
      key: "availability",
      label: "可用率",
      align: "center",
      render: (row) => (
        <span
          className={cn(
            "text-[13px] font-semibold tabular-nums",
            availabilityToneClass(row.samples === 0 ? undefined : row.availabilityPct),
          )}
        >
          {row.samples === 0 ? "—" : formatDashboardPercent(row.availabilityPct)}
        </span>
      ),
    },
  ];
}

export default function Dashboard({ liveStatus, nodes, nodesLoaded, onNavigate, settings }: DashboardProps) {
  const [clockText, setClockText] = useState(() => formatDashboardClock(new Date()));
  const [systemStatus, setSystemStatus] = useState<SystemStatusView | null>(null);
  const [systemStatusError, setSystemStatusError] = useState(false);
  const [probeRange, setProbeRange] = useState<ProbeOverviewRange>("1h");
  const [probesOverview, setProbesOverview] = useState<ProbesOverviewResponse | null>(null);
  const [probesError, setProbesError] = useState(false);
  const [probesReloadKey, setProbesReloadKey] = useState(0);

  // 页头「实时 · HH:mm:ss」时钟，每秒一跳；标签页隐藏时暂停刷新，回到前台立即对齐当前时间。
  useEffect(() => {
    const syncClock = () => {
      if (!document.hidden) {
        setClockText(formatDashboardClock(new Date()));
      }
    };
    const timer = window.setInterval(syncClock, 1000);
    document.addEventListener("visibilitychange", syncClock);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", syncClock);
    };
  }, []);

  // system/status：每 10s；document.hidden 时暂停，切回前台补拉。
  useEffect(() => {
    let cancelled = false;
    // 请求序号：轮询 / visibilitychange / 重试可能重叠，只允许最新请求提交结果，
    // 避免旧的失败晚到后把刚恢复的界面重新清空或标错。
    let latestRequest = 0;
    const load = () => {
      if (document.hidden) {
        return;
      }
      const requestID = ++latestRequest;
      fetchSystemStatus()
        .then((status) => {
          if (!cancelled && requestID === latestRequest) {
            setSystemStatus(status);
            setSystemStatusError(false);
          }
        })
        .catch(() => {
          // 轮询错误保留上一份数据，但标记为可能已过期（401 已由 apiFetch 统一登出）。
          if (!cancelled && requestID === latestRequest) {
            setSystemStatusError(true);
          }
        });
    };
    load();
    const timer = window.setInterval(load, SYSTEM_STATUS_POLL_MS);
    const handleVisibilityChange = () => {
      if (!document.hidden) {
        load();
      }
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, []);

  // probes/overview：每 60s，切换分段或点「重试」立即重拉；document.hidden 时同样暂停。
  // effect 开始时先清空上一轮数据：切范围 / 重试都不把旧范围数据显示在新选择下。
  useEffect(() => {
    let cancelled = false;
    let latestRequest = 0;
    setProbesOverview(null);
    setProbesError(false);
    const load = () => {
      if (document.hidden) {
        return;
      }
      const requestID = ++latestRequest;
      fetchProbesOverview(probeRange)
        .then((overview) => {
          if (!cancelled && requestID === latestRequest) {
            setProbesOverview(overview);
            setProbesError(false);
          }
        })
        .catch(() => {
          // 失败时不保留旧数据，改为显式错误态 + 重试入口。
          if (!cancelled && requestID === latestRequest) {
            setProbesOverview(null);
            setProbesError(true);
          }
        });
    };
    load();
    const timer = window.setInterval(load, PROBES_OVERVIEW_POLL_MS);
    const handleVisibilityChange = () => {
      if (!document.hidden) {
        load();
      }
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, [probeRange, probesReloadKey]);

  const nodeKpis = useMemo(() => deriveDashboardNodeKpis(nodes), [nodes]);
  const trafficKpis = useMemo(() => deriveDashboardTrafficKpis(nodes), [nodes]);
  // 零节点是“尚未接入”而不是“健康”：确认节点列表为空后显示接入引导；
  // 节点数据尚未就绪时保持原仪表盘，避免已有节点时闪现引导卡。
  const isEmptyNodes = nodeKpis.total === 0;
  const showOnboarding = nodesLoaded && isEmptyNodes;
  // 已显式配置地址，或服务端推断地址为非回环地址时才视为「可直接用于远程节点接入」。
  const configuredEndpoint = settings?.agent_endpoint?.trim() || "";
  const suggestedEndpoint = settings?.agent_endpoint_suggestion?.trim() || "";
  const endpointReady = Boolean(
    configuredEndpoint || (suggestedEndpoint && !isLoopbackAgentHost(suggestedEndpoint)),
  );
  const hotspots = useMemo(() => deriveDashboardResourceHotspots(nodes), [nodes]);
  const nodeHealthRows = useMemo(
    () => deriveNodeHealthRows(probesOverview?.nodes || [], nodes),
    [probesOverview, nodes],
  );
  const nodeBlockWidthPx = useMemo(
    () => estimateNodeNameBlockWidthPx(nodeHealthRows),
    [nodeHealthRows],
  );
  const nodeOverviewColumns = useMemo(
    () => buildNodeOverviewColumns(nodeBlockWidthPx),
    [nodeBlockWidthPx],
  );

  // 「告警中」与「主控负载」状态降级文案
  const statusStale = systemStatusError;
  const staleLabel = <span className="text-kumo-warning">数据可能已过期</span>;
  const loadKpiSub: ReactNode = systemStatus
    ? statusStale
      ? staleLabel
      : `内存 ${formatBinaryBytes(systemStatus.mem?.alloc)} · 运行 ${formatUptimeZh(
          systemStatus.uptime_sec,
        )}`
    : statusStale
      ? <span className="text-kumo-warning">状态不可用</span>
      : "--";

  // 页头实时指示严格由 WS 连接状态驱动：静态状态点 + 文字，避免无意义呼吸动画。
  const liveIndicator: { variant: "success" | "neutral" | "warning"; label: string } =
    liveStatus === "open"
      ? { variant: "success", label: "实时" }
      : liveStatus === "connecting"
        ? { variant: "neutral", label: "连接中" }
        : { variant: "warning", label: "连接中断" };

  const firingCount = systemStatus?.alerts?.firing ?? 0;
  const alertingValue = systemStatus ? String(firingCount) : "--";
  const alertingSub: ReactNode = systemStatus
    ? statusStale
      ? staleLabel
      : firingCount > 0
        ? `涉及 ${systemStatus.alerts?.nodes ?? 0} 台节点`
        : "一切正常"
    : statusStale
      ? <span className="text-kumo-warning">状态不可用</span>
      : "加载中…";

  return (
    <div className={dashboardShellClass}>
      {/* F7 页头：h1「首页」+ 右侧「实时 · 时间」状态徽标与时钟。 */}
      <AdminPageHeader
        as="section"
        title="首页"
        actions={
          <span className="flex items-center gap-2 text-[13px] text-kumo-subtle">
            <Badge variant={liveIndicator.variant} appearance="dot">
              {liveIndicator.label}
            </Badge>
            <span aria-hidden="true">·</span>
            <span className="data-text tabular-nums">{clockText}</span>
          </span>
        }
      />

      {/* 零节点首次使用：说明当前处于“尚未接入”状态，并给出一条可执行的下一步。 */}
      {showOnboarding ? (
        <LayerCard
          render={<section aria-label="接入引导" />}
          className="flex flex-wrap items-center gap-4 px-4 py-4 sm:px-5"
        >
          <div className="min-w-0 flex-1">
            <p className="text-sm font-semibold text-kumo-default">还没有节点接入</p>
            <p className="mt-1 text-[13px] leading-relaxed text-kumo-subtle">
              {endpointReady
                ? "在「节点管理」复制接入命令，到目标服务器运行即可完成接入。"
                : "先在「基础设置 → 接入配置」填写 Agent 对接地址，再复制接入命令。"}
            </p>
          </div>
          <Button
            variant="primary"
            className="h-11 w-full shrink-0 justify-center sm:h-9 sm:w-auto"
            onClick={() =>
              onNavigate(endpointReady ? "servers" : "settings", endpointReady ? null : "agent")
            }
          >
            {endpointReady ? "去接入节点" : "填写对接地址"}
          </Button>
        </LayerCard>
      ) : null}

      {/* 零节点时隐藏 KPI / 连通性 / 资源热点：它们此时全是空占位，会把真正的
          接入引导挤到首屏之外；只保留引导卡与主控状态。 */}
      {/* 第一行：4 张 KPI 卡（12 列网格、每张 3 列；手机单列）。 */}
      {!showOnboarding ? (
        <section
          aria-label="总览"
          className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-12"
        >
          <DashboardKpiCard
            className="lg:col-span-3"
            label="在线率"
            value={formatDashboardPercent(nodeKpis.onlineRatePct)}
            sub={`${nodeKpis.online} / ${nodeKpis.total} 在线`}
            barTone="ok"
            barPct={nodeKpis.onlineRatePct}
            onClick={() => onNavigate("servers")}
          />
          {/* A-10：第二张 KPI 改为「告警中」（原「离线率」与在线率互为补数，已删除）。
              数值来自 system/status 的 alerts 聚合；> 0 时数字用 danger，整卡
              可点击跳转告警策略页。 */}
          <DashboardKpiCard
            className="lg:col-span-3"
            label="告警中"
            value={alertingValue}
            sub={alertingSub}
            valueClassName={firingCount > 0 ? "text-kumo-danger" : undefined}
            onClick={() => onNavigate("alerts", "policy")}
          />
          <DashboardKpiCard
            className="lg:col-span-3"
            label="网络概览"
            value={nodesLoaded ? formatByteRate(trafficKpis.totalBytesPerSec) : "--"}
            sub={
              nodesLoaded
                ? `↑ ${formatByteRate(trafficKpis.txBytesPerSec)} · ↓ ${formatByteRate(trafficKpis.rxBytesPerSec)}`
                : "--"
            }
          />
          <DashboardKpiCard
            className="lg:col-span-3"
            label="主控负载"
            value={formatDashboardPercent(systemStatus?.process?.cpu_percent)}
            sub={loadKpiSub}
          />
        </section>
      ) : null}

      {/* 第二行：全宽 12 列「节点概览」（自然撑开、无内部纵向滚动条）。 */}
      {!showOnboarding ? (
        <AdminPanel
          className="min-w-0"
          headerClassName="min-h-[52px] flex-wrap gap-y-2"
          title="节点概览"
          actions={
            <div role="group" aria-label="时间范围">
              <Tabs
                variant="segmented"
                size="sm"
                tabs={PROBE_RANGE_OPTIONS.map((item) => ({
                  value: item.value,
                  label: item.label,
                  className: "min-w-[44px] justify-center",
                }))}
                value={probeRange}
                onValueChange={(nextValue) => setProbeRange(nextValue as ProbeOverviewRange)}
              />
            </div>
          }
        >
          {probesError ? (
            <div className="mb-3">
              <Banner
                variant="alert"
                size="sm"
                icon={<WarningCircleIcon weight="fill" />}
                description={<span role="status">探测数据加载失败，请重试</span>}
                action={
                  <Banner.Action
                    variant="secondary"
                    aria-label="重试加载探测数据"
                    title="重试加载探测数据"
                    onClick={() => setProbesReloadKey((current) => current + 1)}
                  >
                    重试
                  </Banner.Action>
                }
              />
            </div>
          ) : null}
          <AdminDataTable
            ariaLabel="节点概览"
            columns={nodeOverviewColumns}
            rows={nodeHealthRows}
            rowKey={(row) => row.nodeId}
            emptyLabel={nodesLoaded ? "暂无节点数据" : "加载中…"}
            showRowChevron={false}
          />
        </AdminPanel>
      ) : null}

      {/* 第三行：「资源热点」（12 列）：CPU / 内存 / 磁盘 ≥80% 的节点。 */}
      {!showOnboarding ? (
        <AdminPanel title="资源热点" headerClassName="min-h-[52px] flex-nowrap">
          <LayerCard>
            {hotspots.length === 0 ? (
              <div className="px-5 py-8 text-center">
                <p className="text-sm text-kumo-subtle">资源使用正常</p>
                <p className="text-xs text-kumo-subtle">CPU、内存、磁盘使用率 ≥ 80% 的节点会显示在这里</p>
              </div>
            ) : (
              hotspots.map((hotspot) => {
                const meta = RESOURCE_METRIC_META[hotspot.metric];
                const hot = hotspot.valuePct >= PROBE_HOT_LEVEL_PCT;
                return (
                  <div
                    key={`${hotspot.nodeId}:${hotspot.metric}`}
                    role="button"
                    tabIndex={0}
                    onClick={() => onNavigate("servers")}
                    onKeyDown={(event) => {
                      if (event.key === "Enter" || event.key === " ") {
                        event.preventDefault();
                        onNavigate("servers");
                      }
                    }}
                    className={cn(
                      adminGroupedCardRowClass,
                      "cursor-pointer py-3.5 outline-none transition-colors duration-150 hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-kumo-brand",
                    )}
                  >
                    <div className="flex items-baseline justify-between gap-x-4">
                      <span
                        className="truncate text-sm font-medium text-kumo-default"
                        data-admin-i18n-skip=""
                      >
                        {hotspot.nodeName}
                      </span>
                      <span
                        className={cn(
                          "shrink-0 text-[13px] font-semibold tabular-nums",
                          hot ? "text-kumo-danger" : "text-kumo-warning",
                        )}
                      >
                        {formatDashboardPercent(hotspot.valuePct)}
                      </span>
                    </div>
                    <AdminMeter
                      className="mt-1.5 gap-1.5"
                      label={meta.label}
                      value={Math.min(100, Math.max(0, hotspot.valuePct))}
                      min={0}
                      max={100}
                      showValue={false}
                      trackClassName="h-1.5 bg-kumo-fill"
                      indicatorClassName={
                        hot
                          ? "from-kumo-danger via-kumo-danger to-kumo-danger"
                          : meta.indicatorClass
                      }
                    />
                  </div>
                );
              })
            )}
          </LayerCard>
        </AdminPanel>
      ) : null}
    </div>
  );
}
