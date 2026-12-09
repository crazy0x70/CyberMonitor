import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Badge, Button, InputGroup, LayerCard, Tabs, type BadgeVariant } from "@cloudflare/kumo";
import { CheckIcon, CopyIcon, MagnifyingGlassIcon } from "@phosphor-icons/react";
import { AdminPageHeader } from "@/components/admin-page-header";
import { AdminPanel } from "@/components/admin-panel";
import { AdminMetricStrip } from "@/components/admin-metric-strip";
import { MorphIcon } from "@/components/morph-icon";
import {
  AdminDataTable,
  type AdminDataTableColumn,
  type AdminStatusBadgeTone,
} from "@/components/admin-data-table";
import { AdminDrawer } from "@/components/admin-drawer";
import { AdminEmptyState } from "@/components/admin-empty-state";
import { AdminApiError, fetchAdminLogs } from "@/lib/admin-api";
import type { AdminLogEntry, AdminLogLevel } from "@/lib/admin-types";
import { copyTextToClipboard, getErrorMessage } from "@/lib/admin-format";
import { adminHelpTextClass, adminPageShellClass } from "@/lib/admin-ui";
import { toast } from "@/lib/kumo-toast";
import { cn } from "@/lib/utils";

const LOG_LIMIT = 1000;
const LOG_POLL_INTERVAL_MS = 2000;

const levelOptions: Array<{ value: AdminLogLevel; label: string }> = [
  { value: "all", label: "全部" },
  { value: "info", label: "信息" },
  { value: "warning", label: "警告" },
  { value: "error", label: "错误" },
  { value: "debug", label: "调试" },
];

const levelLabels: Record<Exclude<AdminLogLevel, "all">, string> = {
  info: "信息",
  warning: "警告",
  error: "错误",
  debug: "调试",
  silent: "静默",
};

// 日志等级到统计条状态点的映射：信息 accent / 警告 warn / 错误 danger / 调试·静默中性。
function levelBadgeTone(level: AdminLogEntry["level"]): AdminStatusBadgeTone {
  switch (level) {
    case "error":
      return "danger";
    case "warning":
      return "warn";
    case "info":
      return "accent";
    default:
      return "neutral";
  }
}

function levelBadgeVariant(level: AdminLogEntry["level"]): BadgeVariant {
  switch (level) {
    case "error":
      return "error";
    case "warning":
      return "warning";
    case "info":
      return "info";
    default:
      return "secondary";
  }
}

function formatLogTimestamp(entry: AdminLogEntry) {
  const date = new Date(entry.timestamp * 1000);
  if (Number.isNaN(date.getTime())) {
    return entry.time || "--";
  }
  return date.toLocaleString("zh-CN", { hour12: false });
}

// A-18 第 5 条：时间列拆「日期 subtle / 时间 default」两个 span，仅拆显示不改数据。
// 用与旧渲染同一个 toLocaleString 的结果在最后一个空格处切分，保证字符串逐字符一致。
function renderLogTime(entry: AdminLogEntry) {
  const date = new Date(entry.timestamp * 1000);
  if (Number.isNaN(date.getTime())) {
    return <span className="text-kumo-subtle">{entry.time || "--"}</span>;
  }
  const full = date.toLocaleString("zh-CN", { hour12: false });
  const separatorIndex = full.lastIndexOf(" ");
  if (separatorIndex < 0) {
    return <span className="text-kumo-default">{full}</span>;
  }
  return (
    <span>
      <span className="text-kumo-subtle">{full.slice(0, separatorIndex)}</span>{" "}
      <span className="text-kumo-default">{full.slice(separatorIndex + 1)}</span>
    </span>
  );
}

// A-18 第 4 条：node=lax-04 这类键值对用数据字体（.num 在后台的等价实现为 .data-text，
// 见 E-06）。仅拆分显示，不改消息文本；[CyberMonitor] 前缀弱化按 0.1.2 不做。
function renderLogMessage(message: string) {
  const keyValuePairPattern = /[A-Za-z_][\w.-]*=(?:"[^"]*"|'[^']*'|\S+)/g;
  const segments: ReactNode[] = [];
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = keyValuePairPattern.exec(message)) !== null) {
    if (match.index > cursor) {
      segments.push(message.slice(cursor, match.index));
    }
    segments.push(
      <span key={`kv-${match.index}`} className="data-text">
        {match[0]}
      </span>,
    );
    cursor = match.index + match[0].length;
  }
  if (cursor < message.length) {
    segments.push(message.slice(cursor));
  }
  return segments;
}

const logTableColumns: ReadonlyArray<AdminDataTableColumn<AdminLogEntry>> = [
  {
    key: "time",
    label: "时间",
    width: "180px",
    mono: true,
    render: (entry) => renderLogTime(entry),
  },
  {
    key: "source",
    label: "来源",
    width: "120px",
    render: (entry) => <span data-admin-i18n-skip="">{entry.source || "server"}</span>,
  },
  {
    key: "level",
    label: "等级",
    width: "96px",
    render: (entry) => (
      <Badge variant={levelBadgeVariant(entry.level)}>
        {levelLabels[entry.level]}
      </Badge>
    ),
  },
  {
    key: "message",
    label: "消息",
    align: "left",
    // P2：单行省略依赖固定表单宽，列宽交给 AdminDataTable 的 fixed 布局（table-fixed）
    // 计算——消息列占满剩余宽度，其余列宽不被挤压。
    render: (entry) => (
      <span className="block truncate text-left" title={entry.message} data-admin-i18n-skip="">
        {renderLogMessage(entry.message)}
      </span>
    ),
  },
];

export default function AdminLogs() {
  const [level, setLevel] = useState<AdminLogLevel>("all");
  const [search, setSearch] = useState("");
  const [detailEntry, setDetailEntry] = useState<AdminLogEntry | null>(null);
  const [copiedLog, setCopiedLog] = useState(false);
  const copiedLogTimerRef = useRef<number | null>(null);
  const [entries, setEntries] = useState<AdminLogEntry[]>([]);

  useEffect(() => {
    setCopiedLog(false);
    if (copiedLogTimerRef.current !== null) {
      window.clearTimeout(copiedLogTimerRef.current);
      copiedLogTimerRef.current = null;
    }
  }, [detailEntry?.id]);

  useEffect(() => {
    return () => {
      if (copiedLogTimerRef.current !== null) {
        window.clearTimeout(copiedLogTimerRef.current);
      }
    };
  }, []);
  const [loadedAt, setLoadedAt] = useState<number | null>(null);
  // 轮询失败标记：失败时页头不能继续显示绿色「实时同步」，成功一次即恢复。
  const [syncFailed, setSyncFailed] = useState(false);

  const levelCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const entry of entries) {
      counts[entry.level] = (counts[entry.level] || 0) + 1;
    }
    return counts;
  }, [entries]);

  const orderedEntries = useMemo(() => {
    const keyword = search.trim().toLowerCase();
    return [...entries]
      .reverse()
      .filter((entry) => {
        if (level !== "all" && entry.level !== level) {
          return false;
        }
        if (keyword) {
          const message = String(entry.message || "").toLowerCase();
          const source = String(entry.source || "").toLowerCase();
          if (!message.includes(keyword) && !source.includes(keyword)) {
            return false;
          }
        }
        return true;
      });
  }, [entries, level, search]);

  useEffect(() => {
    let active = true;
    let inFlight = false;
    let errorNotified = false;
    // 2s 轮询内容未变（长度+首尾 id 一致）时跳过 setEntries/setLoadedAt，
    // 避免每 2s 全表重渲染。id 递增且窗口固定取最新 N 条，签名足够可靠。
    let lastSignature = "";

    async function loadLogs() {
      if (inFlight) {
        return;
      }
      inFlight = true;
      try {
        const data = await fetchAdminLogs("all", LOG_LIMIT);
        if (!active) {
          return;
        }
        errorNotified = false;
        setSyncFailed(false);
        const nextEntries = data.entries || [];
        const nextSignature = `${nextEntries.length}:${nextEntries[0]?.id ?? ""}:${
          nextEntries[nextEntries.length - 1]?.id ?? ""
        }`;
        if (nextSignature === lastSignature) {
          return;
        }
        lastSignature = nextSignature;
        setEntries(nextEntries);
        setLoadedAt(Date.now());
      } catch (error) {
        if (active) {
          setSyncFailed(true);
          if (!errorNotified && !(error instanceof AdminApiError && error.status === 401)) {
            toast.error(getErrorMessage(error, "加载日志失败"));
            errorNotified = true;
          }
        }
      } finally {
        inFlight = false;
      }
    }

    void loadLogs();
    const timer = window.setInterval(() => {
      if (document.hidden) {
        return;
      }
      void loadLogs();
    }, LOG_POLL_INTERVAL_MS);
    const handleVisibilityChange = () => {
      if (!document.hidden) {
        void loadLogs();
      }
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);
    return () => {
      active = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, []);

  const toggleLevelFilter = (target: Exclude<AdminLogLevel, "all" | "silent">) => {
    setLevel((current) => (current === target ? "all" : target));
  };

  const metricItems = (["info", "warning", "error", "debug"] as const).map((item) => ({
    label: levelLabels[item],
    value: levelCounts[item] || 0,
    tone: levelBadgeTone(item),
    active: level === item,
    onClick: () => toggleLevelFilter(item),
  }));

  const hasActiveFilter = level !== "all" || Boolean(search.trim());
  const clearFilters = () => {
    setLevel("all");
    setSearch("");
  };

  return (
    <div className={adminPageShellClass}>
      <AdminPageHeader
        title="日志查看"
        actions={
          <div className="col-span-2 w-full sm:w-[min(320px,40vw)]">
            <InputGroup>
              <InputGroup.Addon>
                <MagnifyingGlassIcon
                  aria-hidden="true"
                  className="size-4 text-kumo-subtle"
                />
              </InputGroup.Addon>
              <InputGroup.Input
                aria-label="搜索日志内容、来源"
                type="search"
                name="log-search"
                autoComplete="off"
                placeholder="搜索日志内容、来源"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
              />
            </InputGroup>
          </div>
        }
        description={
          <span className="inline-flex items-center gap-2">
            {syncFailed ? (
              <span
                aria-hidden="true"
                className="size-1.5 shrink-0 rounded-full bg-kumo-warning"
              />
            ) : (
              <span
                aria-hidden="true"
                className="size-1.5 shrink-0 rounded-full bg-kumo-success"
              />
            )}
            {syncFailed
              ? entries.length > 0
                ? "同步失败，显示最后一次成功获取的日志"
                : "同步失败，正在重试"
              : loadedAt
                ? `实时同步 ${new Date(loadedAt).toLocaleTimeString("zh-CN", { hour12: false })}`
                : "实时同步中"}
          </span>
        }
      />

      <AdminMetricStrip ariaLabel="等级统计" items={metricItems} />

      <AdminPanel
        title="运行日志"
        actions={
          <div role="group" aria-label="日志级别">
            <Tabs
              variant="segmented"
              size="sm"
              tabs={levelOptions.map((item) => ({
                value: item.value,
                label: item.label,
                className: "min-w-[54px] justify-center",
              }))}
              value={level}
              onValueChange={(nextValue) => setLevel(nextValue as AdminLogLevel)}
            />
          </div>
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-2 pb-4">
          <p className={adminHelpTextClass}>
            仅展示最近 {LOG_LIMIT} 条日志；计数为当前过滤窗口内的分布。
          </p>
          {hasActiveFilter ? (
            <span className="text-xs tabular-nums text-kumo-subtle">
              {`当前匹配 ${orderedEntries.length} / ${entries.length} 条`}
            </span>
          ) : null}
        </div>
        <AdminDataTable
          ariaLabel="运行日志"
          columns={logTableColumns}
          // P2：fixed（table-fixed）把表格宽度约束在卡片内，消息列才能单行省略；
          // 窄屏下由表格自身的横向滚动容器承接最小宽度（44rem），不撑破页面。
          fixed
          rows={orderedEntries}
          rowKey={(entry) => String(entry.id)}
          onRowClick={(entry) => setDetailEntry(entry)}
          emptyLabel={
            hasActiveFilter && entries.length > 0 ? (
              <AdminEmptyState
                icon={<MagnifyingGlassIcon aria-hidden="true" />}
                title="没有匹配的日志"
                description="请调整搜索关键词或日志级别筛选条件。"
                action={
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={clearFilters}
                  >
                    清除筛选
                  </Button>
                }
              />
            ) : (
              "暂无日志"
            )
          }
          className="[&_tbody_tr]:[content-visibility:auto] [&_tbody_tr]:[contain-intrinsic-size:auto_41px]"
        />
      </AdminPanel>

      <AdminDrawer
        open={detailEntry !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDetailEntry(null);
          }
        }}
        title={detailEntry ? levelLabels[detailEntry.level] || "日志" : "日志"}
        description={
          detailEntry ? (
            <span className="inline-flex flex-wrap items-center gap-1.5">
              <span className="data-text">
                {formatLogTimestamp(detailEntry)}
              </span>
              <span aria-hidden="true">·</span>
              <span data-admin-i18n-skip="">{detailEntry.source}</span>
            </span>
          ) : undefined
        }
        footer={
          detailEntry ? (
            <div className="flex items-center justify-end gap-2">
              <Button
                type="button"
                variant="secondary"
                className={cn(
                  copiedLog &&
                    "border-kumo-success/40 bg-kumo-success-tint text-kumo-success hover:bg-kumo-success-tint hover:text-kumo-success",
                )}
                icon={
                  <MorphIcon
                    className="size-4"
                    activeKey={copiedLog ? "copied" : "copy"}
                    items={[
                      { key: "copy", icon: <CopyIcon className="size-4" aria-hidden="true" /> },
                      {
                        key: "copied",
                        icon: <CheckIcon weight="bold" className="size-4 text-kumo-success" aria-hidden="true" />,
                      },
                    ]}
                  />
                }
                onClick={() => {
                  const text = `${formatLogTimestamp(detailEntry)} [${detailEntry.level.toUpperCase()}] ${detailEntry.source}: ${detailEntry.message}`;
                  void copyTextToClipboard(text)
                    .then(() => {
                      setCopiedLog(true);
                      if (copiedLogTimerRef.current !== null) {
                        window.clearTimeout(copiedLogTimerRef.current);
                      }
                      copiedLogTimerRef.current = window.setTimeout(() => {
                        setCopiedLog(false);
                        copiedLogTimerRef.current = null;
                      }, 1500);
                      toast.success("日志已复制");
                    })
                    .catch(() => toast.error("复制失败，请手动选择后复制"));
                }}
              >
                {copiedLog ? "已复制" : "复制日志"}
              </Button>
              <Button
                type="button"
                variant="secondary"
                className="min-w-[84px] justify-center"
                onClick={() => setDetailEntry(null)}
              >
                关闭
              </Button>
            </div>
          ) : null
        }
      >
        {detailEntry ? (
          <section>
            <h3 className="text-sm font-medium text-kumo-default">完整消息</h3>
            <LayerCard className="p-3.5">
              <p
                className="data-text select-text break-words whitespace-pre-wrap text-sm leading-relaxed text-kumo-default"
                data-admin-i18n-skip=""
              >
                {detailEntry.message}
              </p>
            </LayerCard>
          </section>
        ) : null}
      </AdminDrawer>
    </div>
  );
}
