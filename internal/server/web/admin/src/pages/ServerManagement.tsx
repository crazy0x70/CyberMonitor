import { useEffect, useMemo, useRef, useState } from "react";
import {
  Badge,
  Banner,
  Button,
  Checkbox,
  Dialog,
  DropdownMenu,
  Input,
  InputGroup,
  Label,
  Select,
  Switch,
  Tabs,
} from "@cloudflare/kumo";
import {
  ArrowsClockwiseIcon,
  CaretRightIcon,
  CaretUpDownIcon,
  CheckIcon,
  CopyIcon,
  InfoIcon,
  MagnifyingGlassIcon,
  PlusIcon,
  RocketLaunchIcon,
  TerminalWindowIcon,
  TrashIcon,
  TreeStructureIcon,
  WarningIcon,
  WindowsLogoIcon,
  XIcon,
} from "@phosphor-icons/react";
import { AdminPageHeader } from "@/components/admin-page-header";
import { AdminPanel } from "@/components/admin-panel";
import {
  AdminDataTable,
  type AdminDataTableColumn,
  adminStatusBadgeClass,
} from "@/components/admin-data-table";
import { AdminDrawer } from "@/components/admin-drawer";
import { AdminEmptyState } from "@/components/admin-empty-state";
import { AdminInlineCopyText } from "@/components/admin-inline-copy";
import { AdminKVField } from "@/components/admin-kv-field";
import { AdminMeter } from "@/components/admin-meter";
import { AdminMetricStrip } from "@/components/admin-metric-strip";
import { AlertRuleDrawer } from "@/components/alert-rule-drawer";
import { MorphIcon } from "@/components/morph-icon";
import {
  AdminGroupedCard,
  adminGroupedCardRowClass,
} from "@/components/admin-section-panel";
import { useAsyncAction, useDirtyNotification } from "@/lib/admin-hooks";
import { toast } from "@/lib/kumo-toast";
import { cn } from "@/lib/utils";
import type {
  AgentUpdateInfo,
  AlertRule,
  NodeDeleteResponse,
  NodeProfilePayload,
  NodeView,
  SettingsUpdate,
  SettingsView,
  TestCatalogItem,
  TestSelection,
} from "@/lib/admin-types";
import {
  DEFAULT_TCP_INTERVAL,
  MAX_TCP_INTERVAL,
  copyTextToClipboard,
  flattenGroupTree,
  formatBinaryBytes,
  formatNodeRenewal,
  formatVersionLabel,
  getErrorMessage,
  normalizeSelectionValues,
  parseDateTimeLocalValue,
  type AdminPage,
  resolveNodeSelectionValues,
  resolveNodeIdentitySummary,
  parseSelectionValue,
  resolveNodeId,
  resolveNodeName,
  toDateTimeLocalValue,
  upsertSelectionValue,
  compareNodeDisplayName,
} from "@/lib/admin-format";
import {
  type AgentInstallMirror,
  buildAgentInstallCommand,
  buildAgentWindowsInstallCommand,
  isLoopbackAgentHost,
} from "@/lib/agent-install";
import {
  adminCodeBlockPanelClass,
  adminDrawerSectionTitleClass,
  adminHelpTextClass,
  adminPageShellClass,
} from "@/lib/admin-ui";
import {
  DEFAULT_ALERT_RULE_RATIO,
  OFFLINE_ALERT_RULE_ID,
  buildRulePayload,
  copyRuleDraft,
  generateRuleID,
  makeRuleDraft,
  ruleConditionText,
  type AlertRuleDraft,
} from "@/lib/alert-rules";
import { AdminApiError, fetchSettings } from "@/lib/admin-api";

const maxTestsPerNode = 128;

// 与 Dashboard 同型：分页 + 分区跳转，页面内部只用到别名 Page。
type Page = AdminPage;

const REGION_ALIASES: Record<string, string> = {
  新加坡: "SG", 日本: "JP", 香港: "HK", 中国香港: "HK", 台湾: "TW",
  中国台湾: "TW", 美国: "US", 英国: "UK", 加拿大: "CA", 德国: "DE",
  法国: "FR", 荷兰: "NL", 中国: "CN", 中国大陆: "CN", 韩国: "KR",
  澳门: "MO", 澳大利亚: "AU", 俄罗斯: "RU",
  singapore: "SG", japan: "JP", "hong kong": "HK", hongkong: "HK",
  taiwan: "TW", "united states": "US", usa: "US", "united kingdom": "UK",
  uk: "UK", canada: "CA", germany: "DE", france: "FR", netherlands: "NL",
  china: "CN", korea: "KR", macau: "MO", macao: "MO", australia: "AU",
  russia: "RU",
};

function normalizeRegionInput(value: string): string {
  const key = value.trim().toLowerCase();
  if (!key) return "";
  const mapped = REGION_ALIASES[key];
  if (mapped) return mapped;
  const upper = key.toUpperCase();
  return /^[A-Z]{2}$/.test(upper) ? upper : "";
}

const agentInstallLinuxId = "server-management-agent-install-linux";

const agentInstallWindowsId = "server-management-agent-install-windows";

const agentInstallTargetId = "server-management-agent-install-target";

const NEW_NODE_INSTALL_VALUE = "__new__/auto";

function resolveNodeInstallPlatform(osLabel?: string): "unix" | "windows" | null {
  const normalized = String(osLabel || "").trim().toLowerCase();
  if (!normalized) {
    return null;
  }
  return normalized.includes("windows") ? "windows" : "unix";
}

type RenewPlan = "none" | "month" | "quarter" | "half" | "year";

type DiskCheckIntervalOption = "86400" | "604800" | "2592000";

const DISK_CHECK_INTERVAL_LABELS: Record<DiskCheckIntervalOption, string> = {
  "86400": "1 天",
  "604800": "1 周",
  "2592000": "1 个月",
};

function normalizeDiskCheckIntervalInput(sec?: number): DiskCheckIntervalOption {
  if (sec === 86400) {
    return "86400";
  }
  if (sec === 2592000) {
    return "2592000";
  }
  return "604800";
}

// A-01 步骤 3：「续费周期」下拉的中文标签（与 RenewPlan 一一对应，不增删选项）。
const RENEW_PLAN_LABELS: Record<RenewPlan, string> = {
  none: "不续费",
  month: "每月",
  quarter: "每季",
  half: "每半年",
  year: "每年",
};

type SelectionDraft = Record<string, string>;
type GroupCatalogItem = {
  group: string;
  tags: string[];
};

type SelectedGroupState = {
  count: number;
  items: Array<{
    value: string;
    label: string;
    level: string;
  }>;
  label: string;
  stats: Map<
    string,
    {
      groupSelected: boolean;
      selectedTags: Set<string>;
    }
  >;
};

type NodeListEntry = {
  node: NodeView;
  nodeGroups: string[];
  nodeId: string;
  nodeName: string;
  statusRank: number;
  searchText: string;
};

type FormState = {
  alias: string;
  region: string;
  virtualization: string;
  diskType: string;
  diskCheckIntervalSec: DiskCheckIntervalOption;
  netSpeedMbps: string;
  alertEnabled: boolean;
  visibleInCR: boolean;
  visibleInAll: boolean;
  expireAt: string;
  renewPlan: RenewPlan;
  groups: string[];
  testSelections: SelectionDraft;
  // A-02 流量配额：配额为数值文本 + 单位（TB / GB / MB，D-06 十进制，空 = 不限量）；
  // 计算方式与重置日为 Select 字符串。
  trafficLimitValue: string;
  trafficLimitUnit: TrafficLimitUnit;
  trafficLimitType: "sum" | "max" | "up" | "down";
  trafficResetDay: string;
};

type TestDraftEntry = {
  item: TestCatalogItem;
  itemId: string;
  active: boolean;
  isTCP: boolean;
  intervalValue: string;
  defaultIntervalSec: number;
};

type TestDraftState = {
  items: TestDraftEntry[];
  summary: {
    selected: number;
    tcpCustom: number;
  };
};

export interface ServerManagementProps {
  settings: SettingsView | null;
  nodes: NodeView[];
  loading?: boolean;
  onDirtyChange?: (dirty: boolean) => void;
  // 「接入配置」提示里的跳转入口（与 Dashboard 同型，分页 + 分区）。
  onNavigate: (page: Page, section?: string | null) => void;
  onCheckAgentUpdate: (nodeID: string) => Promise<AgentUpdateInfo>;
  onRefresh: () => Promise<void>;
  onSaveNode: (nodeID: string, payload: NodeProfilePayload) => Promise<void>;
  onDeleteNode: (nodeID: string) => Promise<NodeDeleteResponse>;
  onTriggerAgentUpdate: (nodeID: string) => Promise<{ status: string; target_version?: string }>;
  // F4：节点抽屉「为此节点新增规则」的保存通道（App 的 updateSettings），
  // 走统一通道保存 alert_rules 并同步刷新 App 内 settings 状态。
  onSaveSettings?: (payload: SettingsUpdate) => Promise<SettingsView>;
}


function planToSeconds(plan: RenewPlan) {
  switch (plan) {
    case "month":
      return 30 * 86400;
    case "quarter":
      return 90 * 86400;
    case "half":
      return 180 * 86400;
    case "year":
      return 365 * 86400;
    default:
      return 0;
  }
}

function resolveRenewPlan(autoRenew?: boolean, renewIntervalSec?: number): RenewPlan {
  if (!autoRenew || !renewIntervalSec) {
    return "none";
  }
  const targets = [
    { key: "month" as const, seconds: 30 * 86400 },
    { key: "quarter" as const, seconds: 90 * 86400 },
    { key: "half" as const, seconds: 180 * 86400 },
    { key: "year" as const, seconds: 365 * 86400 },
  ];
  return targets.reduce(
    (best, current) =>
      Math.abs(renewIntervalSec - current.seconds) < Math.abs(renewIntervalSec - best.seconds)
        ? current
        : best,
    targets[0],
  ).key;
}

function defaultInterval(item?: TestCatalogItem) {
  const raw = Number(item?.interval_sec || 0);
  if (!Number.isFinite(raw) || raw <= 0) {
    // F2：ICMP 的 0 表示持续（跟随 agent tick），不回落到 TCP 的 5 秒。
    return isTCPTest(item) ? DEFAULT_TCP_INTERVAL : 0;
  }
  return Math.min(Math.trunc(raw), MAX_TCP_INTERVAL);
}

function isTCPTest(test?: Partial<TestCatalogItem>) {
  return String(test?.type || "icmp").trim().toLowerCase() === "tcp";
}

function hasTestSelection(testSelections: SelectionDraft, testID?: string) {
  return Boolean(testID && Object.prototype.hasOwnProperty.call(testSelections, testID));
}

function buildTestSelectionValue(item?: TestCatalogItem, intervalSec?: number) {
  // F2：icmp 与 tcp 同语义——selection > 目录条目间隔 > 类型回退（icmp 0 = 持续）。
  const rawInterval = Math.trunc(Number(intervalSec) || 0);
  return String(
    Number.isFinite(rawInterval) && rawInterval > 0
      ? Math.min(rawInterval, MAX_TCP_INTERVAL)
      : defaultInterval(item),
  );
}

function parseTestSelectionInterval(item: TestCatalogItem, rawValue: string) {
  const parsedInterval = Number.parseInt(rawValue, 10);
  return Number.isFinite(parsedInterval) && parsedInterval >= 0
    ? Math.min(parsedInterval, MAX_TCP_INTERVAL)
    : defaultInterval(item);
}

function buildTestDraftEntries(
  catalog: TestCatalogItem[],
  testSelections?: SelectionDraft,
): TestDraftEntry[] {
  const draft = testSelections || {};

  return catalog.map((item) => {
    const itemId = item.id || "";
    return {
      item,
      itemId,
      active: hasTestSelection(draft, itemId),
      isTCP: isTCPTest(item),
      intervalValue: itemId ? draft[itemId] || "" : "",
      defaultIntervalSec: defaultInterval(item),
    };
  });
}

function buildTestDraftState(
  catalog: TestCatalogItem[],
  testSelections?: SelectionDraft,
): TestDraftState {
  const items = buildTestDraftEntries(catalog, testSelections);
  let selected = 0;
  let tcpCustom = 0;

  items.forEach(({ active, isTCP, intervalValue, defaultIntervalSec }) => {
    if (active) {
      selected += 1;
      if (isTCP) {
        const currentValue = Number.parseInt(intervalValue, 10);
        if (Number.isFinite(currentValue) && currentValue !== defaultIntervalSec) {
          tcpCustom += 1;
        }
      }
    }
  });

  return {
    items,
    summary: {
      selected,
      tcpCustom,
    },
  };
}

function buildInitialSelections(node: NodeView, catalog: TestCatalogItem[]) {
  const selections: SelectionDraft = {};
  const meta = new Map<string, TestCatalogItem>();

  catalog.forEach((item) => {
    if (item.id) {
      meta.set(item.id, item);
    }
  });

  if (Array.isArray(node.test_selections) && node.test_selections.length > 0) {
    node.test_selections.forEach((selection) => {
      if (!selection?.test_id) {
        return;
      }
      const matched = meta.get(selection.test_id);
      selections[selection.test_id] = buildTestSelectionValue(matched, selection.interval_sec);
    });
    return selections;
  }

  return selections;
}

function buildFormState(node: NodeView, catalog: TestCatalogItem[]): FormState {
  const resetDay = Number(node.traffic_reset_day || 0);
  return {
    alias: node.alias || node.stats.node_alias || "",
    region: node.region || "",
    visibleInCR: node.hidden_from_cr !== true,
    visibleInAll: node.hidden_from_all !== true,
    virtualization: node.virtualization || "",
    diskType: node.disk_type || "",
    diskCheckIntervalSec: normalizeDiskCheckIntervalInput(node.disk_check_interval_sec),
    netSpeedMbps: node.net_speed_mbps ? String(node.net_speed_mbps) : "",
    alertEnabled: node.alert_enabled !== false,
    expireAt: toDateTimeLocalValue(node.expire_at),
    renewPlan: resolveRenewPlan(node.auto_renew, node.renew_interval_sec),
    groups: resolveNodeSelectionValues(node),
    testSelections: buildInitialSelections(node, catalog),
    trafficLimitValue: trafficBytesToUnitInput(Number(node.traffic_limit_bytes || 0)).value,
    trafficLimitUnit: trafficBytesToUnitInput(Number(node.traffic_limit_bytes || 0)).unit,
    trafficLimitType: normalizeTrafficLimitTypeInput(node.traffic_limit_type),
    trafficResetDay: resetDay >= 1 && resetDay <= 31 ? String(resetDay) : "1",
  };
}

function formDraftSignature(form: FormState) {
  return JSON.stringify({
    alias: form.alias,
    alertEnabled: form.alertEnabled,
    visibleInCR: form.visibleInCR,
    visibleInAll: form.visibleInAll,
    virtualization: form.virtualization,
    diskType: form.diskType,
    diskCheckIntervalSec: form.diskCheckIntervalSec,
    expireAt: form.expireAt,
    groups: normalizeSelectionValues(form.groups),
    netSpeedMbps: form.netSpeedMbps,
    region: form.region,
    renewPlan: form.renewPlan,
    trafficLimitValue: form.trafficLimitValue,
    trafficLimitUnit: form.trafficLimitUnit,
    trafficLimitType: form.trafficLimitType,
    trafficResetDay: form.trafficResetDay,
    testSelections: Object.entries(form.testSelections)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, value]) => [key, value]),
  });
}

function formSourceSignature(form: FormState, catalogSignature: string, alertRulesSignature: string) {
  return JSON.stringify({
    draft: formDraftSignature(form),
    testCatalog: catalogSignature,
    alertRules: alertRulesSignature,
  });
}

function buildPayload(
  form: FormState,
  catalog: TestCatalogItem[],
  catalogLoaded: boolean,
): NodeProfilePayload {
  const expireAt = parseDateTimeLocalValue(form.expireAt);
  if (form.expireAt && !expireAt) {
    throw new Error("到期时间格式无效，请重新选择");
  }

  const autoRenew = expireAt > 0 && form.renewPlan !== "none";
  const renewIntervalSec = autoRenew ? planToSeconds(form.renewPlan) : 0;
  const normalizedSpeed = Number.parseInt(form.netSpeedMbps, 10);

  const region = normalizeRegionInput(form.region);
  if (form.region.trim() && !region) {
    throw new Error("地区代码无效：请输入两位字母代码（如 SG / JP / HK）。");
  }

  // A-02 流量配额：数值 × 单位（D-06 十进制倍率）→ 字节（空 = 0 即不限量；
  // 非法输入直接报错，不做静默回退；最多两位小数）。
  const trafficLimitInput = form.trafficLimitValue.trim();
  let trafficLimitBytes = 0;
  if (trafficLimitInput) {
    const dotIndex = trafficLimitInput.indexOf(".");
    if (dotIndex >= 0 && trafficLimitInput.length - dotIndex - 1 > 2) {
      throw new Error("配额需为大于或等于 0 的数字，最多两位小数。");
    }
    const trafficLimit = Number(trafficLimitInput);
    if (!Number.isFinite(trafficLimit) || trafficLimit < 0 || !hasAtMostTwoDecimals(trafficLimit)) {
      throw new Error("配额需为大于或等于 0 的数字，最多两位小数。");
    }
    trafficLimitBytes = Math.round(trafficLimit * TRAFFIC_UNIT_BYTES[form.trafficLimitUnit]);
  }
  const trafficResetDay = Number.parseInt(form.trafficResetDay, 10);

  const payload: NodeProfilePayload = {
    alias: form.alias.trim(),
    alert_enabled: form.alertEnabled,
    hide_from_cr: !form.visibleInCR,
    hide_from_all: !form.visibleInAll,
    auto_renew: autoRenew,
    virtualization: form.virtualization.trim(),
    disk_type: form.diskType.trim(),
    disk_check_interval_sec: Number(form.diskCheckIntervalSec),
    groups: normalizeSelectionValues(form.groups),
    net_speed_mbps:
      Number.isFinite(normalizedSpeed) && normalizedSpeed >= 0 ? normalizedSpeed : 0,
    region,
    traffic_limit_bytes: trafficLimitBytes,
    traffic_limit_type: form.trafficLimitType,
    traffic_reset_day: trafficResetDay >= 1 && trafficResetDay <= 31 ? trafficResetDay : 1,
  };

  // 探测项目录未加载（settings 请求失败）时不得下发 test_selections：
  // 省略该键表示服务端保持节点已下发的探测项不变，避免静默清空。
  // 目录已加载时，即使 selections 为空也必须下发 [] 以清空
  // （运维主动取消勾选全部探测项属合法路径）。
  if (catalogLoaded) {
    const selections: TestSelection[] = buildTestDraftEntries(catalog, form.testSelections)
      .filter((entry) => entry.active && entry.itemId)
      .map(({ item, itemId, intervalValue }) => ({
        test_id: itemId,
        interval_sec: parseTestSelectionInterval(item, intervalValue),
      }));
    payload.test_selections = selections;
  }

  payload.expire_at = expireAt;
  if (renewIntervalSec > 0) {
    payload.renew_interval_sec = renewIntervalSec;
  }

  return payload;
}

// A-09 第 5 条：状态徽标统一规格（高 20px、--r-full、前置 6px 圆点、无边框），
// 在线 ok / 离线 danger。
function renderStatusBadge(status: string) {
  if (status === "online") {
    return <span className={adminStatusBadgeClass("ok")}>在线</span>;
  }
  return <span className={adminStatusBadgeClass("danger")}>离线</span>;
}

function resolveAgentUpdateStateMeta(state?: string): {
  label: string;
  tone: "ok" | "warn" | "danger";
  active: boolean;
} | null {
  switch (String(state || "").trim().toLowerCase()) {
    case "pending":
      return { label: "等待更新", tone: "warn", active: true };
    case "updating":
      return { label: "更新中", tone: "warn", active: true };
    case "restarting":
      return { label: "重启中", tone: "warn", active: true };
    case "succeeded":
      return { label: "已更新", tone: "ok", active: false };
    case "failed":
      return { label: "更新失败", tone: "danger", active: true };
    default:
      return null;
  }
}

const nodeTableColumns: ReadonlyArray<AdminDataTableColumn<NodeListEntry>> = [
  {
    key: "name",
    label: "名称",
    align: "left",
    render: (entry) => (
      <span className="flex min-w-0 items-center gap-2">
        <span
          className="min-w-0 truncate text-sm font-medium text-kumo-default"
          title={entry.nodeName}
          data-admin-i18n-skip=""
        >
          {entry.nodeName}
        </span>
        {renderStatusBadge(entry.node.status)}
        {entry.node.alert_enabled === false ? (
          <span className={adminStatusBadgeClass("warn")}>告警已关闭</span>
        ) : null}
      </span>
    ),
  },
  {
    key: "ipv4",
    label: "IPv4",
    width: "160px",
    mono: true,
    render: (entry) => {
      const value = String(entry.node.stats.public_ipv4 || "").trim();
      return value ? (
        <span className="data-text block truncate text-sm" title={value}>{value}</span>
      ) : (
        <span className="text-sm text-kumo-subtle">--</span>
      );
    },
  },
  {
    key: "ipv6",
    label: "IPv6",
    width: "240px",
    mono: true,
    render: (entry) => {
      const value = String(entry.node.stats.public_ipv6 || "").trim();
      return value ? (
        <span className="data-text block truncate text-sm" title={value}>{value}</span>
      ) : (
        <span className="text-sm text-kumo-subtle">--</span>
      );
    },
  },
  {
    key: "agent",
    label: "Agent",
    width: "148px",
    mono: true,
    render: (entry) => {
      const updateMeta = resolveAgentUpdateStateMeta(entry.node.agent_update_state);
      return (
        <span className="inline-flex items-center gap-1.5">
          <span>{formatVersionLabel(entry.node.stats.agent_version)}</span>
          {updateMeta?.active ? (
            <span
              className={adminStatusBadgeClass(updateMeta.tone)}
              title={entry.node.agent_update_message?.trim() || undefined}
            >
              {updateMeta.label}
            </span>
          ) : null}
        </span>
      );
    },
  },
  {
    key: "renew",
    label: "续期",
    width: "180px",
    render: (entry) => <span className="tabular-nums">{formatNodeRenewal(entry.node)}</span>,
  },
];

function escapeSelectorValue(value: string) {
  if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
    return CSS.escape(value);
  }
  return value.replace(/"/g, '\\"');
}

// 批量 Agent 更新的原因分组摘要：按台数降序排列，最多列 3 类，其余合并成
// 「等 N 类原因」，避免 51 台节点一次性铺满一整段提示。
const maxUpdateReasonGroups = 3;

function formatUpdateReasonSummary(counts: Map<string, number>): string {
  const groups = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  if (groups.length === 0) {
    return "";
  }
  const parts = groups
    .slice(0, maxUpdateReasonGroups)
    .map(([reason, count]) => `${reason} ${count} 台`);
  if (groups.length > maxUpdateReasonGroups) {
    parts.push(`等 ${groups.length - maxUpdateReasonGroups} 类原因`);
  }
  return parts.join("；");
}

function buildGroupCatalog(
  tree: SettingsView["group_tree"] | undefined,
  nodeListEntries: NodeListEntry[],
): GroupCatalogItem[] {
  const values = new Map<string, Set<string>>();

  flattenGroupTree(tree || []).forEach((item) => {
    const group = String(item.group || "").trim();
    if (!group) {
      return;
    }
    if (!values.has(group)) {
      values.set(group, new Set());
    }
    item.tags.forEach((tag) => {
      const normalized = String(tag || "").trim();
      if (normalized) {
        values.get(group)?.add(normalized);
      }
    });
  });

  nodeListEntries.forEach((entry) => {
    entry.nodeGroups.forEach((value) => {
      const parsed = parseSelectionValue(value);
      const group = String(parsed.group || "").trim();
      const tag = String(parsed.tag || "").trim();
      if (!group) {
        return;
      }
      if (!values.has(group)) {
        values.set(group, new Set());
      }
      if (tag) {
        values.get(group)?.add(tag);
      }
    });
  });

  return Array.from(values.entries())
    .map(([group, tags]) => ({
      group,
      tags: Array.from(tags).sort((a, b) => a.localeCompare(b, "zh-CN")),
    }))
    .sort((a, b) => a.group.localeCompare(b.group, "zh-CN"));
}

function buildSelectedGroupState(values: string[] | undefined): SelectedGroupState {
  const items: SelectedGroupState["items"] = [];
  const stats = new Map<
    string,
    {
      groupSelected: boolean;
      selectedTags: Set<string>;
    }
  >();
  normalizeSelectionValues(values || []).forEach((normalized) => {
    const parsed = parseSelectionValue(normalized);
    const group = String(parsed.group || "").trim();
    const tag = String(parsed.tag || "").trim();
    if (!group) {
      return;
    }

    items.push({
      value: normalized,
      label: tag ? `${group} / ${tag}` : group,
      level: tag ? "标签" : "分组",
    });

    const current = stats.get(group) || {
      groupSelected: false,
      selectedTags: new Set<string>(),
    };
    if (tag) {
      current.selectedTags.add(tag);
    } else {
      current.groupSelected = true;
    }
    stats.set(group, current);
  });

  let label = "请选择分组与标签";
  if (items.length === 1) {
    label = items[0].label;
  } else if (items.length > 1) {
    label = `${items[0].label} 等 ${items.length} 项`;
  }

  return {
    count: items.length,
    items,
    label,
    stats,
  };
}

// A-02 流量配额单位（D-06 十进制：1 TB = 1000 GB = 1,000,000 MB）。
const TRAFFIC_UNITS = ["TB", "GB", "MB"] as const;
type TrafficLimitUnit = (typeof TRAFFIC_UNITS)[number];
const TRAFFIC_UNIT_BYTES: Record<TrafficLimitUnit, number> = {
  TB: 10 ** 12,
  GB: 10 ** 9,
  MB: 10 ** 6,
};

// 计算方式下拉的中文标签（A-02）。
const TRAFFIC_LIMIT_TYPE_LABELS: Record<"sum" | "max" | "up" | "down", string> = {
  sum: "上下行合计",
  max: "取较大值",
  up: "仅上行",
  down: "仅下行",
};

// 值 ≤ 2 位小数即可精确表示（浮点容差内）。
function hasAtMostTwoDecimals(value: number): boolean {
  return Math.abs(Math.round(value * 100) - value * 100) < 1e-6;
}

// 字节 → 输入框（数值 + 单位）：从 TB → GB → MB 依次尝试，取第一个使
// 「数值 ≥ 1 且最多 2 位小数即可精确表示」的单位；都不满足时用 MB 保留 2 位
// 小数；未设置（0）时默认单位 GB。
function trafficBytesToUnitInput(bytes: number): { value: string; unit: TrafficLimitUnit } {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return { value: "", unit: "GB" };
  }
  for (const unit of TRAFFIC_UNITS) {
    const scaled = bytes / TRAFFIC_UNIT_BYTES[unit];
    if (scaled >= 1 && hasAtMostTwoDecimals(scaled)) {
      return { value: String(Number(scaled.toFixed(2))), unit };
    }
  }
  return { value: (bytes / TRAFFIC_UNIT_BYTES.MB).toFixed(2), unit: "MB" };
}

// =====================================================================
// F4 节点抽屉个性化：适用告警规则列表、单节点规则抽屉（Scope 预设当前节点）
// 与流量配额。A-01 步骤 1 起规则元数据 / 校验 / 抽屉已抽到 lib/alert-rules.ts
// 与 components/alert-rule-drawer.tsx（两页共用），此处仅保留节点侧的
// 范围匹配与流量配额换算。
// =====================================================================

// 「仅此节点」判定：include 且 nodes 恰好为 [本节点] 且无分组。
function isNodeOnlyRule(rule: AlertRuleDraft, nodeID: string): boolean {
  return (
    rule.scopeMode === "include" &&
    rule.scopeNodes.length === 1 &&
    rule.scopeNodes[0] === nodeID &&
    rule.scopeGroups.length === 0
  );
}

// A-01 步骤 3（D-08）：两条规则载荷除 scope.exclude 外是否相同（用于保存合并时
// 「仅改 exclude 只替换该规则的 scope.exclude」，保留别处对其他字段的最新修改）。
function rulePayloadSameExceptExclude(a: AlertRule, b: AlertRule): boolean {
  return (
    (a.id || "") === (b.id || "") &&
    (a.name || "") === (b.name || "") &&
    (a.enabled !== false) === (b.enabled !== false) &&
    (a.metric || "") === (b.metric || "") &&
    (a.op || "gt") === (b.op || "gt") &&
    Number(a.threshold || 0) === Number(b.threshold || 0) &&
    Number(a.duration_sec || 0) === Number(b.duration_sec || 0) &&
    JSON.stringify(a.channel_ids || []) === JSON.stringify(b.channel_ids || []) &&
    (a.notify_recover !== false) === (b.notify_recover !== false) &&
    (a.repeat || "once") === (b.repeat || "once") &&
    (a.probe_name || "") === (b.probe_name || "") &&
    JSON.stringify(a.lead_days || []) === JSON.stringify(b.lead_days || []) &&
    (a.scope?.mode || "") === (b.scope?.mode || "") &&
    JSON.stringify(a.scope?.nodes || []) === JSON.stringify(b.scope?.nodes || []) &&
    JSON.stringify(a.scope?.groups || []) === JSON.stringify(b.scope?.groups || [])
  );
}

// A-01 步骤 3（D-08）：把节点抽屉的规则草稿差异按规则 ID 应用到最新 alert_rules：
// 新增追加到末尾；删除按 ID 移除；修改按 ID 整条替换（仅改 exclude 时只替换该规则
// 的 scope.exclude）。latest 中已不存在的被修改规则跳过并返回其名称供 toast 提示。
function mergeNodeRuleDrafts(
  baseline: AlertRule[],
  current: AlertRuleDraft[],
  latest: AlertRule[],
): { rules: AlertRule[]; modifiedButMissing: string[] } {
  const baselineById = new Map(
    baseline.map((rule) => [rule.id || "", buildRulePayload(makeRuleDraft(rule))]),
  );
  const currentPayloads = current.map(buildRulePayload);
  const currentById = new Map(currentPayloads.map((rule) => [rule.id || "", rule]));
  const displayName = (rule: AlertRule) =>
    rule.name?.trim() || (rule.metric === OFFLINE_ALERT_RULE_ID ? "节点离线" : rule.id || "");

  const rules: AlertRule[] = [];
  const modifiedButMissing: string[] = [];
  for (const rule of latest) {
    const id = rule.id || "";
    const draft = currentById.get(id);
    if (!draft) {
      // 草稿中不存在：基线里有 = 本抽屉删除；基线里没有 = 与草稿无关的新规则。
      if (!baselineById.has(id)) {
        rules.push(rule);
      }
      continue;
    }
    const baselineRule = baselineById.get(id);
    const changed = !baselineRule || JSON.stringify(baselineRule) !== JSON.stringify(draft);
    if (!changed) {
      rules.push(rule);
      continue;
    }
    if (
      (baselineRule && rulePayloadSameExceptExclude(baselineRule, draft)) ||
      rulePayloadSameExceptExclude(rule, draft)
    ) {
      // 仅改 exclude：保留最新规则的其他字段，只替换 scope.exclude。
      rules.push({
        ...rule,
        scope: { ...rule.scope, exclude: [...(draft.scope?.exclude || [])] },
      });
      continue;
    }
    rules.push(draft);
  }
  // 新增：基线中无、草稿中有。latest 中已存在同 ID（别处已建）时不重复追加。
  for (const draft of currentPayloads) {
    const id = draft.id || "";
    if (baselineById.has(id)) {
      const baselineRule = baselineById.get(id)!;
      const changed = JSON.stringify(baselineRule) !== JSON.stringify(draft);
      if (changed && !latest.some((rule) => rule.id === id)) {
        modifiedButMissing.push(displayName(draft));
      }
      continue;
    }
    if (!latest.some((rule) => rule.id === id)) {
      rules.push(draft);
    }
  }
  return { rules, modifiedButMissing };
}

// 字节 → 十进制可读文本（与流量配额 1000 进制一致，B→EB，含四舍五入进位）。
function formatDecimalBytes(bytes: number | null | undefined): string {
  const units = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
  let value = Number(bytes || 0);
  if (!Number.isFinite(value) || value < 0) {
    value = 0;
  }
  let index = 0;
  while (value >= 1000 && index < units.length - 1) {
    value /= 1000;
    index += 1;
  }
  let decimals = value >= 100 ? 0 : 1;
  if (Number(value.toFixed(decimals)) >= 1000 && index < units.length - 1) {
    value /= 1000;
    index += 1;
    decimals = value >= 100 ? 0 : 1;
  }
  return `${value.toFixed(decimals)} ${units[index]}`;
}

function formatLastSeenRelative(timestamp?: number): { label: string; full: string } {
  if (!timestamp || !Number.isFinite(timestamp) || timestamp <= 0) {
    return { label: "--", full: "" };
  }
  const date = new Date(timestamp * 1000);
  const full = Number.isNaN(date.getTime())
    ? ""
    : date.toLocaleString("zh-CN", { hour12: false });
  const diffSec = Math.max(0, Math.floor(Date.now() / 1000 - timestamp));
  if (diffSec < 10) {
    return { label: "刚刚", full };
  }
  if (diffSec < 60) {
    return { label: `${diffSec} 秒前`, full };
  }
  if (diffSec < 3600) {
    return { label: `${Math.floor(diffSec / 60)} 分钟前`, full };
  }
  if (diffSec < 86400) {
    return { label: `${Math.floor(diffSec / 3600)} 小时前`, full };
  }
  return { label: `${Math.floor(diffSec / 86400)} 天前`, full };
}

type NodeStatusFilter = "all" | "online" | "offline" | "ungrouped";

// 计算方式输入归一：后端 normalizeTrafficLimitType 对未知值回落 sum。
function normalizeTrafficLimitTypeInput(raw: string | undefined): "sum" | "max" | "up" | "down" {
  return raw === "max" || raw === "up" || raw === "down" ? raw : "sum";
}

export default function ServerManagement({
  settings,
  nodes,
  loading = false,
  onDirtyChange,
  onCheckAgentUpdate,
  onNavigate,
  onRefresh,
  onSaveNode,
  onDeleteNode,
  onSaveSettings,
  onTriggerAgentUpdate,
}: ServerManagementProps) {
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<NodeStatusFilter>("all");
  const [editingNodeId, setEditingNodeId] = useState("");
  const [form, setForm] = useState<FormState | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [updateAllDialogOpen, setUpdateAllDialogOpen] = useState(false);
  const [updatingAllAgents, setUpdatingAllAgents] = useState(false);
  const [batchUpdateProgress, setBatchUpdateProgress] = useState<{ done: number; total: number } | null>(null);
  const [copiedCommand, setCopiedCommand] = useState(false);
  const [copiedDrawerCommand, setCopiedDrawerCommand] = useState<"unix" | "windows" | null>(null);
  const [refreshingAgentUpdate, setRefreshingAgentUpdate] = useState(false);
  const [agentUpdateInfo, setAgentUpdateInfo] = useState<AgentUpdateInfo | null>(null);
  const [updatingAgent, setUpdatingAgent] = useState(false);
  const [sourceConflict, setSourceConflict] = useState(false);
  const [installPlatform, setInstallPlatform] = useState<"unix" | "windows">("unix");
  const [installMirror, setInstallMirror] = useState<AgentInstallMirror>(() => {
    try {
      return window.localStorage.getItem("cm_agent_install_mirror") === "cnb" ? "cnb" : "github";
    } catch {
      return "github";
    }
  });
  const [reconnectNodeId, setReconnectNodeId] = useState("");
  // A-01 步骤 3（D-08）：节点抽屉的规则草稿（完整列表，AlertRuleDraft 形态）与
  // 打开抽屉时的基线（settings.alert_rules 的原始存储形态）。抽屉内的全部规则
  // 操作只改草稿，随「保存配置」一次提交；「取消」放弃。
  const [nodeRules, setNodeRules] = useState<AlertRuleDraft[] | null>(null);
  const [nodeRulesBaseline, setNodeRulesBaseline] = useState<AlertRule[] | null>(null);
  // 共享规则抽屉的当前编辑对象（新增时为预设草稿）。
  const [nodeRuleForm, setNodeRuleForm] = useState<AlertRuleDraft | null>(null);
  const [nodeRuleDrawerDirty, setNodeRuleDrawerDirty] = useState(false);
  const formInitializationKeyRef = useRef("");
  const formBaselineSignatureRef = useRef("");
  const formSourceSignatureRef = useRef("");
  const agentUpdateRequestSeqRef = useRef(0);
  const lastOpenedNodeCardRef = useRef("");
  const deletingNodeIdRef = useRef("");
  const restoreFocusTimerRef = useRef<number | null>(null);
  const copyFeedbackTimerRef = useRef<number | null>(null);
  const drawerCopyFeedbackTimerRef = useRef<number | null>(null);
  const drawerCopySessionRef = useRef(0);
  const nodeDrawerBodyRef = useRef<HTMLDivElement>(null);
  const nodeRuleDrawerReturnRef = useRef<{ scrollTop: number; trigger: HTMLElement | null }>({
    scrollTop: 0,
    trigger: null,
  });
  const addNodeRuleButtonRef = useRef<HTMLButtonElement | null>(null);
  const runAction = useAsyncAction();

  const testCatalog = settings?.test_catalog || [];
  // 区分「catalog 未知」（settings 尚未/未能加载）与「catalog 确实为空」
  // （运维真的没配探测项）。只有前者才禁止下发 test_selections。
  const catalogLoaded = settings !== null;
  const testCatalogSignature = useMemo(
    () =>
      JSON.stringify(
        testCatalog.map((item) => [
          item.id || "",
          item.type || "",
          item.host || "",
          Number(item.port || 0),
          Number(item.interval_sec || 0),
        ]),
      ),
    [testCatalog],
  );
  const { metrics, nodeListEntries, nodeLookup } = useMemo(() => {
    const entries: NodeListEntry[] = [];
    const lookup = new Map<string, NodeView>();
    let online = 0;
    let ungrouped = 0;

    nodes.forEach((node) => {
      if (node.status === "online") {
        online += 1;
      }

      const nodeId = resolveNodeId(node);
      const nodeName = resolveNodeName(node);
      const nodeGroups = resolveNodeSelectionValues(node);
      if (nodeGroups.length === 0) {
        ungrouped += 1;
      }
      entries.push({
        node,
        nodeGroups,
        nodeId,
        nodeName,
        statusRank: node.status === "online" ? 0 : 1,
        searchText: [
          nodeName,
          nodeId,
          node.stats.hostname,
          node.region,
          node.stats.public_ipv4,
          node.stats.public_ipv6,
          node.stats.os,
          node.virtualization || node.stats.virtualization,
          node.disk_type || node.stats.disk_type,
          ...(node.stats.gpu || []).map((item) => item.name),
          ...(node.stats.disk_details || []).flatMap((item) => [item.model, item.name]),
          ...nodeGroups,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase(),
      });
      lookup.set(nodeId, node);
    });

    return {
      metrics: {
        total: nodes.length,
        online,
        offline: nodes.length - online,
        ungrouped,
      },
      nodeListEntries: entries,
      nodeLookup: lookup,
    };
  }, [nodes]);

  const groupCatalog = useMemo(
    () => buildGroupCatalog(settings?.group_tree, nodeListEntries),
    [nodeListEntries, settings?.group_tree],
  );

  // 「全部更新」的可下发目标与不可下发原因（用户第 24 轮）：可下发 = 非等待
  // 注册、有 node id、服务端判定 agent_update_supported。离线节点不在这里剔除：
  // 服务端单节点更新接口（handleAdminPostAgentUpdate）只按远程更新能力把关，
  // 指令入队后等 Agent 重连拉配置时再执行，因此离线但能力齐备的节点仍算可下发。
  const agentUpdateDispatch = useMemo(() => {
    const targets: NodeView[] = [];
    const blockedReasons = new Map<string, number>();
    nodes.forEach((node) => {
      if (
        node.status !== "waiting_registration" &&
        resolveNodeId(node) &&
        node.agent_update_supported
      ) {
        targets.push(node);
        return;
      }
      const reason = node.agent_update_message?.trim() || "不支持远程更新";
      blockedReasons.set(reason, (blockedReasons.get(reason) || 0) + 1);
    });
    return {
      targets,
      blockedCount: nodes.length - targets.length,
      blockedSummary: formatUpdateReasonSummary(blockedReasons),
    };
  }, [nodes]);

  const sortedNodeListEntries = useMemo(
    () =>
      [...nodeListEntries].sort((a, b) => {
        if (a.statusRank !== b.statusRank) {
          return a.statusRank - b.statusRank;
        }
        return compareNodeDisplayName(a.nodeName, b.nodeName);
      }),
    [nodeListEntries],
  );

  const reconnectNodeOptions = useMemo(
    () => [
      ...sortedNodeListEntries.filter((entry) => entry.nodeId && entry.node.status !== "online"),
      ...sortedNodeListEntries.filter((entry) => entry.nodeId && entry.node.status === "online"),
    ],
    [sortedNodeListEntries],
  );

  const reconnectNodeEntryMap = useMemo(
    () => new Map(reconnectNodeOptions.map((entry) => [entry.nodeId, entry])),
    [reconnectNodeOptions],
  );

  const toggleStatusFilter = (target: NodeStatusFilter) => {
    setStatusFilter((current) => (current === target && target !== "all" ? "all" : target));
  };

  const metricItems = [
    {
      label: "节点总数",
      value: metrics.total,
      tone: "neutral" as const,
      active: statusFilter === "all",
      onClick: () => setStatusFilter("all"),
    },
    {
      label: "在线节点",
      value: metrics.online,
      tone: "ok" as const,
      active: statusFilter === "online",
      onClick: () => toggleStatusFilter("online"),
    },
    {
      label: "离线节点",
      value: metrics.offline,
      tone: "danger" as const,
      active: statusFilter === "offline",
      onClick: () => toggleStatusFilter("offline"),
    },
    {
      label: "未分组节点",
      value: metrics.ungrouped,
      tone: "warn" as const,
      active: statusFilter === "ungrouped",
      onClick: () => toggleStatusFilter("ungrouped"),
    },
  ];

  const filteredNodes = useMemo(() => {
    const keyword = search.trim().toLowerCase();
    return sortedNodeListEntries.filter((entry) => {
      if (statusFilter === "online" && entry.node.status !== "online") {
        return false;
      }
      if (statusFilter === "offline" && entry.node.status === "online") {
        return false;
      }
      if (statusFilter === "ungrouped" && entry.nodeGroups.length > 0) {
        return false;
      }
      if (keyword && !entry.searchText.includes(keyword)) {
        return false;
      }
      return true;
    });
  }, [search, sortedNodeListEntries, statusFilter]);

  const hasActiveNodeFilter = statusFilter !== "all" || Boolean(search.trim());
  const clearNodeFilters = () => {
    setStatusFilter("all");
    setSearch("");
  };

  const configuredAgentEndpoint = settings?.agent_endpoint?.trim() || "";
  const agentEndpointSuggestion = settings?.agent_endpoint_suggestion?.trim() || "";
  // 推断值只用于生成安装命令，不写回设置。
  const agentEndpoint = configuredAgentEndpoint || agentEndpointSuggestion;
  const usingSuggestedEndpoint = !configuredAgentEndpoint && Boolean(agentEndpointSuggestion);
  const agentToken = settings?.agent_token?.trim() || "";
  const effectiveReconnectNodeId =
    reconnectNodeId && nodeLookup.has(reconnectNodeId) ? reconnectNodeId : "";
  const linuxInstallCommand = useMemo(
    () =>
      buildAgentInstallCommand(
        agentEndpoint,
        agentToken,
        effectiveReconnectNodeId,
        installMirror,
      ),
    [agentEndpoint, agentToken, effectiveReconnectNodeId, installMirror],
  );
  const windowsInstallCommand = useMemo(
    () =>
      buildAgentWindowsInstallCommand(
        agentEndpoint,
        agentToken,
        effectiveReconnectNodeId,
        installMirror,
      ),
    [agentEndpoint, agentToken, effectiveReconnectNodeId, installMirror],
  );
  const installReady = Boolean(linuxInstallCommand && windowsInstallCommand);
  const activeInstallCommand = installPlatform === "windows" ? windowsInstallCommand : linuxInstallCommand;

  useEffect(() => {
    if (reconnectNodeId && !nodeLookup.has(reconnectNodeId)) {
      setReconnectNodeId("");
    }
  }, [nodeLookup, reconnectNodeId]);

  const editingNode = useMemo(
    () => nodeLookup.get(editingNodeId) || null,
    [editingNodeId, nodeLookup],
  );
  const editingNodePresent = Boolean(editingNode);
  const editingNodeIdValue = editingNode ? resolveNodeId(editingNode).trim() : "";
  const currentFormSignature = form ? formDraftSignature(form) : "";
  // A-01 步骤 3（D-08）：规则草稿签名与基线（makeRuleDraft→buildRulePayload 往返形态，
  // 与保存载荷同源）比较，规则草稿有变化同样激活「保存配置」。
  const nodeRulesSignature = useMemo(
    () => (nodeRules ? JSON.stringify(nodeRules.map((draft) => JSON.stringify(buildRulePayload(draft)))) : ""),
    [nodeRules],
  );
  const nodeRulesBaselineSignature = useMemo(() => {
    return nodeRulesBaseline
      ? JSON.stringify(nodeRulesBaseline.map((rule) => JSON.stringify(buildRulePayload(makeRuleDraft(rule)))))
      : "";
  }, [nodeRulesBaseline]);
  const nodeRulesDirty = Boolean(nodeRules && nodeRulesSignature !== nodeRulesBaselineSignature);
  const isEditingDraftDirty = Boolean(
    (form && formBaselineSignatureRef.current && currentFormSignature !== formBaselineSignatureRef.current) ||
      nodeRulesDirty,
  );
  const hasUnsavedEditorChanges = isEditingDraftDirty || Boolean(nodeRuleForm && nodeRuleDrawerDirty);
  const editorBusy = saving || deleting || refreshing || refreshingAgentUpdate || updatingAgent;
  const editorInputDisabled = editorBusy || sourceConflict;
  const quotaEmpty = !form?.trafficLimitValue.trim();

  useDirtyNotification(onDirtyChange, hasUnsavedEditorChanges);

  useEffect(
    () => () => {
      drawerCopySessionRef.current += 1;
      if (restoreFocusTimerRef.current !== null) {
        window.clearTimeout(restoreFocusTimerRef.current);
      }
      if (copyFeedbackTimerRef.current !== null) {
        window.clearTimeout(copyFeedbackTimerRef.current);
      }
      if (drawerCopyFeedbackTimerRef.current !== null) {
        window.clearTimeout(drawerCopyFeedbackTimerRef.current);
      }
    },
    [],
  );

  useEffect(() => {
    if (copyFeedbackTimerRef.current !== null) {
      window.clearTimeout(copyFeedbackTimerRef.current);
      copyFeedbackTimerRef.current = null;
    }
    setCopiedCommand(false);
  }, [effectiveReconnectNodeId, installMirror, installPlatform]);

  useEffect(() => {
    drawerCopySessionRef.current += 1;
    if (drawerCopyFeedbackTimerRef.current !== null) {
      window.clearTimeout(drawerCopyFeedbackTimerRef.current);
      drawerCopyFeedbackTimerRef.current = null;
    }
    setCopiedDrawerCommand(null);
  }, [editingNodeId, editingNodePresent]);

  useEffect(() => {
    if (!editingNode) {
      const removedExternally =
        Boolean(editingNodeId) && deletingNodeIdRef.current !== editingNodeId;
      if (editingNodeId) {
        setEditingNodeId("");
      }
      if (deletingNodeIdRef.current === editingNodeId) {
        deletingNodeIdRef.current = "";
      }
      setDeleteDialogOpen(false);
      agentUpdateRequestSeqRef.current += 1;
      setRefreshingAgentUpdate(false);
      setUpdatingAgent(false);
      setForm(null);
      setAgentUpdateInfo(null);
      setSourceConflict(false);
      setNodeRules(null);
      setNodeRuleForm(null);
      setNodeRuleDrawerDirty(false);
      setNodeRulesBaseline(null);
      formInitializationKeyRef.current = "";
      formBaselineSignatureRef.current = "";
      formSourceSignatureRef.current = "";
      if (removedExternally) {
        toast.warning("当前编辑的节点已被移除，编辑抽屉已关闭。");
      }
      return;
    }
    const nextKey = editingNodeId;
    const nextForm = buildFormState(editingNode, testCatalog);
    const nextDraftSignature = formDraftSignature(nextForm);
    const alertRulesSignature = JSON.stringify(settings?.alert_rules ?? []);
    const nextSourceSignature = formSourceSignature(nextForm, testCatalogSignature, alertRulesSignature);
    const currentDraftMatchesIncoming = currentFormSignature === nextDraftSignature;
    if (formInitializationKeyRef.current !== nextKey) {
      agentUpdateRequestSeqRef.current += 1;
      setRefreshingAgentUpdate(false);
      setUpdatingAgent(false);
      setForm(nextForm);
      setAgentUpdateInfo(null);
      setSourceConflict(false);
      // A-01 步骤 3（D-08）：规则草稿以打开抽屉时的服务端规则为基线。
      setNodeRules((settings?.alert_rules ?? []).map(makeRuleDraft));
      setNodeRuleForm(null);
      setNodeRuleDrawerDirty(false);
      setNodeRulesBaseline(settings?.alert_rules ?? []);
      formInitializationKeyRef.current = nextKey;
      formBaselineSignatureRef.current = nextDraftSignature;
      formSourceSignatureRef.current = nextSourceSignature;
      return;
    }
    if (formSourceSignatureRef.current === nextSourceSignature || saving || deleting) {
      return;
    }
    if (hasUnsavedEditorChanges) {
      if (currentDraftMatchesIncoming && !nodeRulesDirty && !nodeRuleForm && !nodeRuleDrawerDirty) {
        formBaselineSignatureRef.current = nextDraftSignature;
        formSourceSignatureRef.current = nextSourceSignature;
        setNodeRules((settings?.alert_rules ?? []).map(makeRuleDraft));
        setNodeRulesBaseline(settings?.alert_rules ?? []);
        setSourceConflict(false);
        return;
      }
      formSourceSignatureRef.current = nextSourceSignature;
      setSourceConflict(true);
      toast.warning("服务端节点配置已更新，当前未保存修改已保留。可点击顶部「放弃修改并重新加载」恢复编辑。");
      return;
    }
    setForm(nextForm);
    if (!nodeRuleForm) {
      setNodeRules((settings?.alert_rules ?? []).map(makeRuleDraft));
      setNodeRulesBaseline(settings?.alert_rules ?? []);
    }
    setSourceConflict(false);
    formBaselineSignatureRef.current = nextDraftSignature;
    formSourceSignatureRef.current = nodeRuleForm
      ? formSourceSignature(nextForm, testCatalogSignature, JSON.stringify(nodeRulesBaseline ?? []))
      : nextSourceSignature;
  }, [currentFormSignature, deleting, editingNode, editingNodeId, hasUnsavedEditorChanges, nodeRuleDrawerDirty, nodeRuleForm, nodeRulesBaseline, nodeRulesDirty, saving, settings?.alert_rules, testCatalog, testCatalogSignature]);

  const reloadLatestNodeDraft = () => {
    if (!editingNode || editorBusy) {
      return;
    }
    const nextForm = buildFormState(editingNode, testCatalog);
    const nextDraftSignature = formDraftSignature(nextForm);
    const alertRules = settings?.alert_rules ?? [];
    setForm(nextForm);
    setNodeRules(alertRules.map(makeRuleDraft));
    setNodeRulesBaseline(alertRules);
    setNodeRuleForm(null);
    setNodeRuleDrawerDirty(false);
    setSourceConflict(false);
    formBaselineSignatureRef.current = nextDraftSignature;
    formSourceSignatureRef.current = formSourceSignature(
      nextForm,
      testCatalogSignature,
      JSON.stringify(alertRules),
    );
  };

  const patchForm = (updater: (current: FormState) => FormState) => {
    if (editorInputDisabled) {
      return;
    }
    setForm((current) => (current ? updater(current) : current));
  };
  const updateFormField = <Key extends keyof FormState>(key: Key, value: FormState[Key]) => {
    patchForm((current) => ({
      ...current,
      [key]: value,
    }));
  };
  const selectedGroupState = useMemo(
    () => buildSelectedGroupState(form?.groups),
    [form?.groups],
  );
  const selectedGroupCount = selectedGroupState.count;
  const testDraftState = useMemo(
    () => buildTestDraftState(testCatalog, form?.testSelections),
    [form?.testSelections, testCatalog],
  );
  // O-01：范围下发带来的目录项（管理端 scoped_test_ids，只读）。这些项勾选且
  // 禁用、右侧标注「来自探测设置」；间隔可编辑（编辑即变为手动选择，保存后
  // 作为覆盖）。已被手动选择的目录项不在该列表中（手动选择优先）。
  const scopedTestIdSet = useMemo(
    () => new Set(editingNode?.scoped_test_ids || []),
    [editingNode],
  );
  const hasExpireAt = Boolean(form?.expireAt.trim());
  const editingAgentVersion = editingNode?.stats.agent_version?.trim() || "";
  const agentUpdateDisabledReason = !editingNode
    ? "请选择节点后再执行更新"
    : !editingNode.agent_update_supported
      ? editingNode.agent_update_message?.trim() || "当前 Agent 已禁用远程更新"
      : !editingAgentVersion
        ? "当前节点还没有上报 Agent 版本"
        : "";
  const agentAlreadyLatest = Boolean(
    editingNode?.agent_update_supported && agentUpdateInfo?.latest_version && !agentUpdateInfo.available,
  );
  const agentUpdateActionDisabledReason =
    agentUpdateDisabledReason || (agentAlreadyLatest ? "当前 Agent 已是最新版" : "");
  const agentLatestVersionLabel = !editingNode
    ? "--"
    : !editingNode.agent_update_supported
      ? "已禁用更新"
      : refreshingAgentUpdate && !agentUpdateInfo
        ? "检查中…"
        : agentAlreadyLatest
          ? "当前已为最新版"
        : agentUpdateInfo?.latest_version
          ? formatVersionLabel(agentUpdateInfo.latest_version)
          : editingNode.agent_update_target_version
            ? formatVersionLabel(editingNode.agent_update_target_version)
            : "未检查";
  // 只有真正渲染版本号时才用数据字体；「检查中…/未检查/已禁用更新」是说明文案，必须留在 UI 字体。
  const agentLatestVersionIsValue =
    !!editingNode &&
    editingNode.agent_update_supported &&
    !(refreshingAgentUpdate && !agentUpdateInfo) &&
    !agentAlreadyLatest &&
    !!(agentUpdateInfo?.latest_version || editingNode.agent_update_target_version);

  // ---- A-01 步骤 3：节点抽屉「告警」卡的规则列表与共享规则抽屉 ----

  // 列表数据（M-05 / D-06）：仅此节点专属规则（include 且 nodes 恰为 [本节点]、
  // 无分组；内置 offline 规则除外），按草稿顺序排列。
  const nodeOnlyRules = useMemo(() => {
    if (!editingNode || !nodeRules) {
      return [];
    }
    const nodeID = resolveNodeId(editingNode);
    if (!nodeID) {
      return [];
    }
    return nodeRules.filter(
      (rule) => isNodeOnlyRule(rule, nodeID) && rule.metric !== OFFLINE_ALERT_RULE_ID,
    );
  }, [editingNode, nodeRules]);

  const handleOpen = (node: NodeView) => {
    const nodeID = resolveNodeId(node);
    if (restoreFocusTimerRef.current !== null) {
      window.clearTimeout(restoreFocusTimerRef.current);
      restoreFocusTimerRef.current = null;
    }
    lastOpenedNodeCardRef.current = nodeID;
    setEditingNodeId(nodeID);
  };

  const closeEditor = (force = false) => {
    if (!force && editorBusy) {
      return;
    }
    if (!force && hasUnsavedEditorChanges) {
      toast.warning("节点配置有未保存修改，请先保存或使用放弃修改。");
      return;
    }
    const restoreNodeID = lastOpenedNodeCardRef.current;
    setEditingNodeId("");
    // F4：节点抽屉关闭时一并收起「为此节点新增规则」抽屉，避免孤悬。
    closeNodeRuleDrawer();
    onDirtyChange?.(false);
    if (!restoreNodeID) {
      return;
    }
    // Dialog 有 ~100ms 退出动画且期间保持滚动锁，单 rAF 内 scrollTo 会失效；
    // 弹窗期间列表也可能因 WS 推送重排，旧 scrollY 已不对准原卡片。改为
    // 等动画结束后直接滚回目标卡片本身。
    restoreFocusTimerRef.current = window.setTimeout(() => {
      restoreFocusTimerRef.current = null;
      const selector = `[data-node-card-id="${escapeSelectorValue(restoreNodeID)}"]`;
      const target = document.querySelector<HTMLElement>(selector);
      if (!target) {
        return;
      }
      target.scrollIntoView({ block: "center" });
      target.focus({ preventScroll: true });
    }, 150);
  };

  const handleRefresh = () => {
    if (editorBusy) {
      return;
    }
    if (isEditingDraftDirty) {
      toast.warning("当前节点配置有未保存修改，请先保存或取消后再刷新。");
      return;
    }
    void runAction({
      action: () => onRefresh(),
      fallbackError: "刷新节点列表失败",
      successToast: "节点列表已刷新",
      setBusy: setRefreshing,
    });
  };

  // 批量下发：只对可远程更新的节点逐台调用既有单节点更新接口，各自计结果，
  // 失败按接口 error 分组汇总。没有可下发节点时只给 info 提示（不弹确认框、
  // 不发请求）；有失败时不再用成功样式，而是按严重程度给出 warning / error。
  const handleTriggerAllAgentUpdates = async () => {
    const targets = agentUpdateDispatch.targets;
    if (targets.length === 0) {
      toast.info(
        agentUpdateDispatch.blockedSummary
          ? `没有可远程更新的节点；${agentUpdateDispatch.blockedSummary}`
          : "没有可远程更新的节点",
      );
      return;
    }
    if (updatingAllAgents) {
      return;
    }
    setUpdatingAllAgents(true);
    setBatchUpdateProgress({ done: 0, total: targets.length });
    let dispatched = 0;
    let upToDate = 0;
    let failed = 0;
    let abortedUnauthorized = false;
    const failureReasons = new Map<string, number>();
    try {
      for (let index = 0; index < targets.length; index += 1) {
        const node = targets[index];
        try {
          const result = await onTriggerAgentUpdate(resolveNodeId(node));
          if (result.status === "up_to_date") {
            upToDate += 1;
          } else {
            dispatched += 1;
          }
        } catch (error) {
          if (error instanceof AdminApiError && error.status === 401) {
            abortedUnauthorized = true;
            break;
          }
          failed += 1;
          const reason = getErrorMessage(error, "下发失败");
          failureReasons.set(reason, (failureReasons.get(reason) || 0) + 1);
        }
        setBatchUpdateProgress({ done: index + 1, total: targets.length });
      }
    } finally {
      setUpdatingAllAgents(false);
      setBatchUpdateProgress(null);
    }
    if (abortedUnauthorized) {
      return;
    }
    const summary = [
      dispatched ? `已下发 ${dispatched}` : "",
      upToDate ? `已是最新 ${upToDate}` : "",
      failed ? `失败 ${failed}` : "",
    ]
      .filter(Boolean)
      .join("，");
    if (!summary) {
      return;
    }
    const failureSummary = failed ? formatUpdateReasonSummary(failureReasons) : "";
    const message = failureSummary
      ? `批量更新完成：${summary}；${failureSummary}`
      : `批量更新完成：${summary}`;
    if (!failed) {
      toast.success(message);
    } else if (dispatched + upToDate === 0) {
      toast.error(message);
    } else {
      toast.warning(message);
    }
  };

  const handleToggleGroupSelection = (value: string) => {
    patchForm((current) => {
      const normalized = normalizeSelectionValues(current.groups);
      if (normalized.includes(value)) {
        return {
          ...current,
          groups: normalizeSelectionValues(normalized.filter((item) => item !== value)),
        };
      }
      return { ...current, groups: upsertSelectionValue(normalized, value) };
    });
  };

  const handleRemoveGroupSelection = (value: string) => {
    patchForm((current) => ({
      ...current,
      groups: normalizeSelectionValues(current.groups.filter((item) => item !== value)),
    }));
  };

  const handleToggleTest = ({ item, itemId, active }: TestDraftEntry) => {
    if (!itemId || !form) {
      return;
    }
    // 后端 normalizeTestSelections 超出 128 静默截断：在 UI 层拦下，避
    // 免保存成功提示后重开只剩前 128 项勾选。判定放在 updater 外
    // （updater 必须是纯函数，StrictMode 下副作用会双触发）。
    if (!active && Object.keys(form.testSelections).length >= maxTestsPerNode) {
      toast.warning(`单个节点最多选择 ${maxTestsPerNode} 个探测项。`);
      return;
    }
    patchForm((current) => {
      const nextSelections = { ...current.testSelections };
      if (active) {
        delete nextSelections[itemId];
      } else {
        nextSelections[itemId] = buildTestSelectionValue(item);
      }
      return { ...current, testSelections: nextSelections };
    });
  };

  const handleTestIntervalChange = (itemId: string, value: string) => {
    if (!itemId) {
      return;
    }
    const originallyManual = Boolean(
      editingNode?.test_selections?.some((selection) => selection?.test_id === itemId),
    );
    patchForm((current) => {
      const nextSelections = { ...current.testSelections };
      if (scopedTestIdSet.has(itemId) && value.trim() === "" && !originallyManual) {
        delete nextSelections[itemId];
      } else {
        nextSelections[itemId] = value;
      }
      return {
        ...current,
        testSelections: nextSelections,
      };
    });
  };

  // A-01 步骤 3（D-08）：「保存配置」一次提交——规则草稿有变化时先取最新
  // alert_rules 按规则 ID 应用差异并 PATCH，再 PATCH 节点 profile。任一步失败
  // toast 报错、抽屉保持打开、草稿保留；规则已保存而节点设置失败时如实提示。
  const handleSave = () => {
    if (!editingNode || !form) {
      return;
    }
    if (sourceConflict) {
      toast.warning("服务端节点配置已更新，请取消后重新打开再保存。");
      return;
    }
    if (editorBusy) {
      return;
    }
    let profilePayload: NodeProfilePayload;
    try {
      profilePayload = buildPayload(form, testCatalog, catalogLoaded);
    } catch (error) {
      toast.error(getErrorMessage(error, "保存节点配置失败"));
      return;
    }
    const rulesDirty = nodeRulesDirty;
    void (async () => {
      setSaving(true);
      try {
        if (rulesDirty) {
          if (!onSaveSettings) {
            toast.error("保存告警规则失败");
            return;
          }
          const baseline = nodeRulesBaseline ?? [];
          const latest = await runAction({
            action: () => fetchSettings(),
            fallbackError: "保存告警规则失败",
          });
          if (!latest) {
            return; // runAction 已 toast，抽屉保持打开、草稿保留
          }
          const { rules: merged, modifiedButMissing } = mergeNodeRuleDrafts(
            baseline,
            nodeRules ?? [],
            latest.alert_rules ?? [],
          );
          for (const name of modifiedButMissing) {
            toast.warning(`规则『${name}』已在别处删除，未保存对它的修改`);
          }
          const saved = await runAction({
            // 经 App 的 updateSettings 通道保存并刷新 settings，避免「告警策略」页
            // 草稿从过期视图初始化后覆盖本次修改。
            action: () => onSaveSettings({ alert_rules: merged }),
            fallbackError: "保存告警规则失败",
          });
          if (!saved) {
            return;
          }
          // 告警规则已成功提交，立即推进本地规则基线与来源签名，避免后续节点设置保存失败导致基线陈旧或误判冲突。
          const committedRules = saved.alert_rules ?? merged;
          setNodeRulesBaseline(committedRules);
          setNodeRules(committedRules.map(makeRuleDraft));
          formSourceSignatureRef.current = formSourceSignature(
            buildFormState(editingNode, testCatalog),
            testCatalogSignature,
            JSON.stringify(committedRules),
          );
        }
        try {
          await onSaveNode(resolveNodeId(editingNode), profilePayload!);
        } catch (error) {
          if (!(error instanceof AdminApiError && error.status === 401)) {
            const reason = getErrorMessage(error, "保存节点配置失败");
            toast.error(rulesDirty ? `告警规则已保存，节点设置保存失败：${reason}` : reason);
          }
          return;
        }
        toast.success("节点配置已保存并下发");
        closeEditor(true);
      } finally {
        setSaving(false);
      }
    })();
  };

  const handleDelete = () => {
    if (!editingNode || editorInputDisabled) {
      return;
    }
    const targetNodeId = resolveNodeId(editingNode);
    deletingNodeIdRef.current = targetNodeId;
    void runAction({
      action: async () => {
        try {
          return await onDeleteNode(targetNodeId);
        } catch (error) {
          if (deletingNodeIdRef.current === targetNodeId) {
            deletingNodeIdRef.current = "";
          }
          throw error;
        }
      },
      fallbackError: "删除节点失败",
      successToast: (deleteResult) => (deleteResult.history_error ? null : "节点已删除"),
      onSuccess: () => {
        setDeleteDialogOpen(false);
        closeEditor(true);
      },
      setBusy: setDeleting,
    });
  };

  // ---- A-01 步骤 3（D-08）：节点抽屉「告警」卡的规则草稿操作与共享规则抽屉 ----
  //      抽屉内的全部规则操作只修改规则草稿（不发请求），随「保存配置」一次提交。

  const openNodeRuleDrawerForNew = (trigger: HTMLElement) => {
    if (!editingNode || editorInputDisabled) {
      return;
    }
    const nodeID = resolveNodeId(editingNode);
    if (!nodeID) {
      return;
    }
    nodeRuleDrawerReturnRef.current = {
      scrollTop: nodeDrawerBodyRef.current?.scrollTop ?? 0,
      trigger,
    };
    // 预设 scope={mode:"include", nodes:[本节点]}；默认形态对齐「告警策略」页的
    // 新增规则：「CPU > 90%，近 5 分钟内 70% 时间越限」。
    setNodeRuleForm({
      id: generateRuleID(),
      name: "",
      enabled: true,
      metric: "cpu",
      op: "gt",
      threshold: "90",
      durationSec: 300,
      ratio: DEFAULT_ALERT_RULE_RATIO,
      scopeMode: "include",
      scopeNodes: [nodeID],
      scopeGroups: [],
      scopeExclude: [],
      channelIds: [],
      notifyRecover: true,
      repeat: "once",
      probeName: "",
      leadDays: [],
    });
  };

  const openNodeRuleDrawerForEdit = (rule: AlertRuleDraft, trigger: HTMLElement) => {
    if (editorInputDisabled) {
      return;
    }
    nodeRuleDrawerReturnRef.current = {
      scrollTop: nodeDrawerBodyRef.current?.scrollTop ?? 0,
      trigger,
    };
    setNodeRuleForm(copyRuleDraft(rule));
  };

  const closeNodeRuleDrawer = () => {
    setNodeRuleForm(null);
    setNodeRuleDrawerDirty(false);
    const { scrollTop, trigger } = nodeRuleDrawerReturnRef.current;
    requestAnimationFrame(() => {
      const body = nodeDrawerBodyRef.current;
      if (body) {
        body.scrollTop = scrollTop;
      }
      const focusTarget = trigger && trigger.isConnected ? trigger : addNodeRuleButtonRef.current;
      focusTarget?.focus({ preventScroll: true });
    });
  };

  // 共享抽屉「完成」：只写回节点抽屉的规则草稿（新增追加到末尾 / 修改按 ID 替换），
  // 不发请求；真正保存走「保存配置」。
  const handleNodeRuleDone = (draft: AlertRuleDraft) => {
    if (editorInputDisabled) {
      return;
    }
    setNodeRules((current) => {
      if (!current) {
        return [copyRuleDraft(draft)];
      }
      const index = current.findIndex((item) => item.id === draft.id);
      if (index < 0) {
        return [...current, copyRuleDraft(draft)];
      }
      const next = [...current];
      next[index] = copyRuleDraft(draft);
      return next;
    });
    closeNodeRuleDrawer();
  };

  // 「启用规则」Switch（M-05 / D-06）：切换规则自身的 enabled，只改本条草稿，
  // 不写 scope.exclude；随「保存配置」一次提交。
  const toggleNodeRuleEnabled = (rule: AlertRuleDraft, on: boolean) => {
    if (editorInputDisabled) {
      return;
    }
    setNodeRules((current) =>
      (current ?? []).map((item) => (item.id === rule.id ? { ...item, enabled: on } : item)),
    );
  };

  // 「仅此节点」规则的删除（确认后从草稿移除）。
  const removeNodeRuleDraft = (rule: AlertRuleDraft) => {
    if (editorInputDisabled) {
      return;
    }
    setNodeRules((current) => (current ?? []).filter((item) => item.id !== rule.id));
    if (nodeRuleForm?.id === rule.id) {
      closeNodeRuleDrawer();
    }
  };

  const copyInstallCommand = (value: string) => {
    if (!value) {
      return;
    }
    void runAction({
      action: () => copyTextToClipboard(value),
      fallbackError: "复制失败，请手动选择命令后复制",
      fixedErrorText: true,
      successToast: "命令已复制",
      onSuccess: () => {
        setCopiedCommand(true);
        if (copyFeedbackTimerRef.current !== null) {
          window.clearTimeout(copyFeedbackTimerRef.current);
        }
        copyFeedbackTimerRef.current = window.setTimeout(() => {
          copyFeedbackTimerRef.current = null;
          setCopiedCommand(false);
        }, 1800);
      },
    });
  };

  const copyDrawerReconnectCommand = (platform: "unix" | "windows", nodeId: string) => {
    const command =
      platform === "windows"
        ? buildAgentWindowsInstallCommand(agentEndpoint, agentToken, nodeId, installMirror)
        : buildAgentInstallCommand(agentEndpoint, agentToken, nodeId, installMirror);
    if (!command) {
      return;
    }
    const session = drawerCopySessionRef.current;
    void runAction({
      action: () => copyTextToClipboard(command),
      fallbackError: "复制失败，请手动选择命令后复制",
      fixedErrorText: true,
      successToast: "命令已复制",
      onSuccess: () => {
        if (drawerCopySessionRef.current !== session) {
          return;
        }
        setCopiedDrawerCommand(platform);
        if (drawerCopyFeedbackTimerRef.current !== null) {
          window.clearTimeout(drawerCopyFeedbackTimerRef.current);
        }
        drawerCopyFeedbackTimerRef.current = window.setTimeout(() => {
          drawerCopyFeedbackTimerRef.current = null;
          if (drawerCopySessionRef.current === session) {
            setCopiedDrawerCommand(null);
          }
        }, 1800);
      },
    });
  };

  const handleCheckAgentUpdate = async () => {
    if (!editingNode || editorInputDisabled) {
      return;
    }
    const requestNodeID = resolveNodeId(editingNode);
    const requestSeq = agentUpdateRequestSeqRef.current + 1;
    agentUpdateRequestSeqRef.current = requestSeq;
    setRefreshingAgentUpdate(true);
    try {
      const info = await onCheckAgentUpdate(requestNodeID);
      if (agentUpdateRequestSeqRef.current !== requestSeq || formInitializationKeyRef.current !== requestNodeID) {
        return;
      }
      setAgentUpdateInfo(info);
      if (info.supported === false) {
        toast.error(info.message || "当前节点平台暂不支持后台自更新");
        return;
      }
      if (info.latest_version) {
        toast.success(
          info.available
            ? `已检查到最新版本 ${info.latest_version}`
            : "当前 Agent 已是最新版本",
        );
        return;
      }
      toast.success("已完成 Agent 版本检查");
    } catch (error) {
      if (
        agentUpdateRequestSeqRef.current !== requestSeq ||
        formInitializationKeyRef.current !== requestNodeID
      ) {
        return;
      }
      if (!(error instanceof AdminApiError && error.status === 401)) {
        toast.error(getErrorMessage(error, "检查 Agent 更新失败"));
      }
    } finally {
      if (agentUpdateRequestSeqRef.current === requestSeq) {
        setRefreshingAgentUpdate(false);
      }
    }
  };

  const handleAgentUpdate = async () => {
    if (!editingNode || editorInputDisabled) {
      return;
    }
    const requestNodeID = resolveNodeId(editingNode);
    const requestSeq = agentUpdateRequestSeqRef.current + 1;
    agentUpdateRequestSeqRef.current = requestSeq;
    setUpdatingAgent(true);
    try {
      const result = await onTriggerAgentUpdate(requestNodeID);
      if (agentUpdateRequestSeqRef.current !== requestSeq || formInitializationKeyRef.current !== requestNodeID) {
        return;
      }
      if (result.status === "up_to_date") {
        toast.success("当前 Agent 已经是最新正式版");
      } else {
        toast.success(`Agent 更新任务已下发，目标版本 ${result.target_version || "latest"}`);
      }
      setAgentUpdateInfo((current) => ({
        current_version: editingAgentVersion,
        latest_version: result.target_version || current?.latest_version || "",
        available: result.status !== "up_to_date",
        supported: true,
        mode: current?.mode || editingNode.agent_update_mode || "binary",
        message: current?.message,
        html_url: current?.html_url,
        published_at: current?.published_at,
      }));
    } catch (error) {
      if (
        agentUpdateRequestSeqRef.current !== requestSeq ||
        formInitializationKeyRef.current !== requestNodeID
      ) {
        return;
      }
      if (!(error instanceof AdminApiError && error.status === 401)) {
        toast.error(getErrorMessage(error, "下发 Agent 更新失败"));
      }
    } finally {
      if (agentUpdateRequestSeqRef.current === requestSeq) {
        setUpdatingAgent(false);
      }
    }
  };

  return (
    <div className={adminPageShellClass}>
      <AdminPageHeader
        as="section"
        title="节点管理"
        actionsClassName="grid grid-cols-2 gap-2 sm:flex sm:items-center"
        actions={
          <>
            <InputGroup className="col-span-2 w-full sm:w-[min(360px,40vw)]">
              <InputGroup.Addon align="start">
                <MagnifyingGlassIcon
                  aria-hidden="true"
                  className="size-4 text-kumo-subtle"
                />
              </InputGroup.Addon>
              <InputGroup.Input
                aria-label="搜索节点"
                type="search"
                name="node-search"
                autoComplete="off"
                placeholder="搜索名称、ID、主机名、IP"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
              />
            </InputGroup>
            <Button
              type="button"
              variant="secondary"
              icon={ArrowsClockwiseIcon}
              loading={refreshing || loading}
              className="w-full justify-center sm:w-max"
              onClick={handleRefresh}
              disabled={refreshing || loading || editorBusy || isEditingDraftDirty}
            >
              刷新节点
            </Button>
            {/* 全部更新：可下发节点为 0 时不弹确认框（否则用户要对明知不可下发的
                节点点一次确认，再收一串 400），只出 info 提示并附原因分组。 */}
            <Button
              type="button"
              variant="secondary"
              icon={RocketLaunchIcon}
              loading={updatingAllAgents}
              className="w-full justify-center sm:w-max"
              disabled={updatingAllAgents || loading || nodes.length === 0}
              onClick={() => {
                if (agentUpdateDispatch.targets.length === 0) {
                  void handleTriggerAllAgentUpdates();
                  return;
                }
                setUpdateAllDialogOpen(true);
              }}
            >
              {batchUpdateProgress
                ? `更新中 ${batchUpdateProgress.done}/${batchUpdateProgress.total}`
                : "全部更新"}
            </Button>
            <Dialog.Root
              role="alertdialog"
              open={updateAllDialogOpen}
              onOpenChange={(open) => {
                if (updatingAllAgents && !open) {
                  return;
                }
                setUpdateAllDialogOpen(open);
              }}
            >
              <Dialog className="z-[60] p-6">
                <Dialog.Title className="text-base font-semibold text-kumo-default">
                  {`确认对 ${agentUpdateDispatch.targets.length} 台节点下发 Agent 更新？`}
                </Dialog.Title>
                {agentUpdateDispatch.blockedCount > 0 ? (
                  <Dialog.Description className="mt-2 text-sm leading-relaxed text-kumo-subtle">
                    <span className="block">
                      {`另有 ${agentUpdateDispatch.blockedCount} 台无法远程更新`}
                    </span>
                    <span className="block">{agentUpdateDispatch.blockedSummary}</span>
                  </Dialog.Description>
                ) : null}
                <div className="mt-6 flex items-center justify-end gap-2">
                  <Dialog.Close
                    render={(props) => (
                      <Button variant="secondary" disabled={updatingAllAgents} {...props}>
                        取消
                      </Button>
                    )}
                  />
                  <Button
                    type="button"
                    variant="primary"
                    loading={updatingAllAgents}
                    disabled={updatingAllAgents}
                    onClick={() => {
                      setUpdateAllDialogOpen(false);
                      void handleTriggerAllAgentUpdates();
                    }}
                  >
                    确认下发
                  </Button>
                </div>
              </Dialog>
            </Dialog.Root>
          </>
        }
      />

      <AdminMetricStrip ariaLabel="节点统计" items={metricItems} />

      {/* 快速接入在节点列表之上：始终直接展示安装命令，支持复制按钮与点击命令块复制。 */}
      <AdminPanel
        title="Agent 快速接入"
        actions={
          installReady ? (
            <div className="flex flex-wrap items-center gap-2">
              <div role="group" aria-label="下载源">
                <Tabs
                  variant="segmented"
                  size="base"
                  value={installMirror}
                  onValueChange={(value) => {
                    if (value === "github" || value === "cnb") {
                      setInstallMirror(value);
                      try {
                        window.localStorage.setItem("cm_agent_install_mirror", value);
                      } catch {
                        // ignore storage quota errors
                      }
                    }
                  }}
                  tabs={[
                    {
                      value: "github",
                      label: "GitHub",
                      className: "min-w-[92px] justify-center text-xs",
                    },
                    {
                      value: "cnb",
                      label: "CNB (国内)",
                      className: "min-w-[92px] justify-center text-xs",
                    },
                  ]}
                />
              </div>
              <div role="group" aria-label="安装平台">
                <Tabs
                  variant="segmented"
                  size="base"
                  value={installPlatform}
                  onValueChange={(value) => {
                    if (value === "unix" || value === "windows") {
                      setInstallPlatform(value);
                    }
                  }}
                  tabs={[
                    {
                      value: "unix",
                      label: "Linux/macOS",
                      className: "min-w-[108px] justify-center text-xs",
                    },
                    {
                      value: "windows",
                      label: "Windows",
                      className: "min-w-[108px] justify-center text-xs",
                    },
                  ]}
                />
              </div>
              <Button
                type="button"
                variant="secondary"
                size="base"
                className={cn(
                  copiedCommand &&
                    "border-kumo-success/40 bg-kumo-success-tint text-kumo-success hover:bg-kumo-success-tint hover:text-kumo-success",
                )}
                icon={
                  <MorphIcon
                    className="size-4"
                    activeKey={copiedCommand ? "copied" : "copy"}
                    items={[
                      { key: "copy", icon: <CopyIcon className="size-4" aria-hidden="true" /> },
                      {
                        key: "copied",
                        icon: <CheckIcon className="size-4 text-kumo-success" aria-hidden="true" />,
                      },
                    ]}
                  />
                }
                onClick={() => copyInstallCommand(activeInstallCommand)}
              >
                {copiedCommand ? "已复制" : "复制命令"}
              </Button>
            </div>
          ) : null
        }
      >
        {installReady ? (
          <div className="space-y-3">
            {usingSuggestedEndpoint ? (
              // 推断值只用于展示与生成命令：说清实际用了哪个地址，并给出改写入口。
              <p className="text-[13px] leading-relaxed text-kumo-subtle">
                {"已使用当前访问地址 "}
                <span className="data-text text-kumo-default" data-admin-i18n-skip="">
                  {agentEndpoint}
                </span>
                {"；如果 Agent 无法访问该地址，请在"}
                <button
                  type="button"
                  onClick={() => onNavigate("settings", "agent")}
                  className="inline cursor-pointer rounded-sm font-medium text-kumo-link underline decoration-kumo-link/45 underline-offset-2 transition-colors duration-150 hover:text-kumo-info focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-kumo-brand"
                >
                  接入配置
                </button>
                {"中填写。"}
              </p>
            ) : null}
            {isLoopbackAgentHost(agentEndpoint) ? (
              <Banner
                variant="alert"
                role="status"
                icon={<WarningIcon weight="fill" className="mt-0.5 size-4" aria-hidden="true" />}
                className="text-[13px] leading-relaxed"
              >
                <p>
                  <span>当前对接地址指向本机回环地址，其他机器无法通过它接入；请前往</span>
                  <button
                    type="button"
                    onClick={() => onNavigate("settings", "agent")}
                    className="mx-1 inline cursor-pointer rounded-sm font-semibold underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-kumo-brand"
                  >
                    接入配置
                  </button>
                  <span>设置公网或内网可达地址。</span>
                </p>
              </Banner>
            ) : null}
            {!agentToken ? (
              <Banner
                variant="alert"
                role="status"
                icon={<WarningIcon weight="fill" className="mt-0.5 size-4" aria-hidden="true" />}
                className="text-[13px] leading-relaxed"
              >
                <p>
                  <span>尚未配置 Agent Token，下方命令中的 Token 为占位符；请先在</span>
                  <button
                    type="button"
                    onClick={() => onNavigate("settings", "agent")}
                    className="mx-1 inline cursor-pointer rounded-sm font-semibold underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-kumo-brand"
                  >
                    接入配置
                  </button>
                  <span>中设置后直接复制使用。</span>
                </p>
              </Banner>
            ) : null}
            {reconnectNodeOptions.length > 0 ? (
              <div className="flex flex-col gap-1.5">
                <div className="flex flex-col gap-1.5 sm:flex-row sm:items-center sm:gap-3">
                  <label
                    htmlFor={agentInstallTargetId}
                    className="shrink-0 text-[13px] font-medium text-kumo-subtle"
                  >
                    接入目标
                  </label>
                  <div className="w-full sm:max-w-[420px] sm:flex-1">
                    <Select
                      id={agentInstallTargetId}
                      aria-label="接入目标"
                      className="w-full text-sm"
                      value={effectiveReconnectNodeId || NEW_NODE_INSTALL_VALUE}
                      renderValue={(value) => {
                        if (!value || value === NEW_NODE_INSTALL_VALUE) {
                          return <span key={NEW_NODE_INSTALL_VALUE}>作为新节点接入（默认）</span>;
                        }
                        const entry = reconnectNodeEntryMap.get(String(value));
                        if (!entry) {
                          return <span key={NEW_NODE_INSTALL_VALUE}>作为新节点接入（默认）</span>;
                        }
                        return (
                          <span key={entry.nodeId}>
                            <span data-admin-i18n-skip="">
                              {`${entry.nodeName} (${entry.nodeId})`}
                            </span>
                            {entry.node.status !== "online" ? <span>（离线）</span> : null}
                          </span>
                        );
                      }}
                      onValueChange={(value) => {
                        if (value === null || value === NEW_NODE_INSTALL_VALUE) {
                          setReconnectNodeId("");
                          return;
                        }
                        const nextNodeId = String(value);
                        setReconnectNodeId(nextNodeId);
                        const detected = resolveNodeInstallPlatform(
                          reconnectNodeEntryMap.get(nextNodeId)?.node.stats.os,
                        );
                        if (detected) {
                          setInstallPlatform(detected);
                        }
                      }}
                    >
                      <Select.Option value={NEW_NODE_INSTALL_VALUE} className="text-sm">
                        作为新节点接入（默认）
                      </Select.Option>
                      {reconnectNodeOptions.map((entry) => (
                        <Select.Option
                          key={entry.nodeId}
                          value={entry.nodeId}
                          className="text-sm"
                        >
                          <span data-admin-i18n-skip="">
                            {`${entry.nodeName} (${entry.nodeId})`}
                          </span>
                          {entry.node.status !== "online" ? <span>（离线）</span> : null}
                        </Select.Option>
                      ))}
                    </Select>
                  </div>
                </div>
                <p className={adminHelpTextClass}>
                  选择已有节点将绑定其 Node ID，重装系统后可恢复原配置与历史数据，避免重复注册新节点。
                </p>
              </div>
            ) : null}
            <code
              id={installPlatform === "windows" ? agentInstallWindowsId : agentInstallLinuxId}
              className={`${adminCodeBlockPanelClass} block w-full cursor-pointer select-text whitespace-pre-wrap break-all transition-colors duration-150 hover:border-kumo-line focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-kumo-brand`}
              tabIndex={0}
              role="button"
              aria-label="点击复制完整接入命令，也可拖选部分文本手动复制"
              onClick={() => {
                const selection = window.getSelection();
                if (selection && selection.toString().length > 0) {
                  return;
                }
                copyInstallCommand(activeInstallCommand);
              }}
              onKeyDown={(event) => {
                if (event.key !== "Enter" && event.key !== " ") {
                  return;
                }
                event.preventDefault();
                copyInstallCommand(activeInstallCommand);
              }}
            >
              {activeInstallCommand}
            </code>
          </div>
        ) : (
          // 0.1.2：分段文案各自独立文本节点，i18n 逐节点精确匹配；带「接入配置」跳转入口。
          <Banner
            variant="default"
            icon={<InfoIcon weight="fill" className="mt-0.5 size-4" aria-hidden="true" />}
            className="text-[13px] leading-relaxed"
          >
            <p>
              <span className="font-semibold text-kumo-default">尚未配置 Agent 对接地址：</span>
              <span className="text-kumo-subtle">
                {"请在"}
                <button
                  type="button"
                  onClick={() => onNavigate("settings", "agent")}
                  className="inline cursor-pointer rounded-sm font-medium text-kumo-link underline decoration-kumo-link/45 underline-offset-2 transition-colors duration-150 hover:text-kumo-info focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-kumo-brand"
                >
                  接入配置
                </button>
                {"中填写。"}
              </span>
            </p>
          </Banner>
        )}
      </AdminPanel>

      <AdminPanel title="节点列表">
        <AdminDataTable
          ariaLabel="节点列表"
          columns={nodeTableColumns}
          fixed
          tableClassName="min-w-[56rem]"
          rows={filteredNodes}
          rowKey={(entry) => entry.nodeId}
          rowAttributes={(entry) => ({ "data-node-card-id": entry.nodeId })}
          onRowClick={(entry) => handleOpen(entry.node)}
          emptyLabel={
            hasActiveNodeFilter && nodes.length > 0 ? (
              <AdminEmptyState
                icon={<MagnifyingGlassIcon aria-hidden="true" />}
                title="没有匹配的节点"
                description="请调整搜索关键词或状态筛选条件。"
                action={
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={clearNodeFilters}
                  >
                    清除筛选
                  </Button>
                }
              />
            ) : (
              "当前还没有节点接入。"
            )
          }
        />
      </AdminPanel>

      <AdminDrawer
        open={Boolean(editingNode && form)}
        bodyRef={nodeDrawerBodyRef}
        onOpenChange={(open) => {
          if (!open) {
            closeEditor();
          }
        }}
        title={
          editingNode ? (
            <span data-admin-i18n-skip="">{resolveNodeName(editingNode)}</span>
          ) : (
            "节点配置编辑"
          )
        }
        description={
          editingNode ? (
            <span className="data-text break-all" data-admin-i18n-skip="">
              {resolveNodeIdentitySummary(editingNode)}
            </span>
          ) : undefined
        }
        footer={
          editingNode && form ? (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Dialog.Root
                role="alertdialog"
                open={deleteDialogOpen}
                onOpenChange={(open) => {
                  if (deleting && !open) {
                    return;
                  }
                  setDeleteDialogOpen(open);
                }}
              >
                <Dialog.Trigger
                  render={(props) => (
                    <Button
                      {...props}
                      type="button"
                      variant="secondary-destructive"
                      icon={TrashIcon}
                      loading={deleting}
                      className="min-w-[92px] justify-center"
                      disabled={editorInputDisabled}
                    >
                      删除节点
                    </Button>
                  )}
                />
                <Dialog className="z-[60] p-6">
                  <Dialog.Title className="text-base font-semibold text-kumo-default">
                    {editingNode
                      ? `确认删除节点“${resolveNodeName(editingNode)}”？`
                      : "确认删除节点？"}
                  </Dialog.Title>
                  <div className="mt-6 flex items-center justify-end gap-2">
                    <Dialog.Close
                      render={(props) => (
                        <Button variant="secondary" disabled={deleting} {...props}>
                          取消
                        </Button>
                      )}
                    />
                    <Button
                      type="button"
                      variant="destructive"
                      loading={deleting}
                      disabled={deleting || saving || refreshingAgentUpdate || updatingAgent}
                      onClick={handleDelete}
                    >
                      确认删除
                    </Button>
                  </div>
                </Dialog>
              </Dialog.Root>
              <div className="ml-auto flex gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  className="min-w-[84px] justify-center"
                  onClick={() => closeEditor(isEditingDraftDirty)}
                  disabled={editorBusy}
                >
                  {isEditingDraftDirty ? "放弃修改" : "取消"}
                </Button>
                <Button
                  type="button"
                  variant="primary"
                  loading={saving}
                  className="min-w-[100px] justify-center"
                  onClick={handleSave}
                  disabled={!isEditingDraftDirty || editorInputDisabled}
                >
                  保存配置
                </Button>
              </div>
            </div>
          ) : null
        }
      >
        {editingNode && form ? (
          <>
            {sourceConflict ? (
              <Banner
                variant="alert"
                role="alert"
                icon={<WarningIcon weight="fill" className="mt-0.5 size-4" aria-hidden="true" />}
                className="mb-4 text-[13px] leading-relaxed"
              >
                <div className="flex min-w-0 flex-1 flex-col gap-2.5">
                  <p>
                    服务端节点配置已在别处更新，为避免覆盖最新配置已暂锁保存。请重新加载最新配置后再编辑。
                  </p>
                  <div>
                    <Banner.Action
                      type="button"
                      variant="secondary"
                      disabled={editorBusy}
                      onClick={reloadLatestNodeDraft}
                    >
                      放弃修改并重新加载
                    </Banner.Action>
                  </div>
                </div>
              </Banner>
            ) : null}
            {(() => {
              const isNodeOnline = editingNode.status === "online";
              const lastSeen = formatLastSeenRelative(editingNode.last_seen);
              const detectedVirt = editingNode.stats.virtualization?.trim() || "";
              const osParts = [
                editingNode.stats.os?.trim(),
                editingNode.stats.arch?.trim(),
                detectedVirt,
              ].filter(Boolean);
              const cpu = editingNode.stats.cpu;
              const cpuModel = cpu?.model?.trim() || "";
              const cpuCores = Number(cpu?.cores || 0);
              const cpuUsage =
                isNodeOnline && Number.isFinite(cpu?.usage_percent) ? cpu.usage_percent : null;
              const cpuMeta = [
                cpuCores > 0 ? `${cpuCores}C` : "",
                cpuUsage !== null ? `${cpuUsage.toFixed(1)}%` : "",
              ]
                .filter(Boolean)
                .join(" · ");
              const mem = editingNode.stats.memory;
              const memTotal = Number(mem?.total || 0);
              const memUsed = Number(mem?.used || 0);
              const memPercent = Number.isFinite(mem?.used_percent) ? mem.used_percent : null;
              const diskDetails = editingNode.stats.disk_details || [];
              const fallbackDiskTotals = (editingNode.stats.disk || []).reduce(
                (acc, part) => ({
                  used: acc.used + Number(part.used || 0),
                  total: acc.total + Number(part.total || 0),
                }),
                { used: 0, total: 0 },
              );
              const gpus = editingNode.stats.gpu || [];
              return (
                <div className="mb-4">
                  <AdminGroupedCard>
                    <div className={cn(adminGroupedCardRowClass, "min-h-0 py-3")}>
                      <h3 className={adminDrawerSectionTitleClass}>
                        运行与硬件概览
                      </h3>
                    </div>
                    <div
                      className={cn(
                        adminGroupedCardRowClass,
                        "flex min-h-0 flex-wrap items-center justify-between gap-2 py-2.5",
                      )}
                    >
                      <span className="text-[13px] font-medium text-kumo-subtle">运行状态</span>
                      <span className="flex flex-wrap items-center justify-end gap-2">
                        {renderStatusBadge(editingNode.status)}
                        <span
                          className="text-xs text-kumo-subtle"
                          title={lastSeen.full || undefined}
                        >
                          {lastSeen.label}
                        </span>
                      </span>
                    </div>
                    <div
                      className={cn(
                        adminGroupedCardRowClass,
                        "flex min-h-0 flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2.5",
                      )}
                    >
                      <span className="text-[13px] font-medium text-kumo-subtle">系统与环境</span>
                      <span
                        className="text-right text-[13px] text-kumo-default"
                        data-admin-i18n-skip={osParts.length > 0 ? true : undefined}
                      >
                        {osParts.length > 0 ? osParts.join(" · ") : "--"}
                      </span>
                    </div>
                    <div
                      className={cn(
                        adminGroupedCardRowClass,
                        "flex min-h-0 items-baseline justify-between gap-x-4 py-2.5",
                      )}
                    >
                      <span className="shrink-0 text-[13px] font-medium text-kumo-subtle">处理器</span>
                      <span className="ml-auto flex min-w-0 flex-1 flex-wrap items-baseline justify-end gap-x-2 gap-y-0.5 text-right text-[13px] text-kumo-default">
                        {cpuModel ? (
                          <span className="max-w-full truncate" data-admin-i18n-skip="" title={cpuModel}>
                            {cpuModel}
                          </span>
                        ) : null}
                        {cpuMeta || !cpuModel ? (
                          <span className="data-text shrink-0 whitespace-nowrap text-xs text-kumo-subtle">
                            {cpuMeta || "--"}
                          </span>
                        ) : null}
                      </span>
                    </div>
                    <div
                      className={cn(
                        adminGroupedCardRowClass,
                        "flex min-h-0 flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2.5",
                      )}
                    >
                      <span className="text-[13px] font-medium text-kumo-subtle">内存</span>
                      <span className="data-text text-right text-[13px] text-kumo-default">
                        {memTotal > 0
                          ? `${formatBinaryBytes(memUsed)} / ${formatBinaryBytes(memTotal)}${
                              memPercent !== null ? ` (${memPercent.toFixed(1)}%)` : ""
                            }`
                          : "--"}
                      </span>
                    </div>
                    <div
                      className={cn(
                        adminGroupedCardRowClass,
                        "flex min-h-0 flex-col gap-1.5 py-2.5",
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[13px] font-medium text-kumo-subtle">磁盘</span>
                        {diskDetails.length === 0 ? (
                          <span className="data-text text-[13px] text-kumo-default">
                            {fallbackDiskTotals.total > 0
                              ? `${formatBinaryBytes(fallbackDiskTotals.used)} / ${formatBinaryBytes(fallbackDiskTotals.total)}`
                              : "--"}
                          </span>
                        ) : null}
                      </div>
                      {diskDetails.length > 0 ? (
                        <div className="space-y-1.5">
                          {diskDetails.map((disk, index) => {
                            const diskName = disk.name?.trim() || "";
                            const diskModel = disk.model?.trim() || "";
                            const primaryLabel = diskName || diskModel || `Disk ${index + 1}`;
                            const secondaryLabel =
                              diskName && diskModel && diskModel !== diskName ? diskModel : "";
                            const diskType = disk.type?.trim() || "";
                            const isSystemDisk = disk.system === true;
                            const diskTotal = Number(disk.total || 0);
                            const diskUsed = Number(disk.used || 0);
                            const diskFree = Number(disk.free || 0);
                            const diskUsedPercent = Number(disk.used_percent || 0);
                            const hasDiskTotal = Number.isFinite(diskTotal) && diskTotal > 0;
                            const hasDiskUsed = Number.isFinite(diskUsed) && diskUsed > 0;
                            const hasDiskFree = Number.isFinite(diskFree) && diskFree > 0;
                            const hasDiskPercent =
                              Number.isFinite(diskUsedPercent) && diskUsedPercent > 0;
                            const hasDiskUsage =
                              hasDiskUsed || hasDiskPercent || (hasDiskTotal && hasDiskFree);
                            const diskCapacityText = hasDiskTotal
                              ? hasDiskUsage
                                ? `${formatBinaryBytes(hasDiskUsed ? diskUsed : 0)} / ${formatBinaryBytes(diskTotal)}`
                                : formatBinaryBytes(diskTotal)
                              : hasDiskUsed
                                ? formatBinaryBytes(diskUsed)
                                : "";
                            const powerOnHours =
                              typeof disk.power_on_hours === "number" && disk.power_on_hours > 0
                                ? Math.round(disk.power_on_hours)
                                : null;
                            return (
                              <div
                                key={`${disk.name || "disk"}-${index}`}
                                className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 text-xs"
                              >
                                <span className="flex min-w-0 flex-wrap items-center gap-1.5 text-kumo-default">
                                  <span
                                    className="truncate font-medium"
                                    data-admin-i18n-skip=""
                                    title={primaryLabel}
                                  >
                                    {primaryLabel}
                                  </span>
                                  {secondaryLabel ? (
                                    <span
                                      className="truncate text-kumo-subtle"
                                      data-admin-i18n-skip=""
                                      title={secondaryLabel}
                                    >
                                      {secondaryLabel}
                                    </span>
                                  ) : null}
                                  {diskType ? (
                                    <Badge
                                      variant="secondary"
                                      className="px-1.5 py-0 text-[10px]"
                                      data-admin-i18n-skip=""
                                    >
                                      {diskType}
                                    </Badge>
                                  ) : null}
                                  {isSystemDisk ? (
                                    <Badge
                                      variant="info"
                                      className="px-1.5 py-0 text-[10px]"
                                    >
                                      系统盘
                                    </Badge>
                                  ) : null}
                                </span>
                                <span className="ml-auto flex shrink-0 items-center gap-2 text-kumo-subtle">
                                  {diskCapacityText ? (
                                    <span className="data-text">{diskCapacityText}</span>
                                  ) : null}
                                  {powerOnHours !== null ? (
                                    <span className="tabular-nums text-kumo-subtle">
                                      {`通电 ${powerOnHours} 小时`}
                                    </span>
                                  ) : null}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      ) : null}
                    </div>
                    {gpus.length > 0 ? (
                      <div
                        className={cn(
                          adminGroupedCardRowClass,
                          "flex min-h-0 flex-col gap-1.5 py-2.5",
                        )}
                      >
                        <span className="text-[13px] font-medium text-kumo-subtle">GPU</span>
                        <div className="space-y-1.5">
                          {gpus.map((gpu) => {
                            const gpuName = gpu.name?.trim() || `GPU #${gpu.index}`;
                            const vramTotal = Number(gpu.memory_total || 0);
                            const vramUsed = Number(gpu.memory_used || 0);
                            const hasVramTotal = Number.isFinite(vramTotal) && vramTotal > 0;
                            const hasVramUsed = Number.isFinite(vramUsed) && vramUsed > 0;
                            const sharedTotal = Number(gpu.shared_memory_total || 0);
                            const sharedUsed = Number(gpu.shared_memory_used || 0);
                            const hasSharedTotal = Number.isFinite(sharedTotal) && sharedTotal > 0;
                            const hasSharedUsed = Number.isFinite(sharedUsed) && sharedUsed > 0;
                            const gpuMemText = hasVramTotal
                              ? `${formatBinaryBytes(hasVramUsed ? vramUsed : 0)} / ${formatBinaryBytes(vramTotal)}`
                              : hasSharedTotal
                                ? `${formatBinaryBytes(hasSharedUsed ? sharedUsed : 0)} / ${formatBinaryBytes(sharedTotal)}`
                                : hasVramUsed
                                  ? formatBinaryBytes(vramUsed)
                                  : "";
                            const util =
                              isNodeOnline && Number.isFinite(gpu.utilization_percent)
                                ? `${gpu.utilization_percent.toFixed(0)}%`
                                : "";
                            const temp =
                              isNodeOnline && typeof gpu.temperature_c === "number" && gpu.temperature_c > 0
                                ? `${Math.round(gpu.temperature_c)}°C`
                                : "";
                            return (
                              <div
                                key={`${gpu.id || gpu.index}`}
                                className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 text-xs"
                              >
                                <span
                                  className="min-w-0 truncate font-medium text-kumo-default"
                                  data-admin-i18n-skip=""
                                  title={gpuName}
                                >
                                  {gpuName}
                                </span>
                                <span className="data-text ml-auto flex shrink-0 flex-wrap items-center gap-2 text-kumo-subtle">
                                  {util ? <span>{util}</span> : null}
                                  {gpuMemText ? <span>{gpuMemText}</span> : null}
                                  {temp ? (
                                    <span className="text-kumo-subtle">{temp}</span>
                                  ) : null}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    ) : null}
                  </AdminGroupedCard>
                </div>
              );
            })()}

            <section>
              <h3 className={adminDrawerSectionTitleClass}>
                Agent 更新
              </h3>
              {editingNode.agent_update_supported ? (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
                    <div className="flex min-w-0 flex-wrap items-baseline gap-x-1.5 gap-y-1 text-[13px]">
                      <span className="text-kumo-subtle">当前</span>
                      <span className="data-text font-semibold text-kumo-default">
                        {formatVersionLabel(editingAgentVersion)}
                      </span>
                      <span className="text-kumo-subtle" aria-hidden="true">
                        ·
                      </span>
                      {refreshingAgentUpdate && !agentUpdateInfo ? (
                        <span key="checking" className="text-kumo-subtle">
                          检查中…
                        </span>
                      ) : agentAlreadyLatest ? (
                        <span key="latest-done" className="text-kumo-subtle">
                          当前已为最新版
                        </span>
                      ) : (
                        <span key="latest-value" className="inline-flex items-baseline gap-1.5">
                          <span className="text-kumo-subtle">最新</span>
                          <span
                            className={cn(
                              "font-medium",
                              agentLatestVersionIsValue
                                ? agentUpdateInfo?.available
                                  ? "data-text text-kumo-link"
                                  : "data-text text-kumo-default"
                                : "text-kumo-subtle",
                            )}
                          >
                            {agentLatestVersionLabel}
                          </span>
                        </span>
                      )}
                    </div>
                    <div className="ml-auto grid shrink-0 grid-cols-[repeat(2,minmax(max-content,1fr))] gap-2">
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        className="h-8 w-full min-w-[84px] justify-center px-3 whitespace-nowrap"
                        loading={refreshingAgentUpdate}
                        onClick={handleCheckAgentUpdate}
                        disabled={Boolean(agentUpdateDisabledReason) || editorInputDisabled}
                        title={agentUpdateDisabledReason || undefined}
                      >
                        检查更新
                      </Button>
                      <Button
                        type="button"
                        variant="primary"
                        size="sm"
                        className="h-8 w-full min-w-[84px] justify-center px-3 whitespace-nowrap"
                        loading={updatingAgent}
                        onClick={handleAgentUpdate}
                        disabled={Boolean(agentUpdateActionDisabledReason) || editorInputDisabled}
                        title={agentUpdateActionDisabledReason || undefined}
                      >
                        {updatingAgent ? "更新中" : "立即更新"}
                      </Button>
                    </div>
                  </div>
                  {(() => {
                    const updateMeta = resolveAgentUpdateStateMeta(editingNode.agent_update_state);
                    const updateMessage = editingNode.agent_update_message?.trim() || "";
                    if (!updateMeta && !updateMessage) {
                      return null;
                    }
                    return (
                      <div className="space-y-1 pt-0.5">
                        {updateMeta ? (
                          <div className="flex flex-wrap items-center gap-2">
                            <span className={adminStatusBadgeClass(updateMeta.tone)}>
                              {updateMeta.label}
                            </span>
                            {editingNode.agent_update_target_version ? (
                              <span className="data-text text-xs text-kumo-subtle">
                                {formatVersionLabel(editingNode.agent_update_target_version)}
                              </span>
                            ) : null}
                          </div>
                        ) : null}
                        {updateMessage ? (
                          <p className="break-words text-xs leading-relaxed text-kumo-subtle">
                            {updateMessage}
                          </p>
                        ) : null}
                      </div>
                    );
                  })()}
                </>
              ) : (
                <p className={adminHelpTextClass}>
                  {agentUpdateDisabledReason || "当前 Agent 已禁用远程更新"}
                </p>
              )}
            </section>

            <section>
              <h3 className={adminDrawerSectionTitleClass}>
                显示与标注
              </h3>
              <div className="space-y-3">
                <AdminKVField label="Node ID">
                  <AdminInlineCopyText
                    variant="mono-secondary"
                    truncate={false}
                    className="break-all text-left"
                    value={resolveNodeId(editingNode)}
                    labels={{ copyAction: "复制 Node ID", copied: "已复制" }}
                  >
                    <span data-admin-i18n-skip="">{resolveNodeId(editingNode)}</span>
                  </AdminInlineCopyText>
                </AdminKVField>
                {installReady && editingNodeIdValue && editingNode.status !== "online" ? (
                  <AdminKVField label="重装恢复命令">
                    <div className="space-y-2">
                      <div className="cm-gap-bridge-responsive-2col grid grid-cols-1 gap-2 [--cm-gap:0.5rem] sm:grid-cols-2">
                        <button
                          type="button"
                          aria-label="复制 Linux/macOS 重连命令"
                          className={cn(
                            "group flex h-9 w-full cursor-pointer items-center justify-between gap-2.5 rounded-lg border px-3 text-left shadow-xs outline-none transition-colors duration-150 focus-visible:ring-2 focus-visible:ring-kumo-brand focus-visible:ring-offset-2 focus-visible:ring-offset-kumo-canvas",
                            copiedDrawerCommand === "unix"
                              ? "border-kumo-success/40 bg-kumo-success-tint text-kumo-success"
                              : "border-kumo-line bg-kumo-base text-kumo-default hover:bg-kumo-tint hover:text-kumo-strong",
                          )}
                          onClick={() => copyDrawerReconnectCommand("unix", editingNodeIdValue)}
                        >
                          <span className="flex min-w-0 items-center gap-2">
                            <TerminalWindowIcon
                              className={cn(
                                "size-4 shrink-0 transition-colors duration-150",
                                copiedDrawerCommand === "unix"
                                  ? "text-kumo-success"
                                  : "text-kumo-subtle group-hover:text-kumo-default",
                              )}
                              aria-hidden="true"
                            />
                            <span className="truncate text-[13px] font-medium" data-admin-i18n-skip="">
                              Linux / macOS
                            </span>
                          </span>
                          <span
                            className={cn(
                              "flex shrink-0 items-center gap-1 text-xs transition-opacity duration-150",
                              copiedDrawerCommand === "unix"
                                ? "opacity-100"
                                : "pointer-events-none opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100",
                            )}
                          >
                            <MorphIcon
                              className="size-3.5"
                              activeKey={copiedDrawerCommand === "unix" ? "copied" : "copy"}
                              items={[
                                {
                                  key: "copy",
                                  icon: (
                                    <CopyIcon
                                      className="size-3.5 text-kumo-subtle transition-colors duration-150 group-hover:text-kumo-default"
                                      aria-hidden="true"
                                    />
                                  ),
                                },
                                {
                                  key: "copied",
                                  icon: (
                                    <CheckIcon
                                      weight="bold"
                                      className="size-3.5 text-kumo-success"
                                      aria-hidden="true"
                                    />
                                  ),
                                },
                              ]}
                            />
                            {copiedDrawerCommand === "unix" ? (
                              <span key="copied" className="font-medium text-kumo-success">
                                已复制
                              </span>
                            ) : (
                              <span
                                key="copy"
                                className="text-kumo-subtle transition-colors duration-150 group-hover:text-kumo-default"
                              >
                                复制
                              </span>
                            )}
                          </span>
                        </button>
                        <button
                          type="button"
                          aria-label="复制 Windows 重连命令"
                          className={cn(
                            "group flex h-9 w-full cursor-pointer items-center justify-between gap-2.5 rounded-lg border px-3 text-left shadow-xs outline-none transition-colors duration-150 focus-visible:ring-2 focus-visible:ring-kumo-brand focus-visible:ring-offset-2 focus-visible:ring-offset-kumo-canvas",
                            copiedDrawerCommand === "windows"
                              ? "border-kumo-success/40 bg-kumo-success-tint text-kumo-success"
                              : "border-kumo-line bg-kumo-base text-kumo-default hover:bg-kumo-tint hover:text-kumo-strong",
                          )}
                          onClick={() => copyDrawerReconnectCommand("windows", editingNodeIdValue)}
                        >
                          <span className="flex min-w-0 items-center gap-2">
                            <WindowsLogoIcon
                              className={cn(
                                "size-4 shrink-0 transition-colors duration-150",
                                copiedDrawerCommand === "windows"
                                  ? "text-kumo-success"
                                  : "text-kumo-subtle group-hover:text-kumo-default",
                              )}
                              aria-hidden="true"
                            />
                            <span className="truncate text-[13px] font-medium" data-admin-i18n-skip="">
                              Windows
                            </span>
                          </span>
                          <span
                            className={cn(
                              "flex shrink-0 items-center gap-1 text-xs transition-opacity duration-150",
                              copiedDrawerCommand === "windows"
                                ? "opacity-100"
                                : "pointer-events-none opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100",
                            )}
                          >
                            <MorphIcon
                              className="size-3.5"
                              activeKey={copiedDrawerCommand === "windows" ? "copied" : "copy"}
                              items={[
                                {
                                  key: "copy",
                                  icon: (
                                    <CopyIcon
                                      className="size-3.5 text-kumo-subtle transition-colors duration-150 group-hover:text-kumo-default"
                                      aria-hidden="true"
                                    />
                                  ),
                                },
                                {
                                  key: "copied",
                                  icon: (
                                    <CheckIcon
                                      weight="bold"
                                      className="size-3.5 text-kumo-success"
                                      aria-hidden="true"
                                    />
                                  ),
                                },
                              ]}
                            />
                            {copiedDrawerCommand === "windows" ? (
                              <span key="copied" className="font-medium text-kumo-success">
                                已复制
                              </span>
                            ) : (
                              <span
                                key="copy"
                                className="text-kumo-subtle transition-colors duration-150 group-hover:text-kumo-default"
                              >
                                复制
                              </span>
                            )}
                          </span>
                        </button>
                      </div>
                      <p className={adminHelpTextClass}>
                        服务器重装系统后执行此命令，可复用当前 Node ID、配置与历史数据重新连接。
                      </p>
                    </div>
                  </AdminKVField>
                ) : null}
                <AdminKVField label="显示名称" htmlFor="node-alias">
                  <Input
                    id="node-alias"
                    name="node-alias"
                    aria-label="显示名称"
                    autoComplete="off"
                    maxLength={120}
                    className="w-full"
                    value={form.alias}
                    disabled={editorInputDisabled}
                    onChange={(event) => updateFormField("alias", event.target.value)}
                    placeholder={editingNode.stats.node_name || editingNode.stats.hostname}
                  />
                </AdminKVField>
                <AdminKVField label="地区代码" htmlFor="node-region">
                  <Input
                    id="node-region"
                    name="node-region"
                    aria-label="地区代码"
                    autoComplete="off"
                    maxLength={32}
                    className="w-full"
                    value={form.region}
                    disabled={editorInputDisabled}
                    onChange={(event) => updateFormField("region", event.target.value)}
                    onBlur={() => {
                      const normalized = normalizeRegionInput(form.region);
                      if (normalized && normalized !== form.region) {
                        updateFormField("region", normalized);
                      }
                    }}
                    placeholder="两位代码，如 SG / JP / HK"
                  />
                </AdminKVField>
                <AdminKVField label="虚拟化" htmlFor="node-virtualization">
                  <Input
                    id="node-virtualization"
                    name="node-virtualization"
                    aria-label="虚拟化"
                    autoComplete="off"
                    maxLength={64}
                    className="w-full"
                    value={form.virtualization}
                    disabled={editorInputDisabled}
                    onChange={(event) => updateFormField("virtualization", event.target.value)}
                    placeholder={
                      editingNode.stats?.virtualization?.trim()
                        ? `留空默认使用自动检测（${editingNode.stats.virtualization.trim()}），填 none 隐藏`
                        : "留空自动检测（如 KVM / Hyper-V / VMware / LXC；物理机自动隐藏）"
                    }
                  />
                </AdminKVField>
                <AdminKVField label="磁盘类型" htmlFor="node-disk-type">
                  <Input
                    id="node-disk-type"
                    name="node-disk-type"
                    aria-label="磁盘类型"
                    autoComplete="off"
                    className="w-full"
                    value={form.diskType}
                    disabled={editorInputDisabled}
                    onChange={(event) => updateFormField("diskType", event.target.value)}
                    placeholder={
                      editingNode.stats?.disk_type?.trim()
                        ? `留空默认使用自动检测（${editingNode.stats.disk_type.trim()}）`
                        : "留空自动检测（如 NVMe / SSD / HDD）"
                    }
                  />
                </AdminKVField>
                <AdminKVField label="硬盘检测周期" htmlFor="node-disk-check-interval">
                  <Select
                    id="node-disk-check-interval"
                    aria-label="硬盘检测周期"
                    className="w-full"
                    value={form.diskCheckIntervalSec}
                    renderValue={(value) =>
                      DISK_CHECK_INTERVAL_LABELS[value as DiskCheckIntervalOption] || String(value)
                    }
                    onValueChange={(value) => {
                      if (editorInputDisabled || value === null) {
                        return;
                      }
                      updateFormField(
                        "diskCheckIntervalSec",
                        normalizeDiskCheckIntervalInput(Number(value)),
                      );
                    }}
                    disabled={editorInputDisabled}
                  >
                    <Select.Option value="86400">1 天</Select.Option>
                    <Select.Option value="604800">1 周</Select.Option>
                    <Select.Option value="2592000">1 个月</Select.Option>
                  </Select>
                </AdminKVField>
                <AdminKVField label="带宽（Mbps）" htmlFor="node-net-speed">
                  <Input
                    id="node-net-speed"
                    name="node-net-speed"
                    aria-label="带宽（Mbps）"
                    className="data-text w-full"
                    type="number"
                    min={0}
                    autoComplete="off"
                    value={form.netSpeedMbps}
                    disabled={editorInputDisabled}
                    onChange={(event) => updateFormField("netSpeedMbps", event.target.value)}
                    placeholder="1000"
                  />
                </AdminKVField>
                {/* A-01 步骤 3：原「生命周期与告警」卡的两个前台显示开关移到本卡末尾（字段 id 不变）。 */}
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <div className="flex h-9 items-center justify-between gap-2.5 rounded-lg border border-kumo-line bg-kumo-base px-3">
                    <Label
                      htmlFor="node-visible-cr"
                      className="cursor-pointer truncate text-[13px] font-medium text-kumo-default"
                    >
                      在 C&R 视图显示
                    </Label>
                    <Switch
                      id="node-visible-cr"
                      aria-label="在 C&R 视图显示"
                      size="sm"
                      checked={form.visibleInCR}
                      disabled={editorBusy || sourceConflict}
                      onCheckedChange={(checked: boolean) => {
                        if (editorBusy || sourceConflict) {
                          return;
                        }
                        updateFormField("visibleInCR", Boolean(checked));
                      }}
                    />
                  </div>
                  <div className="flex h-9 items-center justify-between gap-2.5 rounded-lg border border-kumo-line bg-kumo-base px-3">
                    <Label
                      htmlFor="node-visible-all"
                      className="cursor-pointer truncate text-[13px] font-medium text-kumo-default"
                    >
                      在 ALL 视图显示
                    </Label>
                    <Switch
                      id="node-visible-all"
                      aria-label="在 ALL 视图显示"
                      size="sm"
                      checked={form.visibleInAll}
                      disabled={editorBusy || sourceConflict}
                      onCheckedChange={(checked: boolean) => {
                        if (editorBusy || sourceConflict) {
                          return;
                        }
                        updateFormField("visibleInAll", Boolean(checked));
                      }}
                    />
                  </div>
                </div>
              </div>
            </section>

            <section>
              <h3 className={adminDrawerSectionTitleClass}>
                探测下发策略
              </h3>
              <p className={adminHelpTextClass}>
                {`已选 ${testDraftState.summary.selected} 个探测目标。${
                  testDraftState.summary.tcpCustom > 0
                    ? ` 其中 ${testDraftState.summary.tcpCustom} 个 TCP 目标使用了自定义间隔。`
                    : ""
                }`}
              </p>
              {!catalogLoaded ? (
                <p className="text-sm text-kumo-subtle">
                  设置数据未加载，保存不会改动本节点已下发的探测项，请刷新后重试。
                </p>
              ) : testCatalog.length === 0 ? (
                <p className="text-sm text-kumo-subtle">请先在“探测设置”页配置探测目标。</p>
              ) : (
                <div>
                  {testDraftState.items.map((entry) => {
                    const { item, itemId, active, isTCP, intervalValue, defaultIntervalSec } =
                      entry;
                    const host = item.host || "--";
                    const endpoint = item.port ? `${host}:${item.port}` : host;
                    // O-01：范围下发的目录项——勾选 + 禁用；间隔输入可编辑
                    //（编辑即写入手动选择，active 变 true 后复选框恢复可操作）。
                    const scoped = itemId ? scopedTestIdSet.has(itemId) : false;
                    const scopedOnly = scoped && !active;
                    const probeName = item.name || host || "未命名探测目标";
                    return (
                      <div
                        key={item.id || endpoint}
                        className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-kumo-hairline py-2.5 last:border-b-0"
                      >
                        <div className="min-w-0 flex-1">
                          <Checkbox
                            checked={active || scoped}
                            disabled={!itemId || editorInputDisabled || scopedOnly}
                            onCheckedChange={() => handleToggleTest(entry)}
                            label={
                              <span className="flex min-w-0 flex-wrap items-baseline gap-x-2">
                                <span
                                  className="text-sm font-medium text-kumo-default"
                                  data-admin-i18n-skip={item.name || item.host ? true : undefined}
                                >
                                  {probeName}
                                </span>
                                <span
                                  className="data-text truncate text-xs text-kumo-subtle"
                                  data-admin-i18n-skip=""
                                >
                                  {endpoint}
                                </span>
                              </span>
                            }
                          />
                        </div>
                        <Badge variant="secondary">{isTCP ? "TCP" : "ICMP"}</Badge>
                        {scopedOnly ? (
                          <Badge variant="outline">来自探测设置</Badge>
                        ) : null}
                        {/* F2：icmp 也可配置间隔；目录条目未设间隔时提示「持续」。 */}
                        <span className="flex items-center gap-1.5">
                          <Input
                            name={itemId ? `probe-interval-${itemId}` : "probe-interval"}
                            aria-label={`${probeName} 探测间隔（秒）`}
                            className="w-20 px-2.5 text-center tabular-nums"
                            type="number"
                            min={0}
                            max={MAX_TCP_INTERVAL}
                            autoComplete="off"
                            disabled={(!active && !scoped) || !itemId || editorInputDisabled}
                            value={intervalValue}
                            onChange={(event) =>
                              handleTestIntervalChange(itemId, event.target.value)
                            }
                            placeholder={
                              !isTCP && defaultIntervalSec <= 0
                                ? "持续"
                                : String(defaultIntervalSec)
                            }
                          />
                          <span className="text-xs text-kumo-subtle">秒</span>
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* A-01 步骤 3：「到期时间」卡（替代原「生命周期与告警」）。 */}
            <section>
              <h3 className={adminDrawerSectionTitleClass}>
                到期时间
              </h3>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <AdminKVField label="截止时间" htmlFor="node-expire-at">
                    <div className="flex w-full items-center gap-1.5">
                      <Input
                        id="node-expire-at"
                        name="node-expire-at"
                        aria-label="截止时间"
                        className="w-full"
                        type="datetime-local"
                        autoComplete="off"
                        value={form.expireAt}
                        disabled={editorInputDisabled}
                        onChange={(event) => updateFormField("expireAt", event.target.value)}
                      />
                      {form.expireAt ? (
                        <Button
                          type="button"
                          variant="ghost"
                          size="base"
                          className="shrink-0 whitespace-nowrap px-2 text-[13px] text-kumo-subtle hover:text-kumo-default"
                          disabled={editorInputDisabled}
                          onClick={() => updateFormField("expireAt", "")}
                        >
                          清除
                        </Button>
                      ) : null}
                    </div>
                  </AdminKVField>
                </div>
                <div>
                  <AdminKVField label="续费周期" htmlFor="node-renew-plan">
                    <Select
                      id="node-renew-plan"
                      aria-label="续费周期"
                      className="w-full"
                      value={form.renewPlan}
                      renderValue={(value) =>
                        RENEW_PLAN_LABELS[value as RenewPlan] || String(value)
                      }
                      onValueChange={(value) => {
                        if (editorInputDisabled || value === null) {
                          return;
                        }
                        updateFormField("renewPlan", value as RenewPlan);
                      }}
                      disabled={!hasExpireAt || editorInputDisabled}
                    >
                      <Select.Option value="none">不续费</Select.Option>
                      <Select.Option value="month">每月</Select.Option>
                      <Select.Option value="quarter">每季</Select.Option>
                      <Select.Option value="half">每半年</Select.Option>
                      <Select.Option value="year">每年</Select.Option>
                    </Select>
                  </AdminKVField>
                </div>
              </div>
            </section>

            {/* A-01 步骤 3：「告警」卡（替代原「告警规则」卡与「接收告警」字段）。
                规则操作只改草稿，随「保存配置」一次提交（D-08）。 */}
            <section>
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h3 className={adminDrawerSectionTitleClass}>告警设置</h3>
                  <p className="text-[13px] text-kumo-subtle">关闭后此节点不再触发任何告警</p>
                </div>
                <Switch
                  aria-label="接收告警"
                  size="base"
                  checked={form.alertEnabled}
                  disabled={editorInputDisabled}
                  onCheckedChange={(checked: boolean) => {
                    if (editorInputDisabled) {
                      return;
                    }
                    updateFormField("alertEnabled", Boolean(checked));
                  }}
                />
              </div>
              {settings === null ? (
                <p className="mt-3 text-sm text-kumo-subtle">设置数据未加载，无法查看告警规则。</p>
              ) : (
                <>
                  <div className={cn("mt-1.5", !form.alertEnabled && "opacity-50")}>
                    {nodeOnlyRules.length === 0 ? (
                      <p className="py-2.5 text-sm text-kumo-subtle">此节点暂无专属规则</p>
                    ) : (
                      nodeOnlyRules.map((rule) => {
                        const ruleDisabled = rule.enabled === false;
                        return (
                          <div
                            key={rule.id || ruleConditionText(rule)}
                            className={cn(
                              "flex items-center gap-2 border-b border-kumo-hairline py-2.5 last:border-b-0",
                              ruleDisabled && "opacity-50",
                            )}
                          >
                            <span className="min-w-0 flex-1">
                              <span
                                className="block truncate text-sm font-medium text-kumo-default"
                                data-admin-i18n-skip={
                                  rule.metric !== OFFLINE_ALERT_RULE_ID && rule.name.trim()
                                    ? true
                                    : undefined
                                }
                              >
                                {rule.name.trim() ||
                                  (rule.metric === OFFLINE_ALERT_RULE_ID ? "节点离线" : "未命名规则")}
                              </span>
                              <span className="block truncate text-[13px] text-kumo-subtle">
                                {ruleConditionText(rule)}
                              </span>
                            </span>
                            <Dialog.Root role="alertdialog">
                              <Dialog.Trigger
                                render={(props) => (
                                  <Button
                                    {...props}
                                    type="button"
                                    variant="ghost"
                                    shape="circle"
                                    size="sm"
                                    icon={TrashIcon}
                                    aria-label="删除规则"
                                    className="shrink-0 text-kumo-subtle hover:bg-kumo-danger-tint hover:text-kumo-danger"
                                    disabled={editorInputDisabled || !form.alertEnabled}
                                  />
                                )}
                              />
                              <Dialog className="z-[60] p-6">
                                <Dialog.Title className="text-base font-semibold text-kumo-default">
                                  {`删除规则『${rule.name.trim() || (rule.metric === OFFLINE_ALERT_RULE_ID ? "节点离线" : "未命名规则")}』？此规则只作用于本节点，删除后不可恢复。`}
                                </Dialog.Title>
                                <div className="mt-6 flex items-center justify-end gap-2">
                                  <Dialog.Close
                                    render={(props) => (
                                      <Button variant="secondary" {...props}>
                                        取消
                                      </Button>
                                    )}
                                  />
                                  <Dialog.Close
                                    render={(props) => (
                                      <Button
                                        {...props}
                                        type="button"
                                        variant="destructive"
                                        onClick={(event) => {
                                          removeNodeRuleDraft(rule);
                                          props.onClick?.(event);
                                        }}
                                      >
                                        确认删除
                                      </Button>
                                    )}
                                  />
                                </div>
                              </Dialog>
                            </Dialog.Root>
                            <Switch
                              size="sm"
                              aria-label="启用规则"
                              checked={rule.enabled !== false}
                              disabled={editorInputDisabled || !form.alertEnabled}
                              onCheckedChange={(checked: boolean) =>
                                toggleNodeRuleEnabled(rule, Boolean(checked))
                              }
                            />
                            <Button
                              type="button"
                              variant="ghost"
                              shape="circle"
                              size="sm"
                              icon={CaretRightIcon}
                              aria-label="编辑规则"
                              disabled={editorInputDisabled || !form.alertEnabled}
                              className="shrink-0 text-kumo-subtle hover:text-kumo-default"
                              onClick={(event) => openNodeRuleDrawerForEdit(rule, event.currentTarget)}
                            />
                          </div>
                        );
                      })
                    )}
                  </div>
                  <Button
                    ref={addNodeRuleButtonRef}
                    type="button"
                    variant="secondary"
                    size="base"
                    icon={PlusIcon}
                    className={cn("mt-3", !form.alertEnabled && "opacity-50")}
                    disabled={editorInputDisabled || !form.alertEnabled}
                    onClick={(event) => openNodeRuleDrawerForNew(event.currentTarget)}
                  >
                    为此节点新增规则
                  </Button>
                </>
              )}
            </section>

            {/* A-02 流量配额：本周期用量概览 + 两行输入布局，适配 560px 抽屉不截断标签。 */}
            <section>
              <h3 className={adminDrawerSectionTitleClass}>
                流量配额
              </h3>
              {(() => {
                const usedBytes = Number(editingNode.traffic_used_bytes || 0);
                const limitBytes = Number(editingNode.traffic_limit_bytes || 0);
                const cycleStart = Number(editingNode.traffic_cycle_start || 0);
                const hasUsageInfo = usedBytes > 0 || limitBytes > 0 || cycleStart > 0;
                if (!hasUsageInfo) {
                  return null;
                }
                const ratioPct = limitBytes > 0 ? Math.min(100, Math.max(0, (usedBytes / limitBytes) * 100)) : 0;
                const cycleStartText =
                  cycleStart > 0
                    ? new Date(cycleStart * 1000).toLocaleDateString("zh-CN")
                    : "";
                return (
                  <div className="space-y-2 rounded-lg bg-kumo-recessed px-3.5 py-2.5 ring ring-kumo-hairline">
                    {limitBytes > 0 ? (
                      <AdminMeter
                        label="本周期用量"
                        value={ratioPct}
                        min={0}
                        max={100}
                        customValue={`${formatDecimalBytes(usedBytes)} / ${formatDecimalBytes(limitBytes)} (${ratioPct.toFixed(1)}%)`}
                        trackClassName="h-1.5"
                        indicatorClassName={
                          ratioPct >= 90
                            ? "bg-none bg-kumo-danger"
                            : ratioPct >= 80
                              ? "bg-none bg-kumo-warning"
                              : undefined
                        }
                      />
                    ) : (
                      <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                        <span className="font-medium text-kumo-subtle">本周期用量</span>
                        <span className="data-text text-kumo-default">
                          {formatDecimalBytes(usedBytes)}
                        </span>
                      </div>
                    )}
                    {cycleStartText ? (
                      <p className="text-[11px] text-kumo-subtle">
                        <span>周期起始：</span>
                        <span className="data-text">{cycleStartText}</span>
                      </p>
                    ) : null}
                  </div>
                );
              })()}
              <div className="space-y-3">
                <AdminKVField label="配额" htmlFor="node-traffic-limit">
                  <div className="flex w-full items-center gap-2">
                    <Input
                      id="node-traffic-limit"
                      name="node-traffic-limit"
                      aria-label="配额"
                      className="data-text min-w-0 flex-1"
                      type="number"
                      min={0}
                      step="0.01"
                      inputMode="decimal"
                      autoComplete="off"
                      value={form.trafficLimitValue}
                      disabled={editorInputDisabled}
                      onChange={(event) => updateFormField("trafficLimitValue", event.target.value)}
                      placeholder="不限量"
                    />
                    <Select
                      aria-label="单位"
                      className="w-[84px] shrink-0"
                      value={form.trafficLimitUnit}
                      renderValue={(value) => String(value)}
                      onValueChange={(value) => {
                        if (editorInputDisabled || value === null) {
                          return;
                        }
                        updateFormField("trafficLimitUnit", value as TrafficLimitUnit);
                      }}
                      disabled={editorInputDisabled}
                    >
                      {TRAFFIC_UNITS.map((unit) => (
                        <Select.Option key={unit} value={unit}>
                          {unit}
                        </Select.Option>
                      ))}
                    </Select>
                  </div>
                </AdminKVField>
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <AdminKVField label="计算方式" htmlFor="node-traffic-limit-type">
                    <Select
                      id="node-traffic-limit-type"
                      aria-label="计算方式"
                      className="w-full"
                      value={form.trafficLimitType}
                      renderValue={(value) =>
                        TRAFFIC_LIMIT_TYPE_LABELS[value as "sum" | "max" | "up" | "down"] ||
                        String(value)
                      }
                      onValueChange={(value) => {
                        if (editorInputDisabled || value === null) {
                          return;
                        }
                        updateFormField("trafficLimitType", normalizeTrafficLimitTypeInput(String(value)));
                      }}
                      disabled={quotaEmpty || editorInputDisabled}
                    >
                      <Select.Option value="sum">上下行合计</Select.Option>
                      <Select.Option value="max">取较大值</Select.Option>
                      <Select.Option value="up">仅上行</Select.Option>
                      <Select.Option value="down">仅下行</Select.Option>
                    </Select>
                  </AdminKVField>
                  <AdminKVField label="重置日" htmlFor="node-traffic-reset-day">
                    <Select
                      id="node-traffic-reset-day"
                      aria-label="重置日"
                      className="w-full"
                      value={form.trafficResetDay}
                      renderValue={(value) => `每月 ${value} 日`}
                      onValueChange={(value) => {
                        if (editorInputDisabled || value === null) {
                          return;
                        }
                        updateFormField("trafficResetDay", String(value));
                      }}
                      disabled={quotaEmpty || editorInputDisabled}
                    >
                      {Array.from({ length: 31 }, (_, index) => index + 1).map((day) => (
                        <Select.Option key={day} value={String(day)}>
                          {`每月 ${day} 日`}
                        </Select.Option>
                      ))}
                    </Select>
                  </AdminKVField>
                </div>
              </div>
            </section>

            <section>
              <h3 className={adminDrawerSectionTitleClass}>
                分组与标签
              </h3>
              {groupCatalog.length === 0 ? (
                <p className="text-sm text-kumo-subtle">当前还没有分组树，请先在“分组管理”页维护结构。</p>
              ) : (
                <DropdownMenu>
                  <DropdownMenu.Trigger
                    render={
                      <Button
                        id="node-group-selection-trigger"
                        type="button"
                        variant="secondary"
                        className="w-full justify-between bg-kumo-control font-normal"
                        disabled={editorInputDisabled}
                      >
                        <span
                          className={cn(
                            "truncate",
                            selectedGroupCount === 0
                              ? "text-kumo-placeholder"
                              : "text-kumo-default",
                          )}
                          data-admin-i18n-skip={selectedGroupCount === 1 ? true : undefined}
                        >
                          {selectedGroupState.label}
                        </span>
                        <CaretUpDownIcon className="ml-2 size-4 shrink-0 text-kumo-subtle" aria-hidden="true" />
                      </Button>
                    }
                  />
                  <DropdownMenu.Content
                    align="start"
                    sideOffset={8}
                    style={{ zIndex: 60 }}
                    className="w-[min(26rem,calc(100vw-3rem))] p-2"
                  >
                    <div className="border-b border-kumo-hairline px-2 pb-2 text-xs leading-5 text-kumo-subtle">
                      点击分组或其下方标签即可选择；同一分组下会在分组与标签之间互斥。
                    </div>
                    <div className="cm-thin-scroll mt-2 max-h-[22rem] space-y-2 overflow-y-auto pr-1">
                      {groupCatalog.map((item) => {
                        const currentSelection = selectedGroupState.stats.get(item.group);
                        const groupSelected = currentSelection?.groupSelected || false;
                        const tagSelectedCount = currentSelection?.selectedTags.size || 0;
                        return (
                          <div
                            key={item.group}
                            className="rounded-lg border border-kumo-hairline bg-kumo-recessed p-2"
                          >
                            <DropdownMenu.CheckboxItem
                              checked={groupSelected}
                              closeOnClick={false}
                              disabled={editorInputDisabled}
                              className={cn(
                                "w-full cursor-pointer justify-between gap-2 rounded-md py-2 pr-2.5 pl-8 text-left text-sm font-medium transition-colors",
                                groupSelected
                                  ? "bg-kumo-brand text-white focus:text-white data-highlighted:bg-kumo-brand-hover data-highlighted:text-white"
                                  : "text-kumo-default",
                              )}
                              onCheckedChange={() => handleToggleGroupSelection(item.group)}
                            >
                              <span className="flex min-w-0 items-center gap-2">
                                <TreeStructureIcon className="size-4 shrink-0" aria-hidden="true" />
                                <span className="truncate" data-admin-i18n-skip="">
                                  {item.group}
                                </span>
                              </span>
                              {tagSelectedCount > 0 ? (
                                <span
                                  className={cn(
                                    "data-text shrink-0 rounded-full px-2 py-0.5 text-[11px]",
                                    groupSelected
                                      ? "bg-white/20 text-white"
                                      : "bg-kumo-base text-kumo-subtle ring ring-kumo-hairline",
                                  )}
                                >
                                  {`${tagSelectedCount} 个标签`}
                                </span>
                              ) : null}
                            </DropdownMenu.CheckboxItem>
                            {item.tags.length > 0 ? (
                              <div className="cm-gap-bridge-y mt-2 ml-4 flex flex-col gap-1 border-l border-kumo-hairline pl-2 [--cm-gap:0.25rem]">
                                {item.tags.map((tag) => {
                                  const value = `${item.group}:${tag}`;
                                  const tagSelected =
                                    currentSelection?.selectedTags.has(tag) || false;
                                  return (
                                    <DropdownMenu.CheckboxItem
                                      key={value}
                                      checked={tagSelected}
                                      closeOnClick={false}
                                      disabled={editorInputDisabled}
                                      className={cn(
                                        "w-full cursor-pointer justify-between gap-2 rounded-md py-2 pr-2.5 pl-8 text-left text-sm transition-colors",
                                        tagSelected
                                          ? "bg-kumo-brand text-white focus:text-white data-highlighted:bg-kumo-brand-hover data-highlighted:text-white"
                                          : "text-kumo-subtle hover:text-kumo-default",
                                      )}
                                      onCheckedChange={() => handleToggleGroupSelection(value)}
                                    >
                                      <span className="truncate" data-admin-i18n-skip="">
                                        {tag}
                                      </span>
                                    </DropdownMenu.CheckboxItem>
                                  );
                                })}
                              </div>
                            ) : (
                              <div className="mt-2 ml-4 border-l border-dashed border-kumo-hairline pl-2 text-xs text-kumo-subtle">
                                暂无标签
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </DropdownMenu.Content>
                </DropdownMenu>
              )}

              {selectedGroupState.items.length > 0 ? (
                <div className="flex flex-wrap gap-2">
                  {selectedGroupState.items.map((item) => (
                    <button
                      key={item.value}
                      type="button"
                      aria-label={`移除 ${item.label}`}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-kumo-line bg-kumo-base px-2.5 py-1 text-xs font-medium text-kumo-default transition-colors hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand focus-visible:outline-none disabled:pointer-events-none disabled:opacity-50"
                      disabled={editorInputDisabled}
                      onClick={() => handleRemoveGroupSelection(item.value)}
                    >
                      <span data-admin-i18n-skip="">{item.label}</span>
                      <XIcon className="size-3 text-kumo-subtle" aria-hidden="true" />
                    </button>
                  ))}
                </div>
              ) : null}
            </section>
          </>
        ) : null}
      </AdminDrawer>

      {/* A-01 步骤 3：共享规则抽屉。新增时预设 scope={mode:"include",
          nodes:[本节点]}；「完成」只写回规则草稿（D-08），随「保存配置」提交；
          「仅此节点」规则在抽屉内也提供删除。 */}
      {nodeRuleForm ? (() => {
        const isNewNodeRule = !(nodeRules ?? []).some((item) => item.id === nodeRuleForm.id);
        return (
          <AlertRuleDrawer
            open
            rule={nodeRuleForm}
            isNew={isNewNodeRule}
            nodes={nodes}
            groupTree={settings?.group_tree || []}
            channels={settings?.notify_channels || []}
            probes={testCatalog}
            onDone={handleNodeRuleDone}
            lockedNodeId={editingNodeId}
            onDelete={
              !isNewNodeRule &&
              nodeRuleForm.metric !== OFFLINE_ALERT_RULE_ID &&
              editingNodeId &&
              isNodeOnlyRule(nodeRuleForm, editingNodeId)
                ? () => removeNodeRuleDraft(nodeRuleForm)
                : undefined
            }
            onDirtyChange={setNodeRuleDrawerDirty}
            onClose={closeNodeRuleDrawer}
          />
        );
      })() : null}
    </div>
  );
}
