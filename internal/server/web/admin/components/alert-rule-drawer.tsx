import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  Banner,
  Button,
  DropdownMenu,
  Input,
  LayerCard,
  Select,
  Switch,
  Table,
} from "@cloudflare/kumo";
import { CaretUpDownIcon, TrashIcon } from "@phosphor-icons/react";
import { toast } from "@/lib/kumo-toast";
import { AdminDrawer } from "@/components/admin-drawer";
import { adminStatusBadgeClass } from "@/components/admin-data-table";
import {
  AdminGroupedFieldRow,
  AdminGroupedSwitchRow,
} from "@/components/admin-section-panel";
import { useAsyncAction } from "@/lib/admin-hooks";
import { previewAlertRule } from "@/lib/admin-api";
import { cn } from "@/lib/utils";
import {
  adminDrawerSectionTitleClass,
  adminFieldErrorClass,
} from "@/lib/admin-ui";
import { flattenGroupTree, resolveNodeId, resolveNodeName } from "@/lib/admin-format";
import type {
  AlertRulePreviewItem,
  GroupNode,
  NodeView,
  NotifyChannel,
  TestCatalogItem,
} from "@/lib/admin-types";
import {
  ALERT_METRIC_GROUP_LABELS,
  ALERT_METRIC_SPECS,
  OFFLINE_ALERT_RULE_ID,
  alertMetricLabel,
  alertMetricSpec,
  buildRulePayload,
  copyRuleDraft,
  formatRulePreviewValue,
  ruleAlertRatioPct,
  ruleConditionText,
  ruleDurationChoices,
  ruleDurationLabel,
  ruleRecoverRatioPct,
  validateRuleDraft,
  type AlertRuleDraft,
} from "@/lib/alert-rules";

// =====================================================================
// A-01 步骤 1：共享规则抽屉（从 NotificationAlert.tsx 原样抽出）。
// 基础 / 范围 / 通知三张分组卡 + 底部「删除 → 模拟评估 → 完成」+ 模拟评估
// 结果表。「完成」只通过 onDone 回写草稿，真正保存由页面决定；onDelete 不传
// 则不显示删除按钮（内置 offline 规则不传）。
// =====================================================================

export type AlertRuleDrawerProps = {
  open: boolean;
  rule: AlertRuleDraft; // 编辑对象（新建时为预设草稿）
  isNew: boolean;
  nodes: NodeView[];
  groupTree: GroupNode[];
  channels: NotifyChannel[];
  probes: TestCatalogItem[];
  onDone: (draft: AlertRuleDraft) => void; // 「完成」：只回写草稿
  onDelete?: () => void; // 不传则不显示删除（offline 规则不传）
  onClose: () => void;
  onDirtyChange?: (dirty: boolean) => void;
  lockedNodeId?: string; // 传入时表示「节点抽屉内编辑仅此节点规则」
  initialErrors?: Record<string, string>; // 页面级保存校验失败自动打开抽屉时注入错误文案
};

// 渠道类型中文标签（与 NotificationAlert 的 CHANNEL_TYPE_META.label 同一份）。
const CHANNEL_TYPE_LABELS: Record<string, string> = {
  telegram: "Telegram",
  feishu: "飞书",
  bark: "Bark",
  slack: "Slack",
  dingtalk: "钉钉",
  wecom: "企业微信",
  email: "邮件",
};

function channelDisplayName(channel: NotifyChannel): string {
  const name = channel.name?.trim();
  return name || CHANNEL_TYPE_LABELS[channel.type || ""] || channel.type || "";
}

// 抽屉内通用多选（范围节点 / 分组标签、通知渠道）：DropdownMenu + 勾选项，
// 触发按钮显示摘要，无选择时显示占位文案。
// O-01：从本模块抽出为共享「范围选择」子组件（导出）——探测设置抽屉的
// 「下发范围」多选器复用同一实现；组件本体与规则抽屉内的用法不变。
export function RuleMultiSelect({
  id,
  summary,
  emptyText,
  options,
  selected,
  onToggle,
  disabled,
}: {
  id: string;
  summary: string;
  emptyText: string;
  options: Array<{ value: string; label: ReactNode; indent?: boolean }>;
  selected: string[];
  onToggle: (value: string, checked: boolean) => void;
  disabled?: boolean;
}) {
  const hasSelection = selected.length > 0;
  return (
    <DropdownMenu>
      <DropdownMenu.Trigger
        render={
          <Button
            id={id}
            type="button"
            variant="outline"
            disabled={disabled}
            className="w-full justify-between gap-2 bg-kumo-control text-left text-sm font-normal text-kumo-default shadow-none hover:bg-kumo-control"
          >
            <span className={cn("truncate", !hasSelection && "text-kumo-placeholder")}>
              {hasSelection ? summary : emptyText}
            </span>
            <CaretUpDownIcon aria-hidden="true" className="h-4 w-4 shrink-0 text-kumo-subtle" />
          </Button>
        }
      />
      <DropdownMenu.Content align="end" className="w-[min(20rem,calc(100vw-3rem))]">
        {options.length === 0 ? (
          <p className="px-2 py-3 text-center text-xs text-kumo-subtle">{emptyText}</p>
        ) : (
          <div className="max-h-64 overflow-y-auto p-1">
            {options.map((option) => (
              <DropdownMenu.CheckboxItem
                key={option.value}
                checked={selected.includes(option.value)}
                closeOnClick={false}
                onCheckedChange={(checked) => onToggle(option.value, Boolean(checked))}
                className={cn("text-sm", option.indent && "pl-10")}
              >
                {option.label}
              </DropdownMenu.CheckboxItem>
            ))}
          </div>
        )}
      </DropdownMenu.Content>
    </DropdownMenu>
  );
}

// 扁平抽屉内分组行：去掉卡片内边距与左侧缩进，令标签、控件与分隔线同 section 标题左对齐。
const drawerGroupedRowClass = "px-0 [&:not(:last-child)]:after:left-0";

export function AlertRuleDrawer({
  open,
  rule,
  isNew,
  nodes,
  groupTree,
  channels,
  probes,
  onDone,
  onDelete,
  onClose,
  onDirtyChange,
  lockedNodeId,
  initialErrors,
}: AlertRuleDrawerProps) {
  // 抽屉内的独立编辑副本：「完成」才通过 onDone 写回页面草稿。
  const [form, setForm] = useState<AlertRuleDraft>(() => copyRuleDraft(rule));
  const [baselineSignature, setBaselineSignature] = useState(() => JSON.stringify(copyRuleDraft(rule)));
  const [errors, setErrors] = useState<Record<string, string>>(() => ({ ...(initialErrors || {}) }));
  const [preview, setPreview] = useState<AlertRulePreviewItem[] | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const previewSectionRef = useRef<HTMLElement | null>(null);
  const busy = previewing;
  const runAction = useAsyncAction();

  const initialErrorsKey = JSON.stringify(initialErrors || {});
  const currentFormSignature = useMemo(() => JSON.stringify(form), [form]);
  const isDrawerDirty = open && currentFormSignature !== baselineSignature;

  useEffect(() => {
    onDirtyChange?.(isDrawerDirty);
  }, [isDrawerDirty, onDirtyChange]);

  useEffect(() => () => onDirtyChange?.(false), [onDirtyChange]);

  // 打开（或外部换入新规则）时重建编辑副本，避免外层因 1s 快照重渲染而覆盖未提交的表单输入。
  useEffect(() => {
    if (open) {
      const next = copyRuleDraft(rule);
      setForm(next);
      setBaselineSignature(JSON.stringify(next));
      setPreview(null);
    }
  }, [open, rule]);

  // 承接页面级校验传入的错误提示：仅在 open 或错误内容实际变化时同步。
  useEffect(() => {
    if (open) {
      setErrors({ ...(initialErrors || {}) });
    }
  }, [open, initialErrorsKey]);

  const patchForm = (patch: Partial<AlertRuleDraft>) => {
    setForm((current) => (current ? { ...current, ...patch } : current));
    // 表单变化后上一次「模拟评估」结果已过期。
    setPreview(null);
  };

  const clearErrorField = (field: string) => {
    setErrors((current) => (current[field] ? { ...current, [field]: "" } : current));
  };

  // 抽屉（Sheet portal）挂载可能晚于渲染：双 rAF 后再聚焦校验出错的字段，
  // 仍未挂载时再补一次 120ms 定时重试。
  const focusFieldElement = (elementId: string, attempt = 0) => {
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        const element = document.getElementById(elementId);
        if (element instanceof HTMLElement) {
          element.focus();
          return;
        }
        if (attempt < 1) {
          window.setTimeout(() => focusFieldElement(elementId, attempt + 1), 120);
        }
      });
    });
  };

  // 抽屉内校验失败时的统一呈现：写入错误并聚焦第一个出错字段。
  const applyFormErrors = (nextErrors: Record<string, string>): boolean => {
    const keys = Object.keys(nextErrors);
    if (keys.length === 0) {
      return true;
    }
    setErrors(nextErrors);
    focusFieldElement(`alert-rule-${keys[0]}`);
    return false;
  };

  // 「完成」：只回写页面规则草稿（真正保存由页面决定），随后由页面关闭抽屉。
  // lockedNodeId 有值（节点抽屉内）时强制范围 = 仅此节点，且范围校验不再报错。
  const handleDone = () => {
    if (busy) {
      return;
    }
    const draft: AlertRuleDraft = lockedNodeId
      ? {
          ...form,
          scopeMode: "include",
          scopeNodes: [lockedNodeId],
          scopeGroups: [],
          scopeExclude: [],
        }
      : form;
    const nextErrors = validateRuleDraft(draft);
    // 已删除渠道必须显式取消勾选：保存时后端会拒绝失效引用，不拦在这里只会
    // 到保存才失败。字段错误显示在渠道选择器下方。
    if (missingChannelIds.length > 0) {
      nextErrors.channels = "有渠道已删除，请取消勾选后再保存。";
    }
    if (!applyFormErrors(nextErrors)) {
      return;
    }
    onDone(copyRuleDraft(draft));
  };

  // 「删除」：交由页面从草稿移除。
  const handleDelete = () => {
    if (busy) {
      return;
    }
    onDelete?.();
  };

  // 「模拟评估」：用抽屉当前草稿请求 preview，结果内联显示在抽屉底部。
  const handlePreview = () => {
    if (busy) {
      return;
    }
    const current: AlertRuleDraft = lockedNodeId
      ? {
          ...form,
          scopeMode: "include",
          scopeNodes: [lockedNodeId],
          scopeGroups: [],
          scopeExclude: [],
        }
      : form;
    if (!applyFormErrors(validateRuleDraft(current))) {
      return;
    }
    setErrors({});
    void runAction({
      action: () => previewAlertRule(buildRulePayload(current)),
      fallbackError: "模拟评估失败",
      setBusy: setPreviewing,
      onSuccess: (data) => {
        setPreview(data.results || []);
        requestAnimationFrame(() => {
          previewSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        });
      },
    });
  };

  const spec = alertMetricSpec(form.metric);
  const isOfflineRule = form.metric === OFFLINE_ALERT_RULE_ID;
  const ruleErrors = {
    name: errors.name || "",
    threshold: errors.threshold || "",
    probe: errors.probe || "",
    scope: errors.scope || "",
    channels: errors.channels || "",
  };
  const showOpControl = spec?.kind === "threshold";
  const showThresholdControl =
    !isOfflineRule && (spec?.kind === "threshold" || form.metric === "traffic_quota");
  const showDurationControl = spec?.kind === "threshold";
  const nodeOptions = nodes
    .map((node) => {
      const id = resolveNodeId(node);
      const label = resolveNodeName(node) || id;
      return { value: id, label: <span data-admin-i18n-skip="">{label}</span> };
    })
    .filter((option) => option.value);
  const groupOptions = flattenGroupTree(groupTree || []).flatMap((entry) => [
    { value: entry.group, label: <span data-admin-i18n-skip="">{entry.group}</span> },
    ...entry.tags.map((tag) => ({
      value: `${entry.group}:${tag}`,
      label: <span data-admin-i18n-skip="">{`${entry.group} / ${tag}`}</span>,
      indent: true,
    })),
  ]);
  const selectedChannelIds = Array.from(new Set(form.channelIds));
  const missingChannelIds = selectedChannelIds.filter(
    (id) => !channels.some((channel) => channel.id === id),
  );
  // 停用渠道不参与投递，但已被规则选中的停用渠道必须出现在选项里，否则用户
  // 无法取消勾选（也无法从这里看出它已停用）。
  const selectedDisabledChannels = channels.filter(
    (channel) => !channel.enabled && selectedChannelIds.includes(channel.id || ""),
  );
  const selectableChannels = [
    ...channels.filter((channel) => channel.enabled),
    ...selectedDisabledChannels,
  ];
  const channelOptions: Array<{ value: string; label: ReactNode }> = [
    ...selectableChannels
      .map((channel) => {
        const typeLabel = CHANNEL_TYPE_LABELS[channel.type || ""] || channel.type || "";
        // 自定义名称不参与 DOM 翻译：若整段是字符串，名称里恰好出现
        // “已删除的渠道 · xxx” 会被 i18n 模式误译成缺失渠道。只把名称节点
        // 标记为跳过翻译，类型标签与停用状态仍可翻译。
        return {
          value: channel.id || "",
          label: (
            <>
              <span data-admin-i18n-skip={channel.name?.trim() ? true : undefined}>
                {channelDisplayName(channel)}
              </span>
              {` (`}
              <span>{typeLabel}</span>
              {`)`}
              {channel.enabled ? null : (
                <>
                  <span>{` · `}</span>
                  <span className="text-kumo-warning">已停用</span>
                </>
              )}
            </>
          ),
        };
      })
      .filter((option) => option.value),
    // 已删除的渠道仍作为可取消勾选的选项出现，否则用户无法从规则里移除失效引用。
    ...missingChannelIds.map((id) => ({
      value: id,
      label: `已删除的渠道 · ${id}`,
    })),
  ];
  const probeOptions = (probes || [])
    .map((item) => item.name)
    .filter(Boolean)
    .map((name) => ({ value: name, label: name }));
  const toggleListValue = (list: string[], value: string, checked: boolean) =>
    checked
      ? list.includes(value)
        ? list
        : [...list, value]
      : list.filter((item) => item !== value);

  return (
    <AdminDrawer
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          if (busy) {
            return;
          }
          if (isDrawerDirty) {
            toast.warning("规则有未保存修改，请点击「完成」或「取消」。");
            return;
          }
          onClose();
        }
      }}
      title={
        isOfflineRule ? (
          <span>节点离线</span>
        ) : (
          <span data-admin-i18n-skip={!isNew && form.name.trim() ? true : undefined}>
            {isNew ? "新增规则" : form.name.trim() || "编辑规则"}
          </span>
        )
      }
      description={
        isOfflineRule ? (
          <span>内置规则：条件由「离线判定时间」决定，不可删除。</span>
        ) : isNew ? (
          <span>配置指标阈值、适用范围与通知方式。</span>
        ) : (
          <span className="data-text" data-admin-i18n-skip="">{form.id}</span>
        )
      }
      footer={
        <div className="flex flex-wrap items-center gap-2">
          {!isNew && onDelete ? (
            <Button
              type="button"
              variant="secondary-destructive"
              icon={TrashIcon}
              disabled={busy}
              onClick={handleDelete}
            >
              删除
            </Button>
          ) : null}
          <div className="ml-auto flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={onClose}
            >
              取消
            </Button>
            <Button
              type="button"
              variant="secondary"
              loading={previewing}
              disabled={busy}
              onClick={handlePreview}
            >
              {previewing ? "评估中…" : "模拟评估"}
            </Button>
            <Button
              type="button"
              variant="primary"
              disabled={busy}
              onClick={handleDone}
            >
              完成
            </Button>
          </div>
        </div>
      }
    >
      <section>
        <h3 className={adminDrawerSectionTitleClass}>基础</h3>
        <AdminGroupedFieldRow label="名称" htmlFor="alert-rule-name" className={drawerGroupedRowClass}>
          <div className="w-full space-y-1.5">
            <Input
              id="alert-rule-name"
              name="alert-rule-name"
              aria-label="名称"
              autoComplete="off"
              className={cn(
                "w-full text-sm max-sm:text-base",
                Boolean(ruleErrors.name) && "!ring-kumo-danger",
              )}
              value={form.name}
              placeholder="例如：CPU 使用率过高"
              disabled={busy || isOfflineRule}
              aria-invalid={Boolean(ruleErrors.name)}
              onChange={(event) => {
                patchForm({ name: event.target.value });
                clearErrorField("name");
              }}
            />
            {ruleErrors.name ? (
              <p className={adminFieldErrorClass} aria-live="polite">
                {ruleErrors.name}
              </p>
            ) : null}
          </div>
        </AdminGroupedFieldRow>
        <AdminGroupedFieldRow label="指标" htmlFor="alert-rule-metric" className={drawerGroupedRowClass}>
          <div className="w-full">
            <Select
              id="alert-rule-metric"
              aria-label="指标"
              value={form.metric}
              disabled={busy || isOfflineRule}
              className="w-full text-sm"
              renderValue={(value) => alertMetricLabel(value)}
              onValueChange={(next) => {
                if (next === null || !next) {
                  return;
                }
                const nextSpec = alertMetricSpec(next);
                patchForm({
                  metric: next,
                  threshold: nextSpec?.defaultThreshold ?? "0",
                  probeName: nextSpec?.needsProbe ? form.probeName : "",
                });
                clearErrorField("threshold");
                clearErrorField("probe");
              }}
            >
              {isOfflineRule ? (
                <Select.Option value={OFFLINE_ALERT_RULE_ID} className="text-sm">
                  节点离线
                </Select.Option>
              ) : (
                (["resource", "network", "probe", "lifecycle"] as const).map(
                  (groupID) => (
                    <Select.Group key={groupID}>
                      <Select.GroupLabel className="text-xs">
                        {ALERT_METRIC_GROUP_LABELS[groupID]}
                      </Select.GroupLabel>
                      {ALERT_METRIC_SPECS.filter((item) => item.group === groupID).map(
                        (item) => (
                          <Select.Option key={item.value} value={item.value} className="text-sm">
                            {item.label}
                          </Select.Option>
                        ),
                      )}
                    </Select.Group>
                  ),
                )
              )}
            </Select>
          </div>
        </AdminGroupedFieldRow>
        {spec?.needsProbe ? (
          <AdminGroupedFieldRow label="探测目标" htmlFor="alert-rule-probe" className={drawerGroupedRowClass}>
            <div className="w-full space-y-1.5">
              {probeOptions.length === 0 ? (
                <p className="text-xs leading-relaxed text-kumo-subtle">
                  请先在“探测设置”页配置探测目标。
                </p>
              ) : (
                <Select
                  id="alert-rule-probe"
                  aria-label="探测目标"
                  value={form.probeName}
                  disabled={busy}
                  placeholder="请选择探测目标…"
                  className="w-full text-sm"
                  renderValue={(value) => (
                    <span data-admin-i18n-skip="">{value}</span>
                  )}
                  onValueChange={(next) => {
                    if (next !== null) {
                      patchForm({ probeName: next });
                      clearErrorField("probe");
                    }
                  }}
                >
                  {probeOptions.map((option) => (
                    <Select.Option key={option.value} value={option.value} className="text-sm">
                      <span data-admin-i18n-skip="">{option.label}</span>
                    </Select.Option>
                  ))}
                </Select>
              )}
              {ruleErrors.probe ? (
                <p className={adminFieldErrorClass} aria-live="polite">
                  {ruleErrors.probe}
                </p>
              ) : null}
            </div>
          </AdminGroupedFieldRow>
        ) : null}
        {showThresholdControl ? (
          <AdminGroupedFieldRow label="条件" htmlFor="alert-rule-threshold" className={drawerGroupedRowClass}>
            <div className="flex w-full flex-col gap-1.5 sm:items-end">
              <div className="flex w-full items-center justify-end gap-2">
                {showOpControl ? (
                  <Select
                    aria-label="比较符"
                    value={form.op}
                    disabled={busy}
                    className="w-[76px] text-sm"
                    renderValue={(value) => (value === "lt" ? "<" : ">")}
                    onValueChange={(next) => {
                      if (next !== null) {
                        patchForm({ op: next || "gt" });
                      }
                    }}
                  >
                    <Select.Option value="gt" className="text-sm">&gt;</Select.Option>
                    <Select.Option value="lt" className="text-sm">&lt;</Select.Option>
                  </Select>
                ) : null}
                <Input
                  id="alert-rule-threshold"
                  name="alert-rule-threshold"
                  aria-label="条件"
                  type="number"
                  min={0}
                  step="any"
                  inputMode="decimal"
                  autoComplete="off"
                  className={cn(
                    "w-[96px] text-right text-sm tabular-nums max-sm:text-base",
                    Boolean(ruleErrors.threshold) && "!ring-kumo-danger",
                  )}
                  value={form.threshold}
                  disabled={busy}
                  aria-invalid={Boolean(ruleErrors.threshold)}
                  onChange={(event) => {
                    patchForm({ threshold: event.target.value });
                    clearErrorField("threshold");
                  }}
                />
                <span className="w-12 text-[13px] font-medium text-kumo-subtle">
                  {spec?.unit}
                </span>
              </div>
              {ruleErrors.threshold ? (
                <p className={adminFieldErrorClass} aria-live="polite">
                  {ruleErrors.threshold}
                </p>
              ) : null}
            </div>
          </AdminGroupedFieldRow>
        ) : null}
        {showDurationControl ? (
          <>
            <AdminGroupedFieldRow label="持续时间" htmlFor="alert-rule-duration" className={drawerGroupedRowClass}>
              <div className="w-full">
                <Select
                  id="alert-rule-duration"
                  aria-label="持续时间"
                  value={String(form.durationSec)}
                  disabled={busy}
                  className="w-full text-sm"
                  renderValue={(value) => ruleDurationLabel(Number(value) || 0)}
                  onValueChange={(next) => {
                    if (next !== null) {
                      patchForm({ durationSec: Number(next) || 0 });
                    }
                  }}
                >
                  {ruleDurationChoices().map((option) => (
                    <Select.Option key={option.value} value={option.value} className="text-sm">
                      {option.label}
                    </Select.Option>
                  ))}
                </Select>
              </div>
            </AdminGroupedFieldRow>
            {/* 判定口径说明（P2）：「持续时间」不是“连续越限多久”而是窗口统计，
                告警/恢复用两个不同门槛（滞回），不写清楚会被当成误报或重复通知。 */}
            <p className="mt-1.5 text-xs leading-relaxed text-kumo-subtle">
              {form.durationSec > 0
                ? `窗口内超过 ${ruleAlertRatioPct(form)}% 的时间越限才告警，越限时间降到 ${ruleRecoverRatioPct(form)}% 以下才恢复，避免偶发波动反复通知。`
                : "每次采样即判定"}
            </p>
          </>
        ) : null}
        {form.metric === "expiry" ? (
          <AdminGroupedFieldRow label="条件" className={drawerGroupedRowClass}>
            <span className="text-[13px] text-kumo-subtle">
              {ruleConditionText(form)}
            </span>
          </AdminGroupedFieldRow>
        ) : null}
        {isOfflineRule ? (
          <p className="text-xs leading-relaxed text-kumo-subtle">
            条件与持续时间由「离线判定时间」决定，仅可停用或调整范围与渠道。
          </p>
        ) : null}
      </section>

      {lockedNodeId ? null : (
        <section>
          <h3 className={adminDrawerSectionTitleClass}>范围</h3>
          <AdminGroupedFieldRow label="范围" htmlFor="alert-rule-scope" className={drawerGroupedRowClass}>
            <div className="w-full space-y-1.5">
              <Select
                id="alert-rule-scope"
                aria-label="范围"
                value={form.scopeMode}
                disabled={busy}
                className="w-full text-sm"
                renderValue={(value) => (value === "include" ? "指定范围" : "全部节点")}
                onValueChange={(next) => {
                  if (next !== null) {
                    patchForm({ scopeMode: next === "include" ? "include" : "all" });
                    clearErrorField("scope");
                  }
                }}
              >
                <Select.Option value="all" className="text-sm">全部节点</Select.Option>
                <Select.Option value="include" className="text-sm">指定范围</Select.Option>
              </Select>
              {ruleErrors.scope ? (
                <p className={adminFieldErrorClass} aria-live="polite">
                  {ruleErrors.scope}
                </p>
              ) : null}
            </div>
          </AdminGroupedFieldRow>
          {form.scopeMode === "include" ? (
            <>
              <AdminGroupedFieldRow label="指定节点" htmlFor="alert-rule-scope-nodes" className={drawerGroupedRowClass}>
                <RuleMultiSelect
                  id="alert-rule-scope-nodes"
                  summary={`已选 ${form.scopeNodes.length} 个节点`}
                  emptyText={nodeOptions.length === 0 ? "暂无节点" : "未选择"}
                  options={nodeOptions}
                  selected={form.scopeNodes}
                  disabled={busy}
                  onToggle={(value, checked) => {
                    patchForm({
                      scopeNodes: toggleListValue(form.scopeNodes, value, checked),
                    });
                    clearErrorField("scope");
                  }}
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="指定分组" htmlFor="alert-rule-scope-groups" className={drawerGroupedRowClass}>
                <RuleMultiSelect
                  id="alert-rule-scope-groups"
                  summary={`已选 ${form.scopeGroups.length} 项`}
                  emptyText={groupOptions.length === 0 ? "暂无分组" : "未选择"}
                  options={groupOptions}
                  selected={form.scopeGroups}
                  disabled={busy}
                  onToggle={(value, checked) => {
                    patchForm({
                      scopeGroups: toggleListValue(form.scopeGroups, value, checked),
                    });
                    clearErrorField("scope");
                  }}
                />
              </AdminGroupedFieldRow>
            </>
          ) : null}
          <AdminGroupedFieldRow label="排除节点" htmlFor="alert-rule-scope-exclude" className={drawerGroupedRowClass}>
            <RuleMultiSelect
              id="alert-rule-scope-exclude"
              summary={`已选 ${form.scopeExclude.length} 个节点`}
              emptyText={nodeOptions.length === 0 ? "暂无节点" : "未选择"}
              options={nodeOptions}
              selected={form.scopeExclude}
              disabled={busy}
              onToggle={(value, checked) =>
                patchForm({
                  scopeExclude: toggleListValue(form.scopeExclude, value, checked),
                })
              }
            />
          </AdminGroupedFieldRow>
        </section>
      )}

      <section>
        <h3 className={adminDrawerSectionTitleClass}>通知</h3>
        <AdminGroupedFieldRow
          label="渠道"
          htmlFor="alert-rule-channels"
          hint="留空 = 全部已启用渠道。"
          className={drawerGroupedRowClass}
        >
          <RuleMultiSelect
            id="alert-rule-channels"
            summary={`已选 ${selectedChannelIds.length} 项`}
            emptyText="全部已启用渠道"
            options={channelOptions}
            selected={form.channelIds}
            disabled={busy}
            onToggle={(value, checked) => {
              patchForm({
                channelIds: toggleListValue(form.channelIds, value, checked),
              });
              clearErrorField("channels");
            }}
          />
          {ruleErrors.channels ? (
            <p className={adminFieldErrorClass} aria-live="polite">
              {ruleErrors.channels}
            </p>
          ) : null}
          {selectedDisabledChannels.length > 0 ? (
            <p className="mt-1.5 text-[12px] leading-relaxed text-kumo-subtle" role="status">
              已停用的渠道不会收到通知。
            </p>
          ) : null}
        </AdminGroupedFieldRow>
        <AdminGroupedSwitchRow
          label="恢复时通知"
          htmlFor="alert-rule-notify-recover"
          hint="指标恢复正常时发送恢复通知。"
          className={drawerGroupedRowClass}
        >
          <Switch
            id="alert-rule-notify-recover"
            aria-label="恢复时通知"
            size="base"
            checked={form.notifyRecover}
            disabled={busy || isOfflineRule}
            onCheckedChange={(checked) =>
              patchForm({ notifyRecover: Boolean(checked) })
            }
          />
        </AdminGroupedSwitchRow>
        <AdminGroupedFieldRow label="重复提醒" htmlFor="alert-rule-repeat" className={drawerGroupedRowClass}>
          <div className="w-full">
            <Select
              id="alert-rule-repeat"
              aria-label="重复提醒"
              value={form.repeat}
              disabled={busy || isOfflineRule}
              className="w-full text-sm"
              renderValue={(value) => (value === "backoff" ? "递增间隔重复" : "仅一次")}
              onValueChange={(next) => {
                if (next !== null) {
                  patchForm({ repeat: next === "backoff" ? "backoff" : "once" });
                }
              }}
            >
              <Select.Option value="once" className="text-sm">仅一次</Select.Option>
              <Select.Option value="backoff" className="text-sm">递增间隔重复</Select.Option>
            </Select>
          </div>
        </AdminGroupedFieldRow>
      </section>

      {preview !== null ? (
        // 「模拟评估」结果：内联表格（节点 | 当前值 | 状态），自动滚入视野并汇总告警数。
        <section ref={previewSectionRef}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className={adminDrawerSectionTitleClass}>模拟评估</h3>
            {preview.length > 0 ? (
              <span className="flex items-center gap-2 text-xs tabular-nums">
                <span className="font-medium text-kumo-danger">
                  {`告警 ${preview.filter((item) => item.state === "fail").length}`}
                </span>
                <span aria-hidden="true" className="text-kumo-subtle">·</span>
                <span className="font-medium text-kumo-success">
                  {`正常 ${preview.filter((item) => item.state === "pass").length}`}
                </span>
              </span>
            ) : null}
          </div>
          {preview.length === 0 ? (
            <Banner variant="secondary" size="sm">
              没有适用节点。
            </Banner>
          ) : (
            <LayerCard className="overflow-hidden p-0">
              <Table className="w-full text-[13px]">
                <Table.Header>
                  <Table.Row className="even:bg-transparent">
                    <Table.Head className="px-3 py-2 text-xs font-medium text-kumo-subtle">节点</Table.Head>
                    <Table.Head className="px-3 py-2 text-xs font-medium text-kumo-subtle">当前值</Table.Head>
                    <Table.Head className="px-3 py-2 text-xs font-medium text-kumo-subtle">状态</Table.Head>
                  </Table.Row>
                </Table.Header>
                <Table.Body>
                  {preview.map((item) => (
                    <Table.Row key={item.node_id} className="border-t border-kumo-hairline">
                      <Table.Cell
                        className="px-3 py-2 text-kumo-default"
                        data-admin-i18n-skip={true}
                      >
                        {item.name || item.node_id}
                      </Table.Cell>
                      <Table.Cell className="data-text px-3 py-2 text-kumo-subtle">
                        {formatRulePreviewValue(form.metric, item.value)}
                      </Table.Cell>
                      <Table.Cell className="px-3 py-2">
                        {item.state === "fail" ? (
                          <span className={adminStatusBadgeClass("danger")}>告警</span>
                        ) : item.state === "pass" ? (
                          <span className={adminStatusBadgeClass("ok")}>正常</span>
                        ) : (
                          <span className="text-kumo-subtle">未知</span>
                        )}
                      </Table.Cell>
                    </Table.Row>
                  ))}
                </Table.Body>
              </Table>
            </LayerCard>
          )}
        </section>
      ) : null}
    </AdminDrawer>
  );
}
