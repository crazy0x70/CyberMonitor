import { useEffect, useMemo, useState, type ChangeEvent, type ComponentType, type ReactNode } from "react";
import {
  Badge,
  Banner,
  Button,
  Dialog,
  DropdownMenu,
  Input,
  LayerCard,
  Select,
  Switch,
} from "@cloudflare/kumo";
import {
  BellIcon,
  CaretRightIcon,
  EnvelopeSimpleIcon,
  HashIcon,
  PaperPlaneTiltIcon,
  PlusIcon,
  TrashIcon,
  WarningIcon,
} from "@phosphor-icons/react";
import { AdminPageHeader } from "@/components/admin-page-header";
import { AdminPanel } from "@/components/admin-panel";
import {
  AdminGroupedCard,
  AdminGroupedFieldRow,
  AdminGroupedSwitchRow,
  AdminSectionPanel,
  adminGroupedCardRowClass,
} from "@/components/admin-section-panel";
import { AdminDataTable, adminStatusBadgeClass } from "@/components/admin-data-table";
import { AdminSaveBar } from "@/components/admin-save-bar";
import { AdminDrawer } from "@/components/admin-drawer";
import { AdminEmptyState } from "@/components/admin-empty-state";
import { SensitiveInput } from "@/components/sensitive-input";
import { AlertRuleDrawer } from "@/components/alert-rule-drawer";
import {
  BarkIcon,
  DingtalkIcon,
  FeishuIcon,
  TelegramIcon,
  WecomIcon,
  type BrandIconProps,
} from "@/components/brand-icons";
import {
  draftSignature,
  useAsyncAction,
  useDirtyNotification,
  useDraftReconcile,
} from "@/lib/admin-hooks";
import { testNotifyChannelDraft } from "@/lib/admin-api";
import { getErrorMessage } from "@/lib/admin-format";
import { toast } from "@/lib/kumo-toast";
import { cn } from "@/lib/utils";
import {
  adminDrawerSectionTitleClass,
  adminFieldErrorClass,
  adminNarrowPageShellClass,
  adminSubtleOutlineBadgeClass,
  adminTextButtonClass,
} from "@/lib/admin-ui";
import { adminPageSections, resolveAdminSection } from "@/lib/admin-sections";
import {
  CHANNEL_TYPES,
  CHANNEL_TYPE_LABELS,
  CHANNEL_TYPE_SPECS,
  missingRequiredChannelFields,
  normalizeChannelType,
  validateChannelDraft,
  type ChannelFieldSpec,
  type NotifyChannelType,
} from "@/lib/notify-channels";
import type {
  ChannelTestResult,
  NodeView,
  NotifyChannel,
  SettingsUpdate,
  SettingsView,
} from "@/lib/admin-types";
import {
  DEFAULT_ALERT_RULE_RATIO,
  OFFLINE_ALERT_RULE_ID,
  buildRulePayload,
  copyRuleDraft,
  generateRuleID,
  makeRuleDrafts,
  ruleConditionText,
  ruleScopeText,
  validateRuleDraft,
  type AlertRuleDraft,
} from "@/lib/alert-rules";

// =====================================================================
// F5「渠道设置」分区：多渠道模型（7 种类型）的列表、抽屉与草稿测试。
// 原「Telegram 告警」「飞书告警」两分区（webhook / telegramToken 等平铺字段）已
// 由渠道列表取代；旧字段由后端在加载时迁移为 id "feishu" / "telegram" 的渠道，
// 保存 notify_channels 后旧字段由服务端双向同步（红线：旧数据必须能加载）。
// =====================================================================

// 字段规格表与必填判定在 lib/notify-channels.ts：页面、告警策略渠道列与配置导入
// 提示共用同一份口径。类型展示元数据（类型名 / 图标）留在本页。

// 类型展示元数据：类型名与图标（A-04：除邮件与 Slack 外均为官方品牌标识）。
// 列表行 32px / 菜单 20px 图标方块，标识占方块 60%。
const CHANNEL_TYPE_META: Record<NotifyChannelType, { label: string; icon: ComponentType<BrandIconProps> }> = {
  telegram: { label: CHANNEL_TYPE_LABELS.telegram, icon: TelegramIcon },
  feishu: { label: CHANNEL_TYPE_LABELS.feishu, icon: FeishuIcon },
  bark: { label: CHANNEL_TYPE_LABELS.bark, icon: BarkIcon },
  slack: { label: CHANNEL_TYPE_LABELS.slack, icon: HashIcon },
  dingtalk: { label: CHANNEL_TYPE_LABELS.dingtalk, icon: DingtalkIcon },
  wecom: { label: CHANNEL_TYPE_LABELS.wecom, icon: WecomIcon },
  email: { label: CHANNEL_TYPE_LABELS.email, icon: EnvelopeSimpleIcon },
};


// =====================================================================
// F4「告警策略」分区：告警规则列表（规则抽屉与元数据已抽到
// components/alert-rule-drawer.tsx / lib/alert-rules.ts，A-01 步骤 1）。
// 规则在抽屉内独立编辑，「完成」只写回本页草稿 rules；真正保存走浮动保存条
// （alert_rules 随 SettingsUpdate 整份下发，内置 offline 规则随列表回传，
// 服务端 normalizeAlertRules 兜底补回）。
// =====================================================================

// 校验字段 key → 所在分区（沿用 alertFieldSectionMap 机制：渠道字段改为
// `${渠道 id}:${字段 key}` 的动态 key，全部映射到 channels 分区；规则字段为
// `rule:${规则 id}:${字段}`，与 offlineMinutes 一样映射到 policy）。侧栏子项红点
// 按 section id 匹配。
const OFFLINE_MINUTES_FIELD = "offlineMinutes";

function alertFieldSectionOf(field: string): string {
  return field === OFFLINE_MINUTES_FIELD || field.startsWith("rule:") ? "policy" : "channels";
}

function channelFieldErrorKey(channelId: string, fieldKey: string) {
  return `${channelId}:${fieldKey}`;
}

// 渠道草稿：config 为可见非敏感字段；secrets 只存本次输入的新值（留空 =
// 保持已存值，由服务端按同 ID 渠道合并）；secretsSet 来自视图（已配置标记）；
// secretsClear（B-08 / D-04）为待清除的可选密钥 key，随保存 / 测试载荷提交。
type ChannelDraft = {
  id: string;
  type: NotifyChannelType;
  name: string;
  enabled: boolean;
  config: Record<string, string>;
  secrets: Record<string, string>;
  secretsSet: Record<string, boolean>;
  secretsClear: string[];
  lastTest: ChannelTestResult | null;
};

type AlertSettingsDraft = {
  offlineMinutes: string;
  channels: ChannelDraft[];
  rules: AlertRuleDraft[];
};

// 逗号分隔列表修剪（摘要统计用）。
function splitConfigList(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

// 新渠道 id："c_" + 10 位随机字母数字，与后端 normalizeNotifyChannels 的生成规则一致。
function generateChannelID(): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const bytes = new Uint8Array(10);
  crypto.getRandomValues(bytes);
  let id = "";
  for (const byte of bytes) {
    id += alphabet[byte % alphabet.length];
  }
  return `c_${id}`;
}

function makeChannelDrafts(settings: SettingsView | null): ChannelDraft[] {
  return (settings?.notify_channels ?? []).map((channel) => ({
    id: channel.id || generateChannelID(),
    type: normalizeChannelType(channel.type),
    name: channel.name || "",
    enabled: Boolean(channel.enabled),
    config: { ...(channel.config || {}) },
    secrets: {},
    secretsSet: { ...(channel.secrets_set || {}) },
    secretsClear: [],
    lastTest: channel.last_test ?? null,
  }));
}

function makeAlertSettingsDraft(settings: SettingsView | null): AlertSettingsDraft {
  return {
    offlineMinutes:
      settings?.alert_offline_sec && settings.alert_offline_sec > 0
        ? String(Math.round(settings.alert_offline_sec / 60))
        : "5",
    channels: makeChannelDrafts(settings),
    rules: makeRuleDrafts(settings),
  };
}

// 脏检测签名：排除 lastTest（行内「测试」会本地回写测试结果，不应触发保存条）。
// secretsClear 参与签名（B-08：标记清除 / 撤销清除都是未保存修改）。
function channelDirtySignature(channel: ChannelDraft): string {
  return JSON.stringify([
    channel.id,
    channel.type,
    channel.name.trim(),
    channel.enabled,
    channel.config,
    channel.secrets,
    [...channel.secretsClear].sort(),
  ]);
}

// 规则签名取保存载荷形态：alert_rule_status 等运行时数据不参与脏检测。
function ruleDirtySignature(rule: AlertRuleDraft): string {
  return JSON.stringify(buildRulePayload(rule));
}

// 草稿整体签名（reconcile 用）：与 channelDirtySignature 保持同一形态，
// 保证保存成功回填后的 absorb 比较与服务端 source 比较落在同一坐标系。
function alertSettingsSignature(draft: AlertSettingsDraft): string {
  return draftSignature([
    draft.offlineMinutes,
    draft.channels.map(channelDirtySignature),
    draft.rules.map(ruleDirtySignature),
  ]);
}

// 列表行摘要：类型名下方「类型名 · 摘要」中的摘要部分（如「2 个会话」「ops@example.com」）。
function channelSummary(channel: ChannelDraft): string {
  switch (channel.type) {
    case "telegram": {
      const count = splitConfigList(channel.config.chat_ids).length;
      return count > 0 ? `${count} 个会话` : "";
    }
    case "email":
      return splitConfigList(channel.config.to)[0] || "";
    case "dingtalk": {
      if (channel.config.at_all === "true") {
        return "@所有人";
      }
      const count = splitConfigList(channel.config.at_mobiles).length;
      return count > 0 ? `@ ${count} 个手机号` : "";
    }
    case "wecom": {
      const count = splitConfigList(channel.config.mentioned_mobiles).length;
      return count > 0 ? `@ ${count} 个手机号` : "";
    }
    default:
      return "";
  }
}

function channelDisplayName(channel: ChannelDraft): string {
  const name = channel.name.trim();
  return name || CHANNEL_TYPE_META[channel.type].label;
}

// 必填项缺失（P1）：必填口径完全来自 lib/notify-channels.ts（与 validateChannelDraft
// 共用同一个判定），不在这里另列规则。缺失字段清单用于列表徽标、横幅与抽屉预填错误。
function channelMissingFields(channel: ChannelDraft): ChannelFieldSpec[] {
  return missingRequiredChannelFields(
    channel.type,
    channel.config,
    channel.secrets,
    channel.secretsSet,
  );
}

// 规则列表 / 删除确认的显示名：空名称按指标给默认文案（内置离线规则固定“节点离线”）。
function ruleDisplayName(rule: AlertRuleDraft): string {
  return (
    rule.name.trim() ||
    (rule.metric === OFFLINE_ALERT_RULE_ID ? "节点离线" : "未命名规则")
  );
}

// 保存载荷：视图/草稿 → 后端 NotifyChannel 更新形态（只带非空值；secrets_set 与
// last_test 为视图专属字段不下发，服务端按 ID 合并保留旧 secret 与已记录的测试结果；
// secrets_clear 为 B-08 的清除标记，服务端合并后丢弃）。
function buildChannelPayload(channel: ChannelDraft): NotifyChannel {
  const payload: NotifyChannel = {
    id: channel.id,
    type: channel.type,
    name: channel.name.trim(),
    enabled: channel.enabled,
    config: {},
    secrets: {},
  };
  for (const group of CHANNEL_TYPE_SPECS[channel.type].groups) {
    for (const field of group.fields) {
      const value = ((field.secret ? channel.secrets[field.key] : channel.config[field.key]) || "").trim();
      if (value) {
        const target = field.secret ? payload.secrets! : payload.config!;
        target[field.key] = value;
      }
    }
  }
  // allow_private 不在 CHANNEL_TYPE_SPECS 字段表中，需显式复制：开启才写 "true"，
  // 关闭不写（服务端保存时整表替换 config，缺键即关闭）。保存与测试推送共用本函数。
  if (channel.config.allow_private === "true") {
    payload.config!.allow_private = "true";
  }
  if (channel.secretsClear.length > 0) {
    payload.secrets_clear = [...channel.secretsClear];
  }
  return payload;
}

// 类型图标方块：原色品牌标识占方块 60%（A-04）。
function ChannelTypeIcon({
  type,
  className,
}: {
  type: NotifyChannelType;
  className?: string;
}) {
  const meta = CHANNEL_TYPE_META[type];
  const Icon = meta.icon;
  return (
    <span
      aria-hidden="true"
      className={cn(
        "flex shrink-0 items-center justify-center rounded-md border border-kumo-hairline bg-kumo-elevated",
        className,
      )}
    >
      <Icon className="h-[60%] w-[60%]" />
    </span>
  );
}

// 列表行状态徽标：正常（LastTest 成功）/ 测试失败（error，hover 经 title 显示
// 错误原文）/ 未测试（中性）。
function ChannelTestStatusBadge({ lastTest }: { lastTest: ChannelTestResult | null }) {
  const tested = lastTest !== null;
  const failed = tested && !lastTest.ok;
  return (
    <span
      title={failed && lastTest.error ? lastTest.error : undefined}
      className="inline-flex shrink-0"
    >
      <Badge
        variant={failed ? "error" : tested ? "success" : "neutral"}
        appearance="dot"
      >
        {failed ? "测试失败" : tested ? "正常" : "未测试"}
      </Badge>
    </span>
  );
}

// 必填项不全的启用渠道（P1）：徽标优先级高于测试状态——缺密钥时「未测试 / 正常」
// 不具有参考意义。title 列出缺少的字段，与抽屉里的必填错误一致。
function ChannelRequiredFieldsBadge({ missing }: { missing: ChannelFieldSpec[] }) {
  return (
    <span
      title={`缺少必填项：${missing.map((field) => field.label).join("、")}`}
      className="inline-flex shrink-0"
    >
      <Badge variant="warning" appearance="dot">
        缺少必填项
      </Badge>
    </span>
  );
}

// 告警页顶部提示横幅（A-14 样式）：未配置渠道 / 渠道缺必填项共用。
function ChannelNoticeBanner({ children }: { children: ReactNode }) {
  return (
    <Banner
      role="status"
      variant="alert"
      icon={<WarningIcon weight="fill" className="h-5 w-5" />}
      className="text-[13px] leading-relaxed"
    >
      <p className="text-[13px] leading-relaxed">{children}</p>
    </Banner>
  );
}

// 横幅里的可点击入口；文案「渠道设置」由 i18n 精确匹配。
function ChannelSettingsLink({ onClick }: { onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="inline rounded-sm font-medium text-kumo-link underline decoration-kumo-link/45 underline-offset-2 transition-colors duration-150 hover:text-kumo-info focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-kumo-brand"
    >
      渠道设置
    </button>
  );
}

// 扁平抽屉内分组行：去掉卡片内边距与左侧缩进，令标签、控件与分隔线同 section 标题左对齐。
const drawerGroupedRowClass = "px-0 [&:not(:last-child)]:after:left-0";

// 规则列表「渠道」列（A-08）：未指定渠道时显示「全部渠道」文字；没有任何启用
// 渠道时显示「无可用渠道」；指定渠道时仍显示渠道类型小图标，最多 3 个
// 加「+N」（channel_ids 为空 = 全部已启用渠道）。
// P1：必填项不全的启用渠道同样不可投递，与停用/删除一样从可用目标中剔出——所选
// 渠道全部缺必填时显示「无可用渠道」。
function RuleChannelIcons({ rule, channels }: { rule: AlertRuleDraft; channels: ChannelDraft[] }) {
  const isUsable = (channel: ChannelDraft) =>
    channel.enabled && channelMissingFields(channel).length === 0;
  const channelIds = Array.from(new Set(rule.channelIds));
  if (channelIds.length === 0) {
    if (channels.every((channel) => !isUsable(channel))) {
      return <span className="text-[13px] text-kumo-warning">无可用渠道</span>;
    }
    return <span className="text-[13px] text-kumo-subtle">全部渠道</span>;
  }
  const resolved = channelIds
    .map((id) => channels.find((channel) => channel.id === id))
    .filter((channel): channel is ChannelDraft => Boolean(channel));
  const missingCount = channelIds.length - resolved.length;
  // 停用或必填不全的渠道不会被投递；只展示可投递渠道作为“可用目标”，其余单独提示。
  const usable = resolved.filter(isUsable);
  const disabledCount = resolved.filter((channel) => !channel.enabled).length;
  const incompleteCount = resolved.filter(
    (channel) => channel.enabled && channelMissingFields(channel).length > 0,
  ).length;

  // 渠道列表非空（上面已处理空列表）时，usable 为空的成因只可能是渠道被删除、
  // 停用和/或必填不全：三个计数覆盖了全部 channelIds，因此下面的分支不需要再兜
  // 一个「—」返回。
  if (usable.length === 0) {
    if (missingCount > 0 && disabledCount === 0 && incompleteCount === 0) {
      return <span className="text-[13px] text-kumo-warning">渠道已删除</span>;
    }
    if (disabledCount > 0 && missingCount === 0 && incompleteCount === 0) {
      return <span className="text-[13px] text-kumo-warning">渠道已停用</span>;
    }
    return <span className="text-[13px] text-kumo-warning">无可用渠道</span>;
  }

  const shown = usable.slice(0, 3);
  const rest = usable.length - shown.length;
  const issueText =
    missingCount > 0 && (disabledCount > 0 || incompleteCount > 0)
      ? "部分渠道不可用"
      : missingCount > 0
        ? "部分渠道已删除"
        : disabledCount > 0 && incompleteCount > 0
          ? "部分渠道不可用"
          : disabledCount > 0
            ? "部分渠道已停用"
            : incompleteCount > 0
              ? "部分渠道缺少必填项"
              : "";
  return (
    <span className="inline-flex items-center gap-1">
      {shown.map((channel) => (
        <ChannelTypeIcon
          key={channel.id}
          type={channel.type}
          className="size-5 [&_svg]:size-3"
        />
      ))}
      {rest > 0 ? (
        <span className="text-[11px] font-semibold text-kumo-subtle">+{rest}</span>
      ) : null}
      {issueText ? (
        <span className="text-[13px] text-kumo-warning">{issueText}</span>
      ) : null}
    </span>
  );
}

export interface NotificationAlertProps {
  settings: SettingsView | null;
  nodes: NodeView[];
  // 当前分区（alerts 页 2 分区之一，由 App 依据 URL 解析后传入）。
  section?: string | null;
  onDirtyChange?: (dirty: boolean) => void;
  saving?: boolean;
  onSave: (payload: SettingsUpdate) => Promise<SettingsView>;
  // 校验定位：目标字段不在当前分区时，先请求 App 切换到目标分区再聚焦。
  onRequestSectionChange?: (section: string) => void;
  // 上报存在校验错误的分区（侧栏子项红点）；传空数组表示全部清除。
  onValidationErrorSectionsChange?: (sections: readonly string[]) => void;
}

export default function NotificationAlert({
  settings,
  nodes,
  section,
  onDirtyChange,
  saving = false,
  onSave,
  onRequestSectionChange,
  onValidationErrorSectionsChange,
}: NotificationAlertProps) {
  const [initialDraft] = useState(() => makeAlertSettingsDraft(settings));
  const [offlineMinutes, setOfflineMinutes] = useState(initialDraft.offlineMinutes);
  const [channels, setChannels] = useState<ChannelDraft[]>(initialDraft.channels);
  const [channelForm, setChannelForm] = useState<ChannelDraft | null>(null);
  const [channelFormBaseline, setChannelFormBaseline] = useState("");
  const [channelFormErrors, setChannelFormErrors] = useState<Record<string, string>>({});
  const [testingChannelId, setTestingChannelId] = useState<string | null>(null);
  // 抽屉内「发送测试」的内联结果（按钮上方显示：成功「已送达 · N ms」/ 失败错误原文）。
  const [drawerTestResult, setDrawerTestResult] = useState<ChannelTestResult | null>(null);
  // F4 规则草稿与抽屉：rules 为本页草稿（含行内启停开关的改动）；ruleForm 是抽屉
  // 当前编辑的规则（表单副本在共享组件内独立维护，「完成」才写回 rules）。
  const [rules, setRules] = useState<AlertRuleDraft[]>(initialDraft.rules);
  // 删除被告警规则引用的渠道前先确认影响；引用关系来自当前规则草稿。
  const [pendingChannelDelete, setPendingChannelDelete] = useState<ChannelDraft | null>(null);
  const pendingChannelReferences = useMemo(
    () =>
      pendingChannelDelete
        ? rules.filter((rule) => rule.channelIds.includes(pendingChannelDelete.id))
        : [],
    [pendingChannelDelete, rules],
  );
  // 删除渠道会同步从规则草稿移除该渠道：channelIds 变空表示“全部已启用渠道”，
  // 其余规则只是不再发送到该渠道，两者影响不同，确认框分开列出。
  const pendingChannelFallbackRules = pendingChannelReferences.filter(
    (rule) => new Set(rule.channelIds).size <= 1,
  );
  const pendingChannelDropRules = pendingChannelReferences.filter(
    (rule) => new Set(rule.channelIds).size > 1,
  );
  const [ruleForm, setRuleForm] = useState<AlertRuleDraft | null>(null);
  const [ruleDrawerDirty, setRuleDrawerDirty] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const isBusy = isSaving || saving || testingChannelId !== null;
  // settings 尚未加载成功时草稿为空，保存会整份覆盖告警配置；settings===null 一律禁止保存。
  const settingsLoaded = settings !== null;
  const currentDraftSignature = draftSignature([
    offlineMinutes,
    channels.map(channelDirtySignature),
    rules.map(ruleDirtySignature),
  ]);

  const isNewChannelForm = Boolean(
    channelForm && !channels.some((channel) => channel.id === channelForm.id),
  );
  const channelDrawerDirty =
    channelForm !== null && channelDirtySignature(channelForm) !== channelFormBaseline;

  const [sourceSignature, absorbSourceSignature, discardDraft] = useDraftReconcile({
    draftSignature: currentDraftSignature,
    nextSourceSignature: alertSettingsSignature(makeAlertSettingsDraft(settings)),
    isBusy: isBusy || ruleDrawerDirty || channelDrawerDirty,
    resetDraft: () => {
      const draft = makeAlertSettingsDraft(settings);
      setOfflineMinutes(draft.offlineMinutes);
      setChannels(draft.channels);
      setRules(draft.rules);
      setChannelForm(null);
      setChannelFormBaseline("");
      setChannelFormErrors({});
      setDrawerTestResult(null);
      setRuleForm(null);
      setRuleDrawerDirty(false);
    },
    warningText: "服务端告警配置已更新，当前未保存修改已保留。",
    onCleaned: () => {
      setFieldErrors({});
    },
  });
  // A-03：isDirty 由「草稿签名 ≠ 已吸收的服务端签名」派生——改回原值后保存条自动消失。
  const isDirty = sourceSignature !== currentDraftSignature;
  useDirtyNotification(onDirtyChange, isDirty || ruleDrawerDirty || channelDrawerDirty);

  // 与侧栏共用 ADMIN_PAGE_SECTIONS 这一份分区定义；非法 section 回落第一分区。
  const alertSections = adminPageSections("alerts");
  const activeSection = resolveAdminSection("alerts", section);
  const activeSectionLabel =
    alertSections.find((item) => item.id === activeSection)?.label || alertSections[0].label;

  // 横幅条件（F5）：没有任何启用渠道时提示（渠道设置与告警策略两个分区顶部都会
  // 渲染本横幅）。
  // P1：必填项不全的启用渠道无法投递（配置导出不含密钥，导入后渠道看起来正常但
  // 每次发送都会失败）。两者都用草稿计算：增删渠道 / 输入密钥后徽标与横幅即时变化。
  const channelCompleteness = useMemo(() => {
    const enabledChannels = channels.filter((channel) => channel.enabled);
    const incompleteCount = enabledChannels.filter(
      (channel) => channelMissingFields(channel).length > 0,
    ).length;
    const disabledIncompleteCount = channels.filter(
      (channel) => !channel.enabled && channelMissingFields(channel).length > 0,
    ).length;
    return {
      enabledCount: enabledChannels.length,
      incompleteCount,
      disabledIncompleteCount,
    };
  }, [channels]);

  // 存在校验错误的分区上报给侧栏红点；fieldErrors 清空（保存成功/修正输入）后自动消失。
  useEffect(() => {
    const sections = new Set<string>();
    for (const field of Object.keys(fieldErrors)) {
      if (fieldErrors[field]) {
        sections.add(alertFieldSectionOf(field));
      }
    }
    onValidationErrorSectionsChange?.(Array.from(sections));
  }, [fieldErrors, onValidationErrorSectionsChange]);

  // 跨页导航卸载本页时清除侧栏红点。
  useEffect(() => () => onValidationErrorSectionsChange?.([]), [onValidationErrorSectionsChange]);

  const focusFieldElement = (elementId: string, attempt = 0) => {
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        const element = document.getElementById(elementId);
        if (element instanceof HTMLElement) {
          element.focus();
          return;
        }
        // 抽屉（Sheet portal）挂载可能晚于双 rAF：再补一次 120ms 定时重试。
        if (attempt < 1) {
          window.setTimeout(() => focusFieldElement(elementId, attempt + 1), 120);
        }
      });
    });
  };

  // 保存校验：offlineMinutes + 全部渠道草稿 + 全部规则草稿。渠道字段 key 为
  // `${渠道 id}:${字段 key}`、规则字段 key 为 `rule:${规则 id}:${字段}`，
  // 用于侧栏红点映射与抽屉内字段下方报错。
  const validateAlertForm = () => {
    const nextErrors: Record<string, string> = {};
    const minutes = Number.parseInt(offlineMinutes, 10);
    if (!Number.isFinite(minutes) || minutes < 1) {
      nextErrors[OFFLINE_MINUTES_FIELD] = "请输入大于或等于 1 的离线判定时间。";
    }
    for (const channel of channels) {
      for (const [fieldKey, message] of Object.entries(validateChannelDraft(channel))) {
        nextErrors[channelFieldErrorKey(channel.id, fieldKey)] = message;
      }
    }
    const channelIdSet = new Set(channels.map((channel) => channel.id));
    for (const rule of rules) {
      for (const [fieldKey, message] of Object.entries(validateRuleDraft(rule))) {
        nextErrors[`rule:${rule.id}:${fieldKey}`] = message;
      }
      if (rule.channelIds.some((id) => !channelIdSet.has(id))) {
        nextErrors[`rule:${rule.id}:channels`] = "有渠道已删除，请取消勾选后再保存。";
      }
    }
    const firstField = (Object.keys(nextErrors) as string[]).find((field) => nextErrors[field]);
    return {
      errors: nextErrors,
      firstField,
      normalizedMinutes: Number.isFinite(minutes) && minutes > 0 ? minutes : 5,
    };
  };

  const applyValidationResult = (validation: ReturnType<typeof validateAlertForm>) => {
    setFieldErrors(validation.errors);
    if (!validation.firstField) {
      return true;
    }
    const firstField = validation.firstField;
    if (firstField === OFFLINE_MINUTES_FIELD) {
      if (activeSection !== "policy") {
        // 出错字段不在当前分区：先切到目标分区（同页导航，不触发拦截、不清草稿），
        // 双 rAF 等新分区渲染后再聚焦，避免 getElementById 落空导致保存“无反应”。
        onRequestSectionChange?.("policy");
      }
      focusFieldElement("offline-minutes");
      return false;
    }
    // 规则字段：切到 policy 分区并打开对应规则抽屉（以列表草稿为准重建表单），再聚焦字段。
    if (firstField.startsWith("rule:")) {
      if (activeSection !== "policy") {
        onRequestSectionChange?.("policy");
      }
      const separator = firstField.indexOf(":");
      const secondSeparator = firstField.indexOf(":", separator + 1);
      const ruleId = firstField.slice(separator + 1, secondSeparator);
      const fieldKey = firstField.slice(secondSeparator + 1);
      const ruleDraft = rules.find((item) => item.id === ruleId);
      if (ruleDraft) {
        setRuleForm(copyRuleDraft(ruleDraft));
      }
      focusFieldElement(`alert-rule-${fieldKey}`);
      return false;
    }
    // 渠道字段：确保切到 channels 分区并打开对应渠道的抽屉，再聚焦字段。
    if (activeSection !== "channels") {
      onRequestSectionChange?.("channels");
    }
    const separator = firstField.indexOf(":");
    const channelId = firstField.slice(0, separator);
    const fieldKey = firstField.slice(separator + 1);
    const targetChannel = channels.find((item) => item.id === channelId);
    if (targetChannel) {
      const prefix = `${channelId}:`;
      const initialErrors = Object.fromEntries(
        Object.entries(validation.errors)
          .filter(([key, message]) => key.startsWith(prefix) && Boolean(message))
          .map(([key, message]) => [key.slice(prefix.length), message]),
      );
      openChannelDrawer(targetChannel, initialErrors);
    }
    focusFieldElement(`notify-channel-${fieldKey}`);
    return false;
  };

  const runAction = useAsyncAction();

  const runSave = (payload: SettingsUpdate) => {
    void runAction({
      action: () => onSave(payload),
      fallbackError: "保存告警配置失败",
      successToast: "告警配置已保存",
      onSuccess: (savedSettings) => {
        const canonicalDraft = makeAlertSettingsDraft(savedSettings);
        setOfflineMinutes(canonicalDraft.offlineMinutes);
        setChannels(canonicalDraft.channels);
        setRules(canonicalDraft.rules);
        // 抽屉保持打开：渠道 id 保存后不变（normalize 仅在空/冲突时重新生成），
        // 抽屉内容随 canonical 草稿自然回填。
        absorbSourceSignature(alertSettingsSignature(canonicalDraft));
        setFieldErrors({});
      },
      setBusy: setIsSaving,
    });
  };

  const handleSave = () => {
    if (isBusy || !settingsLoaded) {
      return;
    }
    const validation = validateAlertForm();
    if (!applyValidationResult(validation)) {
      return;
    }
    runSave({
      alert_offline_sec: validation.normalizedMinutes * 60,
      // F5：渠道列表为权威表示；服务端按 ID 合并 secret、保留 LastTest，
      // 并回填旧告警字段（Telegram Bot 轮询继续可用）。
      notify_channels: channels.map(buildChannelPayload),
      // F4：规则列表整份下发（含内置 offline 规则；服务端 normalizeAlertRules
      // 校验并兜底补回 offline 规则）。
      alert_rules: rules.map(buildRulePayload),
    });
  };

  // ---- 渠道草稿编辑（抽屉内独立编辑，「完成」校验通过后再写回 channels） ----

  const patchChannelForm = (patch: Partial<ChannelDraft>) => {
    setChannelForm((current) => (current ? { ...current, ...patch } : current));
    setDrawerTestResult(null);
  };

  const openChannelDrawer = (
    channel: ChannelDraft,
    initialErrors: Record<string, string> = {},
  ) => {
    setChannelForm(channel);
    setChannelFormBaseline(channelDirtySignature(channel));
    setChannelFormErrors(initialErrors);
    setDrawerTestResult(null);
  };

  // 列表行打开抽屉（P1）：必填项不全时直接把错误显示在对应字段下方，
  // 用户一打开就知道缺什么，而不是等到保存校验才看到。
  const openChannelDrawerFromRow = (channel: ChannelDraft) => {
    const prefix = `${channel.id}:`;
    const initialErrors: Record<string, string> = {};
    for (const [key, message] of Object.entries(fieldErrors)) {
      if (key.startsWith(prefix) && message) {
        initialErrors[key.slice(prefix.length)] = message;
      }
    }
    for (const field of channelMissingFields(channel)) {
      if (!initialErrors[field.key]) {
        initialErrors[field.key] = field.requiredError || `请输入${field.label}。`;
      }
    }
    openChannelDrawer(channel, initialErrors);
  };

  const closeChannelDrawer = () => {
    setChannelForm(null);
    setChannelFormBaseline("");
    setChannelFormErrors({});
    setDrawerTestResult(null);
  };

  const handleChannelDone = () => {
    if (isBusy || !channelForm) {
      return;
    }
    const errors = validateChannelDraft(channelForm);
    const firstErrorKey = Object.keys(errors)[0];
    if (firstErrorKey) {
      setChannelFormErrors(errors);
      focusFieldElement(`notify-channel-${firstErrorKey}`);
      return;
    }
    const committed = channelForm;
    setChannels((current) => {
      const index = current.findIndex((item) => item.id === committed.id);
      if (index < 0) {
        return [...current, committed];
      }
      const next = [...current];
      next[index] = committed;
      return next;
    });
    clearChannelFieldErrors(committed.id);
    closeChannelDrawer();
  };

  const handleChannelFieldValueChange = (
    field: ChannelFieldSpec,
    value: string,
  ) => {
    if (isBusy) {
      return;
    }
    setChannelForm((current) => {
      if (!current) {
        return current;
      }
      return field.secret
        ? { ...current, secrets: { ...current.secrets, [field.key]: value } }
        : { ...current, config: { ...current.config, [field.key]: value } };
    });
    setDrawerTestResult(null);
    setChannelFormErrors((current) =>
      current[field.key] ? { ...current, [field.key]: "" } : current,
    );
  };

  // B-08 / D-04：可选密钥「清除」——标记进 secretsClear，输入框清空并禁用，
  // 保存时由服务端从已存值中删除；「撤销」取消标记恢复输入。
  const handleChannelSecretClear = (field: ChannelFieldSpec) => {
    if (isBusy) {
      return;
    }
    setChannelForm((current) => {
      if (!current || current.secretsClear.includes(field.key)) {
        return current;
      }
      return {
        ...current,
        secretsClear: [...current.secretsClear, field.key],
        secrets: { ...current.secrets, [field.key]: "" },
      };
    });
    setDrawerTestResult(null);
  };

  const handleChannelSecretClearUndo = (field: ChannelFieldSpec) => {
    if (isBusy) {
      return;
    }
    setChannelForm((current) =>
      current
        ? {
            ...current,
            secretsClear: current.secretsClear.filter((key) => key !== field.key),
          }
        : current,
    );
    setDrawerTestResult(null);
  };

  const clearChannelFieldErrors = (channelId: string) => {
    const prefix = `${channelId}:`;
    setFieldErrors((current) => {
      const next: Record<string, string> = {};
      for (const key of Object.keys(current)) {
        if (!key.startsWith(prefix) && current[key]) {
          next[key] = current[key];
        }
      }
      return next;
    });
  };

  const handleChannelEnabledChange = (channel: ChannelDraft, enabled: boolean) => {
    if (isBusy) {
      return;
    }
    setChannels((current) =>
      current.map((item) => (item.id === channel.id ? { ...item, enabled } : item)),
    );
  };

  const addChannel = (type: NotifyChannelType) => {
    if (isBusy) {
      return;
    }
    const spec = CHANNEL_TYPE_SPECS[type];
    const draft: ChannelDraft = {
      id: generateChannelID(),
      type,
      name: "",
      enabled: true,
      config: { ...spec.defaults },
      secrets: {},
      secretsSet: {},
      secretsClear: [],
      lastTest: null,
    };
    openChannelDrawer(draft);
  };

  const removeChannelNow = (channelId: string) => {
    setChannels((current) => current.filter((channel) => channel.id !== channelId));
    closeChannelDrawer();
    clearChannelFieldErrors(channelId);
  };

  const removeChannel = (channelId: string) => {
    if (isBusy) {
      return;
    }
    const channel = channels.find((item) => item.id === channelId);
    if (!channel) {
      return;
    }
    if (rules.some((rule) => rule.channelIds.includes(channelId))) {
      setPendingChannelDelete(channel);
      return;
    }
    removeChannelNow(channelId);
  };

  // 确认删除：从所有规则草稿里同步移除该渠道 ID，避免保存后规则引用已删除渠道
  // （后端会拒绝保存，且空引用会被当成“全部已启用渠道”而改写语义）。
  const confirmChannelDelete = () => {
    const channel = pendingChannelDelete;
    if (!channel) {
      return;
    }
    setRules((current) =>
      current.map((rule) =>
        rule.channelIds.includes(channel.id)
          ? { ...rule, channelIds: rule.channelIds.filter((id) => id !== channel.id) }
          : rule,
      ),
    );
    removeChannelNow(channel.id);
    setPendingChannelDelete(null);
  };

  // ---- F4 规则草稿编辑（抽屉表单在共享组件内独立编辑，「完成」才写回 rules 草稿） ----

  const clearRuleFieldErrors = (ruleId: string) => {
    const prefix = `rule:${ruleId}:`;
    setFieldErrors((current) => {
      const next: Record<string, string> = {};
      for (const key of Object.keys(current)) {
        if (!key.startsWith(prefix) && current[key]) {
          next[key] = current[key];
        }
      }
      return next;
    });
  };

  const openRuleDrawer = (rule: AlertRuleDraft) => {
    setRuleForm(copyRuleDraft(rule));
  };

  const closeRuleDrawer = () => {
    setRuleForm(null);
    setRuleDrawerDirty(false);
  };

  const addRule = () => {
    if (isBusy) {
      return;
    }
    // 默认形态对齐文档示例：「CPU > 90%，近 5 分钟内 70% 时间越限」。
    setRuleForm({
      id: generateRuleID(),
      name: "",
      enabled: true,
      metric: "cpu",
      op: "gt",
      threshold: "90",
      durationSec: 300,
      ratio: DEFAULT_ALERT_RULE_RATIO,
      scopeMode: "all",
      scopeNodes: [],
      scopeGroups: [],
      scopeExclude: [],
      channelIds: [],
      notifyRecover: true,
      repeat: "once",
      probeName: "",
      leadDays: [],
    });
  };

  const handleRuleEnabledChange = (rule: AlertRuleDraft, enabled: boolean) => {
    if (isBusy) {
      return;
    }
    setRules((current) => current.map((item) => (item.id === rule.id ? { ...item, enabled } : item)));
  };

  // 抽屉「完成」（onDone）：只写回本页规则草稿（真正保存走浮动保存条），
  // 随后关闭抽屉。校验已在共享抽屉内完成。
  const handleRuleDone = (form: AlertRuleDraft) => {
    if (isBusy) {
      return;
    }
    setRules((current) => {
      const index = current.findIndex((item) => item.id === form.id);
      if (index < 0) {
        return [...current, copyRuleDraft(form)];
      }
      const next = [...current];
      next[index] =
        form.metric === OFFLINE_ALERT_RULE_ID
          ? copyRuleDraft({ ...form, durationSec: current[index].durationSec })
          : copyRuleDraft(form);
      return next;
    });
    clearRuleFieldErrors(form.id);
    closeRuleDrawer();
  };

  // 抽屉「删除」（onDelete）：从草稿移除（内置 offline 规则不传 onDelete，不显示删除）。
  const removeRule = (ruleId: string) => {
    if (isBusy) {
      return;
    }
    setRules((current) => current.filter((item) => item.id !== ruleId));
    closeRuleDrawer();
    clearRuleFieldErrors(ruleId);
  };

  // ---- 测试（草稿请求体：服务端按同 ID 已存渠道补齐空 secret，并写入 LastTest）----

  const applyTestResult = (channelId: string, result: ChannelTestResult) => {
    setChannels((current) =>
      current.map((channel) =>
        channel.id === channelId
          ? {
              ...channel,
              lastTest: { ...result, at: result.at || Math.floor(Date.now() / 1000) },
            }
          : channel,
      ),
    );
  };

  // 列表行「测试」：结果回写徽标；失败弹 toast 展示错误原文。
  const handleRowTest = (channel: ChannelDraft) => {
    if (isBusy) {
      return;
    }
    const errors = validateChannelDraft(channel);
    if (Object.keys(errors).length > 0) {
      openChannelDrawer(channel, errors);
      focusFieldElement(`notify-channel-${Object.keys(errors)[0]}`);
      return;
    }
    // 失败（HTTP 200 但 ok=false）经 onSuccess 抛出走统一错误 toast，展示错误原文。
    void runAction({
      action: () => testNotifyChannelDraft(buildChannelPayload(channel)),
      fallbackError: "测试发送失败",
      successToast: (result) => (result.ok ? "测试消息已发送" : null),
      setBusy: (on) => setTestingChannelId(on ? channel.id : null),
      onSuccess: (result) => {
        applyTestResult(channel.id, result);
        if (result.ok) {
          return;
        }
        throw new Error(result.error || "测试发送失败");
      },
    });
  };

  // 抽屉「发送测试」：用当前抽屉草稿；结果内联显示在按钮上方，不修改父级渠道配置。
  const handleDrawerTest = (channel: ChannelDraft) => {
    if (isBusy) {
      return;
    }
    const errors = validateChannelDraft(channel);
    const firstFieldKey = Object.keys(errors)[0];
    if (firstFieldKey) {
      setChannelFormErrors(errors);
      focusFieldElement(`notify-channel-${firstFieldKey}`);
      return;
    }
    setChannelFormErrors({});
    setDrawerTestResult(null);
    void runAction({
      action: async () => {
        try {
          return await testNotifyChannelDraft(buildChannelPayload(channel));
        } catch (error) {
          setDrawerTestResult({
            at: Math.floor(Date.now() / 1000),
            ok: false,
            error: getErrorMessage(error, "测试发送失败"),
          });
          throw error;
        }
      },
      fallbackError: "测试发送失败",
      setBusy: (on) => setTestingChannelId(on ? channel.id : null),
      onSuccess: (result) => {
        const stamped: ChannelTestResult = {
          ...result,
          at: result.at || Math.floor(Date.now() / 1000),
        };
        setDrawerTestResult(stamped);
        setChannelForm((current) =>
          current && current.id === channel.id ? { ...current, lastTest: stamped } : current,
        );
        applyTestResult(channel.id, stamped);
      },
    });
  };

  const offlineMinutesError = fieldErrors[OFFLINE_MINUTES_FIELD];
  const effectiveOfflineDurationSec = useMemo(() => {
    const parsed = Number.parseInt(offlineMinutes, 10);
    return Number.isFinite(parsed) && parsed >= 1 ? parsed * 60 : null;
  }, [offlineMinutes]);
  const effectiveRuleForm = useMemo(() => {
    if (!ruleForm) {
      return null;
    }
    if (ruleForm.metric === OFFLINE_ALERT_RULE_ID && effectiveOfflineDurationSec !== null) {
      return { ...ruleForm, durationSec: effectiveOfflineDurationSec };
    }
    return ruleForm;
  }, [effectiveOfflineDurationSec, ruleForm]);
  const drawerInitialErrors = useMemo(() => {
    if (!effectiveRuleForm) {
      return {};
    }
    const prefix = `rule:${effectiveRuleForm.id}:`;
    return Object.fromEntries(
      Object.entries(fieldErrors)
        .filter(([key, message]) => key.startsWith(prefix) && Boolean(message))
        .map(([key, message]) => [key.slice(prefix.length), message]),
    );
  }, [effectiveRuleForm?.id, fieldErrors]);

  return (
    // E-03：设置页窄版外壳（页头、横幅、表单同宽 880px）；A-12：保存入口移入浮动保存条，
    // isDirty 为假时页头不显示保存按钮（0.1.2）。
    <div className={adminNarrowPageShellClass}>
      <AdminPageHeader
        breadcrumb={
          <>
            <span>通知告警</span>
            <CaretRightIcon aria-hidden="true" className="h-3 w-3" />
          </>
        }
        title={activeSectionLabel}
      />

      {channelCompleteness.enabledCount === 0 ? (
        // F5：没有任何启用渠道时在「渠道设置」「告警策略」两分区顶部提示（A-14 横幅样式）。
        <ChannelNoticeBanner>
          <span className="font-semibold text-kumo-default">
            {channels.length === 0 ? "尚未配置任何通知渠道：" : "尚未启用任何通知渠道："}
          </span>
          <span className="text-kumo-default/80">
            {activeSection === "channels" ? (
              channels.length === 0 ? (
                "所有告警都不会发出。请点击「添加渠道」添加并启用通知渠道。"
              ) : channelCompleteness.disabledIncompleteCount > 0 ? (
                "所有告警都不会发出。请先补全下方标注「缺少必填项」的渠道并启用。"
              ) : (
                "所有告警都不会发出。请开启下方至少一个通知渠道。"
              )
            ) : (
              <>
                {/* A-08：改为「所有告警都不会发出」（不只离线告警）；
                    分段文案各自独立文本节点（i18n 逐节点匹配），带「渠道设置」跳转入口。 */}
                {"所有告警都不会发出。请先在"}
                <ChannelSettingsLink onClick={() => onRequestSectionChange?.("channels")} />
                {"中添加并启用通知渠道。"}
              </>
            )}
          </span>
        </ChannelNoticeBanner>
      ) : channelCompleteness.incompleteCount > 0 ? (
        // P1：存在必填项不全的启用渠道。全部不完整时等同于「没有可用渠道」，
        // 部分不完整时给较轻的提示。
        <ChannelNoticeBanner>
          {channelCompleteness.incompleteCount === channelCompleteness.enabledCount ? (
            <>
              <span className="font-semibold text-kumo-default">所有启用渠道都缺少必填项：</span>
              <span className="text-kumo-default/80">
                {activeSection === "channels" ? (
                  "所有告警都不会发出。请先补全下方标注「缺少必填项」的渠道后重新保存。"
                ) : (
                  <>
                    {"所有告警都不会发出。请先补全"}
                    <ChannelSettingsLink onClick={() => onRequestSectionChange?.("channels")} />
                    {"后重新保存。"}
                  </>
                )}
              </span>
            </>
          ) : (
            <span className="text-kumo-default/80">
              {`${channelCompleteness.incompleteCount} 个渠道缺少必填项，告警无法通过它们发出。`}
              {activeSection === "channels" ? (
                "请点击下方对应渠道补全后保存。"
              ) : (
                <>
                  {"请前往"}
                  <ChannelSettingsLink onClick={() => onRequestSectionChange?.("channels")} />
                  {"补全。"}
                </>
              )}
            </span>
          )}
        </ChannelNoticeBanner>
      ) : null}

      {activeSection === "policy" ? (
        // F4：删除顶部统计卡；「全局设置」单行 + 「告警规则」列表（新增规则 /
        // 点击行开抽屉 / 行内启停开关改草稿走浮动保存条）。
        <>
          <AdminSectionPanel label="全局设置">
            <AdminGroupedCard>
              <AdminGroupedFieldRow
                label="离线判定时间"
                htmlFor="offline-minutes"
                hint="对所有节点生效：节点超过该时长未上报，即判定为离线并触发离线告警。"
              >
                <div className="flex w-full flex-col gap-1.5 sm:items-end">
                  {/* A-09：数字输入 96px 宽 + 「分钟」后缀，整组靠右。 */}
                  <div className="flex items-center justify-end gap-2">
                    <Input
                      id="offline-minutes"
                      type="number"
                      name="offline-minutes"
                      aria-label="离线判定时间"
                      min={1}
                      autoComplete="off"
                      inputMode="numeric"
                      className={cn(
                        "w-[96px] text-right text-sm tabular-nums max-sm:text-base",
                        Boolean(offlineMinutesError) && "!ring-kumo-danger",
                      )}
                      aria-invalid={Boolean(offlineMinutesError)}
                      aria-describedby={offlineMinutesError ? "offline-minutes-error" : undefined}
                      value={offlineMinutes}
                      disabled={isBusy}
                      onChange={(event: ChangeEvent<HTMLInputElement>) => {
                        if (isBusy) {
                          return;
                        }
                        setOfflineMinutes(event.target.value);
                        setFieldErrors((current) =>
                          current[OFFLINE_MINUTES_FIELD]
                            ? { ...current, [OFFLINE_MINUTES_FIELD]: "" }
                            : current,
                        );
                      }}
                    />
                    <span className="text-[13px] font-medium text-kumo-subtle">分钟</span>
                  </div>
                  {offlineMinutesError ? (
                    <p
                      id="offline-minutes-error"
                      className={cn(adminFieldErrorClass, "sm:justify-end sm:text-right")}
                      aria-live="polite"
                    >
                      {offlineMinutesError}
                    </p>
                  ) : null}
                </div>
              </AdminGroupedFieldRow>
            </AdminGroupedCard>
          </AdminSectionPanel>

          {/* A-06：改用 AdminPanel（带标题行，「新增规则」在标题行右侧）。 */}
          <AdminPanel
            title="告警规则"
            actions={
              <Button
                type="button"
                variant="secondary"
                icon={PlusIcon}
                className="text-sm"
                disabled={isBusy}
                onClick={addRule}
              >
                新增规则
              </Button>
            }
          >
            <AdminDataTable
              ariaLabel="告警规则"
              emptyLabel="暂无告警规则"
              rows={rules}
              rowKey={(rule) => rule.id}
              columns={[
                {
                  key: "name",
                  label: "名称",
                  render: (rule) => (
                    <button
                      type="button"
                      className="cursor-pointer rounded-sm text-left text-sm font-medium text-kumo-default transition-colors hover:text-kumo-link focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
                      disabled={isBusy}
                      onClick={() => openRuleDrawer(rule)}
                    >
                      <span
                        data-admin-i18n-skip={
                          rule.metric !== OFFLINE_ALERT_RULE_ID && rule.name.trim() ? true : undefined
                        }
                      >
                        {ruleDisplayName(rule)}
                      </span>
                    </button>
                  ),
                },
                {
                  key: "condition",
                  label: "条件",
                  render: (rule) => (
                    <span className="text-[13px] text-kumo-subtle">
                      {ruleConditionText(
                        rule.metric === OFFLINE_ALERT_RULE_ID && effectiveOfflineDurationSec !== null
                          ? { ...rule, durationSec: effectiveOfflineDurationSec }
                          : rule,
                      )}
                    </span>
                  ),
                },
                {
                  key: "scope",
                  label: "范围",
                  render: (rule) => (
                    <span className="text-[13px] text-kumo-subtle">{ruleScopeText(rule)}</span>
                  ),
                },
                {
                  key: "channels",
                  label: "渠道",
                  render: (rule) => <RuleChannelIcons rule={rule} channels={channels} />,
                },
                {
                  key: "status",
                  label: "状态",
                  render: (rule) => {
                    if (rule.enabled === false) {
                      return (
                        <span className={cn(adminStatusBadgeClass("neutral"), "whitespace-nowrap")}>
                          已停用
                        </span>
                      );
                    }
                    // F4：状态来自 SettingsView.alert_rule_status（运行时聚合，只读）。
                    const firing = settings?.alert_rule_status?.[rule.id]?.firing || 0;
                    return firing > 0 ? (
                      <span className={cn(adminStatusBadgeClass("danger"), "whitespace-nowrap tabular-nums")}>
                        {`告警中 ${firing} 台`}
                      </span>
                    ) : (
                      <span className={cn(adminStatusBadgeClass("neutral"), "whitespace-nowrap")}>
                        正常
                      </span>
                    );
                  },
                },
                {
                  key: "enabled",
                  label: "启用",
                  align: "center",
                  render: (rule) => (
                    <span className="inline-flex justify-center">
                      <Switch
                        size="sm"
                        checked={rule.enabled}
                        disabled={isBusy}
                        onCheckedChange={(checked) => handleRuleEnabledChange(rule, Boolean(checked))}
                        aria-label="启用规则"
                      />
                    </span>
                  ),
                },
                {
                  key: "actions",
                  label: <span className="sr-only">操作</span>,
                  align: "right",
                  width: "48px",
                  render: (rule) => (
                    <Button
                      type="button"
                      variant="ghost"
                      shape="circle"
                      size="sm"
                      icon={CaretRightIcon}
                      aria-label="编辑规则"
                      className="size-8 text-kumo-subtle hover:text-kumo-default"
                      disabled={isBusy}
                      onClick={() => openRuleDrawer(rule)}
                    />
                  ),
                },
              ]}
            />
          </AdminPanel>
        </>
      ) : null}

      {activeSection === "channels" ? (
        // F5「渠道设置」：单卡片渠道列表 + 「添加渠道」类型菜单（A-06：标题行右侧）。
        <AdminPanel
          title="通知渠道"
          actions={
            <DropdownMenu>
              <DropdownMenu.Trigger
                render={
                  <Button
                    type="button"
                    variant="secondary"
                    icon={PlusIcon}
                    className="text-sm"
                    disabled={isBusy}
                  >
                    添加渠道
                  </Button>
                }
              />
              <DropdownMenu.Content align="end" className="w-48">
                {CHANNEL_TYPES.map((type) => {
                  const meta = CHANNEL_TYPE_META[type];
                  return (
                    <DropdownMenu.Item
                      key={type}
                      className="text-sm"
                      icon={<ChannelTypeIcon type={type} className="size-5" />}
                      onClick={() => addChannel(type)}
                    >
                      {meta.label}
                    </DropdownMenu.Item>
                  );
                })}
              </DropdownMenu.Content>
            </DropdownMenu>
          }
        >
          <AdminGroupedCard>
            {channels.length === 0 ? (
              <div className="px-4 py-10">
                {/* A-06：空态文案不再指向「右上角」，主按钮「添加渠道」复用同一类型下拉菜单。 */}
                <AdminEmptyState
                  icon={<BellIcon />}
                  title="还没有通知渠道"
                  description="配置飞书、Telegram、邮件等 7 种通知方式。"
                  action={
                    <DropdownMenu>
                      <DropdownMenu.Trigger
                        render={
                          <Button type="button" variant="primary" icon={PlusIcon} disabled={isBusy}>
                            添加渠道
                          </Button>
                        }
                      />
                      <DropdownMenu.Content align="center" className="w-48">
                        {CHANNEL_TYPES.map((type) => {
                          const meta = CHANNEL_TYPE_META[type];
                          return (
                            <DropdownMenu.Item
                              key={type}
                              className="text-sm"
                              icon={<ChannelTypeIcon type={type} className="size-5" />}
                              onClick={() => addChannel(type)}
                            >
                              {meta.label}
                            </DropdownMenu.Item>
                          );
                        })}
                      </DropdownMenu.Content>
                    </DropdownMenu>
                  }
                />
              </div>
            ) : (
              channels.map((channel) => {
                const meta = CHANNEL_TYPE_META[channel.type];
                const summary = channelSummary(channel);
                // P1：无论渠道当前是否启用，只要必填项不全（如导出配置迁移导入后服务端自动停用），
                // 都在列表行清晰标注「缺少必填项」，引导用户点击补全。
                const missingFields = channelMissingFields(channel);
                return (
                  <div
                    key={channel.id}
                    className={cn(adminGroupedCardRowClass, "flex flex-wrap items-center gap-2 sm:flex-nowrap")}
                  >
                    <div
                      role="button"
                      tabIndex={0}
                      onClick={() => openChannelDrawerFromRow(channel)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          openChannelDrawerFromRow(channel);
                        }
                      }}
                      className="flex min-w-0 flex-1 basis-[180px] cursor-pointer items-center gap-3 rounded-md py-1 pr-1 pl-1 outline-none transition-colors hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand sm:basis-auto"
                    >
                      <ChannelTypeIcon type={channel.type} className="size-8" />
                      <span className="min-w-0 flex-1">
                        <span
                          className="block truncate text-[15px] font-semibold leading-5 text-kumo-default"
                          data-admin-i18n-skip={channel.name.trim() ? true : undefined}
                        >
                          {channelDisplayName(channel)}
                        </span>
                        <span className="block truncate text-[13px] leading-4 text-kumo-subtle">
                          {meta.label}
                          {summary ? (
                            <>
                              <span aria-hidden="true" className="mx-1">·</span>
                              <span data-admin-i18n-skip={channel.type === "email" ? true : undefined}>
                                {summary}
                              </span>
                            </>
                          ) : null}
                        </span>
                      </span>
                    </div>
                    {missingFields.length > 0 ? (
                      <ChannelRequiredFieldsBadge missing={missingFields} />
                    ) : (
                      <ChannelTestStatusBadge lastTest={channel.lastTest} />
                    )}
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      loading={testingChannelId === channel.id}
                      className={cn(adminTextButtonClass, "h-8 shrink-0 px-2.5 text-[13px] shadow-none")}
                      disabled={isBusy}
                      onClick={() => handleRowTest(channel)}
                    >
                      {testingChannelId === channel.id ? "测试中…" : "测试"}
                    </Button>
                    <Switch
                      size="sm"
                      checked={channel.enabled}
                      disabled={isBusy}
                      onCheckedChange={(checked) => handleChannelEnabledChange(channel, Boolean(checked))}
                      aria-label="启用渠道"
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      shape="circle"
                      size="sm"
                      icon={CaretRightIcon}
                      aria-label="编辑渠道"
                      className="size-8 shrink-0 text-kumo-subtle hover:text-kumo-default"
                      disabled={isBusy}
                      onClick={() => openChannelDrawerFromRow(channel)}
                    />
                  </div>
                );
              })
            )}
          </AdminGroupedCard>
        </AdminPanel>
      ) : null}

      {isDirty ? (
        // A-12：保存入口移入浮动保存条；handleSave 的校验与禁用条件复用原有逻辑，
        // 只改呈现位置。A-03：左侧「放弃修改」带二次确认（D-07），确认后回到服务端
        // 当前配置（discard 经 onCleaned 清空校验错误，侧栏红点随之清除）。
        <AdminSaveBar
          saving={isSaving || saving}
          disabled={isBusy || !settingsLoaded}
          onSave={handleSave}
          onDiscard={discardDraft}
        />
      ) : null}

      <AdminDrawer
        open={channelForm !== null}
        onOpenChange={(open) => {
          if (!open) {
            if (isBusy) {
              return;
            }
            if (channelDrawerDirty) {
              toast.warning("通知渠道有未保存修改，请点击「完成」或「取消」。");
              return;
            }
            closeChannelDrawer();
          }
        }}
        title={
          channelForm ? (
            <span data-admin-i18n-skip={channelForm.name.trim() ? true : undefined}>
              {channelDisplayName(channelForm)}
            </span>
          ) : null
        }
        description={
          channelForm ? (
            <span className="inline-flex items-center gap-1.5">
              <span>{CHANNEL_TYPE_META[channelForm.type].label}</span>
              <span aria-hidden="true">·</span>
              <span className="data-text" data-admin-i18n-skip="">{channelForm.id}</span>
            </span>
          ) : null
        }
        footer={
          channelForm ? (
            <div>
              {drawerTestResult ? (
                <p
                  aria-live="polite"
                  className={cn(
                    "mb-2.5 text-[13px] font-medium leading-relaxed",
                    drawerTestResult.ok
                      ? "text-kumo-success"
                      : "text-kumo-danger",
                  )}
                >
                  {drawerTestResult.ok
                    ? `已送达 · ${drawerTestResult.latency_ms ?? 0} ms`
                    : drawerTestResult.error || "测试发送失败"}
                </p>
              ) : null}
              <div className="flex flex-wrap items-center gap-2">
                {!isNewChannelForm ? (
                  <Button
                    type="button"
                    variant="secondary-destructive"
                    icon={TrashIcon}
                    disabled={isBusy}
                    onClick={() => removeChannel(channelForm.id)}
                  >
                    删除
                  </Button>
                ) : null}
                <div className="ml-auto flex flex-wrap justify-end gap-2">
                  <Button
                    type="button"
                    variant="secondary"
                    disabled={isBusy}
                    onClick={closeChannelDrawer}
                  >
                    取消
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    icon={PaperPlaneTiltIcon}
                    loading={testingChannelId === channelForm.id}
                    disabled={isBusy}
                    onClick={() => handleDrawerTest(channelForm)}
                  >
                    {testingChannelId === channelForm.id ? "测试中…" : "发送测试"}
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    disabled={isBusy}
                    onClick={handleChannelDone}
                  >
                    完成
                  </Button>
                </div>
              </div>
            </div>
          ) : null
        }
      >
        {channelForm
          ? (() => {
              const channel = channelForm;
              const meta = CHANNEL_TYPE_META[channel.type];
              const spec = CHANNEL_TYPE_SPECS[channel.type];
              return (
                <>
                  <section>
                    <h3 className={adminDrawerSectionTitleClass}>基础</h3>
                    <AdminGroupedFieldRow label="名称" htmlFor="notify-channel-name" className={drawerGroupedRowClass}>
                      <div className="w-full space-y-1.5">
                        <Input
                          id="notify-channel-name"
                          name="notify-channel-name"
                          aria-label="名称"
                          autoComplete="off"
                          className="w-full text-sm max-sm:text-base"
                          value={channel.name}
                          placeholder={meta.label}
                          disabled={isBusy}
                          onChange={(event) =>
                            patchChannelForm({ name: event.target.value })
                          }
                        />
                      </div>
                    </AdminGroupedFieldRow>
                    <AdminGroupedFieldRow label="类型" className={drawerGroupedRowClass}>
                      <Badge variant="outline" className={adminSubtleOutlineBadgeClass}>
                        {meta.label}
                      </Badge>
                    </AdminGroupedFieldRow>
                    <AdminGroupedSwitchRow
                      label="启用"
                      htmlFor="notify-channel-enabled"
                      hint="停用后该渠道不再发送任何告警通知。"
                      className={drawerGroupedRowClass}
                    >
                      <Switch
                        id="notify-channel-enabled"
                        aria-label="启用"
                        size="base"
                        checked={channel.enabled}
                        disabled={isBusy}
                        onCheckedChange={(checked) =>
                          patchChannelForm({ enabled: Boolean(checked) })
                        }
                      />
                    </AdminGroupedSwitchRow>
                    {/* 允许内网地址：后端按 Config["allow_private"]=="true" 选择
                        静态校验 / 发送客户端 / 邮件 dialer；此处不经 CHANNEL_TYPE_SPECS
                        字段表，直接写 config 任意键。 */}
                    <AdminGroupedSwitchRow
                      label="允许内网地址"
                      htmlFor="notify-channel-allow-private"
                      hint="目标解析到内网或保留地址时放行；仅对可信目标开启。"
                      className={drawerGroupedRowClass}
                    >
                      <Switch
                        id="notify-channel-allow-private"
                        aria-label="允许内网地址"
                        size="base"
                        checked={channel.config.allow_private === "true"}
                        disabled={isBusy}
                        onCheckedChange={(on) =>
                          patchChannelForm({
                            config: {
                              ...channel.config,
                              allow_private: on ? "true" : "",
                            },
                          })
                        }
                      />
                    </AdminGroupedSwitchRow>
                  </section>
                  {spec.groups.map((group) => (
                    <section key={group.title}>
                      <h3 className={adminDrawerSectionTitleClass}>{group.title}</h3>
                      {group.fields.map((field) => {
                        const value = (
                          (field.secret ? channel.secrets[field.key] : channel.config[field.key]) ||
                          ""
                        );
                        const error = channelFormErrors[field.key] || "";
                        const fieldID = `notify-channel-${field.key}`;
                        const configured = field.secret ? Boolean(channel.secretsSet[field.key]) : false;
                        // B-08 / D-04：可选密钥（非必填的敏感字段）在已配置时可「清除」。
                        const clearable = Boolean(field.secret) && !field.required && configured;
                        const clearing = channel.secretsClear.includes(field.key);
                        // Select 草稿值为空时回落到与后端一致的缺省值。
                        const selectValue = field.options
                          ? value || field.defaultOption || field.options[0].value
                          : "";
                        if (field.switch) {
                          const checked = channel.config[field.key] === "true";
                          return (
                            <AdminGroupedSwitchRow
                              key={field.key}
                              label={field.label}
                              htmlFor={fieldID}
                              hint={field.hint}
                              className={drawerGroupedRowClass}
                            >
                              <Switch
                                id={fieldID}
                                aria-label={field.label}
                                size="base"
                                checked={checked}
                                disabled={isBusy}
                                onCheckedChange={(on) =>
                                  handleChannelFieldValueChange(field, on ? "true" : "")
                                }
                              />
                            </AdminGroupedSwitchRow>
                          );
                        }
                        if (field.options) {
                          return (
                            <AdminGroupedFieldRow
                              key={field.key}
                              label={field.label}
                              htmlFor={fieldID}
                              hint={field.hint}
                              className={drawerGroupedRowClass}
                            >
                              <div className="w-full space-y-1.5">
                                <Select
                                  id={fieldID}
                                  aria-label={field.label}
                                  value={selectValue}
                                  disabled={isBusy}
                                  className="w-full text-sm"
                                  renderValue={(val) =>
                                    field.options?.find((item) => item.value === val)?.label || val
                                  }
                                  onValueChange={(next) => {
                                    if (next !== null) {
                                      handleChannelFieldValueChange(field, next);
                                    }
                                  }}
                                >
                                  {field.options.map((item) => (
                                    <Select.Option key={item.value} value={item.value} className="text-sm">
                                      {item.label}
                                    </Select.Option>
                                  ))}
                                </Select>
                                {error ? (
                                  <p className={adminFieldErrorClass} aria-live="polite">
                                    {error}
                                  </p>
                                ) : null}
                              </div>
                            </AdminGroupedFieldRow>
                          );
                        }
                        return (
                          <AdminGroupedFieldRow
                            key={field.key}
                            label={field.label}
                            htmlFor={fieldID}
                            hint={field.hint}
                            className={drawerGroupedRowClass}
                          >
                            <div className="w-full space-y-1.5">
                              <div className={cn("w-full", clearable && "flex items-center gap-1.5")}>
                                {field.secret ? (
                                  <div className={clearable ? "min-w-0 flex-1" : "w-full"}>
                                    <SensitiveInput
                                      key={`${channel.id}:${field.key}`}
                                      id={fieldID}
                                      name={fieldID}
                                      aria-label={field.label}
                                      autoComplete="off"
                                      spellCheck={false}
                                      className={cn(
                                        "w-full data-text text-sm placeholder:font-sans max-sm:text-base",
                                        Boolean(error) && "!ring-kumo-danger focus:ring-kumo-danger/50",
                                      )}
                                      aria-invalid={Boolean(error)}
                                      aria-describedby={error ? `${fieldID}-error` : undefined}
                                      value={clearing ? "" : value}
                                      disabled={isBusy || clearing}
                                      onChange={(event) =>
                                        handleChannelFieldValueChange(field, event.target.value)
                                      }
                                      placeholder={
                                        clearing
                                          ? "保存后清除"
                                          : configured
                                            ? "已配置（留空保持不变）"
                                            : field.placeholder
                                      }
                                    />
                                  </div>
                                ) : (
                                  <Input
                                    id={fieldID}
                                    name={fieldID}
                                    aria-label={field.label}
                                    type={field.numericRange ? "number" : field.url ? "url" : "text"}
                                    inputMode={field.numericRange ? "numeric" : field.url ? "url" : undefined}
                                    min={field.numericRange ? field.numericRange.min : undefined}
                                    max={field.numericRange ? field.numericRange.max : undefined}
                                    autoComplete="off"
                                    spellCheck={false}
                                    className={cn(
                                      "w-full text-sm max-sm:text-base",
                                      Boolean(error) && "!ring-kumo-danger focus:ring-kumo-danger/50",
                                    )}
                                    aria-invalid={Boolean(error)}
                                    aria-describedby={error ? `${fieldID}-error` : undefined}
                                    value={value}
                                    disabled={isBusy}
                                    onChange={(event) =>
                                      handleChannelFieldValueChange(field, event.target.value)
                                    }
                                    placeholder={field.placeholder}
                                  />
                                )}
                                {clearable ? (
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="sm"
                                    className={cn(
                                      "h-9 shrink-0 whitespace-nowrap shadow-none",
                                      clearing
                                        ? adminTextButtonClass
                                        : "text-kumo-danger hover:bg-kumo-danger-tint hover:text-kumo-danger",
                                    )}
                                    disabled={isBusy}
                                    onClick={() =>
                                      clearing
                                        ? handleChannelSecretClearUndo(field)
                                        : handleChannelSecretClear(field)
                                    }
                                  >
                                    {clearing ? "撤销" : "清除"}
                                  </Button>
                                ) : null}
                              </div>
                              {error ? (
                                <p id={`${fieldID}-error`} className={adminFieldErrorClass} aria-live="polite">
                                  {error}
                                </p>
                              ) : null}
                            </div>
                          </AdminGroupedFieldRow>
                        );
                      })}
                    </section>
                  ))}
                </>
              );
            })()
          : null}
      </AdminDrawer>


      {/* F4 规则抽屉（A-01 步骤 1 起为共享组件）：基础 / 范围 / 通知分组卡片 +
          底部「删除 → 模拟评估 → 完成」；「完成」只写回本页规则草稿，真正保存走
          浮动保存条。内置 offline 规则不传 onDelete（不显示删除）。 */}
      {effectiveRuleForm ? (() => {
        const isNewRule = !rules.some((item) => item.id === effectiveRuleForm.id);
        return (
          <AlertRuleDrawer
            open
            rule={effectiveRuleForm}
            isNew={isNewRule}
            nodes={nodes}
            groupTree={settings?.group_tree || []}
            channels={channels}
            probes={settings?.test_catalog || []}
            initialErrors={drawerInitialErrors}
            onDirtyChange={setRuleDrawerDirty}
            onDone={handleRuleDone}
            onDelete={
              isNewRule || effectiveRuleForm.metric === OFFLINE_ALERT_RULE_ID
                ? undefined
                : () => removeRule(effectiveRuleForm.id)
            }
            onClose={closeRuleDrawer}
          />
        );
      })() : null}

      <Dialog.Root
        role="alertdialog"
        open={pendingChannelDelete !== null}
        onOpenChange={(open) => {
          if (!open) {
            setPendingChannelDelete(null);
          }
        }}
      >
        <Dialog className="p-6">
          <Dialog.Title className="text-base font-semibold text-kumo-default">
            该渠道仍被告警规则引用
          </Dialog.Title>
          <Dialog.Description className="mt-2 text-sm leading-relaxed text-kumo-subtle">
            删除后引用该渠道的规则会同步移除该渠道。
          </Dialog.Description>
          <LayerCard className="mt-4 max-h-48 space-y-2 overflow-y-auto p-3 text-[13px] leading-relaxed text-kumo-default">
            {pendingChannelFallbackRules.length > 0 ? (
              <div>
                <p className="text-kumo-warning">
                  删除后这些规则将改为发送到全部已启用渠道：
                </p>
                <ul className="mt-1 space-y-1">
                  {pendingChannelFallbackRules.map((rule) => (
                    <li
                      key={rule.id}
                      data-admin-i18n-skip={
                        rule.metric !== OFFLINE_ALERT_RULE_ID && rule.name.trim() ? true : undefined
                      }
                    >
                      {ruleDisplayName(rule)}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {pendingChannelDropRules.length > 0 ? (
              <div>
                <p>以下规则将不再发送到该渠道：</p>
                <ul className="mt-1 space-y-1">
                  {pendingChannelDropRules.map((rule) => (
                    <li
                      key={rule.id}
                      data-admin-i18n-skip={
                        rule.metric !== OFFLINE_ALERT_RULE_ID && rule.name.trim() ? true : undefined
                      }
                    >
                      {ruleDisplayName(rule)}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </LayerCard>
          <div className="mt-6 flex items-center justify-end gap-2">
            <Dialog.Close
              render={(props) => (
                <Button variant="secondary" {...props}>
                  取消
                </Button>
              )}
            />
            <Button
              type="button"
              variant="destructive"
              onClick={confirmChannelDelete}
            >
              仍然删除
            </Button>
          </div>
        </Dialog>
      </Dialog.Root>
    </div>
  );
}
