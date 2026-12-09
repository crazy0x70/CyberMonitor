import { useEffect, useRef, useState, type ChangeEvent } from "react";
import {
  Banner,
  Button,
  Dialog,
  Input,
  InputArea,
  Select,
  Switch,
} from "@cloudflare/kumo";
import {
  CaretRightIcon,
  WarningCircleIcon,
  WarningIcon,
} from "@phosphor-icons/react";
import { toast } from "@/lib/kumo-toast";
import { AdminPageHeader } from "@/components/admin-page-header";
import {
  AdminGroupedCard,
  AdminGroupedFieldRow,
  AdminGroupedSwitchRow,
  AdminSectionPanel,
} from "@/components/admin-section-panel";
import { AdminSaveBar } from "@/components/admin-save-bar";
import { SensitiveInput } from "@/components/sensitive-input";
import type {
  ConfigImportResponse,
  SettingsView,
  SystemStatusView,
  SystemUpdateInfo,
  AdminAuthSettings,
  SettingsUpdate,
} from "@/lib/admin-types";
import { draftSignature, useAsyncAction, useDirtyNotification, useDraftReconcile } from "@/lib/admin-hooks";
import { AdminApiError, adminAppLocation, fetchSystemStatus } from "@/lib/admin-api";
import {
  adminFieldErrorClass,
  adminNarrowPageShellClass,
  adminTextButtonClass,
} from "@/lib/admin-ui";
import { adminPageSections, resolveAdminSection } from "@/lib/admin-sections";
import {
  formatBinaryBytes,
  formatUptimeZh,
  formatVersionLabel,
  getErrorMessage,
  type AdminPage,
} from "@/lib/admin-format";
import { isLoopbackAgentHost } from "@/lib/agent-install";
import { cn } from "@/lib/utils";
import {
  hasImportedSecretsRecovery,
  inspectImportedSecretsRecovery,
  missingSecretChannelsNotice,
  type ImportedSecretsRecoverySummary,
} from "@/lib/notify-channels";

const IMPORT_RECOVERY_STORAGE_KEY = "cm_admin_import_recovery";

function loadStoredImportRecovery(): ImportedSecretsRecoverySummary | null {
  try {
    const raw = window.sessionStorage.getItem(IMPORT_RECOVERY_STORAGE_KEY);
    if (!raw) {
      return null;
    }
    window.sessionStorage.removeItem(IMPORT_RECOVERY_STORAGE_KEY);
    const parsed = JSON.parse(raw) as Partial<ImportedSecretsRecoverySummary>;
    const summary: ImportedSecretsRecoverySummary = {
      missingChannelCount: Number(parsed.missingChannelCount) || 0,
      disabledOAuthProviders: Array.isArray(parsed.disabledOAuthProviders)
        ? parsed.disabledOAuthProviders.filter((item): item is string => typeof item === "string" && Boolean(item))
        : [],
      missingAIProviderCount: Number(parsed.missingAIProviderCount) || 0,
    };
    return hasImportedSecretsRecovery(summary) ? summary : null;
  } catch {
    return null;
  }
}

function normalizeAdminPathCompare(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "";
  }
  const prefixed = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  return prefixed.replace(/\/+$/, "") || "/";
}

function isValidHTTPURL(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function hasPathTraversal(rawPath: string): boolean {
  const pathOnly = rawPath.split("?")[0] || "";
  for (const segment of pathOnly.split("/")) {
    let current = segment;
    for (let round = 0; round < 3; round += 1) {
      try {
        const decoded = decodeURIComponent(current);
        if (decoded === current) {
          break;
        }
        current = decoded;
      } catch {
        return true;
      }
    }
    if (current === "..") {
      return true;
    }
  }
  return false;
}

function validatePublicImageURL(
  raw: string,
  fieldLabel: "站点 Icon" | "首页背景图",
): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  const prefix = fieldLabel === "站点 Icon" ? "站点 Icon " : "首页背景图";
  if (trimmed.startsWith("//")) {
    return `${prefix}不能使用协议相对 URL。`;
  }
  if (/[\\\u0000-\u001f\u007f\s]/.test(trimmed) || trimmed.includes("#")) {
    return `${prefix}地址格式无效。`;
  }
  if (/^[a-zA-Z][a-zA-Z\d+.-]*:/.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return `${prefix}需为 http/https 或以 / 开头的相对路径。`;
      }
      if (
        parsed.username ||
        parsed.password ||
        parsed.hash ||
        !parsed.hostname ||
        parsed.hostname.includes("%")
      ) {
        return `${prefix}地址格式无效。`;
      }
      if (hasPathTraversal(parsed.pathname)) {
        return `${prefix}不能包含路径穿越。`;
      }
      return null;
    } catch {
      return `${prefix}地址格式无效。`;
    }
  }
  if (!trimmed.startsWith("/") && !trimmed.startsWith("./")) {
    return `${prefix}需为 http/https 或以 / 开头的相对路径。`;
  }
  if (hasPathTraversal(trimmed)) {
    return `${prefix}不能包含路径穿越。`;
  }
  return null;
}

function validateAgentEndpointInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "Agent 对接地址需为 http:// 或 https:// 地址。";
    }
    if (
      !parsed.hostname ||
      parsed.hostname.includes("%") ||
      parsed.username ||
      parsed.password ||
      parsed.search ||
      parsed.hash
    ) {
      return "Agent 对接地址格式无效。";
    }
    return null;
  } catch {
    return "Agent 对接地址格式无效。";
  }
}

export interface BasicSettingsProps {
  settings: SettingsView | null;
  // 当前分区（settings 页 5 分区之一，由 App 依据 URL 解析后传入）。
  section?: string | null;
  onDirtyChange?: (dirty: boolean) => void;
  onNavigate?: (page: AdminPage, section?: string | null) => void;
  onRequestSectionChange?: (section: string) => void;
  onSave: (payload: SettingsUpdate) => Promise<SettingsView>;
  onExport: () => Promise<void>;
  onImport: (payload: Record<string, unknown>) => Promise<ConfigImportResponse>;
  systemUpdateInfo: SystemUpdateInfo | null;
  refreshingSystemUpdate: boolean;
  startingSystemUpdate: boolean;
  onRefreshSystemUpdate: () => Promise<void>;
  onTriggerSystemUpdate: () => Promise<void>;
  // 上报存在校验错误的分区（侧栏子项红点，F3 第 4 条）；传空数组表示全部清除。
  onValidationErrorSectionsChange?: (sections: readonly string[]) => void;
}

function reportUpdateActionError(error: unknown, fallback: string) {
  if (error instanceof AdminApiError && error.status === 401) {
    return;
  }
  toast.error(getErrorMessage(error, fallback));
}

async function parseJSONFile(file: File) {
  try {
    return JSON.parse(await file.text()) as Record<string, unknown>;
  } catch {

    throw new Error("配置文件不是有效的 JSON");
  }
}

const toMinuteFieldValue = (seconds?: number) =>
  seconds ? String(Math.round(seconds / 60)) : "";

function formatRuntimeStartedAt(startedAt?: number) {
  if (!startedAt) return "--";
  return new Date(startedAt * 1000).toLocaleString("zh-CN", { hour12: false });
}

const localeOptions = [
  { value: "zh-CN", label: "简体中文" },
  { value: "en-US", label: "English" },
];

// 资源历史保留天数（服务端只接受 1 / 7 / 30，其它值保存会被拒绝）。
const resourceHistoryDayOptions = [
  { value: "1", label: "1 天" },
  { value: "7", label: "7 天" },
  { value: "30", label: "30 天" },
];

function normalizeLocaleValue(value?: string) {
  return value === "en-US" ? "en-US" : "zh-CN";
}

function joinListValue(values?: string[]) {
  return Array.isArray(values) ? values.join("\n") : "";
}

function parseListValue(value: string) {
  return value
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function adminAuthDraft(settings: SettingsView | null) {
  const adminAuth = settings?.admin_auth;
  const github = adminAuth?.github;
  const oidc = adminAuth?.oidc;
  return {
    passwordLoginEnabled: adminAuth?.password_login_enabled !== false,
    githubEnabled: Boolean(github?.enabled),
    githubDisplayName: github?.display_name || "GitHub",
    githubClientID: github?.client_id || "",
    githubClientSecret: "",
    githubScopes: joinListValue(github?.scopes),
    githubAllowedLogins: joinListValue(github?.allowed_logins),
    githubAllowedEmails: joinListValue(github?.allowed_emails),
    githubAllowedEmailDomains: joinListValue(github?.allowed_email_domains),
    githubRequireVerifiedEmail: Boolean(github?.require_verified_email),
    oidcEnabled: Boolean(oidc?.enabled),
    oidcDisplayName: oidc?.display_name || "OpenID Connect",
    oidcIssuerURL: oidc?.issuer_url || "",
    oidcClientID: oidc?.client_id || "",
    oidcClientSecret: "",
    oidcScopes: joinListValue(oidc?.scopes),
    oidcAllowedSubjects: joinListValue(oidc?.allowed_subjects),
    oidcAllowedEmails: joinListValue(oidc?.allowed_emails),
    oidcAllowedEmailDomains: joinListValue(oidc?.allowed_email_domains),
    oidcRequireEmailVerified: Boolean(oidc?.require_email_verified),
  };
}

type AdminAuthDraft = ReturnType<typeof adminAuthDraft>;

function adminAuthPayload(draft: AdminAuthDraft): AdminAuthSettings {
  return {
    password_login_enabled: draft.passwordLoginEnabled,
    github: {
      enabled: draft.githubEnabled,
      display_name: draft.githubDisplayName.trim(),
      client_id: draft.githubClientID.trim(),
      client_secret: draft.githubClientSecret.trim(),
      scopes: parseListValue(draft.githubScopes),
      allowed_logins: parseListValue(draft.githubAllowedLogins),
      allowed_emails: parseListValue(draft.githubAllowedEmails),
      allowed_email_domains: parseListValue(draft.githubAllowedEmailDomains),
      require_verified_email: draft.githubRequireVerifiedEmail,
    },
    oidc: {
      enabled: draft.oidcEnabled,
      display_name: draft.oidcDisplayName.trim(),
      issuer_url: draft.oidcIssuerURL.trim(),
      client_id: draft.oidcClientID.trim(),
      client_secret: draft.oidcClientSecret.trim(),
      scopes: parseListValue(draft.oidcScopes),
      allowed_subjects: parseListValue(draft.oidcAllowedSubjects),
      allowed_emails: parseListValue(draft.oidcAllowedEmails),
      allowed_email_domains: parseListValue(draft.oidcAllowedEmailDomains),
      require_email_verified: draft.oidcRequireEmailVerified,
    },
  };
}

function basicSettingsDraft(settings: SettingsView | null) {
  return {
    adminPath: settings?.admin_path || "",
    adminUser: settings?.admin_user || "",
    turnstileSiteKey: settings?.turnstile_site_key || "",
    turnstileSecretKey: settings?.turnstile_secret_key || "",
    agentToken: settings?.agent_token || "",
    agentEndpoint: settings?.agent_endpoint || "",
    siteTitle: settings?.site_title || "",
    siteIcon: settings?.site_icon || "",
    siteBackgroundImage: settings?.site_background_image || "",
    homeTitle: settings?.home_title || "",
    homeSubtitle: settings?.home_subtitle || "",
    locale: normalizeLocaleValue(settings?.locale),
    regionGroupEnabled: settings?.region_group_enabled !== false,
    loginFailLimit: String(settings?.login_fail_limit || 0),
    loginFailWindow: toMinuteFieldValue(settings?.login_fail_window_sec),
    loginLockMinutes: toMinuteFieldValue(settings?.login_lock_sec),
    resourceHistoryDays: String(settings?.resource_history_days || 7),
    adminAuth: adminAuthDraft(settings),
  };
}

type BasicSettingsDraft = ReturnType<typeof basicSettingsDraft>;

function basicSettingsNonLocaleSignature(draft: BasicSettingsDraft) {
  return draftSignature({ ...draft, locale: "" });
}

function parseStrictIntegerInput(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return null;
  }
  const value = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(value) ? value : null;
}

type BasicSettingsStringField = {
  [K in keyof BasicSettingsDraft]: BasicSettingsDraft[K] extends string ? K : never;
}[keyof BasicSettingsDraft];

// F3 第 4 条：字段 → 分区映射（草稿字段名，camelCase）。
// snake_case 的 payload 字段族（admin_auth.* / login_fail_* / login_lock_* /
// turnstile_* / agent_* / admin_* / site* / home* / locale）由下方关键词表覆盖。
const basicFieldSectionMap: Record<string, string> = {
  // credentials：admin_path / admin_user / admin_pass
  adminPath: "credentials",
  adminUser: "credentials",
  adminPass: "credentials",
  // security：admin_auth.* / login_fail_* / login_lock_* / turnstile_*
  adminAuth: "security",
  loginFailLimit: "security",
  loginFailWindow: "security",
  loginLockMinutes: "security",
  turnstileSiteKey: "security",
  turnstileSecretKey: "security",
  // agent
  agentEndpoint: "agent",
  agentToken: "agent",
  // site：site* / home* / locale
  siteTitle: "site",
  siteIcon: "site",
  siteBackgroundImage: "site",
  homeTitle: "site",
  homeSubtitle: "site",
  locale: "site",
  regionGroupEnabled: "site",
  // system：resource_history_days
  resourceHistoryDays: "system",
};

// F3 第 4 条：服务端错误文案关键词 → 分区。文档点名的关键词为 turnstile、login_fail、
// oauth / oidc → security，agent_endpoint → agent；其余条目是同族字段在服务端实际
// 返回文案中的写法（login_lock、空格形式的 “agent endpoint” / “admin path”、
// agent_token、site_icon 等），一并收录以保证红点能落到出错字段所在的分区。
const BASIC_SERVER_ERROR_KEYWORD_SECTIONS: ReadonlyArray<readonly [string, string]> = [
  ["turnstile", "security"],
  ["login_fail", "security"],
  ["login_lock", "security"],
  ["oauth", "security"],
  ["oidc", "security"],
  ["admin_auth", "security"],
  ["agent_endpoint", "agent"],
  ["agent endpoint", "agent"],
  ["agent_token", "agent"],
  ["admin_path", "credentials"],
  ["admin path", "credentials"],
  ["admin_user", "credentials"],
  ["admin_pass", "credentials"],
  ["site_icon", "site"],
  ["site_background_image", "site"],
  ["resource_history_days", "system"],
];

type BasicSettingsErrorField =
  | "agentEndpoint"
  | "siteIcon"
  | "siteBackgroundImage"
  | "turnstileSiteKey"
  | "turnstileSecretKey"
  | "resourceHistoryDays";

type BasicSettingsFieldErrors = Partial<Record<BasicSettingsErrorField, string>>;

function BasicFieldError({ id, message }: { id: string; message?: string }) {
  if (!message) {
    return null;
  }
  return (
    <p id={id} className={adminFieldErrorClass} aria-live="polite">
      {message}
    </p>
  );
}

const BASIC_ERROR_FIELD_ELEMENT_IDS: Record<BasicSettingsErrorField, string> = {
  agentEndpoint: "agent-endpoint",
  siteIcon: "site-icon",
  siteBackgroundImage: "site-background-image",
  turnstileSiteKey: "turnstile-site-key",
  turnstileSecretKey: "turnstile-secret-key",
  resourceHistoryDays: "resource-history-days",
};

function basicFieldErrorsFromMessage(message: string): BasicSettingsFieldErrors {
  const trimmed = message.trim();
  if (!trimmed) {
    return {};
  }
  const normalized = trimmed.toLowerCase();
  const next: BasicSettingsFieldErrors = {};
  if (normalized.includes("site_icon")) {
    next.siteIcon = trimmed;
  }
  if (normalized.includes("site_background_image")) {
    next.siteBackgroundImage = trimmed;
  }
  if (normalized.includes("agent_endpoint") || normalized.includes("agent endpoint")) {
    next.agentEndpoint = trimmed;
  }
  if (normalized.includes("resource_history_days")) {
    next.resourceHistoryDays = trimmed;
  }
  if (normalized.includes("turnstile")) {
    if (normalized.includes("turnstile_secret_key") || normalized.includes("secret key")) {
      next.turnstileSecretKey = trimmed;
    } else if (normalized.includes("turnstile_site_key")) {
      next.turnstileSiteKey = trimmed;
    } else {
      next.turnstileSecretKey = trimmed;
    }
  }
  return next;
}

// 服务端错误文案 → 存在校验错误的分区列表；无命中的关键词则返回空数组。
function basicErrorSectionsFromMessage(message: string): string[] {
  const normalized = message.toLowerCase();
  const sections = new Set<string>();
  for (const [keyword, section] of BASIC_SERVER_ERROR_KEYWORD_SECTIONS) {
    if (normalized.includes(keyword)) {
      sections.add(section);
    }
  }
  for (const field of Object.keys(basicFieldSectionMap)) {
    if (normalized.includes(field.toLowerCase())) {
      sections.add(basicFieldSectionMap[field]);
    }
  }
  return Array.from(sections);
}

export default function BasicSettings({
  settings,
  section,
  onDirtyChange,
  onNavigate,
  onRequestSectionChange,
  onSave,
  onExport,
  onImport,
  systemUpdateInfo,
  refreshingSystemUpdate,
  startingSystemUpdate,
  onRefreshSystemUpdate,
  onTriggerSystemUpdate,
  onValidationErrorSectionsChange,
}: BasicSettingsProps) {

  const [basicDraft, setBasicDraft] = useState<BasicSettingsDraft>(() => basicSettingsDraft(settings));
  const [adminPass, setAdminPass] = useState("");
  const [importRecovery, setImportRecovery] = useState<ImportedSecretsRecoverySummary | null>(
    () => loadStoredImportRecovery(),
  );
  const incomingSourceDraft = basicSettingsDraft(settings);
  const incomingSourceSignature = draftSignature({ ...incomingSourceDraft, adminPass: "" });
  const incomingNonLocaleSignature = basicSettingsNonLocaleSignature(incomingSourceDraft);
  const incomingLocale = incomingSourceDraft.locale;
  const lastSourceRef = useRef({
    loaded: settings !== null,
    locale: incomingLocale,
    nonLocaleSignature: incomingNonLocaleSignature,
  });
  // F3 第 4 条：保存被服务端拒绝时按错误文案映射出的出错分区（侧栏红点数据源）。
  const [validationErrorSections, setValidationErrorSections] = useState<readonly string[]>([]);
  const [fieldErrors, setFieldErrors] = useState<BasicSettingsFieldErrors>({});
  // 「检查」请求失败标记：版本行副标题显示「检查失败」（F3 system 分区版式）。
  const [lastCheckFailed, setLastCheckFailed] = useState(false);
  const {
    adminPath,
    adminUser,
    turnstileSiteKey,
    turnstileSecretKey,
    agentToken,
    agentEndpoint,
    siteTitle,
    siteIcon,
    siteBackgroundImage,
    homeTitle,
    homeSubtitle,
    locale,
    regionGroupEnabled,
    loginFailLimit,
    loginFailWindow,
    loginLockMinutes,
    resourceHistoryDays,
    adminAuth: adminAuthDraftValue,
  } = basicDraft;
  const [isSaving, setIsSaving] = useState(false);
  const [isConfirmOpen, setIsConfirmOpen] = useState(false);
  const [isImportConfirmOpen, setIsImportConfirmOpen] = useState(false);
  const [isImporting, setIsImporting] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const isBusy = isSaving || isImporting;
  // settings 尚未加载成功时，草稿是空的；此时保存会把空值整份 PATCH 上去，清空站点与鉴权配置。
  // 沿用 ServerManagement 的 catalogLoaded 约定，settings===null 一律禁止保存。
  const settingsLoaded = settings !== null;

  const currentDraftSignature = draftSignature({ ...basicDraft, adminPass });
  const isLocaleOnlySettingsUpdate =
    lastSourceRef.current.loaded &&
    settingsLoaded &&
    incomingLocale !== lastSourceRef.current.locale &&
    incomingNonLocaleSignature === lastSourceRef.current.nonLocaleSignature;

  const [sourceSignature, absorbSourceSignature, discardDraft] = useDraftReconcile({
    draftSignature: currentDraftSignature,
    nextSourceSignature: incomingSourceSignature,
    isBusy: isBusy || isLocaleOnlySettingsUpdate,
    resetDraft: () => {
      const next = basicSettingsDraft(settings);
      lastSourceRef.current = {
        loaded: settings !== null,
        locale: next.locale,
        nonLocaleSignature: basicSettingsNonLocaleSignature(next),
      };
      setBasicDraft(next);
      setAdminPass("");
    },
    warningText: "服务端基础设置已更新，当前未保存修改已保留。",
    onCleaned: () => {
      setIsConfirmOpen(false);
    },
  });
  // 当顶部/侧栏语言切换仅更新 settings.locale 时，若用户未在基础设置页手动改动
  // locale，则静默同步草稿中的 locale 并吸收服务端签名，避免误报「服务端基础设置已更新」冲突。
  useEffect(() => {
    if (isBusy) {
      return;
    }
    const prevSource = lastSourceRef.current;
    if (
      prevSource.loaded &&
      settingsLoaded &&
      incomingLocale !== prevSource.locale &&
      incomingNonLocaleSignature === prevSource.nonLocaleSignature
    ) {
      const prevLocale = prevSource.locale;
      lastSourceRef.current = {
        loaded: true,
        locale: incomingLocale,
        nonLocaleSignature: incomingNonLocaleSignature,
      };
      setBasicDraft((current) =>
        current.locale === prevLocale ? { ...current, locale: incomingLocale } : current,
      );
      absorbSourceSignature(incomingSourceSignature);
      return;
    }
    lastSourceRef.current = {
      loaded: settingsLoaded,
      locale: incomingLocale,
      nonLocaleSignature: incomingNonLocaleSignature,
    };
  }, [
    absorbSourceSignature,
    incomingLocale,
    incomingNonLocaleSignature,
    incomingSourceSignature,
    isBusy,
    settingsLoaded,
  ]);
  // A-03：isDirty 由「草稿签名 ≠ 已吸收的服务端签名」派生——改回原值后保存条自动消失。
  const isDirty = sourceSignature !== currentDraftSignature;

  // A-03 / D-07「放弃修改」：回到服务端当前配置，并清空校验错误（侧栏红点随之清除）。
  const discardDraftChanges = () => {
    discardDraft();
    setValidationErrorSections([]);
    setFieldErrors({});
  };

  // F3 卡片 3「运行信息」：进入 system 分区时从 F7 system/status 拉一次；
  // 失败静默（值保持「--」），401 由 apiFetch 统一登出。
  const [systemStatus, setSystemStatus] = useState<SystemStatusView | null>(null);
  useEffect(() => {
    if (resolveAdminSection("settings", section) !== "system") {
      return;
    }
    let cancelled = false;
    fetchSystemStatus()
      .then((status) => {
        if (!cancelled) {
          setSystemStatus(status);
        }
      })
      .catch(() => {

      });
    return () => {
      cancelled = true;
    };
  }, [section]);

  useDirtyNotification(onDirtyChange, isDirty);

  const updateBasicDraft = <TField extends keyof BasicSettingsDraft>(
    field: TField,
    value: BasicSettingsDraft[TField],
  ) => {
    if (isBusy) {
      return;
    }
    setBasicDraft((current) => ({ ...current, [field]: value }));
    const keysToClear: BasicSettingsErrorField[] =
      field === "turnstileSiteKey" || field === "turnstileSecretKey"
        ? ["turnstileSiteKey", "turnstileSecretKey"]
        : field in BASIC_ERROR_FIELD_ELEMENT_IDS
          ? [field as BasicSettingsErrorField]
          : [];
    if (keysToClear.length > 0) {
      setFieldErrors((current) => {
        if (!keysToClear.some((key) => Boolean(current[key]))) {
          return current;
        }
        const next = { ...current };
        for (const key of keysToClear) {
          delete next[key];
        }
        return next;
      });
    }
  };

  const handleTextFieldChange =
    (field: BasicSettingsStringField) =>
    (event: ChangeEvent<HTMLInputElement>) => {
      if (isBusy) {
        return;
      }
      updateBasicDraft(field, event.target.value);
    };

  const handleTextInputChange =
    (setter: (value: string) => void) =>
    (event: ChangeEvent<HTMLInputElement>) => {
      if (isBusy) {
        return;
      }
      setter(event.target.value);
    };

  const updateAdminAuthDraft = <TField extends keyof AdminAuthDraft>(field: TField, value: AdminAuthDraft[TField]) => {
    if (isBusy) {
      return;
    }
    setBasicDraft((current) => ({ ...current, adminAuth: { ...current.adminAuth, [field]: value } }));
  };

  const handleAdminAuthInputChange =
    <TField extends keyof AdminAuthDraft>(field: TField) =>
    (event: ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
      updateAdminAuthDraft(field, event.target.value as AdminAuthDraft[TField]);
    };

  const resetDirtyState = (closeConfirm = false) => {
    if (closeConfirm) {
      setIsConfirmOpen(false);
    }
  };

  const buildPayload = (): SettingsUpdate => {
    const payload: SettingsUpdate = {
      agent_endpoint: agentEndpoint.trim(),
      turnstile_site_key: turnstileSiteKey.trim(),
      site_title: siteTitle.trim(),
      site_icon: siteIcon.trim(),
      site_background_image: siteBackgroundImage.trim(),
      home_title: homeTitle.trim(),
      home_subtitle: homeSubtitle.trim(),
      locale: normalizeLocaleValue(locale),
      region_group_enabled: regionGroupEnabled,
      admin_auth: adminAuthPayload(adminAuthDraftValue),
    };

    if (turnstileSecretKey.trim()) {
      payload.turnstile_secret_key = turnstileSecretKey.trim();
    }

    const currentAgentToken = (settings?.agent_token || "").trim();
    if (agentToken.trim() && agentToken.trim() !== currentAgentToken) {
      payload.agent_token = agentToken.trim();
    }
    if (adminPath.trim() !== (settings?.admin_path || "")) payload.admin_path = adminPath.trim();
    if (adminUser.trim() && adminUser.trim() !== settings?.admin_user) payload.admin_user = adminUser.trim();
    if (adminPass.trim()) payload.admin_pass = adminPass.trim();

    if (loginFailLimit.trim() !== "") payload.login_fail_limit = Number.parseInt(loginFailLimit, 10) || 0;
    if (loginFailWindow.trim() !== "") {
      payload.login_fail_window_sec = Math.max(Number.parseInt(loginFailWindow, 10) || 0, 0) * 60;
    }
    if (loginLockMinutes.trim() !== "") {
      payload.login_lock_sec = Math.max(Number.parseInt(loginLockMinutes, 10) || 0, 0) * 60;
    }
    payload.resource_history_days = Number.parseInt(resourceHistoryDays, 10) || 7;

    return payload;
  };

  const runAction = useAsyncAction();

  // F3 第 4 条：把校验出错分区上报给侧栏红点；保存成功或本页卸载时清除。
  useEffect(() => {
    onValidationErrorSectionsChange?.(validationErrorSections);
  }, [validationErrorSections, onValidationErrorSectionsChange]);

  useEffect(() => () => onValidationErrorSectionsChange?.([]), [onValidationErrorSectionsChange]);

  const hasGithubAllowlist =
    parseListValue(adminAuthDraftValue.githubAllowedLogins).length > 0 ||
    parseListValue(adminAuthDraftValue.githubAllowedEmails).length > 0 ||
    parseListValue(adminAuthDraftValue.githubAllowedEmailDomains).length > 0;
  const hasOIDCAllowlist =
    parseListValue(adminAuthDraftValue.oidcAllowedSubjects).length > 0 ||
    parseListValue(adminAuthDraftValue.oidcAllowedEmails).length > 0 ||
    parseListValue(adminAuthDraftValue.oidcAllowedEmailDomains).length > 0;
  const githubReadyForAuth =
    adminAuthDraftValue.githubEnabled &&
    Boolean(adminAuthDraftValue.githubClientID.trim()) &&
    hasGithubAllowlist;
  const oidcReadyForAuth =
    adminAuthDraftValue.oidcEnabled &&
    isValidHTTPURL(adminAuthDraftValue.oidcIssuerURL.trim()) &&
    Boolean(adminAuthDraftValue.oidcClientID.trim()) &&
    hasOIDCAllowlist;
  const hasConfiguredOAuthProvider = githubReadyForAuth || oidcReadyForAuth;

  const validateBasicSettings = (): {
    error: string;
    section: string;
    fieldErrors?: BasicSettingsFieldErrors;
    firstField?: BasicSettingsErrorField;
  } | null => {
    const trimmedAdminPath = adminPath.trim();
    if (!trimmedAdminPath) {
      return { error: "后台路径不能为空。", section: "credentials" };
    }
    if (/[\s?#]/.test(trimmedAdminPath) || trimmedAdminPath.includes("..")) {
      return { error: "后台路径不能包含空格、?、# 或 ..。", section: "credentials" };
    }
    if (normalizeAdminPathCompare(trimmedAdminPath) === "/") {
      return { error: "后台路径不能为根路径 /。", section: "credentials" };
    }
    if (!adminUser.trim()) {
      return { error: "管理员账号不能为空。", section: "credentials" };
    }
    if (adminAuthDraftValue.githubEnabled) {
      if (!adminAuthDraftValue.githubClientID.trim()) {
        return { error: "启用 GitHub OAuth 时必须填写 Client ID。", section: "security" };
      }
      const savedGithubClientID = (settings?.admin_auth?.github?.client_id || "").trim();
      const githubClientChanged =
        !savedGithubClientID || adminAuthDraftValue.githubClientID.trim() !== savedGithubClientID;
      if (githubClientChanged && !adminAuthDraftValue.githubClientSecret.trim()) {
        return { error: "启用 GitHub OAuth 时必须填写 Client Secret。", section: "security" };
      }
      if (!hasGithubAllowlist) {
        return {
          error: "启用 GitHub OAuth 时至少填写一个允许的用户名、邮箱或邮箱域名。",
          section: "security",
        };
      }
    }
    if (adminAuthDraftValue.oidcEnabled) {
      if (!isValidHTTPURL(adminAuthDraftValue.oidcIssuerURL.trim())) {
        return {
          error: "启用自定义 OIDC 时 Issuer URL 需为有效的 http:// 或 https:// 地址。",
          section: "security",
        };
      }
      if (!adminAuthDraftValue.oidcClientID.trim()) {
        return { error: "启用自定义 OIDC 时必须填写 Client ID。", section: "security" };
      }
      const savedOIDCIssuer = (settings?.admin_auth?.oidc?.issuer_url || "").trim();
      const savedOIDCClientID = (settings?.admin_auth?.oidc?.client_id || "").trim();
      const oidcIdentityChanged =
        !savedOIDCClientID ||
        adminAuthDraftValue.oidcClientID.trim() !== savedOIDCClientID ||
        adminAuthDraftValue.oidcIssuerURL.trim() !== savedOIDCIssuer;
      if (oidcIdentityChanged && !adminAuthDraftValue.oidcClientSecret.trim()) {
        return { error: "启用自定义 OIDC 时必须填写 Client Secret。", section: "security" };
      }
      if (!hasOIDCAllowlist) {
        return {
          error: "启用自定义 OIDC 时至少填写一个允许的 Subject、邮箱或邮箱域名。",
          section: "security",
        };
      }
    }
    if (
      !adminAuthDraftValue.passwordLoginEnabled &&
      !adminAuthDraftValue.githubEnabled &&
      !adminAuthDraftValue.oidcEnabled
    ) {
      return {
        error: "已关闭密码登录且未启用任何 OAuth / OIDC 登录方式，请至少保留一种登录方式。",
        section: "security",
      };
    }
    const failLimit = parseStrictIntegerInput(loginFailLimit);
    if (failLimit === null || failLimit < 0) {
      return {
        error: "失败次数上限需为大于或等于 0 的整数。",
        section: "security",
      };
    }
    const failWindow = parseStrictIntegerInput(loginFailWindow);
    if (failWindow === null || failWindow < 1 || failWindow > 1440) {
      return {
        error: "统计窗口需为 1 - 1440 分钟之间的整数。",
        section: "security",
      };
    }
    const lockMinutes = parseStrictIntegerInput(loginLockMinutes);
    if (lockMinutes === null || lockMinutes < 1 || lockMinutes > 1440) {
      return {
        error: "锁定时长需为 1 - 1440 分钟之间的整数。",
        section: "security",
      };
    }
    const savedTurnstileSiteKey = (settings?.turnstile_site_key || "").trim();
    const nextTurnstileSiteKey = turnstileSiteKey.trim();
    const nextTurnstileSecretKey = turnstileSecretKey.trim();
    if (nextTurnstileSiteKey && !nextTurnstileSecretKey) {
      if (!savedTurnstileSiteKey) {
        const error = "启用 Turnstile 时必须同时填写 Secret Key。";
        return {
          error,
          section: "security",
          fieldErrors: { turnstileSecretKey: error },
          firstField: "turnstileSecretKey",
        };
      }
      if (nextTurnstileSiteKey !== savedTurnstileSiteKey) {
        const error = "更换 Site Key 时必须同时填写新的 Secret Key。";
        return {
          error,
          section: "security",
          fieldErrors: { turnstileSecretKey: error },
          firstField: "turnstileSecretKey",
        };
      }
    } else if (!nextTurnstileSiteKey && nextTurnstileSecretKey) {
      const error = "填写 Secret Key 时必须同时填写 Site Key。";
      return {
        error,
        section: "security",
        fieldErrors: { turnstileSiteKey: error },
        firstField: "turnstileSiteKey",
      };
    }
    const agentEndpointError = validateAgentEndpointInput(agentEndpoint);
    if (agentEndpointError) {
      return {
        error: agentEndpointError,
        section: "agent",
        fieldErrors: { agentEndpoint: agentEndpointError },
        firstField: "agentEndpoint",
      };
    }
    if (settings?.agent_token_set && !agentToken.trim()) {
      return {
        error: "已配置的 Agent Token 不能清空；如需更换请输入新值。",
        section: "agent",
      };
    }
    const siteErrors: BasicSettingsFieldErrors = {};
    const siteIconError = validatePublicImageURL(siteIcon, "站点 Icon");
    if (siteIconError) {
      siteErrors.siteIcon = siteIconError;
    }
    const siteBackgroundError = validatePublicImageURL(siteBackgroundImage, "首页背景图");
    if (siteBackgroundError) {
      siteErrors.siteBackgroundImage = siteBackgroundError;
    }
    if (siteIconError || siteBackgroundError) {
      return {
        error: siteIconError || siteBackgroundError || "",
        section: "site",
        fieldErrors: siteErrors,
        firstField: siteIconError ? "siteIcon" : "siteBackgroundImage",
      };
    }
    return null;
  };

  const applyClientValidationFailure = (
    validationError: NonNullable<ReturnType<typeof validateBasicSettings>>,
  ) => {
    setFieldErrors(validationError.fieldErrors ?? {});
    setValidationErrorSections([validationError.section]);
    if (validationError.section !== activeSection) {
      onRequestSectionChange?.(validationError.section);
    }
    if (validationError.firstField) {
      const targetId = BASIC_ERROR_FIELD_ELEMENT_IDS[validationError.firstField];
      window.requestAnimationFrame(() => {
        document.getElementById(targetId)?.focus();
      });
    }
    toast.error(validationError.error);
  };

  const persistSettings = () => {
    if (isBusy || !settingsLoaded) {
      return;
    }
    const validationError = validateBasicSettings();
    if (validationError) {
      setIsConfirmOpen(false);
      applyClientValidationFailure(validationError);
      return;
    }
    const previousPath = settings?.admin_path || "";
    const previousUser = settings?.admin_user || "";
    const submittedAdminPass = adminPass.trim();
    void runAction({
      action: async () => {
        try {
          const next = await onSave(buildPayload());
          setValidationErrorSections([]);
          setFieldErrors({});
          return next;
        } catch (error) {
          const message = error instanceof Error ? error.message : "";
          const errorSections = basicErrorSectionsFromMessage(message);
          setValidationErrorSections(errorSections);
          setFieldErrors(basicFieldErrorsFromMessage(message));
          if (errorSections.length > 0 && !errorSections.includes(activeSection || "")) {
            onRequestSectionChange?.(errorSections[0]);
          }
          throw error;
        }
      },
      fallbackError: "保存基础设置失败",
      successToast: (next) => {
        const messages = ["基础设置已保存"];
        if (next.admin_path && next.admin_path !== previousPath) {
          messages.push(`后台路径已更新为 ${next.admin_path}，正在跳转至新地址…`);
        }
        if (next.admin_user && next.admin_user !== previousUser) {
          messages.push("管理员账号已变更，登录态已自动刷新");
        }
        if (submittedAdminPass) {
          messages.push("密码已更新，登录态已自动刷新");
        }
        return messages.join("；");
      },
      onSuccess: (next) => {
        const canonicalDraft = basicSettingsDraft(next);
        lastSourceRef.current = {
          loaded: true,
          locale: canonicalDraft.locale,
          nonLocaleSignature: basicSettingsNonLocaleSignature(canonicalDraft),
        };
        setBasicDraft(canonicalDraft);
        setAdminPass("");
        absorbSourceSignature(draftSignature({ ...canonicalDraft, adminPass: "" }));
        resetDirtyState(true);
        if (next.admin_path && next.admin_path !== previousPath) {
          const nextAdminPath = adminAppLocation(next.admin_path);
          const currentLocation = `${window.location.pathname}${window.location.search}${window.location.hash}`;
          if (nextAdminPath && currentLocation !== nextAdminPath) {
            // 修改 admin_path 后旧路由已 404，需整页跳转到新入口以确保按需加载的脚本块从新基路径解析。
            window.history.replaceState({}, "", nextAdminPath);
            window.setTimeout(() => {
              window.location.replace(nextAdminPath);
            }, 600);
          }
        }
      },
      setBusy: setIsSaving,
    });
  };

  const handleImport = (file: File) => {
    if (isBusy) {
      return;
    }

    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
    const previousPath = settings?.admin_path || "";
    void runAction({
      action: async () => {
        const payload = await parseJSONFile(file);
        return onImport(payload);
      },
      fallbackError: "导入配置失败",
      successToast: (response) => {
        const messages = ["配置已导入"];
        if (response.settings?.admin_path && response.settings.admin_path !== previousPath) {
          messages.push(`后台路径已更新为 ${response.settings.admin_path}，正在跳转至新地址…`);
        }
        // P1：导出配置不含密钥，导入后必填项不全的渠道会静默失败；直接告知需要
        // 重新填写多少条，引导到渠道设置补全（与 App 的提示共用同一处文案）。
        const missingSecretNotice = missingSecretChannelsNotice(response.settings);
        if (missingSecretNotice) {
          messages.push(missingSecretNotice);
        }
        return messages.join("；");
      },
      onSuccess: (response) => {
        const canonicalSettings = response.settings ?? settings;
        const canonicalDraft = basicSettingsDraft(canonicalSettings);
        lastSourceRef.current = {
          loaded: canonicalSettings !== null,
          locale: canonicalDraft.locale,
          nonLocaleSignature: basicSettingsNonLocaleSignature(canonicalDraft),
        };
        setBasicDraft(canonicalDraft);
        setAdminPass("");
        absorbSourceSignature(draftSignature({ ...canonicalDraft, adminPass: "" }));
        resetDirtyState(true);
        const recovery = inspectImportedSecretsRecovery(canonicalSettings);
        const needsRecovery = hasImportedSecretsRecovery(recovery);
        const nextPath = response.settings?.admin_path || "";
        if (nextPath && nextPath !== previousPath) {
          const nextAdminPath = adminAppLocation(nextPath);
          const currentLocation = `${window.location.pathname}${window.location.search}${window.location.hash}`;
          if (nextAdminPath && currentLocation !== nextAdminPath) {
            if (needsRecovery) {
              try {
                window.sessionStorage.setItem(IMPORT_RECOVERY_STORAGE_KEY, JSON.stringify(recovery));
              } catch {
                // ignore storage failures in private contexts
              }
            }
            window.history.replaceState({}, "", nextAdminPath);
            window.setTimeout(() => {
              window.location.replace(nextAdminPath);
            }, 600);
            return;
          }
        }
        setImportRecovery(needsRecovery ? recovery : null);
      },
      setBusy: setIsImporting,
    });
  };

  // F3 system 分区「版本」行：按五种状态推导副标题文案与配色。
  // 优先级：不支持在线更新 → 更新中/有新版本 → 正在检查 → 检查失败 → 已是最新。
  const systemUpdateUnsupported = systemUpdateInfo?.supported === false;
  const systemAlreadyLatest = Boolean(
    systemUpdateInfo?.supported !== false &&
      systemUpdateInfo?.latest_version &&
      !systemUpdateInfo.available,
  );
  const systemUpdateEntryVisible = Boolean(systemUpdateInfo?.available || systemUpdateInfo?.updating);
  const systemUpdateBusy = startingSystemUpdate || Boolean(systemUpdateInfo?.updating);
  const systemUpdateActionDisabled =
    startingSystemUpdate ||
    refreshingSystemUpdate ||
    systemUpdateInfo?.supported === false ||
    systemUpdateInfo?.updating;

  const systemVersionLabel = formatVersionLabel(
    systemUpdateInfo?.current_version || settings?.version,
  );
  const systemVersionStatus = (() => {
    if (systemUpdateUnsupported) {
      return { text: "当前部署不支持在线更新", tone: "default" as const };
    }
    // updating 优先于 refreshing：更新期间的 1.5s 轮询不应把副标题闪回「正在检查…」。
    if (systemUpdateInfo?.updating) {
      return {
        text: `发现新版本 ${formatVersionLabel(systemUpdateInfo.latest_version || "")}`,
        tone: "accent" as const,
      };
    }
    if (refreshingSystemUpdate) {
      return { text: "正在检查…", tone: "default" as const };
    }
    if (lastCheckFailed) {
      return { text: "检查失败", tone: "danger" as const };
    }
    if (systemUpdateInfo?.available) {
      return {
        text: `发现新版本 ${formatVersionLabel(systemUpdateInfo.latest_version || "")}`,
        tone: "accent" as const,
      };
    }
    if (systemAlreadyLatest) {
      return { text: "已是最新", tone: "default" as const };
    }
    return { text: "未检查", tone: "default" as const };
  })();
  const systemVersionStatusToneClass =
    systemVersionStatus.tone === "accent"
      ? "text-kumo-link"
      : systemVersionStatus.tone === "danger"
        ? "text-kumo-danger"
        : "text-kumo-subtle";

  const handleCheckSystemUpdate = () => {
    setLastCheckFailed(false);
    onRefreshSystemUpdate()
      .then(() => {
        setLastCheckFailed(false);
      })
      .catch((error) => {
        // 检查失败仅在副标题短暂标注；错误本身仍走原有 toast 通道。
        setLastCheckFailed(true);
        reportUpdateActionError(error, "刷新服务端更新状态失败");
      });
  };

  // 与侧栏共用 ADMIN_PAGE_SECTIONS 这一份分区定义；非法 section 回落第一分区。
  const basicSections = adminPageSections("settings");
  const activeSection = resolveAdminSection("settings", section);
  const activeSectionLabel =
    basicSections.find((item) => item.id === activeSection)?.label || basicSections[0].label;
  const effectiveAgentEndpoint =
    agentEndpoint.trim() || settings?.agent_endpoint_suggestion?.trim() || "";
  const isAgentEndpointLoopback = isLoopbackAgentHost(effectiveAgentEndpoint);
  const adminPathChanged =
    Boolean(adminPath.trim()) &&
    normalizeAdminPathCompare(adminPath) !== normalizeAdminPathCompare(settings?.admin_path || "");
  const nextNormalizedAdminPath = normalizeAdminPathCompare(adminPath);
  const disablingPasswordLogin =
    settings?.admin_auth?.password_login_enabled !== false &&
    !adminAuthDraftValue.passwordLoginEnabled;

  return (
    // E-03：设置页窄版外壳（页头、表单同宽 880px）；A-12：保存入口移入浮动保存条，
    // isDirty 为假时页头不显示保存按钮（0.1.2）。
    <div className={adminNarrowPageShellClass}>
      <AdminPageHeader
        breadcrumb={
          <>
            <span>基础设置</span>
            <CaretRightIcon aria-hidden="true" className="h-3 w-3" />
          </>
        }
        title={activeSectionLabel}
      />

      {activeSection === "credentials" ? (
        <AdminSectionPanel label="入口凭证">
          <AdminGroupedCard>
            <AdminGroupedFieldRow
              label="后台路径"
              htmlFor="admin-path"
              hint="修改后旧入口地址会立即失效，保存后页面将自动跳转到新地址；如使用反向代理请同步更新。"
            >
              <Input
                id="admin-path"
                name="admin-path"
                aria-label="后台路径"
                autoComplete="off"
                className="w-full data-text text-sm max-sm:text-base"
                value={adminPath}
                disabled={isBusy}
                onChange={handleTextFieldChange("adminPath")}
                placeholder="例如：/cm-admin…"
              />
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="管理员账号" htmlFor="admin-user">
              <Input
                id="admin-user"
                name="admin-user"
                aria-label="管理员账号"
                className="w-full text-sm max-sm:text-base"
                autoComplete="username"
                value={adminUser}
                disabled={isBusy}
                onChange={handleTextFieldChange("adminUser")}
              />
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="新密码" htmlFor="admin-pass" hint="留空则不修改当前密码。">
              <div className="w-full">
                <SensitiveInput
                  id="admin-pass"
                  name="admin-pass"
                  aria-label="新密码"
                  className="w-full text-sm max-sm:text-base"
                  autoComplete="new-password"
                  value={adminPass}
                  disabled={isBusy}
                  onChange={handleTextInputChange(setAdminPass)}
                />
              </div>
            </AdminGroupedFieldRow>
          </AdminGroupedCard>
        </AdminSectionPanel>
      ) : null}

      {/* F3 security 分区：合并原 oauth / bruteforce / turnstile 三个分区，
          按序渲染三组卡片；字段 id / name 与校验逻辑保持不变，只改外层条件。 */}
      {activeSection === "security" ? (
        <div className="space-y-6">
        <AdminSectionPanel label="OAuth / OIDC 登录" className="space-y-6">
          <AdminGroupedCard>
            <AdminGroupedSwitchRow
              label="启用密码登录"
              htmlFor="password-login-enabled"
              hint="关闭后只能通过已配置的 OAuth / OIDC 提供商登录。"
            >
              <Switch
                id="password-login-enabled"
                aria-label="启用密码登录"
                size="base"
                checked={adminAuthDraftValue.passwordLoginEnabled}
                disabled={isBusy}
                onCheckedChange={(checked) => updateAdminAuthDraft("passwordLoginEnabled", Boolean(checked))}
              />
            </AdminGroupedSwitchRow>
          </AdminGroupedCard>
          {!adminAuthDraftValue.passwordLoginEnabled ? (
            !hasConfiguredOAuthProvider ? (
              <Banner
                role="alert"
                variant="error"
                icon={<WarningCircleIcon weight="fill" className="h-5 w-5" />}
                className="text-[13px] leading-relaxed"
              >
                <span>
                  {!adminAuthDraftValue.githubEnabled && !adminAuthDraftValue.oidcEnabled
                    ? "已关闭密码登录且未启用任何 OAuth / OIDC 登录方式，请至少保留一种可用登录方式后才能保存。"
                    : "已关闭密码登录，但当前启用的 OAuth / OIDC 尚未填写完整（需要 Client ID、允许列表等），补全前无法保存。"}
                </span>
              </Banner>
            ) : (
              <Banner
                role="status"
                variant="alert"
                icon={<WarningIcon weight="fill" className="h-5 w-5" />}
                className="text-[13px] leading-relaxed"
              >
                <span>关闭密码登录后，建议先在无痕窗口验证 OAuth / OIDC 登录可用，再退出当前会话。</span>
              </Banner>
            )
          ) : null}

          <AdminSectionPanel label="GitHub OAuth" title="GitHub OAuth">
            <AdminGroupedCard>
              <AdminGroupedSwitchRow
                label="启用"
                htmlFor="github-oauth-enabled"
                hint="使用 GitHub 用户、邮箱或邮箱域名作为允许列表。"
              >
                <Switch
                  id="github-oauth-enabled"
                  aria-label="启用"
                  size="base"
                  checked={adminAuthDraftValue.githubEnabled}
                  disabled={isBusy}
                  onCheckedChange={(checked) => updateAdminAuthDraft("githubEnabled", Boolean(checked))}
                />
              </AdminGroupedSwitchRow>
              <AdminGroupedFieldRow label="显示名称" htmlFor="github-display-name">
                <Input
                  id="github-display-name"
                  name="github-display-name"
                  aria-label="显示名称"
                  className="w-full text-sm max-sm:text-base"
                  value={adminAuthDraftValue.githubDisplayName}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("githubDisplayName")}
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="Client ID" htmlFor="github-client-id">
                <Input
                  id="github-client-id"
                  name="github-client-id"
                  aria-label="Client ID"
                  autoComplete="off"
                  className="w-full data-text text-sm max-sm:text-base"
                  value={adminAuthDraftValue.githubClientID}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("githubClientID")}
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow
                label="Client Secret"
                htmlFor="github-client-secret"
                hint="重置后留空 = 保留当前 Secret，不会清空。"
              >
                <div className="w-full">
                  <SensitiveInput
                    id="github-client-secret"
                    name="github-client-secret"
                    aria-label="Client Secret"
                    autoComplete="off"
                    className="w-full data-text text-sm max-sm:text-base"
                    value={adminAuthDraftValue.githubClientSecret}
                    disabled={isBusy}
                    onChange={handleAdminAuthInputChange("githubClientSecret")}
                    placeholder="留空则保留当前 Secret"
                  />
                </div>
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="Scopes" htmlFor="github-scopes">
                <InputArea
                  id="github-scopes"
                  name="github-scopes"
                  aria-label="Scopes"
                  className="min-h-[88px] w-full resize-y text-sm leading-relaxed max-sm:text-base"
                  value={adminAuthDraftValue.githubScopes}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("githubScopes")}
                  placeholder={"read:user\nuser:email"}
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="允许的用户名" htmlFor="github-allowed-logins">
                <InputArea
                  id="github-allowed-logins"
                  name="github-allowed-logins"
                  aria-label="允许的用户名"
                  className="min-h-[88px] w-full resize-y text-sm leading-relaxed max-sm:text-base"
                  value={adminAuthDraftValue.githubAllowedLogins}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("githubAllowedLogins")}
                  placeholder="octocat"
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="允许的邮箱" htmlFor="github-allowed-emails">
                <InputArea
                  id="github-allowed-emails"
                  name="github-allowed-emails"
                  aria-label="允许的邮箱"
                  className="min-h-[88px] w-full resize-y text-sm leading-relaxed max-sm:text-base"
                  value={adminAuthDraftValue.githubAllowedEmails}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("githubAllowedEmails")}
                  placeholder="admin@example.com"
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="允许的邮箱域名" htmlFor="github-allowed-domains">
                <InputArea
                  id="github-allowed-domains"
                  name="github-allowed-domains"
                  aria-label="允许的邮箱域名"
                  className="min-h-[88px] w-full resize-y text-sm leading-relaxed max-sm:text-base"
                  value={adminAuthDraftValue.githubAllowedEmailDomains}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("githubAllowedEmailDomains")}
                  placeholder="example.com"
                />
              </AdminGroupedFieldRow>
              <AdminGroupedSwitchRow label="要求已验证邮箱" htmlFor="github-require-verified-email">
                <Switch
                  id="github-require-verified-email"
                  aria-label="要求已验证邮箱"
                  size="base"
                  checked={adminAuthDraftValue.githubRequireVerifiedEmail}
                  disabled={isBusy}
                  onCheckedChange={(checked) => updateAdminAuthDraft("githubRequireVerifiedEmail", Boolean(checked))}
                />
              </AdminGroupedSwitchRow>
            </AdminGroupedCard>
          </AdminSectionPanel>

          <AdminSectionPanel label="自定义 OIDC" title="自定义 OIDC">
            <AdminGroupedCard>
              <AdminGroupedSwitchRow
                label="启用"
                htmlFor="oidc-enabled"
                hint="支持 Google、Authelia、Zitadel 或其他 OpenID Connect Issuer。"
              >
                <Switch
                  id="oidc-enabled"
                  aria-label="启用"
                  size="base"
                  checked={adminAuthDraftValue.oidcEnabled}
                  disabled={isBusy}
                  onCheckedChange={(checked) => updateAdminAuthDraft("oidcEnabled", Boolean(checked))}
                />
              </AdminGroupedSwitchRow>
              <AdminGroupedFieldRow label="显示名称" htmlFor="oidc-display-name">
                <Input
                  id="oidc-display-name"
                  name="oidc-display-name"
                  aria-label="显示名称"
                  className="w-full text-sm max-sm:text-base"
                  value={adminAuthDraftValue.oidcDisplayName}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("oidcDisplayName")}
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="Issuer URL" htmlFor="oidc-issuer-url">
                <Input
                  id="oidc-issuer-url"
                  name="oidc-issuer-url"
                  aria-label="Issuer URL"
                  type="url"
                  autoComplete="off"
                  inputMode="url"
                  spellCheck={false}
                  className="w-full text-sm max-sm:text-base"
                  value={adminAuthDraftValue.oidcIssuerURL}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("oidcIssuerURL")}
                  placeholder="https://accounts.google.com"
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="Client ID" htmlFor="oidc-client-id">
                <Input
                  id="oidc-client-id"
                  name="oidc-client-id"
                  aria-label="Client ID"
                  autoComplete="off"
                  className="w-full data-text text-sm max-sm:text-base"
                  value={adminAuthDraftValue.oidcClientID}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("oidcClientID")}
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow
                label="Client Secret"
                htmlFor="oidc-client-secret"
                hint="重置后留空 = 保留当前 Secret，不会清空。"
              >
                <div className="w-full">
                  <SensitiveInput
                    id="oidc-client-secret"
                    name="oidc-client-secret"
                    aria-label="Client Secret"
                    autoComplete="off"
                    className="w-full data-text text-sm max-sm:text-base"
                    value={adminAuthDraftValue.oidcClientSecret}
                    disabled={isBusy}
                    onChange={handleAdminAuthInputChange("oidcClientSecret")}
                    placeholder="留空则保留当前 Secret"
                  />
                </div>
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="Scopes" htmlFor="oidc-scopes">
                <InputArea
                  id="oidc-scopes"
                  name="oidc-scopes"
                  aria-label="Scopes"
                  className="min-h-[88px] w-full resize-y text-sm leading-relaxed max-sm:text-base"
                  value={adminAuthDraftValue.oidcScopes}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("oidcScopes")}
                  placeholder={"openid\nemail\nprofile"}
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="允许的 Subject" htmlFor="oidc-allowed-subjects">
                <InputArea
                  id="oidc-allowed-subjects"
                  name="oidc-allowed-subjects"
                  aria-label="允许的 Subject"
                  className="min-h-[88px] w-full resize-y text-sm leading-relaxed max-sm:text-base"
                  value={adminAuthDraftValue.oidcAllowedSubjects}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("oidcAllowedSubjects")}
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="允许的邮箱" htmlFor="oidc-allowed-emails">
                <InputArea
                  id="oidc-allowed-emails"
                  name="oidc-allowed-emails"
                  aria-label="允许的邮箱"
                  className="min-h-[88px] w-full resize-y text-sm leading-relaxed max-sm:text-base"
                  value={adminAuthDraftValue.oidcAllowedEmails}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("oidcAllowedEmails")}
                  placeholder="admin@example.com"
                />
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow label="允许的邮箱域名" htmlFor="oidc-allowed-domains">
                <InputArea
                  id="oidc-allowed-domains"
                  name="oidc-allowed-domains"
                  aria-label="允许的邮箱域名"
                  className="min-h-[88px] w-full resize-y text-sm leading-relaxed max-sm:text-base"
                  value={adminAuthDraftValue.oidcAllowedEmailDomains}
                  disabled={isBusy}
                  onChange={handleAdminAuthInputChange("oidcAllowedEmailDomains")}
                  placeholder="example.com"
                />
              </AdminGroupedFieldRow>
              <AdminGroupedSwitchRow label="要求 email_verified" htmlFor="oidc-require-email-verified">
                <Switch
                  id="oidc-require-email-verified"
                  aria-label="要求 email_verified"
                  size="base"
                  checked={adminAuthDraftValue.oidcRequireEmailVerified}
                  disabled={isBusy}
                  onCheckedChange={(checked) => updateAdminAuthDraft("oidcRequireEmailVerified", Boolean(checked))}
                />
              </AdminGroupedSwitchRow>
            </AdminGroupedCard>
          </AdminSectionPanel>
        </AdminSectionPanel>

        <AdminSectionPanel label="防爆破策略">
          <AdminGroupedCard>
            <AdminGroupedFieldRow label="失败次数上限" htmlFor="login-fail-limit">
              <Input
                id="login-fail-limit"
                name="login-fail-limit"
                aria-label="失败次数上限"
                type="number"
                min={0}
                autoComplete="off"
                className="w-full text-sm tabular-nums max-sm:text-base"
                value={loginFailLimit}
                disabled={isBusy}
                onChange={handleTextFieldChange("loginFailLimit")}
              />
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="统计窗口（分钟）" htmlFor="login-fail-window">
              <Input
                id="login-fail-window"
                name="login-fail-window"
                aria-label="统计窗口（分钟）"
                type="number"
                min={1}
                autoComplete="off"
                className="w-full text-sm tabular-nums max-sm:text-base"
                value={loginFailWindow}
                disabled={isBusy}
                onChange={handleTextFieldChange("loginFailWindow")}
              />
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="锁定时长（分钟）" htmlFor="login-lock-minutes">
              <Input
                id="login-lock-minutes"
                name="login-lock-minutes"
                aria-label="锁定时长（分钟）"
                type="number"
                min={1}
                autoComplete="off"
                className="w-full text-sm tabular-nums max-sm:text-base"
                value={loginLockMinutes}
                disabled={isBusy}
                onChange={handleTextFieldChange("loginLockMinutes")}
              />
            </AdminGroupedFieldRow>
          </AdminGroupedCard>
        </AdminSectionPanel>

        <AdminSectionPanel label="Cloudflare Turnstile">
          <AdminGroupedCard>
            <AdminGroupedFieldRow label="Site Key" htmlFor="turnstile-site-key">
              <div className="w-full space-y-1.5">
                <Input
                  id="turnstile-site-key"
                  name="turnstile-site-key"
                  aria-label="Site Key"
                  autoComplete="off"
                  className={cn(
                    "w-full data-text text-sm max-sm:text-base",
                    Boolean(fieldErrors.turnstileSiteKey) && "!ring-kumo-danger",
                  )}
                  aria-invalid={Boolean(fieldErrors.turnstileSiteKey) || undefined}
                  aria-describedby={
                    fieldErrors.turnstileSiteKey ? "turnstile-site-key-error" : undefined
                  }
                  value={turnstileSiteKey}
                  disabled={isBusy}
                  onChange={handleTextFieldChange("turnstileSiteKey")}
                  placeholder="0x4AAAAA…"
                />
                <BasicFieldError id="turnstile-site-key-error" message={fieldErrors.turnstileSiteKey} />
              </div>
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="Secret Key" htmlFor="turnstile-secret-key">
              <div className="w-full space-y-1.5">
                <SensitiveInput
                  id="turnstile-secret-key"
                  name="turnstile-secret-key"
                  aria-label="Secret Key"
                  autoComplete="off"
                  className={cn(
                    "w-full data-text text-sm max-sm:text-base",
                    Boolean(fieldErrors.turnstileSecretKey) && "!ring-kumo-danger",
                  )}
                  aria-invalid={Boolean(fieldErrors.turnstileSecretKey) || undefined}
                  aria-describedby={
                    fieldErrors.turnstileSecretKey ? "turnstile-secret-key-error" : undefined
                  }
                  value={turnstileSecretKey}
                  disabled={isBusy}
                  onChange={handleTextFieldChange("turnstileSecretKey")}
                  placeholder={settings?.turnstile_site_key ? "已配置（留空保持不变）" : "0x4AAAAA…"}
                />
                <BasicFieldError id="turnstile-secret-key-error" message={fieldErrors.turnstileSecretKey} />
              </div>
            </AdminGroupedFieldRow>
          </AdminGroupedCard>
        </AdminSectionPanel>
        </div>
      ) : null}

      {activeSection === "agent" ? (
        <AdminSectionPanel label="接入配置" className="space-y-4">
          <AdminGroupedCard>
            <AdminGroupedFieldRow label="Agent 对接地址" htmlFor="agent-endpoint">
              <div className="w-full space-y-1.5">
                <Input
                  id="agent-endpoint"
                  name="agent-endpoint"
                  aria-label="Agent 对接地址"
                  type="url"
                  autoComplete="off"
                  inputMode="url"
                  spellCheck={false}
                  className={cn(
                    "w-full text-sm max-sm:text-base",
                    Boolean(fieldErrors.agentEndpoint) && "!ring-kumo-danger",
                  )}
                  aria-invalid={Boolean(fieldErrors.agentEndpoint) || undefined}
                  aria-describedby={
                    fieldErrors.agentEndpoint ? "agent-endpoint-error" : undefined
                  }
                  value={agentEndpoint}
                  disabled={isBusy}
                  onChange={handleTextFieldChange("agentEndpoint")}
                  placeholder={settings?.agent_endpoint_suggestion || "例如：https://monitor.example.com…"}
                />
                <BasicFieldError id="agent-endpoint-error" message={fieldErrors.agentEndpoint} />
              </div>
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow
              label="Agent Token"
              htmlFor="agent-token"
              hint={
                settings?.agent_token_set
                  ? "当前 Token 默认隐藏，可点击右侧按钮显示或复制；输入新值并保存即完成更换，更换后新接入 Agent 需使用新 Token。"
                  : "建议使用高强度随机 Token，修改后新接入 Agent 需使用新 Token。"
              }
            >
              <div className="w-full">
                <SensitiveInput
                  id="agent-token"
                  name="agent-token"
                  aria-label="Agent Token"
                  autoComplete="off"
                  className="w-full data-text text-sm max-sm:text-base"
                  value={agentToken}
                  disabled={isBusy}
                  onChange={handleTextFieldChange("agentToken")}
                  placeholder={settings?.agent_token_set ? "已配置（输入新值可更换）" : "例如：cm-agent-token-abc123…"}
                />
              </div>
            </AdminGroupedFieldRow>
          </AdminGroupedCard>
          {isAgentEndpointLoopback ? (
            <Banner
              role="status"
              variant="alert"
              icon={<WarningIcon weight="fill" className="h-5 w-5" />}
              className="text-[13px] leading-relaxed"
            >
              <span>
                {agentEndpoint.trim()
                  ? "当前 Agent 对接地址指向本机回环地址（如 localhost / 127.0.0.1），仅本机 Agent 可达；接入远程服务器前请填写公网或内网可达的域名 / IP。"
                  : "当前未设置 Agent 对接地址，默认推断地址为本机回环地址；接入远程服务器前请填写公网或内网可达的域名 / IP。"}
              </span>
            </Banner>
          ) : null}
        </AdminSectionPanel>
      ) : null}

      {activeSection === "site" ? (
        <AdminSectionPanel label="站点展示">
          <AdminGroupedCard>
            <AdminGroupedFieldRow label="站点 Title" htmlFor="site-title">
              <Input
                id="site-title"
                name="site-title"
                aria-label="站点 Title"
                autoComplete="off"
                className="w-full text-sm max-sm:text-base"
                value={siteTitle}
                disabled={isBusy}
                onChange={handleTextFieldChange("siteTitle")}
              />
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="站点 Icon" htmlFor="site-icon">
              <div className="w-full space-y-1.5">
                <Input
                  id="site-icon"
                  name="site-icon"
                  aria-label="站点 Icon"
                  type="url"
                  autoComplete="off"
                  inputMode="url"
                  spellCheck={false}
                  className={cn(
                    "w-full text-sm max-sm:text-base",
                    Boolean(fieldErrors.siteIcon) && "!ring-kumo-danger",
                  )}
                  aria-invalid={Boolean(fieldErrors.siteIcon) || undefined}
                  aria-describedby={fieldErrors.siteIcon ? "site-icon-error" : undefined}
                  value={siteIcon}
                  disabled={isBusy}
                  onChange={handleTextFieldChange("siteIcon")}
                  placeholder="https://…"
                />
                <BasicFieldError id="site-icon-error" message={fieldErrors.siteIcon} />
              </div>
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="首页背景图" htmlFor="site-background-image">
              <div className="w-full space-y-1.5">
                <Input
                  id="site-background-image"
                  name="site-background-image"
                  aria-label="首页背景图"
                  type="url"
                  autoComplete="off"
                  inputMode="url"
                  spellCheck={false}
                  className={cn(
                    "w-full text-sm max-sm:text-base",
                    Boolean(fieldErrors.siteBackgroundImage) && "!ring-kumo-danger",
                  )}
                  aria-invalid={Boolean(fieldErrors.siteBackgroundImage) || undefined}
                  aria-describedby={
                    fieldErrors.siteBackgroundImage ? "site-background-image-error" : undefined
                  }
                  value={siteBackgroundImage}
                  disabled={isBusy}
                  onChange={handleTextFieldChange("siteBackgroundImage")}
                  placeholder="https://…"
                />
                <BasicFieldError
                  id="site-background-image-error"
                  message={fieldErrors.siteBackgroundImage}
                />
              </div>
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="首页标题" htmlFor="home-title">
              <Input
                id="home-title"
                name="home-title"
                aria-label="首页标题"
                autoComplete="off"
                className="w-full text-sm max-sm:text-base"
                value={homeTitle}
                disabled={isBusy}
                onChange={handleTextFieldChange("homeTitle")}
              />
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="首页副标题" htmlFor="home-subtitle">
              <Input
                id="home-subtitle"
                name="home-subtitle"
                aria-label="首页副标题"
                autoComplete="off"
                className="w-full text-sm max-sm:text-base"
                value={homeSubtitle}
                disabled={isBusy}
                onChange={handleTextFieldChange("homeSubtitle")}
              />
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="界面语言" htmlFor="site-locale">
              <div className="w-full sm:w-56">
                <Select
                  id="site-locale"
                  aria-label="界面语言"
                  value={locale}
                  disabled={isBusy}
                  placeholder="选择语言…"
                  className="w-full text-sm"
                  renderValue={(value) => (
                    <span data-admin-i18n-skip="">
                      {localeOptions.find((item) => item.value === value)?.label || value}
                    </span>
                  )}
                  onValueChange={(value) => {
                    if (isBusy || value === null) {
                      return;
                    }
                    updateBasicDraft("locale", normalizeLocaleValue(value || undefined));
                  }}
                >
                  {localeOptions.map((item) => (
                    <Select.Option key={item.value} value={item.value} className="text-sm">
                      <span data-admin-i18n-skip="">{item.label}</span>
                    </Select.Option>
                  ))}
                </Select>
              </div>
            </AdminGroupedFieldRow>
            <AdminGroupedSwitchRow
              label="国家地区分组导航"
              htmlFor="region-group-enabled"
              hint="展示页按节点地区代码（C&R）二级分组。"
            >
              <Switch
                id="region-group-enabled"
                aria-label="国家地区分组导航"
                size="base"
                checked={regionGroupEnabled}
                disabled={isBusy}
                onCheckedChange={(checked) => {
                  if (isBusy) {
                    return;
                  }
                  updateBasicDraft("regionGroupEnabled", Boolean(checked));
                }}
              />
            </AdminGroupedSwitchRow>
          </AdminGroupedCard>
        </AdminSectionPanel>
      ) : null}

      {/* F3 system 分区：原「服务端更新」「配置备份」两分区合并。卡片 1「版本」改为
          截图样式的一行版式（主标题 + 状态副标题 + 右侧当前版本号与操作），不再有
          「当前版本 / 最新版本」两行悬浮小框与卡外横排按钮；卡片 3「运行信息」
          数据来自 F7 system/status。 */}
      {activeSection === "system" ? (
        <AdminSectionPanel label="系统信息" className="space-y-6">
          <AdminGroupedCard>
            <AdminGroupedFieldRow
              label={
                <span className="block">
                  <span className="block text-[15px] font-semibold leading-5 text-kumo-default">
                    版本
                  </span>
                  <span
                    className={`mt-1 block text-[13px] leading-5 ${systemVersionStatusToneClass}`}
                  >
                    {systemVersionStatus.text}
                  </span>
                </span>
              }
            >
              <div className="flex w-full flex-wrap items-center justify-end gap-x-3 gap-y-1.5 sm:w-auto">
                <span className="data-text text-[15px] leading-none text-kumo-subtle">
                  {systemVersionLabel}
                </span>
                {systemUpdateEntryVisible && systemUpdateInfo?.html_url && isValidHTTPURL(systemUpdateInfo.html_url) ? (
                  <a
                    className={adminTextButtonClass}
                    href={systemUpdateInfo.html_url}
                    rel="noreferrer"
                    target="_blank"
                  >
                    发布说明
                  </a>
                ) : null}
                {systemUpdateEntryVisible ? (
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    loading={systemUpdateBusy}
                    disabled={systemUpdateActionDisabled}
                    onClick={() => {
                      onTriggerSystemUpdate().catch((error) => {
                        reportUpdateActionError(error, "服务端更新操作失败");
                      });
                    }}
                  >
                    {systemUpdateBusy ? "更新中…" : "更新"}
                  </Button>
                ) : (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    loading={refreshingSystemUpdate}
                    className={cn(adminTextButtonClass, "h-8 shadow-none")}
                    disabled={
                      refreshingSystemUpdate ||
                      startingSystemUpdate ||
                      Boolean(systemUpdateInfo?.updating)
                    }
                    onClick={handleCheckSystemUpdate}
                  >
                    检查
                  </Button>
                )}
              </div>
            </AdminGroupedFieldRow>
          </AdminGroupedCard>

          <AdminSectionPanel label="配置备份" title="配置备份">
            <AdminGroupedCard>
              <AdminGroupedFieldRow label="导出配置" hint="下载当前配置（不含密钥）">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className={cn(adminTextButtonClass, "h-8 shadow-none")}
                  disabled={isBusy}
                  onClick={() => {
                    void runAction({
                      action: () => onExport(),
                      fallbackError: "导出配置失败",
                    });
                  }}
                >
                  导出
                </Button>
              </AdminGroupedFieldRow>
              <AdminGroupedFieldRow
                label="导入配置"
                hint="同实例恢复会保留原有密钥；迁移到新实例时需重新填写通知渠道、OAuth 与 AI 密钥"
              >
                <Dialog.Root
                  role="alertdialog"
                  open={isImportConfirmOpen}
                  onOpenChange={setIsImportConfirmOpen}
                >
                  <Dialog.Trigger
                    render={(props) => (
                      <Button
                        {...props}
                        type="button"
                        variant="ghost"
                        size="sm"
                        loading={isImporting}
                        className={cn(adminTextButtonClass, "h-8 shadow-none")}
                        disabled={isBusy}
                      >
                        {isImporting ? "导入中…" : "导入…"}
                      </Button>
                    )}
                  />
                  <Dialog className="p-6">
                    <Dialog.Title className="text-base font-semibold text-kumo-default">
                      确认导入配置？
                    </Dialog.Title>
                    <Dialog.Description className="mt-2 text-sm leading-relaxed text-kumo-subtle">
                      当前环境凭证与 Agent 运行时任务会保留；导出文件不含敏感密钥，迁移到新实例后缺失密钥的通知渠道与 OAuth 登录会被自动停用，需重新补全。
                    </Dialog.Description>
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
                        loading={isImporting}
                        disabled={isBusy}
                        onClick={() => {
                          setIsImportConfirmOpen(false);
                          fileInputRef.current?.click();
                        }}
                      >
                        {isImporting ? "导入中…" : "确认导入"}
                      </Button>
                    </div>
                  </Dialog>
                </Dialog.Root>
              </AdminGroupedFieldRow>
            </AdminGroupedCard>

            {importRecovery ? (
              <Banner
                role="status"
                variant="alert"
                icon={<WarningIcon weight="fill" className="h-5 w-5" />}
                className="mt-3 text-[13px] leading-relaxed"
              >
                <div className="flex min-w-0 flex-1 flex-col gap-2.5">
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-1">
                      <p className="font-semibold">导入完成，以下密钥需要重新补全：</p>
                      <ul className="list-disc space-y-0.5 pl-4">
                        {importRecovery.missingChannelCount > 0 ? (
                          <li>{`${importRecovery.missingChannelCount} 个通知渠道缺少密钥（已自动停用）`}</li>
                        ) : null}
                        {importRecovery.disabledOAuthProviders.length > 0 ? (
                          <li>
                            <span>以下 OAuth / OIDC 登录缺少 Client Secret（已自动停用）：</span>
                            <span data-admin-i18n-skip="">
                              {importRecovery.disabledOAuthProviders.join(" / ")}
                            </span>
                          </li>
                        ) : null}
                        {importRecovery.missingAIProviderCount > 0 ? (
                          <li>{`${importRecovery.missingAIProviderCount} 个 AI 服务商缺少 API Key`}</li>
                        ) : null}
                      </ul>
                    </div>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      className={cn(adminTextButtonClass, "h-7 shrink-0 text-xs shadow-none")}
                      onClick={() => setImportRecovery(null)}
                    >
                      知道了
                    </Button>
                  </div>
                  <div className="flex flex-wrap items-center gap-3">
                    {importRecovery.missingChannelCount > 0 && onNavigate ? (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className={cn(adminTextButtonClass, "h-7 shadow-none")}
                        onClick={() => onNavigate("alerts", "channels")}
                      >
                        前往渠道设置
                      </Button>
                    ) : null}
                    {importRecovery.disabledOAuthProviders.length > 0 && onRequestSectionChange ? (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className={cn(adminTextButtonClass, "h-7 shadow-none")}
                        onClick={() => onRequestSectionChange("security")}
                      >
                        前往安全设置
                      </Button>
                    ) : null}
                    {importRecovery.missingAIProviderCount > 0 && onNavigate ? (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className={cn(adminTextButtonClass, "h-7 shadow-none")}
                        onClick={() => onNavigate("ai")}
                      >
                        前往运维助手
                      </Button>
                    ) : null}
                  </div>
                </div>
              </Banner>
            ) : null}

            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              className="hidden"
              onChange={(event) => {
                if (isBusy) {
                  return;
                }
                const file = event.target.files?.[0];
                if (file) {
                  void handleImport(file);
                }
              }}
            />
          </AdminSectionPanel>

          {/* 资源历史保留：节点 CPU / 内存 / 网络每 30 秒记录一个点，仅供 AI 运维助手分析；保存后生效。 */}
          <AdminSectionPanel label="资源历史" title="资源历史">
            <AdminGroupedCard>
              <AdminGroupedFieldRow
                label="资源历史保留"
                htmlFor="resource-history-days"
                hint="每 30 秒记录节点 CPU、内存、网络，供 AI 运维助手分析历史；保存后生效，缩短保留期会删除更早的数据。"
              >
                <div className="w-full space-y-1.5 sm:w-40">
                  <Select
                    id="resource-history-days"
                    aria-label="资源历史保留"
                    value={resourceHistoryDays}
                    disabled={isBusy}
                    placeholder="选择保留期…"
                    className={cn(
                      "w-full text-sm",
                      Boolean(fieldErrors.resourceHistoryDays) && "!ring-kumo-danger",
                    )}
                    renderValue={(value) =>
                      resourceHistoryDayOptions.find((item) => item.value === value)?.label || value
                    }
                    onValueChange={(value) => {
                      if (isBusy || value === null) {
                        return;
                      }
                      updateBasicDraft("resourceHistoryDays", String(value || "7"));
                    }}
                  >
                    {resourceHistoryDayOptions.map((item) => (
                      <Select.Option key={item.value} value={item.value} className="text-sm">
                        {item.label}
                      </Select.Option>
                    ))}
                  </Select>
                  <BasicFieldError
                    id="resource-history-days-error"
                    message={fieldErrors.resourceHistoryDays}
                  />
                </div>
              </AdminGroupedFieldRow>
            </AdminGroupedCard>
          </AdminSectionPanel>

          {/* F3 卡片 3「运行信息」：每行左侧标签、右侧值（data-text 右对齐）；
              数据来自 F7 system/status。 */}
          <AdminSectionPanel label="运行信息" title="运行信息">
            <AdminGroupedCard>
              {[
                { label: "启动时间", value: formatRuntimeStartedAt(systemStatus?.started_at) },
                {
                  label: "运行时长",
                  value: systemStatus ? formatUptimeZh(systemStatus.uptime_sec) : "--",
                },
                {
                  label: "数据目录占用",
                  value: systemStatus
                    ? formatBinaryBytes(
                        (systemStatus.data_dir?.state_bytes || 0) +
                          (systemStatus.data_dir?.tsdb_bytes || 0),
                      )
                    : "--",
                },
              ].map((row) => (
                <AdminGroupedFieldRow key={row.label} label={row.label}>
                  <span className="data-text text-[13px] leading-5 text-kumo-default">
                    {row.value}
                  </span>
                </AdminGroupedFieldRow>
              ))}
            </AdminGroupedCard>
          </AdminSectionPanel>
        </AdminSectionPanel>
      ) : null}

      {isDirty ? (
        // A-12：保存入口移入浮动保存条；确认弹窗与禁用条件复用原有逻辑，只改呈现位置。
        // A-03：左侧「放弃修改」带二次确认（D-07），确认后回到服务端当前配置。
        <AdminSaveBar
          saving={isSaving}
          disabled={isBusy || !settingsLoaded}
          onSave={() => {
            const validationError = validateBasicSettings();
            if (validationError) {
              applyClientValidationFailure(validationError);
              return;
            }
            setValidationErrorSections([]);
            setFieldErrors({});
            setIsConfirmOpen(true);
          }}
          onDiscard={discardDraftChanges}
        />
      ) : null}

      <Dialog.Root role="alertdialog" open={isConfirmOpen} onOpenChange={setIsConfirmOpen}>
        <Dialog className="p-6">
          <Dialog.Title className="text-base font-semibold text-kumo-default">
            确认保存基础设置？
          </Dialog.Title>
          {adminPathChanged || disablingPasswordLogin ? (
            <Dialog.Description className="mt-2 space-y-1.5 text-sm leading-relaxed text-kumo-subtle">
              {adminPathChanged ? (
                <span className="block">
                  <span>后台路径将变更为 </span>
                  <span className="data-text font-medium text-kumo-default" data-admin-i18n-skip="">
                    {nextNormalizedAdminPath}
                  </span>
                  <span>，原路径会立即失效，保存后页面将自动跳转到新地址。</span>
                </span>
              ) : null}
              {disablingPasswordLogin ? (
                <span className="block">
                  密码登录将被关闭；请先在无痕窗口确认 OAuth / OIDC 登录可用，以免锁出管理后台。
                </span>
              ) : null}
            </Dialog.Description>
          ) : null}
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
              variant={disablingPasswordLogin ? "destructive" : "primary"}
              loading={isSaving}
              disabled={isBusy}
              onClick={() => {
                setIsConfirmOpen(false);
                persistSettings();
              }}
            >
              确认保存
            </Button>
          </div>
        </Dialog>
      </Dialog.Root>
    </div>
  );
}
