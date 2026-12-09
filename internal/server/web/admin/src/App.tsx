import { Suspense, isValidElement, lazy, useCallback, useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import {
  Badge,
  Banner,
  Button,
  Dialog,
  DropdownMenu,
  KumoLocaleProvider,
  LayerCard,
  Sidebar,
  TooltipProvider,
  useSidebar,
  type KumoTranslationsPartial,
} from "@cloudflare/kumo";
import {
  BellIcon,
  GaugeIcon,
  GearIcon,
  HardDrivesIcon,
  ListIcon,
  MoonIcon,
  PulseIcon,
  RobotIcon,
  ScrollIcon,
  SignOutIcon,
  SunIcon,
  TranslateIcon,
  TreeStructureIcon,
  WarningIcon,
  WifiSlashIcon,
  type Icon as PhosphorIcon,
} from "@phosphor-icons/react";
import {
  AdminSkeletonDashboard,
  AdminSkeletonList,
  AdminSkeletonSettings,
} from "@/components/admin-skeleton";
import { MorphIcon } from "@/components/morph-icon";
import { AdminToaster } from "@/components/admin-toaster";
import { adminToastManager, toast } from "@/lib/kumo-toast";
import { cn } from "@/lib/utils";
import {
  AdminApiError,
  addAdminUnauthorizedListener,
  adminOAuthLoginLocation,
  connectAdminSocket,
  deleteNodeProfile,
  exportConfig,
  fetchAgentUpdateInfo,
  fetchLoginConfig,
  fetchAIModels,
  fetchNodes,
  fetchSessionStatus,
  fetchSystemUpdateInfo,
  fetchPublicSnapshot,
  fetchSettings,
  getStoredAdminToken,
  publicMonitorPath,
  readAdminBootPayload,
  importConfig,
  loginAdmin,
  logoutAdmin,
  saveNodeProfile,
  saveSettings,
  setStoredAdminToken,
  triggerAgentUpdate,
  triggerSystemUpdate,
  testAIProvider,
} from "@/lib/admin-api";
import type { AdminSocketStatus, AdminSocketStatusDetail } from "@/lib/admin-api";
import type {
  AIProviderConfig,
  AdminBootPayload,
  ConfigImportResponse,
  GroupMove,
  GroupNode,
  LoginConfigResponse,
  NodeDeleteResponse,
  NodeProfilePayload,
  NodeView,
  BootPublicSettings,
  PublicSettings,
  SettingsView,
  SystemUpdateInfo,
  SettingsUpdate,
} from "@/lib/admin-types";
import {
  ADMIN_PAGE_QUERY_KEY,
  ADMIN_SECTION_QUERY_KEY,
  DEFAULT_SITE_ICON,
  adminPageHref,
  formatVersionLabel,
  getErrorMessage,
  normalizePublicIconURL,
  shouldHandleAdminNavigation,
  type AdminPage,
} from "@/lib/admin-format";
import {
  adminPageSections,
  hasAdminPageSections,
  resolveAdminSection,
} from "@/lib/admin-sections";
import {
  ADMIN_LOCALE_OPTIONS,
  adminBrowserTitleForLocale,
  adminText,
  normalizeAdminLocale,
  readStoredAdminLocale,
  translateAdminDOM,
  translateAdminMutations,
  writeStoredAdminLocale,
  type AdminLocale,
} from "@/lib/admin-i18n";
import { missingSecretChannelsNotice } from "@/lib/notify-channels";

type Page = AdminPage;
type LoginErrorType = "none" | "invalid" | "expired" | "locked";
type ThemeMode = "auto" | "light" | "dark";
type ResolvedTheme = "light" | "dark";

type LoginState = {
  errorMessage: string;
  errorType: LoginErrorType;
  retryAfterSec: number;
};

declare global {
  interface Window {
    __CM_ADMIN_BOOT__?: AdminBootPayload;
  }
}

function parseDownloadFilename(disposition: string) {
  const utf8Match = disposition.match(/filename\*=UTF-8''([^;]+)/i);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1]);
    } catch {
      return utf8Match[1];
    }
  }
  const simpleMatch = disposition.match(/filename="?([^";]+)"?/i);
  return simpleMatch?.[1] || "cybermonitor-config.json";
}

function triggerDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function createLoginState(
  errorType: LoginErrorType = "none",
  errorMessage = "",
  retryAfterSec = 0,
): LoginState {
  return { errorMessage, errorType, retryAfterSec };
}

const THEME_STORAGE_KEY = "cm_theme_mode";
const ADMIN_THEME_OPTIONS: Array<{ value: ThemeMode; label: string }> = [
  { value: "auto", label: "跟随系统" },
  { value: "light", label: "浅色主题" },
  { value: "dark", label: "深色主题" },
];
const DISCONNECT_BANNER_GRACE_MS = 3000;
const PAGE_QUERY_KEY = ADMIN_PAGE_QUERY_KEY;
const PAGE_VALUES = ["dashboard", "servers", "groups", "probes", "settings", "alerts", "ai", "logs"] as const;
const LoginPage = lazy(() => import("./pages/Login"));
const DashboardPage = lazy(() => import("./pages/Dashboard"));
const ServerManagementPage = lazy(() => import("./pages/ServerManagement"));
const GroupManagementPage = lazy(() => import("./pages/GroupManagement"));
const ProbeSettingsPage = lazy(() => import("./pages/ProbeSettings"));
const BasicSettingsPage = lazy(() => import("./pages/BasicSettings"));
const NotificationAlertPage = lazy(() => import("./pages/NotificationAlert"));
const AIProviderPage = lazy(() => import("./pages/AIProvider"));
const AdminLogsPage = lazy(() => import("./pages/AdminLogs"));

function normalizeThemeMode(value: string | null | undefined): ThemeMode {
  const mode = String(value || "").trim().toLowerCase();
  return mode === "light" || mode === "dark" ? mode : "auto";
}

function resolveSystemTheme(): ResolvedTheme {
  if (typeof window === "undefined") {
    return "light";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function resolveInitialThemeMode(): ThemeMode {
  if (typeof window === "undefined") {
    return "auto";
  }
  let storedTheme = "";
  try {
    storedTheme = window.localStorage.getItem(THEME_STORAGE_KEY) || "";
  } catch {
    storedTheme = "";
  }
  return normalizeThemeMode(storedTheme);
}

function resolveInitialPage(): Page {
  if (typeof window === "undefined") {
    return "dashboard";
  }
  const page = new URLSearchParams(window.location.search).get(PAGE_QUERY_KEY);
  return PAGE_VALUES.includes(page as Page) ? (page as Page) : "dashboard";
}

// 初始分区来自 URL：section 查询参数优先，兼容旧锚点（#settings-oauth → oauth），
// 非法或缺省回落该页第一个分区；无分区的页面返回 null。
function resolveInitialSection(page: Page): string | null {
  if (typeof window === "undefined") {
    return null;
  }
  const section = new URLSearchParams(window.location.search).get(ADMIN_SECTION_QUERY_KEY);
  return resolveAdminSection(page, section, window.location.hash);
}

function readHistoryIndex(state: unknown): number | null {
  if (state && typeof state === "object" && "cmNavIndex" in state) {
    const value = (state as { cmNavIndex?: unknown }).cmNavIndex;
    return typeof value === "number" && Number.isFinite(value) ? value : null;
  }
  return null;
}

function nextHistoryState(index: number): Record<string, unknown> {
  const current = window.history.state;
  const base = current && typeof current === "object" ? (current as Record<string, unknown>) : {};
  return { ...base, cmNavIndex: index };
}

function syncPageToURL(
  page: Page,
  section: string | null,
  replace = false,
  historyIndex?: number,
) {
  if (typeof window === "undefined") {
    return;
  }
  // new URL() 对畸形输入会抛 TypeError：这里只是同步查询串，解析失败就跳过同步，
  // 不能让它冒泡成未捕获异常打断导航。
  let nextURL: URL;
  try {
    nextURL = new URL(window.location.href);
  } catch {
    return;
  }
  if (page === "dashboard") {
    nextURL.searchParams.delete(PAGE_QUERY_KEY);
  } else {
    nextURL.searchParams.set(PAGE_QUERY_KEY, page);
  }
  // section 只在有分区的页面存在；不带分区的导航（跨页/无分区页）清除 section 与
  // hash，避免上一页的旧锚点/分区串到下一页（R7）。
  const normalizedSection = String(section || "").trim();
  if (normalizedSection) {
    nextURL.searchParams.set(ADMIN_SECTION_QUERY_KEY, normalizedSection);
  } else {
    nextURL.searchParams.delete(ADMIN_SECTION_QUERY_KEY);
  }
  nextURL.hash = "";
  const nextLocation = `${nextURL.pathname}${nextURL.search}${nextURL.hash}`;
  const currentLocation = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  const state = historyIndex !== undefined ? nextHistoryState(historyIndex) : window.history.state;
  if (nextLocation === currentLocation) {
    if (replace && historyIndex !== undefined && readHistoryIndex(window.history.state) !== historyIndex) {
      window.history.replaceState(state, "", currentLocation);
    }
    return;
  }
  if (replace) {
    window.history.replaceState(state, "", nextLocation);
  } else {
    window.history.pushState(state, "", nextLocation);
  }
}

function resolveBrandTitle(settings: SettingsView | null, publicSettings: PublicSettings | null) {
  return (
    settings?.site_title ||
    publicSettings?.site_title ||
    settings?.home_title ||
    publicSettings?.home_title ||
    "CyberMonitor"
  ).trim();
}

function resolveInitialAdminLocale(settings: PublicSettings | null): AdminLocale {
  return readStoredAdminLocale() || normalizeAdminLocale(settings?.locale);
}

function publicSettingsFromSettings(settings: SettingsView | null): BootPublicSettings | null {
  if (!settings) {
    return null;
  }
  return {
    site_title: settings.site_title,
    site_icon: settings.site_icon,
    site_background_image: settings.site_background_image,
    home_title: settings.home_title,
    home_subtitle: settings.home_subtitle,
    locale: settings.locale,
    version: settings.version,
    commit: settings.commit,
  };
}

function publicSettingsFromSnapshot(settings: PublicSettings | undefined): PublicSettings | null {
  return settings || null;
}

function mergePublicSettings(
  settings: SettingsView | null,
  current: BootPublicSettings | null,
): BootPublicSettings | null {
  const next = publicSettingsFromSettings(settings);
  if (!next) {
    return current;
  }
  return {
    ...current,
    ...next,
  };
}

function SectionLoader({
  label = "正在加载页面…",
  minHeightClass = "min-h-[40vh]",
  variant = "list",
}: {
  label?: string;
  minHeightClass?: string;
  variant?: "list" | "settings" | "dashboard";
}) {
  // A-15 / 0.1.2：加载态改为与目标页面同构的骨架屏（替换原白卡片「正在加载…」）；
  // label 保留为骨架内的视觉隐藏文本；按页面类型选骨架——
  // settings / alerts / ai → 设置骨架，dashboard → 首页骨架，其余 → 列表骨架。
  return (
    <div className={minHeightClass}>
      {variant === "settings" ? (
        <AdminSkeletonSettings label={label} />
      ) : variant === "dashboard" ? (
        <AdminSkeletonDashboard label={label} />
      ) : (
        <AdminSkeletonList label={label} />
      )}
    </div>
  );
}

function AdminDropdownSwitcher<T extends string>({
  align = "end",
  className = "",
  icon,
  ariaLabel,
  side = "bottom",
  triggerTitle,
  options,
  activeValue,
  optionLabel,
  onSelect,
}: {
  align?: "start" | "end";
  className?: string;
  icon: PhosphorIcon | ReactNode;
  ariaLabel: string;
  side?: "top" | "bottom";
  triggerTitle: string;
  options: ReadonlyArray<{ value: T; label: string }>;
  activeValue: T;
  optionLabel: (label: string) => ReactNode;
  onSelect: (value: T) => void;
}) {
  const triggerIcon = isValidElement(icon)
    ? icon
    : typeof icon === "function" || (typeof icon === "object" && icon !== null && "$$typeof" in icon)
      ? (() => {
          const IconComponent = icon as PhosphorIcon;
          return <IconComponent aria-hidden="true" className="size-4" />;
        })()
      : icon;
  return (
    <DropdownMenu>
      <DropdownMenu.Trigger
        render={
          <Button
            aria-label={ariaLabel}
            className={className || undefined}
            icon={triggerIcon}
            shape="circle"
            title={triggerTitle}
            variant="secondary"
          />
        }
      />
      <DropdownMenu.Content
        align={align}
        className="w-auto min-w-[9rem]"
        side={side}
        sideOffset={8}
      >
        <DropdownMenu.RadioGroup
          value={activeValue}
          onValueChange={(value) => {
            onSelect(value as T);
          }}
        >
          {options.map((item) => (
            <DropdownMenu.RadioItem
              key={item.value}
              className="min-h-9 cursor-pointer px-2 py-2 text-sm font-medium"
              value={item.value}
            >
              {optionLabel(item.label)}
              <DropdownMenu.RadioItemIndicator />
            </DropdownMenu.RadioItem>
          ))}
        </DropdownMenu.RadioGroup>
      </DropdownMenu.Content>
    </DropdownMenu>
  );
}

function AdminLocaleSwitcher({
  align,
  className = "",
  locale,
  onLocaleChange,
  side,
  t,
}: {
  align?: "start" | "end";
  className?: string;
  locale: AdminLocale;
  onLocaleChange: (value: AdminLocale) => void;
  side?: "top" | "bottom";
  t: (text: string) => string;
}) {
  return (
    <AdminDropdownSwitcher
      activeValue={locale}
      align={align}
      ariaLabel={t("界面语言")}
      className={className}
      icon={TranslateIcon}
      onSelect={onLocaleChange}
      optionLabel={(label) => <span data-admin-i18n-skip="">{label}</span>}
      options={ADMIN_LOCALE_OPTIONS}
      side={side}
      triggerTitle={t("界面语言")}
    />
  );
}

function AdminThemeSwitcher({
  activeThemeOption,
  align,
  className = "",
  isDark,
  onThemeModeChange,
  side,
  t,
  themeMode,
}: {
  activeThemeOption: { value: ThemeMode; label: string };
  align?: "start" | "end";
  className?: string;
  isDark: boolean;
  onThemeModeChange: (value: ThemeMode) => void;
  side?: "top" | "bottom";
  t: (text: string) => string;
  themeMode: ThemeMode;
}) {
  // 按实际生效主题显示图标（isDark 已解析跟随系统），与公开页 theme.js 行为一致；
  // 切换时通过 MorphIcon 叠层配合 blur(3px) + 透明度平滑过渡。
  return (
    <AdminDropdownSwitcher
      activeValue={themeMode}
      align={align}
      ariaLabel={t("主题模式")}
      className={className}
      icon={
        <MorphIcon
          className="size-4"
          activeKey={isDark ? "moon" : "sun"}
          items={[
            { key: "sun", icon: <SunIcon aria-hidden="true" className="size-4" /> },
            { key: "moon", icon: <MoonIcon aria-hidden="true" className="size-4" /> },
          ]}
        />
      }
      onSelect={onThemeModeChange}
      optionLabel={t}
      options={ADMIN_THEME_OPTIONS}
      side={side}
      triggerTitle={t(activeThemeOption.label)}
    />
  );
}

const BOOT_PAYLOAD = readAdminBootPayload();

type AdminNavChildItem = { id: string; label: string };
type AdminNavItem = { id: Page; label: string; icon: PhosphorIcon; children?: AdminNavChildItem[] };
type AdminNavGroup = { title: string; items: AdminNavItem[] };
// 每页存在校验错误的分区（通知告警 / 基础设置页上报，F3 第 4 条扩展到 settings），
// 用于侧栏子项红点提示。
type AdminSectionErrors = Partial<Record<Page, readonly string[]>>;

// 站点图标是品牌标识，旁边总跟着可见站点名文字（侧栏 / 顶栏 / 登录卡标题），
// 因此按装饰性图片处理：alt 留空，避免屏幕阅读器把同一个名字读两遍（image-redundant-alt）。
function BrandIcon({
  siteIcon,
  sizeClass = "size-5",
}: {
  siteIcon: string;
  // 保留在 props 里供调用方继续传值（当前不参与渲染）
  siteTitle?: string;
  sizeClass?: string;
}) {
  return (
    <img
      alt=""
      className={cn("h-full w-full object-cover", sizeClass)}
      src={siteIcon || DEFAULT_SITE_ICON}
      width={40}
      height={40}
      referrerPolicy="no-referrer"
    />
  );
}

function SidebarMobileSync({
  currentPage,
  currentSection,
  unsavedDialogOpen,
}: {
  currentPage: Page;
  currentSection: string | null;
  unsavedDialogOpen: boolean;
}) {
  const { setOpenMobile } = useSidebar();
  useEffect(() => {
    setOpenMobile(false);
  }, [currentPage, currentSection, unsavedDialogOpen, setOpenMobile]);
  return null;
}

function MobileSidebarTrigger({ label }: { label: string }) {
  const { openMobile } = useSidebar();
  return (
    <Sidebar.Trigger
      aria-expanded={openMobile}
      aria-label={label}
      className="size-9 rounded-lg border border-kumo-line bg-kumo-base text-kumo-subtle shadow-xs hover:bg-kumo-tint hover:text-kumo-default"
    >
      <ListIcon aria-hidden="true" className="size-5" />
    </Sidebar.Trigger>
  );
}

function AdminSidebar({
  activeSection,
  currentPage,
  deployedVersionLabel,
  footerControls,
  navigation,
  onLogout,
  onNavLinkClick,
  sectionErrors,
  siteIcon,
  siteTitle,
  t,
}: {
  activeSection: string | null;
  currentPage: Page;
  deployedVersionLabel: string;
  footerControls?: ReactNode;
  navigation: AdminNavGroup[];
  onLogout: () => void;
  onNavLinkClick: (
    event: MouseEvent<HTMLElement>,
    page: Page,
    section?: string | null,
  ) => void;
  sectionErrors: AdminSectionErrors;
  siteIcon: string;
  siteTitle: string;
  t: (text: string) => string;
}) {
  const monitorHref = publicMonitorPath();
  const { setOpenMobile } = useSidebar();

  // 可展开父项的展开集合。初始为当前页；currentPage 变化时只增不减
  // （新页加入集合，不移除其他页）。
  const [expandedPages, setExpandedPages] = useState<Set<Page>>(() => new Set([currentPage]));
  const pendingToggleActionRef = useRef<{ page: Page; mode: "ignore" | "expand" } | null>(null);

  useEffect(() => {
    setExpandedPages((current) => {
      if (current.has(currentPage)) {
        return current;
      }
      const next = new Set(current);
      next.add(currentPage);
      return next;
    });
  }, [currentPage]);

  return (
    <Sidebar aria-label={t("导航菜单")}>
      <Sidebar.Header className="h-14 gap-2 px-3.5">
        <a
          aria-label={t("打开监控页")}
          className="flex min-w-0 flex-1 items-center gap-2.5 rounded-md text-[15px] font-semibold tracking-tight text-kumo-default outline-none transition-opacity hover:opacity-80 focus-visible:ring-2 focus-visible:ring-kumo-brand"
          href={monitorHref}
        >
          <span className="flex size-7 shrink-0 items-center justify-center overflow-hidden rounded-lg shadow-xs ring ring-kumo-hairline">
            <BrandIcon siteIcon={siteIcon} siteTitle={siteTitle} sizeClass="size-full" />
          </span>
          <span className="min-w-0 truncate" data-admin-i18n-skip="">
            {siteTitle}
          </span>
        </a>
        <Badge
          variant="secondary"
          className="data-text shrink-0 px-1.5 py-0.5 text-[10px] leading-none"
        >
          {deployedVersionLabel}
        </Badge>
        <Sidebar.Close aria-label={t("关闭")} className="md:hidden" />
      </Sidebar.Header>

      <Sidebar.Content>
        {navigation.map((group) => (
          <Sidebar.Group key={group.title}>
            <Sidebar.GroupLabel>{group.title}</Sidebar.GroupLabel>
            <Sidebar.Menu>
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = currentPage === item.id;
                const hasChildren = Boolean(item.children?.length);
                const expanded = hasChildren && expandedPages.has(item.id);
                const iconNode = (
                  <Icon
                    aria-hidden="true"
                    className={cn(
                      "size-4 shrink-0",
                      active ? "text-kumo-link" : "text-kumo-subtle",
                    )}
                  />
                );

                if (!hasChildren) {
                  return (
                    <Sidebar.MenuItem key={item.id} itemId={item.id}>
                      <Sidebar.MenuButton
                        active={active}
                        aria-current={active ? "page" : undefined}
                        className={active ? "font-semibold text-kumo-strong" : undefined}
                        href={adminPageHref(item.id, null)}
                        icon={iconNode}
                        tooltip={item.label}
                        onClick={(event) => {
                          if (!shouldHandleAdminNavigation(event)) {
                            return;
                          }
                          setOpenMobile(false);
                          onNavLinkClick(event, item.id);
                        }}
                      >
                        {item.label}
                      </Sidebar.MenuButton>
                    </Sidebar.MenuItem>
                  );
                }

                return (
                  <Sidebar.MenuItem key={item.id} itemId={item.id}>
                    <Sidebar.Collapsible
                      open={expanded}
                      onOpenChange={(nextOpen) => {
                        const pending = pendingToggleActionRef.current;
                        if (pending && pending.page === item.id) {
                          pendingToggleActionRef.current = null;
                          if (pending.mode === "ignore") {
                            return;
                          }
                          if (pending.mode === "expand") {
                            setExpandedPages((current) => {
                              if (current.has(item.id)) {
                                return current;
                              }
                              const next = new Set(current);
                              next.add(item.id);
                              return next;
                            });
                            return;
                          }
                        }
                        setExpandedPages((current) => {
                          const next = new Set(current);
                          if (nextOpen) {
                            next.add(item.id);
                          } else {
                            next.delete(item.id);
                          }
                          return next;
                        });
                      }}
                    >
                      <Sidebar.CollapsibleTrigger
                        render={
                          <Sidebar.MenuButton
                            active={false}
                            className={active ? "font-semibold text-kumo-strong" : undefined}
                            href={adminPageHref(item.id, item.children?.[0]?.id ?? null)}
                            icon={iconNode}
                            tooltip={item.label}
                            onClick={(event) => {
                              if (!shouldHandleAdminNavigation(event)) {
                                pendingToggleActionRef.current = {
                                  page: item.id,
                                  mode: "ignore",
                                };
                                return;
                              }
                              if (active) {
                                // 已在该页时只切换展开 / 收起，不再重复导航。
                                event.preventDefault();
                                return;
                              }
                              pendingToggleActionRef.current = {
                                page: item.id,
                                mode: "expand",
                              };
                              setOpenMobile(false);
                              onNavLinkClick(event, item.id);
                            }}
                          >
                            {item.label}
                            <Sidebar.MenuChevron />
                          </Sidebar.MenuButton>
                        }
                      />
                      <Sidebar.CollapsibleContent>
                        <Sidebar.MenuSub>
                          {item.children?.map((child) => {
                            const childActive = active && activeSection === child.id;
                            const childHasError = sectionErrors[item.id]?.includes(child.id) ?? false;
                            return (
                              <Sidebar.MenuSubItem key={child.id}>
                                <Sidebar.MenuSubButton
                                  active={childActive}
                                  aria-current={childActive ? "page" : undefined}
                                  className={
                                    childActive
                                      ? "font-semibold text-kumo-strong"
                                      : "text-kumo-subtle hover:text-kumo-default"
                                  }
                                  href={adminPageHref(item.id, child.id)}
                                  onClick={(event) => {
                                    if (!shouldHandleAdminNavigation(event)) {
                                      return;
                                    }
                                    setOpenMobile(false);
                                    onNavLinkClick(event, item.id, child.id);
                                  }}
                                >
                                  {childHasError ? (
                                    <>
                                      <span
                                        aria-hidden="true"
                                        className="size-1.5 flex-none rounded-full bg-kumo-danger"
                                      />
                                      <span className="sr-only">{t("存在校验错误")}</span>
                                    </>
                                  ) : null}
                                  <span className="truncate">{child.label}</span>
                                </Sidebar.MenuSubButton>
                              </Sidebar.MenuSubItem>
                            );
                          })}
                        </Sidebar.MenuSub>
                      </Sidebar.CollapsibleContent>
                    </Sidebar.Collapsible>
                  </Sidebar.MenuItem>
                );
              })}
            </Sidebar.Menu>
          </Sidebar.Group>
        ))}
      </Sidebar.Content>

      <Sidebar.Footer className="h-14 gap-2 px-3 group-not-data-[state=collapsed]/sidebar:px-3">
        <Button
          className="h-9 min-w-0 flex-1 justify-start text-sm text-kumo-subtle hover:text-kumo-danger"
          icon={<SignOutIcon aria-hidden="true" className="size-4 shrink-0" />}
          variant="ghost"
          onClick={() => {
            setOpenMobile(false);
            onLogout();
          }}
        >
          <span className="truncate tracking-tight">{t("退出登录")}</span>
        </Button>
        {footerControls ? (
          <div className="cm-gap-bridge-x hidden shrink-0 items-center gap-1.5 [--cm-gap:0.375rem] md:flex">
            {footerControls}
          </div>
        ) : null}
      </Sidebar.Footer>
    </Sidebar>
  );
}

export default function App() {
  const [locale, setLocale] = useState<AdminLocale>(() => resolveInitialAdminLocale(BOOT_PAYLOAD.settings || null));
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => resolveInitialThemeMode());
  const [systemTheme, setSystemTheme] = useState<ResolvedTheme>(() => resolveSystemTheme());
  const [token, setToken] = useState(() => getStoredAdminToken());
  const [settings, setSettings] = useState<SettingsView | null>(null);
  const [loginConfig, setLoginConfig] = useState<LoginConfigResponse | null>(null);

  const [loginConfigLoaded, setLoginConfigLoaded] = useState(false);
  const [publicSettings, setPublicSettings] = useState<BootPublicSettings | null>(() => BOOT_PAYLOAD.settings || null);
  const [systemUpdateInfo, setSystemUpdateInfo] = useState<SystemUpdateInfo | null>(null);
  const [nodes, setNodes] = useState<NodeView[]>([]);
  // 节点列表是否已经有一次权威结果（REST 或 WS 快照）。首页的零节点引导只在
  // 确认“确实没有节点”后显示，避免已有节点时因节点请求晚到而闪现引导卡。
  const [nodesLoaded, setNodesLoaded] = useState(false);
  // 实时连接状态：由 connectAdminSocket 的 onStatus 驱动（connecting / open / closed）；
  // 在线静默回收时给 3s 宽限避免横幅闪烁，离线或重连失败时立即提示断线。
  const [socketStatus, setSocketStatus] = useState<AdminSocketStatus>("connecting");
  const [socketHasOpened, setSocketHasOpened] = useState(false);
  const [showDisconnectBanner, setShowDisconnectBanner] = useState(false);
  const [browserOffline, setBrowserOffline] = useState(
    () => typeof navigator !== "undefined" && navigator.onLine === false,
  );
  const [currentPage, setCurrentPage] = useState<Page>(() => resolveInitialPage());
  // 设置类页面（settings/alerts）的当前分区；其余页面（含 ai 运维助手单页）恒为 null。
  const [currentSection, setCurrentSection] = useState<string | null>(() =>
    resolveInitialSection(resolveInitialPage()),
  );
  const [loading, setLoading] = useState(Boolean(token));
  // 区分「加载中 / 加载成功 / 加载失败(非 401)」：settings 加载失败时保持 settings=null，
  // 但绝不能把 null 交给依赖 settings 的配置页（否则空草稿会被整份 PATCH 覆盖服务端配置）。
  const [loadError, setLoadError] = useState<string | null>(null);
  const [refreshingNodes, setRefreshingNodes] = useState(false);
  const [refreshingSystemUpdate, setRefreshingSystemUpdate] = useState(false);
  const [startingSystemUpdate, setStartingSystemUpdate] = useState(false);
  const [savingPage, setSavingPage] = useState<Page | null>(null);
  const [loginState, setLoginState] = useState<LoginState>(() => createLoginState());
  const [hasUnsavedPageChanges, setHasUnsavedPageChanges] = useState(false);
  const [pendingPageNavigation, setPendingPageNavigation] = useState<{
    page: Page;
    section?: string | null;
    replace?: boolean;
    historyDelta?: number;
  } | null>(null);
  const [unsavedDialogOpen, setUnsavedDialogOpen] = useState(false);
  // 通知告警 / 基础设置页上报的“存在校验错误的分区”，供侧栏子项红点展示（U1-b 第 3 条、F3 第 4 条）。
  const [sectionValidationErrors, setSectionValidationErrors] = useState<AdminSectionErrors>({});
  const historyIndexRef = useRef<number>(
    typeof window === "undefined" ? 0 : (readHistoryIndex(window.history.state) ?? 0),
  );
  const bypassPopStateGuardRef = useRef(false);
  const socketRef = useRef<{ close: () => void } | null>(null);
  const socketStatusRef = useRef<AdminSocketStatus>("connecting");
  const socketDisconnectGraceTimerRef = useRef<number | null>(null);
  const systemUpdatePollRef = useRef<number | null>(null);
  const loadAllRequestRef = useRef(0);
  const systemUpdatePollErrorToastAtRef = useRef(0);
  const localeChangeSeqRef = useRef(0);

  const reportActionError = (error: unknown, fallback: string) => {
    if (error instanceof AdminApiError && error.status === 401) {
      return;
    }
    toast.error(getErrorMessage(error, fallback));
  };
  const theme = themeMode === "auto" ? systemTheme : themeMode;
  const isDark = theme === "dark";
  const siteIcon = normalizePublicIconURL(settings?.site_icon || publicSettings?.site_icon || "");
  const siteTitle = resolveBrandTitle(settings, publicSettings);
  const deployedVersion = (settings?.version || publicSettings?.version || "").trim();

  const deployedVersionLabel = formatVersionLabel(deployedVersion);
  const activeThemeOption = ADMIN_THEME_OPTIONS.find((item) => item.value === themeMode) || ADMIN_THEME_OPTIONS[0];
  const t = useCallback((text: string) => adminText(locale, text), [locale]);
  const kumoTranslations = useMemo<KumoTranslationsPartial>(
    () =>
      locale === "zh-CN"
        ? {
            breadcrumbs: {
              label: "面包屑导航",
              copy: "复制",
              copyTooltip: "点击复制",
            },
            label: {
              optional: "（可选）",
              tooltip: "更多信息",
            },
            layerDialog: {
              close: "关闭",
              cancel: "取消",
            },
          }
        : {
            breadcrumbs: {
              label: "breadcrumb",
              copy: "Copy",
              copyTooltip: "Click to copy",
            },
            label: {
              optional: "(optional)",
              tooltip: "More information",
            },
            layerDialog: {
              close: "Close",
              cancel: "Cancel",
            },
          },
    [locale],
  );

  useEffect(() => {
    const root = document.documentElement;
    root.classList.toggle("dark", isDark);
    root.setAttribute("data-mode", theme);
    root.setAttribute("data-theme", "kumo");
    root.setAttribute("data-theme-mode", themeMode);
    root.style.colorScheme = theme;
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, themeMode);
    } catch {
      // localStorage 不可用时主题仅存内存，勿因持久化失败打断渲染。
    }
  }, [isDark, theme, themeMode]);

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) {
      return;
    }
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const handleSystemThemeChange = () => {
      setSystemTheme(resolveSystemTheme());
    };
    handleSystemThemeChange();
    media.addEventListener("change", handleSystemThemeChange);
    return () => {
      media.removeEventListener("change", handleSystemThemeChange);
    };
  }, []);

  useEffect(() => {
    document.title = adminBrowserTitleForLocale(locale, siteTitle);
  }, [locale, siteTitle]);

  useEffect(() => {
    const storedLocale = readStoredAdminLocale();
    if (storedLocale) {
      return;
    }
    setLocale(normalizeAdminLocale(settings?.locale || publicSettings?.locale));
  }, [publicSettings?.locale, settings?.locale]);

  useEffect(() => {
    document.documentElement.lang = locale;
    const root = document.body;
    if (!root) {
      return;
    }

    translateAdminDOM(root, locale);
    if (locale === "zh-CN") {
      return;
    }

    let rafId = 0;
    const pendingRecords: MutationRecord[] = [];
    const flushTranslations = () => {
      rafId = 0;
      const batch = pendingRecords.splice(0, pendingRecords.length);
      if (batch.length === 0) {
        return;
      }
      translateAdminMutations(batch, locale);
      // 丢弃本次翻译回写自身触发的 DOM 变更，避免每一帧多跑一轮空转。
      observer.takeRecords();
    };
    const scheduleTranslations = (records: MutationRecord[]) => {
      pendingRecords.push(...records);
      if (rafId) {
        return;
      }
      rafId = window.requestAnimationFrame(flushTranslations);
    };

    const observer = new MutationObserver(scheduleTranslations);
    observer.observe(root, {
      attributes: true,
      attributeFilter: ["aria-label", "placeholder", "title"],
      characterData: true,
      childList: true,
      subtree: true,
    });

    return () => {
      observer.disconnect();
      pendingRecords.length = 0;
      if (rafId) {
        window.cancelAnimationFrame(rafId);
      }
    };
  }, [locale]);

  useEffect(() => {
    // 以 replace 修正 URL：非法/缺省 section 回落第一项、旧锚点（#settings-oauth）
    // 收敛为 section 查询参数；显式的分区切换在 navigateToPage 中已用 pushState。
    syncPageToURL(currentPage, currentSection, true, historyIndexRef.current);
  }, [currentPage, currentSection]);

  useEffect(() => {
    const handlePopState = (event: PopStateEvent) => {
      const targetIndex = readHistoryIndex(event.state);
      const nextPage = resolveInitialPage();
      if (nextPage === currentPage) {
        if (targetIndex !== null) {
          historyIndexRef.current = targetIndex;
        }
        // 同页分区间前进/后退：只同步分区，不触发跨页未保存拦截。
        const nextSection = resolveInitialSection(nextPage);
        if (nextSection !== currentSection) {
          setCurrentSection(nextSection);
        }
        return;
      }
      const bypassGuard = bypassPopStateGuardRef.current;
      bypassPopStateGuardRef.current = false;
      if (hasUnsavedPageChanges && !bypassGuard) {
        const nextSection = resolveInitialSection(nextPage);
        if (targetIndex !== null && targetIndex !== historyIndexRef.current) {
          const delta = targetIndex - historyIndexRef.current;
          window.history.go(-delta);
          setPendingPageNavigation({ page: nextPage, section: nextSection, historyDelta: delta });
        } else {
          historyIndexRef.current += 1;
          syncPageToURL(currentPage, currentSection, false, historyIndexRef.current);
          setPendingPageNavigation({ page: nextPage, section: nextSection, historyDelta: -1 });
        }
        setUnsavedDialogOpen(true);
        return;
      }
      if (targetIndex !== null) {
        historyIndexRef.current = targetIndex;
      }
      setCurrentPage(nextPage);
      setCurrentSection(resolveInitialSection(nextPage));
      setHasUnsavedPageChanges(false);
      setPendingPageNavigation(null);
      setUnsavedDialogOpen(false);
    };
    window.addEventListener("popstate", handlePopState);
    return () => {
      window.removeEventListener("popstate", handlePopState);
    };
  }, [currentPage, currentSection, hasUnsavedPageChanges]);

  useEffect(() => {
    if (!hasUnsavedPageChanges) {
      return;
    }
    const handleBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", handleBeforeUnload);
    return () => {
      window.removeEventListener("beforeunload", handleBeforeUnload);
    };
  }, [hasUnsavedPageChanges]);

  function handleThemeModeChange(value: ThemeMode) {
    setThemeMode(normalizeThemeMode(value));
  }

  async function handleAdminLocaleChange(value: AdminLocale) {
    const nextLocale = normalizeAdminLocale(value);
    setLocale(nextLocale);
    writeStoredAdminLocale(nextLocale);
    if (!token) {
      return;
    }
    const requestSeq = ++localeChangeSeqRef.current;
    try {
      const data = await saveSettings({ locale: nextLocale });
      if (localeChangeSeqRef.current !== requestSeq) {
        return;
      }
      setSettings(data);
      setPublicSettings((current) => mergePublicSettings(data, current));
      toast.success(adminText(nextLocale, "界面语言已更新"));
    } catch (error) {
      if (error instanceof AdminApiError && error.status === 401) {
        handleLogout({
          errorMessage: adminText(nextLocale, "当前登录态已失效，请重新登录。"),
          errorType: "expired",
        });
        return;
      }
      toast.error(getErrorMessage(error, adminText(nextLocale, "界面语言更新失败")));
    }
  }

  function proceedToPage(page: Page, section?: string | null, replace = false) {
    // 跨页导航不带分区时进入目标页第一个分区（U1-b 第 1 条，取“第一分区”方案）。
    const nextSection = resolveAdminSection(page, section ?? null);
    if (!replace) {
      historyIndexRef.current += 1;
    }
    syncPageToURL(page, nextSection, replace, historyIndexRef.current);
    setCurrentPage(page);
    setCurrentSection(nextSection);
    setHasUnsavedPageChanges(false);
    setPendingPageNavigation(null);
    setUnsavedDialogOpen(false);
  }

  const navigateToPage = useCallback(
    (page: Page, section?: string | null) => {
      if (page === currentPage) {
        // 同页切换分区：pushState 保留后退能力；页面组件不卸载、草稿不清空，
        // 也不触发“未保存修改”拦截（拦截只保留给跨页导航）。
        if (hasAdminPageSections(page)) {
          const nextSection = resolveAdminSection(page, section ?? null);
          if (nextSection && nextSection !== currentSection) {
            historyIndexRef.current += 1;
            syncPageToURL(page, nextSection, false, historyIndexRef.current);
            setCurrentSection(nextSection);
          }
        }
        return;
      }
      if (hasUnsavedPageChanges) {
        setPendingPageNavigation({ page, section });
        setUnsavedDialogOpen(true);
        return;
      }
      proceedToPage(page, section);
    },

    [currentPage, currentSection, hasUnsavedPageChanges],
  );

  // 通知告警页校验失败时切换到出错字段所在分区（同页导航，走 navigateToPage 的分区分支）。
  const handleAlertSectionRequest = useCallback(
    (section: string) => {
      navigateToPage("alerts", section);
    },
    [navigateToPage],
  );

  // 基础设置页校验失败时切换到出错字段所在分区（同页导航，不丢草稿）。
  const handleBasicSectionRequest = useCallback(
    (section: string) => {
      navigateToPage("settings", section);
    },
    [navigateToPage],
  );

  // 通知告警页上报存在校验错误的分区；函数式更新保证回调引用稳定。
  const handleAlertValidationErrorSections = useCallback((sections: readonly string[]) => {
    setSectionValidationErrors((current) => ({ ...current, alerts: sections }));
  }, []);

  // 基础设置页上报存在校验错误的分区（F3 第 4 条）；函数式更新保证回调引用稳定。
  const handleBasicValidationErrorSections = useCallback((sections: readonly string[]) => {
    setSectionValidationErrors((current) => ({ ...current, settings: sections }));
  }, []);

  function handleNavLinkClick(
    event: MouseEvent<HTMLElement>,
    page: Page,
    section?: string | null,
  ) {
    if (!shouldHandleAdminNavigation(event)) {
      return;
    }
    event.preventDefault();
    navigateToPage(page, section);
  }

  const handleLogout = useCallback((nextLoginState?: Partial<LoginState>) => {
    loadAllRequestRef.current += 1;
    socketRef.current?.close();
    socketRef.current = null;
    setStoredAdminToken("");
    setToken("");
    setSettings(null);
    setSystemUpdateInfo(null);
    setNodes([]);
    setNodesLoaded(false);
    setHasUnsavedPageChanges(false);
    setPendingPageNavigation(null);
    setUnsavedDialogOpen(false);
    setSectionValidationErrors({});
    setLoading(false);
    setLoadError(null);
    setLoginState(
      createLoginState(
        nextLoginState?.errorType || "none",
        nextLoginState?.errorMessage || "",
        nextLoginState?.retryAfterSec || 0,
      ),
    );
  }, []);

  async function loadAll() {
    if (!token) {
      loadAllRequestRef.current += 1;
      setSettings(null);
      setNodes([]);
      setNodesLoaded(false);
      setLoading(false);
      setLoadError(null);
      return;
    }

    const requestID = loadAllRequestRef.current + 1;
    loadAllRequestRef.current = requestID;
    const isCurrentLoad = () => loadAllRequestRef.current === requestID;
    setLoading(true);
    setLoadError(null);
    const nodesPromise = fetchNodes()
      .then((data) => ({ data }))
      .catch((error) => ({ error }));
    try {
      const settingsData = await fetchSettings();
      if (!isCurrentLoad()) {
        return;
      }
      setSettings(settingsData);
      setPublicSettings((current) => mergePublicSettings(settingsData, current));
      setStoredAdminToken("session");
      setToken("session");
      setLoading(false);
      const nodesResult = await nodesPromise;
      if (!isCurrentLoad()) {
        return;
      }
      if ("error" in nodesResult) {
        const { error } = nodesResult;
        if (error instanceof AdminApiError && error.status === 401) {
          handleLogout({
            errorMessage: "节点数据拉取失败，当前登录态已失效，请重新登录。",
            errorType: "expired",
          });
          return;
        }
        toast.error(getErrorMessage(error, "初始化节点数据失败"));
        return;
      }
      setNodes(nodesResult.data.nodes || []);
      setNodesLoaded(true);
    } catch (error) {
      if (!isCurrentLoad()) {
        return;
      }
      if (error instanceof AdminApiError && error.status === 401) {
        handleLogout({
          errorMessage: "当前登录态已失效，请重新登录。",
          errorType: "expired",
        });
        return;
      }
      setLoadError(getErrorMessage(error, "初始化后台数据失败"));
      throw error;
    } finally {
      if (isCurrentLoad()) {
        setLoading(false);
      }
    }
  }

  function handleRetryLoad() {
    void loadAll().catch((error) => {
      toast.error(getErrorMessage(error, "初始化后台数据失败"));
    });
  }

  async function handleLogin(username: string, password: string, turnstileToken = "") {
    setLoginState(createLoginState());

    try {
      await loginAdmin(username, password, turnstileToken);
      setToken("session");
    } catch (error) {
      setStoredAdminToken("");
      setToken("");

      if (error instanceof AdminApiError) {
        if (error.status === 429) {
          setLoginState(
            createLoginState(
              "locked",
              error.message || "连续登录失败次数过多，触发防爆破保护。",
              error.retryAfterSec || 0,
            ),
          );
          return;
        }

        const rawMessage = (error.message || "").trim();
        const normalizedMessage =
          rawMessage === "invalid credentials"
            ? "账号或密码错误，请检查后重试。"
            : rawMessage === "invalid username"
              ? "账号格式无效，请检查后重试。"
              : rawMessage === "password login disabled"
                ? "密码登录已关闭，请使用 OAuth / OIDC 登录。"
                : rawMessage === "token error"
                  ? "生成登录会话失败，请稍后重试。"
                  : rawMessage || "账号或密码错误，请检查后重试。";

        setLoginState(createLoginState("invalid", normalizedMessage));
        return;
      }

      setLoginState(
        createLoginState("invalid", getErrorMessage(error, "登录失败，请稍后重试。")),
      );
    }
  }

  function handleOAuthLogin(providerID: string) {
    const returnTo = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    window.location.assign(adminOAuthLoginLocation(providerID, returnTo));
  }

  async function handleUserLogout() {
    try {
      await logoutAdmin();
    } catch (error) {
      toast.error(getErrorMessage(error, "退出登录失败"));
      return;
    }
    handleLogout();
  }

  useEffect(() => {
    if (!token) {
      return;
    }
    loadAll().catch((error) => {
      toast.error(getErrorMessage(error, "初始化后台数据失败"));
    });
  }, [token]);

  useEffect(() => {
    return addAdminUnauthorizedListener(() => {
      handleLogout({
        errorMessage: "当前登录态已失效，请重新登录。",
        errorType: "expired",
      });
    });
  }, []);

  useEffect(() => {
    if (!token || currentPage !== "settings") {
      return;
    }
    refreshSystemUpdate().catch((error) => {
      reportActionError(error, "加载服务端更新状态失败");
    });
  }, [currentPage, token]);

  useEffect(() => {
    if (systemUpdatePollRef.current != null) {
      window.clearInterval(systemUpdatePollRef.current);
      systemUpdatePollRef.current = null;
    }
    if (!token || !systemUpdateInfo?.updating) {
      return;
    }
    systemUpdatePollRef.current = window.setInterval(() => {
      refreshSystemUpdate().catch((error) => {

        const now = Date.now();
        if (now - systemUpdatePollErrorToastAtRef.current < 30_000) {
          return;
        }
        systemUpdatePollErrorToastAtRef.current = now;
        reportActionError(error, "刷新服务端更新状态失败");
      });
    }, 1500);
    return () => {
      if (systemUpdatePollRef.current != null) {
        window.clearInterval(systemUpdatePollRef.current);
        systemUpdatePollRef.current = null;
      }
    };
  }, [systemUpdateInfo?.updating, token]);

  useEffect(() => {
    if (token) {
      return;
    }
    let cancelled = false;
    fetchSessionStatus()
      .then((result) => {
        if (!cancelled && result.authenticated) {
          setStoredAdminToken("session");
          setToken("session");
        }
      })
      .catch((error) => {
        if (!cancelled) {
          toast.error(getErrorMessage(error, "恢复登录会话失败"));
        }
      });
    fetchLoginConfig()
      .then((config) => {
        if (!cancelled) {
          setLoginConfig(config);
          setLoginConfigLoaded(true);
        }
      })
      .catch((error) => {
        if (!cancelled) {
          setLoginConfig(null);
          setLoginConfigLoaded(true);
          toast.error(getErrorMessage(error, "加载登录配置失败"));
        }
      });
    fetchPublicSnapshot()
      .then((snapshot) => {
        if (!cancelled && snapshot.settings) {
          setPublicSettings((current) => ({
            ...current,
            ...snapshot.settings,
          }));
        }
      })
      .catch(() => {
        // 保留已有的 publicSettings（如 BOOT_PAYLOAD），避免网络异常时清空站点标题与图标。
      });

    return () => {
      cancelled = true;
    };
  }, [token]);

  useEffect(() => {
    const clearDisconnectGraceTimer = () => {
      if (socketDisconnectGraceTimerRef.current !== null) {
        window.clearTimeout(socketDisconnectGraceTimerRef.current);
        socketDisconnectGraceTimerRef.current = null;
      }
    };

    if (!token) {
      clearDisconnectGraceTimer();
      socketRef.current?.close();
      socketRef.current = null;
      socketStatusRef.current = "connecting";
      setSocketStatus("connecting");
      setSocketHasOpened(false);
      setShowDisconnectBanner(false);
      return;
    }

    const handleOffline = () => {
      setBrowserOffline(true);
      clearDisconnectGraceTimer();
      if (socketStatusRef.current === "closed") {
        setShowDisconnectBanner(true);
      }
    };
    const handleOnline = () => {
      setBrowserOffline(false);
    };
    setBrowserOffline(typeof navigator !== "undefined" && navigator.onLine === false);
    window.addEventListener("offline", handleOffline);
    window.addEventListener("online", handleOnline);

    const handleSocketStatus = (status: AdminSocketStatus, detail?: AdminSocketStatusDetail) => {
      socketStatusRef.current = status;
      setSocketStatus(status);
      if (status === "open") {
        clearDisconnectGraceTimer();
        setSocketHasOpened(true);
        setShowDisconnectBanner(false);
        return;
      }
      if (status === "connecting") {
        clearDisconnectGraceTimer();
        setShowDisconnectBanner(false);
        return;
      }
      const isOfflineNow = typeof navigator !== "undefined" && navigator.onLine === false;
      if (isOfflineNow || detail?.reconnectFailed) {
        clearDisconnectGraceTimer();
        setShowDisconnectBanner(true);
        return;
      }
      if (socketDisconnectGraceTimerRef.current === null) {
        socketDisconnectGraceTimerRef.current = window.setTimeout(() => {
          socketDisconnectGraceTimerRef.current = null;
          if (socketStatusRef.current === "closed") {
            setShowDisconnectBanner(true);
          }
        }, DISCONNECT_BANNER_GRACE_MS);
      }
    };

    socketStatusRef.current = "connecting";
    setSocketStatus("connecting");
    setSocketHasOpened(false);
    setShowDisconnectBanner(false);
    const socket = connectAdminSocket(
      (snapshot) => {
        if (Array.isArray(snapshot.nodes)) {
          setNodes(snapshot.nodes);
          setNodesLoaded(true);
        }
        const snapshotSettings = publicSettingsFromSnapshot(snapshot.settings);
        if (snapshotSettings) {
          // 快照每秒全量推送：字段未变时复用 current，避免引用抖动触发无谓重渲染。
          setPublicSettings((current) => {
            if (!current) {
              return snapshotSettings;
            }
            const changed = Object.keys(snapshotSettings).some(
              (key) =>
                current[key as keyof BootPublicSettings] !==
                snapshotSettings[key as keyof PublicSettings],
            );
            return changed ? { ...current, ...snapshotSettings } : current;
          });
        }
      },
      { onStatus: handleSocketStatus },
    );
    socketRef.current = socket;
    return () => {
      clearDisconnectGraceTimer();
      window.removeEventListener("offline", handleOffline);
      window.removeEventListener("online", handleOnline);
      socket.close();
      if (socketRef.current === socket) {
        socketRef.current = null;
      }
    };
  }, [token]);

  // 设置类页面的侧栏子项与页面分区共用 ADMIN_PAGE_SECTIONS 这一份定义。
  const navChildren = (page: Page): AdminNavChildItem[] =>
    adminPageSections(page).map((child) => ({ id: child.id, label: t(child.label) }));

  const navigation: AdminNavGroup[] = [
    {
      title: t("总览"),
      items: [{ id: "dashboard", label: t("首页"), icon: GaugeIcon }],
    },
    {
      title: t("节点与策略"),
      items: [
        { id: "servers", label: t("节点管理"), icon: HardDrivesIcon },
        { id: "groups", label: t("分组管理"), icon: TreeStructureIcon },
        { id: "probes", label: t("探测设置"), icon: PulseIcon },
      ],
    },
    {
      title: t("系统配置"),
      items: [
        { id: "settings", label: t("基础设置"), icon: GearIcon, children: navChildren("settings") },
        { id: "alerts", label: t("通知告警"), icon: BellIcon, children: navChildren("alerts") },
        { id: "ai", label: t("运维助手"), icon: RobotIcon },
        { id: "logs", label: t("日志查看"), icon: ScrollIcon },
      ],
    },
  ];

  const refreshNodesAfterMutation = useCallback(async (successLabel: string) => {
    const requestID = loadAllRequestRef.current;
    try {
      const snapshot = await fetchNodes();
      if (loadAllRequestRef.current !== requestID) {
        return;
      }
      setNodes(snapshot.nodes || []);
      setNodesLoaded(true);
    } catch (error) {
      if (loadAllRequestRef.current !== requestID) {
        return;
      }
      const message = getErrorMessage(error, "节点列表刷新失败");
      toast.warning(`${successLabel}，但节点列表刷新失败：${message}`);
    }
  }, []);

  const updateSettings = useCallback(
    async (page: Page, payload: SettingsUpdate) => {
      setSavingPage(page);
      try {
        const data = await saveSettings(payload);
        setSettings(data);
        setPublicSettings((current) => mergePublicSettings(data, current));
        if (payload.locale !== undefined) {
          const nextLocale = normalizeAdminLocale(data.locale);
          setLocale(nextLocale);
          writeStoredAdminLocale(nextLocale);
        }
        setStoredAdminToken("session");
        setToken("session");
        void refreshNodesAfterMutation("设置已保存");
        return data;
      } catch (error) {
        if (error instanceof AdminApiError && error.status === 401) {
          handleLogout({
            errorMessage: "管理员凭证或会话已更新，请重新登录后继续。",
            errorType: "expired",
          });
        }
        throw error;
      } finally {
        setSavingPage(null);
      }
    },
    [handleLogout, refreshNodesAfterMutation],
  );

  const handleExport = useCallback(async () => {
    const data = await exportConfig();
    triggerDownload(data.blob, parseDownloadFilename(data.disposition));
  }, []);

  const handleImport = useCallback(
    async (payload: Record<string, unknown>): Promise<ConfigImportResponse> => {
      setSavingPage("settings");
      try {
        const data = await importConfig(payload);
        if (data.settings) {
          setSettings(data.settings);
          setPublicSettings((current) => mergePublicSettings(data.settings || null, current));
          const nextLocale = normalizeAdminLocale(data.settings.locale);
          setLocale(nextLocale);
          writeStoredAdminLocale(nextLocale);
        }
        setStoredAdminToken("session");
        setToken("session");
        // P1：导出配置不含密钥，导入后可能留下必填项不全的通知渠道（服务端不会
        // 主动提示）。与 BasicSettings 的导入提示共用同一处文案，指引用户补全。
        const missingSecretNotice = missingSecretChannelsNotice(data.settings);
        const importedLabel = "配置已导入";
        void refreshNodesAfterMutation(
          missingSecretNotice ? `${importedLabel}；${missingSecretNotice}` : importedLabel,
        );
        return data;
      } finally {
        setSavingPage(null);
      }
    },
    [refreshNodesAfterMutation],
  );

  const handleRefreshNodes = useCallback(
    async () => {
      setRefreshingNodes(true);
      const requestID = loadAllRequestRef.current;
      try {
        const snapshot = await fetchNodes();
        if (loadAllRequestRef.current !== requestID) {
          return;
        }
        setNodes(snapshot.nodes || []);
        setNodesLoaded(true);
      } catch (error) {
        if (error instanceof AdminApiError && error.status === 401) {
          handleLogout({
            errorMessage: "节点数据拉取失败，当前登录态已失效，请重新登录。",
            errorType: "expired",
          });
        }
        throw error;
      } finally {
        setRefreshingNodes(false);
      }
    },
    [handleLogout],
  );

  const refreshSystemUpdate = useCallback(
    async (force = false) => {
      if (!token) {
        setSystemUpdateInfo(null);
        return;
      }
      setRefreshingSystemUpdate(true);
      try {
        const data = await fetchSystemUpdateInfo(force);
        setSystemUpdateInfo(data);
        if (data.current_version) {
          setSettings((current) => (current ? { ...current, version: data.current_version } : current));
          setPublicSettings((current) =>
            current ? { ...current, version: data.current_version } : current,
          );
        }
        if (force && data.message) {
          toast.message(data.message);
        }
      } catch (error) {
        if (error instanceof AdminApiError && error.status === 401) {
          handleLogout({
            errorMessage: "服务端更新状态查询失败，当前登录态已失效，请重新登录。",
            errorType: "expired",
          });
        }
        throw error;
      } finally {
        setRefreshingSystemUpdate(false);
      }
    },
    [handleLogout, token],
  );

  const handleSystemUpdate = useCallback(
    async () => {
      if (!token) {
        return;
      }
      setStartingSystemUpdate(true);
      try {
        const data = await triggerSystemUpdate();
        if (data.status === "up_to_date") {
          toast.success("当前服务端已经是最新正式版");
          await refreshSystemUpdate(true);
        } else {
          toast.success(`服务端更新已开始，目标版本 ${data.target_version || "latest"}`);
          setSystemUpdateInfo((current) => ({
            current_version: current?.current_version || settings?.version || publicSettings?.version || "",
            latest_version: data.target_version || current?.latest_version || "",
            available: true,
            updating: true,
            supported: current?.supported ?? true,
            mode: current?.mode || "binary",
            message: current?.message,
            html_url: current?.html_url,
            published_at: current?.published_at,
            last_checked_at: current?.last_checked_at,
            last_started_at: Math.floor(Date.now() / 1000),
            last_finished_at: current?.last_finished_at,
          }));
          await refreshSystemUpdate(true);
        }
      } catch (error) {
        if (error instanceof AdminApiError && error.status === 401) {
          handleLogout({
            errorMessage: "服务端更新失败，当前登录态已失效，请重新登录。",
            errorType: "expired",
          });
        }
        throw error;
      } finally {
        setStartingSystemUpdate(false);
      }
    },
    [handleLogout, publicSettings, refreshSystemUpdate, settings, token],
  );

  const handleSaveNode = useCallback(
    async (nodeID: string, payload: NodeProfilePayload) => {
      try {
        await saveNodeProfile(nodeID, payload);
        void refreshNodesAfterMutation("节点配置已保存并下发");
      } catch (error) {
        if (error instanceof AdminApiError && error.status === 401) {
          handleLogout({
            errorMessage: "节点配置保存失败，当前登录态已失效，请重新登录。",
            errorType: "expired",
          });
        }
        throw error;
      }
    },
    [handleLogout, refreshNodesAfterMutation],
  );

  const handleDeleteNode = useCallback(
    async (nodeID: string): Promise<NodeDeleteResponse> => {
      try {
        const result = await deleteNodeProfile(nodeID);
        const label = "节点已删除";
        void refreshNodesAfterMutation(label);
        if (result.history_error) {
          toast.warning(`${label}，但历史数据清理失败：${result.history_error}`);
        }
        return result;
      } catch (error) {
        if (error instanceof AdminApiError && error.status === 401) {
          handleLogout({
            errorMessage: "节点删除失败，当前登录态已失效，请重新登录。",
            errorType: "expired",
          });
        }
        throw error;
      }
    },
    [handleLogout, refreshNodesAfterMutation],
  );

  const disconnectBannerVisible = Boolean(token) && (browserOffline || showDisconnectBanner);
  const effectiveLiveStatus: AdminSocketStatus = disconnectBannerVisible
    ? "closed"
    : socketStatus === "closed"
      ? socketHasOpened
        ? "open"
        : "connecting"
      : socketStatus;

  const nodePageContent = useMemo(() => {
    switch (currentPage) {
      case "dashboard":
        return (
          <Suspense fallback={<SectionLoader label={t("正在加载首页…")} variant="dashboard" />}>
            <DashboardPage
              settings={settings}
              liveStatus={effectiveLiveStatus}
              nodes={nodes}
              nodesLoaded={nodesLoaded}
              onNavigate={navigateToPage}
            />
          </Suspense>
        );
      case "servers":
        return (
          <Suspense fallback={<SectionLoader label={t("正在加载节点管理…")} />}>
            <ServerManagementPage
              loading={refreshingNodes || loading}
              nodes={nodes}
              onCheckAgentUpdate={(nodeID) => fetchAgentUpdateInfo(nodeID)}
              onDeleteNode={handleDeleteNode}
              onDirtyChange={setHasUnsavedPageChanges}
              onNavigate={navigateToPage}
              onRefresh={handleRefreshNodes}
              onSaveNode={handleSaveNode}
              // F4 节点抽屉「为此节点新增规则」：走 App 现有 updateSettings 通道保存
              // alert_rules，保存成功后同步刷新 App 内 settings，避免「告警策略」页
              // 草稿从过期 settings 初始化后保存时覆盖新增规则。
              onSaveSettings={(payload: SettingsUpdate) => updateSettings("servers", payload)}
              onTriggerAgentUpdate={(nodeID) => triggerAgentUpdate(nodeID)}
              settings={settings}
            />
          </Suspense>
        );
      case "groups":
        return (
          <Suspense fallback={<SectionLoader label={t("正在加载分组管理…")} />}>
            <GroupManagementPage
              groupTree={settings?.group_tree || []}
              nodes={nodes}
              onDirtyChange={setHasUnsavedPageChanges}
              onSave={(groupTree: GroupNode[], groupMoves?: GroupMove[]) =>
                updateSettings(
                  "groups",
                  // F1：拖拽 / 改名产生的归属迁移随 group_moves 下发；无迁移时请求体与旧版一致。
                  groupMoves && groupMoves.length > 0
                    ? { group_tree: groupTree, group_moves: groupMoves }
                    : { group_tree: groupTree },
                )
              }
              saving={savingPage === "groups"}
            />
          </Suspense>
        );
      case "probes":
        return (
          <Suspense fallback={<SectionLoader label={t("正在加载探测设置…")} />}>
            <ProbeSettingsPage
              groupTree={settings?.group_tree || []}
              nodes={nodes}
              onDirtyChange={setHasUnsavedPageChanges}
              onSave={(testCatalog) => updateSettings("probes", { test_catalog: testCatalog })}
              saving={savingPage === "probes"}
              testCatalog={settings?.test_catalog || []}
            />
          </Suspense>
        );
      case "alerts":
        return (
          <Suspense fallback={<SectionLoader label={t("正在加载通知告警…")} variant="settings" />}>
            <NotificationAlertPage
              nodes={nodes}
              onDirtyChange={setHasUnsavedPageChanges}
              onRequestSectionChange={handleAlertSectionRequest}
              onSave={(payload) => updateSettings("alerts", payload)}
              onValidationErrorSectionsChange={handleAlertValidationErrorSections}
              saving={savingPage === "alerts"}
              section={currentSection}
              settings={settings}
            />
          </Suspense>
        );
      default:
        return null;
    }
  }, [
    currentPage,
    currentSection,
    handleAlertSectionRequest,
    handleAlertValidationErrorSections,
    handleDeleteNode,
    handleRefreshNodes,
    handleSaveNode,
    loading,
    navigateToPage,
    nodes,
    nodesLoaded,
    refreshingNodes,
    savingPage,
    settings,
    effectiveLiveStatus,
    t,
    updateSettings,
  ]);

  const staticPageContent = useMemo(() => {
    switch (currentPage) {
      case "settings":
        return (
          <Suspense fallback={<SectionLoader label={t("正在加载基础设置…")} variant="settings" />}>
            <BasicSettingsPage
              onDirtyChange={setHasUnsavedPageChanges}
              onExport={handleExport}
              onImport={handleImport}
              onNavigate={navigateToPage}
              onRefreshSystemUpdate={() => refreshSystemUpdate(true)}
              onRequestSectionChange={handleBasicSectionRequest}
              onSave={(payload) => updateSettings("settings", payload)}
              onTriggerSystemUpdate={handleSystemUpdate}
              onValidationErrorSectionsChange={handleBasicValidationErrorSections}
              refreshingSystemUpdate={refreshingSystemUpdate}
              section={currentSection}
              settings={settings}
              startingSystemUpdate={startingSystemUpdate}
              systemUpdateInfo={systemUpdateInfo}
            />
          </Suspense>
        );
      case "ai":
        return (
          <Suspense fallback={<SectionLoader label={t("正在加载运维助手…")} variant="settings" />}>
            <AIProviderPage
              onFetchModels={(provider: string, config: AIProviderConfig | null, signal?: AbortSignal) =>
                fetchAIModels(provider, config, signal).then((data) => data.models || [])
              }
              onDirtyChange={setHasUnsavedPageChanges}
              onSave={(payload) => updateSettings("ai", payload)}
              onTestProvider={(provider: string, config: AIProviderConfig | null, signal?: AbortSignal) =>
                testAIProvider(provider, config, signal).then(() => undefined)
              }
              saving={savingPage === "ai"}
              settings={settings}
            />
          </Suspense>
        );
      case "logs":
        return (
          <Suspense fallback={<SectionLoader label={t("正在加载日志查看…")} />}>
            <AdminLogsPage />
          </Suspense>
        );
      default:
        return null;
    }
  }, [
    currentPage,
    currentSection,
    handleBasicSectionRequest,
    handleBasicValidationErrorSections,
    handleExport,
    handleImport,
    handleSystemUpdate,
    navigateToPage,
    refreshingSystemUpdate,
    savingPage,
    settings,
    startingSystemUpdate,
    systemUpdateInfo,
    t,
    updateSettings,
  ]);

  const pageContent = nodePageContent ?? staticPageContent;

  return (
    <TooltipProvider>
      <KumoLocaleProvider translations={kumoTranslations}>
        <AdminToaster toastManager={adminToastManager}>
          {!token ? (
            <Suspense fallback={<SectionLoader label={t("正在加载登录页…")} />}>
              <LoginPage
                errorMessage={loginState.errorMessage}
                errorType={loginState.errorType}
                homeSubtitle={publicSettings?.home_subtitle || "主机监控"}
                homeTitle={publicSettings?.home_title || "CyberMonitor"}
                siteIcon={siteIcon}
                onLogin={handleLogin}
                onOAuthLogin={handleOAuthLogin}
                oauthProviders={loginConfig?.oauth_providers || []}
                passwordLoginEnabled={loginConfigLoaded ? loginConfig?.password_login_enabled !== false : false}
                loginConfigLoaded={loginConfigLoaded}
                retryAfterSec={loginState.retryAfterSec}
                theme={theme}
                topControls={
                  <>
                    <AdminLocaleSwitcher
                      locale={locale}
                      t={t}
                      onLocaleChange={(nextLocale) => {
                        void handleAdminLocaleChange(nextLocale);
                      }}
                    />
                    <AdminThemeSwitcher
                      activeThemeOption={activeThemeOption}
                      isDark={isDark}
                      t={t}
                      themeMode={themeMode}
                      onThemeModeChange={handleThemeModeChange}
                    />
                  </>
                }
                turnstileSiteKey={loginConfig?.turnstile_enabled ? loginConfig.turnstile_site_key : ""}
              />
            </Suspense>
          ) : (
            <>
              <Sidebar.Provider
                defaultOpen={true}
                variant="sidebar"
                collapsible="icon"
                className="h-screen supports-[height:100dvh]:h-dvh overflow-hidden bg-kumo-canvas font-sans text-kumo-default"
              >
                <a
                  href="#admin-main-content"
                  className="sr-only fixed left-4 top-4 z-[70] rounded-full bg-kumo-contrast px-4 py-2 text-sm font-medium text-kumo-inverse shadow-md focus:not-sr-only focus:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
                >
                  {t("跳转到主要内容")}
                </a>
                <SidebarMobileSync
                  currentPage={currentPage}
                  currentSection={currentSection}
                  unsavedDialogOpen={unsavedDialogOpen}
                />
                <AdminSidebar
                  activeSection={currentSection}
                  currentPage={currentPage}
                  deployedVersionLabel={deployedVersionLabel}
                  footerControls={
                    <>
                      <AdminLocaleSwitcher
                        align="start"
                        locale={locale}
                        side="top"
                        t={t}
                        onLocaleChange={(nextLocale) => {
                          void handleAdminLocaleChange(nextLocale);
                        }}
                      />
                      <AdminThemeSwitcher
                        activeThemeOption={activeThemeOption}
                        align="start"
                        isDark={isDark}
                        side="top"
                        t={t}
                        themeMode={themeMode}
                        onThemeModeChange={handleThemeModeChange}
                      />
                    </>
                  }
                  navigation={navigation}
                  onLogout={() => {
                    void handleUserLogout();
                  }}
                  onNavLinkClick={handleNavLinkClick}
                  sectionErrors={sectionValidationErrors}
                  siteIcon={siteIcon}
                  siteTitle={siteTitle}
                  t={t}
                />

                <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
                  <header className="flex h-[52px] shrink-0 items-center border-b border-kumo-line bg-kumo-base px-4 md:hidden">
                    <MobileSidebarTrigger label={t("打开导航菜单")} />
                    <a
                      aria-label={t("打开监控页")}
                      className="ml-3 flex min-w-0 items-center gap-2.5 rounded-md font-semibold tracking-tight text-kumo-default transition-opacity hover:opacity-80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
                      href={publicMonitorPath()}
                    >
                      <span className="size-5 shrink-0 overflow-hidden rounded-md">
                        <BrandIcon siteIcon={siteIcon} siteTitle={siteTitle} sizeClass="size-5" />
                      </span>
                      <span className="min-w-0 truncate text-[15px]" data-admin-i18n-skip="">
                        {siteTitle}
                      </span>
                    </a>
                    <Badge
                      variant="secondary"
                      className="data-text ml-2 hidden px-1.5 py-0.5 text-[10px] leading-none min-[400px]:inline-flex"
                    >
                      {deployedVersionLabel}
                    </Badge>
                    <div className="cm-gap-bridge-x ml-auto flex items-center gap-2 [--cm-gap:0.5rem]">
                      <AdminLocaleSwitcher
                        locale={locale}
                        t={t}
                        onLocaleChange={(nextLocale) => {
                          void handleAdminLocaleChange(nextLocale);
                        }}
                      />
                      <AdminThemeSwitcher
                        activeThemeOption={activeThemeOption}
                        isDark={isDark}
                        t={t}
                        themeMode={themeMode}
                        onThemeModeChange={handleThemeModeChange}
                      />
                    </div>
                  </header>

                  <main
                    id="admin-main-content"
                    className="relative flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden"
                  >
                    {/* 实时连接断开横幅：仅在真正断线（离线、重连失败或超过静默重连宽限）时出现；重连成功后自动消失。 */}
                    {disconnectBannerVisible ? (
                      <Banner
                        role="status"
                        variant="alert"
                        size="sm"
                        className="shrink-0 rounded-none border-b border-kumo-hairline px-4 md:px-10"
                        icon={<WifiSlashIcon aria-hidden="true" className="size-4" />}
                        title={t("实时连接已断开：")}
                        description={t("数据可能已过期，正在自动重连。")}
                      />
                    ) : null}
                    <div className="cm-thin-scroll min-h-0 flex-1 overflow-y-auto">
                      <div className="w-full px-4 pb-12 pt-6 md:px-10 md:pb-16 md:pt-8">
                        {loading ? (
                          <SectionLoader label={t("正在加载数据…")} minHeightClass="min-h-[50vh]" />
                        ) : loadError && settings === null ? (
                          <div className="flex min-h-[50vh] items-center justify-center">
                            <LayerCard className="w-full max-w-md p-0">
                              <div className="flex flex-col items-center justify-center gap-3 px-6 py-10 text-center">
                                <WarningIcon aria-hidden="true" className="size-6 text-kumo-warning" />
                                <p className="max-w-xs text-sm font-medium leading-relaxed text-kumo-default">
                                  {loadError}
                                </p>
                                <Button variant="primary" onClick={handleRetryLoad}>
                                  {t("重试")}
                                </Button>
                              </div>
                            </LayerCard>
                          </div>
                        ) : (
                          pageContent
                        )}
                      </div>
                    </div>
                  </main>
                </div>
              </Sidebar.Provider>

              <Dialog.Root
                role="alertdialog"
                open={unsavedDialogOpen}
                onOpenChange={(open) => {
                  setUnsavedDialogOpen(open);
                  if (!open) {
                    setPendingPageNavigation(null);
                  }
                }}
              >
                <Dialog className="p-6">
                  <Dialog.Title className="text-base font-semibold text-kumo-default">
                    {t("离开当前页面前先处理未保存内容？")}
                  </Dialog.Title>
                  <div className="mt-6 flex items-center justify-end gap-2">
                    <Dialog.Close
                      render={(props) => (
                        <Button variant="secondary" {...props}>
                          {t("继续编辑")}
                        </Button>
                      )}
                    />
                    <Button
                      variant="destructive"
                      onClick={() => {
                        if (pendingPageNavigation?.historyDelta) {
                          const delta = pendingPageNavigation.historyDelta;
                          bypassPopStateGuardRef.current = true;
                          setHasUnsavedPageChanges(false);
                          setPendingPageNavigation(null);
                          setUnsavedDialogOpen(false);
                          window.history.go(delta);
                        } else if (pendingPageNavigation) {
                          proceedToPage(
                            pendingPageNavigation.page,
                            pendingPageNavigation.section,
                            pendingPageNavigation.replace ?? false,
                          );
                        } else {
                          setUnsavedDialogOpen(false);
                        }
                      }}
                    >
                      {t("放弃未保存修改")}
                    </Button>
                  </div>
                </Dialog>
              </Dialog.Root>
            </>
          )}
        </AdminToaster>
      </KumoLocaleProvider>
    </TooltipProvider>
  );
}
