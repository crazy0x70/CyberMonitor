(() => {
const appRoot = document.querySelector(".app");
const list = document.getElementById("list");
const empty = document.getElementById("empty");
const groupTabs = document.getElementById("group-tabs");
const statTotal = document.getElementById("stat-total");
const statOnline = document.getElementById("stat-online");
const statOffline = document.getElementById("stat-offline");
const statNetUsage = document.getElementById("stat-net-usage");
const statNetRate = document.getElementById("stat-net-rate");
const statOnlineTotal = document.getElementById("stat-online-total");
const brandTitle = document.getElementById("brand-title");
const brandSubtitle = document.getElementById("brand-subtitle");
const siteIcon = document.getElementById("site-icon");
const DEFAULT_SITE_ICON =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='16' fill='%231f5dff'/%3E%3Cpath d='M18 40L28 24l8 10 10-14' fill='none' stroke='white' stroke-width='6' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E";
const footerYear = document.getElementById("footer-year");
const nodeSearchInput = document.getElementById("node-search");
const nodeSearchClearBtn = document.getElementById("node-search-clear");
const nodeSearchWrap = nodeSearchInput ? nodeSearchInput.closest(".fleet-search") : null;
const emptyRetryBtn = document.getElementById("empty-retry");
const connectionBanner = document.getElementById("connection-banner");
const connectionBannerText = document.getElementById("connection-banner-text");
const connectionBannerRetry = document.getElementById("connection-banner-retry");
const PUBLIC_LOCALE_STORAGE_KEY = "cm_public_locale";
let publicLocale = "zh-CN";
let currentPublicSettings = {};
const PUBLIC_I18N = {
  "zh-CN": {
    brandSubtitle: "主机监控",
    themeAuto: "跟随系统",
    themeLight: "浅色主题",
    themeDark: "深色主题",
    statTotal: "服务器总数",
    statOnline: "在线服务器",
    statOffline: "离线服务器",
    statNetwork: "网络信息",
    netTotal: "累计",
    netRate: "实时",
    groupTabsLabel: "节点分组导航",
    skipToMain: "跳转到主要内容",
    regionGroupLabel: "国家与地区 (C&R)",
    emptyWaitingTitle: "等待节点接入",
    emptyWaitingBody: "请启动 Agent 并指向当前管理端地址。",
    emptyGroupTitle: "当前分组暂无节点",
    emptyGroupBody: "请选择其他分组或返回全部查看。",
    emptyOfflineTitle: "暂无离线服务器",
    emptyOfflineBody: "所有服务器均在线。",
    emptyOfflineGroupBody: "当前分组的服务器均在线。",
    emptyOnlineTitle: "暂无在线服务器",
    emptyOnlineBody: "所有服务器当前均离线。",
    emptyOnlineGroupBody: "当前分组的服务器均离线。",
    poweredBy: "Powered by",
    all: "ALL",
    unconfigured: "未配置",
    memory: "内存",
    disk: "硬盘",
    network: "网络",
    status: "状态",
    arch: "系统架构",
    region: "地区",
    os: "系统信息",
    virtualization: "虚拟化",
    gpu: "GPU",
    load: "负载",
    uploadTotal: "累计上传",
    downloadTotal: "累计下载",
    cycleTraffic: "流量",
    trafficModeSum: "双向",
    trafficModeMax: "峰值",
    trafficModeUp: "仅上行",
    trafficModeDown: "仅下行",
    trafficModeFullSum: "上下行合计",
    trafficModeFullMax: "取较大值",
    trafficModeFullUp: "仅上行",
    trafficModeFullDown: "仅下行",
    trafficQuotaTooltip: (modeLabel, resetDay, cycleWindow) =>
      cycleWindow
        ? `计费方式：${modeLabel} · 统计周期：${cycleWindow}（每月 ${resetDay} 日重置）`
        : `计费方式：${modeLabel} · 每月 ${resetDay} 日重置`,
    firstReport: "首次上报",
    lastReport: "末次上报",
    // P-04（第 5 轮）：分组标题与首字段「状态」重名，分组标题改为「运行」
    detailGroupStatus: "运行",
    detailGroupHardware: "硬件",
    detailGroupNetwork: "网络",
    clip: "削峰",
    clipToggle: "切换削峰",
    online: "在线",
    offline: "离线",
    runningPrefix: "已运行",
    updatedPrefix: "更新",
    networkLoading: "正在加载网络连通性数据",
    historyErrorLabel: "网络连通性历史加载失败，等待下一次刷新后重试",
    historyErrorTitle: "网络连通性历史加载失败",
    historyErrorBody: "等待下一次刷新后重试",
    latencyEmptyTitle: "暂无延迟数据",
    latencyEmptyBody: "当前时间范围内暂无可用延迟样本",
    current: "当前",
    loss: "丢包",
    lossRate: "丢包率",
    cores: "核",
    unnamed: "未命名",
    unset: "未设置",
    renewing: "续费中",
    expired: "已到期",
    days: "天",
    hours: "小时",
    minutes: "分钟",
    remainingPrefix: "剩余",
    unnamedNode: "未命名节点",
    networkCardFocus: "点击仅显示该探测曲线",
    networkCardReset: "点击恢复全部曲线",
    displayPreferences: "展示偏好",
    latencyRawFormat: (clipped, raw) => `${clipped}（原始 ${raw}）`,
    searchPlaceholder: "搜索节点...",
    searchLabel: "搜索节点",
    emptyLoadingTitle: "正在加载节点数据",
    emptyLoadingBody: "正在连接监控服务端获取实时状态…",
    emptyErrorTitle: "无法连接到监控服务",
    emptyErrorBody: "请检查服务状态、网络连通性或跨站 API 地址配置。",
    emptySearchTitle: "没有匹配的节点",
    emptySearchBody: "尝试调整搜索关键词或切换筛选条件。",
    retry: "重试",
    retryNow: "立即重试",
    clearSearch: "清除搜索",
    showAll: "查看全部",
    backToAll: "返回全部",
    connectionStale: (time) => `与监控服务断开连接，当前展示 ${time} 的快照，正在重连…`,
    connectionStaleUnknown: "与监控服务断开连接，当前数据可能已过期，正在重连…",
    connectionOffline: (time) => `网络已断开，当前展示 ${time} 的快照`,
    connectionOfflineUnknown: "网络已断开，当前数据可能已过期",
    diskDetailsTitle: "硬盘详情",
    diskDetailsOpenHint: "查看硬盘详情",
    diskCount: (n) => `${n} 块硬盘`,
    diskSampledPrefix: "采集于",
    diskSystemBadge: "系统盘",
    diskTypeNetwork: "网络盘",
    diskTypeFUSE: "FUSE",
    diskCapacity: "容量",
    diskPowerOnHours: "通电时间",
    diskPowerOnFormat: (hours) =>
      hours >= 24 ? `${hours} 小时（约 ${Math.floor(hours / 24)} 天）` : `${hours} 小时`,
    diskTotalIO: "累计读写",
    diskRateIO: "读写速率",
    diskReadPrefix: "读",
    diskWritePrefix: "写",
    gpuDetailsTitle: "显卡详情",
    gpuDetailsOpenHint: "查看显卡详情",
    gpuCount: (n) => `${n} 张显卡`,
    gpuUtilization: "利用率",
    gpuDedicatedMem: "专用 GPU 内存",
    gpuSharedMem: "共享 GPU 内存",
    gpuTotalMem: "GPU 内存",
    gpuUnifiedMem: "已用内存",
    gpuTemperature: "GPU 温度",
    gpuPower: "实时功耗",
    gpuDriverVersion: "驱动程序版本",
    gpuDriverDate: "驱动程序日期",
    gpuDirectX: "DirectX 版本",
    gpuEngine3D: "3D",
    gpuEngineCopy: "复制",
    gpuEngineEncode: "视频编码",
    gpuEngineDecode: "视频解码",
    closeDialog: "关闭",
  },
  "en-US": {
    brandSubtitle: "Host monitoring",
    themeAuto: "Follow system",
    themeLight: "Light theme",
    themeDark: "Dark theme",
    statTotal: "Total servers",
    statOnline: "Online servers",
    statOffline: "Offline servers",
    statNetwork: "Network",
    netTotal: "Total",
    netRate: "Live",
    groupTabsLabel: "Node group navigation",
    skipToMain: "Skip to main content",
    regionGroupLabel: "Country & Region (C&R)",
    emptyWaitingTitle: "Waiting for nodes",
    emptyWaitingBody: "Start the Agent and point it to this control server.",
    emptyGroupTitle: "No nodes in this group",
    emptyGroupBody: "Choose another group or return to All.",
    emptyOfflineTitle: "No offline servers",
    emptyOfflineBody: "All servers are online.",
    emptyOfflineGroupBody: "All servers in this group are online.",
    emptyOnlineTitle: "No online servers",
    emptyOnlineBody: "All servers are currently offline.",
    emptyOnlineGroupBody: "All servers in this group are offline.",
    poweredBy: "Powered by",
    all: "ALL",
    unconfigured: "Unconfigured",
    memory: "Memory",
    disk: "Disk",
    network: "Network",
    status: "Status",
    arch: "Architecture",
    region: "Region",
    os: "System",
    virtualization: "Virtualization",
    gpu: "GPU",
    load: "Load",
    uploadTotal: "Total upload",
    downloadTotal: "Total download",
    cycleTraffic: "TRAFFIC",
    trafficModeSum: "Total",
    trafficModeMax: "Peak",
    trafficModeUp: "Up only",
    trafficModeDown: "Down only",
    trafficModeFullSum: "Up + Down",
    trafficModeFullMax: "Max(Up, Down)",
    trafficModeFullUp: "Upload only",
    trafficModeFullDown: "Download only",
    trafficQuotaTooltip: (modeLabel, resetDay, cycleWindow) =>
      cycleWindow
        ? `Billing: ${modeLabel} · Cycle: ${cycleWindow} (resets day ${resetDay})`
        : `Billing: ${modeLabel} · Resets day ${resetDay}`,
    firstReport: "First report",
    lastReport: "Last report",
    detailGroupStatus: "Runtime",
    detailGroupHardware: "Hardware",
    detailGroupNetwork: "Network",
    clip: "Clip spikes",
    clipToggle: "Toggle spike clipping",
    online: "Online",
    offline: "Offline",
    runningPrefix: "Running",
    updatedPrefix: "Updated",
    networkLoading: "Loading network connectivity data",
    historyErrorLabel: "Network connectivity history failed to load. Waiting for the next refresh.",
    historyErrorTitle: "Network connectivity history failed to load",
    historyErrorBody: "Waiting for the next refresh",
    latencyEmptyTitle: "No latency data yet",
    latencyEmptyBody: "No latency samples in the selected range yet",
    current: "Current",
    loss: "Loss",
    lossRate: "Packet loss",
    cores: (n) => (n === 1 ? "core" : "cores"),
    unnamed: "Unnamed",
    unset: "Unset",
    renewing: "Renewing",
    expired: "Expired",
    days: "d",
    hours: "h",
    minutes: "m",
    remainingPrefix: "Remaining",
    unnamedNode: "Unnamed node",
    networkCardFocus: "Click to show only this probe",
    networkCardReset: "Click to show all curves",
    displayPreferences: "Display preferences",
    latencyRawFormat: (clipped, raw) => `${clipped} (raw ${raw})`,
    searchPlaceholder: "Search nodes...",
    searchLabel: "Search nodes",
    emptyLoadingTitle: "Loading nodes",
    emptyLoadingBody: "Connecting to monitor server for live metrics…",
    emptyErrorTitle: "Unable to reach monitor server",
    emptyErrorBody: "Check server availability, network connectivity, or cm-api-base settings.",
    emptySearchTitle: "No matching nodes",
    emptySearchBody: "Try another search keyword or adjust active filters.",
    retry: "Retry",
    retryNow: "Retry now",
    clearSearch: "Clear search",
    showAll: "Show all",
    backToAll: "Back to all",
    connectionStale: (time) => `Connection lost — showing snapshot from ${time}. Reconnecting…`,
    connectionStaleUnknown: "Connection lost — displayed metrics may be stale. Reconnecting…",
    connectionOffline: (time) => `You are offline — showing snapshot from ${time}`,
    connectionOfflineUnknown: "You are offline — displayed metrics may be stale",
    diskDetailsTitle: "Disk details",
    diskDetailsOpenHint: "View disk details",
    diskCount: (n) => `${n} ${n === 1 ? "disk" : "disks"}`,
    diskSampledPrefix: "Sampled",
    diskSystemBadge: "System",
    diskTypeNetwork: "Network",
    diskTypeFUSE: "FUSE",
    diskCapacity: "Capacity",
    diskPowerOnHours: "Power-on time",
    diskPowerOnFormat: (hours) =>
      hours >= 24 ? `${hours} h (${Math.floor(hours / 24)} d)` : `${hours} h`,
    diskTotalIO: "Total R/W",
    diskRateIO: "R/W rate",
    diskReadPrefix: "Read",
    diskWritePrefix: "Write",
    gpuDetailsTitle: "GPU details",
    gpuDetailsOpenHint: "View GPU details",
    gpuCount: (n) => `${n} ${n === 1 ? "GPU" : "GPUs"}`,
    gpuUtilization: "Utilization",
    gpuDedicatedMem: "Dedicated GPU memory",
    gpuSharedMem: "Shared GPU memory",
    gpuTotalMem: "GPU memory",
    gpuUnifiedMem: "In-use memory",
    gpuTemperature: "GPU temperature",
    gpuPower: "Power draw",
    gpuDriverVersion: "Driver version",
    gpuDriverDate: "Driver date",
    gpuDirectX: "DirectX version",
    gpuEngine3D: "3D",
    gpuEngineCopy: "Copy",
    gpuEngineEncode: "Video Encode",
    gpuEngineDecode: "Video Decode",
    closeDialog: "Close",
  },
};
const regionDisplayNamesCache = new Map();
function regionDisplayNamesFor(locale) {
  if (typeof Intl === "undefined" || !Intl.DisplayNames) return null;
  if (!regionDisplayNamesCache.has(locale)) {
    let instance = null;
    try {
      instance = new Intl.DisplayNames([locale], { type: "region" });
    } catch {
      instance = null;
    }
    regionDisplayNamesCache.set(locale, instance);
  }
  return regionDisplayNamesCache.get(locale);
}
const fallbackRegionNames = {
  AU: "Australia",
  CA: "Canada",
  CN: "China",
  DE: "Germany",
  FR: "France",
  HK: "Hong Kong",
  JP: "Japan",
  KR: "South Korea",
  MO: "Macao",
  NL: "Netherlands",
  RU: "Russia",
  SG: "Singapore",
  TW: "Taiwan",
  UK: "United Kingdom",
  US: "United States",
};

const DEFAULT_GROUP = "ALL";

const REGION_GROUP = "C&R";
const DEFAULT_STATUS_FILTER = "all";
const DEFAULT_TEST_RANGE_KEY = "1h";
const HISTORY_FETCH_STALE_MS = 10 * 60 * 1000;
const STATUS_FILTERS = new Set(["all", "online", "offline"]);

function readViewStateFromURL() {
  const params = new URLSearchParams(window.location.search);
  return normalizeViewState(params.get("group"), params.get("status"));
}

const initialViewState = readViewStateFromURL();

const state = {
  wsConnection: null,
  wsReconnectTimer: null,
  wsReconnectAttempts: 0,
  wsWatchdog: null,
  wsProbeTimer: null,
  wsKeepaliveTimer: null,
  wsConnectStartedAt: 0,
  wsDisconnectedAt: 0,
  wsLastMessageAt: 0,
  wsPausedOnServer: false,
  wsPageHidden: false,
  wsLiveLockAbort: null,
  initialSnapshotFallbackTimer: null,
  lastSyncAt: 0,
  consecutiveSyncFailures: 0,
  connectionStatus: "connecting",
  lastRealtimeTickAt: Date.now(),
  snapshotFallbackTicks: 0,
  snapshot: null,
  nodes: new Map(),
  nodeByDisplayId: new Map(),
  selectedGroup: initialViewState.selectedGroup,
  statusFilter: initialViewState.statusFilter,
  lastNodes: [],
  settingsGroups: [],
  testHistory: new Map(),
  testHistoryFetched: new Map(),
  testHistoryFailures: new Map(),
  testHistoryInflight: new Map(),
  testHistoryControllers: new Map(),
  testHistoryGeneration: new Map(),
  testHistoryRetryTimers: new Map(),
  testRange: new Map(),
  testClip: new Map(),
  selectedTests: new Map(),
  historyMaxLastAt: new Map(),
  publicSettingsSignature: "",
  regionGroupEnabled: true,
  groupTabHrefSignature: "",
  groupTabActiveSignature: "",
  mergedProvenance: new Map(),
  renderedNode: new Map(),
  renderedHistorySig: new Map(),
  renderMode: "flat",
  tagSections: new Map(),
  historyCacheTimer: null,
  historyCacheIdleId: null,
  historyCacheDirty: false,
  historyCacheLRU: new Set(),
  historyCacheLoading: false,
  publicTrafficCounters: new Map(),
  snapshotFallbackTimer: null,
  snapshotFetchInflight: null,
  renderFrame: 0,
  renderTimer: null,
  pendingRenderFlush: null,
  realtimeStatus: new Map(),
  groupTabSignature: "",
  // F1（第 4 轮）：分组树里每个分组的标签顺序（Map<group, string[]>），
  // 来自快照 group_tree；标签分区按树内顺序展示，树外标签按字母序排后。
  groupTagOrder: new Map(),
  hasReceivedSnapshot: false,
  lastSnapshotReceivedAt: 0,
  initialLoadFailed: false,
  emptyActionKind: "",
  searchQuery: "",
  pendingExpandedNodeIds: new Set(),
  skipNextIntroAnimation: false,
};

const HISTORY_CACHE_KEY = "cm_test_history_v1";
const HISTORY_CACHE_VERSION = 5;
const HISTORY_CACHE_MAX_POINTS = 5000;
const HISTORY_CACHE_HOT_SECONDS = 60 * 60;
const HISTORY_CACHE_MAX_AGE_SECONDS = 60 * 60 * 24 * 366;
const HISTORY_CACHE_RANGE_LIMITS = {
  "1h": { maxAgeSeconds: 3600, maxPoints: 750 },
  "24h": { maxAgeSeconds: 86400, maxPoints: 1500 },
  "7d": { maxAgeSeconds: 604800, maxPoints: 1000 },
};
const HISTORY_CACHE_SAVE_DELAY = 15000;
const HISTORY_CACHE_IDLE_TIMEOUT_MS = 5000;
const HISTORY_CACHE_PERSIST_RANGE = DEFAULT_TEST_RANGE_KEY;
const HISTORY_CACHE_MAX_PERSIST_NODES = 8;
const HISTORY_CACHE_PERSIST_MAX_POINTS = 180;
const HISTORY_CACHE_MAX_BYTES = 190 * 1024;
const HISTORY_FAILURE_RETRY_DELAY_MS = 30000;
const WS_RECONNECT_BASE_DELAY = 1000;
const WS_RECONNECT_MAX_DELAY = 15000;
const WS_WATCHDOG_MS = 35000;
const WS_CLIENT_PING_INTERVAL_MS = 20000;
const WS_PROBE_TIMEOUT_MS = 4000;
const WS_HIDDEN_PROBE_TIMEOUT_MS = 10000;
const WS_WAKE_PROBE_AGE_MS = 5000;
const WS_CONNECTING_TIMEOUT_MS = 10000;
const WS_DISCONNECT_BANNER_GRACE_MS = 6000;
const INITIAL_SNAPSHOT_FALLBACK_DELAY_MS = 1200;
const PUBLIC_SNAPSHOT_FETCH_TIMEOUT_MS = 10000;
const PUBLIC_SNAPSHOT_FALLBACK_INTERVAL_MS = 3000;
const PUBLIC_SNAPSHOT_STALE_MS = 15000;
const WAKE_JUMP_THRESHOLD_MS = 15000;
const RENDER_FALLBACK_MS = 1000;
const PUBLIC_NODE_STALE_GRACE_SECONDS = 12;
// Apple Fluid Interface 临界阻尼弹簧参数（ζ = 1.0）：展开舒展、收起利落、异步高度补间克制
const DETAILS_SPRING_EXPAND = { omega: 17.5, durationMs: 380, steps: 28 };
const DETAILS_SPRING_COLLAPSE = { omega: 20.5, durationMs: 310, steps: 28 };
const DETAILS_SPRING_SETTLE = { omega: 22.0, durationMs: 220, steps: 28 };
// S5/M-03：动效开关 —— reduce 时不拦截 summary 点击，保留原生瞬时展开 / 收起
const MOTION_ALLOWED = window.matchMedia("(prefers-reduced-motion: no-preference)");

// 详情区动画的前提是「允许动效」且浏览器支持 WAAPI（Element.prototype.animate）。
// 每次交互都重新判断：旧浏览器没有方法时不能走动画路径（会抛 TypeError 并留下
// open=true + is-collapsing + 1px 高度的分歧状态），此时与 reduce 共用原生瞬时切换。
function detailsMotionEnabled() {
  return !document.hidden && MOTION_ALLOWED.matches && typeof Element.prototype.animate === "function";
}

// 显式指定 startTime：在事件回调里新建的动画，其实例化所在帧不会再推进，点击落在
// 两帧之间时那一帧依旧看不到几何变化。把起点对齐到用户点击的时刻，最多回退 8ms，
// 让首帧平滑从起点起步。
function alignAnimationStart(anim, originMs) {
  const frameTime = document.timeline?.currentTime;
  if (typeof frameTime !== "number") return;
  const now = performance.now();
  const fresh = Number.isFinite(originMs) && now - originMs >= 0 && now - originMs < 250;
  anim.startTime = Math.max(fresh ? originMs : now, frameTime - 8);
}

// 解析临界阻尼弹簧（ζ = 1.0）：
// h(t) = to + (A + B·t)·e^(-ω·t),  A = from - to,  B = velocity + ω·A
// v(t) = (velocity - ω·B·t)·e^(-ω·t)
// 以 steps+1 个线性采样点喂给 WAAPI，0ms 速度保持打断且无反向缓动失真。
function solveCriticallyDampedSpring({
  from,
  to,
  velocity = 0,
  omega,
  durationMs,
  steps = 28,
}) {
  const safeFrom = Math.max(0, Number(from) || 0);
  const safeTo = Math.max(0, Number(to) || 0);
  const safeVelocity = Number.isFinite(velocity) ? velocity : 0;
  const safeOmega = Number.isFinite(omega) && omega > 0 ? omega : DETAILS_SPRING_EXPAND.omega;
  const safeDurationMs = Math.max(1, Number(durationMs) || DETAILS_SPRING_EXPAND.durationMs);
  const safeSteps = Math.max(1, Math.round(Number(steps) || 28));
  const durationSec = safeDurationMs / 1000;
  const delta0 = safeFrom - safeTo;
  const A = delta0;
  const B = safeVelocity + safeOmega * delta0;

  const evalHeight = (tSec) => {
    if (tSec <= 0) return safeFrom;
    if (tSec >= durationSec) return safeTo;
    return Math.max(0, safeTo + (A + B * tSec) * Math.exp(-safeOmega * tSec));
  };

  const evalVelocity = (tSec) => {
    if (tSec <= 0) return safeVelocity;
    if (tSec >= durationSec) return 0;
    return (safeVelocity - safeOmega * B * tSec) * Math.exp(-safeOmega * tSec);
  };

  const keyframes = [];
  for (let k = 0; k <= safeSteps; k += 1) {
    const tSec = (k / safeSteps) * durationSec;
    const h = evalHeight(tSec);
    keyframes.push({ height: h < 0.005 ? "0px" : `${h.toFixed(2)}px` });
  }

  return {
    keyframes,
    durationMs: safeDurationMs,
    evalHeight,
    evalVelocity,
  };
}

function easeOutCubic(u) {
  const clamped = Math.max(0, Math.min(1, u));
  const inv = 1 - clamped;
  return 1 - inv * inv * inv;
}

function springUnitProgress(tSec, omega, durationSec) {
  if (tSec <= 0) return 0;
  if (tSec >= durationSec) return 1;
  const raw = 1 - (1 + omega * tSec) * Math.exp(-omega * tSec);
  const rawEnd = 1 - (1 + omega * durationSec) * Math.exp(-omega * durationSec);
  return rawEnd > 1e-6 ? Math.max(0, Math.min(1, raw / rawEnd)) : 1;
}

function buildDetailsInnerChoreography({
  targetOpen,
  fromClosedRest = false,
  startOpacity = targetOpen ? 0 : 1,
  startShiftY = targetOpen ? -10 : 0,
  omega,
  durationMs,
  steps = 28,
}) {
  const safeSteps = Math.max(1, Math.round(Number(steps) || 28));
  const safeDurationMs = Math.max(1, Number(durationMs) || 300);
  const durationSec = safeDurationMs / 1000;
  const op0 = Math.max(
    0,
    Math.min(1, Number.isFinite(startOpacity) ? startOpacity : targetOpen ? 0 : 1)
  );
  const y0 = Number.isFinite(startShiftY) ? startShiftY : targetOpen ? -10 : 0;
  const safeOmega = Number.isFinite(omega) && omega > 0 ? omega : DETAILS_SPRING_EXPAND.omega;

  let evalOpacity;
  let evalShiftY;

  if (targetOpen) {
    if (fromClosedRest) {
      const slitEndSec = 0.024;
      const fadeEndSec = 0.27;
      evalOpacity = (tSec) => {
        if (tSec <= slitEndSec) return 0;
        if (tSec >= fadeEndSec) return 1;
        return easeOutCubic((tSec - slitEndSec) / (fadeEndSec - slitEndSec));
      };
      evalShiftY = (tSec) => {
        if (tSec <= 0) return y0;
        if (tSec >= durationSec) return 0;
        const p = springUnitProgress(tSec, safeOmega, durationSec);
        return y0 * (1 - p);
      };
    } else {
      const fadeEndSec = Math.min(durationSec, 0.24);
      evalOpacity = (tSec) => {
        if (tSec <= 0) return op0;
        if (tSec >= fadeEndSec) return 1;
        return op0 + (1 - op0) * easeOutCubic(tSec / fadeEndSec);
      };
      evalShiftY = (tSec) => {
        if (tSec <= 0) return y0;
        if (tSec >= durationSec) return 0;
        const p = springUnitProgress(tSec, safeOmega, durationSec);
        return y0 * (1 - p);
      };
    }
  } else {
    const dissolveSec = durationSec * 0.52;
    const targetY = -8;
    evalOpacity = (tSec) => {
      if (tSec <= 0) return op0;
      if (tSec >= dissolveSec) return 0;
      return op0 * (1 - easeOutCubic(tSec / dissolveSec));
    };
    evalShiftY = (tSec) => {
      if (tSec <= 0) return y0;
      if (tSec >= durationSec) return targetY;
      const p = springUnitProgress(tSec, safeOmega, durationSec);
      return y0 + (targetY - y0) * p;
    };
  }

  const keyframes = [];
  for (let k = 0; k <= safeSteps; k += 1) {
    const tSec = (k / safeSteps) * durationSec;
    const op = Math.max(0, Math.min(1, evalOpacity(tSec)));
    const y = evalShiftY(tSec);
    keyframes.push({
      opacity: Number(op.toFixed(4)),
      transform:
        Math.abs(y) < 0.005 ? "translate3d(0, 0, 0)" : `translate3d(0, ${y.toFixed(2)}px, 0)`,
    });
  }

  return {
    keyframes,
    evalOpacity,
    evalShiftY,
  };
}

function sampleActiveSpringState(card) {
  const spring = card?._springState;
  if (!spring) return null;
  const rawTime = spring.anim?.currentTime;
  const elapsedMs =
    rawTime !== null && rawTime !== undefined && Number.isFinite(Number(rawTime))
      ? Number(rawTime)
      : performance.now() - spring.startMs;
  const clampedMs = Math.max(0, Math.min(spring.durationMs, elapsedMs));
  const tSec = clampedMs / 1000;
  return {
    height: spring.evalHeight(tSec),
    velocity: spring.evalVelocity(tSec),
    opacity: spring.evalOpacity(tSec),
    shiftY: spring.evalShiftY(tSec),
  };
}

// M-02：入场编排最多覆盖前 12 张（其余直接显示）、每张间隔 30ms
const NODE_INTRO_MAX = 12;
const NODE_INTRO_STAGGER_MS = 30;

function normalizePublicLocale(value) {
  return String(value || "").trim().toLowerCase().replace("_", "-") === "en-us"
    ? "en-US"
    : "zh-CN";
}

function loadPublicLocalePreference(fallbackLocale) {
  const explicit = window.CyberMonitorPublic?._explicitLocale;
  if (explicit) {
    return normalizePublicLocale(explicit);
  }
  const storage = safeLocalStorage();
  if (storage) {
    try {
      const stored = storage.getItem(PUBLIC_LOCALE_STORAGE_KEY);
      if (stored) {
        return normalizePublicLocale(stored);
      }
    } catch {
      // ignore storage read errors
    }
  }
  return normalizePublicLocale(fallbackLocale);
}

function savePublicLocalePreference(locale) {
  const normalized = normalizePublicLocale(locale);
  window.CyberMonitorPublic = window.CyberMonitorPublic || {};
  window.CyberMonitorPublic._explicitLocale = normalized;
  const storage = safeLocalStorage();
  if (!storage) return;
  try {
    storage.setItem(PUBLIC_LOCALE_STORAGE_KEY, normalized);
  } catch (error) {
    const isQuotaError =
      error?.name === "QuotaExceededError" ||
      error?.name === "NS_ERROR_DOM_QUOTA_REACHED" ||
      error?.code === 22 ||
      error?.code === 1014;
    if (isQuotaError) {
      try {
        storage.removeItem(HISTORY_CACHE_KEY);
        storage.setItem(PUBLIC_LOCALE_STORAGE_KEY, normalized);
      } catch {
        // ignore fallback storage error
      }
    }
  }
}

function t(key, ...args) {
  const value = PUBLIC_I18N[publicLocale]?.[key] ?? PUBLIC_I18N["zh-CN"][key] ?? key;
  return typeof value === "function" ? value(...args) : value;
}

function applyStaticTranslations() {
  document.documentElement.lang = publicLocale;
  document.querySelectorAll("[data-i18n]").forEach((node) => {
    const key = node.getAttribute("data-i18n");
    if (key) {
      node.textContent = t(key);
    }
  });
  document.querySelectorAll("[data-i18n-attr]").forEach((node) => {
    const pairs = (node.getAttribute("data-i18n-attr") || "").split(",");
    pairs.forEach((pair) => {
      const [attr, key] = pair.split(":").map((item) => item.trim());
      if (attr && key) {
        node.setAttribute(attr, t(key));
      }
    });
  });
  window.dispatchEvent(new CustomEvent("cm:localechange", { detail: { locale: publicLocale } }));
}

function resetRenderedLocaleState() {
  const expandedIds = new Set(state.pendingExpandedNodeIds);
  const hadRenderedNodes = state.nodes.size > 0;
  state.nodes.forEach((card, id) => {
    const keepExpanded = card._detailsAnim
      ? Boolean(card._detailsTargetOpen)
      : Boolean(card.open && !card._fields?.detailsEl?.classList.contains("is-collapsing"));
    if (keepExpanded) {
      expandedIds.add(id);
    }
    releaseCardResources(card);
    card.remove();
  });
  state.pendingExpandedNodeIds = expandedIds;
  state.skipNextIntroAnimation = state.skipNextIntroAnimation || hadRenderedNodes;
  state.nodes.clear();
  state.renderedNode.clear();
  state.renderedHistorySig.clear();
  state.tagSections.clear();
  state.renderMode = "";
  state.groupTabSignature = "";
  state.groupTabActiveSignature = "";
}

function setPublicLocale(locale, options = {}) {
  const nextLocale = normalizePublicLocale(locale);
  if (options.persist) {
    savePublicLocalePreference(nextLocale);
  }
  const localeChanged = nextLocale !== publicLocale || document.documentElement.lang !== nextLocale;
  publicLocale = nextLocale;
  if (localeChanged) {
    applyStaticTranslations();
    applyPublicIdentitySettings(currentPublicSettings);
    updateConnectionBanner();
    resetRenderedLocaleState();
    diskModalController.invalidate();
    gpuModalController.invalidate();
    scheduleRender();
  }
  return publicLocale;
}

window.CyberMonitorPublic = Object.assign(window.CyberMonitorPublic || {}, {
  getLocale: () => publicLocale,
  setLocale: (locale) => setPublicLocale(locale, { persist: true }),
});

function resolvePublicAssetURL(value) {
  const normalized = normalizePublicImageURL(value);
  if (!normalized) return "";
  if (/^https?:\/\//i.test(normalized)) {
    return normalized;
  }
  // 静态托管配置 cm-api-base 时，以 '/' 开头的服务端资源路径相对 apiBase 解析；
  // 相对路径（如 ./assets/...）继续相对当前静态页面解析。
  if (normalized.startsWith("/")) {
    const target = resolveOriginTarget();
    if (target.apiBase) {
      try {
        const parsed = new URL(normalized, `${target.apiBase}/`);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
          return parsed.toString();
        }
      } catch {
        // fallback below
      }
    }
  }
  try {
    const parsed = new URL(normalized, window.location.href);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.toString() : "";
  } catch {
    return "";
  }
}

function applySiteBackground(image) {
  const resolved = resolvePublicAssetURL(image);
  if (!resolved || !/^https?:\/\//i.test(resolved)) {
    document.documentElement.removeAttribute("data-site-background");
    document.documentElement.style.removeProperty("--site-background-image");
    return;
  }
  document.documentElement.setAttribute("data-site-background", "custom");
  document.documentElement.style.setProperty("--site-background-image", `url(${JSON.stringify(resolved)})`);
}

function safeLocalStorage() {
  try {
    return window.localStorage || null;
  } catch {
    return null;
  }
}

function escapeHTML(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeHexColor(value, fallback = "#4f7cff") {
  const raw = String(value || "").trim();
  return /^#[0-9a-fA-F]{3,8}$/.test(raw) ? raw : fallback;
}

// 值未变时不写 DOM，避免替换文本节点导致选区丢失与无谓重排
function setText(el, value) {
  const next = String(value);
  if (el && el.textContent !== next) {
    el.textContent = next;
  }
}

function setTitle(el, value) {
  if (!el) return;
  const next = String(value ?? "");
  if (next) {
    if (el.title !== next) {
      el.title = next;
    }
  } else if (el.hasAttribute("title")) {
    el.removeAttribute("title");
  }
}

function setAttr(el, name, value) {
  if (!el) return;
  const next = String(value);
  if (el.getAttribute(name) !== next) {
    el.setAttribute(name, next);
  }
}

function syncViewStateToURL(replace = false) {
  const nextLocation = buildViewURL(state.selectedGroup, state.statusFilter);
  const currentLocation = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  if (nextLocation === currentLocation) {
    return;
  }
  if (replace) {
    window.history.replaceState({}, "", nextLocation);
  } else {
    window.history.pushState({}, "", nextLocation);
  }
}

function buildViewURL(group = state.selectedGroup, status = state.statusFilter) {

  let nextURL;
  try {
    nextURL = new URL(window.location.href);
  } catch {
    return `${window.location.pathname}${window.location.search}${window.location.hash}`;
  }
  if (!group || group === DEFAULT_GROUP) {
    nextURL.searchParams.delete("group");
  } else {
    nextURL.searchParams.set("group", group);
  }
  if (!status || status === DEFAULT_STATUS_FILTER) {
    nextURL.searchParams.delete("status");
  } else {
    nextURL.searchParams.set("status", status);
  }
  return `${nextURL.pathname}${nextURL.search}${nextURL.hash}`;
}

function normalizeViewState(selectedGroup = state.selectedGroup, statusFilter = state.statusFilter) {
  return {
    selectedGroup: String(selectedGroup || DEFAULT_GROUP).trim() || DEFAULT_GROUP,
    statusFilter: STATUS_FILTERS.has(statusFilter) ? statusFilter : DEFAULT_STATUS_FILTER,
  };
}

function applyViewState(nextState, options = {}) {
  const normalized = normalizeViewState(
    nextState?.selectedGroup,
    nextState?.statusFilter,
  );
  const changed =
    state.selectedGroup !== normalized.selectedGroup ||
    state.statusFilter !== normalized.statusFilter;
  if (!changed) {
    return false;
  }
  state.selectedGroup = normalized.selectedGroup;
  state.statusFilter = normalized.statusFilter;
  if (options.history === "replace") {
    syncViewStateToURL(true);
  } else if (options.history === "push") {
    syncViewStateToURL();
  }
  if (options.render !== false) {
    scheduleRender();
  }
  return true;
}

function shouldHandleLocalNavigation(event) {
  return !(
    event.defaultPrevented ||
    event.button !== 0 ||
    event.metaKey ||
    event.ctrlKey ||
    event.shiftKey ||
    event.altKey
  );
}

function scheduleRender() {
  if (state.pendingRenderFlush) {
    if (!document.hidden && !state.renderFrame) {
      state.renderFrame = window.requestAnimationFrame(state.pendingRenderFlush);
    }
    return;
  }
  const flush = () => {
    if (state.pendingRenderFlush !== flush) return;
    state.pendingRenderFlush = null;
    if (state.renderFrame) {
      window.cancelAnimationFrame(state.renderFrame);
      state.renderFrame = 0;
    }
    if (state.renderTimer) {
      window.clearTimeout(state.renderTimer);
      state.renderTimer = null;
    }
    render();
  };
  state.pendingRenderFlush = flush;
  if (!document.hidden) {
    state.renderFrame = window.requestAnimationFrame(flush);
  }
  state.renderTimer = window.setTimeout(flush, RENDER_FALLBACK_MS);
}

function flushPendingRender() {
  if (typeof state.pendingRenderFlush === "function") {
    state.pendingRenderFlush();
  }
}

function refreshOpenNodeHistoryViews(nodeId, options = {}) {
  const normalized = String(nodeId || "").trim();
  if (!normalized) {
    return;
  }
  const card = state.nodes.get(normalized);
  if (
    !card ||
    !card.isConnected ||
    !card.open ||
    card._nodeId !== normalized ||
    !card._fields
  ) {
    return;
  }
  const detailsEl = card._fields.detailsEl;
  if (detailsEl?.classList.contains("is-collapsing")) {
    if (options.force) {
      card._historySignature = "";
    }
    return;
  }
  if (card._detailsAnim) {
    card._pendingHistoryRefresh = true;
    if (options.force) {
      card._pendingHistoryForce = true;
    }
    return;
  }
  if (options.force) {
    card._historySignature = "";
  }
  updateNetworkTests(
    card._fields,
    card._lastNode,
    Array.isArray(card._fields._tests) ? card._fields._tests : [],
    card._nodeId
  );
  if (card._lastNode) {
    card._historySignature = buildCardHistorySignature(card._lastNode, card._nodeId);
  }
}

function forceRefreshOpenNodeHistoryViews(nodeId) {
  refreshOpenNodeHistoryViews(nodeId, { force: true });
}

function isBrowserOffline() {
  return typeof navigator !== "undefined" && navigator.onLine === false;
}

function updateConnectionBanner() {
  const ws = state.wsConnection;
  const wsOpen = Boolean(ws && ws.readyState === WebSocket.OPEN);
  const offline = isBrowserOffline();
  const now = Date.now();
  if (wsOpen) {
    state.wsDisconnectedAt = 0;
  } else if (state.hasReceivedSnapshot && !state.wsDisconnectedAt) {
    state.wsDisconnectedAt = now;
  }
  let nextStatus = "connecting";
  if (state.hasReceivedSnapshot) {
    const syncAge = state.lastSyncAt > 0 ? now - state.lastSyncAt : Infinity;
    const disconnectedDuration =
      !wsOpen && state.wsDisconnectedAt > 0 ? now - state.wsDisconnectedAt : 0;
    const withinReconnectGrace =
      !offline &&
      state.consecutiveSyncFailures === 0 &&
      disconnectedDuration < WS_DISCONNECT_BANNER_GRACE_MS;
    const isStale =
      offline ||
      (!wsOpen &&
        (state.consecutiveSyncFailures > 0 ||
          (!withinReconnectGrace && syncAge > PUBLIC_SNAPSHOT_STALE_MS)));
    nextStatus = isStale ? "stale" : "live";
  } else if (wsOpen) {
    nextStatus = "live";
  }
  state.connectionStatus = nextStatus;

  if (appRoot) {
    if (nextStatus === "stale") {
      setAttr(appRoot, "data-connection", "stale");
    } else if (appRoot.hasAttribute("data-connection")) {
      appRoot.removeAttribute("data-connection");
    }
  }
  if (!connectionBanner) return;
  const showBanner = nextStatus === "stale";
  connectionBanner.hidden = !showBanner;
  if (!showBanner) return;

  connectionBanner.classList.toggle("is-offline", offline);
  const hasSyncTime = Number.isFinite(state.lastSyncAt) && state.lastSyncAt > 0;
  const timeText = hasSyncTime ? formatTime(Math.floor(state.lastSyncAt / 1000)) : "";
  const message = offline
    ? hasSyncTime
      ? t("connectionOffline", timeText)
      : t("connectionOfflineUnknown")
    : hasSyncTime
      ? t("connectionStale", timeText)
      : t("connectionStaleUnknown");
  setText(connectionBannerText, message);
  if (connectionBannerRetry) {
    setText(connectionBannerRetry, t("retryNow"));
  }
}

function clearInitialSnapshotFallbackTimer() {
  if (state.initialSnapshotFallbackTimer) {
    clearTimeout(state.initialSnapshotFallbackTimer);
    state.initialSnapshotFallbackTimer = null;
  }
}

function scheduleInitialSnapshotFallback() {
  if (state.hasReceivedSnapshot || state.initialSnapshotFallbackTimer) {
    return;
  }
  if (isBrowserOffline()) {
    void fetchPublicSnapshot();
    return;
  }
  state.initialSnapshotFallbackTimer = window.setTimeout(() => {
    state.initialSnapshotFallbackTimer = null;
    if (!state.hasReceivedSnapshot) {
      void fetchPublicSnapshot();
    }
  }, INITIAL_SNAPSHOT_FALLBACK_DELAY_MS);
}

function clearWSProbeTimer() {
  if (state.wsProbeTimer) {
    clearTimeout(state.wsProbeTimer);
    state.wsProbeTimer = null;
  }
}

function clearWSKeepaliveTimer() {
  if (state.wsKeepaliveTimer) {
    clearInterval(state.wsKeepaliveTimer);
    state.wsKeepaliveTimer = null;
  }
}

function acquireLiveWebSocketLock() {
  if (state.wsLiveLockAbort || state.wsPageHidden) return;
  if (typeof navigator === "undefined" || typeof navigator.locks?.request !== "function") {
    return;
  }
  try {
    const controller = new AbortController();
    state.wsLiveLockAbort = controller;
    navigator.locks
      .request(
        "cybermonitor-public-live-ws",
        { mode: "shared", signal: controller.signal },
        () =>
          new Promise((resolve) => {
            if (controller.signal.aborted) {
              resolve();
              return;
            }
            controller.signal.addEventListener("abort", () => resolve(), { once: true });
          })
      )
      .catch(() => {});
  } catch {
    state.wsLiveLockAbort = null;
  }
}

function releaseLiveWebSocketLock() {
  if (state.wsLiveLockAbort) {
    try {
      state.wsLiveLockAbort.abort();
    } catch {
      // ignore abort errors
    }
    state.wsLiveLockAbort = null;
  }
}

function startWSKeepaliveTimer(socket) {
  clearWSKeepaliveTimer();
  if (!socket) return;
  state.wsKeepaliveTimer = window.setInterval(() => {
    if (state.wsConnection !== socket || socket.readyState !== WebSocket.OPEN) {
      clearWSKeepaliveTimer();
      return;
    }
    if (isBrowserOffline() || state.wsPageHidden) {
      return;
    }
    try {
      socket.send(JSON.stringify({ type: "ping" }));
    } catch {
      if (!document.hidden && !state.wsPageHidden) {
        probeOpenWebSocket(socket);
      }
    }
  }, WS_CLIENT_PING_INTERVAL_MS);
}

function suspendWatchdogForHiddenTab() {
  // 切换标签页时不暂停也不关闭 WebSocket：继续接收实时快照并保持保活/重连，
  // 仅停止容易受后台定时器节流误伤的超时断连看门狗与 HTTP 轮询。
  clearWSWatchdog();
  clearWSProbeTimer();
  stopPublicSnapshotFallbackPolling();
}

function pauseWebSocketForProcessFreeze() {
  clearWSWatchdog();
  clearWSProbeTimer();
  clearWSKeepaliveTimer();
  clearReconnectTimer();
  stopPublicSnapshotFallbackPolling();
  const ws = state.wsConnection;
  if (
    ws &&
    ws.readyState === WebSocket.OPEN &&
    state.hasReceivedSnapshot &&
    !state.wsPausedOnServer
  ) {
    try {
      ws.send(JSON.stringify({ type: "pause" }));
      state.wsPausedOnServer = true;
    } catch {
      // ignore send errors while freezing
    }
  }
}

function probeOpenWebSocket(socket, controlType = "ping") {
  if (!socket || state.wsConnection !== socket || socket.readyState !== WebSocket.OPEN) {
    return false;
  }
  if (controlType === "resume") {
    state.wsPausedOnServer = false;
    startWSKeepaliveTimer(socket);
  }
  armWSWatchdog(socket);
  try {
    socket.send(JSON.stringify({ type: controlType }));
  } catch {
    clearWSProbeTimer();
    clearWSWatchdog();
    clearWSKeepaliveTimer();
    state.wsLastMessageAt = 0;
    state.wsPausedOnServer = false;
    closeWebSocketSilently(socket);
    void fetchPublicSnapshot();
    updateConnectionBanner();
    connectWS();
    return false;
  }
  clearWSProbeTimer();
  const probeTimeoutMs = document.hidden ? WS_HIDDEN_PROBE_TIMEOUT_MS : WS_PROBE_TIMEOUT_MS;
  state.wsProbeTimer = window.setTimeout(() => {
    state.wsProbeTimer = null;
    if (
      state.wsConnection !== socket ||
      isBrowserOffline() ||
      document.hidden ||
      state.wsPageHidden
    ) {
      return;
    }
    state.wsLastMessageAt = 0;
    state.wsPausedOnServer = false;
    closeWebSocketSilently(socket);
    void fetchPublicSnapshot();
    updateConnectionBanner();
    connectWS();
  }, probeTimeoutMs);
  return true;
}

function closeWebSocketSilently(socket) {
  if (!socket) return;
  if (state.wsConnection === socket) {
    clearWSWatchdog();
    clearWSProbeTimer();
    clearWSKeepaliveTimer();
    state.wsConnectStartedAt = 0;
    state.wsPausedOnServer = false;
    state.wsConnection = null;
    if (state.hasReceivedSnapshot && !state.wsDisconnectedAt) {
      state.wsDisconnectedAt = Date.now();
    }
  }
  try {
    if (
      socket.readyState === WebSocket.CONNECTING ||
      socket.readyState === WebSocket.OPEN
    ) {
      socket.close();
    }
  } catch (error) {
    console.warn("关闭旧 WebSocket 失败", error);
  }
}

function recoverConnectionAfterWake(options = {}) {
  if (state.wsPageHidden) {
    return;
  }
  const forceConnecting = Boolean(options?.force);
  const refreshSnapshot = Boolean(options?.refreshSnapshot);
  const fromVisibility = Boolean(options?.fromVisibility);
  clearReconnectTimer();
  state.wsReconnectAttempts = 0;
  state.snapshotFallbackTicks = 0;
  if (fromVisibility) {
    state.consecutiveSyncFailures = 0;
  }
  if (isBrowserOffline()) {
    updateConnectionBanner();
    return;
  }
  const ws = state.wsConnection;
  const now = Date.now();
  const syncAge = state.lastSyncAt > 0 ? now - state.lastSyncAt : Infinity;
  const needsSnapshotRefresh =
    refreshSnapshot || !state.hasReceivedSnapshot || syncAge > PUBLIC_SNAPSHOT_STALE_MS;

  if (ws && ws.readyState === WebSocket.OPEN) {
    // 绝不抢先关闭已 OPEN 的 WebSocket：仅在系统冻结暂停过时发 resume，
    // 或在静默超过阈值时发 ping 探活；正常切回标签页时连接一直在线，直接恢复看门狗即可。
    if (!state.wsKeepaliveTimer) {
      startWSKeepaliveTimer(ws);
    }
    if (state.wsPausedOnServer) {
      probeOpenWebSocket(ws, "resume");
      if (refreshSnapshot && !state.hasReceivedSnapshot) {
        void fetchPublicSnapshot();
      }
    } else if (!fromVisibility || now - state.wsLastMessageAt > WS_WAKE_PROBE_AGE_MS) {
      probeOpenWebSocket(ws, "ping");
      if (needsSnapshotRefresh) {
        void fetchPublicSnapshot();
      }
    } else {
      armWSWatchdog(ws);
    }
    updateConnectionBanner();
    return;
  }

  if (ws && ws.readyState === WebSocket.CONNECTING) {
    const connectAge =
      state.wsConnectStartedAt > 0 ? now - state.wsConnectStartedAt : Infinity;
    if (!forceConnecting && connectAge < WS_CONNECTING_TIMEOUT_MS) {
      if (fromVisibility && state.hasReceivedSnapshot && !state.wsDisconnectedAt) {
        state.wsDisconnectedAt = now;
      }
      armWSWatchdog(ws, Math.max(1000, WS_CONNECTING_TIMEOUT_MS - connectAge));
      if (needsSnapshotRefresh) {
        void fetchPublicSnapshot();
      }
      updateConnectionBanner();
      return;
    }
    connectWS({ force: true });
    void fetchPublicSnapshot();
    updateConnectionBanner();
    return;
  }

  if (fromVisibility) {
    state.wsDisconnectedAt = now;
  }
  connectWS({ force: true });
  void fetchPublicSnapshot();
  updateConnectionBanner();
}

function connectWS(options = {}) {
  const force = Boolean(options?.force);
  if (state.wsPageHidden) {
    return;
  }
  if (isBrowserOffline()) {
    updateConnectionBanner();
    return;
  }
  const target = resolveOriginTarget();
  if (!target.socketURL) {
    clearInitialSnapshotFallbackTimer();
    void fetchPublicSnapshot();
    return;
  }
  const existing = state.wsConnection;
  if (
    existing &&
    existing.readyState !== WebSocket.CLOSING &&
    existing.readyState !== WebSocket.CLOSED
  ) {
    if (!force) {
      return;
    }
    state.wsLastMessageAt = 0;
    closeWebSocketSilently(existing);
  }

  let ws;
  try {
    ws = new WebSocket(target.socketURL);
  } catch (error) {
    console.error("WebSocket 初始化失败", target.socketURL, error);
    clearInitialSnapshotFallbackTimer();
    void fetchPublicSnapshot();
    scheduleReconnect();
    return;
  }
  state.wsConnection = ws;
  state.wsPausedOnServer = false;
  state.wsConnectStartedAt = Date.now();
  acquireLiveWebSocketLock();
  if (!document.hidden && !state.wsPageHidden) {
    armWSWatchdog(ws, WS_CONNECTING_TIMEOUT_MS);
  }

  ws.onopen = () => {
    if (state.wsConnection !== ws) return;
    clearReconnectTimer();
    clearWSProbeTimer();
    state.wsReconnectAttempts = 0;
    state.snapshotFallbackTicks = 0;
    state.wsDisconnectedAt = 0;
    state.wsPausedOnServer = false;
    state.wsLastMessageAt = Date.now();
    if (!state.wsPageHidden) {
      startWSKeepaliveTimer(ws);
      if (!document.hidden) {
        armWSWatchdog(ws);
      }
    }
    updateConnectionBanner();
  };

  ws.onclose = () => {
    if (state.wsConnection !== ws) return;
    clearWSWatchdog();
    clearWSProbeTimer();
    clearWSKeepaliveTimer();
    state.wsLastMessageAt = 0;
    state.wsConnectStartedAt = 0;
    state.wsPausedOnServer = false;
    state.wsConnection = null;
    if (state.wsPageHidden) {
      return;
    }
    if (document.hidden) {
      if (!isBrowserOffline()) {
        scheduleReconnect();
      }
      return;
    }
    if (state.hasReceivedSnapshot && !state.wsDisconnectedAt) {
      state.wsDisconnectedAt = Date.now();
    }
    if (isBrowserOffline()) {
      updateConnectionBanner();
      return;
    }
    if (!state.hasReceivedSnapshot) {
      clearInitialSnapshotFallbackTimer();
    }
    void fetchPublicSnapshot();
    updateConnectionBanner();
    scheduleReconnect();
  };

  ws.onerror = () => {
    if (state.wsConnection !== ws) return;
    if (!state.hasReceivedSnapshot && !document.hidden && !state.wsPageHidden) {
      clearInitialSnapshotFallbackTimer();
      void fetchPublicSnapshot();
    }
    try {
      ws.close();
    } catch {
      // ignore close errors
    }
  };

  ws.onmessage = (event) => {
    if (state.wsConnection !== ws) return;
    try {
      const payload = JSON.parse(event.data);
      if (!payload || typeof payload !== "object") return;
      const now = Date.now();
      state.wsLastMessageAt = now;
      state.lastSyncAt = now;
      state.consecutiveSyncFailures = 0;
      state.snapshotFallbackTicks = 0;
      state.wsDisconnectedAt = 0;
      clearWSProbeTimer();
      if (!document.hidden && !state.wsPageHidden) {
        armWSWatchdog(ws);
      }
      if (payload.type === "snapshot") {
        handleSnapshot(payload);
      } else if (payload.type === "node_delta") {
        handleNodeDelta(payload);
      } else if (payload.type === "heartbeat" || payload.type === "pong") {
        // 服务端保活帧与 ping 探活响应：上方已刷新保活时间与看门狗
      }
      updateConnectionBanner();
    } catch (error) {
      console.error(error);
    }
  };
}

function resolveAPIBaseOverride() {
  let raw = "";
  try {
    raw = String(
      document.querySelector('meta[name="cm-api-base"]')?.content || ""
    ).trim();
  } catch {
    raw = "";
  }
  if (!raw) {
    raw = String(window.CYBER_MONITOR_API_BASE || "").trim();
  }
  if (!raw) {
    return null;
  }
  try {
    const parsed = new URL(raw, window.location.href);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function resolveOriginTarget(currentLocation = document.baseURI || location.href) {
  const overrideBase = resolveAPIBaseOverride();
  if (overrideBase) {
    const apiBase = overrideBase.toString().replace(/\/+$/, "");
    const socketURL = new URL("ws", `${apiBase}/`);
    socketURL.protocol = overrideBase.protocol === "https:" ? "wss:" : "ws:";
    socketURL.searchParams.set("scope", "public");
    return {
      socketURL: socketURL.toString(),
      apiBase,
    };
  }

  let currentURL;
  try {
    currentURL = new URL(currentLocation);
  } catch {
    return { socketURL: "", apiBase: "" };
  }
  const fallbackBase = new URL("./", currentURL);
  const socketURL = new URL("ws", fallbackBase);
  socketURL.protocol = currentURL.protocol === "https:" ? "wss:" : "ws:";
  socketURL.searchParams.set("scope", "public");
  return {
    socketURL: socketURL.toString(),
    apiBase: fallbackBase.toString().replace(/\/+$/, ""),
  };
}

function recordSnapshotFetchFailure() {
  state.consecutiveSyncFailures += 1;
  if (!state.hasReceivedSnapshot) {
    state.initialLoadFailed = true;
    scheduleRender();
  }
  updateConnectionBanner();
}

async function fetchPublicSnapshot() {
  if (state.snapshotFetchInflight) {
    return state.snapshotFetchInflight;
  }
  if (isBrowserOffline()) {
    recordSnapshotFetchFailure();
    return false;
  }
  const promise = (async () => {
    const target = resolveOriginTarget();
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timeoutId = controller
      ? window.setTimeout(() => controller.abort(), PUBLIC_SNAPSHOT_FETCH_TIMEOUT_MS)
      : null;
    try {
      const resp = await fetch(`${target.apiBase}/api/v1/public/snapshot`, {
        cache: "no-store",
        signal: controller?.signal,
      });
      if (!resp.ok) {
        recordSnapshotFetchFailure();
        return false;
      }
      const payload = await resp.json();
      if (payload && payload.type === "snapshot") {
        state.lastSyncAt = Date.now();
        state.consecutiveSyncFailures = 0;
        state.hasReceivedSnapshot = true;
        state.initialLoadFailed = false;
        handleSnapshot(payload);
        updateConnectionBanner();
        return true;
      }
      recordSnapshotFetchFailure();
    } catch {
      recordSnapshotFetchFailure();
      return false;
    } finally {
      if (timeoutId !== null) {
        window.clearTimeout(timeoutId);
      }
    }
    return false;
  })();
  state.snapshotFetchInflight = promise;
  promise.finally(() => {
    if (state.snapshotFetchInflight === promise) {
      state.snapshotFetchInflight = null;
    }
  });
  return promise;
}

function hasHealthySocket() {
  const socket = state.wsConnection;
  if (!socket || socket.readyState !== WebSocket.OPEN) {
    return false;
  }
  return (
    state.wsLastMessageAt > 0 && Date.now() - state.wsLastMessageAt <= WS_WATCHDOG_MS
  );
}

// WS 处于开启且未超时时跳过 HTTP 轮询；WS 断开时由 HTTP 快照兜底，连续失败时适度退避避免刷屏请求。
function hasFreshSnapshotData() {
  return hasHealthySocket();
}

async function fetchPublicSnapshotFallback() {
  if (document.hidden || state.wsPageHidden) {
    return;
  }
  if (isBrowserOffline()) {
    updateConnectionBanner();
    return;
  }
  if (hasFreshSnapshotData()) {
    return;
  }
  if (state.consecutiveSyncFailures > 0) {
    const backoffTicks = Math.min(5, state.consecutiveSyncFailures + 1);
    state.snapshotFallbackTicks += 1;
    if (state.snapshotFallbackTicks < backoffTicks) {
      updateConnectionBanner();
      return;
    }
    state.snapshotFallbackTicks = 0;
  } else {
    state.snapshotFallbackTicks = 0;
  }
  await fetchPublicSnapshot();
}

function stopPublicSnapshotFallbackPolling() {
  if (state.snapshotFallbackTimer) {
    clearInterval(state.snapshotFallbackTimer);
    state.snapshotFallbackTimer = null;
  }
}

function startPublicSnapshotFallbackPolling() {
  if (state.snapshotFallbackTimer || document.hidden || state.wsPageHidden) {
    return;
  }
  state.snapshotFallbackTimer = window.setInterval(
    fetchPublicSnapshotFallback,
    PUBLIC_SNAPSHOT_FALLBACK_INTERVAL_MS
  );
}

function clearReconnectTimer() {
  if (state.wsReconnectTimer) {
    clearTimeout(state.wsReconnectTimer);
    state.wsReconnectTimer = null;
  }
}

function clearWSWatchdog() {
  if (state.wsWatchdog) {
    clearTimeout(state.wsWatchdog);
    state.wsWatchdog = null;
  }
}

function armWSWatchdog(socket, timeoutMs = WS_WATCHDOG_MS) {
  if (!socket) return;
  clearWSWatchdog();
  state.wsWatchdog = window.setTimeout(() => {
    handleSocketSilence(socket);
  }, timeoutMs);
}

function handleSocketSilence(socket) {
  if (!socket || state.wsConnection !== socket) {
    return;
  }
  clearWSWatchdog();
  if (document.hidden || state.wsPageHidden) {
    return;
  }
  if (socket.readyState === WebSocket.OPEN) {
    probeOpenWebSocket(socket);
    return;
  }
  state.wsLastMessageAt = 0;
  closeWebSocketSilently(socket);
  void fetchPublicSnapshot();
  updateConnectionBanner();
  scheduleReconnect();
}

function scheduleReconnect() {
  if (state.wsReconnectTimer || isBrowserOffline() || state.wsPageHidden) return;
  const baseDelay = Math.min(
    WS_RECONNECT_MAX_DELAY,
    WS_RECONNECT_BASE_DELAY * Math.pow(2, state.wsReconnectAttempts)
  );
  const jitteredDelay = Math.round(baseDelay * (0.75 + Math.random() * 0.5));
  state.wsReconnectTimer = setTimeout(() => {
    state.wsReconnectTimer = null;
    if (state.wsPageHidden) {
      return;
    }
    if (isBrowserOffline()) {
      updateConnectionBanner();
      return;
    }
    state.wsReconnectAttempts = Math.min(state.wsReconnectAttempts + 1, 8);
    connectWS();
  }, jitteredDelay);
}

function buildTrafficCounterKey(nodeID) {
  return String(nodeID || "").trim();
}

function resolveBackendNodeId(node, fallback) {
  if (!node) return fallback;
  if (node.id) return String(node.id);
  const stats = node.stats || {};
  if (stats.node_id) return String(stats.node_id);
  if (stats.node_name) return String(stats.node_name);
  return fallback;
}

function resolveDisplayNodeId(node, fallback) {
  return resolveBackendNodeId(node, fallback).trim();
}

function resolveNodeFreshness(node) {
  const statsTimestamp = Number(node?.stats?.timestamp || 0);
  if (Number.isFinite(statsTimestamp) && statsTimestamp > 0) {
    return statsTimestamp;
  }
  const lastSeen = Number(node?.last_seen || 0);
  return Number.isFinite(lastSeen) && lastSeen > 0 ? lastSeen : 0;
}

// 轻量签名替代全量 JSON.stringify：仅提取影响渲染与流量累计的关键标量，降低每秒 N 节点 CPU 开销。
function nodeSignature(node) {
  if (!node || typeof node !== "object") return "";
  const s = node.stats || {};
  const net = s.network || {};
  const cpu = s.cpu || {};
  const mem = s.memory || {};
  const tests = Array.isArray(s.network_tests) ? s.network_tests : [];
  let maxTestAt = 0;
  for (let i = 0; i < tests.length; i += 1) {
    const checkedAt = Number(tests[i]?.checked_at || 0);
    if (Number.isFinite(checkedAt) && checkedAt > maxTestAt) {
      maxTestAt = checkedAt;
    }
  }
  const testSelections = Array.isArray(node.test_selections) ? node.test_selections : [];
  let testSelectionsSig = String(testSelections.length);
  for (let i = 0; i < testSelections.length; i += 1) {
    const sel = testSelections[i];
    if (sel && typeof sel === "object") {
      testSelectionsSig += `;${sel.id ?? ""}:${sel.type || ""}:${sel.host || ""}:${sel.port || 0}:${sel.name || ""}`;
    } else {
      testSelectionsSig += `;${String(sel ?? "")}`;
    }
  }
  const disks = Array.isArray(s.disk) ? s.disk : [];
  const diskAgg = aggregateDisk(disks);
  const diskDetails = Array.isArray(s.disk_details) ? s.disk_details : [];
  let diskSig = `${disks.length}:${diskAgg.used}:${diskAgg.total}:${node.disk_type || ""}:${s.disk_type || ""}:${s.disk_details_updated_at || 0}:${diskDetails.length}`;
  for (let i = 0; i < diskDetails.length; i += 1) {
    const d = diskDetails[i];
    if (!d) continue;
    diskSig += `;${d.name || ""}:${d.model || ""}:${d.type || ""}:${d.system ? 1 : 0}:${d.total || 0}:${d.used || 0}:${d.free || 0}:${Math.round((d.used_percent || 0) * 10)}:${d.power_on_hours ?? ""}:${d.read_bytes ?? ""}:${d.write_bytes ?? ""}:${Math.round(d.read_bytes_per_sec || 0)}:${Math.round(d.write_bytes_per_sec || 0)}`;
  }
  const gpus = Array.isArray(s.gpu) ? s.gpu : [];
  let gpuSig = String(gpus.length);
  for (let i = 0; i < gpus.length; i += 1) {
    const g = gpus[i];
    if (!g) continue;
    gpuSig += `;${g.name || ""}:${g.vendor || ""}:${g.driver_version || ""}:${g.driver_date || ""}:${g.directx_version || ""}:${Math.round((g.utilization_percent || 0) * 10)}:${g.engine_3d_percent ?? ""}:${g.engine_copy_percent ?? ""}:${g.engine_video_encode_percent ?? ""}:${g.engine_video_decode_percent ?? ""}:${g.memory_used || 0}:${g.memory_total || 0}:${g.shared_memory_used || 0}:${g.shared_memory_total || 0}:${Math.round((g.temperature_c || 0) * 10)}:${Math.round((g.power_w || 0) * 10)}`;
  }
  return [
    node.first_seen || 0,
    node.last_seen || 0,
    node.status || "",
    node.alias || "",
    s.node_name || "",
    s.hostname || "",
    node.region || "",
    node.virtualization || "",
    s.virtualization || "",
    s.os || "",
    s.arch || "",
    cpu.model || "",
    cpu.cores || 0,
    Math.round((cpu.load1 || 0) * 100),
    Math.round((cpu.load5 || 0) * 100),
    Math.round((cpu.load15 || 0) * 100),
    node.test_interval_sec || 0,
    testSelectionsSig,
    gpuSig,
    node.expire_at || 0,
    node.auto_renew ? 1 : 0,
    node.renew_interval_sec || 0,
    node.net_speed_mbps || 0,
    s.net_speed_mbps || 0,
    node.hidden_from_all ? 1 : 0,
    node.hidden_from_cr ? 1 : 0,
    Array.isArray(node.groups) ? node.groups.join(",") : node.group || "",
    Array.isArray(node.tags) ? node.tags.join(",") : "",
    s.timestamp || 0,
    s.uptime_sec || 0,
    Math.round((cpu.usage_percent || 0) * 10),
    Math.round((mem.used_percent || 0) * 10),
    mem.used || 0,
    mem.total || 0,
    net.bytes_sent || 0,
    net.bytes_recv || 0,
    Math.round(net.tx_bytes_per_sec || 0),
    Math.round(net.rx_bytes_per_sec || 0),
    tests.length,
    maxTestAt,
    diskSig,
    node.traffic_limit_bytes || 0,
    node.traffic_used_bytes || 0,
    node.traffic_limit_type || "",
    node.traffic_reset_day || 0,
    node.traffic_cycle_start || 0,
  ].join("|");
}

function shouldReplaceNode(existing, candidate) {
  if (!existing) return true;
  const candidateFreshness = resolveNodeFreshness(candidate);
  const existingFreshness = resolveNodeFreshness(existing);
  if (candidateFreshness !== existingFreshness) {
    return candidateFreshness > existingFreshness;
  }
  const candidateLastSeen = Number(candidate?.last_seen || 0);
  const existingLastSeen = Number(existing?.last_seen || 0);
  return candidateLastSeen >= existingLastSeen;
}

function cloneNodeWithDisplayTraffic(node) {
  const candidate = node && typeof node === "object" ? node : {};
  const nodeID = resolveBackendNodeId(candidate, "").trim();
  const trafficKey = buildTrafficCounterKey(nodeID);
  const network = candidate.stats?.network || {};
  const uptimeSec = Number(candidate.stats?.uptime_sec || 0);
  const rawSent = Number(network.bytes_sent || 0);
  const rawRecv = Number(network.bytes_recv || 0);
  const freshness = resolveNodeFreshness(candidate);
  const previous = trafficKey ? state.publicTrafficCounters.get(trafficKey) : null;

  let offsetSent = previous?.offsetSent || 0;
  let offsetRecv = previous?.offsetRecv || 0;
  const lastRawSent = previous?.lastRawSent ?? rawSent;
  const lastRawRecv = previous?.lastRawRecv ?? rawRecv;
  const lastDisplaySent = previous?.lastDisplaySent ?? rawSent;
  const lastDisplayRecv = previous?.lastDisplayRecv ?? rawRecv;
  const lastFreshness = previous?.lastFreshness || 0;
  const lastUptimeSec = previous?.lastUptimeSec || 0;

  if (previous && freshness > 0 && lastFreshness > 0 && freshness < lastFreshness) {
    return {
      ...candidate,
      stats: {
        ...(candidate.stats || {}),
        network: {
          ...network,
          bytes_sent: lastDisplaySent,
          bytes_recv: lastDisplayRecv,
        },
      },
    };
  }

  if (previous) {
    const restarted = freshness > lastFreshness && uptimeSec > 0 && lastUptimeSec > 0 && uptimeSec < lastUptimeSec;
    if (freshness > lastFreshness && rawSent < lastRawSent && restarted) {
      offsetSent = lastDisplaySent;
    }
    if (freshness > lastFreshness && rawRecv < lastRawRecv && restarted) {
      offsetRecv = lastDisplayRecv;
    }
  }

  let displaySent = offsetSent + rawSent;
  let displayRecv = offsetRecv + rawRecv;
  if (previous && freshness >= lastFreshness) {
    displaySent = Math.max(lastDisplaySent, displaySent);
    displayRecv = Math.max(lastDisplayRecv, displayRecv);
  }

  if (trafficKey) {
    state.publicTrafficCounters.set(trafficKey, {
      offsetSent,
      offsetRecv,
      lastRawSent: rawSent,
      lastRawRecv: rawRecv,
      lastDisplaySent: displaySent,
      lastDisplayRecv: displayRecv,
      lastFreshness: freshness,
      lastUptimeSec: uptimeSec,
    });
  }

  return {
    ...candidate,
    stats: {
      ...(candidate.stats || {}),
      network: {
        ...network,
        bytes_sent: displaySent,
        bytes_recv: displayRecv,
      },
    },
  };
}

function prunePublicTrafficCounters(nodes) {
  const activeKeys = new Set();
  (nodes || []).forEach((node) => {
    const trafficKey = buildTrafficCounterKey(
      resolveBackendNodeId(node, "").trim()
    );
    if (trafficKey) {
      activeKeys.add(trafficKey);
    }
  });
  Array.from(state.publicTrafficCounters.keys()).forEach((trafficKey) => {
    if (!activeKeys.has(trafficKey)) {
      state.publicTrafficCounters.delete(trafficKey);
    }
  });
}

function mergeSnapshotNodes(nodes) {
  const merged = new Map();
  const list = Array.isArray(nodes) ? nodes : [];
  list.forEach((node) => {
    const nodeID = resolveDisplayNodeId(node, "").trim();
    if (!nodeID) return;
    const existing = merged.get(nodeID);
    if (shouldReplaceNode(existing?.src, node)) {
      merged.set(nodeID, { src: node });
    }
  });
  const mergedNodes = [];
  merged.forEach((entry, nodeID) => {
    const provenance = state.mergedProvenance.get(nodeID);
    if (provenance) {
      if (provenance.src === entry.src) {
        mergedNodes.push(provenance.merged);
        return;
      }

      const srcKey = nodeSignature(entry.src);
      if (provenance.srcKey === srcKey) {
        provenance.src = entry.src;
        mergedNodes.push(provenance.merged);
        return;
      }
      const mergedNode = cloneNodeWithDisplayTraffic(entry.src);
      state.mergedProvenance.set(nodeID, { src: entry.src, srcKey, merged: mergedNode });
      mergedNodes.push(mergedNode);
      return;
    }
    const srcKey = nodeSignature(entry.src);
    const mergedNode = cloneNodeWithDisplayTraffic(entry.src);
    state.mergedProvenance.set(nodeID, { src: entry.src, srcKey, merged: mergedNode });
    mergedNodes.push(mergedNode);
  });
  for (const nodeID of state.mergedProvenance.keys()) {
    if (!merged.has(nodeID)) {
      state.mergedProvenance.delete(nodeID);
    }
  }
  return mergedNodes;
}

function rebuildMergedSnapshotState() {
  const snapshot = state.snapshot;
  const mergedNodes = mergeSnapshotNodes(snapshot?.nodes);
  const nodeByDisplayId = new Map();
  const mergedGroups = new Set();
  (snapshot?.groups || []).forEach((item) => {
    const name = String(item || "").trim();
    if (name) mergedGroups.add(name);
  });
  const groupTagOrder = new Map();
  ((Array.isArray(snapshot?.group_tree) && snapshot.group_tree) || []).forEach(
    (entry) => {
      const name =
        entry && typeof entry === "object"
          ? String(entry.name || "").trim()
          : "";
      if (!name || groupTagOrder.has(name)) return;
      const tags = (Array.isArray(entry.children) ? entry.children : [])
        .map((child) =>
          child && typeof child === "object"
            ? String(child.name || "").trim()
            : ""
        )
        .filter(Boolean);
      groupTagOrder.set(name, tags);
    }
  );

  mergedNodes.forEach((node) => {
    const displayId = resolveDisplayNodeId(node, "").trim();
    if (displayId) {
      nodeByDisplayId.set(displayId, node);
    }
  });

  prunePublicTrafficCounters(mergedNodes);

  state.lastNodes = mergedNodes;
  state.nodeByDisplayId = nodeByDisplayId;
  state.settingsGroups = Array.from(mergedGroups);
  state.groupTagOrder = groupTagOrder;

  applyPublicSettings(snapshot?.settings || {});

  cleanupDetachedHistory(state.lastNodes);
  mergedNodes.forEach((node) => {
    const displayId = resolveDisplayNodeId(node, "").trim();
    if (displayId) {
      updateTestHistory(displayId, node.stats?.network_tests);
    }
  });

  syncRealtimeStatus(mergedNodes);
  scheduleRender();
}

function resolveNodeStatus(node) {
  if (!node) return "offline";
  const lastSeen = Number(node.last_seen || 0);
  if (!lastSeen) {
    return node.status === "offline" ? "offline" : "online";
  }
  return Math.floor(Date.now() / 1000) - lastSeen > resolveNodeStaleSeconds(node)
    ? "offline"
    : "online";
}

function resolveNodeStaleSeconds(node) {
  const interval = Number(node?.test_interval_sec || 0);
  if (Number.isFinite(interval) && interval > 0) {
    return Math.max(PUBLIC_NODE_STALE_GRACE_SECONDS, Math.ceil(interval * 2.5));
  }
  return PUBLIC_NODE_STALE_GRACE_SECONDS;
}

// 离线时长 = now - last_seen；last_seen 缺失或为 0 时没有可信起点，数字显示 "--"，
// 否则会算出巨大的假时长。
function formatOfflineDuration(node) {
  const lastSeen = Number(node?.last_seen || 0);
  if (!lastSeen) return "--";
  const seconds = Math.max(0, Math.floor(Date.now() / 1000) - lastSeen);
  return formatUptime(seconds);
}

// 运行时间展示：在线保持「已运行 <uptime>」；离线时 summary 右列改「离线 <离线时长>」，
// 详情「运行时间」显示 "--"（最后一次上报的 uptime 不是当前值，直接展示会持续变大）。
// 每秒的 refreshRealtimeStatus 复用本函数就地更新，避免离线卡片整卡重渲染。
function applyUptimeFields(fields, node, uptimeText) {
  if (!fields) return;
  const offline = resolveNodeStatus(node) === "offline";
  setText(
    fields.summaryUptimeLabel,
    offline ? `${t("offline")} ` : `${t("runningPrefix")} `
  );
  setText(
    fields.summaryUptimeNum,
    offline ? formatOfflineDuration(node) : uptimeText
  );
}

function syncRealtimeStatus(nodes) {
  const active = new Set();
  (nodes || []).forEach((node) => {
    const id = resolveDisplayNodeId(node, "").trim();
    if (!id) return;
    active.add(id);
    state.realtimeStatus.set(id, resolveNodeStatus(node));
  });
  Array.from(state.realtimeStatus.keys()).forEach((id) => {
    if (!active.has(id)) {
      state.realtimeStatus.delete(id);
    }
  });
}

function refreshRealtimeStatus() {
  const now = Date.now();
  if (document.hidden || state.wsPageHidden) {
    state.lastRealtimeTickAt = now;
    return;
  }
  const elapsed = now - state.lastRealtimeTickAt;
  state.lastRealtimeTickAt = now;
  if (elapsed > WAKE_JUMP_THRESHOLD_MS) {
    recoverConnectionAfterWake();
  }
  updateConnectionBanner();
  // 与监控服务失联或断网时保留最后一次已知状态，避免因本地断网误报全量节点离线。
  if (state.connectionStatus === "stale" || isBrowserOffline()) return;
  let changed = false;
  state.lastNodes.forEach((node) => {
    const id = resolveDisplayNodeId(node, "").trim();
    if (!id) return;
    const next = resolveNodeStatus(node);
    if (state.realtimeStatus.get(id) !== next) {
      state.realtimeStatus.set(id, next);
      state.renderedNode.delete(id);
      state.renderedHistorySig.delete(id);
      changed = true;
      return;
    }
    const card = state.nodes.get(id);
    if (!card?._fields || !card.isConnected) return;
    if (node.expire_at) {
      setText(
        card._fields.summaryTests,
        formatRemainingSummary(node.expire_at || 0, node.auto_renew, node.renew_interval_sec || 0)
      );
    }
    // 已渲染且持续离线：就地刷新「离线 <离线时长>」，不必每秒整卡重渲染。
    // 离线↔在线切换仍走 scheduleRender，回到在线时恢复「已运行」。
    if (next !== "offline") return;
    applyUptimeFields(
      card._fields,
      node,
      formatUptime(node.stats?.uptime_sec || 0)
    );
  });
  if (changed) {
    scheduleRender();
  }
}

function upsertNodeInSnapshot(nodes, nextNode) {
  const list = Array.isArray(nodes) ? nodes.slice() : [];
  const nodeID = resolveDisplayNodeId(nextNode, "").trim();
  if (!nodeID) return list;
  const index = list.findIndex(
    (item) => resolveDisplayNodeId(item, "").trim() === nodeID
  );
  if (index === -1) {
    list.push(nextNode);
    return list;
  }
  if (shouldReplaceNode(list[index], nextNode)) {
    list[index] = nextNode;
  }
  return list;
}

function handleSnapshot(payload) {
  if (!payload || typeof payload !== "object") {
    return;
  }
  clearInitialSnapshotFallbackTimer();
  state.hasReceivedSnapshot = true;
  state.lastSnapshotReceivedAt = Date.now();
  state.initialLoadFailed = false;

  const generatedAt = Number(payload.generated_at || 0);
  const currentAt = Number((state.snapshot && state.snapshot.generated_at) || 0);
  if (generatedAt && currentAt && generatedAt < currentAt) {
    return;
  }
  state.snapshot = {
    ...payload,
    nodes: Array.isArray(payload.nodes) ? payload.nodes : [],
  };
  rebuildMergedSnapshotState();
}

function handleNodeDelta(payload) {
  // 保留：服务端已不再广播 node_delta（逐节点 delta 与快照重复，第 3 轮删除），
  // 但静态托管的新版公开页可能连上旧版服务端，仍需兼容这条帧。
  if (!payload || typeof payload !== "object" || !payload.node) {
    return;
  }
  const previous = state.snapshot || {
    type: "snapshot",
    nodes: [],
    groups: [],
    settings: {},
  };
  state.snapshot = {
    ...previous,
    type: "snapshot",
    generated_at: payload.generated_at || Math.floor(Date.now() / 1000),
    nodes: upsertNodeInSnapshot(previous.nodes, payload.node),
  };
  rebuildMergedSnapshotState();
}

const searchHaystackCache = new WeakMap();

function getNodeSearchHaystack(node) {
  if (!node || typeof node !== "object") return "";
  const cached = searchHaystackCache.get(node);
  if (cached !== undefined) {
    return cached;
  }
  const stats = node.stats || {};
  const diskDetails = Array.isArray(stats.disk_details) ? stats.disk_details : [];
  const gpus = Array.isArray(stats.gpu) ? stats.gpu : [];
  const tests = Array.isArray(stats.network_tests) ? stats.network_tests : [];
  const selections = extractGroupSelections(node);
  const regionCode = node.region;
  const haystack = [
    resolveDisplayName(node, stats),
    node.id,
    stats.node_id,
    node.alias,
    stats.node_name,
    stats.hostname,
    stats.os,
    stats.arch,
    stats.cpu?.model,
    formatVirtualization(node, stats),
    formatDiskType(node, stats),
    formatDiskDeviceType(node.disk_type || stats.disk_type, "zh-CN"),
    formatDiskDeviceType(node.disk_type || stats.disk_type, "en-US"),
    ...diskDetails.flatMap((d) => [
      d?.name,
      d?.model,
      d?.type,
      formatDiskDeviceType(d?.type, "zh-CN"),
      formatDiskDeviceType(d?.type, "en-US"),
    ]),
    ...(gpus.length > 0 ? ["gpu", ...gpus.flatMap((g) => [g?.name, g?.vendor])] : []),
    ...tests.map((item) => item?.name),
    regionCode,
    formatRegion(regionCode),
    regionDisplayName(regionCode, "zh-CN"),
    regionDisplayName(regionCode, "en-US"),
    ...(Array.isArray(node.groups) ? node.groups : []),
    ...selections.flatMap((item) => [item?.group, item?.tag]),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  searchHaystackCache.set(node, haystack);
  return haystack;
}

function filterNodesBySearch(nodes, query) {
  const tokens = String(query || "")
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (tokens.length === 0) return nodes;
  return nodes.filter((node) => {
    const haystack = getNodeSearchHaystack(node);
    return tokens.every((tok) => haystack.includes(tok));
  });
}

function render() {
  const groups = collectGroupNames(state.lastNodes, state.settingsGroups);
  renderGroupTabs(groups);
  const groupNodes = filterNodesByGroup(state.lastNodes, state.selectedGroup);
  const statusNodes = filterNodesByStatus(groupNodes, state.statusFilter);
  const visibleNodes = filterNodesBySearch(statusNodes, state.searchQuery);

  updateStats(state.lastNodes);
  syncStatFilterSelection();
  updateEmptyState(visibleNodes.length, groupNodes.length);
  const mode = state.selectedGroup === DEFAULT_GROUP ? "flat" : "tag";
  if (state.renderMode !== mode) {
    resetRenderMode(mode);
  }
  if (mode === "flat") {
    renderFlatList(visibleNodes);
  } else {
    renderTagSections(visibleNodes, state.selectedGroup);
  }
  state.skipNextIntroAnimation = false;
  if (state.pendingExpandedNodeIds.size > 0) {
    state.pendingExpandedNodeIds.clear();
  }
  diskModalController.sync();
  gpuModalController.sync();
}

function updateEmptyState(visibleCount, totalCount) {
  // P-08（第 4 轮）：用 hidden 属性控制显隐，不写内联 display，
  // 避免 display: block 覆盖 .empty 的 grid + justify-items: center
  empty.hidden = visibleCount > 0;
  if (visibleCount > 0) {
    state.emptyActionKind = "";
    return;
  }
  const titleNode = empty.querySelector("h2");
  const bodyNode = empty.querySelector("p");
  const iconBlock = empty.querySelector(".state-icon-block");
  const inGroup = state.selectedGroup !== DEFAULT_GROUP;
  const hasSearch = Boolean(String(state.searchQuery || "").trim());
  let titleKey = "emptyWaitingTitle";
  let bodyKey = "emptyWaitingBody";
  let actionKind = "";
  let actionLabelKey = "";
  let isError = false;

  if (!state.hasReceivedSnapshot) {
    if (state.initialLoadFailed) {
      titleKey = "emptyErrorTitle";
      bodyKey = "emptyErrorBody";
      actionKind = "retry";
      actionLabelKey = "retry";
      isError = true;
    } else {
      titleKey = "emptyLoadingTitle";
      bodyKey = "emptyLoadingBody";
    }
  } else if (state.lastNodes.length > 0) {
    if (hasSearch) {
      titleKey = "emptySearchTitle";
      bodyKey = "emptySearchBody";
      actionKind = "clear-search";
      actionLabelKey = "clearSearch";
    } else if (totalCount === 0) {
      titleKey = "emptyGroupTitle";
      bodyKey = "emptyGroupBody";
      if (inGroup) {
        actionKind = "reset-group";
        actionLabelKey = "backToAll";
      }
    } else if (state.statusFilter === "offline") {
      titleKey = "emptyOfflineTitle";
      bodyKey = inGroup ? "emptyOfflineGroupBody" : "emptyOfflineBody";
      actionKind = "reset-status";
      actionLabelKey = "showAll";
    } else if (state.statusFilter === "online") {
      titleKey = "emptyOnlineTitle";
      bodyKey = inGroup ? "emptyOnlineGroupBody" : "emptyOnlineBody";
      actionKind = "reset-status";
      actionLabelKey = "showAll";
    }
  }
  state.emptyActionKind = actionKind;
  if (iconBlock) {
    iconBlock.classList.toggle("is-error", isError);
  }
  if (emptyRetryBtn) {
    emptyRetryBtn.hidden = !actionKind;
    if (actionLabelKey) {
      setText(emptyRetryBtn, t(actionLabelKey));
    }
  }
  setText(titleNode, t(titleKey));
  setText(bodyNode, t(bodyKey));
}

const RANGE_OPTIONS = [
  { key: "1h", label: "1H", seconds: 60 * 60 },
  { key: "24h", label: "1D", seconds: 60 * 60 * 24 },
  { key: "7d", label: "1W", seconds: 60 * 60 * 24 * 7 },
];

function normalizePublicImageURL(value) {
  const raw = String(value || "").trim();
  if (!raw || raw.startsWith("//") || raw.includes("\\") || /[\u0000-\u001F\u007F]/.test(raw)) {
    return "";
  }
  try {
    const parsed = new URL(raw, window.location.href);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? raw : "";
  } catch {
    return "";
  }
}

const BUILTIN_DEFAULT_SUBTITLES = new Set([
  PUBLIC_I18N["zh-CN"].brandSubtitle.toLowerCase(),
  PUBLIC_I18N["en-US"].brandSubtitle.toLowerCase(),
]);

function resolveLocalizedSubtitle(homeSubtitle) {
  const trimmed = String(homeSubtitle || "").trim();
  if (!trimmed || BUILTIN_DEFAULT_SUBTITLES.has(trimmed.toLowerCase())) {
    return t("brandSubtitle");
  }
  return trimmed;
}

function applyPublicIdentitySettings(settings) {
  const activeSettings = settings || {};
  const title = (activeSettings.site_title || "").trim();
  const icon = normalizePublicImageURL(activeSettings.site_icon);
  const homeTitle = (activeSettings.home_title || "").trim();
  const homeSubtitle = (activeSettings.home_subtitle || "").trim();
  const resolvedTitle = title || "CyberMonitor";
  const resolvedHomeTitle = homeTitle || resolvedTitle;
  const resolvedSubtitle = resolveLocalizedSubtitle(homeSubtitle);

  if (resolvedTitle) {
    document.title = resolvedTitle;
  }
  if (brandTitle) {
    brandTitle.textContent = resolvedHomeTitle;
    if (brandTitle.tagName === "A") {
      brandTitle.setAttribute("href", buildViewURL(DEFAULT_GROUP, state.statusFilter));
    }
  }
  if (brandSubtitle) {
    brandSubtitle.textContent = resolvedSubtitle;
  }
  if (siteIcon) {
    const resolvedIcon = resolvePublicAssetURL(icon);
    if (resolvedIcon) {
      siteIcon.setAttribute("href", resolvedIcon);
    } else {
      siteIcon.setAttribute("href", DEFAULT_SITE_ICON);
    }
  }
  updateFooter();
}

function applyPublicSettings(settings) {
  if (!settings) return;
  currentPublicSettings = settings || {};

  const resolvedLocale = loadPublicLocalePreference(currentPublicSettings.locale);
  const signature = [
    currentPublicSettings.site_title || "",
    currentPublicSettings.site_icon || "",
    currentPublicSettings.home_title || "",
    currentPublicSettings.home_subtitle || "",
    currentPublicSettings.locale || "",
    resolvedLocale,
    currentPublicSettings.site_background_image || "",
    currentPublicSettings.region_group_enabled !== false ? "1" : "0",
  ].join("|");
  if (state.publicSettingsSignature === signature) return;
  state.publicSettingsSignature = signature;
  state.regionGroupEnabled = currentPublicSettings.region_group_enabled !== false;
  const backgroundImage = normalizePublicImageURL(currentPublicSettings.site_background_image);
  setPublicLocale(resolvedLocale, { persist: false });
  applyPublicIdentitySettings(currentPublicSettings);
  applySiteBackground(backgroundImage);
}

function loadTestHistoryCache() {
  const storage = safeLocalStorage();
  if (!storage) return;
  try {
    const raw = storage.getItem(HISTORY_CACHE_KEY);
    if (!raw) return;
    const payload = JSON.parse(raw);
    if (!payload || typeof payload !== "object") return;
    if (payload.version !== HISTORY_CACHE_VERSION) {
      storage.removeItem(HISTORY_CACHE_KEY);
      return;
    }
    const nodes = payload.nodes;
    if (!nodes || typeof nodes !== "object") return;
    state.historyCacheLoading = true;
    applyTestHistory(nodes);
  } catch {
    return;
  } finally {
    state.historyCacheLoading = false;
  }
}

function touchHistoryCacheLRU(cacheKey) {
  if (!cacheKey) return;
  state.historyCacheLRU.delete(cacheKey);
  state.historyCacheLRU.add(cacheKey);
  const maxTracked = HISTORY_CACHE_MAX_PERSIST_NODES * 4;
  while (state.historyCacheLRU.size > maxTracked) {
    state.historyCacheLRU.delete(state.historyCacheLRU.values().next().value);
  }
}

function scheduleHistoryCacheSave() {
  if (state.historyCacheLoading) return;
  state.historyCacheDirty = true;
  if (state.historyCacheTimer || state.historyCacheIdleId !== null) return;
  state.historyCacheTimer = setTimeout(() => {
    state.historyCacheTimer = null;
    if (!state.historyCacheDirty || state.historyCacheIdleId !== null) return;
    if (typeof window !== "undefined" && typeof window.requestIdleCallback === "function") {
      state.historyCacheIdleId = window.requestIdleCallback(
        () => {
          state.historyCacheIdleId = null;
          persistHistoryCache();
        },
        { timeout: HISTORY_CACHE_IDLE_TIMEOUT_MS }
      );
      return;
    }
    persistHistoryCache();
  }, HISTORY_CACHE_SAVE_DELAY);
}

function flushHistoryCacheNow() {
  if (state.historyCacheTimer) {
    clearTimeout(state.historyCacheTimer);
    state.historyCacheTimer = null;
  }
  if (state.historyCacheIdleId !== null) {
    if (typeof window !== "undefined" && typeof window.cancelIdleCallback === "function") {
      window.cancelIdleCallback(state.historyCacheIdleId);
    }
    state.historyCacheIdleId = null;
  }
  if (state.historyCacheDirty) {
    persistHistoryCache();
  }
}

function collectPersistHistoryKeys() {
  const selected = new Set();
  const tryAdd = (cacheKey) => {
    if (!cacheKey || selected.has(cacheKey) || selected.size >= HISTORY_CACHE_MAX_PERSIST_NODES) {
      return;
    }
    const tests = state.testHistory.get(cacheKey)?.get(HISTORY_CACHE_PERSIST_RANGE);
    if (tests && tests.size > 0) {
      selected.add(cacheKey);
    }
  };

  if (state.nodes instanceof Map) {
    state.nodes.forEach((card, nodeId) => {
      if (selected.size < HISTORY_CACHE_MAX_PERSIST_NODES && card?._refs?.details?.open) {
        tryAdd(resolveHistoryNodeCacheKey(nodeId));
      }
    });
  }

  for (const source of [state.historyCacheLRU, state.testHistory]) {
    if (selected.size >= HISTORY_CACHE_MAX_PERSIST_NODES || !(source instanceof Set || source instanceof Map)) {
      continue;
    }
    const keys = Array.from(source.keys());
    for (let i = keys.length - 1; i >= 0 && selected.size < HISTORY_CACHE_MAX_PERSIST_NODES; i -= 1) {
      tryAdd(keys[i]);
    }
  }

  return selected;
}

function persistHistoryCache({ force = false } = {}) {
  if (!force && !state.historyCacheDirty) return;
  state.historyCacheDirty = false;
  const storage = safeLocalStorage();
  if (!storage) return;

  const header = `{"version":${HISTORY_CACHE_VERSION},"saved_at":${Math.floor(Date.now() / 1000)},"nodes":{`;
  const footer = "}}";
  let totalBytes = header.length + footer.length;
  const nodeChunks = [];

  for (const cacheKey of collectPersistHistoryKeys()) {
    const tests = state.testHistory.get(cacheKey)?.get(HISTORY_CACHE_PERSIST_RANGE);
    if (!tests || tests.size === 0) continue;
    const entries = {};
    let entryCount = 0;
    tests.forEach((entry, key) => {
      if (!entry) return;
      trimTestHistoryEntry(entry, HISTORY_CACHE_PERSIST_RANGE);
      const serialized = serializeTestHistoryEntry(entry, HISTORY_CACHE_PERSIST_MAX_POINTS);
      if (serialized) {
        entries[key] = serialized;
        entryCount += 1;
      }
    });
    if (entryCount === 0) continue;
    const chunk = `${JSON.stringify(cacheKey)}:${JSON.stringify({
      [HISTORY_CACHE_PERSIST_RANGE]: entries,
    })}`;
    const sepBytes = nodeChunks.length > 0 ? 1 : 0;
    if (nodeChunks.length > 0 && totalBytes + sepBytes + chunk.length > HISTORY_CACHE_MAX_BYTES) {
      break;
    }
    nodeChunks.push(chunk);
    totalBytes += sepBytes + chunk.length;
  }

  try {
    storage.setItem(HISTORY_CACHE_KEY, `${header}${nodeChunks.join(",")}${footer}`);
  } catch (error) {
    const isQuotaError =
      error?.name === "QuotaExceededError" ||
      error?.name === "NS_ERROR_DOM_QUOTA_REACHED" ||
      error?.code === 22 ||
      error?.code === 1014;
    if (isQuotaError) {
      try {
        storage.removeItem(HISTORY_CACHE_KEY);
      } catch {
        // ignore storage removal errors
      }
    }
    return;
  }
}

function serializeTestHistoryEntry(entry, maxPoints = HISTORY_CACHE_PERSIST_MAX_POINTS) {
  if (!entry || !Array.isArray(entry.times)) return null;
  const len = entry.times.length;
  const rawLatency = Array.isArray(entry.latency) ? entry.latency : [];
  const rawLoss = Array.isArray(entry.loss) ? entry.loss : [];
  let times = entry.times;
  let latency = rawLatency;
  let loss = rawLoss;
  if (maxPoints > 1 && len > maxPoints) {
    times = new Array(maxPoints);
    latency = new Array(maxPoints);
    loss = new Array(maxPoints);
    const span = len - 1;
    const denom = maxPoints - 1;
    for (let i = 0; i < maxPoints; i += 1) {
      const idx = Math.floor((i * span) / denom);
      times[i] = entry.times[idx];
      latency[i] = rawLatency[idx] ?? null;
      loss[i] = rawLoss[idx] ?? null;
    }
  }
  return {
    latency,
    loss,
    times,
    last_at: entry.lastAt || 0,
    min_interval_sec: entry.minIntervalSec || 0,
    avg_interval_sec: entry.avgIntervalSec || 0,
  };
}

function normalizeHistoryRangeKey(value) {
  const raw = String(value || "").trim().toLowerCase();
  if (!raw) return DEFAULT_TEST_RANGE_KEY;
  if (raw === "1d") return "24h";
  return RANGE_OPTIONS.some((item) => item.key === raw)
    ? raw
    : DEFAULT_TEST_RANGE_KEY;
}

function resolveHistoryNodeId(nodeId) {
  const targetNode = findNodeByDisplayId(nodeId);
  if (targetNode) {
    return resolveBackendNodeId(targetNode, "").trim();
  }
  return String(nodeId || "").trim();
}

function resolveHistoryNodeCacheKey(nodeId) {
  return resolveHistoryNodeId(nodeId);
}

function historyRequestKey(nodeId, rangeKey) {
  return `${resolveHistoryNodeCacheKey(nodeId)}::${normalizeHistoryRangeKey(rangeKey)}`;
}

function historyRequestKeyPrefix(cacheKey) {
  return `${cacheKey}::`;
}

function historyRequestBelongsToCache(requestKey, cacheKey) {
  return String(requestKey).startsWith(historyRequestKeyPrefix(cacheKey));
}

function historyRequestCacheKey(requestKey) {
  const raw = String(requestKey || "");
  const separator = raw.lastIndexOf("::");
  if (separator <= 0 || separator === raw.length - 2) {
    return "";
  }
  return raw.slice(0, separator);
}

function ensureNodeHistoryRangesByKey(cacheKey) {
  if (!state.testHistory.has(cacheKey)) {
    state.testHistory.set(cacheKey, new Map());
  }
  return state.testHistory.get(cacheKey);
}

function ensureHistoryRangeMapByKey(cacheKey, rangeKey) {
  const normalizedRange = normalizeHistoryRangeKey(rangeKey);
  const ranges = ensureNodeHistoryRangesByKey(cacheKey);
  if (!ranges.has(normalizedRange)) {
    ranges.set(normalizedRange, new Map());
  }
  return ranges.get(normalizedRange);
}

function ensureHistoryRangeMap(nodeId, rangeKey) {
  return ensureHistoryRangeMapByKey(
    resolveHistoryNodeCacheKey(nodeId),
    rangeKey
  );
}

function getNodeHistoryRange(nodeId, rangeKey) {
  const ranges = state.testHistory.get(resolveHistoryNodeCacheKey(nodeId));
  if (!ranges) {
    return new Map();
  }
  return ranges.get(normalizeHistoryRangeKey(rangeKey)) || new Map();
}

function getFallbackHistoryMap(nodeId, rangeKey) {
  const preferred = getNodeHistoryRange(nodeId, rangeKey);
  if (preferred.size > 0) {
    return preferred;
  }
  const ranges = state.testHistory.get(resolveHistoryNodeCacheKey(nodeId));
  if (!ranges) {
    return preferred;
  }
  for (const entry of ranges.values()) {
    if (entry && entry.size > 0) {
      return entry;
    }
  }
  return preferred;
}

function trimHistoryRequestStateByKey(cacheKey) {
  bumpHistoryGeneration(cacheKey);
  const controllerEntry = state.testHistoryControllers.get(cacheKey);
  if (controllerEntry) {
    controllerEntry.controller.abort();
    state.testHistoryControllers.delete(cacheKey);
  }
  clearHistoryRequestStateForCache(state.testHistoryFetched, cacheKey);
  clearHistoryRequestStateForCache(state.testHistoryInflight, cacheKey);
  clearHistoryRequestStateForCache(state.testHistoryFailures, cacheKey);
  for (const key of state.testHistoryRetryTimers.keys()) {
    if (historyRequestBelongsToCache(key, cacheKey)) {
      clearNodeHistoryRetryTimer(key);
    }
  }
}

function clearHistoryRequestStateForCache(source, cacheKey) {
  for (const key of source.keys()) {
    if (historyRequestBelongsToCache(key, cacheKey)) {
      source.delete(key);
    }
  }
}

function historyGeneration(cacheKey) {
  return Number(state.testHistoryGeneration.get(cacheKey) || 0);
}

function bumpHistoryGeneration(cacheKey) {
  state.testHistoryGeneration.set(cacheKey, historyGeneration(cacheKey) + 1);
}

function isHistoryRangeFetched(nodeId, rangeKey) {
  return state.testHistoryFetched.has(
    historyRequestKey(nodeId, rangeKey)
  );
}

function isHistoryFetchMarkerFresh(requestKey) {
  const markedAt = state.testHistoryFetched.get(requestKey);
  if (!Number.isFinite(markedAt) || markedAt <= 0) {
    return false;
  }
  return Date.now() - markedAt < HISTORY_FETCH_STALE_MS;
}

function isNodeHistoryInflight(nodeId, rangeKey) {
  return state.testHistoryInflight.has(
    historyRequestKey(nodeId, rangeKey)
  );
}

function clearNodeHistoryRetryTimer(requestKey) {
  const timer = state.testHistoryRetryTimers.get(requestKey);
  if (!timer) {
    return;
  }
  clearTimeout(timer);
  state.testHistoryRetryTimers.delete(requestKey);
}

function clearNodeHistoryFailure(requestKey) {
  state.testHistoryFailures.delete(requestKey);
  clearNodeHistoryRetryTimer(requestKey);
}

function retryFailedOpenNodeHistories() {
  if (state.testHistoryFailures.size === 0) return;
  for (const requestKey of Array.from(state.testHistoryFailures.keys())) {
    clearNodeHistoryFailure(requestKey);
  }
  state.nodes.forEach((card, id) => {
    if (card?.isConnected && card.open) {
      forceRefreshOpenNodeHistoryViews(id);
    }
  });
}

function scheduleNodeHistoryFailureRetry(nodeId, rangeKey, failedAt) {
  const requestKey = historyRequestKey(nodeId, rangeKey);
  if (state.testHistoryRetryTimers.has(requestKey)) {
    return;
  }
  const timer = setTimeout(() => {
    state.testHistoryRetryTimers.delete(requestKey);
    if (Number(state.testHistoryFailures.get(requestKey) || 0) !== failedAt) {
      return;
    }
    state.testHistoryFailures.delete(requestKey);
    forceRefreshOpenNodeHistoryViews(nodeId);
  }, HISTORY_FAILURE_RETRY_DELAY_MS);
  state.testHistoryRetryTimers.set(requestKey, timer);
}

function isNodeHistoryFailed(nodeId, rangeKey) {
  const requestKey = historyRequestKey(nodeId, rangeKey);
  const failedAt = Number(state.testHistoryFailures.get(requestKey) || 0);
  if (!failedAt) {
    return false;
  }
  if (Date.now() - failedAt >= HISTORY_FAILURE_RETRY_DELAY_MS) {
    clearNodeHistoryFailure(requestKey);
    return false;
  }
  return true;
}

function trimTestHistoryEntry(entry, rangeKey = "") {
  if (!entry || !Array.isArray(entry.times)) return entry;
  let times = entry.times;
  let latency = Array.isArray(entry.latency) ? entry.latency : [];
  let loss = Array.isArray(entry.loss) ? entry.loss : [];
  if (times.length === 0) return entry;

  const normalizedRange = rangeKey ? normalizeHistoryRangeKey(rangeKey) : "";
  const rangeLimit = normalizedRange ? HISTORY_CACHE_RANGE_LIMITS[normalizedRange] : null;
  const maxAgeSeconds = rangeLimit ? rangeLimit.maxAgeSeconds : HISTORY_CACHE_MAX_AGE_SECONDS;
  const maxPoints = rangeLimit ? rangeLimit.maxPoints : HISTORY_CACHE_MAX_POINTS;

  let nowSec = entry.lastAt || times[times.length - 1] || 0;
  if (!nowSec) {
    nowSec = Math.floor(Date.now() / 1000);
  }
  const cutoff = nowSec - maxAgeSeconds;
  if (cutoff > 0) {
    let startIndex = 0;
    while (startIndex < times.length && times[startIndex] < cutoff) {
      startIndex += 1;
    }
    if (startIndex > 0) {
      times = times.slice(startIndex);
      latency = latency.slice(startIndex);
      loss = loss.slice(startIndex);
    }
  }

  const total = times.length;
  if (total <= maxPoints) {
    entry.times = times;
    entry.latency = latency;
    entry.loss = loss;
    if (!entry.lastAt && total > 0) {
      entry.lastAt = times[total - 1];
    }
    return entry;
  }

  const hotCutoff = nowSec - Math.min(HISTORY_CACHE_HOT_SECONDS, maxAgeSeconds);
  let hotIndex = 0;
  while (hotIndex < total && times[hotIndex] < hotCutoff) {
    hotIndex += 1;
  }
  const hotCount = total - hotIndex;
  if (hotCount >= maxPoints) {
    const start = total - maxPoints;
    entry.times = times.slice(start);
    entry.latency = latency.slice(start);
    entry.loss = loss.slice(start);
    entry.lastAt = entry.times[entry.times.length - 1];
    return entry;
  }

  const remaining = maxPoints - hotCount;
  const olderCount = hotIndex;
  const step = Math.max(1, Math.ceil(olderCount / remaining));
  const sampledTimes = [];
  const sampledLatency = [];
  const sampledLoss = [];
  for (let i = 0; i < olderCount; i += step) {
    sampledTimes.push(times[i]);
    sampledLatency.push(latency[i] ?? null);
    sampledLoss.push(loss[i] ?? null);
  }
  if (olderCount > 0) {
    const lastOlder = olderCount - 1;
    if (sampledTimes[sampledTimes.length - 1] !== times[lastOlder]) {
      sampledTimes.push(times[lastOlder]);
      sampledLatency.push(latency[lastOlder] ?? null);
      sampledLoss.push(loss[lastOlder] ?? null);
    }
  }
  entry.times = sampledTimes.concat(times.slice(hotIndex));
  entry.latency = sampledLatency.concat(latency.slice(hotIndex));
  entry.loss = sampledLoss.concat(loss.slice(hotIndex));
  entry.lastAt = entry.times[entry.times.length - 1];
  return entry;
}

function collectHistoryRequestCacheKeys() {
  const keys = new Set(state.testHistory.keys());
  for (const cacheKey of state.testHistoryControllers.keys()) {
    keys.add(cacheKey);
  }
  for (const source of [
    state.testHistoryFetched,
    state.testHistoryInflight,
    state.testHistoryFailures,
    state.testHistoryRetryTimers,
  ]) {
    for (const requestKey of source.keys()) {
      const cacheKey = historyRequestCacheKey(requestKey);
      if (cacheKey) {
        keys.add(cacheKey);
      }
    }
  }
  for (const cacheKey of state.testHistoryGeneration.keys()) {
    keys.add(cacheKey);
  }
  return keys;
}

function cleanupDetachedHistory(nodes) {
  if (!Array.isArray(nodes)) return;
  const activeHistoryKeys = new Set();
  const activeNodeIDs = new Set();
  nodes.forEach((node) => {
    const id = resolveDisplayNodeId(node, "");
    if (id) {
      activeNodeIDs.add(id);
      activeHistoryKeys.add(resolveHistoryNodeCacheKey(id));
    }
  });
  let changed = false;
  for (const cacheKey of collectHistoryRequestCacheKeys()) {
    if (!activeHistoryKeys.has(cacheKey)) {
      state.testHistory.delete(cacheKey);
      state.historyCacheLRU.delete(cacheKey);
      state.historyMaxLastAt.delete(cacheKey);
      trimHistoryRequestStateByKey(cacheKey);
      state.testHistoryGeneration.delete(cacheKey);
      changed = true;
    }
  }
  for (const id of state.testRange.keys()) {
    if (!activeNodeIDs.has(id)) {
      state.testRange.delete(id);
      changed = true;
    }
  }
  for (const id of state.testClip.keys()) {
    if (!activeNodeIDs.has(id)) {
      state.testClip.delete(id);
      changed = true;
    }
  }
  for (const id of state.selectedTests.keys()) {
    if (!activeNodeIDs.has(id)) {
      state.selectedTests.delete(id);
      changed = true;
    }
  }
  if (changed) {
    scheduleHistoryCacheSave();
  }
}

function applyTestHistory(history) {
  if (!history || typeof history !== "object") return;
  let updated = false;
  Object.entries(history).forEach(([nodeId, rangeBuckets]) => {
    const cacheKey = String(nodeId || "").trim();
    if (!cacheKey) return;
    if (!rangeBuckets || typeof rangeBuckets !== "object") return;
    let nodeUpdated = false;
    Object.entries(rangeBuckets).forEach(([rangeKey, tests]) => {

      if (!RANGE_OPTIONS.some((item) => item.key === rangeKey)) return;
      if (mergeHistoryRangeByKey(cacheKey, rangeKey, tests)) {
        updated = true;
        nodeUpdated = true;
      }
    });
    if (nodeUpdated) {
      touchHistoryCacheLRU(cacheKey);
    }
  });
  if (updated) {
    scheduleHistoryCacheSave();
  }
}

function mergeHistoryRangeByKey(cacheKey, rangeKey, tests) {
  if (!tests || typeof tests !== "object") {
    return false;
  }
  const map = ensureHistoryRangeMapByKey(cacheKey, rangeKey);
  let updated = false;
  Object.entries(tests).forEach(([key, raw]) => {
    const existing = map.get(key);
    if (existing && existing.lastAt > 0) {

      const rawTimes = Array.isArray(raw?.times) ? raw.times : null;
      const rawLast = Number(
        raw?.last_at ??
          raw?.lastAt ??
          (rawTimes && rawTimes.length ? rawTimes[rawTimes.length - 1] : 0)
      );
      if (Number.isFinite(rawLast) && rawLast > 0) {
        const rawSize = rawTimes ? rawTimes.length : 0;
        const existingSize = Array.isArray(existing.times)
          ? existing.times.length
          : 0;
        if (
          rawLast < existing.lastAt ||
          (rawLast === existing.lastAt && rawSize <= existingSize)
        ) {
          return;
        }
      }
    }
    const normalized = normalizeTestHistoryEntry(raw);
    if (!normalized) return;
    const incomingLast = normalized.lastAt || 0;
    const existingLast = existing && existing.lastAt ? existing.lastAt : 0;
    const incomingSize = normalized.times.length;
    const existingSize =
      existing && Array.isArray(existing.times) ? existing.times.length : 0;
    if (
      !existing ||
      incomingLast > existingLast ||
      (incomingLast === existingLast && incomingSize > existingSize)
    ) {
      trimTestHistoryEntry(normalized, rangeKey);
      map.set(key, normalized);
      updated = true;
      const cachedMax = state.historyMaxLastAt.get(cacheKey) || 0;
      if (incomingLast > cachedMax) {
        state.historyMaxLastAt.set(cacheKey, incomingLast);
      }
    }
  });
  return updated;
}

function replaceHistoryRangeByKey(cacheKey, rangeKey, tests) {
  if (!tests || typeof tests !== "object") {
    return false;
  }
  const map = new Map();
  let maxLastAt = 0;
  Object.entries(tests).forEach(([key, entry]) => {
    const normalized = normalizeTestHistoryEntry(entry);
    if (!normalized) return;
    trimTestHistoryEntry(normalized, rangeKey);
    map.set(key, normalized);
    if (normalized.lastAt > maxLastAt) {
      maxLastAt = normalized.lastAt;
    }
  });
  const ranges = ensureNodeHistoryRangesByKey(cacheKey);
  ranges.set(normalizeHistoryRangeKey(rangeKey), map);

  const cachedMax = state.historyMaxLastAt.get(cacheKey) || 0;
  state.historyMaxLastAt.set(cacheKey, Math.max(cachedMax, maxLastAt));
  return true;
}

function replaceHistoryRange(nodeId, rangeKey, tests) {
  return replaceHistoryRangeByKey(
    resolveHistoryNodeCacheKey(nodeId),
    rangeKey,
    tests
  );
}

function normalizeTestHistoryEntry(entry) {
  if (!entry || typeof entry !== "object") return null;
  const times = Array.isArray(entry.times)
    ? entry.times.map((value) => {
        const number = Number(value);
        return Number.isFinite(number) ? number : 0;
      })
    : [];
  const size = times.length;
  const latency = normalizeTestHistorySeries(entry.latency, size);
  const loss = normalizeTestHistorySeries(entry.loss, size);
  const lastAt = Number(
    entry.last_at ??
      entry.lastAt ??
      (size > 0 ? times[times.length - 1] : 0)
  );
  const minIntervalSec = Number(entry.min_interval_sec ?? entry.minIntervalSec ?? 0);
  const avgIntervalSec = Number(entry.avg_interval_sec ?? entry.avgIntervalSec ?? 0);
  return {
    latency,
    loss,
    times,
    lastAt: Number.isFinite(lastAt) ? lastAt : 0,
    minIntervalSec: Number.isFinite(minIntervalSec) ? minIntervalSec : 0,
    avgIntervalSec: Number.isFinite(avgIntervalSec) ? avgIntervalSec : 0,
  };
}

function normalizeTestHistorySeries(series, size) {
  const source = Array.isArray(series) ? series : [];
  const normalized = [];
  for (let i = 0; i < size; i += 1) {
    const value = source[i];
    if (value === null || value === undefined) {
      normalized.push(null);
      continue;
    }
    const number = Number(value);
    normalized.push(Number.isFinite(number) ? number : null);
  }
  return normalized;
}

function findNodeByDisplayId(nodeId) {
  const normalized = String(nodeId || "").trim();
  if (!normalized) {
    return null;
  }
  return state.nodeByDisplayId.get(normalized) || null;
}

function resolveNodeHistoryContext(nodeId) {
  return {
    cacheKey: resolveHistoryNodeCacheKey(nodeId),
    rawNodeId: resolveHistoryNodeId(nodeId),
  };
}

async function fetchNodeHistory(nodeId, rangeKey = DEFAULT_TEST_RANGE_KEY) {
  const normalizedRange = normalizeHistoryRangeKey(rangeKey);
  if (!nodeId) {
    return null;
  }
  const { cacheKey, rawNodeId } = resolveNodeHistoryContext(nodeId);
  if (!rawNodeId) {
    return null;
  }
  const requestKey = historyRequestKey(nodeId, normalizedRange);
  const requestGeneration = historyGeneration(cacheKey);
  if (state.testHistoryFetched.has(requestKey)) {
    if (isHistoryFetchMarkerFresh(requestKey)) {
      return getNodeHistoryRange(nodeId, normalizedRange);
    }
    state.testHistoryFetched.delete(requestKey);
  }
  if (state.testHistoryInflight.has(requestKey)) {
    return state.testHistoryInflight.get(requestKey);
  }
  if (isNodeHistoryFailed(nodeId, normalizedRange)) {
    return getNodeHistoryRange(nodeId, normalizedRange);
  }

  const apiBase = resolveOriginTarget().apiBase;
  if (!apiBase) {
    return null;
  }

  const controllerEntry = state.testHistoryControllers.get(cacheKey);
  if (controllerEntry && controllerEntry.requestKey !== requestKey) {
    controllerEntry.controller.abort();
    state.testHistoryInflight.delete(controllerEntry.requestKey);
    state.testHistoryControllers.delete(cacheKey);
  }
  const controller = new AbortController();
  state.testHistoryControllers.set(cacheKey, { requestKey, controller });

  let shouldRefreshView = false;
  const request = fetch(
    `${apiBase}/api/v1/public/nodes/${encodeURIComponent(
      rawNodeId
    )}/history?range=${encodeURIComponent(normalizedRange)}`,
    {
      cache: "no-store",
      signal: controller.signal,
    })
    .then(async (resp) => {
      if (!resp.ok) {
        throw new Error(`history request failed: ${resp.status}`);
      }
      return resp.json();
    })
    .then((payload) => {
      const resolvedRange = normalizeHistoryRangeKey(
        payload?.range_key || normalizedRange
      );
      if (
        controller.signal.aborted ||
        resolveHistoryNodeId(nodeId) !== rawNodeId ||
        historyGeneration(cacheKey) !== requestGeneration
      ) {
        return null;
      }
      if (payload?.tests && typeof payload.tests === "object") {
        replaceHistoryRange(nodeId, resolvedRange, payload.tests);
        touchHistoryCacheLRU(cacheKey);
        if (resolvedRange === HISTORY_CACHE_PERSIST_RANGE) {
          scheduleHistoryCacheSave();
        }
      }
      clearNodeHistoryFailure(requestKey);
      clearNodeHistoryFailure(historyRequestKey(nodeId, resolvedRange));
      state.testHistoryFetched.set(
        historyRequestKey(nodeId, resolvedRange),
        Date.now()
      );
      shouldRefreshView = true;
      return getNodeHistoryRange(nodeId, resolvedRange);
    })
    .catch((error) => {
      if (controller.signal.aborted || error?.name === "AbortError") {
        return null;
      }
      shouldRefreshView = true;
      const failedAt = Date.now();
      state.testHistoryFailures.set(requestKey, failedAt);
      scheduleNodeHistoryFailureRetry(
        nodeId,
        normalizedRange,
        failedAt
      );
      console.warn("加载节点历史失败", nodeId, normalizedRange, error);
      return null;
    })
    .finally(() => {
      if (state.testHistoryInflight.get(requestKey) === request) {
        state.testHistoryInflight.delete(requestKey);
      }
      const activeController = state.testHistoryControllers.get(cacheKey);
      if (activeController && activeController.controller === controller) {
        state.testHistoryControllers.delete(cacheKey);
      }
      if (shouldRefreshView) {
        forceRefreshOpenNodeHistoryViews(nodeId);
      }
    });

  state.testHistoryInflight.set(requestKey, request);
  return request;
}

function updateFooter() {
  if (footerYear) {
    const currentYear = new Date().getFullYear();
    footerYear.textContent = currentYear <= 2025 ? "©2025" : `©2025-${currentYear}`;
  }
}

if (brandTitle) {
  brandTitle.addEventListener("click", (event) => {
    if (!shouldHandleLocalNavigation(event)) {
      return;
    }
    event.preventDefault();
    applyViewState({ selectedGroup: DEFAULT_GROUP }, { history: "push" });
  });
}

const statTotalCard = statTotal ? statTotal.closest(".stat-card") : null;
const statOnlineCard = statOnline ? statOnline.closest(".stat-card") : null;
const statOfflineCard = statOffline ? statOffline.closest(".stat-card") : null;

/* 三张统计卡都是筛选开关：状态通过 aria-pressed 暴露给辅助技术，
   online/offline 激活时由 CSS 高亮边框与投影提示当前筛选状态 */
function syncStatFilterSelection() {
  const pressed = (card, selected) => {
    setAttr(card, "aria-pressed", selected ? "true" : "false");
  };
  pressed(statTotalCard, state.statusFilter === "all");
  pressed(statOnlineCard, state.statusFilter === "online");
  pressed(statOfflineCard, state.statusFilter === "offline");
}

if (statTotalCard) {
  statTotalCard.addEventListener("click", () => {
    applyViewState({ statusFilter: "all" }, { history: "push" });
  });
}
if (statOnlineCard) {
  statOnlineCard.addEventListener("click", () => {
    applyViewState({ statusFilter: "online" }, { history: "push" });
  });
}
if (statOfflineCard) {
  statOfflineCard.addEventListener("click", () => {
    applyViewState({ statusFilter: "offline" }, { history: "push" });
  });
}

window.addEventListener("popstate", () => {
  applyViewState(readViewStateFromURL());
});

// P-03（第 4 轮）：窗口尺寸变化时重算分组栏溢出态与弹窗滚动可聚焦态
window.addEventListener("resize", () => {
  updateGroupTabsOverflow();
  const activeModal = getActiveDetailModal();
  if (activeModal) {
    syncModalBodyScrollable(activeModal.getRefs()?.bodyEl);
  }
});
if (groupTabs) {
  groupTabs.addEventListener("scroll", updateGroupTabsOverflow, { passive: true });
}
function syncSearchClearButton() {
  if (!nodeSearchClearBtn) return;
  const hasValue = String(nodeSearchInput?.value || "").length > 0;
  if (!hasValue && document.activeElement === nodeSearchClearBtn) {
    nodeSearchClearBtn.blur();
  }
  nodeSearchClearBtn.hidden = false;
  nodeSearchClearBtn.classList.toggle("is-visible", hasValue);
  nodeSearchClearBtn.disabled = !hasValue;
  nodeSearchClearBtn.tabIndex = hasValue ? 0 : -1;
  nodeSearchClearBtn.setAttribute("aria-hidden", hasValue ? "false" : "true");
}

let isSearchComposing = false;
if (nodeSearchWrap && nodeSearchInput) {
  nodeSearchWrap.addEventListener("click", (event) => {
    if (
      event.target === nodeSearchInput ||
      (nodeSearchClearBtn &&
        (event.target === nodeSearchClearBtn || nodeSearchClearBtn.contains(event.target)))
    ) {
      return;
    }
    nodeSearchInput.focus();
  });
}
if (nodeSearchClearBtn && nodeSearchInput) {
  nodeSearchClearBtn.addEventListener("click", () => {
    nodeSearchInput.value = "";
    state.searchQuery = "";
    nodeSearchInput.focus();
    syncSearchClearButton();
    scheduleRender();
  });
}
if (nodeSearchInput) {
  nodeSearchInput.addEventListener("compositionstart", () => {
    isSearchComposing = true;
  });
  nodeSearchInput.addEventListener("compositionend", () => {
    isSearchComposing = false;
    state.searchQuery = nodeSearchInput.value || "";
    syncSearchClearButton();
    scheduleRender();
  });
  nodeSearchInput.addEventListener("input", (event) => {
    syncSearchClearButton();
    if (event.isComposing || isSearchComposing) return;
    state.searchQuery = nodeSearchInput.value || "";
    scheduleRender();
  });
  nodeSearchInput.addEventListener("keydown", (event) => {
    if (event.isComposing || isSearchComposing || event.keyCode === 229) {
      return;
    }
    if (event.key === "Enter") {
      nodeSearchInput.blur();
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      if (nodeSearchInput.value) {
        nodeSearchInput.value = "";
        state.searchQuery = "";
        syncSearchClearButton();
        scheduleRender();
      } else {
        nodeSearchInput.blur();
      }
    }
  });
}
if (emptyRetryBtn) {
  emptyRetryBtn.addEventListener("click", () => {
    const kind = state.emptyActionKind;
    if (kind === "clear-search") {
      if (nodeSearchInput) {
        nodeSearchInput.value = "";
      }
      state.searchQuery = "";
      syncSearchClearButton();
      scheduleRender();
      return;
    }
    if (kind === "reset-status") {
      applyViewState({ statusFilter: DEFAULT_STATUS_FILTER }, { history: "push" });
      return;
    }
    if (kind === "reset-group") {
      applyViewState({ selectedGroup: DEFAULT_GROUP }, { history: "push" });
      return;
    }
    state.initialLoadFailed = false;
    scheduleRender();
    recoverConnectionAfterWake({ force: true, refreshSnapshot: true });
  });
}
if (connectionBannerRetry) {
  connectionBannerRetry.addEventListener("click", () => {
    recoverConnectionAfterWake({ force: true, refreshSnapshot: true });
    retryFailedOpenNodeHistories();
  });
}
document.addEventListener("keydown", (event) => {
  const activeModal = getActiveDetailModal();
  if (activeModal) {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      activeModal.close();
      return;
    }
    const modalRefs = activeModal.getRefs();
    if (event.key === "Tab" && modalRefs?.dialog) {
      event.preventDefault();
      const focusables = [modalRefs.closeBtn, modalRefs.bodyEl].filter(
        (el) => el && !el.hidden && !el.disabled && el.tabIndex >= 0
      );
      if (focusables.length === 0) {
        modalRefs.dialog.focus({ preventScroll: true });
        return;
      }
      const idx = focusables.indexOf(document.activeElement);
      const nextIdx = event.shiftKey
        ? idx <= 0
          ? focusables.length - 1
          : idx - 1
        : idx < 0 || idx >= focusables.length - 1
          ? 0
          : idx + 1;
      focusables[nextIdx].focus({ preventScroll: true });
      return;
    }
    if (
      !event.metaKey &&
      !event.ctrlKey &&
      !event.altKey &&
      modalRefs?.dialog &&
      modalRefs?.bodyEl &&
      (document.activeElement === modalRefs.dialog ||
        modalRefs.dialog.contains(document.activeElement))
    ) {
      const bodyEl = modalRefs.bodyEl;
      if (event.key === "ArrowDown") {
        event.preventDefault();
        bodyEl.scrollBy({ top: 48, behavior: "auto" });
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        bodyEl.scrollBy({ top: -48, behavior: "auto" });
      } else if (event.key === "PageDown") {
        event.preventDefault();
        bodyEl.scrollBy({
          top: Math.max(80, Math.round(bodyEl.clientHeight * 0.85)),
          behavior: "auto",
        });
      } else if (event.key === "PageUp") {
        event.preventDefault();
        bodyEl.scrollBy({
          top: -Math.max(80, Math.round(bodyEl.clientHeight * 0.85)),
          behavior: "auto",
        });
      } else if (event.key === "Home") {
        event.preventDefault();
        bodyEl.scrollBy({ top: -bodyEl.scrollTop, behavior: "auto" });
      } else if (event.key === "End") {
        event.preventDefault();
        bodyEl.scrollBy({
          top: bodyEl.scrollHeight - bodyEl.clientHeight - bodyEl.scrollTop,
          behavior: "auto",
        });
      }
    }
    return;
  }
  if (
    event.key !== "/" ||
    event.isComposing ||
    event.keyCode === 229 ||
    event.metaKey ||
    event.ctrlKey ||
    event.altKey ||
    !nodeSearchInput
  ) {
    return;
  }
  const active = document.activeElement;
  if (
    active &&
    (active.tagName === "INPUT" ||
      active.tagName === "TEXTAREA" ||
      active.tagName === "SELECT" ||
      active.isContentEditable)
  ) {
    return;
  }
  window.CyberMonitorPublic?.closeMenus?.();
  event.preventDefault();
  nodeSearchInput.focus();
  nodeSearchInput.select();
});

function rangeSeconds(key) {
  const match = RANGE_OPTIONS.find((item) => item.key === key);
  return match ? match.seconds : RANGE_OPTIONS[0].seconds;
}

const TEST_RANGE_INTERVALS = {
  "1h": 5,
  "24h": 30,
  "7d": 60 * 15,
};

function resolveTestRangeInterval(rangeKey, rangeSec) {
  const base = TEST_RANGE_INTERVALS[rangeKey];
  if (Number.isFinite(base) && base > 0) {
    return base;
  }
  const derived = Math.round(rangeSec / 720);
  return Math.max(5, derived || 5);
}

function buildTestGrid(rangeKey, rangeSec, nowSec, observedIntervalSec) {
  const safeRangeSec =
    Number.isFinite(rangeSec) && rangeSec > 0 ? rangeSec : 3600;
  const baseInterval = resolveTestRangeInterval(rangeKey, safeRangeSec);
  const observed =
    Number.isFinite(observedIntervalSec) && observedIntervalSec > 0
      ? observedIntervalSec
      : 0;
  const intervalSec = Math.max(baseInterval, observed);
  const points = Math.max(2, Math.round(safeRangeSec / intervalSec));
  const startSec = nowSec - safeRangeSec;
  const times = Array.from({ length: points }, (_, index) => {
    return startSec + index * intervalSec;
  });
  return {
    points,
    intervalSec,
    startSec,
    times,
    rangeSec: safeRangeSec,
  };
}

function collectGroupNames(nodes, settingsGroups) {
  const set = new Set();
  const known = new Set(settingsGroups || []);
  known.forEach((group) => set.add(group));
  nodes.forEach((node) => {
    getGroupSelections(node).forEach((item) => {

      if (item.group && item.group !== REGION_GROUP && known.has(item.group)) {
        set.add(item.group);
      }
    });
  });
  return Array.from(set).filter(Boolean);
}

function getGroupSelections(node, group = DEFAULT_GROUP) {
  const selections = extractGroupSelections(node);
  if (!group || group === DEFAULT_GROUP) {
    return selections;
  }
  return selections.filter((item) => item.group === group);
}

function buildGroupSelectionSignature(node) {
  if (!node || typeof node !== "object") {
    return "";
  }
  const groups = Array.isArray(node.groups) ? node.groups.join("\n") : "";
  const group = String(resolveFallbackGroup(node) || "").trim();
  const tags = Array.isArray(node.tags) ? node.tags.join("\n") : "";
  const region = String(node?.region || "").trim().toUpperCase();
  return `${groups}||${group}||${tags}||${region}`;
}

function extractGroupSelections(node) {
  const signature = buildGroupSelectionSignature(node);
  if (
    node &&
    typeof node === "object" &&
    node.__groupSelectionSignature === signature &&
    Array.isArray(node.__groupSelections)
  ) {
    return node.__groupSelections;
  }
  const selections = [];
  const seen = new Set();

  const regionCode = String(node?.region || "").trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(regionCode)) {
    selections.push({ group: REGION_GROUP, tag: regionCode });
    seen.add(`${REGION_GROUP}:${regionCode}`);
  }
  const raw = Array.isArray(node.groups) ? node.groups : [];
  if (raw.length > 0) {
    raw.forEach((value) => {
      const parsed = parseGroupSelection(value);
      if (!parsed) return;
      const key = `${parsed.group}:${parsed.tag}`;
      if (seen.has(key)) return;
      seen.add(key);
      selections.push(parsed);
    });
    if (node && typeof node === "object") {
      node.__groupSelectionSignature = signature;
      node.__groupSelections = selections;
    }
    return selections;
  }
  const group = resolveFallbackGroup(node);
  if (group) {
    const tags = resolveFallbackTags(node);
    if (tags.length > 0) {
      tags.forEach((tag) => {
        const key = `${group}:${tag}`;
        if (seen.has(key)) return;
        seen.add(key);
        selections.push({ group, tag });
      });
    } else {
      selections.push({ group, tag: "" });
    }
  }
  if (node && typeof node === "object") {
    node.__groupSelectionSignature = signature;
    node.__groupSelections = selections;
  }
  return selections;
}

function parseGroupSelection(value) {
  const raw = String(value || "").trim();
  if (!raw || raw === DEFAULT_GROUP) return null;
  let group = raw;
  let tag = "";
  if (raw.includes(":")) {
    const parts = raw.split(":");
    group = (parts.shift() || "").trim();
    tag = parts.join(":").trim();
  } else if (raw.includes("/")) {
    const parts = raw.split("/");
    group = (parts.shift() || "").trim();
    tag = parts.join("/").trim();
  }
  if (!group) return null;
  return { group, tag };
}

function resolveFallbackGroup(node) {
  if (node.group) {
    return node.group;
  }
  if (node.stats && node.stats.node_group) {
    return node.stats.node_group;
  }
  return "";
}

function resolveFallbackTags(node) {
  if (Array.isArray(node.tags) && node.tags.length > 0) {
    return normalizeTagList(node.tags);
  }
  return [];
}

function settleCardBeforeMove(card) {
  if (!card) return;
  if (card._detailsAnim) {
    card._detailsAnim.onfinish = null;
    card._detailsAnim.cancel();
    card._detailsAnim = null;
    card._detailsDirty = true;
  }
  if (card._detailsInnerAnim) {
    card._detailsInnerAnim.onfinish = null;
    card._detailsInnerAnim.cancel();
    card._detailsInnerAnim = null;
  }
  if (card._detailsCascadeAnim) {
    card._detailsCascadeAnim.onfinish = null;
    card._detailsCascadeAnim.cancel();
    card._detailsCascadeAnim = null;
  }
  card._springState = null;
  card._detailsAnimIsSettle = false;
  card.classList.remove("is-animating");
  card._handledOpenInClick = false;
  card._handledCloseInAnim = false;
  if (card._pendingHistoryForce || card._pendingHistoryRefresh) {
    card._historySignature = "";
  }
  card._pendingHistoryRefresh = false;
  card._pendingHistoryForce = false;
  card._pendingChartResize = false;
  if (card._chartResizeRaf) {
    window.cancelAnimationFrame(card._chartResizeRaf);
    card._chartResizeRaf = 0;
  }
  if (card._prefetchTimer) {
    window.clearTimeout(card._prefetchTimer);
    card._prefetchTimer = null;
  }
  const detailsEl = card._fields?.detailsEl;
  if (detailsEl) {
    detailsEl.style.height = "";
    detailsEl.style.overflow = "";
    if (detailsEl.classList.contains("is-collapsing")) {
      detailsEl.classList.remove("is-collapsing", "is-open");
      card.classList.remove("is-expanded");
      card.open = false;
      card._detailsTargetOpen = false;
    } else if (card.open) {
      detailsEl.classList.add("is-open");
      card.classList.add("is-expanded");
      card._detailsTargetOpen = true;
    } else {
      card.classList.remove("is-expanded");
      card._detailsTargetOpen = false;
    }
  } else {
    card.classList.toggle("is-expanded", Boolean(card.open));
  }
  const testChart = card._fields?.testChart;
  if (testChart && typeof testChart.__latencyHoverCleanup === "function") {
    testChart.__latencyHoverCleanup(false);
    card._historySignature = "";
  }
}

function resetRenderMode(mode) {
  state.nodes.forEach((card) => settleCardBeforeMove(card));
  list.replaceChildren();
  state.tagSections = new Map();
  state.renderMode = mode;
}

function renderGroupTabs(groups) {
  if (!groupTabs) return;
  const allGroups = [
    DEFAULT_GROUP,
    ...(state.regionGroupEnabled ? [REGION_GROUP] : []),
    ...groups,
  ];
  const signature = allGroups.join("\n");
  if (state.hasReceivedSnapshot && !allGroups.includes(state.selectedGroup)) {
    applyViewState(
      { selectedGroup: DEFAULT_GROUP },
      { history: "replace", render: false }
    );
  }
  const tabsChanged = state.groupTabSignature !== signature;
  if (tabsChanged) {
    state.groupTabSignature = signature;
    state.groupTabActiveSignature = "";
    groupTabs.replaceChildren();
    allGroups.forEach((group) => {
      const link = document.createElement("a");
      link.className = "group-tab";
      link.dataset.group = group;
      link.href = buildViewURL(group, state.statusFilter);
      link.textContent = formatGroupLabel(group);
      if (group === REGION_GROUP) {
        const regionLabel = t("regionGroupLabel");
        link.title = regionLabel;
        link.setAttribute("aria-label", regionLabel);
      }
      link.addEventListener("click", (event) => {
        if (!shouldHandleLocalNavigation(event)) {
          return;
        }
        event.preventDefault();
        applyViewState({ selectedGroup: group }, { history: "push" });
      });
      groupTabs.appendChild(link);
    });
  }
  const hrefChanged = state.groupTabHrefSignature !== state.statusFilter;
  if (hrefChanged) {
    state.groupTabHrefSignature = state.statusFilter;
  }
  const activeSignature = `${state.selectedGroup}|${state.statusFilter}|${signature}`;
  if (!tabsChanged && !hrefChanged && state.groupTabActiveSignature === activeSignature) {
    return;
  }
  state.groupTabActiveSignature = activeSignature;
  let activeChanged = false;
  let activeButton = null;
  Array.from(groupTabs.querySelectorAll(".group-tab")).forEach((button) => {
    const isActive = button.dataset.group === state.selectedGroup;
    if (button.classList.contains("active") !== isActive) {
      activeChanged = true;
    }
    button.classList.toggle("active", isActive);
    if (isActive) {
      setAttr(button, "aria-current", "page");
      activeButton = button;
    } else if (button.hasAttribute("aria-current")) {
      button.removeAttribute("aria-current");
    }
    if (hrefChanged && button.tagName === "A") {
      setAttr(button, "href", buildViewURL(button.dataset.group || DEFAULT_GROUP, state.statusFilter));
    }
  });
  if (activeChanged && activeButton && typeof activeButton.scrollIntoView === "function") {
    activeButton.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
  if (tabsChanged || activeChanged) {
    updateGroupTabsOverflow();
  }
}

// 独立维护左右溢出态，避免 scrollLeft === 0 时左侧淡化 ALL 标签
function updateGroupTabsOverflow() {
  if (!groupTabs) {
    return;
  }
  const maxScroll = Math.max(0, groupTabs.scrollWidth - groupTabs.clientWidth);
  groupTabs.classList.toggle("can-scroll-left", groupTabs.scrollLeft > 2);
  groupTabs.classList.toggle("can-scroll-right", maxScroll - groupTabs.scrollLeft > 2);
}

function filterNodesByGroup(nodes, group) {

  if (!group || group === DEFAULT_GROUP) {
    return nodes.filter((node) => node?.hidden_from_all !== true);
  }
  if (group === REGION_GROUP) {
    return nodes.filter((node) => node?.hidden_from_cr !== true);
  }
  return nodes.filter((node) => getGroupSelections(node, group).length > 0);
}

function filterNodesByStatus(nodes, status) {
  if (status === "online") {
    return nodes.filter((node) => resolveNodeStatus(node) !== "offline");
  }
  if (status === "offline") {
    return nodes.filter((node) => resolveNodeStatus(node) === "offline");
  }
  return nodes;
}

function formatGroupLabel(groupPath) {
  if (!groupPath || groupPath === DEFAULT_GROUP) return t("all");
  const parts = String(groupPath).split("/").filter(Boolean);
  return parts[parts.length - 1] || groupPath;
}

function normalizeTagList(tags) {
  const seen = new Set();
  const list = [];
  (tags || []).forEach((tag) => {
    const value = String(tag || "").trim();
    if (!value || value === DEFAULT_GROUP) {
      return;
    }
    if (seen.has(value)) return;
    seen.add(value);
    list.push(value);
  });
  return list;
}

/* P-04 第 5 条：网络信息卡小指标块的箭头（SF Symbols 风格 arrow.up / arrow.down） */
const NET_ARROW_UP_MARKUP =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 19V5"></path><path d="m5 12 7-7 7 7"></path></svg>';
const NET_ARROW_DOWN_MARKUP =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 5v14"></path><path d="m19 12-7 7-7-7"></path></svg>';

function splitNetValueText(value) {
  const text = String(value || "");
  const spaceIndex = text.indexOf(" ");
  if (spaceIndex < 0) {
    return { num: text, unit: "" };
  }
  return { num: text.slice(0, spaceIndex), unit: text.slice(spaceIndex + 1) };
}

function createNetStatItem(direction) {
  const item = document.createElement("span");
  item.className = "stat-net-item";

  const arrowEl = document.createElement("span");
  arrowEl.className = `stat-net-arrow ${direction}`;
  arrowEl.setAttribute("aria-hidden", "true");
  arrowEl.replaceChildren(
    parseMarkup(direction === "up" ? NET_ARROW_UP_MARKUP : NET_ARROW_DOWN_MARKUP)
  );

  const numEl = document.createElement("span");
  numEl.className = "num";
  numEl.textContent = "--";

  const unitEl = document.createElement("span");
  unitEl.className = "stat-net-unit";
  unitEl.hidden = true;

  item.append(arrowEl, numEl, unitEl);
  return { root: item, num: numEl, unit: unitEl };
}

function ensureNetStatNodes(container) {
  if (!container) return null;
  if (container.__cmNetNodes) {
    return container.__cmNetNodes;
  }
  const labelEl = document.createElement("span");
  labelEl.className = "stat-net-label";

  const pairEl = document.createElement("span");
  pairEl.className = "stat-net-pair";
  const up = createNetStatItem("up");
  const down = createNetStatItem("down");
  pairEl.append(up.root, down.root);
  container.replaceChildren(labelEl, pairEl);

  const nodes = { label: labelEl, up, down };
  container.__cmNetNodes = nodes;
  return nodes;
}

function patchNetStatBlock(container, label, upText, downText) {
  const nodes = ensureNetStatNodes(container);
  if (!nodes) return;
  setText(nodes.label, label);
  const patchSide = (side, arrowText, value) => {
    if (!side) return;
    const { num, unit } = splitNetValueText(value);
    setText(side.num, num);
    setText(side.unit, unit);
    side.unit.hidden = !unit;
    const title = `${arrowText} ${value}`;
    if (side.root.title !== title) {
      side.root.title = title;
    }
  };
  patchSide(nodes.up, "↑", upText);
  patchSide(nodes.down, "↓", downText);
}

function updateStats(nodes) {
  let online = 0;
  let totalUpRate = 0;
  let totalDownRate = 0;
  let totalUp = 0;
  let totalDown = 0;

  nodes.forEach((node) => {
    const network = node.stats?.network || {};
    if (resolveNodeStatus(node) !== "offline") {
      online += 1;
      totalUpRate += Number(network.tx_bytes_per_sec || 0);
      totalDownRate += Number(network.rx_bytes_per_sec || 0);
    }
    totalUp += Number(network.bytes_sent || 0);
    totalDown += Number(network.bytes_recv || 0);
  });

  const total = nodes.length;
  const offline = total - online;
  setText(statTotal, String(total));
  setText(statOnline, String(online));
  setText(statOffline, String(offline));
  if (statOnlineTotal) {
    setText(statOnlineTotal, `/ ${total}`);
  }

  // S6（0.1.1 裁定）：健康度色温 —— 存在离线即 degraded。
  const health = offline > 0 ? "degraded" : "ok";
  if (document.documentElement.dataset.health !== health) {
    document.documentElement.dataset.health = health;
  }

  // 就地更新文本节点，消除每秒两次 DOMParser 解析与 SVG 重建
  patchNetStatBlock(statNetUsage, t("netTotal"), formatBytes(totalUp), formatBytes(totalDown));
  patchNetStatBlock(statNetRate, t("netRate"), formatRate(totalUpRate), formatRate(totalDownRate));
}

function upsertRenderedCard(container, node, id, animationIndex, targetIndex = -1) {
  let card = state.nodes.get(id);
  const wasConnected = Boolean(card && card.isConnected);
  if (!card) {
    card = createCard();
    state.nodes.set(id, card);
    // M-02：入场编排 —— 仅前 12 张以 40ms 间隔入场（--dur-4 见 CSS），
    // 其余直接显示。语言切换重建时跳过入场重播。只认 rise 入场动画，避免后代动画误清
    if (MOTION_ALLOWED.matches && !document.hidden && !state.skipNextIntroAnimation && animationIndex < NODE_INTRO_MAX) {
      card.classList.add("animate");
      card.style.animationDelay = `${animationIndex * NODE_INTRO_STAGGER_MS}ms`;
      const onIntroDone = (event) => {
        if (event.target !== card || event.animationName !== "rise") {
          return;
        }
        card.classList.remove("animate");
        card.style.animationDelay = "";
        card.removeEventListener("animationend", onIntroDone);
        card.removeEventListener("animationcancel", onIntroDone);
      };
      card.addEventListener("animationend", onIntroDone);
      card.addEventListener("animationcancel", onIntroDone);
    }
  }
  if (state.pendingExpandedNodeIds && state.pendingExpandedNodeIds.has(id)) {
    state.pendingExpandedNodeIds.delete(id);
    card._skipToggleAnimationOnce = true;
    card._detailsTargetOpen = true;
    card.classList.remove("is-animating");
    card.classList.add("is-expanded");
    card.open = true;
    if (card._fields?.detailsEl) {
      card._fields.detailsEl.classList.remove("is-collapsing");
      card._fields.detailsEl.classList.add("is-open");
      card._fields.detailsEl.style.height = "";
      card._fields.detailsEl.style.overflow = "";
    }
  }
  let wasSettled = false;
  if (targetIndex >= 0) {
    const current = container.children[targetIndex];
    if (current !== card) {
      if (card._detailsAnim || card._detailsInnerAnim || card._detailsCascadeAnim) {
        settleCardBeforeMove(card);
        wasSettled = true;
      }
      container.insertBefore(card, current || null);
    }
  } else if (card.parentElement !== container) {
    if (card._detailsAnim || card._detailsInnerAnim || card._detailsCascadeAnim) {
      settleCardBeforeMove(card);
      wasSettled = true;
    }
    container.appendChild(card);
  }
  const historySig = latestHistoryAtForNode(id);
  if (
    !(
      wasConnected &&
      !wasSettled &&
      state.renderedNode.get(id) === node &&
      state.renderedHistorySig.get(id) === historySig
    )
  ) {
    updateCard(card, node, id);
    state.renderedNode.set(id, node);
    state.renderedHistorySig.set(id, historySig);
  }
  return card;
}

function renderFlatList(nodes) {
  const activeIds = new Set();
  const items = nodes.map((node, index) => {
    const id = resolveDisplayNodeId(node, `node-flat-${index}`);
    activeIds.add(id);
    return { node, id, index };
  });
  cleanupInactive(activeIds);
  items.forEach(({ node, id, index }) => {
    upsertRenderedCard(list, node, id, index, index);
  });
}

function renderTagSections(nodes, group) {
  const activeIds = new Set();
  const activeTags = new Set();
  const sections = groupNodesByTag(nodes, group).map((section, sectionIndex) => {
    activeTags.add(section.tag);
    const sectionIds = new Set();
    const items = section.nodes.map((node, index) => {
      const id = resolveDisplayNodeId(
        node,
        `node-${sectionIndex}-${index}`
      );
      activeIds.add(id);
      sectionIds.add(id);
      return { node, id, index };
    });
    return {
      tag: section.tag,
      items,
      sectionIds,
    };
  });

  cleanupInactive(activeIds);
  cleanupTagSections(activeTags);

  sections.forEach((section, sectionIndex) => {
    const entry = ensureTagSection(section.tag, sectionIndex, group);
    setText(entry.count, `(${section.items.length})`);
    Array.from(entry.list.children).forEach((child) => {
      if (!section.sectionIds.has(child._nodeId)) {
        if (child._detailsAnim || child._detailsInnerAnim || child._detailsCascadeAnim) {
          settleCardBeforeMove(child);
        }
        child.remove();
      }
    });
    section.items.forEach(({ node, id, index }) => {
      upsertRenderedCard(entry.list, node, id, sectionIndex + index, index);
    });
    const currentSection = list.children[sectionIndex];
    if (currentSection !== entry.wrapper) {
      list.insertBefore(entry.wrapper, currentSection || null);
    }
  });
}

function ensureTagSection(tag, index, group = "") {
  let entry = state.tagSections.get(tag);
  if (!entry) {
    const wrapper = document.createElement("div");
    wrapper.className = "tag-section";

    const header = document.createElement("div");
    header.className = "tag-header";
    const dot = document.createElement("span");
    dot.className = "tag-dot";
    const name = document.createElement("span");
    name.className = "tag-name";
    const count = document.createElement("span");
    count.className = "tag-count";
    header.appendChild(dot);
    header.appendChild(name);
    header.appendChild(count);
    wrapper.appendChild(header);

    const list = document.createElement("div");
    list.className = "tag-list";
    wrapper.appendChild(list);

    entry = {
      wrapper,
      list,
      dot,
      name,
      count,
    };
    state.tagSections.set(tag, entry);
  }
  const color = tagColor(tag, index);
  if (entry.dot.__cmColor !== color) {
    entry.dot.__cmColor = color;
    entry.dot.style.background = color;
  }
  setText(
    entry.name,
    group === REGION_GROUP && tag !== t("unconfigured") ? regionDisplayName(tag) : tag
  );
  return entry;
}

function cleanupTagSections(activeTags) {
  for (const [tag, entry] of state.tagSections.entries()) {
    if (!activeTags.has(tag)) {
      entry.wrapper.remove();
      state.tagSections.delete(tag);
    }
  }
}

function releaseCardResources(card) {
  card?._fields?.testChart?.__latencyHoverCleanup?.();
  card?._cleanupPrefetch?.();
  if (card?._prefetchTimer) {
    window.clearTimeout(card._prefetchTimer);
    card._prefetchTimer = null;
  }
  if (card?._chartResizeRaf) {
    window.cancelAnimationFrame(card._chartResizeRaf);
    card._chartResizeRaf = 0;
  }
  if (card?._chartResizeObserver) {
    card._chartResizeObserver.disconnect();
    card._chartResizeObserver = null;
  }
  if (card?._detailsAnim) {
    card._detailsAnim.onfinish = null;
    card._detailsAnim.cancel();
    card._detailsAnim = null;
  }
  if (card?._detailsInnerAnim) {
    card._detailsInnerAnim.onfinish = null;
    card._detailsInnerAnim.cancel();
    card._detailsInnerAnim = null;
  }
  if (card?._detailsCascadeAnim) {
    card._detailsCascadeAnim.onfinish = null;
    card._detailsCascadeAnim.cancel();
    card._detailsCascadeAnim = null;
  }
  if (card) {
    card.classList.remove("is-animating", "is-expanded");
    card._springState = null;
    card._detailsAnimIsSettle = false;
    card._detailsTargetOpen = false;
    card._detailsFullHeight = 0;
    card._handledOpenInClick = false;
    card._handledCloseInAnim = false;
    card._pendingHistoryRefresh = false;
    card._pendingHistoryForce = false;
    card._pendingChartResize = false;
  }
}

function cleanupInactive(activeIds) {
  for (const [id, card] of state.nodes.entries()) {
    if (!activeIds.has(id)) {
      releaseCardResources(card);
      card.remove();
      state.nodes.delete(id);
      state.renderedNode.delete(id);
      state.renderedHistorySig.delete(id);
    }
  }
}

function groupNodesByTag(nodes, group) {
  const groups = new Map();
  nodes.forEach((node) => {
    const matches = getGroupSelections(node, group);
    let primary = t("unconfigured");
    for (const match of matches) {
      if (match.tag) {
        primary = match.tag;
        break;
      }
    }
    if (!groups.has(primary)) {
      groups.set(primary, []);
    }
    groups.get(primary).push(node);
  });
  const sorted = Array.from(groups.entries())
    .map(([tag, list]) => ({ tag, nodes: list }))
    .sort(tagSectionOrderComparator(group));
  return sorted;
}

// F1（第 4 轮）：标签分区的排序规则——
//  1. 分组树里配置过的标签按树内顺序排前；
//  2. 不在树里的标签排在树内标签之后，按 localeCompare；
//  3. 「未配置」始终最后；
//  4. 地区分组（C&R）没有树，保持字母序。
function tagSectionOrderComparator(group) {
  const unconfigured = t("unconfigured");
  const treeOrder =
    group === REGION_GROUP ? null : state.groupTagOrder.get(group) || null;
  const orderIndex = new Map();
  if (treeOrder) {
    treeOrder.forEach((tag, index) => {
      if (!orderIndex.has(tag)) orderIndex.set(tag, index);
    });
  }
  return (a, b) => {
    if (a.tag === unconfigured) return 1;
    if (b.tag === unconfigured) return -1;
    if (orderIndex.size > 0) {
      const aInTree = orderIndex.has(a.tag);
      const bInTree = orderIndex.has(b.tag);
      if (aInTree && bInTree) {
        return orderIndex.get(a.tag) - orderIndex.get(b.tag);
      }
      if (aInTree !== bInTree) {
        return aInTree ? -1 : 1;
      }
    }
    return a.tag.localeCompare(b.tag, publicLocale === "en-US" ? "en" : "zh-Hans-CN");
  };
}

function summaryMetricsHTML() {
  const items = [
    { key: "cpu", label: "CPU", boxClass: " cpu" },
    { key: "mem", label: t("memory"), boxClass: "" },
    { key: "disk", label: t("disk"), boxClass: "" },
    { key: "net", label: t("network"), boxClass: "" },
  ];
  return items
    .map(
      (item) => `
        <div class="summary-metric${item.boxClass}">
          <div class="summary-inline">
            <span class="summary-label">${escapeHTML(item.label)}</span>
            <span class="summary-text" data-field="${item.key}-meta">${
              item.key === "net"
                ? '<span data-field="net-tx">--</span><span class="summary-net-sep" aria-hidden="true"> · </span><span data-field="net-rx">--</span>'
                : "--"
            }</span>
            <span class="summary-value" data-field="${item.key}-summary">--</span>
          </div>
          <div class="summary-bar-line">
            <div class="summary-bar">
              <span class="summary-fill ${item.key}" data-field="${item.key}-mini"></span>
            </div>
          </div>
        </div>`
    )
    .join("");
}

function detailInfoRowsHTML() {
  // E-06（0.1.2）：纯数值字段的 <strong> 加 class="num" 走等宽数字字体；
  // 状态、地区、系统、架构、CPU、GPU 等文本字段保持 UI 字体。
  // P-09（0.1.2）：字段按「状态 / 硬件 / 网络」分组重排并插入组标题，
  // 只调整顺序与层级，所有 data-field 属性与 fields.* 引用保持不变。
  const groups = [
    {
      titleKey: "detailGroupStatus",
      rows: [
        ["status", "detail-status"],
        ["firstReport", "detail-first", "num"],
        ["lastReport", "detail-last", "num"],
      ],
    },
    {
      titleKey: "detailGroupHardware",
      rows: [
        ["arch", "detail-arch"],
        ["os", "detail-os"],
        ["virtualization", "detail-virt"],
        ["CPU", "detail-cpu", "raw"],
        // 负载属于主机硬件指标，紧跟 CPU；原先放在网络分组下（只调顺序，data-field 不变）。
        ["load", "detail-load", "num"],
        ["gpu", "detail-gpu", "num"],
        ["memory", "detail-mem", "num"],
        ["disk", "detail-disk", "num"],
      ],
    },
    {
      titleKey: "detailGroupNetwork",
      rows: [
        ["region", "detail-region"],
        ["uploadTotal", "detail-upload", "num"],
        ["downloadTotal", "detail-download", "num"],
      ],
      extraHTML: `
        <div class="info-row" data-field="detail-traffic-row" hidden>
          <span class="info-row-head">
            <span data-field="detail-traffic-label">${escapeHTML(t("cycleTraffic"))}</span>
            <em class="traffic-mode-tag" data-field="detail-traffic-mode"></em>
          </span>
          <strong class="num" data-field="detail-traffic">--</strong>
        </div>`,
    },
  ];

  const rowHTML = ([labelKey, field, flag]) => {
    const chevron =
      field === "detail-disk" || field === "detail-gpu"
        ? '<svg class="info-row-chevron" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 3.5L10.5 8L6 12.5"></path></svg>'
        : "";
    return `<div class="info-row"><span>${escapeHTML(flag === "raw" ? labelKey : t(labelKey))}${chevron}</span><strong data-field="${escapeHTML(field)}"${
      flag === "num" ? ' class="num"' : ""
    }>--</strong></div>`;
  };

  return groups
    .map(
      (group) => `
        <div class="detail-group">
          <div class="detail-group-title">${escapeHTML(t(group.titleKey))}</div>
          <div class="detail-group-grid">${group.rows.map(rowHTML).join("")}${group.extraHTML || ""}</div>
        </div>`
    )
    .join("");
}

const sharedMarkupTemplate = document.createElement("template");

function parseMarkup(markup) {
  sharedMarkupTemplate.innerHTML = markup;
  const fragment = document.createDocumentFragment();
  const { content } = sharedMarkupTemplate;
  while (content.firstChild) {
    fragment.appendChild(content.firstChild);
  }
  return fragment;
}

function createCard() {
  const card = document.createElement("details");
  card.className = "node-card";
  card.replaceChildren(parseMarkup(`
    <summary class="node-summary">
      <div class="node-summary-left">
        <div class="node-title">
          <span class="node-name" data-field="name"></span>
        </div>
        <div class="node-meta">
          <span class="node-meta-text" data-field="meta"></span>
          <span class="node-meta-text node-meta-gpu is-gpu-line" data-field="gpu-meta"><span class="gpu-badge"></span><span class="gpu-meta-text" data-field="gpu-meta-text"></span></span>
        </div>
      </div>
      <div class="node-summary-metrics">${summaryMetricsHTML()}</div>
      <div class="node-summary-right">
        <div class="summary-right-line" data-field="summary-uptime"><span class="uptime-label"></span><span class="num"></span></div>
        <div class="summary-right-line" data-field="summary-tests"></div>
      </div>
    </summary>
    <div class="node-details">
      <div class="node-details-inner">
        <div class="detail-info">${detailInfoRowsHTML()}</div>
        <div class="network-section">
        <div class="network-chart">
          <div class="network-chart-toolbar">
            <div class="network-controls">
              <div class="clip-control">
                <span class="clip-control-label">${escapeHTML(t("clip"))}</span>
                <button
                  type="button"
                  role="switch"
                  aria-checked="false"
                  class="clip-toggle"
                  data-field="test-clip"
                  aria-label="${escapeHTML(t("clipToggle"))}"
                >
                  <span class="clip-toggle-track">
                    <span class="clip-toggle-thumb"></span>
                  </span>
                </button>
              </div>
            </div>
            <div class="network-range" data-field="test-range"></div>
          </div>
          <div class="network-canvas" data-field="test-chart"></div>
          <div class="network-crosshair" data-field="test-crosshair"></div>
          <div class="network-tooltip" data-field="test-tooltip"></div>
        </div>
        <div class="network-cards" data-field="test-cards"></div>
      </div>
      <!-- P-04（第 5 轮）：删除底部「已运行」（与详情「运行时间」重复），保留「更新」 -->
      <div class="footer">
        <div data-field="last-seen"><span class="last-seen-label"></span><span class="num"></span></div>
      </div>
      </div>
    </div>
  `));

  const fields = {};
  card.querySelectorAll("[data-field]").forEach((el) => {
    fields[
      el.dataset.field
        .split("-")
        .map((part, idx) =>
          idx === 0
            ? part
            : part === "os" || part === "cpu" || part === "gpu"
              ? part.toUpperCase()
              : part.charAt(0).toUpperCase() + part.slice(1)
        )
        .join("")
    ] = el;
  });
  fields.networkSection = card.querySelector(".network-section");
  fields.gpuMetaBadge = card.querySelector(".gpu-badge");
  fields.detailsEl = card.querySelector(".node-details");
  fields.detailsInnerEl = card.querySelector(".node-details-inner");
  fields.lastSeenLabel = fields.lastSeen?.querySelector(".last-seen-label") || null;
  fields.lastSeenNum = fields.lastSeen?.querySelector(".num") || null;
  fields.summaryUptimeLabel = fields.summaryUptime?.querySelector(".uptime-label") || null;
  fields.summaryUptimeNum = fields.summaryUptime?.querySelector(".num") || null;
  fields.detailDiskRow = fields.detailDisk?.closest(".info-row") || null;
  fields.detailGPURow = fields.detailGPU?.closest(".info-row") || null;

  bindInteractiveDetailRow(fields.detailDiskRow, () => card._nodeId, diskModalController.open);
  bindInteractiveDetailRow(fields.detailGPURow, () => card._nodeId, gpuModalController.open);

  const clipLabel = card.querySelector(".clip-control-label");
  if (clipLabel && fields.testClip) {
    clipLabel.addEventListener("click", () => {
      if (!fields.testClip.disabled) {
        fields.testClip.click();
      }
    });
  }

  fields.rangeButtons = new Map();
  RANGE_OPTIONS.forEach((item) => {
    const button = document.createElement("button");
    const isDefault = item.key === DEFAULT_TEST_RANGE_KEY;
    button.type = "button";
    button.className = isDefault ? "range-btn active" : "range-btn";
    button.dataset.range = item.key;
    button.setAttribute("aria-pressed", isDefault ? "true" : "false");
    button.textContent = item.label;
    button.addEventListener("click", () => {
      const current = state.testRange.get(card._nodeId) || DEFAULT_TEST_RANGE_KEY;
      if (current === item.key) return;
      state.testRange.set(card._nodeId, item.key);
      if (fields.testChart) {
        fields.testChart.__latencyLastPointer = null;
      }
      updateNetworkTests(
        fields,
        card._lastNode,
        Array.isArray(fields._tests) ? fields._tests : [],
        card._nodeId
      );
      if (card._lastNode && card._nodeId) {
        card._historySignature = buildCardHistorySignature(card._lastNode, card._nodeId);
      }
    });
    fields.rangeButtons.set(item.key, button);
    fields.testRange.appendChild(button);
  });

  card._fields = fields;
  card._historySignature = "";
  card._detailsAnim = null;
  card._detailsInnerAnim = null;
  card._detailsCascadeAnim = null;
  card._springState = null;
  card._detailsAnimIsSettle = false;
  card._detailsTargetOpen = false;
  card._detailsFullHeight = 0;
  card._handledOpenInClick = false;
  card._handledCloseInAnim = false;
  card._pendingHistoryRefresh = false;
  card._pendingHistoryForce = false;
  card._pendingChartResize = false;
  card._chartResizeRaf = 0;
  card._prefetchTimer = null;
  const detailsEl = fields.detailsEl;
  const summaryEl = card.querySelector(".node-summary");
  if (typeof ResizeObserver === "function" && fields.testChart) {
    let lastChartWidth = 0;
    const ro = new ResizeObserver((entries) => {
      const nextWidth = Math.round(entries[0]?.contentRect?.width || 0);
      if (!card.open || nextWidth <= 0 || detailsEl?.classList.contains("is-collapsing")) {
        return;
      }
      const renderedWidth = Number(fields.testChart.__renderedWidth || 0);
      if (renderedWidth > 0 && Math.abs(nextWidth - renderedWidth) < 4) {
        lastChartWidth = nextWidth;
        return;
      }
      // 加载/空态尚未按像素宽度绘制 SVG，从 0 -> W 展开时仅同步基准宽度，避免首帧 rAF 多余重绘
      if (renderedWidth <= 0 && !fields.testChart.querySelector(".latency-chart-svg")) {
        lastChartWidth = nextWidth;
        return;
      }
      if (Math.abs(nextWidth - lastChartWidth) < 4) {
        return;
      }
      lastChartWidth = nextWidth;
      if (card._detailsAnim) {
        card._pendingChartResize = true;
        return;
      }
      if (card._chartResizeRaf) window.cancelAnimationFrame(card._chartResizeRaf);
      card._chartResizeRaf = window.requestAnimationFrame(() => {
        card._chartResizeRaf = 0;
        if (
          !card.open ||
          !card._nodeId ||
          !card._fields ||
          detailsEl?.classList.contains("is-collapsing")
        ) {
          return;
        }
        if (card._detailsAnim) {
          card._pendingChartResize = true;
          return;
        }
        const currentRendered = Number(fields.testChart?.__renderedWidth || 0);
        if (currentRendered > 0 && Math.abs(lastChartWidth - currentRendered) < 4) {
          return;
        }
        updateNetworkTests(
          card._fields,
          card._lastNode,
          Array.isArray(card._fields._tests) ? card._fields._tests : [],
          card._nodeId,
          { chartWidth: lastChartWidth }
        );
        if (card._lastNode) {
          card._historySignature = buildCardHistorySignature(card._lastNode, card._nodeId);
        }
      });
    });
    ro.observe(fields.testChart);
    card._chartResizeObserver = ro;
  }

  function cancelPendingChartResizeRaf() {
    if (card._chartResizeRaf) {
      window.cancelAnimationFrame(card._chartResizeRaf);
      card._chartResizeRaf = 0;
    }
  }

  function clearPendingExpandUpdates({ foldForceIntoSignature = false } = {}) {
    if (foldForceIntoSignature && card._pendingHistoryForce) {
      card._historySignature = "";
    }
    card._pendingHistoryRefresh = false;
    card._pendingHistoryForce = false;
    card._pendingChartResize = false;
  }

  // Apple Fluid Interface 临界阻尼弹簧 + 分层非对称内容编排：
  // 每次点击 0ms 响应；中途打断直接按解析公式采样 (h0, v0, op0, y0)（零回流），
  // 保留动量并无缝转向目标高度；展开带微缝延迟淡入与图表级联，收起前 52% 快速溶出。
  function cancelCascadeAnim() {
    const cascade = card._detailsCascadeAnim;
    if (!cascade) return;
    card._detailsCascadeAnim = null;
    cascade.onfinish = null;
    cascade.cancel();
  }

  function stopDetailsAnimation() {
    const anim = card._detailsAnim;
    const innerAnim = card._detailsInnerAnim;
    card.classList.remove("is-animating");
    card._detailsAnim = null;
    card._detailsInnerAnim = null;
    card._springState = null;
    card._detailsAnimIsSettle = false;
    if (anim) {
      anim.onfinish = null;
      anim.cancel(); // 释放 fill，高度回落到 CSS（auto / 0）
    }
    if (innerAnim) {
      innerAnim.onfinish = null;
      innerAnim.cancel();
    }
    cancelCascadeAnim();
  }

  function runDetailsSpring({
    from,
    to,
    velocity = 0,
    startOpacity,
    startShiftY,
    targetOpen,
    isSettle = false,
    fromClosedRest = false,
    runCascade = false,
    originMs,
  }) {
    const config = isSettle
      ? DETAILS_SPRING_SETTLE
      : targetOpen
        ? DETAILS_SPRING_EXPAND
        : DETAILS_SPRING_COLLAPSE;
    const spring = solveCriticallyDampedSpring({
      from,
      to,
      velocity,
      omega: config.omega,
      durationMs: config.durationMs,
      steps: config.steps,
    });

    const prevAnim = card._detailsAnim;
    const prevInnerAnim = card._detailsInnerAnim;
    if (prevAnim) {
      prevAnim.onfinish = null;
    }
    if (prevInnerAnim) {
      prevInnerAnim.onfinish = null;
    }

    detailsEl.style.overflow = "hidden";
    card.classList.add("is-animating");
    card._detailsTargetOpen = Boolean(targetOpen);
    card._detailsAnimIsSettle = Boolean(isSettle);

    const anim = detailsEl.animate(spring.keyframes, {
      duration: spring.durationMs,
      easing: "linear",
      fill: "both",
    });
    alignAnimationStart(anim, originMs);

    let innerAnim = null;
    let evalOpacity = () => (targetOpen ? 1 : 0);
    let evalShiftY = () => (targetOpen ? 0 : -8);

    if (!isSettle && fields.detailsInnerEl) {
      const choreography = buildDetailsInnerChoreography({
        targetOpen,
        fromClosedRest,
        startOpacity,
        startShiftY,
        omega: config.omega,
        durationMs: spring.durationMs,
        steps: config.steps,
      });
      evalOpacity = choreography.evalOpacity;
      evalShiftY = choreography.evalShiftY;
      innerAnim = fields.detailsInnerEl.animate(choreography.keyframes, {
        duration: spring.durationMs,
        easing: "linear",
        fill: "both",
      });
      if (typeof anim.startTime === "number") {
        innerAnim.startTime = anim.startTime;
      } else {
        alignAnimationStart(innerAnim, originMs);
      }
    }

    // 新 WAAPI 接管后再取消旧实例，确保中途打断不回落 CSS 闪动
    if (prevAnim) {
      prevAnim.cancel();
    }
    if (prevInnerAnim) {
      prevInnerAnim.cancel();
    }

    if (runCascade && fields.networkSection) {
      cancelCascadeAnim();
      const cascade = fields.networkSection.animate(
        [
          { opacity: 0, transform: "translate3d(0, -6px, 0)" },
          { opacity: 1, transform: "translate3d(0, 0, 0)" },
        ],
        {
          delay: 32,
          duration: 280,
          easing: "cubic-bezier(0.32, 0.72, 0, 1)",
          fill: "both",
        }
      );
      if (typeof anim.startTime === "number") {
        cascade.startTime = anim.startTime;
      } else {
        alignAnimationStart(cascade, originMs);
      }
      card._detailsCascadeAnim = cascade;
      cascade.onfinish = () => {
        if (card._detailsCascadeAnim !== cascade) return;
        card._detailsCascadeAnim = null;
        cascade.cancel();
      };
    }

    card._detailsAnim = anim;
    card._detailsInnerAnim = innerAnim;
    card._springState = {
      evalHeight: spring.evalHeight,
      evalVelocity: spring.evalVelocity,
      evalOpacity,
      evalShiftY,
      startMs: typeof anim.startTime === "number" ? anim.startTime : originMs,
      durationMs: spring.durationMs,
      targetHeight: to,
      anim,
    };

    anim.onfinish = () => {
      if (card._detailsAnim !== anim) return;
      const finishedOpen = Boolean(card._detailsTargetOpen);
      const finishedSettle = Boolean(card._detailsAnimIsSettle);
      card._detailsAnim = null;
      card._detailsInnerAnim = null;
      card._springState = null;
      card._detailsAnimIsSettle = false;
      card.classList.remove("is-animating");

      if (!finishedOpen) {
        card.classList.remove("is-expanded");
        detailsEl.classList.remove("is-collapsing", "is-open");
        detailsEl.style.height = "";
        detailsEl.style.overflow = "";
        if (card.open) {
          card._handledCloseInAnim = true;
          card.open = false;
        }
        anim.cancel();
        if (innerAnim) {
          innerAnim.cancel();
        }
        cancelCascadeAnim();
        return;
      }

      card.classList.add("is-expanded");
      detailsEl.style.height = "";
      detailsEl.style.overflow = "";
      anim.cancel();
      if (innerAnim) {
        innerAnim.cancel();
      }
      cancelCascadeAnim();

      flushDeferredExpandUpdates();
      if (finishedSettle) {
        return;
      }
      if (!card.open || !card.isConnected || detailsEl.classList.contains("is-collapsing")) {
        return;
      }
      // 动画期间内容可能变高（探测历史异步到达、节点数据更新或窗口缩放）：
      // 仅在自然高度变化超过 1px 时接一段 220ms 临界阻尼弹簧补间，避免结束瞬间跳一截
      const natural = detailsEl.getBoundingClientRect().height;
      card._detailsFullHeight = natural;
      if (Math.abs(natural - to) > 1) {
        startSettleDetailsAnimation(to, natural, performance.now());
      }
    };
  }

  function startSettleDetailsAnimation(fromHeight, toHeight, originMs) {
    if (Math.abs(toHeight - fromHeight) < 0.5) {
      detailsEl.style.height = "";
      detailsEl.style.overflow = "";
      flushDeferredExpandUpdates();
      return;
    }
    card.classList.add("is-expanded");
    runDetailsSpring({
      from: fromHeight,
      to: toHeight,
      velocity: 0,
      startOpacity: 1,
      startShiftY: 0,
      targetOpen: true,
      isSettle: true,
      fromClosedRest: false,
      runCascade: false,
      originMs,
    });
  }

  function flushDeferredExpandUpdates() {
    if (!card.open || !card.isConnected || detailsEl.classList.contains("is-collapsing")) {
      clearPendingExpandUpdates({ foldForceIntoSignature: true });
      return;
    }
    if (card._detailsDirty && card._lastNode) {
      updateCardDetailFields(card, card._lastNode);
      card._detailsDirty = false;
    }
    const pendingRefresh = Boolean(card._pendingHistoryRefresh);
    const pendingForce = Boolean(card._pendingHistoryForce);
    const pendingResize = Boolean(card._pendingChartResize);
    clearPendingExpandUpdates();

    if (card._lastNode && card._nodeId) {
      const nextSig = buildCardHistorySignature(card._lastNode, card._nodeId);
      let needsRender =
        pendingForce || pendingRefresh || card._historySignature !== nextSig;
      let nextChartWidth = 0;
      if (!needsRender && pendingResize && fields.testChart) {
        const renderedWidth = Number(fields.testChart.__renderedWidth || 0);
        nextChartWidth = Math.round(fields.testChart.clientWidth);
        if (
          nextChartWidth > 0 &&
          (renderedWidth <= 0 || Math.abs(nextChartWidth - renderedWidth) >= 4) &&
          fields.testChart.querySelector(".latency-chart-svg")
        ) {
          needsRender = true;
        }
      }
      if (needsRender) {
        if (pendingForce) {
          card._historySignature = "";
        }
        renderCardDetails(
          card,
          card._lastNode,
          card._nodeId,
          nextChartWidth > 0 ? { chartWidth: nextChartWidth } : undefined
        );
        card._historySignature = buildCardHistorySignature(card._lastNode, card._nodeId);
      }
    }
  }

  function expandDetailsFromRest(originMs) {
    cancelPendingChartResizeRaf();
    card._handledCloseInAnim = false;
    if (!card.open) {
      card._handledOpenInClick = true;
      card.open = true;
    }
    detailsEl.style.height = "";
    detailsEl.style.overflow = "";
    detailsEl.classList.remove("is-collapsing");
    detailsEl.classList.add("is-open");
    card.classList.add("is-expanded");
    prepareDetailsContent({ deferDataRefresh: true });
    const target = detailsEl.getBoundingClientRect().height;
    card._detailsFullHeight = target;
    card._detailsTargetOpen = true;
    if (target < 0.5) {
      flushDeferredExpandUpdates();
      return;
    }
    runDetailsSpring({
      from: 0,
      to: target,
      velocity: 0,
      startOpacity: 0,
      startShiftY: -10,
      targetOpen: true,
      fromClosedRest: true,
      runCascade: true,
      originMs,
    });
  }

  function collapseDetailsFromRest(originMs) {
    // 先读后写：在修改任何 DOM 类之前读取当前真实高度
    const from = detailsEl.getBoundingClientRect().height;
    card._detailsFullHeight = from;
    hideLatencyChartOverlay(fields);
    cancelPendingChartResizeRaf();
    clearPendingExpandUpdates({ foldForceIntoSignature: true });
    card.classList.remove("is-expanded");
    detailsEl.classList.remove("is-open");
    detailsEl.classList.add("is-collapsing");
    card._detailsTargetOpen = false;
    if (from < 0.5) {
      detailsEl.style.height = "";
      detailsEl.style.overflow = "";
      detailsEl.classList.remove("is-collapsing", "is-open");
      if (card.open) {
        card._handledCloseInAnim = true;
        card.open = false;
      }
      return;
    }
    runDetailsSpring({
      from,
      to: 0,
      velocity: 0,
      startOpacity: 1,
      startShiftY: 0,
      targetOpen: false,
      fromClosedRest: false,
      runCascade: false,
      originMs,
    });
  }

  function interruptDetailsSpring(targetOpen, originMs) {
    const desired = Boolean(targetOpen);
    const sampled = sampleActiveSpringState(card);
    if (!sampled) {
      stopDetailsAnimation();
      if (desired) {
        expandDetailsFromRest(originMs);
      } else {
        collapseDetailsFromRest(originMs);
      }
      return;
    }
    if (desired && card._detailsFullHeight < 0.5) {
      stopDetailsAnimation();
      expandDetailsFromRest(originMs);
      return;
    }

    if (!desired) {
      hideLatencyChartOverlay(fields);
      cancelPendingChartResizeRaf();
      clearPendingExpandUpdates({ foldForceIntoSignature: true });
      card.classList.remove("is-expanded");
      detailsEl.classList.remove("is-open");
      detailsEl.classList.add("is-collapsing");
    } else {
      cancelPendingChartResizeRaf();
      card.classList.add("is-expanded");
      detailsEl.classList.remove("is-collapsing");
      detailsEl.classList.add("is-open");
    }

    const to = desired ? card._detailsFullHeight : 0;
    const fromClosedRest = desired && sampled.height < 1 && sampled.opacity < 0.05;
    runDetailsSpring({
      from: sampled.height,
      to,
      velocity: sampled.velocity,
      startOpacity: sampled.opacity,
      startShiftY: sampled.shiftY,
      targetOpen: desired,
      fromClosedRest,
      runCascade: false,
      originMs,
    });
  }

  function applyToggleTarget(targetOpen, originMs) {
    const desired = Boolean(targetOpen);
    if (card._detailsAnim) {
      if (Boolean(card._detailsTargetOpen) === desired) {
        return;
      }
      interruptDetailsSpring(desired, originMs);
      return;
    }
    if (desired) {
      if (card.open && !detailsEl.classList.contains("is-collapsing")) {
        card.classList.add("is-expanded");
        return;
      }
      expandDetailsFromRest(originMs);
      return;
    }
    if (!card.open) {
      card.classList.remove("is-expanded");
      return;
    }
    collapseDetailsFromRest(originMs);
  }

  // 内容先渲染到位再量目标高度：探测图表来自异步历史，先量会把目标算小
  function prepareDetailsContent({ deferDataRefresh = false } = {}) {
    if (!card._lastNode || !card._nodeId) return;
    if (card._detailsDirty) {
      updateCardDetailFields(card, card._lastNode);
      card._detailsDirty = false;
    }
    const historySignature = buildCardHistorySignature(card._lastNode, card._nodeId);
    let chartWidthChanged = false;
    let currentChartWidth = 0;
    const renderedWidth = Number(fields.testChart?.__renderedWidth || 0);
    if (historySignature === card._historySignature) {
      if (renderedWidth > 0 && fields.testChart) {
        currentChartWidth = Math.round(fields.testChart.clientWidth);
        if (currentChartWidth > 0 && Math.abs(currentChartWidth - renderedWidth) >= 4) {
          chartWidthChanged = true;
        }
      }
      if (!chartWidthChanged) return;
    } else if (
      deferDataRefresh &&
      card._historySignature &&
      renderedWidth > 0 &&
      fields.testChart &&
      extractHistoryLayoutSignature(historySignature) ===
        extractHistoryLayoutSignature(card._historySignature)
    ) {
      const activeRange = normalizeHistoryRangeKey(
        state.testRange.get(card._nodeId) || DEFAULT_TEST_RANGE_KEY
      );
      const isReadyWithData =
        !isNodeHistoryInflight(card._nodeId, activeRange) &&
        !isNodeHistoryFailed(card._nodeId, activeRange) &&
        getNodeHistoryRange(card._nodeId, activeRange).size > 0;
      if (isReadyWithData && fields.testChart.querySelector(".latency-chart-svg")) {
        currentChartWidth = Math.round(fields.testChart.clientWidth);
        if (currentChartWidth > 0 && Math.abs(currentChartWidth - renderedWidth) < 4) {
          // 布局结构一致且已挂载同宽 SVG，仅时序数据更新：跳过点击帧同步重建，展开结束后补绘
          card._pendingHistoryRefresh = true;
          return;
        }
        if (currentChartWidth > 0) {
          chartWidthChanged = true;
        }
      }
    }
    renderCardDetails(
      card,
      card._lastNode,
      card._nodeId,
      chartWidthChanged ? { chartWidth: currentChartWidth } : undefined
    );
    // 在 renderCardDetails 之后重新计算签名，避免请求刚进入 inflight（渲染骨架）却把旧的 "R" 态冻结成签名
    card._historySignature = buildCardHistorySignature(card._lastNode, card._nodeId);
  }

  card.addEventListener("toggle", () => {
    if (!card.open) {
      if (card._handledCloseInAnim) {
        card._handledCloseInAnim = false;
        card.classList.remove("is-expanded");
        return;
      }
      card._detailsTargetOpen = false;
      card.classList.remove("is-expanded");
      hideLatencyChartOverlay(fields);
      cancelPendingChartResizeRaf();
      card._handledOpenInClick = false;
      clearPendingExpandUpdates({ foldForceIntoSignature: true });
      // 关闭分支同时清掉状态类与进行中的动画，
      // 保留 _historySignature 与已渲染图表/容器监听，以便再次展开直接复用
      stopDetailsAnimation();
      if (detailsEl) {
        detailsEl.classList.remove("is-open", "is-collapsing");
        detailsEl.style.height = "";
        detailsEl.style.overflow = "";
      }
      return;
    }
    if (detailsEl?.classList.contains("is-collapsing")) {
      card._handledOpenInClick = false;
      card.classList.remove("is-expanded");
      return;
    }
    if (card._handledOpenInClick) {
      card._handledOpenInClick = false;
      return;
    }
    if (card._skipToggleAnimationOnce) {
      card._skipToggleAnimationOnce = false;
      stopDetailsAnimation();
      card._detailsTargetOpen = true;
      card.classList.add("is-expanded");
      if (detailsEl) {
        detailsEl.classList.remove("is-collapsing");
        detailsEl.style.height = "";
        detailsEl.style.overflow = "";
        detailsEl.classList.add("is-open");
      }
      prepareDetailsContent();
      return;
    }
    // 点击路径已在 click 监听里同步启动了展开动画（toggle 事件晚于 click，
    // 等它才起动画会白等一帧）；只有程序性 card.open=true 才走到这里启动。
    if (card._detailsAnim) return;
    // reduce 或不支持 WAAPI 时不拦点击也不做动画，走原生瞬时切换（CSS 也不在
    // no-preference 外生效）；终态类在这里同步，避免残留 is-collapsing / 内联高度
    if (!detailsMotionEnabled()) {
      stopDetailsAnimation();
      card._detailsTargetOpen = true;
      card.classList.add("is-expanded");
      if (detailsEl) {
        detailsEl.classList.remove("is-collapsing");
        detailsEl.style.height = "";
        detailsEl.style.overflow = "";
        detailsEl.classList.add("is-open");
      }
      prepareDetailsContent();
      return;
    }
    expandDetailsFromRest(performance.now());
  });

  function cancelHistoryPrefetch() {
    if (card._prefetchTimer) {
      window.clearTimeout(card._prefetchTimer);
      card._prefetchTimer = null;
    }
  }

  function scheduleHistoryPrefetch() {
    cancelHistoryPrefetch();
    if (card.open || !card._nodeId || !hasConfiguredNetworkTestPolicy(card._lastNode)) {
      return;
    }
    const rangeKey = normalizeHistoryRangeKey(
      state.testRange.get(card._nodeId) || DEFAULT_TEST_RANGE_KEY
    );
    const requestKey = historyRequestKey(card._nodeId, rangeKey);
    if (
      (state.testHistoryFetched.has(requestKey) && isHistoryFetchMarkerFresh(requestKey)) ||
      isNodeHistoryInflight(card._nodeId, rangeKey) ||
      isNodeHistoryFailed(card._nodeId, rangeKey)
    ) {
      return;
    }
    card._prefetchTimer = window.setTimeout(() => {
      card._prefetchTimer = null;
      if (
        !card.isConnected ||
        card.open ||
        !card._nodeId ||
        !hasConfiguredNetworkTestPolicy(card._lastNode)
      ) {
        return;
      }
      const activeRange = normalizeHistoryRangeKey(
        state.testRange.get(card._nodeId) || DEFAULT_TEST_RANGE_KEY
      );
      const activeReqKey = historyRequestKey(card._nodeId, activeRange);
      if (
        (state.testHistoryFetched.has(activeReqKey) && isHistoryFetchMarkerFresh(activeReqKey)) ||
        isNodeHistoryInflight(card._nodeId, activeRange) ||
        isNodeHistoryFailed(card._nodeId, activeRange)
      ) {
        return;
      }
      void fetchNodeHistory(card._nodeId, activeRange);
    }, 100);
  }

  if (summaryEl) {
    const handleSummaryPointerEnter = (event) => {
      if (event.pointerType === "touch") return;
      scheduleHistoryPrefetch();
    };
    summaryEl.addEventListener("pointerenter", handleSummaryPointerEnter);
    summaryEl.addEventListener("pointerleave", cancelHistoryPrefetch);
    summaryEl.addEventListener("focusin", scheduleHistoryPrefetch);
    summaryEl.addEventListener("focusout", cancelHistoryPrefetch);
    card._cleanupPrefetch = () => {
      cancelHistoryPrefetch();
      summaryEl.removeEventListener("pointerenter", handleSummaryPointerEnter);
      summaryEl.removeEventListener("pointerleave", cancelHistoryPrefetch);
      summaryEl.removeEventListener("focusin", scheduleHistoryPrefetch);
      summaryEl.removeEventListener("focusout", cancelHistoryPrefetch);
    };
    // 0ms 即时响应临界阻尼弹簧展开/收起：
    // 每次点击立刻按奇偶翻转目标态并保速打断，无连击合并延迟；
    // reduce 或不支持 WAAPI 时保留原生瞬时切换。
    summaryEl.addEventListener("click", (event) => {
      cancelHistoryPrefetch();
      if (!detailsMotionEnabled()) {
        if (card._detailsAnim || card._detailsInnerAnim || card._detailsCascadeAnim) {
          const wasCollapsing = Boolean(detailsEl?.classList.contains("is-collapsing"));
          stopDetailsAnimation();
          if (wasCollapsing) {
            detailsEl?.classList.remove("is-collapsing", "is-open");
            if (detailsEl) {
              detailsEl.style.height = "";
              detailsEl.style.overflow = "";
            }
            card.classList.remove("is-expanded");
            card._detailsTargetOpen = false;
            if (card.open) {
              card._handledCloseInAnim = true;
              card.open = false;
            }
          }
        }
        return;
      }
      event.preventDefault();
      const baseOpen = card._detailsAnim
        ? Boolean(card._detailsTargetOpen)
        : Boolean(card.open && !detailsEl.classList.contains("is-collapsing"));
      applyToggleTarget(!baseOpen, performance.now());
    });
  }
  return card;
}

function updateCard(card, node, nodeId) {
  const fields = card._fields;
  const stats = node.stats || {};
  const cpu = stats.cpu || {};
  const mem = stats.memory || {};
  const diskList = stats.disk || [];
  const net = stats.network || {};
  const tests = stats.network_tests || [];

  const displayName = resolveDisplayName(node, stats);
  const flag = flagEmoji(node.region);
  const nameText = `${flag}${displayName}`.trim();
  setText(fields.name, nameText);
  // 名称在卡片内单行截断，完整内容通过 title 保留
  setTitle(fields.name, nameText);

  const statusValue = resolveNodeStatus(node);
  const isOffline = statusValue === "offline";
  // GPU 摘要仅展示占用信息（型号与驱动版本通过点击详情查看）
  const metaText = [stats.os || "--", stats.arch || "--"].join(" ·\u00a0");
  const gpuMetaText = formatGPUSummaryMeta(stats.gpu, isOffline);
  setText(fields.meta, metaText);
  setTitle(fields.meta, metaText);
  // P-06 第 3 条：「GPU」前缀拆成小徽标，占用率与显存接在其后（纯展示拆分）
  const gpuLabel = t("gpu");
  if (gpuMetaText.startsWith(gpuLabel)) {
    setText(fields.gpuMetaBadge, gpuLabel);
    setText(
      fields.gpuMetaText,
      gpuMetaText
        .slice(gpuLabel.length)
        .replace(/^\s*·\s*/, "")
    );
  } else {
    setText(fields.gpuMetaBadge, "");
    setText(fields.gpuMetaText, gpuMetaText);
  }
  setTitle(fields.gpuMeta, gpuMetaText);
  fields.gpuMeta.hidden = !gpuMetaText;

  card.classList.toggle("is-offline", isOffline);
  if (card.dataset.status !== statusValue) {
    card.dataset.status = statusValue;
  }

  const cpuPercent = clamp(cpu.usage_percent || 0);
  setText(fields.cpuSummary, `${cpuPercent.toFixed(0)}%`);
  setBarPercent(fields.cpuMini, cpuPercent);
  setMetricLevel(fields.cpuMini, cpuPercent);

  const memPercent = clamp(mem.used_percent || 0);
  setText(fields.memSummary, `${memPercent.toFixed(0)}%`);
  setBarPercent(fields.memMini, memPercent);
  setMetricLevel(fields.memMini, memPercent);

  const diskAgg = aggregateDisk(diskList);
  const diskPercent = clamp(diskAgg.percent);
  setText(fields.diskSummary, `${diskPercent.toFixed(0)}%`);
  setBarPercent(fields.diskMini, diskPercent);
  setMetricLevel(fields.diskMini, diskPercent);

  const netSpeed =
    Number.isFinite(node.net_speed_mbps) && node.net_speed_mbps > 0
      ? node.net_speed_mbps
      : stats.net_speed_mbps;
  const hasNetSpeed = Number.isFinite(netSpeed) && netSpeed > 0;
  const netPercent = hasNetSpeed && !isOffline ? calcNetPercent(net, netSpeed) : 0;
  setText(fields.netSummary, hasNetSpeed ? `${netPercent.toFixed(0)}%` : "");
  setBarPercent(fields.netMini, hasNetSpeed ? netPercent : 0);
  setMetricLevel(fields.netMini, hasNetSpeed ? netPercent : 0);

  setText(fields.cpuMeta, "");
  const memTotal = Number(mem.total);
  const hasMemTotal = Number.isFinite(memTotal) && memTotal > 0;
  setText(
    fields.memMeta,
    hasMemTotal ? `${formatBytes(mem.used || 0)} / ${formatBytes(memTotal)}` : "--"
  );
  setText(fields.diskMeta, formatDiskMeta(node, stats, diskAgg));
  // 拆分为独立上/下行片段：桌面端由分隔符连接，窄屏隐藏分隔符并按片段换行避免行尾悬空「·」
  const nowrap = (text) => text.replace(/ /g, "\u00a0");
  const txRate = isOffline ? 0 : net.tx_bytes_per_sec;
  const rxRate = isOffline ? 0 : net.rx_bytes_per_sec;
  setText(fields.netTx, nowrap(`↑ ${formatRate(txRate)}`));
  setText(fields.netRx, nowrap(`↓ ${formatRate(rxRate)}`));

  card._nodeId = nodeId;
  card._lastNode = node;

  const uptimeText = formatUptime(stats.uptime_sec || 0);
  applyUptimeFields(fields, node, uptimeText);
  setText(
    fields.summaryTests,
    formatRemainingSummary(node.expire_at || 0, node.auto_renew, node.renew_interval_sec || 0)
  );

  updateTestHistory(nodeId, tests);

  // 折叠卡片与动画中的卡片跳过 14 项详情字段及图表每秒 DOM 写入，展开结束或再次展开时一次性补齐
  const isCollapsing = Boolean(fields.detailsEl?.classList.contains("is-collapsing"));
  const isExpanding = Boolean(card._detailsAnim && !isCollapsing);
  if (!card.open || isCollapsing || isExpanding) {
    card._detailsDirty = true;
    return;
  }

  updateCardDetailFields(card, node);
  card._detailsDirty = false;

  const historySignature = buildCardHistorySignature(node, nodeId);
  if (card._historySignature !== historySignature) {
    renderCardDetails(card, node, nodeId);
    card._historySignature = buildCardHistorySignature(node, nodeId);
  }
}

function setBarPercent(el, percent) {
  if (!el) return;
  const clamped = clamp(percent);
  const ratio = (clamped / 100).toFixed(4);
  if (el.__cmPct !== ratio) {
    el.__cmPct = ratio;
    el.style.setProperty("--pct", ratio);
    el.classList.toggle("is-zero", clamped <= 0);
  }
}

function updateCardDetailFields(card, node) {
  const fields = card._fields;
  const stats = node.stats || {};
  const cpu = stats.cpu || {};
  const mem = stats.memory || {};
  const diskList = stats.disk || [];
  const net = stats.network || {};
  const diskAgg = aggregateDisk(diskList);
  const statusValue = resolveNodeStatus(node);
  const status = statusValue === "offline" ? t("offline") : t("online");

  setText(fields.lastSeenLabel, `${t("updatedPrefix")} `);
  setText(fields.lastSeenNum, formatTime(node.last_seen || 0));
  setDetailText(fields.detailStatus, status);
  setDetailText(fields.detailArch, stats.arch || "--");
  setDetailText(fields.detailOS, stats.os || "--");
  const virtLabel = formatVirtualization(node, stats);
  setDetailText(fields.detailVirt, virtLabel || "--");
  setDetailRowHidden(fields.detailVirt, !virtLabel);
  setDetailText(fields.detailCPU, formatCPUModel(cpu));
  const hasGPU = hasGPUDetails(stats);
  const gpuText = hasGPU ? formatGPUOccupancy(stats.gpu, statusValue === "offline") : "--";
  setDetailText(fields.detailGPU, gpuText);
  fields.detailGPU?.classList.toggle("num", hasGPU && gpuText !== "--" && !containsCJK(gpuText));
  setDetailRowHidden(fields.detailGPU, !hasGPU);
  syncDetailRowInteractivity(
    fields.detailGPURow,
    fields.detailGPU,
    hasGPU,
    t("gpu"),
    t("gpuDetailsOpenHint")
  );
  setDetailText(fields.detailLoad, formatLoad(cpu));
  const memTotal = Number(mem.total);
  const hasMemTotal = Number.isFinite(memTotal) && memTotal > 0;
  setDetailText(
    fields.detailMem,
    hasMemTotal ? `${formatBytes(mem.used || 0)} / ${formatBytes(memTotal)}` : "--"
  );
  const diskTypeLabel = formatDiskType(node, stats);
  const hasDiskTotal = Number.isFinite(diskAgg.total) && diskAgg.total > 0;
  const diskText = hasDiskTotal
    ? `${formatBytes(diskAgg.used)} / ${formatBytes(diskAgg.total)}${
        diskTypeLabel ? ` ${diskTypeLabel}` : ""
      }`
    : diskTypeLabel || "--";
  setDetailText(fields.detailDisk, diskText);
  fields.detailDisk?.classList.toggle("num", diskText !== "--" && !containsCJK(diskText));
  syncDetailRowInteractivity(
    fields.detailDiskRow,
    fields.detailDisk,
    hasDiskDetails(stats),
    t("disk"),
    t("diskDetailsOpenHint")
  );
  setDetailText(fields.detailRegion, formatRegion(node.region));
  setDetailRowHidden(fields.detailRegion, !String(node.region || "").trim());
  setDetailText(fields.detailUpload, formatBytes(net.bytes_sent));
  setDetailText(fields.detailDownload, formatBytes(net.bytes_recv));
  const limitBytes = Number(node.traffic_limit_bytes || 0);
  const hasQuota = Number.isFinite(limitBytes) && limitBytes > 0;
  if (fields.detailTrafficRow) {
    fields.detailTrafficRow.hidden = !hasQuota;
  }
  if (hasQuota) {
    const rawUsed = Number(node.traffic_used_bytes || 0);
    const usedBytes = Number.isFinite(rawUsed) && rawUsed > 0 ? rawUsed : 0;
    const rawPct = (usedBytes / limitBytes) * 100;
    const limitType = normalizeTrafficLimitType(node.traffic_limit_type);
    const resetDay = normalizeTrafficResetDay(node.traffic_reset_day);
    const cycleWindow = formatTrafficCycleWindow(
      Number(node.traffic_cycle_start || 0),
      resetDay
    );
    const tooltipText = t(
      "trafficQuotaTooltip",
      formatTrafficModeFull(limitType),
      resetDay,
      cycleWindow
    );

    setText(fields.detailTrafficLabel, t("cycleTraffic"));
    setText(fields.detailTrafficMode, formatTrafficModeShort(limitType));
    setTitle(fields.detailTrafficRow, tooltipText);

    const trafficText = `${formatDecimalBytes(usedBytes)} / ${formatDecimalBytes(limitBytes)} (${rawPct.toFixed(1)}%)`;
    setDetailText(fields.detailTraffic, trafficText);
    fields.detailTraffic?.classList.toggle("is-danger", usedBytes > limitBytes);
  } else {
    setTitle(fields.detailTrafficRow, "");
    setText(fields.detailTrafficMode, "");
    if (fields.detailTraffic) {
      fields.detailTraffic.classList.remove("is-danger");
    }
  }
  setDetailText(fields.detailFirst, formatTimeFull(node.first_seen || 0));
  setDetailText(fields.detailLast, formatTimeFull(node.last_seen || 0));
}

const MODAL_CLOSE_MS = 240;
let diskModalElements = null;
let gpuModalElements = null;

function hasDiskDetails(stats) {
  return Array.isArray(stats?.disk_details) && stats.disk_details.length >= 1;
}

function hasGPUDetails(stats) {
  return Array.isArray(stats?.gpu) && stats.gpu.length >= 1;
}

function bindInteractiveDetailRow(row, getNodeId, openModal) {
  if (!row) return;
  const trigger = (event, fromKeyboard = false) => {
    if (!row.classList.contains("is-interactive")) {
      return;
    }
    event.stopPropagation();
    const nodeId = getNodeId();
    if (nodeId) {
      openModal(nodeId, row, { fromKeyboard });
    }
  };
  row.addEventListener("click", (event) => {
    trigger(event, false);
  });
  row.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") {
      return;
    }
    if (!row.classList.contains("is-interactive")) {
      return;
    }
    event.preventDefault();
    trigger(event, true);
  });
}

function syncDetailRowInteractivity(row, valueEl, interactive, labelText, hintText) {
  if (!row) return;
  row.classList.toggle("is-interactive", interactive);
  if (interactive) {
    const renderedValue = String(valueEl?.textContent || "").trim();
    const ariaLabel = renderedValue
      ? `${labelText}: ${renderedValue} (${hintText})`
      : `${labelText} (${hintText})`;
    row.setAttribute("role", "button");
    row.setAttribute("tabindex", "0");
    row.setAttribute("aria-haspopup", "dialog");
    row.setAttribute("aria-label", ariaLabel);
    if (row.title !== hintText) {
      row.title = hintText;
    }
    if (valueEl) {
      valueEl.removeAttribute("title");
    }
  } else {
    row.removeAttribute("role");
    row.removeAttribute("tabindex");
    row.removeAttribute("aria-haspopup");
    row.removeAttribute("aria-label");
    row.removeAttribute("title");
  }
}

function setAppInert(isInert) {
  if (!appRoot) return;
  appRoot.inert = Boolean(isInert);
}

function syncModalBodyScrollable(bodyEl) {
  if (!bodyEl) return;
  bodyEl.tabIndex = bodyEl.scrollHeight > bodyEl.clientHeight ? 0 : -1;
}

function applyUsageTrack(trackEl, fillEl, pct, isOffline) {
  setBarPercent(fillEl, pct);
  trackEl.classList.toggle("is-offline", isOffline);
  if (!isOffline && pct >= 85) {
    trackEl.dataset.level = "hot";
  } else if (!isOffline && pct >= 60) {
    trackEl.dataset.level = "warn";
  } else {
    delete trackEl.dataset.level;
  }
}

function createDetailModalController(config) {
  let nodeId = "";
  let lastTrigger = null;
  let signature = "";
  let closeTimer = null;

  const clearCloseTimer = () => {
    if (closeTimer) {
      window.clearTimeout(closeTimer);
      closeTimer = null;
    }
  };

  const getRefs = () => config.getElements();

  const open = (targetNodeId, triggerEl, options = {}) => {
    const normalized = String(targetNodeId || "").trim();
    if (!normalized) return;
    const node = state.nodeByDisplayId.get(normalized);
    if (!node || !config.hasData(node.stats)) {
      return;
    }
    window.CyberMonitorPublic?.closeMenus?.();
    const other = config.getOther?.();
    if (other && other.isOpen()) {
      other.close({ restoreFocus: false });
    }
    const refs = config.ensureElements();
    clearCloseTimer();

    nodeId = normalized;
    lastTrigger = triggerEl || document.activeElement || null;
    signature = config.buildSignature(node);

    config.render(node);
    refs.bodyEl.scrollTop = 0;
    refs.backdrop.hidden = false;
    document.documentElement.classList.add("disk-modal-open");
    document.body.classList.add("disk-modal-open");
    setAppInert(true);

    if (MOTION_ALLOWED.matches) {
      void refs.backdrop.offsetWidth;
    }
    syncModalBodyScrollable(refs.bodyEl);
    refs.backdrop.classList.add("is-open");

    const focusTarget = options.fromKeyboard ? refs.closeBtn : refs.dialog;
    if (focusTarget && typeof focusTarget.focus === "function") {
      focusTarget.focus({ preventScroll: true });
    }
  };

  const close = (options = {}) => {
    const refs = getRefs();
    if (!nodeId && (!refs || refs.backdrop.hidden)) {
      return;
    }
    const triggerToRestore = lastTrigger;
    const closedNodeId = nodeId;
    nodeId = "";
    signature = "";
    lastTrigger = null;

    const other = config.getOther?.();
    if (!other || !other.isOpen()) {
      document.documentElement.classList.remove("disk-modal-open");
      document.body.classList.remove("disk-modal-open");
      setAppInert(false);
    }
    clearCloseTimer();

    if (refs?.backdrop) {
      refs.backdrop.classList.remove("is-open");
      if (!MOTION_ALLOWED.matches) {
        refs.backdrop.hidden = true;
      } else {
        closeTimer = window.setTimeout(() => {
          closeTimer = null;
          if (!nodeId && refs.backdrop) {
            refs.backdrop.hidden = true;
          }
        }, MODAL_CLOSE_MS);
      }
    }

    if (options.restoreFocus !== false) {
      if (triggerToRestore && triggerToRestore.isConnected && typeof triggerToRestore.focus === "function") {
        triggerToRestore.focus({ preventScroll: true });
      } else if (closedNodeId) {
        const card = state.nodes.get(closedNodeId);
        const fallbackRow = card?._fields?.[config.fallbackRowField];
        if (card?.open && fallbackRow?.isConnected && fallbackRow.classList.contains("is-interactive")) {
          fallbackRow.focus({ preventScroll: true });
        }
      }
    }
  };

  const sync = () => {
    if (!nodeId) return;
    const node = state.nodeByDisplayId.get(nodeId);
    if (!node || !config.hasData(node.stats)) {
      close({ restoreFocus: false });
      return;
    }
    const nextSignature = config.buildSignature(node);
    if (nextSignature === signature) {
      return;
    }
    signature = nextSignature;
    config.render(node);
    const refs = getRefs();
    if (refs?.bodyEl) {
      syncModalBodyScrollable(refs.bodyEl);
    }
  };

  const invalidate = () => {
    signature = "";
  };

  const isOpen = () => Boolean(nodeId);

  return { open, close, sync, invalidate, isOpen, getRefs };
}

function getActiveDetailModal() {
  if (gpuModalController.isOpen()) return gpuModalController;
  if (diskModalController.isOpen()) return diskModalController;
  return null;
}

function ensureDiskModalElements() {
  if (diskModalElements && diskModalElements.backdrop?.isConnected) {
    return diskModalElements;
  }
  let backdrop = document.getElementById("disk-details-backdrop");
  if (!backdrop) {
    const frag = parseMarkup(`
      <div id="disk-details-backdrop" class="disk-modal-backdrop" hidden>
        <div id="disk-details-dialog" class="disk-modal" role="dialog" aria-modal="true" aria-labelledby="disk-modal-title" tabindex="-1">
          <div class="disk-modal-header">
            <div class="disk-modal-heading">
              <div class="disk-modal-node" id="disk-modal-node"></div>
              <div class="disk-modal-title-row">
                <h2 class="disk-modal-title" id="disk-modal-title">${escapeHTML(t("diskDetailsTitle"))}</h2>
                <span class="disk-modal-count" id="disk-modal-count"></span>
              </div>
              <div class="disk-modal-meta" id="disk-modal-meta" hidden></div>
            </div>
            <button type="button" id="disk-modal-close" class="disk-modal-close" aria-label="${escapeHTML(t("closeDialog"))}">
              <span aria-hidden="true">&times;</span>
            </button>
          </div>
          <div class="disk-modal-body" id="disk-modal-body"></div>
        </div>
      </div>
    `);
    document.body.appendChild(frag);
    backdrop = document.getElementById("disk-details-backdrop");
  }
  const dialog = backdrop.querySelector("#disk-details-dialog");
  const nodeEl = backdrop.querySelector("#disk-modal-node");
  const titleEl = backdrop.querySelector("#disk-modal-title");
  const countEl = backdrop.querySelector("#disk-modal-count");
  const metaEl = backdrop.querySelector("#disk-modal-meta");
  const closeBtn = backdrop.querySelector("#disk-modal-close");
  const bodyEl = backdrop.querySelector("#disk-modal-body");

  let metaPrefixEl = metaEl.querySelector(".disk-modal-meta-prefix");
  let metaTimeEl = metaEl.querySelector(".num");
  if (!metaPrefixEl || !metaTimeEl) {
    metaPrefixEl = document.createElement("span");
    metaPrefixEl.className = "disk-modal-meta-prefix";
    metaTimeEl = document.createElement("span");
    metaTimeEl.className = "num";
    metaEl.replaceChildren(metaPrefixEl, metaTimeEl);
  }

  if (!backdrop._diskModalBound) {
    backdrop._diskModalBound = true;
    closeBtn.addEventListener("click", () => {
      diskModalController.close();
    });
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop) {
        diskModalController.close();
      }
    });
  }

  diskModalElements = {
    backdrop,
    dialog,
    nodeEl,
    titleEl,
    countEl,
    metaEl,
    metaPrefixEl,
    metaTimeEl,
    closeBtn,
    bodyEl,
  };
  return diskModalElements;
}

function createDiskItemElement() {
  const item = document.createElement("section");
  item.className = "disk-item";

  const head = document.createElement("div");
  head.className = "disk-item-head";

  const identity = document.createElement("div");
  identity.className = "disk-item-identity";

  const nameEl = document.createElement("div");
  nameEl.className = "disk-item-name";

  const modelEl = document.createElement("div");
  modelEl.className = "disk-item-model";

  identity.append(nameEl, modelEl);

  const badgesEl = document.createElement("div");
  badgesEl.className = "disk-item-badges";

  const typeBadgeEl = document.createElement("span");
  typeBadgeEl.className = "disk-badge disk-badge-type";

  const systemBadgeEl = document.createElement("span");
  systemBadgeEl.className = "disk-badge disk-badge-system";

  badgesEl.append(typeBadgeEl, systemBadgeEl);
  head.append(identity, badgesEl);

  const capSection = document.createElement("div");
  capSection.className = "disk-item-capacity";

  const capRow = document.createElement("div");
  capRow.className = "disk-item-capacity-row";

  const capLabelEl = document.createElement("span");
  capLabelEl.className = "disk-metric-label";

  const capValueEl = document.createElement("span");
  capValueEl.className = "disk-item-capacity-value";

  capRow.append(capLabelEl, capValueEl);

  const trackEl = document.createElement("div");
  trackEl.className = "disk-usage-track";

  const fillEl = document.createElement("div");
  fillEl.className = "disk-usage-fill";

  trackEl.appendChild(fillEl);
  capSection.append(capRow, trackEl);

  const metrics = document.createElement("div");
  metrics.className = "disk-item-metrics";

  const powerMetric = document.createElement("div");
  powerMetric.className = "disk-metric";
  const powerLabelEl = document.createElement("span");
  powerLabelEl.className = "disk-metric-label";
  const powerValueEl = document.createElement("span");
  powerValueEl.className = "disk-metric-value";
  powerMetric.append(powerLabelEl, powerValueEl);

  const totalIOMetric = document.createElement("div");
  totalIOMetric.className = "disk-metric";
  const totalIOLabelEl = document.createElement("span");
  totalIOLabelEl.className = "disk-metric-label";
  const totalIOValueEl = document.createElement("span");
  totalIOValueEl.className = "disk-metric-value";
  totalIOMetric.append(totalIOLabelEl, totalIOValueEl);

  const rateRowEl = document.createElement("div");
  rateRowEl.className = "disk-metric disk-metric-wide";
  const rateLabelEl = document.createElement("span");
  rateLabelEl.className = "disk-metric-label";
  const rateValueEl = document.createElement("span");
  rateValueEl.className = "disk-metric-value";
  rateRowEl.append(rateLabelEl, rateValueEl);

  metrics.append(powerMetric, totalIOMetric, rateRowEl);
  item.append(head, capSection, metrics);

  item._refs = {
    nameEl,
    modelEl,
    badgesEl,
    typeBadgeEl,
    systemBadgeEl,
    capLabelEl,
    capValueEl,
    trackEl,
    fillEl,
    metricsEl: metrics,
    powerLabelEl,
    powerValueEl,
    totalIOLabelEl,
    totalIOValueEl,
    rateRowEl,
    rateLabelEl,
    rateValueEl,
  };
  return item;
}

function patchDiskItemElement(itemEl, disk, isOffline) {
  const refs = itemEl?._refs;
  if (!refs) return;

  // 1) 盘名 + 型号（仅公开安全字段，绝不渲染序列号）
  const name = String(disk?.name || "").trim() || "—";
  const model = String(disk?.model || "").trim();
  setText(refs.nameEl, name);
  refs.modelEl.hidden = !model;
  setText(refs.modelEl, model);
  if (model) {
    refs.modelEl.title = model;
  } else {
    refs.modelEl.removeAttribute("title");
  }

  // 2) 类型 pill + 系统盘 badge
  const type = formatDiskDeviceType(disk?.type);
  const isSystem = disk?.system === true;
  refs.typeBadgeEl.hidden = !type;
  setText(refs.typeBadgeEl, type);
  refs.systemBadgeEl.hidden = !isSystem;
  setText(refs.systemBadgeEl, t("diskSystemBadge"));
  refs.badgesEl.hidden = !type && !isSystem;

  // 3) 容量 + 5px 使用率条
  setText(refs.capLabelEl, t("diskCapacity"));
  const total = Number(disk?.total);
  const hasTotal = Number.isFinite(total) && total > 0;
  const used = Number(disk?.used);
  const hasUsed = Number.isFinite(used) && used > 0;
  const free = Number(disk?.free);
  const hasFree = Number.isFinite(free) && free > 0;
  const rawPercent = Number(disk?.used_percent);
  const hasPercent = Number.isFinite(rawPercent) && rawPercent > 0;

  if (hasTotal && (hasUsed || hasPercent || hasFree)) {
    const effectiveUsed = hasUsed
      ? used
      : hasFree
        ? Math.max(0, total - free)
        : 0;
    const pct = hasPercent
      ? clamp(rawPercent)
      : clamp((effectiveUsed / total) * 100);
    setText(
      refs.capValueEl,
      `${formatBytes(effectiveUsed)} / ${formatBytes(total)} (${Math.round(pct)}%)`
    );
    refs.capValueEl.classList.remove("empty-value");
    refs.trackEl.hidden = false;
    applyUsageTrack(refs.trackEl, refs.fillEl, pct, isOffline);
  } else if (hasTotal) {
    setText(refs.capValueEl, formatBytes(total));
    refs.capValueEl.classList.remove("empty-value");
    refs.trackEl.hidden = true;
  } else if (hasUsed) {
    setText(refs.capValueEl, formatBytes(used));
    refs.capValueEl.classList.remove("empty-value");
    refs.trackEl.hidden = true;
  } else {
    setText(refs.capValueEl, "—");
    refs.capValueEl.classList.add("empty-value");
    refs.trackEl.hidden = true;
  }

  // 4) 通电时间
  setText(refs.powerLabelEl, t("diskPowerOnHours"));
  const rawHours = disk?.power_on_hours;
  const hasHours =
    typeof rawHours === "number" && Number.isFinite(rawHours) && rawHours >= 0;
  if (hasHours) {
    setText(refs.powerValueEl, t("diskPowerOnFormat", Math.floor(rawHours)));
    refs.powerValueEl.classList.remove("empty-value");
  } else {
    setText(refs.powerValueEl, "—");
    refs.powerValueEl.classList.add("empty-value");
  }

  // 5) 累计读写
  setText(refs.totalIOLabelEl, t("diskTotalIO"));
  const hasRead =
    typeof disk?.read_bytes === "number" &&
    Number.isFinite(disk.read_bytes) &&
    disk.read_bytes >= 0;
  const hasWrite =
    typeof disk?.write_bytes === "number" &&
    Number.isFinite(disk.write_bytes) &&
    disk.write_bytes >= 0;
  if (hasRead || hasWrite) {
    setText(
      refs.totalIOValueEl,
      `${t("diskReadPrefix")} ${formatBytes(hasRead ? disk.read_bytes : 0)} · ${t("diskWritePrefix")} ${formatBytes(hasWrite ? disk.write_bytes : 0)}`
    );
    refs.totalIOValueEl.classList.remove("empty-value");
  } else {
    setText(refs.totalIOValueEl, "—");
    refs.totalIOValueEl.classList.add("empty-value");
  }

  // 6) 读写速率（仅在线且速率 > 0 时显示）
  const readRate =
    typeof disk?.read_bytes_per_sec === "number" &&
    Number.isFinite(disk.read_bytes_per_sec) &&
    disk.read_bytes_per_sec > 0
      ? disk.read_bytes_per_sec
      : 0;
  const writeRate =
    typeof disk?.write_bytes_per_sec === "number" &&
    Number.isFinite(disk.write_bytes_per_sec) &&
    disk.write_bytes_per_sec > 0
      ? disk.write_bytes_per_sec
      : 0;
  const showRate = !isOffline && (readRate > 0 || writeRate > 0);
  refs.rateRowEl.hidden = !showRate;
  if (showRate) {
    setText(refs.rateLabelEl, t("diskRateIO"));
    setText(
      refs.rateValueEl,
      `${t("diskReadPrefix")} ${formatRate(readRate)} · ${t("diskWritePrefix")} ${formatRate(writeRate)}`
    );
  }
  refs.metricsEl.hidden = !(hasHours || hasRead || hasWrite || showRate);
}

function buildDiskModalSignature(node) {
  const stats = node?.stats || {};
  const disks = Array.isArray(stats.disk_details) ? stats.disk_details : [];
  const parts = [
    publicLocale,
    node?.region || "",
    resolveDisplayName(node, stats),
    resolveNodeStatus(node),
    Number(stats.disk_details_updated_at || 0),
    disks.length,
  ];
  for (let i = 0; i < disks.length; i += 1) {
    const d = disks[i] || {};
    parts.push(
      `${d.name || ""}|${d.model || ""}|${d.type || ""}|${d.system === true ? 1 : 0}|${d.total ?? ""}|${d.used ?? ""}|${d.free ?? ""}|${d.used_percent ?? ""}|${d.power_on_hours ?? ""}|${d.read_bytes ?? ""}|${d.write_bytes ?? ""}|${d.read_bytes_per_sec ?? ""}|${d.write_bytes_per_sec ?? ""}`
    );
  }
  return parts.join("||");
}

function renderDiskDetailsModal(node) {
  const refs = ensureDiskModalElements();
  const stats = node?.stats || {};
  const disks = Array.isArray(stats.disk_details) ? stats.disk_details : [];
  const isOffline = resolveNodeStatus(node) === "offline";
  const displayName = resolveDisplayName(node, stats);
  const nameText = `${flagEmoji(node?.region)}${displayName}`.trim();

  setText(refs.nodeEl, nameText);
  setText(refs.titleEl, t("diskDetailsTitle"));
  setText(refs.countEl, t("diskCount", disks.length));
  refs.closeBtn.setAttribute("aria-label", t("closeDialog"));

  const updatedAt = Number(stats.disk_details_updated_at || 0);
  if (Number.isFinite(updatedAt) && updatedAt > 0) {
    refs.metaEl.hidden = false;
    setText(refs.metaPrefixEl, `${t("diskSampledPrefix")} `);
    setText(refs.metaTimeEl, formatTimeFull(updatedAt));
  } else {
    refs.metaEl.hidden = true;
  }

  while (refs.bodyEl.children.length > disks.length) {
    refs.bodyEl.lastElementChild.remove();
  }
  while (refs.bodyEl.children.length < disks.length) {
    refs.bodyEl.appendChild(createDiskItemElement());
  }
  for (let i = 0; i < disks.length; i += 1) {
    patchDiskItemElement(refs.bodyEl.children[i], disks[i], isOffline);
  }
}

function ensureGPUModalElements() {
  if (gpuModalElements && gpuModalElements.backdrop?.isConnected) {
    return gpuModalElements;
  }
  let backdrop = document.getElementById("gpu-details-backdrop");
  if (!backdrop) {
    const frag = parseMarkup(`
      <div id="gpu-details-backdrop" class="disk-modal-backdrop" hidden>
        <div id="gpu-details-dialog" class="disk-modal" role="dialog" aria-modal="true" aria-labelledby="gpu-modal-title" tabindex="-1">
          <div class="disk-modal-header">
            <div class="disk-modal-heading">
              <div class="disk-modal-node" id="gpu-modal-node"></div>
              <div class="disk-modal-title-row">
                <h2 class="disk-modal-title" id="gpu-modal-title">${escapeHTML(t("gpuDetailsTitle"))}</h2>
                <span class="disk-modal-count" id="gpu-modal-count"></span>
              </div>
            </div>
            <button type="button" id="gpu-modal-close" class="disk-modal-close" aria-label="${escapeHTML(t("closeDialog"))}">
              <span aria-hidden="true">&times;</span>
            </button>
          </div>
          <div class="disk-modal-body" id="gpu-modal-body"></div>
        </div>
      </div>
    `);
    document.body.appendChild(frag);
    backdrop = document.getElementById("gpu-details-backdrop");
  }
  const dialog = backdrop.querySelector("#gpu-details-dialog");
  const nodeEl = backdrop.querySelector("#gpu-modal-node");
  const titleEl = backdrop.querySelector("#gpu-modal-title");
  const countEl = backdrop.querySelector("#gpu-modal-count");
  const closeBtn = backdrop.querySelector("#gpu-modal-close");
  const bodyEl = backdrop.querySelector("#gpu-modal-body");

  if (!backdrop._gpuModalBound) {
    backdrop._gpuModalBound = true;
    closeBtn.addEventListener("click", () => {
      gpuModalController.close();
    });
    backdrop.addEventListener("click", (event) => {
      if (event.target === backdrop) {
        gpuModalController.close();
      }
    });
  }

  gpuModalElements = {
    backdrop,
    dialog,
    nodeEl,
    titleEl,
    countEl,
    closeBtn,
    bodyEl,
  };
  return gpuModalElements;
}

function createGPUBarBlock() {
  const section = document.createElement("div");
  section.className = "disk-item-capacity";

  const row = document.createElement("div");
  row.className = "disk-item-capacity-row";

  const labelEl = document.createElement("span");
  labelEl.className = "disk-metric-label";

  const valueEl = document.createElement("span");
  valueEl.className = "disk-item-capacity-value";

  row.append(labelEl, valueEl);

  const trackEl = document.createElement("div");
  trackEl.className = "disk-usage-track";

  const fillEl = document.createElement("div");
  fillEl.className = "disk-usage-fill";

  trackEl.appendChild(fillEl);
  section.append(row, trackEl);
  return { section, labelEl, valueEl, trackEl, fillEl };
}

function createGPUMetricCell() {
  const cell = document.createElement("div");
  cell.className = "disk-metric";
  const labelEl = document.createElement("span");
  labelEl.className = "disk-metric-label";
  const valueEl = document.createElement("span");
  valueEl.className = "disk-metric-value";
  cell.append(labelEl, valueEl);
  return { cell, labelEl, valueEl };
}

function createGPUItemElement() {
  const item = document.createElement("section");
  item.className = "disk-item";

  const head = document.createElement("div");
  head.className = "disk-item-head";

  const identity = document.createElement("div");
  identity.className = "disk-item-identity";

  const nameEl = document.createElement("div");
  nameEl.className = "disk-item-name gpu-item-name";

  identity.append(nameEl);

  const badgesEl = document.createElement("div");
  badgesEl.className = "disk-item-badges";

  const vendorBadgeEl = document.createElement("span");
  vendorBadgeEl.className = "disk-badge disk-badge-type";

  const indexBadgeEl = document.createElement("span");
  indexBadgeEl.className = "disk-badge disk-badge-system";

  badgesEl.append(vendorBadgeEl, indexBadgeEl);
  head.append(identity, badgesEl);

  const utilBlock = createGPUBarBlock();
  const enginesGrid = document.createElement("div");
  enginesGrid.className = "gpu-engines-grid";

  const dedMemBlock = createGPUBarBlock();
  const sharedMemBlock = createGPUBarBlock();

  const metrics = document.createElement("div");
  metrics.className = "disk-item-metrics";

  const tempCell = createGPUMetricCell();
  const powerCell = createGPUMetricCell();
  const totalMemCell = createGPUMetricCell();
  const driverVerCell = createGPUMetricCell();
  const driverDateCell = createGPUMetricCell();
  const directXCell = createGPUMetricCell();

  metrics.append(
    tempCell.cell,
    powerCell.cell,
    totalMemCell.cell,
    driverVerCell.cell,
    driverDateCell.cell,
    directXCell.cell
  );

  item.append(
    head,
    utilBlock.section,
    enginesGrid,
    dedMemBlock.section,
    sharedMemBlock.section,
    metrics
  );

  item._refs = {
    nameEl,
    badgesEl,
    vendorBadgeEl,
    indexBadgeEl,
    utilBlock,
    enginesGrid,
    dedMemBlock,
    sharedMemBlock,
    metricsEl: metrics,
    tempCell,
    powerCell,
    totalMemCell,
    driverVerCell,
    driverDateCell,
    directXCell,
  };
  return item;
}

function patchGPUItemElement(itemEl, gpu, gpuIndex, totalCount, isOffline) {
  const refs = itemEl?._refs;
  if (!refs) return;

  // 1) 显卡型号 + 厂商 / 序号 badge（不展示物理 PCI 位置）
  const fallbackName = `GPU ${Number.isFinite(gpu?.index) ? gpu.index : gpuIndex}`;
  const name = String(gpu?.name || "").trim() || fallbackName;
  const vendor = String(gpu?.vendor || "").trim();
  setText(refs.nameEl, name);
  refs.nameEl.title = name;

  refs.vendorBadgeEl.hidden = !vendor;
  setText(refs.vendorBadgeEl, vendor);
  const showIndexBadge = totalCount > 1;
  refs.indexBadgeEl.hidden = !showIndexBadge;
  setText(refs.indexBadgeEl, `GPU ${Number.isFinite(gpu?.index) ? gpu.index : gpuIndex}`);
  refs.badgesEl.hidden = !vendor && !showIndexBadge;

  // 2) 利用率 + 5px 使用率条
  setText(refs.utilBlock.labelEl, t("gpuUtilization"));
  const rawUtil = gpu?.utilization_percent;
  const hasUtil =
    !isOffline && typeof rawUtil === "number" && Number.isFinite(rawUtil);
  if (hasUtil) {
    const pct = clamp(rawUtil);
    setText(refs.utilBlock.valueEl, `${Math.round(pct)}%`);
    refs.utilBlock.valueEl.classList.remove("empty-value");
    refs.utilBlock.trackEl.hidden = false;
    applyUsageTrack(refs.utilBlock.trackEl, refs.utilBlock.fillEl, pct, false);
  } else {
    setText(refs.utilBlock.valueEl, "—");
    refs.utilBlock.valueEl.classList.add("empty-value");
    refs.utilBlock.trackEl.hidden = false;
    applyUsageTrack(refs.utilBlock.trackEl, refs.utilBlock.fillEl, 0, true);
  }

  // 3) 引擎细分（3D / Copy / Video Encode / Video Decode，仅在线且有上报时就地更新）
  const engineEntries = [];
  if (!isOffline) {
    const engineMap = [
      ["gpuEngine3D", gpu?.engine_3d_percent],
      ["gpuEngineCopy", gpu?.engine_copy_percent],
      ["gpuEngineEncode", gpu?.engine_video_encode_percent],
      ["gpuEngineDecode", gpu?.engine_video_decode_percent],
    ];
    for (let i = 0; i < engineMap.length; i += 1) {
      const [key, val] = engineMap[i];
      if (typeof val === "number" && Number.isFinite(val)) {
        engineEntries.push([t(key), `${Math.round(clamp(val))}%`]);
      }
    }
  }
  refs.enginesGrid.hidden = engineEntries.length === 0;
  while (refs.enginesGrid.children.length > engineEntries.length) {
    refs.enginesGrid.lastElementChild.remove();
  }
  while (refs.enginesGrid.children.length < engineEntries.length) {
    const pill = document.createElement("div");
    pill.className = "gpu-engine-pill";
    const lbl = document.createElement("span");
    lbl.className = "gpu-engine-label";
    const val = document.createElement("span");
    val.className = "gpu-engine-value";
    pill.append(lbl, val);
    pill._refs = { lbl, val };
    refs.enginesGrid.appendChild(pill);
  }
  for (let i = 0; i < engineEntries.length; i += 1) {
    const pill = refs.enginesGrid.children[i];
    setText(pill._refs.lbl, engineEntries[i][0]);
    setText(pill._refs.val, engineEntries[i][1]);
  }

  // 4) 专用 GPU 内存（或在线时的 Apple 统一内存已用量）
  const memTotal = Number(gpu?.memory_total || 0);
  const memUsed = Number(gpu?.memory_used || 0);
  const hasDedTotal = Number.isFinite(memTotal) && memTotal > 0;
  const hasDedUsed = Number.isFinite(memUsed) && memUsed > 0;
  if (hasDedTotal) {
    const pct = clamp((memUsed / memTotal) * 100);
    setText(refs.dedMemBlock.labelEl, t("gpuDedicatedMem"));
    setText(
      refs.dedMemBlock.valueEl,
      `${formatBytes(hasDedUsed ? memUsed : 0)} / ${formatBytes(memTotal)} (${Math.round(pct)}%)`
    );
    refs.dedMemBlock.valueEl.classList.remove("empty-value");
    refs.dedMemBlock.section.hidden = false;
    refs.dedMemBlock.trackEl.hidden = false;
    applyUsageTrack(refs.dedMemBlock.trackEl, refs.dedMemBlock.fillEl, pct, isOffline);
  } else if (!isOffline && hasDedUsed) {
    setText(refs.dedMemBlock.labelEl, t("gpuUnifiedMem"));
    setText(refs.dedMemBlock.valueEl, formatBytes(memUsed));
    refs.dedMemBlock.valueEl.classList.remove("empty-value");
    refs.dedMemBlock.section.hidden = false;
    refs.dedMemBlock.trackEl.hidden = true;
  } else {
    refs.dedMemBlock.section.hidden = true;
  }

  // 5) 共享 GPU 内存（Windows WDDM / Linux AMD GTT，有总量时显示）
  const sharedTotal = Number(gpu?.shared_memory_total || 0);
  const sharedUsed = Number(gpu?.shared_memory_used || 0);
  const hasSharedTotal = Number.isFinite(sharedTotal) && sharedTotal > 0;
  if (hasSharedTotal) {
    const sUsed = Number.isFinite(sharedUsed) && sharedUsed > 0 ? sharedUsed : 0;
    const pct = clamp((sUsed / sharedTotal) * 100);
    setText(refs.sharedMemBlock.labelEl, t("gpuSharedMem"));
    setText(
      refs.sharedMemBlock.valueEl,
      `${formatBytes(sUsed)} / ${formatBytes(sharedTotal)} (${Math.round(pct)}%)`
    );
    refs.sharedMemBlock.valueEl.classList.remove("empty-value");
    refs.sharedMemBlock.section.hidden = false;
    refs.sharedMemBlock.trackEl.hidden = false;
    applyUsageTrack(refs.sharedMemBlock.trackEl, refs.sharedMemBlock.fillEl, pct, isOffline);
  } else {
    refs.sharedMemBlock.section.hidden = true;
  }

  // 6) 详情指标网格（温度 / 功耗 / 总 GPU 内存 / 驱动版本 / 驱动日期 / DirectX）
  const tempC = Number(gpu?.temperature_c || 0);
  const showTemp = !isOffline && Number.isFinite(tempC) && tempC > 0;
  refs.tempCell.cell.hidden = !showTemp;
  if (showTemp) {
    setText(refs.tempCell.labelEl, t("gpuTemperature"));
    setText(refs.tempCell.valueEl, `${Math.round(tempC)} °C`);
    refs.tempCell.valueEl.classList.remove("empty-value");
  }

  const powerW = Number(gpu?.power_w || 0);
  const showPower = !isOffline && Number.isFinite(powerW) && powerW > 0;
  refs.powerCell.cell.hidden = !showPower;
  if (showPower) {
    setText(refs.powerCell.labelEl, t("gpuPower"));
    setText(refs.powerCell.valueEl, `${Math.round(powerW)} W`);
    refs.powerCell.valueEl.classList.remove("empty-value");
  }

  const showTotalMem = hasDedTotal && hasSharedTotal;
  refs.totalMemCell.cell.hidden = !showTotalMem;
  if (showTotalMem) {
    const combinedUsed = (hasDedUsed ? memUsed : 0) + (Number.isFinite(sharedUsed) && sharedUsed > 0 ? sharedUsed : 0);
    setText(refs.totalMemCell.labelEl, t("gpuTotalMem"));
    setText(refs.totalMemCell.valueEl, `${formatBytes(combinedUsed)} / ${formatBytes(memTotal + sharedTotal)}`);
    refs.totalMemCell.valueEl.classList.remove("empty-value");
  }

  const driverVer = String(gpu?.driver_version || "").trim();
  const showDriverVer = Boolean(driverVer);
  refs.driverVerCell.cell.hidden = !showDriverVer;
  if (showDriverVer) {
    setText(refs.driverVerCell.labelEl, t("gpuDriverVersion"));
    setText(refs.driverVerCell.valueEl, driverVer);
    refs.driverVerCell.valueEl.classList.remove("empty-value");
  }

  const driverDate = String(gpu?.driver_date || "").trim();
  refs.driverDateCell.cell.hidden = !driverDate;
  if (driverDate) {
    setText(refs.driverDateCell.labelEl, t("gpuDriverDate"));
    setText(refs.driverDateCell.valueEl, driverDate);
    refs.driverDateCell.valueEl.classList.remove("empty-value");
  }

  const directX = String(gpu?.directx_version || "").trim();
  refs.directXCell.cell.hidden = !directX;
  if (directX) {
    setText(refs.directXCell.labelEl, t("gpuDirectX"));
    setText(refs.directXCell.valueEl, directX);
    refs.directXCell.valueEl.classList.remove("empty-value");
  }

  refs.metricsEl.hidden = !(
    showTemp ||
    showPower ||
    showTotalMem ||
    showDriverVer ||
    Boolean(driverDate) ||
    Boolean(directX)
  );
}

function buildGPUModalSignature(node) {
  const stats = node?.stats || {};
  const gpus = Array.isArray(stats.gpu) ? stats.gpu : [];
  const parts = [
    publicLocale,
    node?.region || "",
    resolveDisplayName(node, stats),
    resolveNodeStatus(node),
    gpus.length,
  ];
  for (let i = 0; i < gpus.length; i += 1) {
    const g = gpus[i] || {};
    parts.push(
      `${g.index ?? i}|${g.name || ""}|${g.vendor || ""}|${g.driver_version || ""}|${g.driver_date || ""}|${g.directx_version || ""}|${g.utilization_percent ?? ""}|${g.engine_3d_percent ?? ""}|${g.engine_copy_percent ?? ""}|${g.engine_video_encode_percent ?? ""}|${g.engine_video_decode_percent ?? ""}|${g.memory_used ?? ""}|${g.memory_total ?? ""}|${g.shared_memory_used ?? ""}|${g.shared_memory_total ?? ""}|${g.temperature_c ?? ""}|${g.power_w ?? ""}`
    );
  }
  return parts.join("||");
}

function renderGPUDetailsModal(node) {
  const refs = ensureGPUModalElements();
  const stats = node?.stats || {};
  const gpus = Array.isArray(stats.gpu) ? stats.gpu : [];
  const isOffline = resolveNodeStatus(node) === "offline";
  const displayName = resolveDisplayName(node, stats);
  const nameText = `${flagEmoji(node?.region)}${displayName}`.trim();

  setText(refs.nodeEl, nameText);
  setText(refs.titleEl, t("gpuDetailsTitle"));
  setText(refs.countEl, t("gpuCount", gpus.length));
  refs.closeBtn.setAttribute("aria-label", t("closeDialog"));

  while (refs.bodyEl.children.length > gpus.length) {
    refs.bodyEl.lastElementChild.remove();
  }
  while (refs.bodyEl.children.length < gpus.length) {
    refs.bodyEl.appendChild(createGPUItemElement());
  }
  for (let i = 0; i < gpus.length; i += 1) {
    patchGPUItemElement(refs.bodyEl.children[i], gpus[i], i, gpus.length, isOffline);
  }
}

const diskModalController = createDetailModalController({
  hasData: hasDiskDetails,
  getElements: () => diskModalElements,
  ensureElements: ensureDiskModalElements,
  buildSignature: buildDiskModalSignature,
  render: renderDiskDetailsModal,
  fallbackRowField: "detailDiskRow",
  getOther: () => gpuModalController,
});

const gpuModalController = createDetailModalController({
  hasData: hasGPUDetails,
  getElements: () => gpuModalElements,
  ensureElements: ensureGPUModalElements,
  buildSignature: buildGPUModalSignature,
  render: renderGPUDetailsModal,
  fallbackRowField: "detailGPURow",
  getOther: () => diskModalController,
});

function renderCardDetails(card, node, nodeId, options) {
  updateNetworkTests(
    card._fields,
    node,
    node.stats?.network_tests || [],
    nodeId,
    options
  );
}

function hasConfiguredNetworkTestPolicy(node) {
  if (!node || typeof node !== "object") {
    return false;
  }
  if (Array.isArray(node.test_selections) && node.test_selections.length > 0) {
    return true;
  }
  // Agent 以 -net-tests 启动参数配置探测项时，服务端不落 test_selections，
  // 但上报结果里带 network_tests。只认 test_selections 会让这些节点整块
  // 「网络连通性」区域被隐藏，曲线图随之消失。
  const reported = node.stats?.network_tests;
  return Array.isArray(reported) && reported.length > 0;
}

function clearNetworkSection(fields) {
  resetNetworkChartInteractions(fields);
  fields.testChart.replaceChildren();
  fields.testCards.replaceChildren();
  if (fields.rangeButtons) {
    fields.rangeButtons.forEach((button) => {
      button.classList.remove("active");
      setAttr(button, "aria-pressed", "false");
    });
  }
}

function renderNetworkLoadingState(fields, { clearCards = true } = {}) {
  resetNetworkChartInteractions(fields);
  // P-10 加载态：骨架结构，无可见文字（文案转由 aria-label 提供给读屏）；扫光动画留 S5
  const existing = fields.testChart?.querySelector(".network-loading-state");
  if (existing) {
    setAttr(existing, "aria-label", t("networkLoading"));
  } else {
    fields.testChart.replaceChildren(parseMarkup(`
      <div class="network-loading-state" role="status" aria-label="${escapeHTML(t("networkLoading"))}">
        <span></span>
        <span></span>
        <span></span>
      </div>
    `));
  }
  if (clearCards) {
    fields.testCards.replaceChildren();
  }
}

function hideLatencyChartOverlay(fields) {
  if (!fields) return;
  if (fields.testChart) {
    fields.testChart.__latencyLastPointer = null;
    if (typeof fields.testChart.__latencyHoverHide === "function") {
      fields.testChart.__latencyHoverHide(false);
    }
  }
  if (fields.testTooltip) {
    fields.testTooltip.classList.remove("visible");
    fields.testTooltip.style.transform = "";
    fields.testTooltip.__latencyTooltipSignature = "";
  }
  if (fields.testCrosshair) {
    fields.testCrosshair.classList.remove("visible");
    fields.testCrosshair.style.transform = "";
  }
}

function resetNetworkChartInteractions(fields) {
  if (fields.testChart) {
    fields.testChart.__latencyLastPointer = null;
    fields.testChart.__renderedWidth = 0;
    if (typeof fields.testChart.__latencyHoverCleanup === "function") {
      fields.testChart.__latencyHoverCleanup();
    }
    fields.testChart.__latencyHoverHide = null;
    fields.testChart.__latencyHoverCleanup = null;
    fields.testChart.onmousemove = null;
  }
  if (fields.testClip) {
    fields.testClip.disabled = true;
    fields.testClip.classList.remove("active");
    setAttr(fields.testClip, "aria-checked", "false");
  }
  if (fields.testTooltip) {
    fields.testTooltip.classList.remove("visible");
    fields.testTooltip.style.transform = "";
    fields.testTooltip.__latencyTooltipSignature = "";
  }
  if (fields.testCrosshair) {
    fields.testCrosshair.classList.remove("visible");
    fields.testCrosshair.style.transform = "";
  }
}

function renderNetworkHistoryErrorChart(fields, nodeId, activeRange) {
  resetNetworkChartInteractions(fields);
  fields.testChart.replaceChildren(parseMarkup(`
    <div class="network-empty-state" role="status" aria-live="polite" aria-label="${escapeHTML(t("historyErrorLabel"))}">
      <span class="state-icon-block is-error" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
          <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"></path>
          <path d="M12 9v4"></path>
          <path d="M12 17h.01"></path>
        </svg>
      </span>
      <strong>${escapeHTML(t("historyErrorTitle"))}</strong>
      <span class="state-sub">${escapeHTML(t("historyErrorBody"))}</span>
      <button type="button" class="state-retry-btn" data-action="retry-history">${escapeHTML(t("retry"))}</button>
    </div>
  `));
  const retryBtn = fields.testChart.querySelector('[data-action="retry-history"]');
  if (retryBtn && nodeId) {
    retryBtn.addEventListener("click", () => {
      const range = activeRange || DEFAULT_TEST_RANGE_KEY;
      clearNodeHistoryFailure(historyRequestKey(nodeId, range));
      renderNetworkLoadingState(fields, { clearCards: false });
      void fetchNodeHistory(nodeId, range);
      const card = state.nodes.get(nodeId);
      if (card && card._lastNode) {
        card._historySignature = buildCardHistorySignature(card._lastNode, nodeId);
      }
    });
  }
}

function renderNetworkHistoryErrorState(fields, activeRange, nodeId) {
  renderRangeTabs(fields, activeRange);
  renderNetworkHistoryErrorChart(fields, nodeId, activeRange);
  fields.testCards.replaceChildren();
}

function setNetworkSectionVisibility(fields, visible) {
  if (!fields.networkSection) {
    return;
  }
  fields.networkSection.hidden = !visible;
}

function updateNetworkTests(fields, node, tests, nodeId, options = {}) {
  fields._tests = tests;
  if (!hasConfiguredNetworkTestPolicy(node)) {
    clearNetworkSection(fields);
    setNetworkSectionVisibility(fields, false);
    return;
  }

  setNetworkSectionVisibility(fields, true);
  const activeRange = normalizeHistoryRangeKey(
    state.testRange.get(nodeId) || DEFAULT_TEST_RANGE_KEY
  );
  const activeRangeHistory = getNodeHistoryRange(nodeId, activeRange);
  const hasActiveRangeHistory = activeRangeHistory.size > 0;
  const activeRangeFailed = isNodeHistoryFailed(nodeId, activeRange);
  if (activeRangeFailed && !hasActiveRangeHistory) {
    if (!tests.length) {
      renderNetworkHistoryErrorState(fields, activeRange, nodeId);
      return;
    }
    renderNetworkSection(fields, nodeId, { skipChart: true });
    renderNetworkHistoryErrorChart(fields, nodeId, activeRange);
    return;
  }
  if (!hasActiveRangeHistory) {
    void fetchNodeHistory(nodeId, activeRange);
    if (isNodeHistoryInflight(nodeId, activeRange)) {
      renderRangeTabs(fields, activeRange);
      if (tests.length > 0) {
        renderNetworkSection(fields, nodeId, { skipChart: true });
        renderNetworkLoadingState(fields, { clearCards: false });
      } else {
        renderNetworkLoadingState(fields, { clearCards: true });
      }
      return;
    }
  }

  renderNetworkSection(fields, nodeId, options);
}

function resolveHistoryMapLastAt(historyMap) {
  let latestHistoryAt = 0;
  if (historyMap) {
    historyMap.forEach((history) => {
      const historyLastAt = resolveHistoryLastAt(history);
      if (historyLastAt > latestHistoryAt) {
        latestHistoryAt = historyLastAt;
      }
    });
  }
  return latestHistoryAt;
}

function latestHistoryAtForNode(nodeId) {
  return state.historyMaxLastAt.get(resolveHistoryNodeCacheKey(nodeId)) || 0;
}

function resolveNetworkRenderContext(
  nodeId,
  rangeKey = state.testRange.get(nodeId) || DEFAULT_TEST_RANGE_KEY
) {
  const activeRange = normalizeHistoryRangeKey(rangeKey);
  const renderHistoryMap = isNodeHistoryFailed(nodeId, activeRange)
    ? getNodeHistoryRange(nodeId, activeRange)
    : getFallbackHistoryMap(nodeId, activeRange);
  return {
    activeRange,
    renderHistoryMap,
    latestHistoryAt: resolveHistoryMapLastAt(renderHistoryMap),
  };
}

const HISTORY_SIG_DATA_SEP = "\u001f";

function extractHistoryLayoutSignature(signature) {
  if (!signature) return "";
  const sepIndex = signature.lastIndexOf(HISTORY_SIG_DATA_SEP);
  return sepIndex >= 0 ? signature.slice(0, sepIndex) : signature;
}

function buildCardHistorySignature(node, nodeId) {
  const stats = node?.stats || {};
  const liveTests = Array.isArray(stats?.network_tests) ? stats.network_tests : [];
  let maxLiveCheckedAt = 0;
  const probeKeys = [];
  for (let i = 0; i < liveTests.length; i += 1) {
    const test = liveTests[i];
    if (!test) continue;
    probeKeys.push(testKey(test));
    const checkedAt = Number(test.checked_at || 0);
    if (Number.isFinite(checkedAt) && checkedAt > maxLiveCheckedAt) {
      maxLiveCheckedAt = checkedAt;
    }
  }
  const { activeRange, latestHistoryAt } = resolveNetworkRenderContext(nodeId);
  const activeRangeHistory = getNodeHistoryRange(nodeId, activeRange);
  const historyState = isNodeHistoryInflight(nodeId, activeRange)
    ? "L"
    : isNodeHistoryFailed(nodeId, activeRange)
      ? "E"
      : "R";
  const layoutSig = [
    publicLocale,
    hasConfiguredNetworkTestPolicy(node) ? "1" : "0",
    liveTests.length,
    probeKeys.join(","),
    activeRange,
    state.testClip.get(nodeId) ? "1" : "0",
    state.selectedTests.get(nodeId) || "",
    historyState,
    activeRangeHistory.size,
  ].join("|");
  return `${layoutSig}${HISTORY_SIG_DATA_SEP}${maxLiveCheckedAt}|${latestHistoryAt}`;
}

function createNetworkCardElement(fields) {
  const card = document.createElement("button");
  card.type = "button";
  card.className = "network-card";

  const cardName = document.createElement("div");
  cardName.className = "network-card-name";

  const cardDot = document.createElement("span");
  cardDot.className = "network-card-dot";
  cardName.appendChild(cardDot);

  const cardLabel = document.createElement("span");
  cardLabel.className = "network-card-label";
  cardName.appendChild(cardLabel);

  const cardStats = document.createElement("div");
  cardStats.className = "network-card-stats";

  const latency = document.createElement("span");
  latency.className = "network-card-latency";
  cardStats.appendChild(latency);

  const loss = document.createElement("div");
  loss.className = "network-card-loss";

  card.append(cardName, cardStats, loss);
  card.addEventListener("click", () => {
    if (card._nodeId && card.dataset.testKey) {
      toggleTestFocus(fields, card._nodeId, card.dataset.testKey);
    }
  });
  card._refs = { cardDot, cardLabel, latency, loss };
  return card;
}

function renderNetworkSection(fields, nodeId, { skipChart = false, chartWidth = 0 } = {}) {
  // 在 DOM 写入（range tabs / clip toggle / test cards）之前读取图表容器宽度，避免写后再读触发强制同步布局
  const rawChartWidth = skipChart
    ? 0
    : chartWidth > 0
      ? Math.round(chartWidth)
      : fields.testChart
        ? Math.round(fields.testChart.clientWidth || fields.testChart.__renderedWidth || 0)
        : 0;
  const context = resolveNetworkRenderContext(nodeId);
  const { activeRange, renderHistoryMap, latestHistoryAt } = context;
  touchHistoryCacheLRU(resolveHistoryNodeCacheKey(nodeId));
  if (!state.testRange.has(nodeId)) {
    state.testRange.set(nodeId, DEFAULT_TEST_RANGE_KEY);
  }
  if (!isNodeHistoryFailed(nodeId, activeRange)) {
    void fetchNodeHistory(nodeId, activeRange);
  }

  const baseTests = fields._tests || [];
  const tests =
    baseTests.length > 0
      ? baseTests
      : buildTestsFromHistory(renderHistoryMap);
  const clipEnabled = Boolean(state.testClip.get(nodeId));
  renderRangeTabs(fields, activeRange);
  renderClipToggle(fields, nodeId, clipEnabled);

  const seriesList = [];
  const seriesRawValues = [];
  const colors = [];
  const labels = [];
  const now = Math.floor(Date.now() / 1000);
  const rangeSec = rangeSeconds(activeRange);
  const testEntries = [];

  tests.forEach((test, index) => {
    const key = testKey(test);
    const history =
      renderHistoryMap.get(key) || { latency: [], loss: [], times: [] };
    const color = testColor(key, index);
    testEntries.push({
      key,
      test,
      history,
      filtered: null,
      color,
      label: formatTestName(test),
    });
  });

  const rangeEndSec = resolveRangeEndSec(now, latestHistoryAt, rangeSec);
  let selectedTest = state.selectedTests.get(nodeId) || "";
  if (selectedTest && !testEntries.some((entry) => entry.key === selectedTest)) {
    state.selectedTests.delete(nodeId);
    selectedTest = "";
  }
  const hasSelection = Boolean(selectedTest);
  testEntries.forEach((entry) => {
    entry.focused = !hasSelection || entry.key === selectedTest;
    entry.selected = entry.key === selectedTest;
    entry.filtered = filterHistoryByRange(entry.history, rangeSec, rangeEndSec);
  });

  const renderGrid = buildRenderedTestGrid(
    activeRange,
    rangeSec,
    rangeEndSec,
    testEntries
  );
  const timeSeries = renderGrid.times;

  const existingCards = new Map();
  Array.from(fields.testCards.children).forEach((child) => {
    if (child.dataset?.testKey && child._refs) {
      existingCards.set(child.dataset.testKey, child);
    } else {
      child.remove();
    }
  });
  const activeCards = [];

  testEntries.forEach((entry) => {
    const sampled = resampleHistoryForGrid(entry.filtered, renderGrid);
    const interpolationBaseGap = Math.max(
      entry.history?.minIntervalSec || 0,
      renderGrid.intervalSec || 0,
      60
    );
    const interpolatedLatency = interpolateLatencyGaps(sampled.latency, sampled.times, {
      multiplier: 6,
      fallbackGapSec: interpolationBaseGap,
      minGapSec: interpolationBaseGap,
      maxGapSecCap: Math.max(interpolationBaseGap * 6, 60),
    });
    // P-03（第 5 轮）：削峰（D-01 默认关闭）替换原 EWMA 平滑。
    // raw 记录被替换点的原始值，供 tooltip 显示「削峰后值（原始 原始值）」
    const clipped = clipEnabled
      ? clipLatencySpikes(interpolatedLatency)
      : { series: interpolatedLatency.slice(), raw: new Map() };
    const latencySeries = clipped.series;
    if (entry.focused && hasSeriesData(latencySeries)) {
      seriesList.push(latencySeries);
      seriesRawValues.push(clipped.raw);
      colors.push(entry.color);
      labels.push(entry.label);
    }

    let card = existingCards.get(entry.key);
    if (card) {
      existingCards.delete(entry.key);
    } else {
      card = createNetworkCardElement(fields);
    }
    card._nodeId = nodeId;
    card.dataset.testKey = entry.key;
    card.classList.toggle("muted", !entry.focused);
    card.classList.toggle("selected", entry.selected);
    card.setAttribute("aria-pressed", entry.selected ? "true" : "false");
    const nextTitle = entry.selected
      ? t("networkCardReset")
      : t("networkCardFocus");
    if (card.title !== nextTitle) {
      card.title = nextTitle;
    }
    if (card._refs.cardDot.style.background !== entry.color) {
      card._refs.cardDot.style.background = entry.color;
    }
    setText(card._refs.cardLabel, entry.label);

    const snapshot = summarizeTestSnapshot(entry.test, entry.filtered, entry.history);
    const nextLatencyClass = `network-card-latency ${snapshot.latencyTone}`;
    if (card._refs.latency.className !== nextLatencyClass) {
      card._refs.latency.className = nextLatencyClass;
    }
    setText(card._refs.latency, snapshot.latency);
    setText(card._refs.loss, snapshot.loss);

    activeCards.push(card);
  });

  existingCards.forEach((staleCard) => staleCard.remove());
  for (let i = 0; i < activeCards.length; i += 1) {
    const target = activeCards[i];
    const currentAtIndex = fields.testCards.children[i];
    if (currentAtIndex !== target) {
      fields.testCards.insertBefore(target, currentAtIndex || null);
    }
  }

  if (skipChart) {
    return;
  }

  const chart = buildLatencyChart(
    seriesList,
    colors,
    timeSeries,
    rawChartWidth > 0 ? Math.max(220, rawChartWidth) : 680,
    seriesRawValues,
  );
  fields.testChart.replaceChildren(parseMarkup(chart.svg));
  fields.testChart.__renderedWidth = chart.meta ? rawChartWidth : 0;
  setupLatencyHover(fields, chart.meta, labels);
}

function toggleTestFocus(fields, nodeId, key) {
  if (state.selectedTests.get(nodeId) === key) {
    state.selectedTests.delete(nodeId);
  } else {
    state.selectedTests.set(nodeId, key);
  }
  renderNetworkSection(fields, nodeId);
  const card = state.nodes.get(nodeId);
  if (card && card._lastNode) {
    card._historySignature = buildCardHistorySignature(card._lastNode, nodeId);
  }
}

function buildRenderedTestGrid(rangeKey, rangeSec, rangeEndSec, testEntries) {
  return buildTestGrid(
    rangeKey,
    rangeSec,
    rangeEndSec,
    resolveObservedHistoryIntervalSec(testEntries)
  );
}

function renderClipToggle(fields, nodeId, enabled) {
  const button = fields.testClip;
  if (!button) return;
  button.disabled = false;
  button.classList.toggle("active", enabled);
  setAttr(button, "aria-checked", enabled ? "true" : "false");
  button.onclick = () => {
    const next = !Boolean(state.testClip.get(nodeId));
    if (next) {
      state.testClip.set(nodeId, true);
    } else {
      state.testClip.delete(nodeId);
    }
    renderNetworkSection(fields, nodeId);
    const card = state.nodes.get(nodeId);
    if (card && card._lastNode) {
      card._historySignature = buildCardHistorySignature(card._lastNode, nodeId);
    }
  };
}

function renderRangeTabs(fields, active) {
  if (!fields.rangeButtons) return;
  fields.rangeButtons.forEach((button, key) => {
    const isActive = key === active;
    button.classList.toggle("active", isActive);
    setAttr(button, "aria-pressed", isActive ? "true" : "false");
  });
}

function buildTestsFromHistory(historyMap) {
  if (!historyMap || historyMap.size === 0) return [];
  return Array.from(historyMap.keys())
    .filter(Boolean)
    .sort()
    .map((key) => testFromHistoryKey(key))
    .filter(Boolean);
}

function testFromHistoryKey(key) {
  if (!key) return null;
  const parts = String(key).split("|");
  const type = (parts[0] || "icmp").toLowerCase();
  const host = parts[1] || "";
  const port = Number(parts[2]) || 0;
  const name = parts.slice(3).join("|").trim();
  const displayName =
    name || (host ? (port ? `${host}:${port}` : host) : "");
  return { type, host, port, name: displayName };
}

function resolveHistoryLastAt(history) {
  if (!history) return 0;
  const direct = Number(history.lastAt ?? history.last_at ?? 0);
  if (Number.isFinite(direct) && direct > 0) return direct;
  const times = Array.isArray(history.times) ? history.times : [];
  if (!times.length) return 0;
  const tail = Number(times[times.length - 1]);
  return Number.isFinite(tail) ? tail : 0;
}

function resolveRangeEndSec(nowSec, latestHistorySec, rangeSec) {
  const safeNow = Number.isFinite(nowSec)
    ? nowSec
    : Math.floor(Date.now() / 1000);
  if (!Number.isFinite(rangeSec) || rangeSec <= 0) return safeNow;
  if (!Number.isFinite(latestHistorySec) || latestHistorySec <= 0) {
    return safeNow;
  }
  if (latestHistorySec >= safeNow - rangeSec) return safeNow;
  return latestHistorySec;
}

function filterHistoryByRange(history, rangeSec, nowSec) {
  if (!history) return { latency: [], loss: [], times: [] };
  const latency = Array.isArray(history.latency) ? history.latency : [];
  const loss = Array.isArray(history.loss) ? history.loss : [];
  const times = Array.isArray(history.times) ? history.times : [];
  if (!rangeSec || times.length === 0) {
    return { latency: latency.slice(), loss: loss.slice(), times: times.slice() };
  }
  const filtered = { latency: [], loss: [], times: [] };
  const minTime = nowSec - rangeSec;

  let lo = 0;
  let hi = times.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const t = Number(times[mid]);
    if (Number.isFinite(t) && t < minTime) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  for (let i = lo; i < times.length; i += 1) {
    filtered.times.push(times[i]);
    filtered.latency.push(latency[i] ?? null);
    filtered.loss.push(loss[i] ?? null);
  }
  return filtered;
}

function normalizeNumber(value) {
  if (value === null || value === undefined) return null;
  if (typeof value === "string" && value.trim() === "") return null;
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function hasSeriesData(series) {
  return (
    Array.isArray(series) &&
    series.some((value) => value !== null && value !== undefined)
  );
}

function resolveObservedHistoryIntervalSec(testEntries) {
  const intervals = [];
  (Array.isArray(testEntries) ? testEntries : []).forEach((entry) => {
    const minInterval = Number(entry?.history?.minIntervalSec);
    if (Number.isFinite(minInterval) && minInterval > 0) {
      intervals.push(minInterval);
      return;
    }
    const avgInterval = Number(entry?.history?.avgIntervalSec);
    if (Number.isFinite(avgInterval) && avgInterval > 0) {
      intervals.push(avgInterval);
      return;
    }
    const times = Array.isArray(entry?.filtered?.times) ? entry.filtered.times : [];
    for (let index = 1; index < times.length; index += 1) {
      const previous = Number(times[index - 1]);
      const current = Number(times[index]);
      if (!Number.isFinite(previous) || !Number.isFinite(current) || current <= previous) {
        continue;
      }
      intervals.push(current - previous);
    }
  });
  if (!intervals.length) {
    return 0;
  }
  intervals.sort((left, right) => left - right);
  return intervals[Math.floor(intervals.length / 2)];
}

function resampleHistoryForGrid(history, grid) {
  const latency = Array.from({ length: grid.points }, () => null);
  const loss = Array.from({ length: grid.points }, () => null);
  if (!history || !grid || !grid.points || !grid.intervalSec) {
    return { latency, loss, times: grid.times || [] };
  }
  const times = Array.isArray(history.times) ? history.times : [];
  const srcLatency = Array.isArray(history.latency) ? history.latency : [];
  const srcLoss = Array.isArray(history.loss) ? history.loss : [];
  const endSec = grid.startSec + grid.rangeSec;
  for (let i = 0; i < times.length; i += 1) {
    const ts = times[i];
    if (!Number.isFinite(ts)) continue;
    if (ts < grid.startSec || ts > endSec) continue;
    let index = Math.round((ts - grid.startSec) / grid.intervalSec);
    if (index < 0) index = 0;
    if (index >= grid.points) index = grid.points - 1;
    latency[index] = normalizeNumber(srcLatency[i]);
    loss[index] = normalizeNumber(srcLoss[i]);
  }
  return { latency, loss, times: grid.times || [] };
}

function interpolateLatencyGaps(series, times, options = {}) {
  if (!Array.isArray(series) || series.length === 0) {
    return [];
  }
  const out = series.map((value) => normalizeNumber(value));
  const validIndices = [];
  for (let index = 0; index < out.length; index += 1) {
    if (out[index] !== null && Number.isFinite(Number(times?.[index]))) {
      validIndices.push(index);
    }
  }
  if (validIndices.length < 2) {
    return out;
  }

  const maxGapSec = resolveLatencyInterpolationGapSec(times, validIndices, options);
  if (!Number.isFinite(maxGapSec) || maxGapSec <= 0) {
    return out;
  }

  for (let pair = 0; pair < validIndices.length - 1; pair += 1) {
    const leftIndex = validIndices[pair];
    const rightIndex = validIndices[pair + 1];
    const leftTime = Number(times?.[leftIndex]);
    const rightTime = Number(times?.[rightIndex]);
    const leftValue = out[leftIndex];
    const rightValue = out[rightIndex];
    if (
      !Number.isFinite(leftTime) ||
      !Number.isFinite(rightTime) ||
      rightTime <= leftTime ||
      leftValue === null ||
      rightValue === null
    ) {
      continue;
    }
    if (rightTime - leftTime > maxGapSec) {
      continue;
    }
    for (let fillIndex = leftIndex + 1; fillIndex < rightIndex; fillIndex += 1) {
      const fillTime = Number(times?.[fillIndex]);
      if (!Number.isFinite(fillTime)) continue;
      const ratio = (fillTime - leftTime) / (rightTime - leftTime);
      out[fillIndex] = leftValue + (rightValue - leftValue) * ratio;
    }
  }

  return out;
}

function resolveLatencyInterpolationGapSec(times, validIndices, options = {}) {
  const explicitMax = Number(options.maxGapSec);
  if (Number.isFinite(explicitMax) && explicitMax > 0) {
    return explicitMax;
  }

  const multiplier = Number(options.multiplier) || 6;
  const fallbackGapSec = Number(options.fallbackGapSec) || 0;
  const minGapSec = Number(options.minGapSec) || Math.max(fallbackGapSec, 60);
  const maxGapSecCap =
    Number(options.maxGapSecCap) ||
    Math.max(minGapSec, fallbackGapSec > 0 ? fallbackGapSec * multiplier : minGapSec);

  const gapsSec = [];
  for (let index = 0; index < validIndices.length - 1; index += 1) {
    const leftTime = Number(times?.[validIndices[index]]);
    const rightTime = Number(times?.[validIndices[index + 1]]);
    if (!Number.isFinite(leftTime) || !Number.isFinite(rightTime) || rightTime <= leftTime) {
      continue;
    }
    gapsSec.push(rightTime - leftTime);
  }
  gapsSec.sort((left, right) => left - right);
  const medianGapSec =
    gapsSec.length > 0 ? gapsSec[Math.floor(gapsSec.length / 2)] : 0;
  const derivedGapSec = Math.max(medianGapSec, fallbackGapSec || 0, minGapSec);
  return Math.min(derivedGapSec * multiplier, maxGapSecCap);
}

let spikeWinBuf = new Float64Array(7);
let spikeDevBuf = new Float64Array(7);
let spikeNormBuf = new Float64Array(0);
let spikeMedBuf = new Float64Array(0);
let spikeOutlierBuf = new Uint8Array(0);

function medianInPlaceFloat64(buf, len) {
  for (let a = 1; a < len; a += 1) {
    const val = buf[a];
    let b = a - 1;
    while (b >= 0 && buf[b] > val) {
      buf[b + 1] = buf[b];
      b -= 1;
    }
    buf[b + 1] = val;
  }
  const mid = len >> 1;
  return (len & 1) ? buf[mid] : (buf[mid - 1] + buf[mid]) / 2;
}

// P-03（第 5 轮）：Hampel 滤波削峰 —— 只削孤立的向上尖峰；连续劣化保留。
// 返回 { series, raw }，raw 为 Map<index, 原始值>，仅包含被替换的点。
// 算法：对每个非 null 点取 [i-half, i+half] 窗口（window=7）内的非 null 值（不足 3 个跳过），
// 求中位数 med 与 MAD；阈值 t = max(k * 1.4826 * MAD, floorMs, med * 0.5)；
// x_i - med > t 标记越限；窗口内越限点数 > 窗口内非 null 点数的一半视为持续劣化不替换；
// 否则替换为 med 并记录 raw。只削向上的值，不修改向下的值、不修改 null。
function clipLatencySpikes(series, { window = 7, k = 3, floorMs = 5 } = {}) {
  const half = Math.max(1, Math.floor(Number(window) / 2));
  const values = Array.isArray(series) ? series : [];
  const n = values.length;
  const result = values.slice();
  const raw = new Map();
  if (n === 0 || !Number.isFinite(half)) {
    return { series: result, raw };
  }

  const maxWin = half * 2 + 1;
  if (spikeWinBuf.length < maxWin) {
    spikeWinBuf = new Float64Array(maxWin);
    spikeDevBuf = new Float64Array(maxWin);
  }
  if (spikeNormBuf.length < n) {
    spikeNormBuf = new Float64Array(n);
    spikeMedBuf = new Float64Array(n);
    spikeOutlierBuf = new Uint8Array(n);
  }

  const winBuf = spikeWinBuf;
  const devBuf = spikeDevBuf;
  const norm = spikeNormBuf;
  const meds = spikeMedBuf;
  const outliers = spikeOutlierBuf;

  for (let i = 0; i < n; i += 1) {
    const v = values[i];
    if (typeof v === "number") {
      norm[i] = Number.isFinite(v) ? v : NaN;
    } else {
      const parsed = normalizeNumber(v);
      norm[i] = parsed === null ? NaN : parsed;
    }
    outliers[i] = 0;
  }

  let hasOutlier = false;
  const lastIdx = n - 1;
  const nonNegFloor = floorMs >= 0;
  const kScale = k * 1.4826;
  for (let i = 0; i < n; i += 1) {
    const x = norm[i];
    if (x !== x) continue;
    const start = i > half ? i - half : 0;
    const end = i + half < lastIdx ? i + half : lastIdx;
    let count = 0;
    let below = 0;
    for (let j = start; j <= end; j += 1) {
      const v = norm[j];
      if (v === v) {
        winBuf[count] = v;
        count += 1;
        if (v < x) below += 1;
      }
    }
    if (count < 3) continue;
    if (nonNegFloor && below < ((count + 1) >> 1)) continue;
    const med = medianInPlaceFloat64(winBuf, count);
    const diff = x - med;
    const baseThreshold = floorMs > med * 0.5 ? floorMs : med * 0.5;
    if (!(diff > baseThreshold)) continue;
    for (let a = 0; a < count; a += 1) {
      devBuf[a] = Math.abs(winBuf[a] - med);
    }
    const mad = medianInPlaceFloat64(devBuf, count);
    const threshold = Math.max(kScale * mad, floorMs, med * 0.5);
    if (diff > threshold) {
      meds[i] = med;
      outliers[i] = 1;
      hasOutlier = true;
    }
  }

  if (!hasOutlier) {
    return { series: result, raw };
  }

  for (let i = 0; i < n; i += 1) {
    if (outliers[i] === 0) continue;
    let outlierCount = 0;
    let nonNullCount = 0;
    const start = i > half ? i - half : 0;
    const end = i + half < lastIdx ? i + half : lastIdx;
    for (let j = start; j <= end; j += 1) {
      if (norm[j] !== norm[j]) continue;
      nonNullCount += 1;
      outlierCount += outliers[j];
    }
    if (outlierCount > nonNullCount / 2) continue;
    raw.set(i, values[i]);
    result[i] = meds[i];
  }

  return { series: result, raw };
}

function updateTestHistory(nodeId, tests) {
  if (!Array.isArray(tests) || tests.length === 0) {
    return;
  }

  const { cacheKey } = resolveNodeHistoryContext(nodeId);
  const ranges = state.testHistory.get(cacheKey);
  if (!ranges || ranges.size === 0) {
    return;
  }
  const targetRanges = Array.from(ranges.keys()).filter((rangeKey) =>
    isHistoryRangeFetched(nodeId, rangeKey)
  );
  if (targetRanges.length === 0) {
    return;
  }
  let persistUpdated = false;
  targetRanges.forEach((rangeKey) => {
    const requestKey = historyRequestKey(nodeId, rangeKey);
    let rangeUpdated = false;
    const map = ensureHistoryRangeMap(nodeId, rangeKey);
    tests.forEach((test) => {
      const key = testKey(test);
      if (!key) return;
      const entry = map.get(key) || {
        latency: [],
        loss: [],
        times: [],
        lastAt: 0,
        minIntervalSec: 0,
        avgIntervalSec: 0,
      };
      const checkedAt = test.checked_at || 0;
      if (checkedAt <= entry.lastAt) {
        return;
      }
      const intervalSec =
        entry.lastAt > 0 && checkedAt > entry.lastAt
          ? checkedAt - entry.lastAt
          : 0;
      if (intervalSec > 0) {
        if (!entry.minIntervalSec || intervalSec < entry.minIntervalSec) {
          entry.minIntervalSec = intervalSec;
        }
        if (!entry.avgIntervalSec) {
          entry.avgIntervalSec = intervalSec;
        } else {
          entry.avgIntervalSec = entry.avgIntervalSec * 0.9 + intervalSec * 0.1;
        }
      }
      const value = normalizeNumber(test.latency_ms);
      let loss = normalizeNumber(test.packet_loss);
      if (loss === null) {
        loss = value === null ? 100 : 0;
      }
      entry.latency.push(value);
      entry.loss.push(loss);
      entry.times.push(checkedAt || Math.floor(Date.now() / 1000));
      entry.lastAt = checkedAt;
      trimTestHistoryEntry(entry, rangeKey);
      map.set(key, entry);
      const cachedMax = state.historyMaxLastAt.get(cacheKey) || 0;
      if (checkedAt > cachedMax) {
        state.historyMaxLastAt.set(cacheKey, checkedAt);
      }
      if (rangeKey === HISTORY_CACHE_PERSIST_RANGE) {
        persistUpdated = true;
      }
      rangeUpdated = true;
    });
    if (rangeUpdated && isHistoryFetchMarkerFresh(requestKey)) {
      state.testHistoryFetched.set(requestKey, Date.now());
    }
  });
  if (persistUpdated) {
    scheduleHistoryCacheSave();
  }
}

// 图表实例计数：每个卡片的 <defs> 渐变 id 需要全页唯一，避免多卡相互引用错乱
let latencyChartUid = 0;

// E-09：延迟图表空态 —— 居中 activity 图标 + 主副文案 + 淡网格背景（样式见 styles.css）
function latencyEmptyStateHTML() {
  return `
    <div class="sparkline-empty" role="status">
      <span class="state-icon-block" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
          <path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"></path>
        </svg>
      </span>
      <strong>${escapeHTML(t("latencyEmptyTitle"))}</strong>
      <span class="state-sub">${escapeHTML(t("latencyEmptyBody"))}</span>
    </div>
  `;
}

function buildLatencyChart(seriesList, colors, times, chartWidth, rawValues) {
  const width = chartWidth > 0 ? chartWidth : 680;
  const height = 220;
  const normalized = seriesList
    .map((series) => (Array.isArray(series) ? series : []))
    .filter((series) => series.length > 0);
  if (!normalized.length) {
    return { svg: latencyEmptyStateHTML(), meta: null };
  }

  let maxLen = 0;
  for (const series of normalized) {
    if (series.length > maxLen) maxLen = series.length;
  }
  const paddedSeries = normalized.map((series) => padSeries(series, maxLen));
  const paddedTimes = padSeries(Array.isArray(times) ? times : [], maxLen);
  const flatValues = paddedSeries
    .flatMap((series) => series)
    .filter((value) => value !== null && value !== undefined && Number.isFinite(value));
  const yScale = computeLatencyYTicks(flatValues);
  if (!yScale) {
    return { svg: latencyEmptyStateHTML(), meta: null };
  }
  const { ticks: yTicks, maxValue } = yScale;

  // 根据纵轴最大刻度文本长度动态扩展左侧留白，防止 1000ms 以上刻度被 SVG 裁切遮挡
  const maxYLabelLen = yTicks.reduce(
    (max, value) => Math.max(max, `${value}\u00a0ms`.length),
    0
  );
  const leftPadding = Math.max(52, Math.ceil(maxYLabelLen * 7.4) + 16);
  const padding = { top: 20, right: 18, bottom: 18, left: leftPadding };

  const plotWidth = Math.max(80, width - padding.left - padding.right);
  const plotHeight = height - padding.top - padding.bottom;
  const stepX = plotWidth / Math.max(maxLen - 1, 1);

  const gridLines = [];
  const yLabels = [];
  yTicks.forEach((value) => {
    const y = padding.top + plotHeight - (value / maxValue) * plotHeight;
    gridLines.push(
      `<line x1="${padding.left}" x2="${width - padding.right}" y1="${y.toFixed(
        1
      )}" y2="${y.toFixed(1)}" />`
    );

    yLabels.push(
      `<text x="${padding.left - 8}" y="${y.toFixed(
        1
      )}" text-anchor="end" dominant-baseline="middle">${value}\u00a0ms</text>`
    );
  });

  const finiteTimes = paddedTimes.filter((value) => Number.isFinite(value));
  const xLabelParts = [];
  if (finiteTimes.length >= 2 && plotWidth >= 180) {
    xLabelParts.push(
      `<text x="${padding.left}" y="${height - 5}" text-anchor="start">${escapeHTML(
        formatLatencyAxisTime(finiteTimes[0])
      )}</text>`
    );
  }
  if (finiteTimes.length >= 1) {
    xLabelParts.push(
      `<text x="${width - padding.right}" y="${height - 5}" text-anchor="end">${escapeHTML(
        formatLatencyAxisTime(finiteTimes[finiteTimes.length - 1])
      )}</text>`
    );
  }
  const xLabels = xLabelParts.join("");

  latencyChartUid += 1;
  const chartUid = latencyChartUid;
  const areaDefs = [];
  const areas = [];
  const lines = paddedSeries
    .map((series, idx) => {
      const path = buildLinePath(
        series,
        stepX,
        padding,
        plotWidth,
        plotHeight,
        maxValue
      );
      if (!path) return "";
      const color = sanitizeHexColor(colors[idx], "#4f7cff");
      // P-10 第 3 条：线下 12% 同色渐变填充（linearGradient 从线色到透明）
      const gradientId = `latency-area-${chartUid}-${idx}`;
      areaDefs.push(
        `<linearGradient id="${gradientId}" x1="0" y1="0" x2="0" y2="1">` +
          `<stop offset="0" stop-color="${color}" stop-opacity="0.12" />` +
          `<stop offset="1" stop-color="${color}" stop-opacity="0" />` +
          `</linearGradient>`
      );
      const areaPath = buildAreaPath(
        series,
        stepX,
        padding,
        plotWidth,
        plotHeight,
        maxValue
      );
      if (areaPath) {
        areas.push(
          `<path class="latency-area" d="${areaPath}" fill="url(#${gradientId})" />`
        );
      }
      return `<path d="${path}" fill="none" stroke="${color}" stroke-width="1.75" />`;
    })
    .join("");

  const svg = `
    <svg class="latency-chart-svg" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">
      <defs>${areaDefs.join("")}</defs>
      <g class="latency-grid">${gridLines.join("")}</g>
      <g class="latency-axis">${yLabels.join("")}${xLabels}</g>
      <g class="latency-areas">${areas.join("")}</g>
      <g class="latency-lines">${lines}</g>
    </svg>
  `;
  // P-03（第 5 轮）：rawValues[idx] 是该序列被削峰替换点的 Map<原序列 index, 原始值>。
  // padSeries 在序列头部补 null，offset 记录补齐量，tooltip 用 padded 索引换算回原索引。
  const rawMeta = normalized.map((series, idx) => ({
    offset: Math.max(0, maxLen - series.length),
    raw: Array.isArray(rawValues) && rawValues[idx] instanceof Map ? rawValues[idx] : null,
  }));
  return {
    svg,
    meta: {
      maxLen,
      paddedSeries,
      paddedTimes,
      padding,
      plotWidth,
      plotHeight,
      width,
      height,
      colors: colors.slice(),
      rawValues: rawMeta,
    },
  };
}

function setupLatencyHover(fields, meta, labels) {
  const container = fields.testChart;
  const tooltip = fields.testTooltip;
  const crosshair = fields.testCrosshair;
  if (!container || !tooltip || !crosshair) return;
  const host = fields.testChart.parentElement;
  const cardEl = container.closest(".node-card");
  const preservedPointer = container.__latencyLastPointer || null;
  if (typeof container.__latencyHoverCleanup === "function") {
    container.__latencyHoverCleanup(true);
  }
  if (!meta || !meta.maxLen || !meta.paddedTimes.length) {
    container.__latencyLastPointer = null;
    container.__latencyHoverHide = null;
    container.__latencyHoverCleanup = null;
    tooltip.classList.remove("visible");
    tooltip.style.transform = "";
    tooltip.__latencyTooltipSignature = "";
    crosshair.classList.remove("visible");
    crosshair.style.transform = "";
    return;
  }
  const svg = container.querySelector("svg");
  if (!svg) {
    container.__latencyHoverHide = null;
    container.__latencyHoverCleanup = null;
    return;
  }

  let pendingClientX = 0;
  let pendingClientY = 0;
  let hoverRaf = 0;
  let globalListenersAttached = false;
  let lastPointerType = preservedPointer?.pointerType || "";

  const handleGlobalPointerMove = (event) => {
    if (!tooltip.classList.contains("visible") && !crosshair.classList.contains("visible")) {
      return;
    }
    const hostRect = (host || container).getBoundingClientRect();
    if (
      !hostRect.width ||
      event.clientX < hostRect.left ||
      event.clientX > hostRect.right ||
      event.clientY < hostRect.top ||
      event.clientY > hostRect.bottom
    ) {
      hide(false);
    }
  };
  const handleGlobalPointerDown = (event) => {
    if (!tooltip.classList.contains("visible") && !crosshair.classList.contains("visible")) {
      return;
    }
    if (event.target instanceof Node && container.contains(event.target)) {
      return;
    }
    hide(false);
  };
  const handleScrollOrBlur = () => hide(false);

  const attachGlobalListeners = () => {
    if (globalListenersAttached) return;
    globalListenersAttached = true;
    window.addEventListener("pointermove", handleGlobalPointerMove, true);
    window.addEventListener("pointerdown", handleGlobalPointerDown, true);
    window.addEventListener("scroll", handleScrollOrBlur, true);
    window.addEventListener("resize", handleScrollOrBlur);
    window.addEventListener("blur", handleScrollOrBlur);
  };

  const detachGlobalListeners = () => {
    if (!globalListenersAttached) return;
    globalListenersAttached = false;
    window.removeEventListener("pointermove", handleGlobalPointerMove, true);
    window.removeEventListener("pointerdown", handleGlobalPointerDown, true);
    window.removeEventListener("scroll", handleScrollOrBlur, true);
    window.removeEventListener("resize", handleScrollOrBlur);
    window.removeEventListener("blur", handleScrollOrBlur);
  };

  const hide = (preservePointer = false) => {
    if (hoverRaf) {
      window.cancelAnimationFrame(hoverRaf);
      hoverRaf = 0;
    }
    detachGlobalListeners();
    if (!preservePointer) {
      container.__latencyLastPointer = null;
    }
    tooltip.classList.remove("visible");
    tooltip.style.transform = "";
    crosshair.classList.remove("visible");
    crosshair.style.transform = "";
    tooltip.__latencyTooltipSignature = "";
  };

  const handleLeave = (event) => {
    if (event?.pointerType === "touch") {
      return;
    }
    if (event?.type === "mouseleave" && lastPointerType === "touch") {
      return;
    }
    hide(false);
  };

  const renderAtPointer = () => {
    hoverRaf = 0;
    if (cardEl?.classList.contains("is-animating")) {
      hide(false);
      return;
    }
    const rect = svg.getBoundingClientRect();
    const hostRect = (host || container).getBoundingClientRect();
    if (!rect.width || !hostRect.width) {
      hide(true);
      return;
    }
    const offsetX = rect.left - hostRect.left;
    const scaleX = rect.width / (meta.width || 680);
    const paddingLeft = meta.padding.left * scaleX;
    const paddingRight = meta.padding.right * scaleX;
    const plotWidth = rect.width - paddingLeft - paddingRight;
    if (plotWidth <= 0) {
      hide(true);
      return;
    }
    const x = pendingClientX - rect.left;
    if (x < paddingLeft || x > rect.width - paddingRight) {
      hide(true);
      return;
    }
    const stepX = plotWidth / Math.max(meta.maxLen - 1, 1);
    const index = Math.max(
      0,
      Math.min(meta.maxLen - 1, Math.round((x - paddingLeft) / stepX))
    );
    const hoverIndex = resolveLatencyHoverIndex(meta.paddedSeries, index);
    let activeIndex = hoverIndex;
    let rows = buildLatencyTooltipRows(meta, labels, activeIndex);
    if (rows.length === 0) {
      activeIndex = resolveLatestLatencySampleIndex(meta.paddedSeries);
      rows = buildLatencyTooltipRows(meta, labels, activeIndex);
    }
    const time = meta.paddedTimes[activeIndex] || meta.paddedTimes[hoverIndex];
    if (!time || rows.length === 0) {
      hide(true);
      return;
    }

    const tooltipSignature = `${activeIndex}|${time}|${rows
      .map((row) => `${row.name}:${row.color}:${row.value}`)
      .join("|")}`;
    if (tooltip.__latencyTooltipSignature !== tooltipSignature) {
      renderLatencyTooltip(tooltip, formatTimeFull(time), rows);
      tooltip.__latencyTooltipSignature = tooltipSignature;
    }
    tooltip.classList.add("visible");
    attachGlobalListeners();

    const tooltipWidth = tooltip.offsetWidth || 160;
    const tooltipHeight = tooltip.offsetHeight || 56;
    const maxLeft = Math.max(8, hostRect.width - tooltipWidth - 8);
    const maxTop = Math.max(8, hostRect.height - tooltipHeight - 8);
    let left = pendingClientX - hostRect.left + 12;
    if (left + tooltipWidth > hostRect.width - 8) {
      left = pendingClientX - hostRect.left - tooltipWidth - 12;
    }
    left = Math.max(8, Math.min(maxLeft, left));

    let top;
    if (lastPointerType === "touch") {
      // 触控端默认在手指上方展示浮层，避免被指尖遮挡读数
      top = pendingClientY - hostRect.top - tooltipHeight - 20;
      if (top < 8) {
        top = pendingClientY - hostRect.top + 20;
      }
    } else {
      top = pendingClientY - hostRect.top + 12;
      if (top + tooltipHeight > hostRect.height - 8) {
        top = pendingClientY - hostRect.top - tooltipHeight - 12;
      }
    }
    top = Math.max(8, Math.min(maxTop, top));
    tooltip.style.transform = `translate(${Math.round(left)}px, ${Math.round(top)}px)`;

    const crossX = offsetX + paddingLeft + activeIndex * stepX;
    const scaleY = rect.height / (meta.height || 220);
    const crossTop = Math.max(
      0,
      Math.round(rect.top - hostRect.top + meta.padding.top * scaleY)
    );
    const crossHeight = Math.max(0, Math.round(meta.plotHeight * scaleY));
    crosshair.style.transform = `translate3d(${Math.round(crossX)}px, ${crossTop}px, 0) scaleY(${crossHeight})`;
    crosshair.classList.add("visible");
  };

  const scheduleRenderAt = (clientX, clientY) => {
    pendingClientX = clientX;
    pendingClientY = clientY;
    container.__latencyLastPointer = { clientX, clientY, pointerType: lastPointerType };
    if (!hoverRaf) {
      hoverRaf = window.requestAnimationFrame(renderAtPointer);
    }
  };

  const handlePointer = (event) => {
    if (cardEl?.classList.contains("is-animating")) {
      return;
    }
    lastPointerType = event?.pointerType || "";
    scheduleRenderAt(event.clientX, event.clientY);
  };

  container.addEventListener("pointerenter", handlePointer);
  container.addEventListener("pointerdown", handlePointer);
  container.addEventListener("pointermove", handlePointer);
  container.addEventListener("mouseleave", handleLeave);
  container.addEventListener("pointerleave", handleLeave);
  container.addEventListener("pointercancel", handleLeave);
  if (host) {
    host.addEventListener("mouseleave", handleLeave);
    host.addEventListener("pointerleave", handleLeave);
  }
  container.__latencyHoverHide = (preservePointer = false) => {
    hide(preservePointer);
  };
  container.__latencyHoverCleanup = (preservePointer = false) => {
    hide(preservePointer);
    container.removeEventListener("pointerenter", handlePointer);
    container.removeEventListener("pointerdown", handlePointer);
    container.removeEventListener("pointermove", handlePointer);
    container.removeEventListener("mouseleave", handleLeave);
    container.removeEventListener("pointerleave", handleLeave);
    container.removeEventListener("pointercancel", handleLeave);
    if (host) {
      host.removeEventListener("mouseleave", handleLeave);
      host.removeEventListener("pointerleave", handleLeave);
    }
    container.onmousemove = null;
    container.__latencyHoverHide = null;
    container.__latencyHoverCleanup = null;
  };

  if (preservedPointer && !cardEl?.classList.contains("is-animating")) {
    scheduleRenderAt(preservedPointer.clientX, preservedPointer.clientY);
  }
}

function buildLatencyTooltipRows(meta, labels, hoverIndex) {
  if (!meta || !Array.isArray(meta.paddedSeries) || hoverIndex < 0) {
    return [];
  }
  return meta.paddedSeries
    .map((series, idx) => {
      const value = series[hoverIndex];
      if (value === null || value === undefined) return null;
      const color = meta.colors[idx] || "#4f7cff";
      const name = labels[idx] || t("unnamed");
      // P-03（第 5 轮）：该点被削峰替换时，显示「削峰后值（原始 原始值）」
      const rawMeta = Array.isArray(meta.rawValues) ? meta.rawValues[idx] : null;
      const rawValue =
        rawMeta && rawMeta.raw instanceof Map
          ? rawMeta.raw.get(hoverIndex - rawMeta.offset)
          : undefined;
      const valueText =
        rawValue === undefined
          ? formatLatency(value)
          : t("latencyRawFormat", formatLatency(value), formatLatency(rawValue));
      return { color, name, value: valueText };
    })
    .filter(Boolean)
}

function renderLatencyTooltip(tooltip, timeLabel, rows) {
  tooltip.replaceChildren();
  const timeElement = document.createElement("div");
  timeElement.className = "latency-tooltip-time";
  timeElement.textContent = timeLabel;
  tooltip.appendChild(timeElement);

  rows.forEach((row) => {
    const line = document.createElement("div");
    line.className = "latency-tooltip-row";

    const dot = document.createElement("span");
    dot.className = "latency-tooltip-dot";
    dot.style.background = row.color;

    const name = document.createElement("span");
    name.className = "latency-tooltip-name";
    name.textContent = row.name;

    const value = document.createElement("strong");
    value.textContent = row.value;

    line.append(dot, name, value);
    tooltip.appendChild(line);
  });
}

function resolveLatencyHoverIndex(seriesList, preferredIndex) {
  const normalizedIndex = Number(preferredIndex);
  if (!Array.isArray(seriesList) || seriesList.length === 0 || !Number.isFinite(normalizedIndex)) {
    return 0;
  }
  const maxLen = seriesList.reduce(
    (max, series) => Math.max(max, Array.isArray(series) ? series.length : 0),
    0
  );
  if (maxLen <= 0) {
    return 0;
  }
  const clampedIndex = Math.max(0, Math.min(maxLen - 1, Math.round(normalizedIndex)));
  const hasPointAt = (targetIndex) =>
    seriesList.some(
      (series) =>
        Array.isArray(series) &&
        targetIndex >= 0 &&
        targetIndex < series.length &&
        series[targetIndex] !== null &&
        series[targetIndex] !== undefined
    );

  if (hasPointAt(clampedIndex)) {
    return clampedIndex;
  }

  for (let distance = 1; distance < maxLen; distance += 1) {
    const left = clampedIndex - distance;
    if (left >= 0 && hasPointAt(left)) {
      return left;
    }
    const right = clampedIndex + distance;
    if (right < maxLen && hasPointAt(right)) {
      return right;
    }
  }
  return clampedIndex;
}

function resolveLatestLatencySampleIndex(seriesList) {
  if (!Array.isArray(seriesList) || seriesList.length === 0) {
    return -1;
  }
  const maxLen = seriesList.reduce(
    (max, series) => Math.max(max, Array.isArray(series) ? series.length : 0),
    0
  );
  for (let index = maxLen - 1; index >= 0; index -= 1) {
    const hasPoint = seriesList.some(
      (series) =>
        Array.isArray(series) &&
        index >= 0 &&
        index < series.length &&
        series[index] !== null &&
        series[index] !== undefined
    );
    if (hasPoint) {
      return index;
    }
  }
  return -1;
}

function buildLinePath(series, stepX, padding, plotWidth, plotHeight, maxValue) {
  const plotStartX = padding.left;
  const plotEndX = padding.left + plotWidth;
  const segments = [];
  let segment = [];

  const flushSegment = () => {
    if (!segment.length) {
      return;
    }
    if (segment.length === 1) {
      segments.push(buildSinglePointLatencySegment(segment[0], stepX, plotStartX, plotEndX, plotWidth));
    } else {
      segments.push(segment.join(" "));
    }
    segment = [];
  };

  series.forEach((value, index) => {
    if (value === null || value === undefined) {
      flushSegment();
      return;
    }
    const x = padding.left + index * stepX;
    const y = padding.top + plotHeight - (value / maxValue) * plotHeight;
    const command = segment.length
      ? `L${x.toFixed(1)},${y.toFixed(1)}`
      : `M${x.toFixed(1)},${y.toFixed(1)}`;
    segment.push(command);
  });
  flushSegment();
  return segments.join(" ");
}

// P-10 第 3 条：折线下方的渐变填充区域 —— 沿折线闭合到绘图区底边；
// 与 buildLinePath 同一套坐标换算，单点线段无法构成面积，直接跳过
// （_plotWidth 只为与 buildLinePath 的参数顺序一致而保留，函数体内不使用）
function buildAreaPath(series, stepX, padding, _plotWidth, plotHeight, maxValue) {
  const baseline = (padding.top + plotHeight).toFixed(1);
  const segments = [];
  let segment = [];
  let firstX = 0;
  let lastX = 0;

  const flushSegment = () => {
    if (segment.length > 1) {
      segments.push(
        `${segment.join(" ")} L${lastX.toFixed(1)},${baseline} L${firstX.toFixed(1)},${baseline} Z`
      );
    }
    segment = [];
  };

  series.forEach((value, index) => {
    if (value === null || value === undefined) {
      flushSegment();
      return;
    }
    const x = padding.left + index * stepX;
    const y = padding.top + plotHeight - (value / maxValue) * plotHeight;
    if (!segment.length) {
      firstX = x;
    }
    lastX = x;
    segment.push(
      `${segment.length ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`
    );
  });
  flushSegment();
  return segments.join(" ");
}

function buildSinglePointLatencySegment(command, stepX, plotStartX, plotEndX, plotWidth) {
  const match = /^M([0-9.]+),([0-9.]+)$/.exec(command);
  if (!match) {
    return command;
  }
  const x = Number(match[1]);
  const y = Number(match[2]);
  // 只有一个样本时 stepX 会退化为整个绘图宽度（maxLen=1 时等于 plotWidth），不限制
  // 就会把单点画成横跨绘图区的假趋势线；改用固定上限的短虚线表示「只有一个点」。
  const dashStep = Math.min(stepX, 20);
  const halfSpan = Math.max(Math.min(dashStep * 0.38, 10), 4);
  const minVisibleSpan = Math.min(Math.max(dashStep * 0.25, 8), plotWidth);
  let startX = Math.max(plotStartX, x - halfSpan);
  let endX = Math.min(plotEndX, x + halfSpan);
  if (endX - startX < minVisibleSpan) {
    if (x <= plotStartX + 1) {
      endX = Math.min(plotEndX, startX + minVisibleSpan);
    } else if (x >= plotEndX - 1) {
      startX = Math.max(plotStartX, endX - minVisibleSpan);
    } else {
      startX = Math.max(plotStartX, x - minVisibleSpan / 2);
      endX = Math.min(plotEndX, x + minVisibleSpan / 2);
      if (endX - startX < minVisibleSpan) {
        startX = Math.max(plotStartX, endX - minVisibleSpan);
      }
    }
  }
  return `M${startX.toFixed(1)},${y.toFixed(1)} L${endX.toFixed(1)},${y.toFixed(1)}`;
}

function padSeries(series, length) {
  if (series.length >= length) {
    return series.slice(-length);
  }
  const padding = Array.from({ length: length - series.length }, () => null);
  return padding.concat(series);
}

function niceStep(value) {
  if (!value || !Number.isFinite(value)) {
    return 1;
  }
  const pow = Math.pow(10, Math.floor(Math.log10(value)));
  const fraction = value / pow;
  let niceFraction = 1;
  if (fraction <= 1) niceFraction = 1;
  else if (fraction <= 2) niceFraction = 2;
  else if (fraction <= 5) niceFraction = 5;
  else niceFraction = 10;
  const candidate = niceFraction * pow;
  return Number.isFinite(candidate) ? candidate : value;
}

const LATENCY_Y_TICK_MIN_STEP = 0.1;
const LATENCY_Y_TICK_OVERFLOW_STEPS = [2.5e307, 3e307, 4e307];

function computeLatencyYTicks(values) {
  const finite = (Array.isArray(values) ? values : []).filter(
    (value) =>
      value !== null &&
      value !== undefined &&
      Number.isFinite(value) &&
      value >= 0
  );
  if (!finite.length) return null;
  let max = finite[0];
  for (let i = 1; i < finite.length; i++) {
    if (finite[i] > max) max = finite[i];
  }
  if (!(max > 0)) {
    return { ticks: [0, 10, 20, 30, 40], step: 10, maxValue: 40 };
  }
  let step = Math.max(LATENCY_Y_TICK_MIN_STEP, niceStep(max / 4));
  if (!Number.isFinite(step * 4)) {
    const quarter = max / 4;
    step =
      LATENCY_Y_TICK_OVERFLOW_STEPS.find(
        (candidate) => candidate >= quarter && Number.isFinite(candidate * 4)
      ) ?? quarter;
  }
  const quantize = (value) =>
    step >= 1 ? Math.round(value) : Math.round(value * 10) / 10;
  const ticks = [0, 1, 2, 3, 4].map((index) => quantize(step * index));
  return {
    ticks,
    step: ticks[1],
    maxValue: ticks[ticks.length - 1],
  };
}

const pad2 = (value) => String(value).padStart(2, "0");

function formatLatencyAxisTime(timestamp) {
  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return "--";
  const date = new Date(ts * 1000);
  if (!Number.isFinite(date.getTime())) return "--";
  return `${pad2(date.getMonth() + 1)}/${pad2(date.getDate())} ${pad2(
    date.getHours()
  )}:${pad2(date.getMinutes())}`;
}

function formatTimeFull(timestamp) {
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || ts <= 0) return "--";
  const date = new Date(ts * 1000);
  if (!Number.isFinite(date.getTime())) return "--";
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(
    date.getDate()
  )} ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}

function summarizeLoss(series) {
  const values = (Array.isArray(series) ? series : []).filter(
    (value) => value !== null && value !== undefined && Number.isFinite(value)
  );
  if (!values.length) {
    return null;
  }
  const avg = values.reduce((sum, value) => sum + value, 0) / values.length;
  return avg;
}

function formatLossValue(loss, label = t("loss")) {
  if (loss === null || loss === undefined || !Number.isFinite(loss)) {
    return `${label} --`;
  }
  return `${label} ${loss.toFixed(1)}%`;
}

function resolveLatestHistoryValue(series) {
  if (!Array.isArray(series)) return null;
  for (let index = series.length - 1; index >= 0; index -= 1) {
    const value = series[index];
    if (value !== null && value !== undefined && Number.isFinite(value)) {
      return value;
    }
  }
  return null;
}

function latencyToneClass(value) {
  const latency = normalizeNumber(value);
  if (latency === null) {
    return "latency-unknown";
  }
  if (latency <= 100) {
    return "latency-good";
  }
  if (latency <= 300) {
    return "latency-warn";
  }
  return "latency-bad";
}

function summarizeTestSnapshot(test, rangeHistory, fallbackHistory) {
  const latestLatency =
    resolveLatestHistoryValue(rangeHistory?.latency) ??
    resolveLatestHistoryValue(fallbackHistory?.latency) ??
    normalizeNumber(test?.latency_ms);
  const averageLoss = summarizeLoss(rangeHistory?.loss);
  let latestLoss =
    resolveLatestHistoryValue(rangeHistory?.loss) ??
    resolveLatestHistoryValue(fallbackHistory?.loss) ??
    normalizeNumber(test?.packet_loss);
  if (latestLoss === null || latestLoss === undefined || !Number.isFinite(latestLoss)) {
    latestLoss = latestLatency === null ? 100 : 0;
  }
  const displayLoss = averageLoss ?? latestLoss;
  return {
    latency:
      latestLatency === null
        ? `${t("current")} --`
        : `${t("current")} ${formatLatency(latestLatency)}`,
    latencyTone: latencyToneClass(latestLatency),
    loss: formatLossValue(displayLoss, t("lossRate")),
  };
}

function formatCPUModel(cpu) {
  if (!cpu) return "--";
  const model = stripCPUFrequency(cpu.model || "");
  const cores = cpu.cores || 0;
  const parts = [];
  if (model) parts.push(model);
  if (cores) parts.push(`${cores} ${t("cores", cores)}`);
  return parts.length ? parts.join(" · ") : "--";
}

// 占用率阈值只用于样式 —— 写宽度的同时维护所属指标块的
// dataset.level（≥85 为 hot 红色、≥60 为 warn 橙黄色、否则默认绿色），CSS 按 [data-level] 着色
function setMetricLevel(miniEl, percent) {
  const block = miniEl?.closest(".summary-metric");
  if (!block) return;
  if (percent >= 85) {
    block.dataset.level = "hot";
  } else if (percent >= 60) {
    block.dataset.level = "warn";
  } else {
    delete block.dataset.level;
  }
}

// P-09：「--」空值占位显示为全角破折号「—」并用 .empty-value（--label-4）降噪；
// 长值完整内容放 title（CSS line-clamp: 2 截断）
function setDetailText(el, text) {
  if (!el) return;
  const value = String(text ?? "");
  const empty = value === "--";
  setText(el, empty ? "—" : value);
  el.classList.toggle("empty-value", empty);
  setTitle(el, empty ? "" : value);
}

// P-04（第 5 轮）：值为空的字段整行隐藏（不显示占位）。由渲染函数判断，
// 不用 CSS 隐藏；行内 display 由 JS 设置 / 清空（.info-row 的 display:flex
// 会覆盖 [hidden] 的 UA 样式，故不用 hidden 属性）
function setDetailRowHidden(el, hidden) {
  if (!el) return;
  const row = el.closest(".info-row");
  const nextDisplay = hidden ? "none" : "";
  if (row && row.style.display !== nextDisplay) {
    row.style.display = nextDisplay;
  }
}

function formatGPUOccupancy(gpus, isOffline = false) {
  const items = Array.isArray(gpus) ? gpus : [];
  if (items.length === 0) {
    return "";
  }
  let utilSum = 0;
  let utilCount = 0;
  let dedicatedMemUsed = 0;
  let dedicatedMemTotal = 0;
  let unifiedMemUsed = 0;
  for (let i = 0; i < items.length; i += 1) {
    const gpu = items[i];
    if (!gpu) continue;
    if (Number.isFinite(gpu.utilization_percent)) {
      utilSum += clamp(gpu.utilization_percent);
      utilCount += 1;
    }
    const hasDedicatedTotal = Number.isFinite(gpu.memory_total) && gpu.memory_total > 0;
    const hasMemUsed = Number.isFinite(gpu.memory_used) && gpu.memory_used > 0;
    if (hasDedicatedTotal) {
      dedicatedMemTotal += gpu.memory_total;
      if (hasMemUsed) {
        dedicatedMemUsed += gpu.memory_used;
      }
    } else if (hasMemUsed) {
      unifiedMemUsed += gpu.memory_used;
    }
  }
  const metricParts = [];
  if (!isOffline && utilCount > 0) {
    metricParts.push(`${Math.round(utilSum / utilCount)}%`);
  }
  if (dedicatedMemTotal > 0) {
    metricParts.push(`${formatBytes(dedicatedMemUsed)} / ${formatBytes(dedicatedMemTotal)}`);
  } else if (!isOffline && unifiedMemUsed > 0) {
    metricParts.push(formatBytes(unifiedMemUsed));
  }
  if (metricParts.length === 0) {
    if (isOffline) {
      return items.length > 1 ? `${items.length}× · ${t("offline")}` : t("offline");
    }
    return "--";
  }
  const parts = items.length > 1 ? [`${items.length}×`, ...metricParts] : metricParts;
  return parts.join(" · ");
}

function formatGPUSummaryMeta(gpus, isOffline = false) {
  const occupancy = formatGPUOccupancy(gpus, isOffline);
  if (!occupancy || occupancy === "--") {
    return "";
  }
  return `${t("gpu")} · ${occupancy}`;
}

function stripCPUFrequency(raw) {
  const value = String(raw || "").trim();
  if (!value) return "";
  const atIndex = value.indexOf("@");
  if (atIndex !== -1) {
    return value.slice(0, atIndex).trim();
  }
  return value.replace(/\s*\d+(?:\.\d+)?\s*GHz$/i, "").trim();
}

const PHYSICAL_HOST_MARKERS = new Set([
  "none",
  "physical",
  "baremetal",
  "bare-metal",
  "bare metal",
  "host",
  "dom0",
  "xen-dom0",
  "无",
  "物理机",
  "物理主机",
]);

function isPhysicalHostValue(raw) {
  const normalized = String(raw || "").trim().toLowerCase();
  return normalized !== "" && PHYSICAL_HOST_MARKERS.has(normalized);
}

function formatVirtualization(node, stats) {
  const override = String(node?.virtualization || "").trim();
  if (override) {
    return isPhysicalHostValue(override) ? "" : override;
  }
  const detected = String(stats?.virtualization || "").trim();
  if (!detected || isPhysicalHostValue(detected)) {
    return "";
  }
  return detected;
}

function containsCJK(text) {
  return /[\u3400-\u9fff\uf900-\ufaff]/.test(String(text || ""));
}

function formatDiskDeviceType(type, locale = publicLocale) {
  const raw = String(type || "").trim();
  if (!raw) return "";
  const normalized = raw.toLowerCase();
  if (normalized === "cloud" || raw === "云盘") return "HDD";
  const dict = PUBLIC_I18N[locale] || PUBLIC_I18N["zh-CN"];
  if (normalized === "network") return dict.diskTypeNetwork || raw;
  if (normalized === "fuse") return dict.diskTypeFUSE || raw;
  return raw;
}

// P-05（第 5 轮）：未填磁盘类型时返回空串，不再显示「未知」占位
function formatDiskType(node, stats) {
  return formatDiskDeviceType(node?.disk_type || stats?.disk_type || "");
}

// P-05（第 5 轮）：摘要改为「已用 / 总量」（数据来自 aggregateDisk，与百分比同源，D-02）；
// 填了类型时「NVMe · 651 GB / 994 GB」，未填只显示容量
function formatDiskMeta(node, stats, agg) {
  const typeLabel = formatDiskType(node, stats);
  const hasTotal = Number.isFinite(agg?.total) && agg.total > 0;
  if (!hasTotal) {
    return typeLabel || "--";
  }
  const capacity = `${formatBytes(agg?.used || 0)} / ${formatBytes(agg.total)}`;
  return typeLabel ? `${typeLabel} · ${capacity}` : capacity;
}

function calcNetPercent(net, speedMbps) {
  const maxMbps = Number(speedMbps || 0);
  if (!maxMbps || maxMbps <= 0) {
    return 0;
  }
  const totalMbps = ((net?.tx_bytes_per_sec || 0) + (net?.rx_bytes_per_sec || 0)) * 8 / 1_000_000;
  return clamp((totalMbps / maxMbps) * 100);
}

function formatTestName(test) {
  const name = (test.name || "").trim();
  if (name) return name;
  return t("unnamed");
}

function formatLatency(value) {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "--";
  }
  const unit = "ms";
  if (Math.abs(value) < Number.EPSILON) {
    return `0${unit}`;
  }
  if (value >= 1) return `${Math.round(value)}${unit}`;
  return `${value.toFixed(1)}${unit}`;
}

function testKey(test) {
  const type = (test.type || "icmp").toLowerCase();
  const host = (test.host || "").toLowerCase();
  const port = test.port || 0;
  const name = (test.name || "").toLowerCase();
  return `${type}|${host}|${port}|${name}`;
}

function testColor(key, index) {
  const palette = ["#4f7cff", "#22c55e", "#f97316", "#a855f7", "#facc15", "#14b8a6"];
  if (!key) {
    return palette[index % palette.length];
  }
  let hash = 0;
  for (let i = 0; i < key.length; i += 1) {
    hash = (hash * 31 + key.charCodeAt(i)) >>> 0;
  }
  return palette[hash % palette.length];
}

function tagColor(tag, index) {
  return testColor(tag, index);
}

function flagEmoji(code) {
  const normalized = (code || "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(normalized)) {
    return "";
  }
  const base = 0x1f1e6;
  const first = base + normalized.charCodeAt(0) - 65;
  const second = base + normalized.charCodeAt(1) - 65;
  return String.fromCodePoint(first, second) + " ";
}

function regionDisplayName(code, locale = publicLocale) {
  const normalized = (code || "").trim().toUpperCase();
  if (!normalized) return normalized;
  const displayNames = regionDisplayNamesFor(locale);
  return (
    (displayNames && typeof displayNames.of === "function"
      ? displayNames.of(normalized)
      : "") ||
    fallbackRegionNames[normalized] ||
    normalized
  );
}

function formatRegion(code) {
  const normalized = (code || "").trim().toUpperCase();
  if (!normalized) return "--";
  return `${flagEmoji(normalized)}${regionDisplayName(normalized)}`.trim();
}

function formatRemaining(expireAt, autoRenew, renewIntervalSec) {
  if (!expireAt) {
    return t("unset");
  }
  const now = Math.floor(Date.now() / 1000);
  const diff = expireAt - now;
  if (diff <= 0) {
    if (autoRenew && renewIntervalSec > 0) {
      const elapsed = now - expireAt;
      const remain = renewIntervalSec - (elapsed % renewIntervalSec);
      return formatDuration(remain);
    }
    return autoRenew ? t("renewing") : t("expired");
  }
  return formatDuration(diff);
}

function formatRemainingSummary(expireAt, autoRenew, renewIntervalSec) {
  if (!expireAt) {
    return "";
  }
  const value = formatRemaining(expireAt, autoRenew, renewIntervalSec);
  if (value === t("unset")) {
    return "";
  }
  if (value === t("expired") || value === t("renewing")) {
    return value;
  }
  return `${t("remainingPrefix")} ${value}`;
}

function formatDuration(seconds) {
  const safe = Math.max(0, Math.floor(seconds || 0));
  const days = Math.floor(safe / 86400);
  const hours = Math.floor((safe % 86400) / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  if (days > 0) return `${days}${t("days")} ${hours}${t("hours")}`;
  if (hours > 0) return `${hours}${t("hours")} ${minutes}${t("minutes")}`;
  return `${minutes}${t("minutes")}`;
}

function resolveDisplayName(node, stats) {
  const alias = node.alias || stats.node_alias;
  if (alias) return alias;
  const hostname = (stats.hostname || "").trim();
  const nodeName = (stats.node_name || "").trim();
  if (nodeName && nodeName !== hostname) {
    return nodeName;
  }
  const nodeID = (stats.node_id || "").trim();
  if (nodeID && nodeID !== hostname) {
    return nodeID;
  }
  return t("unnamedNode");
}

function clamp(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return 0;
  return Math.max(0, Math.min(100, num));
}

function formatLoad(cpu) {
  const toFinite = (value) => {
    const num = Number(value);
    return Number.isFinite(num) && num >= 0 ? num : 0;
  };
  const l1 = toFinite(cpu?.load1);
  const l5 = toFinite(cpu?.load5);
  const l15 = toFinite(cpu?.load15);
  return `${l1.toFixed(2)} / ${l5.toFixed(2)} / ${l15.toFixed(2)}`;
}

function formatBytes(bytes = 0) {
  const units = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
  let value = Number(bytes);
  if (!Number.isFinite(value) || value < 0) {
    value = 0;
  }
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  let decimals = Math.round(value * 10) / 10 >= 100 ? 0 : 1;
  const rounded = decimals === 0 ? Math.round(value) : Math.round(value * 10) / 10;
  if (rounded >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
    decimals = Math.round(value * 10) / 10 >= 100 ? 0 : 1;
  }
  return `${value.toFixed(decimals)} ${units[index]}`;
}

// 字节 → 十进制 SI 可读文本（1000 进制，与管理端月流量配额口径一致，B→EB，含四舍五入进位）
function formatDecimalBytes(bytes = 0) {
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

function normalizeTrafficLimitType(raw) {
  const value = String(raw || "").trim().toLowerCase();
  if (value === "max" || value === "up" || value === "down") {
    return value;
  }
  return "sum";
}

function normalizeTrafficResetDay(raw) {
  const day = Math.floor(Number(raw || 0));
  if (!Number.isFinite(day) || day < 1) return 1;
  return Math.min(31, day);
}

function formatTrafficCycleWindow(cycleStartSec, resetDay) {
  const startSec = Number(cycleStartSec);
  if (!Number.isFinite(startSec) || startSec <= 0) {
    return "";
  }
  const startDate = new Date(startSec * 1000);
  if (!Number.isFinite(startDate.getTime())) {
    return "";
  }
  const safeResetDay = normalizeTrafficResetDay(resetDay);
  const startYear = startDate.getFullYear();
  const startMonthIndex = startDate.getMonth();
  const nextMonthFirst = new Date(startYear, startMonthIndex + 1, 1);
  const nextYear = nextMonthFirst.getFullYear();
  const nextMonthIndex = nextMonthFirst.getMonth();
  const daysInNextMonth = new Date(nextYear, nextMonthIndex + 1, 0).getDate();
  const nextDay = Math.min(safeResetDay, daysInNextMonth);
  const startStr = `${startYear}-${pad2(startMonthIndex + 1)}-${pad2(startDate.getDate())}`;
  const endStr = `${nextYear}-${pad2(nextMonthIndex + 1)}-${pad2(nextDay)}`;
  return `${startStr} ~ ${endStr}`;
}

function formatTrafficModeShort(limitType) {
  switch (normalizeTrafficLimitType(limitType)) {
    case "max":
      return t("trafficModeMax");
    case "up":
      return t("trafficModeUp");
    case "down":
      return t("trafficModeDown");
    default:
      return t("trafficModeSum");
  }
}

function formatTrafficModeFull(limitType) {
  switch (normalizeTrafficLimitType(limitType)) {
    case "max":
      return t("trafficModeFullMax");
    case "up":
      return t("trafficModeFullUp");
    case "down":
      return t("trafficModeFullDown");
    default:
      return t("trafficModeFullSum");
  }
}

function formatRate(bytes = 0) {
  return `${formatBytes(bytes)}/s`;
}

function formatTime(timestamp) {
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || ts <= 0) return "--";
  const date = new Date(ts * 1000);
  if (!Number.isFinite(date.getTime())) return "--";
  return `${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
}

function formatUptime(seconds = 0) {
  const num = Number(seconds);
  const safe = Number.isFinite(num) && num > 0 ? Math.floor(num) : 0;
  const days = Math.floor(safe / 86400);
  const hours = Math.floor((safe % 86400) / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

function aggregateDisk(list) {
  let total = 0;
  let used = 0;
  (Array.isArray(list) ? list : []).forEach((item) => {
    if (!item || typeof item !== "object") return;
    const itemTotal = Number(item.total);
    const itemUsed = Number(item.used);
    if (Number.isFinite(itemTotal) && itemTotal > 0) total += itemTotal;
    if (Number.isFinite(itemUsed) && itemUsed > 0) used += itemUsed;
  });
  const percent = total > 0 ? clamp((used / total) * 100) : 0;
  return { total, used, percent };
}

// 启动时同步读取本地语言偏好并立即翻译静态节点，消除 en-US 首屏中文闪烁
publicLocale = loadPublicLocalePreference("zh-CN");
applyStaticTranslations();
if (nodeSearchInput && nodeSearchInput.value) {
  state.searchQuery = nodeSearchInput.value;
}
syncSearchClearButton();
updateFooter();
loadTestHistoryCache();
window.setInterval(refreshRealtimeStatus, 1000);
startPublicSnapshotFallbackPolling();

// 标签页切到后台时保持 WebSocket 持续在线并继续接收实时推送（不暂停、不主动断开），
// 仅停止后台易受节流误伤的超时断连看门狗；切回前台时立即冲刷最新渲染帧并恢复看门狗。
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    flushHistoryCacheNow();
    suspendWatchdogForHiddenTab();
    return;
  }
  state.wsPageHidden = false;
  acquireLiveWebSocketLock();
  state.lastRealtimeTickAt = Date.now();
  startPublicSnapshotFallbackPolling();
  flushPendingRender();
  scheduleRender();
  recoverConnectionAfterWake({ fromVisibility: true });
});

document.addEventListener("freeze", () => {
  pauseWebSocketForProcessFreeze();
});

document.addEventListener("resume", () => {
  if (document.hidden) {
    return;
  }
  state.wsPageHidden = false;
  acquireLiveWebSocketLock();
  state.lastRealtimeTickAt = Date.now();
  startPublicSnapshotFallbackPolling();
  flushPendingRender();
  scheduleRender();
  recoverConnectionAfterWake({ fromVisibility: true });
});

// 仅在关闭页面或同标签页跳转离开时释放共享锁并关闭 socket，使浏览器可保留 BFCache；
// 切回时在 pageshow 立即无缝恢复连接与数据，避免整页重新加载或闪现断线提示。
window.addEventListener("pagehide", () => {
  flushHistoryCacheNow();
  state.wsPageHidden = true;
  state.wsPausedOnServer = false;
  releaseLiveWebSocketLock();
  clearInitialSnapshotFallbackTimer();
  clearReconnectTimer();
  clearWSWatchdog();
  clearWSProbeTimer();
  clearWSKeepaliveTimer();
  stopPublicSnapshotFallbackPolling();
  const active = state.wsConnection;
  state.wsConnection = null;
  state.wsConnectStartedAt = 0;
  if (
    active &&
    (active.readyState === WebSocket.CONNECTING ||
      active.readyState === WebSocket.OPEN)
  ) {
    try {
      active.close();
    } catch {
      // ignore close errors on pagehide
    }
  }
});

window.addEventListener("pageshow", (event) => {
  if (!event.persisted && !state.wsPageHidden && (!state.hasReceivedSnapshot || hasHealthySocket())) {
    return;
  }
  state.wsPageHidden = false;
  acquireLiveWebSocketLock();
  const now = Date.now();
  state.lastRealtimeTickAt = now;
  state.consecutiveSyncFailures = 0;
  state.wsDisconnectedAt = now;
  startPublicSnapshotFallbackPolling();
  flushPendingRender();
  scheduleRender();
  recoverConnectionAfterWake({
    fromVisibility: true,
    refreshSnapshot: Boolean(event.persisted),
  });
});

window.addEventListener("focus", () => {
  if (document.hidden || state.wsPageHidden || hasHealthySocket()) {
    return;
  }
  state.lastRealtimeTickAt = Date.now();
  recoverConnectionAfterWake({ fromVisibility: true });
});

window.addEventListener("online", () => {
  state.lastRealtimeTickAt = Date.now();
  recoverConnectionAfterWake({ force: true, refreshSnapshot: true });
  retryFailedOpenNodeHistories();
});

window.addEventListener("offline", () => {
  clearReconnectTimer();
  clearWSProbeTimer();
  updateConnectionBanner();
});

connectWS();
scheduleInitialSnapshotFallback();
})();
