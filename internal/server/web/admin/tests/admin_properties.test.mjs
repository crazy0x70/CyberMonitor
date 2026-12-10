import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { registerHooks } from "node:module";
import { pathToFileURL } from "node:url";

const ADMIN_DIR = path.resolve(import.meta.dirname, "..");

// Extract balanced block starting at the first `openChar` at or after `startIdx`.
function extractBalancedBlock(source, startIdx, openChar = "{", closeChar = "}") {
  const openPos = source.indexOf(openChar, startIdx);
  assert.ok(openPos >= 0, `Could not find ${openChar} starting at index ${startIdx}`);
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = openPos; i < source.length; i += 1) {
    const ch = source[i];
    const next = source[i + 1] || "";
    if (inLineComment) {
      if (ch === "\n") inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inTemplate) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === "`") {
        inTemplate = false;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "`") {
      inTemplate = true;
      continue;
    }
    if (ch === openChar) {
      depth += 1;
    } else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) {
        return { start: openPos, end: i + 1, text: source.slice(openPos, i + 1) };
      }
    }
  }
  assert.fail(`Unbalanced ${openChar}...${closeChar} starting at index ${startIdx}`);
}

// Resolve Vite's `@/*` alias, stub `@cloudflare/kumo` (`cn`), and expose internal
// pure slices from TSX/TS modules cleanly via Node 26 native `module-typescript`.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "@cloudflare/kumo") {
      return {
        url: 'data:text/javascript,export function cn(...a){return a.filter(Boolean).join(" ");}',
        shortCircuit: true,
      };
    }
    if (specifier.startsWith("@/")) {
      const base = path.join(ADMIN_DIR, specifier.slice(2));
      for (const ext of ["", ".ts", ".tsx", ".js", ".mjs"]) {
        const candidate = `${base}${ext}`;
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return nextResolve(pathToFileURL(candidate).href, context);
        }
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url.endsWith("admin-i18n.ts?internals")) {
      const file = new URL(url.slice(0, -"?internals".length));
      const src = fs.readFileSync(file, "utf8");
      return {
        format: "module-typescript",
        source: `${src}\nexport const __I18N_INTERNALS__ = { ADMIN_ZH_TO_EN_ENTRIES, ADMIN_TRANSLATABLE_CHAR_RE, ADMIN_TEXT_PATTERNS, pluralEn };\n`,
        shortCircuit: true,
      };
    }
    if (url.endsWith("BasicSettings.tsx?validation-slice")) {
      const file = new URL(url.slice(0, -"?validation-slice".length));
      const src = fs.readFileSync(file, "utf8");
      const parseIdx = src.indexOf("function parseStrictIntegerInput(");
      assert.ok(parseIdx >= 0, "BasicSettings.tsx must define parseStrictIntegerInput");
      const parseFnSrc = src.slice(parseIdx, extractBalancedBlock(src, parseIdx).end);
      const lockStart = src.indexOf("const failLimit = parseStrictIntegerInput(loginFailLimit);");
      const lockEnd = src.indexOf("const agentEndpointError = validateAgentEndpointInput(agentEndpoint);", lockStart);
      assert.ok(lockStart >= 0 && lockEnd > lockStart, "BasicSettings.tsx must contain lockout + Turnstile validation block");
      const checkBody = src.slice(lockStart, lockEnd);
      return {
        format: "module-typescript",
        source: `
import { MAX_LOGIN_DURATION_MINUTES } from "@/lib/basic-settings-validation";
export ${parseFnSrc}
export function runLockoutAndTurnstileCheck(params: {
  loginFailLimit: string;
  loginFailWindow: string;
  loginLockMinutes: string;
  turnstileSiteKey: string;
  turnstileSecretKey: string;
  savedTurnstileSiteKey: string;
}) {
  const { loginFailLimit, loginFailWindow, loginLockMinutes, turnstileSiteKey, turnstileSecretKey } = params;
  const settings = { turnstile_site_key: params.savedTurnstileSiteKey };
  ${checkBody}
  return null;
}
`,
        shortCircuit: true,
      };
    }
    if (url.endsWith("GroupManagement.tsx?analyze-slice")) {
      const file = new URL(url.slice(0, -"?analyze-slice".length));
      const src = fs.readFileSync(file, "utf8");
      const reservedIdx = src.indexOf("const RESERVED_GROUP_NAMES =");
      const analyzeIdx = src.indexOf("function analyzeDraftTree(");
      assert.ok(reservedIdx >= 0 && analyzeIdx > reservedIdx, "GroupManagement.tsx must define RESERVED_GROUP_NAMES and analyzeDraftTree");
      const slice = src.slice(reservedIdx, extractBalancedBlock(src, analyzeIdx).end);
      return {
        format: "module-typescript",
        source: `type EditableGroupNode = { id: string; name: string; children?: Array<{ id: string; name: string }> };
type ValidationIssue = { key: string; message: string; target?: { groupIndex: number; tagIndex?: number } };
type DraftTreeAnalysis = { validationIssues: ValidationIssue[]; validationLookup: { groupErrors: Record<string, string>; tagErrors: Record<string, string> } };
${slice}
export { analyzeDraftTree };
`,
        shortCircuit: true,
      };
    }
    return nextLoad(url, context);
  },
});

const {
  MAX_LOGIN_DURATION_MINUTES,
  isAmbiguousIPv4LiteralHost,
  isValidOIDCIssuerURL,
  validateAdminPathInput,
  validateAgentEndpointInput,
  validatePublicImageURL,
} = await import("../lib/basic-settings-validation.ts");

const {
  CHANNEL_TYPES,
  CHANNEL_TYPE_SPECS,
  hasImportedSecretsRecovery,
  inspectImportedSecretsRecovery,
  missingRequiredChannelFields,
  missingSecretChannelsNotice,
  normalizeChannelType,
  validateChannelDraft,
} = await import("../lib/notify-channels.ts");

const {
  ALERT_METRIC_SPECS,
  OFFLINE_ALERT_RULE_ID,
  buildRulePayload,
  copyRuleDraft,
  formatRulePreviewValue,
  generateRuleID,
  makeRuleDraft,
  ruleAlertRatioPct,
  ruleConditionText,
  ruleDurationLabel,
  ruleRecoverRatioPct,
  ruleScopeText,
  validateRuleDraft,
} = await import("../lib/alert-rules.ts");

const {
  ADMIN_LOCALE_STORAGE_KEY,
  adminBrowserTitleForLocale,
  adminText,
  normalizeAdminLocale,
  translateAdminDOM,
  translateAdminMutations,
  __I18N_INTERNALS__,
} = await import("../lib/admin-i18n.ts?internals");

const {
  parseStrictIntegerInput,
  runLockoutAndTurnstileCheck,
} = await import("../src/pages/BasicSettings.tsx?validation-slice");

const { analyzeDraftTree } = await import("../src/pages/GroupManagement.tsx?analyze-slice");

function readAdminFile(...segments) {
  return fs.readFileSync(path.join(ADMIN_DIR, ...segments), "utf8");
}

function listFilesRecursive(dir, exts) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(full, exts));
    } else if (exts.some((ext) => entry.name.endsWith(ext))) {
      results.push(full);
    }
  }
  return results;
}

function mulberry32(seed) {
  let state = seed >>> 0;
  return function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick(rng, arr) {
  return arr[Math.floor(rng() * arr.length)];
}

// Minimal DOM implementation to exercise real `translateAdminDOM` (TreeWalker + WeakMap restoration).
function withFakeI18nDOM(fn) {
  const prevDocument = globalThis.document;
  const prevNodeFilter = globalThis.NodeFilter;
  const prevElement = globalThis.Element;
  const prevText = globalThis.Text;

  class FakeElement {
    constructor(tagName = "DIV", attrs = {}) {
      this.tagName = String(tagName).toUpperCase();
      this.isConnected = true;
      this.isContentEditable = false;
      this.parentElement = null;
      this.children = [];
      this.attrs = new Map(Object.entries(attrs));
    }
    append(node) {
      node.parentElement = this;
      this.children.push(node);
      return node;
    }
    getAttribute(name) {
      return this.attrs.has(name) ? this.attrs.get(name) : null;
    }
    setAttribute(name, value) {
      this.attrs.set(name, String(value));
    }
    closest(selector) {
      const checks = selector.split(",").map((s) => s.trim().toLowerCase());
      let cur = this;
      while (cur) {
        for (const sel of checks) {
          if (sel === "[data-admin-i18n-skip]" && cur.attrs.has("data-admin-i18n-skip")) {
            return cur;
          }
          if (cur.tagName.toLowerCase() === sel) {
            return cur;
          }
        }
        cur = cur.parentElement;
      }
      return null;
    }
    querySelectorAll(selector) {
      const wanted = [...selector.matchAll(/\[([a-z-]+)\]/g)].map((m) => m[1]);
      const out = [];
      const visit = (el) => {
        for (const child of el.children) {
          if (child instanceof FakeElement) {
            if (wanted.some((attr) => child.attrs.has(attr))) {
              out.push(child);
            }
            visit(child);
          }
        }
      };
      visit(this);
      return out;
    }
  }

  class FakeText {
    constructor(value) {
      this.nodeValue = String(value);
      this.isConnected = true;
      this.parentElement = null;
    }
  }

  const NodeFilterStub = {
    SHOW_TEXT: 4,
    FILTER_ACCEPT: 1,
    FILTER_REJECT: 2,
  };

  globalThis.Element = FakeElement;
  globalThis.Text = FakeText;
  globalThis.NodeFilter = NodeFilterStub;
  globalThis.document = {
    createTreeWalker(root, _whatToShow, filter) {
      const nodes = [];
      const visit = (el) => {
        for (const child of el.children || []) {
          if (child instanceof FakeText) {
            const verdict = filter?.acceptNode ? filter.acceptNode(child) : NodeFilterStub.FILTER_ACCEPT;
            if (verdict === NodeFilterStub.FILTER_ACCEPT) {
              nodes.push(child);
            }
          } else if (child instanceof FakeElement) {
            visit(child);
          }
        }
      };
      visit(root);
      let idx = -1;
      return {
        currentNode: null,
        nextNode() {
          idx += 1;
          if (idx >= nodes.length) return false;
          this.currentNode = nodes[idx];
          return true;
        },
      };
    },
  };

  try {
    return fn({ FakeElement, FakeText });
  } finally {
    globalThis.document = prevDocument;
    globalThis.NodeFilter = prevNodeFilter;
    globalThis.Element = prevElement;
    globalThis.Text = prevText;
  }
}

test("IT-32 P4+S2 / IT-23 R10 #1: admin-i18n zhToEn integrity, ASCII regex bypass, pluralEn, Docker errors, and zero enToZh/toZh regressions", () => {
  const src = readAdminFile("lib", "admin-i18n.ts");

  // Zero unreachable reverse-translation engine regressions.
  assert.equal(/\benToZh\b/.test(src), false, "Dead reverse map enToZh must not reappear in admin-i18n.ts");
  assert.equal(/\btoZh\b/.test(src), false, "Dead reverse helper toZh must not reappear in admin-i18n.ts");
  assert.equal(/ADMIN_EN_TO_ZH/.test(src), false, "Dead ADMIN_EN_TO_ZH table must not reappear");

  const { ADMIN_ZH_TO_EN_ENTRIES, ADMIN_TRANSLATABLE_CHAR_RE, ADMIN_TEXT_PATTERNS } = __I18N_INTERNALS__;
  assert.ok(ADMIN_ZH_TO_EN_ENTRIES.length > 500, `Expected >500 zhToEn entries, got ${ADMIN_ZH_TO_EN_ENTRIES.length}`);
  assert.ok(ADMIN_TEXT_PATTERNS.length >= 100, `Expected >=100 dynamic patterns, got ${ADMIN_TEXT_PATTERNS.length}`);

  const seenZh = new Set();
  for (const [zh, en] of ADMIN_ZH_TO_EN_ENTRIES) {
    assert.ok(typeof zh === "string" && zh.length > 0, "Empty zh key in ADMIN_ZH_TO_EN_ENTRIES");
    assert.ok(typeof en === "string" && en.length > 0, `Empty en value for "${zh}"`);
    assert.ok(!seenZh.has(zh), `Duplicate zh key in ADMIN_ZH_TO_EN_ENTRIES: "${zh}"`);
    seenZh.add(zh);
    assert.ok(
      ADMIN_TRANSLATABLE_CHAR_RE.test(zh),
      `zhToEn key "${zh}" lacks translatable non-ASCII char matched by ADMIN_TRANSLATABLE_CHAR_RE`,
    );
    assert.equal(adminText("en-US", zh), en);
    assert.equal(adminText("zh-CN", zh), zh);
  }

  assert.equal(normalizeAdminLocale("en_US"), "en-US");
  assert.equal(normalizeAdminLocale("en-us"), "en-US");
  assert.equal(normalizeAdminLocale("zh-CN"), "zh-CN");
  assert.equal(normalizeAdminLocale("fr-FR"), "zh-CN");
  assert.equal(adminBrowserTitleForLocale("en-US", "CyberMonitor"), "CyberMonitor Admin");
  assert.equal(adminBrowserTitleForLocale("zh-CN", "CyberMonitor"), "CyberMonitor 管理后台");

  // Behavioral DOM execution: pure ASCII/numeric bypass (0 regex match calls!), pluralEn, Docker errors, WeakMap round-trip.
  withFakeI18nDOM(({ FakeElement, FakeText }) => {
    const rng = mulberry32(0x20260032);
    const asciiSamples = [
      "42.5%",
      "11:04:28",
      "↑ 1.2 MB/s",
      "↓ 840 KB/s",
      "192.168.1.1",
      "2606:2800:220:1::1",
      "node-us-west-01",
      "v1.0.1",
      "TCP",
      "ICMP",
      "0 / 0",
      "100 ms",
      "2026-12-10 03:53:30",
      "Ubuntu 24.04 LTS",
      "--",
      "—",
    ];
    const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .:/-%_@#()[]+-";
    for (let i = 0; i < 120; i += 1) {
      const len = 1 + Math.floor(rng() * 24);
      let s = "";
      for (let j = 0; j < len; j += 1) s += chars[Math.floor(rng() * chars.length)];
      asciiSamples.push(s);
    }

    const asciiRoot = new FakeElement("DIV");
    const asciiNodes = asciiSamples.map((text) => {
      const span = asciiRoot.append(new FakeElement("SPAN", { title: text, "aria-label": text }));
      return span.append(new FakeText(text));
    });

    const origMatch = String.prototype.match;
    let regexMatchCalls = 0;
    String.prototype.match = function patchedMatch(...args) {
      regexMatchCalls += 1;
      return origMatch.apply(this, args);
    };
    try {
      translateAdminDOM(asciiRoot, "en-US");
    } finally {
      String.prototype.match = origMatch;
    }

    assert.equal(
      regexMatchCalls,
      0,
      `Pure ASCII/numeric strings must bypass all ADMIN_TEXT_PATTERNS regexes (saw ${regexMatchCalls} match calls)`,
    );
    for (let i = 0; i < asciiNodes.length; i += 1) {
      assert.equal(asciiNodes[i].nodeValue, asciiSamples[i]);
    }

    // pluralEn + Docker error + attribute + skip-marker + WeakMap lossless round-trip.
    const translationCases = [
      ["0 个标签", "0 tags"],
      ["1 个标签", "1 tag"],
      ["2 个标签", "2 tags"],
      ["11 个标签", "11 tags"],
      ["21 个标签", "21 tags"],
      ["0 个节点", "0 nodes"],
      ["1 个节点", "1 node"],
      ["2 个节点", "2 nodes"],
      ["11 个节点", "11 nodes"],
      ["21 个节点", "21 nodes"],
      ["0 个分组", "0 groups"],
      ["1 个分组", "1 group"],
      ["2 个分组", "2 groups"],
      ["11 个分组", "11 groups"],
      ["21 个分组", "21 groups"],
      ["1 个标签 · 1 个节点", "1 tag · 1 node"],
      ["0 个标签 · 2 个节点", "0 tags · 2 nodes"],
      ["21 个标签 · 11 个节点", "21 tags · 11 nodes"],
      ["1 个节点（手动）", "1 node (manual)"],
      ["2 个节点（手动）", "2 nodes (manual)"],
      ["共 0 个有效标签", "0 valid tags total"],
      ["共 1 个有效标签", "1 valid tag total"],
      ["共 21 个有效标签", "21 valid tags total"],
      [
        "解析 Docker 目标镜像失败: invalid reference format",
        "Failed to parse Docker target image: invalid reference format",
      ],
      [
        "Docker 部署请设置 CM_ENABLE_DOCKER_UPDATE=1 并挂载 /var/run/docker.sock 以启用后台一键更新；否则请拉取最新镜像并重建容器",
        "For Docker deployments, set CM_ENABLE_DOCKER_UPDATE=1 and mount /var/run/docker.sock to enable one-click updates; otherwise pull the latest image and recreate the container",
      ],
      [
        "Docker Agent 容器内二进制目录不可写且未启用 Docker 托管更新；请保持 /app 可写以启用容器内直接更新，或在只读根文件系统下设置 CM_ENABLE_DOCKER_UPDATE=1 并挂载 /var/run/docker.sock",
        "The Docker Agent binary directory inside the container is not writable and Docker-managed updates are not enabled; keep /app writable for in-container direct updates, or set CM_ENABLE_DOCKER_UPDATE=1 and mount /var/run/docker.sock on a read-only root filesystem",
      ],
      [
        "当前 Docker Agent 未启用远程更新（请更新至支持容器内直接更新的新版镜像并保持 /app 可写；若使用只读根文件系统，可设置 CM_ENABLE_DOCKER_UPDATE=1 并挂载 /var/run/docker.sock）",
        "Remote updates are not enabled on this Docker Agent (update to a newer image that supports in-container direct updates and keep /app writable; if using a read-only root filesystem, set CM_ENABLE_DOCKER_UPDATE=1 and mount /var/run/docker.sock)",
      ],
    ];

    const root = new FakeElement("DIV");
    const pairs = translationCases.map(([zh, en]) => {
      const el = root.append(new FakeElement("P", { title: zh, "aria-label": zh }));
      const textNode = el.append(new FakeText(zh));
      return { el, textNode, zh, en };
    });

    // Skip-marked element must remain untouched even in en-US.
    const skippedEl = root.append(new FakeElement("SPAN", { "data-admin-i18n-skip": "" }));
    const skippedText = skippedEl.append(new FakeText("1 个节点"));

    translateAdminDOM(root, "en-US");
    for (const { el, textNode, zh, en } of pairs) {
      assert.equal(textNode.nodeValue, en, `Failed translating "${zh}"`);
      assert.equal(el.getAttribute("title"), en);
      assert.equal(el.getAttribute("aria-label"), en);
      assert.equal(/[\u4e00-\u9fff]/.test(textNode.nodeValue), false, `Residual CJK in "${textNode.nodeValue}"`);
    }
    assert.equal(skippedText.nodeValue, "1 个节点");

    // Round-trip back to zh-CN via WeakMap restores exact original strings losslessly.
    translateAdminDOM(root, "zh-CN");
    for (const { el, textNode, zh } of pairs) {
      assert.equal(textNode.nodeValue, zh, `WeakMap failed restoring "${zh}"`);
      assert.equal(el.getAttribute("title"), zh);
      assert.equal(el.getAttribute("aria-label"), zh);
    }

    // Incremental MutationObserver path (`translateAdminMutations`) translates added nodes & ignores pure ASCII.
    const mutEl = new FakeElement("DIV", { "aria-label": "关闭" });
    const mutZh = mutEl.append(new FakeText("1 个标签"));
    const mutAscii = mutEl.append(new FakeText("99.9%"));
    translateAdminMutations(
      [{ type: "childList", target: root, addedNodes: [mutEl] }],
      "en-US",
    );
    assert.equal(mutZh.nodeValue, "1 tag");
    assert.equal(mutAscii.nodeValue, "99.9%");
    assert.equal(mutEl.getAttribute("aria-label"), "Close");
  });
});

test("IT-14 / IT-33 I3.10: basic-settings-validation enforces server parity across 500+ generated URLs, IPv4s, OIDC, admin_path, Turnstile truth table & lockout bounds", () => {
  const rng = mulberry32(0x20260033);

  // 1. Ambiguous IPv4 literals
  const ambiguousHosts = [
    "0177.0.0.1",
    "010.0.0.1",
    "127.0.0.01",
    "2130706433",
    "0",
    "167772161",
    "127.1",
    "10.1.2",
    "192.168.1",
    "0x7f.0.0.1",
    "0x7f000001",
    "256.0.0.1",
    "999.1.1.1",
    "0177.0.0.1.",
    "[2130706433]",
  ];
  for (const host of ambiguousHosts) {
    assert.equal(isAmbiguousIPv4LiteralHost(host), true, `Expected ambiguous IPv4: ${host}`);
  }
  const nonAmbiguousHosts = [
    "",
    "127.0.0.1",
    "93.184.216.34",
    "0.0.0.0",
    "255.255.255.255",
    "example.com",
    "01.cdn.example.com",
    "::1",
    "2606:2800:220:1::1",
  ];
  for (const host of nonAmbiguousHosts) {
    assert.equal(isAmbiguousIPv4LiteralHost(host), false, `Expected non-ambiguous host: ${host}`);
  }
  for (let i = 0; i < 120; i += 1) {
    const a = Math.floor(rng() * 256);
    const b = Math.floor(rng() * 256);
    const c = Math.floor(rng() * 256);
    const d = Math.floor(rng() * 256);
    assert.equal(isAmbiguousIPv4LiteralHost(`${a}.${b}.${c}.${d}`), false);
    assert.equal(isAmbiguousIPv4LiteralHost(`${a}.${b}`), true);
    assert.equal(isAmbiguousIPv4LiteralHost(`0${a}.${b}.${c}.${d}`), true);
    assert.equal(isAmbiguousIPv4LiteralHost(String(((a << 24) >>> 0) + (b << 16) + (c << 8) + d)), true);
  }

  // 2. Public image URLs (site_icon & site_background_image)
  const validImageURLs = [
    "",
    "   ",
    "assets/logo.png",
    "./assets/icon.svg",
    "/img/a b.png",
    "/static/bg.webp?v=2",
    "https://cdn.example.com/logo.png",
    "http://93.184.216.34/bg.jpg?w=1200",
    "https://[2606:2800:220:1::1]/icon.svg",
  ];
  const invalidImageURLs = [
    "//evil.example.com/a.png",
    "javascript:alert(1)",
    "data:image/svg+xml,<svg/>",
    "ftp://example.com/a.png",
    "https://example.com/a/../b.png",
    "https://example.com/%2e%2e/secret.png",
    "https://example.com/%252e%252e/secret.png",
    "/%2e%2e/secret.png",
    "/%252e%252e/secret.png",
    "/%25252e%25252e/secret.png",
    "../secret.png",
    "assets/../secret.png",
    "https://example.com/a.png#frag",
    "/assets/a.png#frag",
    "https://user:pass@example.com/a.png",
    "https://:@example.com/a.png",
    "http://0177.0.0.1/a.png",
    "http://2130706433/a.png",
    "http://127.1/a.png",
    "http://0x7f000001/a.png",
    "https://example.com/a\\b.png",
    "/assets\\logo.png",
    "https://example.com/a\nb.png",
    "https://example.com/a\x00.png",
    "/assets/%ZZ.png",
    "bad:seg/logo.png",
  ];
  for (const field of ["站点 Icon", "首页背景图"]) {
    for (const url of validImageURLs) {
      assert.equal(validatePublicImageURL(url, field), null, `${field} should accept "${url}"`);
    }
    for (const url of invalidImageURLs) {
      assert.notEqual(validatePublicImageURL(url, field), null, `${field} should reject "${url}"`);
    }
  }
  const domains = ["cdn.example.com", "img.cybermonitor.org", "static.example.net"];
  const exts = ["png", "svg", "webp", "jpg"];
  for (let i = 0; i < 150; i += 1) {
    const seg = `f${Math.floor(rng() * 9999)}`;
    const ext = pick(rng, exts);
    const kind = i % 5;
    if (kind === 0) {
      assert.equal(validatePublicImageURL(`https://${pick(rng, domains)}/${seg}.${ext}`, "站点 Icon"), null);
    } else if (kind === 1) {
      assert.equal(validatePublicImageURL(`assets/${seg}/icon.${ext}`, "首页背景图"), null);
    } else if (kind === 2) {
      const trav = pick(rng, ["..", "%2e%2e", "%2E%2e", "%252e%252e"]);
      assert.notEqual(validatePublicImageURL(`https://${pick(rng, domains)}/${seg}/${trav}/x.${ext}`, "站点 Icon"), null);
    } else if (kind === 3) {
      assert.notEqual(validatePublicImageURL(`https://${pick(rng, domains)}/${seg}.${ext}#h${i}`, "首页背景图"), null);
    } else {
      assert.notEqual(validatePublicImageURL(`https://u${i}:p@${pick(rng, domains)}/${seg}.${ext}`, "站点 Icon"), null);
    }
  }

  // 3. Agent endpoint validation
  const validAgentEndpoints = [
    "",
    "   ",
    "https://monitor.example.com",
    "http://monitor.example.com:8080",
    "https://monitor.example.com/prefix",
    "http://192.168.1.10:8080",
    "http://[::1]:8080",
  ];
  const invalidAgentEndpoints = [
    "/relative/path",
    "monitor.example.com",
    "ws://monitor.example.com",
    "ftp://monitor.example.com",
    "javascript:alert(1)",
    "https://monitor.example.com?foo=bar",
    "https://monitor.example.com#frag",
    "https://user:pass@monitor.example.com",
    "https://:@monitor.example.com",
    "http://0177.0.0.1:8080",
    "http://2130706433:8080",
    "http://127.1:8080",
    "https://monitor.example.com/a\r\nb",
    "https://monitor.example.com/a\x00b",
    "http://[fe80::1%25eth0]:8080",
  ];
  for (const ep of validAgentEndpoints) {
    assert.equal(validateAgentEndpointInput(ep), null, `agent_endpoint should accept "${ep}"`);
  }
  for (const ep of invalidAgentEndpoints) {
    assert.notEqual(validateAgentEndpointInput(ep), null, `agent_endpoint should reject "${ep}"`);
  }
  for (let i = 0; i < 60; i += 1) {
    const scheme = i % 2 === 0 ? "https" : "http";
    const port = 1024 + Math.floor(rng() * 60000);
    const kind = i % 4;
    if (kind === 0) {
      assert.equal(validateAgentEndpointInput(`${scheme}://agent-${i}.example.com:${port}/cm`), null);
    } else if (kind === 1) {
      assert.notEqual(validateAgentEndpointInput(`${scheme}://agent-${i}.example.com:${port}?k=${i}`), null);
    } else if (kind === 2) {
      assert.notEqual(validateAgentEndpointInput(`${scheme}://agent-${i}.example.com:${port}#h${i}`), null);
    } else {
      assert.notEqual(validateAgentEndpointInput(`${scheme}://u:p@agent-${i}.example.com:${port}`), null);
    }
  }

  // 4. OIDC issuer URL (public https:// only, anti-SSRF parity with Go netguard + oauth.go)
  const validOIDCIssuers = [
    "https://accounts.google.com",
    "https://auth.example.com/realms/prod",
    "https://93.184.216.34:8443/oidc",
    "https://1.1.1.1/oidc",
    "https://[2606:2800:220:1:248:1893:25c8:1946]/oidc",
  ];
  const invalidOIDCIssuers = [
    "",
    "http://accounts.google.com",
    "https://localhost",
    "https://sub.localhost/oidc",
    "https://127.0.0.1",
    "https://127.0.0.1:8443",
    "https://127.255.255.254",
    "https://[::1]",
    "https://[::ffff:127.0.0.1]",
    "https://10.0.0.1",
    "https://172.16.0.1",
    "https://172.31.255.254",
    "https://192.168.1.1",
    "https://100.64.0.1",
    "https://100.100.100.200",
    "https://169.254.169.254",
    "https://[::ffff:169.254.169.254]",
    "https://[fd00:ec2::254]",
    "https://[fc00::1]",
    "https://[fe80::1]",
    "https://[fe80::1%25eth0]",
    "https://[ff02::1]",
    "https://[2001:db8::1]",
    "https://0.0.0.0",
    "https://224.0.0.1",
    "https://192.0.2.1",
    "https://198.18.0.1",
    "https://198.51.100.1",
    "https://203.0.113.1",
    "https://0177.0.0.1",
    "https://2130706433",
    "https://127.1",
    "https://user:pass@accounts.google.com",
    "https://:@accounts.google.com",
    "https://accounts.google.com?a=1",
    "https://accounts.google.com#frag",
    "https://accounts.google.com/path with space",
  ];
  for (const issuer of validOIDCIssuers) {
    assert.equal(isValidOIDCIssuerURL(issuer), true, `OIDC issuer should accept "${issuer}"`);
  }
  for (const issuer of invalidOIDCIssuers) {
    assert.equal(isValidOIDCIssuerURL(issuer), false, `OIDC issuer should reject "${issuer}"`);
  }
  for (let i = 0; i < 120; i += 1) {
    const kind = i % 4;
    if (kind === 0) {
      // RFC1918 10.x.x.x -> always rejected
      const ip = `10.${Math.floor(rng() * 256)}.${Math.floor(rng() * 256)}.${Math.floor(rng() * 256)}`;
      assert.equal(isValidOIDCIssuerURL(`https://${ip}`), false);
    } else if (kind === 1) {
      // Loopback 127.x.x.x -> always rejected
      const ip = `127.${Math.floor(rng() * 256)}.${Math.floor(rng() * 256)}.${Math.floor(rng() * 256)}`;
      assert.equal(isValidOIDCIssuerURL(`https://${ip}`), false);
    } else if (kind === 2) {
      // Plain http:// public domain -> always rejected
      assert.equal(isValidOIDCIssuerURL(`http://idp-${i}.example.com`), false);
    } else {
      // Clean https:// public domain -> always accepted
      assert.equal(isValidOIDCIssuerURL(`https://idp-${i}.example.com/realm-${i}`), true);
    }
  }

  // 5. admin_path validation (reserved routes, traversal, separators, encoding)
  const validAdminPaths = ["/admin", "admin", "/console/v2", "/ops-panel_1", "/a/b/c/"];
  const invalidAdminPaths = [
    "",
    "   ",
    "/",
    "///",
    "//admin",
    "/admin path",
    "/admin:1",
    "/admin\\sub",
    "/admin?x=1",
    "/admin#frag",
    "/admin/.",
    "/admin/..",
    "/%2e%2e/admin",
    "/%252e%252e/admin",
    "/%3a/admin",
    "/%5c/admin",
    "/%ZZ",
    "http://evil.com/admin",
    "javascript:alert(1)",
    "/api",
    "/api/v1",
    "api",
    "/assets",
    "/assets/app.js",
    "/ws",
    "/ws/live",
    "/dashboard",
    "/dashboard/overview",
    "dashboard",
    "/%61pi",
    "/%64ashboard/sub",
    "/admin\x00x",
  ];
  for (const p of validAdminPaths) {
    assert.equal(validateAdminPathInput(p), null, `admin_path should accept "${p}"`);
  }
  for (const p of invalidAdminPaths) {
    assert.notEqual(validateAdminPathInput(p), null, `admin_path should reject "${p}"`);
  }
  const reserved = ["api", "assets", "ws", "dashboard"];
  for (let i = 0; i < 100; i += 1) {
    const kind = i % 4;
    if (kind === 0) {
      assert.equal(validateAdminPathInput(`/p${i}/sub_${i}`), null);
    } else if (kind === 1) {
      assert.notEqual(validateAdminPathInput(`/${pick(rng, reserved)}/r${i}`), null);
    } else if (kind === 2) {
      const badChar = pick(rng, [":", "\\", "?", "#", " "]);
      assert.notEqual(validateAdminPathInput(`/panel${badChar}${i}`), null);
    } else {
      assert.notEqual(validateAdminPathInput(`//double${i}`), null);
    }
  }

  // 6. Login lockout bounds (1..43200) & Turnstile paired-key truth table (all 8 boolean combos + key rotation)
  assert.equal(MAX_LOGIN_DURATION_MINUTES, 43200);

  assert.equal(parseStrictIntegerInput("0"), 0);
  assert.equal(parseStrictIntegerInput("43200"), 43200);
  assert.equal(parseStrictIntegerInput(" 1440 "), 1440);
  assert.equal(parseStrictIntegerInput("-1"), -1);
  assert.equal(parseStrictIntegerInput(""), null);
  assert.equal(parseStrictIntegerInput("1.5"), null);
  assert.equal(parseStrictIntegerInput("10px"), null);

  const baseParams = {
    loginFailLimit: "5",
    loginFailWindow: "15",
    loginLockMinutes: "15",
    turnstileSiteKey: "",
    turnstileSecretKey: "",
    savedTurnstileSiteKey: "",
  };

  for (const validMin of ["1", "15", "1440", "1441", "43200"]) {
    assert.equal(
      runLockoutAndTurnstileCheck({ ...baseParams, loginFailWindow: validMin, loginLockMinutes: validMin }),
      null,
      `Expected lockout duration ${validMin} to be accepted`,
    );
  }
  for (const invalidMin of ["-1", "0", "43201", "99999", "", "12.5", "abc"]) {
    assert.notEqual(
      runLockoutAndTurnstileCheck({ ...baseParams, loginFailWindow: invalidMin }),
      null,
      `Expected loginFailWindow=${invalidMin} to be rejected`,
    );
    assert.notEqual(
      runLockoutAndTurnstileCheck({ ...baseParams, loginLockMinutes: invalidMin }),
      null,
      `Expected loginLockMinutes=${invalidMin} to be rejected`,
    );
  }
  assert.equal(runLockoutAndTurnstileCheck({ ...baseParams, loginFailLimit: "0" }), null);
  assert.notEqual(runLockoutAndTurnstileCheck({ ...baseParams, loginFailLimit: "-1" }), null);

  // Complete 8-row Turnstile paired-key truth table + rotated-site-key pairs.
  const turnstileTruthTable = [
    // [hasSavedSite, hasNextSite, hasNextSecret, sameSite, expectValid]
    [false, false, false, true, true],
    [false, false, true, true, false],
    [false, true, false, true, false],
    [false, true, true, true, true],
    [true, false, false, true, true],
    [true, false, true, true, false],
    [true, true, false, true, true],
    [true, true, true, true, true],
    // Extra: rotating saved Site Key without providing a new Secret Key must fail; with new secret succeeds.
    [true, true, false, false, false],
    [true, true, true, false, true],
  ];
  for (const [hasSaved, hasSite, hasSecret, sameSite, expectValid] of turnstileTruthTable) {
    const savedTurnstileSiteKey = hasSaved ? "0x4AAAAAAA_saved" : "";
    const turnstileSiteKey = !hasSite
      ? ""
      : hasSaved && sameSite
        ? savedTurnstileSiteKey
        : "0x4AAAAAAA_new";
    const turnstileSecretKey = hasSecret ? "0x4BBBBBBB_secret" : "";
    const res = runLockoutAndTurnstileCheck({
      ...baseParams,
      savedTurnstileSiteKey,
      turnstileSiteKey,
      turnstileSecretKey,
    });
    if (expectValid) {
      assert.equal(
        res,
        null,
        `Turnstile combo (saved=${hasSaved}, site=${hasSite}, secret=${hasSecret}, same=${sameSite}) should pass`,
      );
    } else {
      assert.notEqual(
        res,
        null,
        `Turnstile combo (saved=${hasSaved}, site=${hasSite}, secret=${hasSecret}, same=${sameSite}) should fail`,
      );
    }
  }
});

test("IT-08: notify-channels and alert-rules property invariants hold across 600+ randomized drafts", () => {
  const rng = mulberry32(0x20260008);

  const validDraftForChannel = (type, { maskSecrets = false } = {}) => {
    const config = {};
    const secrets = {};
    const secretsSet = {};
    const spec = CHANNEL_TYPE_SPECS[type];
    for (const group of spec.groups) {
      for (const field of group.fields) {
        if (!field.required) continue;
        let sample = `val_${field.key}`;
        if (field.url === "https") sample = `https://hooks.example.com/${type}/${field.key}`;
        else if (field.url === "http") sample = `http://relay.example.com/${type}`;
        else if (field.numericRange) sample = String(field.numericRange.min + Math.floor(rng() * (field.numericRange.max - field.numericRange.min)));
        else if (field.key === "from" || field.key === "to") sample = `${field.key}@example.com`;
        else if (field.key === "chat_ids") sample = "1001,1002";

        if (field.secret) {
          if (maskSecrets) {
            secrets[field.key] = "";
            secretsSet[field.key] = true;
          } else {
            secrets[field.key] = sample;
            secretsSet[field.key] = false;
          }
        } else {
          config[field.key] = sample;
        }
      }
    }
    return { type, config, secrets, secretsSet };
  };

  // 1. 300+ randomized notify-channel drafts
  assert.equal(normalizeChannelType("unknown_type"), "telegram");
  for (let i = 0; i < 320; i += 1) {
    const type = CHANNEL_TYPES[i % CHANNEL_TYPES.length];
    const maskSecrets = i % 2 === 0;
    const valid = validDraftForChannel(type, { maskSecrets });

    // Valid draft (both fresh and masked server-saved secrets) passes cleanly.
    assert.deepEqual(validateChannelDraft(valid), {}, `Valid ${type} draft (mask=${maskSecrets}) failed`);
    assert.deepEqual(
      missingRequiredChannelFields(type, valid.config, valid.secrets, valid.secretsSet),
      [],
    );

    const specFields = CHANNEL_TYPE_SPECS[type].groups.flatMap((g) => g.fields);
    const reqFields = specFields.filter((f) => f.required);
    const targetReq = pick(rng, reqFields);

    // Clearing a required field (and its secretsSet mask) must ALWAYS fail validation.
    const broken = {
      type,
      config: { ...valid.config },
      secrets: { ...valid.secrets },
      secretsSet: { ...valid.secretsSet },
    };
    if (targetReq.secret) {
      broken.secrets[targetReq.key] = pick(rng, ["", "   "]);
      broken.secretsSet[targetReq.key] = false;
    } else {
      broken.config[targetReq.key] = pick(rng, ["", "   "]);
    }
    const brokenErrors = validateChannelDraft(broken);
    assert.ok(
      Object.keys(brokenErrors).length > 0 && brokenErrors[targetReq.key],
      `Missing required field ${type}.${targetReq.key} must fail validateChannelDraft`,
    );
    assert.ok(
      missingRequiredChannelFields(type, broken.config, broken.secrets, broken.secretsSet).some(
        (f) => f.key === targetReq.key,
      ),
    );

    // Invalid URLs on URL-typed fields must fail.
    for (const urlField of specFields.filter((f) => f.url)) {
      const badUrl =
        urlField.url === "https"
          ? pick(rng, ["http://insecure.example.com/hook", "ftp://a.example.com", "not-a-url"])
          : pick(rng, ["ftp://a.example.com", "javascript:alert(1)", "://bad"]);
      const urlBroken = {
        type,
        config: { ...valid.config },
        secrets: { ...valid.secrets },
        secretsSet: { ...valid.secretsSet },
      };
      if (urlField.secret) {
        urlBroken.secrets[urlField.key] = badUrl;
        urlBroken.secretsSet[urlField.key] = false;
      } else {
        urlBroken.config[urlField.key] = badUrl;
      }
      assert.ok(
        validateChannelDraft(urlBroken)[urlField.key],
        `Bad URL "${badUrl}" on ${type}.${urlField.key} must fail`,
      );
    }

    // Out-of-range email ports must fail.
    if (type === "email") {
      for (const badPort of ["0", "-1", "65536", "587.5", "abc"]) {
        const portBroken = { ...valid, config: { ...valid.config, port: badPort } };
        assert.ok(validateChannelDraft(portBroken).port, `Email port ${badPort} must fail`);
      }
    }
  }

  // Secret recovery summary counts missing channels (including disabled), OAuth & AI providers.
  const recovery = inspectImportedSecretsRecovery({
    notify_channels: [
      { type: "telegram", enabled: false, config: { chat_ids: "1" }, secrets_set: { bot_token: false } },
      { type: "slack", enabled: true, config: {}, secrets_set: { webhook: true } },
    ],
    admin_auth: {
      github: { enabled: false, client_id: "gh-id" },
      oidc: { enabled: false, issuer_url: "https://accounts.google.com" },
    },
    ai_settings: {
      openai: { api_key_set: false, model: "gpt-5" },
      openai_compatibles: [{ api_key_set: true, base_url: "https://api.example.com" }],
    },
  });
  assert.equal(recovery.missingChannelCount, 1);
  assert.deepEqual(recovery.disabledOAuthProviders, ["GitHub OAuth", "OIDC"]);
  assert.equal(recovery.missingAIProviderCount, 1);
  assert.equal(hasImportedSecretsRecovery(recovery), true);
  assert.equal(
    missingSecretChannelsNotice({
      notify_channels: [{ type: "feishu", enabled: false, config: {}, secrets_set: {} }],
    }),
    "1 个通知渠道需要重新填写密钥",
  );

  // 2. 300+ randomized alert-rules drafts & payload round-trip invariants
  const allMetrics = [OFFLINE_ALERT_RULE_ID, ...ALERT_METRIC_SPECS.map((s) => s.value)];
  for (let i = 0; i < 320; i += 1) {
    const metric = allMetrics[i % allMetrics.length];
    const spec = ALERT_METRIC_SPECS.find((s) => s.value === metric);
    const scopeMode = rng() < 0.5 ? "all" : "include";
    const ratio = 0.05 + rng() * 0.95;
    const rawThreshold = metric === "traffic_quota" ? 10 + Math.floor(rng() * 90) : Math.floor(rng() * 5000) / 10;
    const validDraft = {
      id: generateRuleID(),
      name: `Rule-${i}`,
      enabled: rng() < 0.8,
      metric,
      op: rng() < 0.5 ? "gt" : "lt",
      threshold: String(rawThreshold),
      durationSec: pick(rng, [0, 60, 180, 300, 600, 1800]),
      ratio,
      scopeMode,
      scopeNodes: scopeMode === "include" ? ["node-1"] : [],
      scopeGroups: scopeMode === "include" && rng() < 0.5 ? ["Prod:web"] : [],
      scopeExclude: rng() < 0.4 ? ["node-9"] : [],
      channelIds: rng() < 0.7 ? ["ch-1"] : [],
      notifyRecover: rng() < 0.5,
      repeat: rng() < 0.5 ? "once" : "backoff",
      probeName: spec?.needsProbe ? "Cloudflare DNS" : "",
      leadDays: metric === "expiry" ? [7, 3, 1] : [],
    };

    assert.deepEqual(validateRuleDraft(validDraft), {}, `Valid rule draft #${i} (${metric}) failed`);

    // Copy isolation
    const cloned = copyRuleDraft(validDraft);
    cloned.scopeNodes.push("mutated");
    cloned.scopeExclude.push("mutated");
    cloned.channelIds.push("mutated");
    cloned.leadDays.push(99);
    assert.notDeepEqual(cloned.scopeNodes, validDraft.scopeNodes);
    assert.notDeepEqual(cloned.scopeExclude, validDraft.scopeExclude);
    assert.notDeepEqual(cloned.channelIds, validDraft.channelIds);
    assert.notDeepEqual(cloned.leadDays, validDraft.leadDays);

    // Payload <-> Draft round-trip preserves exclude in both modes & converts Mbps <-> B/s accurately.
    const payload = buildRulePayload(validDraft);
    const roundTripped = makeRuleDraft(payload);
    assert.equal(roundTripped.id, validDraft.id);
    assert.equal(roundTripped.name, validDraft.name);
    assert.equal(roundTripped.metric, validDraft.metric);
    assert.deepEqual(roundTripped.scopeExclude, validDraft.scopeExclude);
    if (spec?.inputMbps) {
      assert.equal(payload.threshold, Number(validDraft.threshold) * 125000);
      assert.ok(Math.abs(Number(roundTripped.threshold) - Number(validDraft.threshold)) < 1e-3);
    }

    // Ratio bounds: 0 <= recover <= alert <= 100
    const alertPct = ruleAlertRatioPct(validDraft);
    const recoverPct = ruleRecoverRatioPct(validDraft);
    assert.ok(recoverPct >= 0 && recoverPct <= alertPct && alertPct <= 100);

    // Display helpers never throw and always return non-empty strings.
    assert.ok(ruleConditionText(validDraft).length > 0);
    assert.ok(ruleScopeText(validDraft).length > 0);
    assert.ok(ruleDurationLabel(validDraft.durationSec).length > 0);
    assert.ok(formatRulePreviewValue(metric, 42.5).length > 0);

    // Invalid mutations MUST fail validateRuleDraft
    assert.ok(validateRuleDraft({ ...validDraft, name: "   " }).name);
    if (spec?.kind === "threshold") {
      assert.ok(validateRuleDraft({ ...validDraft, threshold: pick(rng, ["-1", "NaN", "abc"]) }).threshold);
    }
    if (metric === "traffic_quota") {
      assert.ok(validateRuleDraft({ ...validDraft, threshold: pick(rng, ["0", "-5", "abc"]) }).threshold);
    }
    if (spec?.needsProbe) {
      assert.ok(validateRuleDraft({ ...validDraft, probeName: "   " }).probe);
    }
    assert.ok(
      validateRuleDraft({ ...validDraft, scopeMode: "include", scopeNodes: [], scopeGroups: [] }).scope,
    );
  }
  assert.equal(ruleAlertRatioPct({ ratio: 0.7 }), 70);
  assert.equal(ruleRecoverRatioPct({ ratio: 0.7 }), 30);
});

test("IT-25B: theme-boot.js is external CSP-safe and deterministically resolves theme & meta[theme-color] across all combinations", () => {
  const indexHtml = readAdminFile("index.html");
  const viteConfig = readAdminFile("vite.config.ts");
  const themeBootSource = readAdminFile("public", "assets", "theme-boot.js");
  const appSource = readAdminFile("src", "App.tsx");

  // 0 inline <script> tags in admin/index.html (every <script> must have src= and empty body).
  const scriptMatches = [...indexHtml.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.ok(scriptMatches.length > 0, "Expected module entry script in admin/index.html");
  for (const [, attrs, body] of scriptMatches) {
    assert.match(attrs, /\bsrc\s*=/, "Inline <script> without src is forbidden by strict CSP");
    assert.equal(body.trim(), "", "Inline <script> body must be empty");
  }
  assert.match(
    viteConfig,
    /<script src="\.\/assets\/theme-boot\.js"><\/script>/,
    "vite.config.ts must inject external synchronous ./assets/theme-boot.js",
  );
  // Cross-tab storage synchronization stays wired in App.tsx.
  assert.match(appSource, /window\.addEventListener\("storage",\s*handleStorage\)/);
  assert.ok(appSource.includes(ADMIN_LOCALE_STORAGE_KEY) || appSource.includes("ADMIN_LOCALE_STORAGE_KEY"));

  const storedModes = ["auto", "light", "dark", "invalid", "", null, "  DARK  ", "Light"];
  const prefersDarkCases = [true, false];
  const storedLocales = [null, "zh-CN", "en-US", "en_us"];

  for (const stored of storedModes) {
    for (const prefersDark of prefersDarkCases) {
      for (const storedLocale of storedLocales) {
        const classes = new Set();
        const attrs = new Map();
        const rootEl = {
          lang: "zh-CN",
          style: { colorScheme: "" },
          classList: {
            toggle(name, force) {
              if (force) classes.add(name);
              else classes.delete(name);
            },
          },
          setAttribute(k, v) {
            attrs.set(k, String(v));
          },
        };
        const metas = [
          { content: "", setAttribute(k, v) { if (k === "content") this.content = String(v); } },
          { content: "", setAttribute(k, v) { if (k === "content") this.content = String(v); } },
        ];
        const storage = new Map();
        if (stored !== null) storage.set("cm_theme_mode", stored);
        if (storedLocale !== null) storage.set("cm_admin_locale", storedLocale);

        const sandbox = {
          localStorage: { getItem: (k) => (storage.has(k) ? storage.get(k) : null) },
          window: { matchMedia: () => ({ matches: prefersDark }) },
          document: {
            documentElement: rootEl,
            querySelectorAll(sel) {
              return sel === 'meta[name="theme-color"]' ? metas : [];
            },
          },
        };
        vm.runInNewContext(themeBootSource, sandbox, { filename: "theme-boot.js" });

        const norm = String(stored || "auto").trim().toLowerCase();
        const expectedMode = norm === "light" || norm === "dark" ? norm : "auto";
        const expectedDark = expectedMode === "dark" || (expectedMode === "auto" && prefersDark);
        const expectedTheme = expectedDark ? "dark" : "light";
        const expectedColor = expectedDark ? "#0b0b0d" : "#f5f5f7";

        assert.equal(classes.has("dark"), expectedDark, `stored=${stored} prefersDark=${prefersDark}`);
        assert.equal(attrs.get("data-mode"), expectedTheme);
        assert.equal(attrs.get("data-theme"), "kumo");
        assert.equal(attrs.get("data-theme-mode"), expectedMode);
        assert.equal(rootEl.style.colorScheme, expectedTheme);
        for (const meta of metas) {
          assert.equal(meta.content, expectedColor);
        }
        const expectedLang = String(storedLocale || "").toLowerCase().replace("_", "-") === "en-us" ? "en-US" : "zh-CN";
        assert.equal(rootEl.lang, expectedLang);
      }
    }
  }

  // Throwing localStorage (e.g. private mode) must never throw synchronously.
  assert.doesNotThrow(() => {
    vm.runInNewContext(themeBootSource, {
      localStorage: {
        getItem() {
          throw new Error("SecurityError");
        },
      },
      window: {},
      document: {},
    });
  });
});

test("IT-02..IT-23 & IT-33: Admin UI structural & behavioral safety contracts hold", () => {
  const appSource = readAdminFile("src", "App.tsx");
  const viteConfig = readAdminFile("vite.config.ts");
  const dashboardSource = readAdminFile("src", "pages", "Dashboard.tsx");
  const serverMgmtSource = readAdminFile("src", "pages", "ServerManagement.tsx");
  const loginSource = readAdminFile("src", "pages", "Login.tsx");
  const groupMgmtSource = readAdminFile("src", "pages", "GroupManagement.tsx");
  const sensitiveInputSource = readAdminFile("components", "sensitive-input.tsx");
  const toasterSource = readAdminFile("components", "admin-toaster.tsx");

  // 1. IT-02: staticPageContent does NOT depend on `nodes`; `case "probes"` sits in nodePageContent.
  const nodeMemoIdx = appSource.indexOf("const nodePageContent = useMemo(");
  const staticMemoIdx = appSource.indexOf("const staticPageContent = useMemo(");
  assert.ok(nodeMemoIdx >= 0 && staticMemoIdx > nodeMemoIdx);

  const nodeMemoCall = extractBalancedBlock(appSource, nodeMemoIdx, "(", ")").text;
  const staticMemoCall = extractBalancedBlock(appSource, staticMemoIdx, "(", ")").text;

  assert.match(nodeMemoCall, /case\s+"probes":/, 'case "probes" must sit inside nodePageContent');
  assert.doesNotMatch(staticMemoCall, /case\s+"probes":/, 'case "probes" must NOT sit inside staticPageContent');

  const staticDepsMatch = staticMemoCall.match(/,\s*\[([\s\S]*?)\]\s*\)$/);
  assert.ok(staticDepsMatch, "Could not locate staticPageContent dependency array");
  const staticDeps = staticDepsMatch[1]
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  assert.ok(!staticDeps.includes("nodes"), `staticPageContent must not depend on nodes: [${staticDeps}]`);
  assert.ok(!staticDeps.includes("nodesLoaded"), `staticPageContent must not depend on nodesLoaded: [${staticDeps}]`);

  // 2. IT-12A/B: Zero <Input ... variant="error"> or <InputArea ... variant="error"> anywhere in web/admin/
  const tsFiles = [
    ...listFilesRecursive(path.join(ADMIN_DIR, "src"), [".ts", ".tsx"]),
    ...listFilesRecursive(path.join(ADMIN_DIR, "components"), [".ts", ".tsx"]),
    ...listFilesRecursive(path.join(ADMIN_DIR, "lib"), [".ts", ".tsx"]),
  ];
  const badInputVariantRe = /<(?:Input|InputArea)\b[^>]*?\bvariant\s*=\s*(?:"error"|'error'|\{\s*["']error["']\s*\})/gs;
  for (const file of tsFiles) {
    const content = fs.readFileSync(file, "utf8");
    const rel = path.relative(ADMIN_DIR, file);
    assert.equal(
      badInputVariantRe.test(content),
      false,
      `Forbidden deprecated <Input|InputArea variant="error"> found in ${rel}`,
    );
    badInputVariantRe.lastIndex = 0;
  }

  // 3. IT-33: Zero Dialog.Root outside admin-drawer.tsx & admin-confirm-dialog.tsx
  const allowedDialogFiles = new Set([
    path.join("components", "admin-drawer.tsx"),
    path.join("components", "admin-confirm-dialog.tsx"),
  ]);
  for (const file of tsFiles) {
    const content = fs.readFileSync(file, "utf8");
    const rel = path.relative(ADMIN_DIR, file);
    if (content.includes("Dialog.Root")) {
      assert.ok(
        allowedDialogFiles.has(rel),
        `Dialog.Root found outside admin-drawer.tsx / admin-confirm-dialog.tsx in ${rel}`,
      );
    }
  }

  // 4. IT-18: vite.config.ts isolates @dnd-kit into lazy vendor-dnd with includeDependenciesRecursively: false
  const vendorDndIdx = viteConfig.indexOf("name: 'vendor-dnd'");
  assert.ok(vendorDndIdx >= 0, "vite.config.ts must define vendor-dnd chunk group");
  const vendorDndBlockStart = viteConfig.lastIndexOf("{", vendorDndIdx);
  const vendorDndBlock = extractBalancedBlock(viteConfig, vendorDndBlockStart).text;
  assert.match(vendorDndBlock, /@dnd-kit/, "vendor-dnd chunk must match @dnd-kit");
  assert.match(
    vendorDndBlock,
    /includeDependenciesRecursively:\s*false/,
    "vendor-dnd chunk must set includeDependenciesRecursively: false",
  );

  // 5. IT-21A: Dashboard.tsx has zero `实时` badge (and AdminPageHeader has no live status badge)
  assert.doesNotMatch(dashboardSource, /<Badge\b[^>]*>[^<]*实时[^<]*<\/Badge>/, "Dashboard must not render a 实时 Badge");
  const headerIdx = dashboardSource.indexOf("<AdminPageHeader");
  assert.ok(headerIdx >= 0);
  const headerSnippet = dashboardSource.slice(headerIdx, dashboardSource.indexOf("/>", headerIdx) + 2);
  assert.doesNotMatch(headerSnippet, /<Badge\b|实时/, "Dashboard header must not contain a redundant live badge");

  // 6. IT-21B: ServerManagement.tsx has zero `复制命令` button / `接入目标` selector
  assert.equal(serverMgmtSource.includes("复制命令"), false, "ServerManagement must not reintroduce 复制命令 button");
  assert.equal(serverMgmtSource.includes("接入目标"), false, "ServerManagement must not reintroduce 接入目标 selector");

  // 7. IT-22: App.tsx locale toggle makes zero PATCH /api/v1/admin/settings calls
  const localeFnIdx = appSource.indexOf("function handleAdminLocaleChange(");
  assert.ok(localeFnIdx >= 0, "App.tsx must define handleAdminLocaleChange");
  const localeFnBody = extractBalancedBlock(appSource, localeFnIdx).text;
  assert.match(localeFnBody, /setLocale\(/);
  assert.match(localeFnBody, /writeStoredAdminLocale\(/);
  assert.doesNotMatch(
    localeFnBody,
    /updateSettings|patchSettings|fetch\(|\/api\/v1\/admin\/settings|PATCH/,
    "handleAdminLocaleChange must stay strictly local and never PATCH /api/v1/admin/settings",
  );

  // 8. IT-04: GroupManagement allows empty group tree & rejects reserved/duplicate/separator names
  assert.deepEqual(analyzeDraftTree([]).validationIssues, [], "Empty group tree must have 0 validation issues");
  assert.ok(analyzeDraftTree([{ id: "1", name: "ALL", children: [] }]).validationIssues.length > 0);
  assert.ok(analyzeDraftTree([{ id: "1", name: "C&R", children: [] }]).validationIssues.length > 0);
  assert.ok(analyzeDraftTree([{ id: "1", name: "Prod:bad", children: [] }]).validationIssues.length > 0);
  assert.ok(
    analyzeDraftTree([
      { id: "1", name: "Prod", children: [] },
      { id: "2", name: "Prod", children: [] },
    ]).validationIssues.length > 0,
  );
  assert.match(groupMgmtSource, /nextTree\.length === 0 && draftTree\.length > 0/);

  // 9. IT-06, IT-10, IT-13, IT-15/17: Login whitespace guard, SensitiveInput a11y, Toaster top-center, Back-preserving dirty guard & external delete cleanup
  assert.match(loginSource, /const trimmedUsername = username\.trim\(\);/);
  assert.match(loginSource, /if \(nextUsernameError\)/);
  assert.match(loginSource, /if \(nextPasswordError\)/);

  assert.match(sensitiveInputSource, /type=\{revealed \? "text" : "password"\}/);
  assert.match(sensitiveInputSource, /aria-pressed=\{revealed\}/);
  assert.match(sensitiveInputSource, /aria-label=\{revealed \? "隐藏内容" : "显示内容"\}/);

  assert.match(toasterSource, /top-\[60px\][\s\S]*sm:left-1\/2[\s\S]*sm:-translate-x-1\/2[\s\S]*md:top-4/);
  assert.match(toasterSource, /<Toast\.Close[\s\S]*aria-label="关闭"/);

  assert.match(appSource, /window\.history\.go\(-delta\)/);
  assert.match(serverMgmtSource, /deletingNodeIdRef\.current !== editingNodeId/);
});
