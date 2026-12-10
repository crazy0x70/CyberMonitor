import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { performance } from "node:perf_hooks";

const PUBLIC_DIR = path.resolve(import.meta.dirname, "..");
const MONITOR_JS_PATH = path.join(PUBLIC_DIR, "assets", "monitor.js");
const PUBLIC_HTML_PATH = path.join(PUBLIC_DIR, "index.html");
const PUBLIC_CSS_PATH = path.join(PUBLIC_DIR, "assets", "styles.css");

const MONITOR_SOURCE = fs.readFileSync(MONITOR_JS_PATH, "utf8");
const PUBLIC_HTML = fs.readFileSync(PUBLIC_HTML_PATH, "utf8");
const PUBLIC_CSS = fs.readFileSync(PUBLIC_CSS_PATH, "utf8");

function mulberry32(seed) {
  let state = seed >>> 0;
  return function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

class FakeClassList {
  constructor(owner) {
    this._owner = owner;
    this._set = new Set();
  }
  _syncFromString(str) {
    this._set.clear();
    for (const token of String(str || "").split(/\s+/)) {
      if (token) this._set.add(token);
    }
  }
  add(...tokens) {
    for (const token of tokens) {
      if (token) this._set.add(token);
    }
  }
  remove(...tokens) {
    for (const token of tokens) this._set.delete(token);
  }
  contains(token) {
    return this._set.has(token);
  }
  toggle(token, force) {
    if (force === undefined) {
      if (this._set.has(token)) {
        this._set.delete(token);
        return false;
      }
      this._set.add(token);
      return true;
    }
    if (force) {
      this._set.add(token);
      return true;
    }
    this._set.delete(token);
    return false;
  }
  toString() {
    return Array.from(this._set).join(" ");
  }
}

class FakeElement {
  constructor(tagName = "div", id = "") {
    this.tagName = String(tagName).toUpperCase();
    this.id = id;
    this.attrs = new Map();
    this.dataset = {};
    this.children = [];
    this.parentElement = null;
    this.classList = new FakeClassList(this);
    this.style = {
      setProperty() {},
      removeProperty() {},
    };
    this.listeners = new Map();
    this.hidden = false;
    this.disabled = false;
    this.value = "";
    this.textContent = "";
    this.innerHTML = "";
    this.title = "";
    this.href = "";
    this.open = false;
    this.scrollLeft = 0;
    this.scrollWidth = 0;
    this.clientWidth = 0;
    this.content = "";
    this.lang = "zh-CN";
  }
  get className() {
    return this.classList.toString();
  }
  set className(value) {
    this.classList._syncFromString(value);
  }
  setAttribute(name, value) {
    const str = String(value);
    this.attrs.set(name, str);
    if (name === "id") this.id = str;
    if (name === "class") this.classList._syncFromString(str);
    if (name === "title") this.title = str;
    if (name === "href") this.href = str;
    if (name === "hidden") this.hidden = true;
    if (name.startsWith("data-")) {
      const camel = name
        .slice(5)
        .replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      this.dataset[camel] = str;
    }
  }
  getAttribute(name) {
    if (this.attrs.has(name)) return this.attrs.get(name);
    if (name === "title" && this.title) return this.title;
    if (name === "href" && this.href) return this.href;
    if (name === "class") return this.className || null;
    return null;
  }
  hasAttribute(name) {
    return this.attrs.has(name) || (name === "title" && Boolean(this.title));
  }
  removeAttribute(name) {
    this.attrs.delete(name);
    if (name === "hidden") this.hidden = false;
    if (name === "title") this.title = "";
  }
  appendChild(child) {
    if (child) {
      child.parentElement = this;
      this.children.push(child);
    }
    return child;
  }
  replaceChildren(...nodes) {
    for (const existing of this.children) existing.parentElement = null;
    this.children = [];
    for (const node of nodes) this.appendChild(node);
  }
  remove() {
    if (!this.parentElement) return;
    const idx = this.parentElement.children.indexOf(this);
    if (idx >= 0) this.parentElement.children.splice(idx, 1);
    this.parentElement = null;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const list = this.listeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx >= 0) list.splice(idx, 1);
  }
  closest() {
    return null;
  }
  matches(selector) {
    if (selector.startsWith(".")) return this.classList.contains(selector.slice(1));
    if (selector.startsWith("#")) return this.id === selector.slice(1);
    return this.tagName.toLowerCase() === selector.toLowerCase();
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }
  querySelectorAll(selector) {
    const out = [];
    const visit = (node) => {
      for (const child of node.children) {
        if (child.matches(selector)) out.push(child);
        visit(child);
      }
    };
    visit(this);
    return out;
  }
  scrollIntoView() {}
  focus() {}
}

function createMemoryStorage(overrides = {}) {
  const store = new Map();
  return {
    _store: store,
    getItem(key) {
      return store.has(key) ? store.get(key) : null;
    },
    setItem(key, value) {
      if (overrides.onSetItem) overrides.onSetItem(key, String(value));
      store.set(String(key), String(value));
    },
    removeItem(key) {
      if (overrides.onRemoveItem) overrides.onRemoveItem(key);
      store.delete(String(key));
    },
    clear() {
      store.clear();
    },
  };
}

const MONITOR_EXPORT_HOOK = `
globalThis.__CM_TEST_EXPORTS__ = {
  state,
  computeLatencyYTicks,
  niceStep,
  clipLatencySpikes,
  formatTime,
  formatTimeFull,
  formatLatencyAxisTime,
  persistHistoryCache,
  loadTestHistoryCache,
  touchHistoryCacheLRU,
  collectPersistHistoryKeys,
  serializeTestHistoryEntry,
  ensureHistoryRangeMap,
  ensureHistoryRangeMapByKey,
  applyTestHistory,
  fetchPublicSnapshot,
  recordSnapshotFetchFailure,
  renderGroupTabs,
  updateEmptyState,
  setPublicLocale,
  t,
  HISTORY_CACHE_KEY,
  HISTORY_CACHE_VERSION,
  HISTORY_CACHE_MAX_PERSIST_NODES,
  HISTORY_CACHE_PERSIST_RANGE,
  HISTORY_CACHE_PERSIST_MAX_POINTS,
  HISTORY_CACHE_MAX_BYTES,
};
`;

const INSTRUMENTED_MONITOR_SOURCE = (() => {
  const trimmed = MONITOR_SOURCE.trimEnd();
  assert.ok(
    trimmed.endsWith("})();"),
    "Expected monitor.js to be wrapped in an IIFE ending with })();",
  );
  return `${trimmed.slice(0, -5)}\n${MONITOR_EXPORT_HOOK}\n})();\n`;
})();

function createMonitorHarness({ fetchImpl, storage, onLine = true } = {}) {
  const elementsById = new Map();
  const makeById = (tag, id, className = "") => {
    const el = new FakeElement(tag, id);
    if (className) el.className = className;
    elementsById.set(id, el);
    return el;
  };

  const appRoot = new FakeElement("div");
  appRoot.className = "app";
  const listEl = makeById("section", "list", "node-list");
  const emptyEl = makeById("div", "empty", "empty");
  const emptyIconBlock = new FakeElement("div");
  emptyIconBlock.className = "state-icon-block";
  const emptyTitle = new FakeElement("h2");
  const emptyBody = new FakeElement("p");
  const emptyRetryBtn = makeById("button", "empty-retry", "state-retry-btn");
  emptyRetryBtn.hidden = true;
  emptyEl.appendChild(emptyIconBlock);
  emptyEl.appendChild(emptyTitle);
  emptyEl.appendChild(emptyBody);
  emptyEl.appendChild(emptyRetryBtn);

  const groupTabsEl = makeById("nav", "group-tabs", "group-tabs");
  makeById("span", "stat-total");
  makeById("span", "stat-online");
  makeById("span", "stat-offline");
  makeById("div", "stat-net-usage");
  makeById("div", "stat-net-rate");
  makeById("span", "stat-online-total");
  makeById("a", "brand-title");
  makeById("p", "brand-subtitle");
  makeById("link", "site-icon");
  makeById("span", "footer-year");
  makeById("input", "node-search");
  makeById("button", "node-search-clear");
  makeById("div", "connection-banner");
  makeById("span", "connection-banner-text");
  makeById("button", "connection-banner-retry");

  const documentElement = new FakeElement("html");
  const documentListeners = new Map();
  const windowListeners = new Map();

  const localStorage = storage ?? createMemoryStorage();
  let timerSeq = 1;

  class FakeWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = FakeWebSocket.CONNECTING;
    }
    addEventListener() {}
    send() {}
    close() {
      this.readyState = FakeWebSocket.CLOSED;
    }
  }

  class FakeCustomEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.detail = init.detail;
    }
  }

  const fakeDocument = {
    hidden: false,
    baseURI: "https://status.example.com/",
    documentElement,
    body: new FakeElement("body"),
    getElementById(id) {
      return elementsById.get(id) ?? null;
    },
    querySelector(selector) {
      if (selector === ".app") return appRoot;
      if (selector === 'meta[name="cm-api-base"]') return null;
      return null;
    },
    querySelectorAll() {
      return [];
    },
    createElement(tag) {
      return new FakeElement(tag);
    },
    createDocumentFragment() {
      return new FakeElement("#fragment");
    },
    addEventListener(type, fn) {
      if (!documentListeners.has(type)) documentListeners.set(type, []);
      documentListeners.get(type).push(fn);
    },
    removeEventListener() {},
  };

  let currentFetch =
    fetchImpl ??
    (async () => ({
      ok: false,
      status: 503,
      async json() {
        return {};
      },
    }));

  const fakeWindow = {
    location: {
      href: "https://status.example.com/",
      origin: "https://status.example.com",
      protocol: "https:",
      host: "status.example.com",
      pathname: "/",
      search: "",
      hash: "",
    },
    history: {
      replaceState() {},
      pushState() {},
    },
    localStorage,
    document: fakeDocument,
    matchMedia() {
      return { matches: false, addEventListener() {}, removeEventListener() {} };
    },
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    },
    removeEventListener() {},
    dispatchEvent() {
      return true;
    },
    setTimeout() {
      return timerSeq++;
    },
    clearTimeout() {},
    setInterval() {
      return timerSeq++;
    },
    clearInterval() {},
    requestAnimationFrame() {
      return timerSeq++;
    },
    cancelAnimationFrame() {},
    innerWidth: 1280,
    devicePixelRatio: 1,
  };

  const sandbox = {
    window: fakeWindow,
    self: fakeWindow,
    location: fakeWindow.location,
    history: fakeWindow.history,
    document: fakeDocument,
    localStorage,
    navigator: { onLine },
    Element: FakeElement,
    HTMLElement: FakeElement,
    WebSocket: FakeWebSocket,
    CustomEvent: FakeCustomEvent,
    AbortController,
    URL,
    URLSearchParams,
    console,
    fetch: (...args) => currentFetch(...args),
    setTimeout: fakeWindow.setTimeout,
    clearTimeout: fakeWindow.clearTimeout,
    setInterval: fakeWindow.setInterval,
    clearInterval: fakeWindow.clearInterval,
    requestAnimationFrame: fakeWindow.requestAnimationFrame,
    cancelAnimationFrame: fakeWindow.cancelAnimationFrame,
  };
  sandbox.globalThis = sandbox;
  fakeWindow.window = fakeWindow;
  fakeWindow.WebSocket = FakeWebSocket;
  fakeWindow.CustomEvent = FakeCustomEvent;

  vm.runInNewContext(INSTRUMENTED_MONITOR_SOURCE, sandbox, {
    filename: MONITOR_JS_PATH,
  });

  return {
    exports: sandbox.__CM_TEST_EXPORTS__,
    elements: {
      appRoot,
      listEl,
      emptyEl,
      emptyIconBlock,
      emptyTitle,
      emptyBody,
      emptyRetryBtn,
      groupTabsEl,
    },
    localStorage,
    setFetch(fn) {
      currentFetch = fn;
    },
    setOnLine(flag) {
      sandbox.navigator.onLine = flag;
    },
  };
}

// Clean naive reference oracle matching monitor.js clipLatencySpikes specification (lines 7000-7004).
function referenceClipLatencySpikes(series, { window = 7, k = 3, floorMs = 5 } = {}) {
  const half = Math.max(1, Math.floor(Number(window) / 2));
  const values = Array.isArray(series) ? series : [];
  const n = values.length;
  const result = values.slice();
  const raw = new Map();
  if (n === 0 || !Number.isFinite(half)) {
    return { series: result, raw };
  }
  const norm = values.map((v) => {
    if (v === null || v === undefined || v === "") return NaN;
    const num = Number(v);
    return Number.isFinite(num) ? num : NaN;
  });
  const median = (arr) => {
    const sorted = arr.slice().sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  };
  const meds = new Array(n).fill(NaN);
  const outliers = new Array(n).fill(false);

  for (let i = 0; i < n; i += 1) {
    const x = norm[i];
    if (!Number.isFinite(x)) continue;
    const win = [];
    for (let j = Math.max(0, i - half); j <= Math.min(n - 1, i + half); j += 1) {
      if (Number.isFinite(norm[j])) win.push(norm[j]);
    }
    if (win.length < 3) continue;
    const med = median(win);
    const diff = x - med;
    const mad = median(win.map((v) => Math.abs(v - med)));
    const threshold = Math.max(k * 1.4826 * mad, floorMs, med * 0.5);
    if (diff > threshold) {
      meds[i] = med;
      outliers[i] = true;
    }
  }

  for (let i = 0; i < n; i += 1) {
    if (!outliers[i]) continue;
    let outlierCount = 0;
    let nonNullCount = 0;
    for (let j = Math.max(0, i - half); j <= Math.min(n - 1, i + half); j += 1) {
      if (!Number.isFinite(norm[j])) continue;
      nonNullCount += 1;
      if (outliers[j]) outlierCount += 1;
    }
    if (outlierCount > nonNullCount / 2) continue;
    raw.set(i, values[i]);
    result[i] = meds[i];
  }
  return { series: result, raw };
}

function stripCssComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

function findTopLevelCssBlocks(css, targetSelector) {
  const clean = stripCssComments(css);
  const blocks = [];
  let depth = 0;
  let selectorStart = 0;
  let bodyStart = -1;
  let activeSelector = "";

  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean[i];
    if (ch === "{") {
      if (depth === 0) {
        activeSelector = clean.slice(selectorStart, i).trim();
        bodyStart = i + 1;
      }
      depth += 1;
    } else if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        const body = clean.slice(bodyStart, i);
        const selectors = activeSelector
          .split(",")
          .map((s) => s.replace(/\s+/g, " ").trim());
        if (selectors.includes(targetSelector)) {
          blocks.push(body);
        }
        selectorStart = i + 1;
      }
    }
  }
  return blocks;
}

function parseCssDeclarations(blockBody) {
  const decls = new Map();
  for (const part of blockBody.split(";")) {
    const colon = part.indexOf(":");
    if (colon < 0) continue;
    const prop = part.slice(0, colon).trim().toLowerCase();
    const val = part.slice(colon + 1).trim();
    if (prop) decls.set(prop, val);
  }
  return decls;
}

const sharedHarness = createMonitorHarness();

test("IT-24 / I3.8: computeLatencyYTicks satisfies monotonicity, step>=0.1, <=1 decimal, overflow & coverage across 2,200+ inputs", () => {
  const { computeLatencyYTicks } = sharedHarness.exports;
  const rng = mulberry32(0x20260024);

  // Empty / non-finite / negative-only inputs must return null cleanly.
  for (const invalid of [
    [],
    null,
    undefined,
    [NaN],
    [Infinity, -Infinity],
    [-1, -0.01, null, undefined, NaN],
  ]) {
    assert.equal(computeLatencyYTicks(invalid), null);
  }

  const explicitCases = [
    [0],
    [0, 0, 0],
    [Number.MIN_VALUE],
    [1e-12, 5e-12],
    [0.001, 0.009],
    [0.04, 0.04, 0.04],
    [0.099, 0.1],
    [0.3, 0.3],
    [1, 1.2, 1.1, 2500],
    [42, 42, 42],
    [NaN, Infinity, -Infinity, -5, null, undefined, 12.3],
    [0, Number.MAX_VALUE],
    [Number.MAX_VALUE],
    [9e307],
    [8.000001e307],
    [5e307],
    [1e308],
    [1.5e308],
    [1.7976931348623157e308],
  ];

  const cases = [...explicitCases];
  for (let i = 0; i < 2200; i += 1) {
    const kind = i % 7;
    if (kind === 0) {
      // Sub-0.1 micro-latencies
      const len = 1 + Math.floor(rng() * 12);
      cases.push(Array.from({ length: len }, () => rng() * 0.0999));
    } else if (kind === 1) {
      // Logarithmic across [1e-6, 1e12]
      const len = 1 + Math.floor(rng() * 15);
      cases.push(Array.from({ length: len }, () => Math.pow(10, -6 + rng() * 18)));
    } else if (kind === 2) {
      // Extreme IEEE-754 boundary values up to Number.MAX_VALUE
      const exp = 300 + rng() * 8.254;
      const val = Math.min(Number.MAX_VALUE, Math.pow(10, exp));
      cases.push([0, val]);
    } else if (kind === 3) {
      // Constant non-negative series
      const v = rng() < 0.2 ? 0 : Math.pow(10, -3 + rng() * 7);
      cases.push([v, v, v, v]);
    } else if (kind === 4) {
      // Spikes
      const base = 0.2 + rng() * 20;
      const spike = base * (50 + rng() * 5000);
      cases.push([base, base * 1.05, spike, base * 0.95]);
    } else if (kind === 5) {
      // Mixed valid + NaN / Infinity / null / negative noise
      const valid = Math.pow(10, -2 + rng() * 5);
      cases.push([NaN, null, undefined, -rng() * 100, Infinity, -Infinity, valid, valid * 1.3]);
    } else {
      // Standard ms range [0.1, 1000]
      const len = 2 + Math.floor(rng() * 20);
      cases.push(Array.from({ length: len }, () => rng() * 1000));
    }
  }

  for (let c = 0; c < cases.length; c += 1) {
    const values = cases[c];
    const valid = values.filter(
      (v) => v !== null && v !== undefined && Number.isFinite(v) && v >= 0,
    );
    const max = Math.max(...valid);
    const result = computeLatencyYTicks(values);
    assert.ok(result, `case #${c} returned null unexpectedly`);
    const { ticks, step, maxValue } = result;

    assert.ok(Array.isArray(ticks) && ticks.length >= 2, `case #${c}: expected >=2 ticks`);
    assert.equal(ticks[0], 0, `case #${c}: ticks[0] must be 0`);
    assert.ok(Number.isFinite(step) && step >= 0.1, `case #${c}: step=${step} must be finite and >= 0.1`);
    assert.equal(maxValue, ticks[ticks.length - 1], `case #${c}: maxValue must equal last tick`);
    assert.ok(Number.isFinite(maxValue), `case #${c}: maxValue must be finite`);
    assert.ok(maxValue >= max, `case #${c}: maxValue=${maxValue} must cover max=${max}`);

    const labels = new Set();
    for (let i = 0; i < ticks.length; i += 1) {
      const tick = ticks[i];
      assert.ok(Number.isFinite(tick) && tick >= 0, `case #${c}: non-finite or negative tick ${tick}`);
      if (i > 0) {
        assert.ok(tick > ticks[i - 1], `case #${c}: ticks not strictly increasing (${ticks})`);
      }
      if (tick < 1e15) {
        const scaled = tick * 10;
        assert.ok(
          Math.abs(scaled - Math.round(scaled)) < 1e-9,
          `case #${c}: tick ${tick} exceeds 1 decimal place`,
        );
      }
      const label = step >= 1 ? String(Math.round(tick)) : tick.toFixed(1);
      assert.ok(!labels.has(label), `case #${c}: duplicate tick label ${label} in ${ticks}`);
      labels.add(label);
    }
  }
});

test("IT-34 P5: clipLatencySpikes preserves parity with Hampel reference, safety invariants, determinism, and <5ms speed on 5x1,000 pts", () => {
  const { clipLatencySpikes } = sharedHarness.exports;
  const rng = mulberry32(0x20260034);

  // Explicit behavioral contracts: isolated spike clipped, sustained degradation preserved.
  const isolated = [20, 20, 20, 500, 20, 20, 20];
  const isolatedOut = clipLatencySpikes(isolated);
  assert.equal(isolatedOut.series[3], 20);
  assert.equal(isolatedOut.raw.get(3), 500);
  assert.equal(isolatedOut.raw.size, 1);

  const sustained = [20, 20, 20, 200, 200, 200, 200, 200, 20, 20];
  const sustainedOut = clipLatencySpikes(sustained);
  assert.equal(sustainedOut.raw.size, 0);
  assert.deepEqual(Array.from(sustainedOut.series), sustained);

  // 350 generated series including spikes, flats, NaN/null, negatives, zeros, short & long lengths.
  const seriesCorpus = [
    [],
    [10],
    [10, 500],
    [0, 0, 0, 0, 0],
    [-5, -5, -5, 100, -5, -5],
    [null, NaN, Infinity, -Infinity, 10, 10, 10, 500, 10],
    ["12.5", "12.5", "12.5", "999", "12.5", null, "12.5"],
  ];

  for (let i = 0; i < 350; i += 1) {
    const mode = i % 6;
    const len = mode === 5 ? 1 + Math.floor(rng() * 10) : 7 + Math.floor(rng() * 80);
    const arr = new Array(len);
    const base = mode === 1 ? 0 : mode === 4 ? -20 + rng() * 40 : 5 + rng() * 60;
    for (let j = 0; j < len; j += 1) {
      const r = rng();
      if (mode === 1) {
        arr[j] = 0;
      } else if (mode === 2 && r < 0.25) {
        arr[j] = r < 0.12 ? null : r < 0.2 ? NaN : undefined;
      } else if (mode === 3 && r < 0.08) {
        arr[j] = base + 80 + rng() * 1500;
      } else if (mode === 4 && r < 0.15) {
        arr[j] = -rng() * 50;
      } else {
        arr[j] = base + (rng() - 0.5) * 4;
      }
    }
    seriesCorpus.push(arr);
  }

  for (let idx = 0; idx < seriesCorpus.length; idx += 1) {
    const input = seriesCorpus[idx];
    const opts = idx % 5 === 0 ? { window: 9, k: 2.5, floorMs: 3 } : undefined;
    const actual = clipLatencySpikes(input, opts);
    const repeat = clipLatencySpikes(input, opts);
    const expected = referenceClipLatencySpikes(input, opts);

    const actualEntries = Array.from(actual.raw.entries(), ([k, v]) => [k, v]);
    const repeatEntries = Array.from(repeat.raw.entries(), ([k, v]) => [k, v]);
    const expectedEntries = Array.from(expected.raw.entries(), ([k, v]) => [k, v]);

    assert.equal(actual.series.length, input.length, `series #${idx}: length mismatch`);
    assert.deepEqual(
      Array.from(actual.series),
      Array.from(repeat.series),
      `series #${idx}: non-deterministic output`,
    );
    assert.deepEqual(actualEntries, repeatEntries);

    // Exact differential parity against reference Hampel implementation.
    assert.deepEqual(
      actualEntries,
      expectedEntries,
      `series #${idx}: raw map diverged from reference`,
    );
    for (let j = 0; j < input.length; j += 1) {
      const a = actual.series[j];
      const e = expected.series[j];
      if (Number.isNaN(a) && Number.isNaN(e)) continue;
      assert.equal(a, e, `series #${idx} index ${j}: expected ${e}, got ${a}`);
      if (typeof input[j] === "number" && Number.isFinite(input[j])) {
        assert.ok(
          typeof a === "number" && Number.isFinite(a),
          `series #${idx} index ${j}: finite value became non-finite (${a})`,
        );
      }
      if (actual.raw.has(j)) {
        assert.ok(a < Number(input[j]), `series #${idx} index ${j}: clipped value must be < raw spike`);
      }
    }
  }

  // Performance budget: 5 x 1,000 points must execute in < 5ms.
  const benchSeries = Array.from({ length: 5 }, (_, s) =>
    Array.from({ length: 1000 }, (_, i) => (i % 97 === 0 ? 450 + s * 10 : 18 + (i % 5) * 0.4)),
  );
  // Warm up JIT + reusable scratch buffers.
  for (let w = 0; w < 3; w += 1) {
    for (const s of benchSeries) clipLatencySpikes(s);
  }
  let bestMs = Infinity;
  for (let run = 0; run < 5; run += 1) {
    const start = performance.now();
    for (const s of benchSeries) clipLatencySpikes(s);
    const elapsed = performance.now() - start;
    if (elapsed < bestMs) bestMs = elapsed;
  }
  assert.ok(
    bestMs < 5,
    `clipLatencySpikes on 5x1,000 points took ${bestMs.toFixed(2)}ms (budget < 5ms)`,
  );
});

test("IT-26: formatTime always formats strict 24-hour HH:MM:SS (00..23) across locales and 600+ timestamps", () => {
  const { formatTime, setPublicLocale } = sharedHarness.exports;
  const rng = mulberry32(0x20260026);

  // Invalid / non-positive timestamps return "--".
  for (const invalid of [0, -1, -86400, NaN, Infinity, -Infinity, null, undefined, "abc"]) {
    assert.equal(formatTime(invalid), "--");
  }

  // Explicit boundary clock values in local time (midnight, noon, 23:59:59).
  const boundaryDates = [
    new Date(2026, 0, 1, 0, 0, 0),
    new Date(2026, 0, 1, 0, 0, 1),
    new Date(2026, 5, 15, 1, 2, 3),
    new Date(2026, 5, 15, 11, 59, 59),
    new Date(2026, 5, 15, 12, 0, 0),
    new Date(2026, 5, 15, 12, 0, 1),
    new Date(2026, 5, 15, 13, 5, 9),
    new Date(2026, 11, 31, 23, 59, 59),
  ];
  const timestamps = boundaryDates.map((d) => Math.floor(d.getTime() / 1000));
  for (let i = 0; i < 600; i += 1) {
    timestamps.push(1 + Math.floor(rng() * 4_102_444_800));
  }

  for (const locale of ["zh-CN", "en-US"]) {
    setPublicLocale(locale, { persist: false });
    for (const ts of timestamps) {
      const formatted = formatTime(ts);
      assert.match(
        formatted,
        /^\d{2}:\d{2}:\d{2}$/,
        `locale=${locale} ts=${ts} produced "${formatted}"`,
      );
      assert.ok(!/[ap]m/i.test(formatted), `AM/PM leaked in "${formatted}"`);
      assert.ok(!formatted.startsWith("24:"), `24:xx leaked in "${formatted}"`);
      const [hh, mm, ss] = formatted.split(":").map(Number);
      assert.ok(hh >= 0 && hh <= 23, `hour out of range: ${formatted}`);
      assert.ok(mm >= 0 && mm <= 59, `minute out of range: ${formatted}`);
      assert.ok(ss >= 0 && ss <= 59, `second out of range: ${formatted}`);

      const d = new Date(ts * 1000);
      assert.equal(hh, d.getHours());
      assert.equal(mm, d.getMinutes());
      assert.equal(ss, d.getSeconds());
    }
  }
});

test("IT-34 P2: history cache enforces version=5, <=8 nodes LRU, 1h-only, <200KB byte cap, and handles QuotaExceededError", () => {
  const harness = createMonitorHarness();
  const {
    state,
    ensureHistoryRangeMapByKey,
    touchHistoryCacheLRU,
    persistHistoryCache,
    loadTestHistoryCache,
    HISTORY_CACHE_KEY,
    HISTORY_CACHE_VERSION,
    HISTORY_CACHE_MAX_PERSIST_NODES,
    HISTORY_CACHE_PERSIST_RANGE,
    HISTORY_CACHE_PERSIST_MAX_POINTS,
  } = harness.exports;

  const nowSec = Math.floor(Date.now() / 1000);
  const ranges = ["1h", "24h", "7d"];
  const totalNodes = 55;

  for (let n = 0; n < totalNodes; n += 1) {
    const cacheKey = `node-${String(n).padStart(3, "0")}`;
    for (const rangeKey of ranges) {
      const map = ensureHistoryRangeMapByKey(cacheKey, rangeKey);
      for (let tIdx = 0; tIdx < 3; tIdx += 1) {
        const pointCount = 300;
        const times = new Array(pointCount);
        const latency = new Array(pointCount);
        const loss = new Array(pointCount);
        for (let p = 0; p < pointCount; p += 1) {
          times[p] = nowSec - (pointCount - p) * 10;
          latency[p] = 12.3 + (p % 7) * 0.5;
          loss[p] = p % 50 === 0 ? 1 : 0;
        }
        map.set(`tcp://target-${tIdx}.example.com:443`, {
          times,
          latency,
          loss,
          lastAt: times[pointCount - 1],
          minIntervalSec: 10,
          avgIntervalSec: 10,
        });
      }
    }
    touchHistoryCacheLRU(cacheKey);
  }

  persistHistoryCache({ force: true });

  const raw = harness.localStorage.getItem(HISTORY_CACHE_KEY);
  assert.ok(raw, "cm_test_history_v1 must be written to localStorage");
  const byteSize = Buffer.byteLength(raw, "utf8");
  assert.ok(
    byteSize < 200 * 1024,
    `Persisted history cache was ${byteSize} bytes (must be strictly < 200 KB)`,
  );

  const parsed = JSON.parse(raw);
  assert.equal(parsed.version, 5);
  assert.equal(parsed.version, HISTORY_CACHE_VERSION);

  const persistedNodeKeys = Object.keys(parsed.nodes);
  assert.ok(
    persistedNodeKeys.length > 0 && persistedNodeKeys.length <= HISTORY_CACHE_MAX_PERSIST_NODES,
    `Expected 1..${HISTORY_CACHE_MAX_PERSIST_NODES} persisted nodes, got ${persistedNodeKeys.length}`,
  );
  assert.ok(persistedNodeKeys.length <= 8);

  // Most recently touched nodes should be prioritized by LRU.
  assert.ok(
    persistedNodeKeys.includes(`node-${String(totalNodes - 1).padStart(3, "0")}`),
    "Most recently touched node must be retained in persisted LRU cache",
  );

  for (const nodeKey of persistedNodeKeys) {
    const nodeRanges = Object.keys(parsed.nodes[nodeKey]);
    assert.deepEqual(
      nodeRanges,
      [HISTORY_CACHE_PERSIST_RANGE],
      `Node ${nodeKey} persisted disallowed ranges: ${nodeRanges}`,
    );
    const tests = parsed.nodes[nodeKey]["1h"];
    for (const [testName, entry] of Object.entries(tests)) {
      assert.ok(
        entry.times.length <= HISTORY_CACHE_PERSIST_MAX_POINTS,
        `Series ${nodeKey}/${testName} exceeded ${HISTORY_CACHE_PERSIST_MAX_POINTS} points (${entry.times.length})`,
      );
    }
  }

  // Reloading v5 cache succeeds; mismatched version gets evicted.
  state.testHistory.clear();
  loadTestHistoryCache();
  assert.equal(state.testHistory.size, persistedNodeKeys.length);

  harness.localStorage.setItem(HISTORY_CACHE_KEY, JSON.stringify({ version: 4, nodes: {} }));
  loadTestHistoryCache();
  assert.equal(harness.localStorage.getItem(HISTORY_CACHE_KEY), null);

  // QuotaExceededError must never throw and must clear the cache key.
  let removedKey = "";
  const quotaStorage = createMemoryStorage({
    onSetItem() {
      const err = new Error("Storage quota exceeded");
      err.name = "QuotaExceededError";
      err.code = 22;
      throw err;
    },
    onRemoveItem(key) {
      removedKey = key;
    },
  });
  const quotaHarness = createMonitorHarness({ storage: quotaStorage });
  const qMap = quotaHarness.exports.ensureHistoryRangeMapByKey("node-q", "1h");
  qMap.set("ping://1.1.1.1", {
    times: [nowSec - 20, nowSec - 10],
    latency: [10, 11],
    loss: [0, 0],
    lastAt: nowSec - 10,
    minIntervalSec: 10,
    avgIntervalSec: 10,
  });
  quotaHarness.exports.touchHistoryCacheLRU("node-q");
  assert.doesNotThrow(() => quotaHarness.exports.persistHistoryCache({ force: true }));
  assert.equal(removedKey, HISTORY_CACHE_KEY);
});

test("IT-15: malformed HTTP 200 snapshot triggers initialLoadFailed + Retry path and recovers cleanly on valid snapshot", async () => {
  const harness = createMonitorHarness();
  const { state, fetchPublicSnapshot, updateEmptyState } = harness.exports;
  const { emptyRetryBtn, emptyIconBlock } = harness.elements;

  const badResponses = [
    async () => ({ ok: true, status: 200, async json() { return {}; } }),
    async () => ({ ok: true, status: 200, async json() { return { type: "unexpected" }; } }),
    async () => ({
      ok: true,
      status: 200,
      async json() {
        throw new SyntaxError("Unexpected token <");
      },
    }),
    async () => ({ ok: false, status: 502, async json() { return {}; } }),
    async () => {
      throw new Error("ECONNRESET");
    },
  ];

  for (let i = 0; i < badResponses.length; i += 1) {
    harness.setFetch(badResponses[i]);
    const ok = await fetchPublicSnapshot();
    assert.equal(ok, false, `bad response #${i} must return false`);
    assert.equal(state.consecutiveSyncFailures, i + 1);
    assert.equal(state.initialLoadFailed, true);
    assert.equal(state.hasReceivedSnapshot, false);

    updateEmptyState(0, 0);
    assert.equal(state.emptyActionKind, "retry");
    assert.equal(emptyRetryBtn.hidden, false);
    assert.equal(emptyIconBlock.classList.contains("is-error"), true);
  }

  // Subsequent valid snapshot recovers cleanly.
  harness.setFetch(async () => ({
    ok: true,
    status: 200,
    async json() {
      return {
        type: "snapshot",
        nodes: [],
        groups: ["Prod"],
        settings: { region_group_enabled: true },
      };
    },
  }));
  const recovered = await fetchPublicSnapshot();
  assert.equal(recovered, true);
  assert.equal(state.hasReceivedSnapshot, true);
  assert.equal(state.initialLoadFailed, false);
  assert.equal(state.consecutiveSyncFailures, 0);

  updateEmptyState(0, 0);
  assert.equal(state.emptyActionKind, "");
  assert.equal(emptyRetryBtn.hidden, true);
  assert.equal(emptyIconBlock.classList.contains("is-error"), false);
});

test("IT-15 / IT-25A / IT-25B: C&R tab sets localized title/aria-label and Public HTML/CSS contracts hold", () => {
  const harness = createMonitorHarness();
  const { state, renderGroupTabs, setPublicLocale } = harness.exports;
  const { groupTabsEl } = harness.elements;

  state.regionGroupEnabled = true;

  setPublicLocale("zh-CN", { persist: false });
  state.groupTabSignature = "";
  renderGroupTabs(["Prod", "Dev"]);
  const crZh = groupTabsEl.children.find((el) => el.dataset.group === "C&R");
  assert.ok(crZh, "C&R tab must be rendered");
  assert.equal(crZh.title, "国家与地区 (C&R)");
  assert.equal(crZh.getAttribute("aria-label"), "国家与地区 (C&R)");

  setPublicLocale("en-US", { persist: false });
  state.groupTabSignature = "";
  renderGroupTabs(["Prod", "Dev"]);
  const crEn = groupTabsEl.children.find((el) => el.dataset.group === "C&R");
  assert.ok(crEn, "C&R tab must be rendered in en-US");
  assert.equal(crEn.title, "Country & Region (C&R)");
  assert.equal(crEn.getAttribute("aria-label"), "Country & Region (C&R)");

  // Public HTML accessibility contracts: skip-link -> #public-main-content[tabindex="-1"] + #empty-retry
  assert.match(
    PUBLIC_HTML,
    /<a\b[^>]*class="[^"]*\bskip-link\b[^"]*"[^>]*href="#public-main-content"[^>]*>/,
    "index.html must contain .skip-link pointing to #public-main-content",
  );
  assert.match(
    PUBLIC_HTML,
    /<main\b[^>]*id="public-main-content"[^>]*tabindex="-1"[^>]*>/,
    'index.html must contain <main id="public-main-content" tabindex="-1">',
  );
  assert.match(
    PUBLIC_HTML,
    /<button\b[^>]*id="empty-retry"[^>]*>/,
    "index.html must contain #empty-retry button",
  );

  // Public CSS layout contracts: .info-row > span, .traffic-mode-tag, .fleet-search, .group-tabs-wrap
  const infoRowSpanBlocks = findTopLevelCssBlocks(PUBLIC_CSS, ".info-row > span");
  assert.ok(infoRowSpanBlocks.length > 0, ".info-row > span rule must exist");
  const infoRowSpanDecls = parseCssDeclarations(infoRowSpanBlocks.join(";"));
  assert.equal(infoRowSpanDecls.get("line-height"), "16px");

  const infoRowHeadBlocks = findTopLevelCssBlocks(PUBLIC_CSS, ".info-row-head");
  assert.ok(infoRowHeadBlocks.length > 0, ".info-row-head rule must exist");
  assert.equal(parseCssDeclarations(infoRowHeadBlocks.join(";")).get("align-items"), "center");

  assert.ok(findTopLevelCssBlocks(PUBLIC_CSS, ".skip-link").length > 0, ".skip-link CSS rule must exist");
  assert.ok(
    findTopLevelCssBlocks(PUBLIC_CSS, ".skip-link:focus-visible").length > 0,
    ".skip-link:focus-visible CSS rule must exist",
  );

  const trafficTagBlocks = findTopLevelCssBlocks(PUBLIC_CSS, ".traffic-mode-tag");
  assert.ok(trafficTagBlocks.length > 0, ".traffic-mode-tag rule must exist");
  const trafficTagDecls = parseCssDeclarations(trafficTagBlocks.join(";"));
  assert.equal(trafficTagDecls.get("height"), "16px");

  const fleetSearchBlocks = findTopLevelCssBlocks(PUBLIC_CSS, ".fleet-search");
  assert.ok(fleetSearchBlocks.length > 0, ".fleet-search rule must exist");
  const fleetSearchDecls = parseCssDeclarations(fleetSearchBlocks.join(";"));
  assert.equal(fleetSearchDecls.get("height"), "38px");

  const groupTabsWrapBlocks = findTopLevelCssBlocks(PUBLIC_CSS, ".group-tabs-wrap");
  assert.ok(groupTabsWrapBlocks.length > 0, ".group-tabs-wrap rule must exist");
  const groupTabsWrapDecls = parseCssDeclarations(groupTabsWrapBlocks.join(";"));
  assert.equal(groupTabsWrapDecls.get("min-width"), "0");
  assert.equal(groupTabsWrapDecls.get("max-width"), "100%");

  const detailTrafficBlocks = findTopLevelCssBlocks(
    PUBLIC_CSS,
    '.info-row strong[data-field="detail-traffic"]',
  );
  assert.ok(detailTrafficBlocks.length > 0, "detail-traffic wrap rule must exist");
  assert.equal(
    parseCssDeclarations(detailTrafficBlocks.join(";")).get("overflow-wrap"),
    "break-word",
  );
});
