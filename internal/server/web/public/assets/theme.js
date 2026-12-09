(() => {
const THEME_STORAGE_KEY = "cm_theme_mode";
const LOCALE_STORAGE_KEY = "cm_public_locale";
const THEME_ICON_MOON_MARKUP =
  '<svg data-theme-svg="moon" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3a7 7 0 0 0 9.79 9.79Z"></path></svg>';
const THEME_ICON_SUN_MARKUP =
  '<svg data-theme-svg="sun" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"></circle><path d="M12 2v2"></path><path d="M12 20v2"></path><path d="m4.93 4.93 1.41 1.41"></path><path d="m17.66 17.66 1.41 1.41"></path><path d="M2 12h2"></path><path d="M20 12h2"></path><path d="m6.34 17.66-1.41 1.41"></path><path d="m19.07 4.93-1.41 1.41"></path></svg>';

function parseThemeIcon(markup) {
  return new DOMParser().parseFromString(markup, "image/svg+xml").documentElement;
}
const THEME_ICONS = {
  moon: parseThemeIcon(THEME_ICON_MOON_MARKUP),
  sun: parseThemeIcon(THEME_ICON_SUN_MARKUP),
};
const THEME_I18N = {
  "zh-CN": {
    themeAuto: "跟随系统",
    themeLight: "浅色主题",
    themeDark: "深色主题",
    themeCurrentAuto: "主题：跟随系统",
    themeCurrentLight: "主题：浅色主题",
    themeCurrentDark: "主题：深色主题",
    languageCurrent: "切换语言",
  },
  "en-US": {
    themeAuto: "Follow system",
    themeLight: "Light theme",
    themeDark: "Dark theme",
    themeCurrentAuto: "Theme: follow system",
    themeCurrentLight: "Theme: light",
    themeCurrentDark: "Theme: dark",
    languageCurrent: "Switch language",
  },
};
const menuControllers = [];

function currentLocale() {
  return document.documentElement.lang === "en-US" ? "en-US" : "zh-CN";
}

function themeText(key, ...args) {
  const value = THEME_I18N[currentLocale()][key] || THEME_I18N["zh-CN"][key] || key;
  return typeof value === "function" ? value(...args) : value;
}

function normalizeThemeMode(value) {
  const mode = String(value || "").trim().toLowerCase();
  return mode === "light" || mode === "dark" ? mode : "auto";
}

function normalizeThemeLocale(value) {
  return String(value || "").trim().toLowerCase().replace("_", "-") === "en-us"
    ? "en-US"
    : "zh-CN";
}

function safeLocalStorage() {
  try {
    return window.localStorage || null;
  } catch {
    return null;
  }
}

function getSystemTheme() {
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}

function applyTheme(mode) {
  const resolved = mode === "dark" ? "dark" : mode === "light" ? "light" : getSystemTheme();
  document.documentElement.setAttribute("data-theme", resolved);
  // P-15：theme-color meta 同步 --canvas 画布色（纯展示更新）。
  // 两个 meta 带 media 属性跟随系统选用，这里把两者的 content 一并写成
  // 当前生效主题对应的颜色，手动覆盖系统偏好时选中的 meta 也返回正确值；
  // 无 JS 时回落到 index.html 的静态值，同样跟随系统。
  const themeColor = resolved === "dark" ? "#0c0d10" : "#f4f5f8";
  document.querySelectorAll('meta[name="theme-color"]').forEach((meta) => {
    meta.setAttribute("content", themeColor);
  });
  return resolved;
}

let themeIconBooted = false;

function ensureStackedThemeIcons(icon) {
  if (
    icon.querySelector('svg[data-theme-svg="sun"]') &&
    icon.querySelector('svg[data-theme-svg="moon"]')
  ) {
    return;
  }
  icon.replaceChildren(THEME_ICONS.sun.cloneNode(true), THEME_ICONS.moon.cloneNode(true));
}

function updateThemeToggle(mode, resolvedTheme, animate = false) {
  const icon = document.getElementById("theme-icon");
  const btn = document.getElementById("theme-toggle");
  if (!icon || !btn) return;

  const labels = {
    auto: themeText("themeCurrentAuto"),
    light: themeText("themeCurrentLight"),
    dark: themeText("themeCurrentDark"),
  };

  ensureStackedThemeIcons(icon);

  const resolved = mode === "auto" ? resolvedTheme : mode;
  const iconKind = resolved === "dark" ? "moon" : "sun";
  if (animate && themeIconBooted) {
    icon.classList.add("is-ready");
  }
  icon.dataset.iconKind = iconKind;
  if (!themeIconBooted) {
    themeIconBooted = true;
    const markReady = () => icon.classList.add("is-ready");
    if (typeof window.requestAnimationFrame === "function") {
      window.requestAnimationFrame(() => {
        window.requestAnimationFrame(markReady);
      });
    } else {
      markReady();
    }
  }
  btn.setAttribute("data-theme-mode", mode);
  btn.setAttribute("data-resolved-theme", resolvedTheme);
  btn.setAttribute("aria-label", labels[mode] || labels.auto);
  btn.setAttribute("title", labels[mode] || labels.auto);

  document.querySelectorAll("[data-theme-option]").forEach((item) => {
    const option = normalizeThemeMode(item.getAttribute("data-theme-option"));
    item.setAttribute("aria-checked", option === mode ? "true" : "false");
  });
  updateThemeMenuLabels();
}

function updateThemeMenuLabels() {
  const labels = {
    auto: themeText("themeAuto"),
    light: themeText("themeLight"),
    dark: themeText("themeDark"),
  };
  document.querySelectorAll("[data-theme-option]").forEach((item) => {
    const option = normalizeThemeMode(item.getAttribute("data-theme-option"));
    item.textContent = labels[option] || labels.auto;
  });
}

function loadThemeMode() {
  const storage = safeLocalStorage();
  if (!storage) return "auto";
  try {
    return normalizeThemeMode(storage.getItem(THEME_STORAGE_KEY));
  } catch {
    return "auto";
  }
}

function saveThemeMode(mode) {
  const storage = safeLocalStorage();
  if (!storage) return;
  try {
    storage.setItem(THEME_STORAGE_KEY, normalizeThemeMode(mode));
  } catch {
    // ignore storage quota/privacy errors
  }
}

function closeChoiceMenus(except = null, restoreFocus = false) {
  menuControllers.forEach((controller) => {
    if (controller === except) return;
    const wasOpen = !controller.panel.hidden;
    controller.toggle.setAttribute("aria-expanded", "false");
    controller.panel.hidden = true;
    if (restoreFocus && wasOpen) {
      controller.toggle.focus();
    }
  });
}

function setupChoiceMenu(toggle, panel) {
  if (!toggle || !panel) return null;
  const controller = { toggle, panel };
  menuControllers.push(controller);

  toggle.addEventListener("click", (event) => {
    event.stopPropagation();
    const willOpen = panel.hidden;
    closeChoiceMenus(willOpen ? controller : null);
    panel.hidden = !willOpen;
    toggle.setAttribute("aria-expanded", willOpen ? "true" : "false");
    if (willOpen) {
      const target =
        panel.querySelector('[aria-checked="true"]:not([disabled])') ||
        panel.querySelector("button:not([disabled])");
      if (target) {
        target.focus();
      }
    }
  });

  panel.addEventListener("click", (event) => {
    event.stopPropagation();
  });

  return controller;
}

function setupThemeControls() {
  const btn = document.getElementById("theme-toggle");
  const panel = document.getElementById("theme-menu");
  if (!btn) return;

  let mode = loadThemeMode();
  let resolved = applyTheme(mode);
  updateThemeToggle(mode, resolved);
  setupChoiceMenu(btn, panel);

  const media = window.matchMedia
    ? window.matchMedia("(prefers-color-scheme: dark)")
    : null;

  const onSystemThemeChange = () => {
    if (mode !== "auto") return;
    resolved = applyTheme(mode);
    updateThemeToggle(mode, resolved, true);
  };

  if (media && typeof media.addEventListener === "function") {
    media.addEventListener("change", onSystemThemeChange);
  } else if (media && typeof media.addListener === "function") {
    media.addListener(onSystemThemeChange);
  }

  document.querySelectorAll("[data-theme-option]").forEach((item) => {
    item.addEventListener("click", () => {
      mode = normalizeThemeMode(item.getAttribute("data-theme-option"));
      saveThemeMode(mode);
      resolved = applyTheme(mode);
      updateThemeToggle(mode, resolved, true);
      closeChoiceMenus(null, true);
    });
  });

  window.addEventListener("storage", (event) => {
    if (event.key !== THEME_STORAGE_KEY) return;
    mode = normalizeThemeMode(event.newValue);
    resolved = applyTheme(mode);
    updateThemeToggle(mode, resolved, true);
  });

  window.addEventListener("cm:localechange", () => {
    updateThemeToggle(mode, resolved, false);
  });
}

function loadLocalePreference() {
  const explicit = window.CyberMonitorPublic?._explicitLocale;
  if (explicit) {
    return normalizeThemeLocale(explicit);
  }
  const storage = safeLocalStorage();
  if (storage) {
    try {
      const stored = storage.getItem(LOCALE_STORAGE_KEY);
      if (stored) {
        return normalizeThemeLocale(stored);
      }
    } catch {
      // ignore storage read errors
    }
  }
  return "zh-CN";
}

function saveLocalePreference(locale) {
  const normalized = normalizeThemeLocale(locale);
  window.CyberMonitorPublic = window.CyberMonitorPublic || {};
  window.CyberMonitorPublic._explicitLocale = normalized;
  const storage = safeLocalStorage();
  if (!storage) return;
  try {
    storage.setItem(LOCALE_STORAGE_KEY, normalized);
  } catch {
    // ignore storage quota/privacy errors
  }
}

function updateLanguageToggle(locale) {
  const current = normalizeThemeLocale(locale);
  const btn = document.getElementById("language-toggle");
  const icon = document.getElementById("language-icon");
  if (!btn || !icon) return;

  const buttonText = themeText("languageCurrent");
  btn.setAttribute("aria-label", buttonText);
  btn.setAttribute("title", buttonText);
  btn.setAttribute("data-locale", current);

  document.querySelectorAll("[data-locale-option]").forEach((item) => {
    const option = normalizeThemeLocale(item.getAttribute("data-locale-option"));
    item.setAttribute("aria-checked", option === current ? "true" : "false");
  });
}

function requestLocale(locale) {
  const next = normalizeThemeLocale(locale);
  saveLocalePreference(next);
  if (window.CyberMonitorPublic && typeof window.CyberMonitorPublic.setLocale === "function") {
    window.CyberMonitorPublic.setLocale(next);
  } else {
    document.documentElement.lang = next;
    window.dispatchEvent(new CustomEvent("cm:localechange", { detail: { locale: next } }));
  }
}

function setupLanguageControls() {
  const btn = document.getElementById("language-toggle");
  const panel = document.getElementById("language-menu");
  if (!btn) return;

  updateLanguageToggle(loadLocalePreference());
  setupChoiceMenu(btn, panel);

  document.querySelectorAll("[data-locale-option]").forEach((item) => {
    item.addEventListener("click", () => {
      requestLocale(item.getAttribute("data-locale-option"));
      closeChoiceMenus(null, true);
    });
  });

  window.addEventListener("storage", (event) => {
    if (event.key !== LOCALE_STORAGE_KEY || !event.newValue) return;
    const next = normalizeThemeLocale(event.newValue);
    if (window.CyberMonitorPublic && typeof window.CyberMonitorPublic.setLocale === "function") {
      window.CyberMonitorPublic.setLocale(next);
    } else {
      document.documentElement.lang = next;
      window.dispatchEvent(new CustomEvent("cm:localechange", { detail: { locale: next } }));
    }
  });

  window.addEventListener("cm:localechange", (event) => {
    const next = normalizeThemeLocale(event.detail && event.detail.locale);
    updateLanguageToggle(next);
  });
}

function setupGlobalMenuDismiss() {
  document.addEventListener("click", () => {
    closeChoiceMenus();
  });

  document.addEventListener("focusin", (event) => {
    const target = event.target;
    menuControllers.forEach((controller) => {
      if (controller.panel.hidden) return;
      if (
        target !== controller.toggle &&
        !controller.toggle.contains(target) &&
        !controller.panel.contains(target)
      ) {
        controller.toggle.setAttribute("aria-expanded", "false");
        controller.panel.hidden = true;
      }
    });
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      closeChoiceMenus(null, true);
      return;
    }
    if (event.key === "Tab") {
      const active = menuControllers.find((controller) => !controller.panel.hidden);
      if (active) {
        const wasInsidePanel = active.panel.contains(document.activeElement);
        closeChoiceMenus(null, false);
        if (wasInsidePanel && typeof active.toggle.focus === "function") {
          if (event.shiftKey) {
            event.preventDefault();
          }
          active.toggle.focus({ preventScroll: true });
        }
      }
      return;
    }
    if (
      event.key !== "ArrowDown" &&
      event.key !== "ArrowUp" &&
      event.key !== "Home" &&
      event.key !== "End"
    ) {
      return;
    }
    const active = menuControllers.find((controller) => !controller.panel.hidden);
    if (!active) return;
    const items = Array.from(active.panel.querySelectorAll("button:not([disabled])"));
    if (!items.length) return;
    event.preventDefault();
    if (event.key === "Home") {
      items[0].focus();
      return;
    }
    if (event.key === "End") {
      items[items.length - 1].focus();
      return;
    }
    const currentIndex = items.indexOf(document.activeElement);
    const offset = event.key === "ArrowDown" ? 1 : -1;
    const nextIndex = currentIndex < 0 ? 0 : (currentIndex + offset + items.length) % items.length;
    items[nextIndex].focus();
  });
}

window.CyberMonitorPublic = Object.assign(window.CyberMonitorPublic || {}, {
  closeMenus: () => closeChoiceMenus(null, false),
});

function setupThemeToggle() {
  setupThemeControls();
  setupLanguageControls();
  setupGlobalMenuDismiss();
}

setupThemeToggle();
})();
