import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Banner, Button, Input, Label, LayerCard } from "@cloudflare/kumo";
import { LockIcon, ShieldCheckIcon, WarningCircleIcon } from "@phosphor-icons/react";
import {
  adminFieldErrorClass,
  adminHelpTextClass,
} from "@/lib/admin-ui";
import {
  DEFAULT_SITE_ICON,
  getErrorMessage,
  normalizePublicIconURL,
} from "@/lib/admin-format";
import type { OAuthLoginProvider } from "@/lib/admin-types";
import { cn } from "@/lib/utils";

declare global {
  interface Window {
    turnstile?: {
      render: (
        container: HTMLElement,
        options: {
          sitekey: string;
          theme?: "light" | "dark";
          callback?: (token: string) => void;
          "expired-callback"?: () => void;
          "error-callback"?: () => void;
        },
      ) => string | number;
      reset: (widgetID?: string | number) => void;
      remove?: (widgetID?: string | number) => void;
    };
  }
}

const TURNSTILE_SCRIPT_ID = "cm-turnstile-script";
let turnstileScriptPromise: Promise<void> | null = null;

function loadTurnstileScript() {
  if (typeof window === "undefined") {
    return Promise.resolve();
  }
  if (window.turnstile) {
    return Promise.resolve();
  }
  if (turnstileScriptPromise) {
    return turnstileScriptPromise;
  }

  turnstileScriptPromise = new Promise<void>((resolve, reject) => {
    const existing = document.getElementById(TURNSTILE_SCRIPT_ID) as HTMLScriptElement | null;
    if (existing) {
      existing.addEventListener("load", () => resolve(), { once: true });
      existing.addEventListener(
        "error",
        () => {
          existing.remove();
          reject(new Error("Turnstile 脚本加载失败"));
        },
        { once: true },
      );
      return;
    }

    const script = document.createElement("script");
    script.id = TURNSTILE_SCRIPT_ID;
    script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
    script.async = true;
    script.defer = true;
    script.onload = () => resolve();
    script.onerror = () => {
      script.remove();
      reject(new Error("Turnstile 脚本加载失败"));
    };
    document.head.appendChild(script);
  }).catch((error) => {
    turnstileScriptPromise = null;
    throw error;
  });

  return turnstileScriptPromise;
}

type ThemeMode = "light" | "dark";

export interface LoginProps {
  onLogin: (username: string, password: string, turnstileToken?: string) => Promise<void>;
  onOAuthLogin?: (providerID: string) => void;
  errorMessage?: string;
  errorType?: "none" | "invalid" | "expired" | "locked";
  homeSubtitle?: string;
  homeTitle?: string;
  siteIcon?: string;
  oauthProviders?: OAuthLoginProvider[];
  passwordLoginEnabled?: boolean;

  loginConfigLoaded?: boolean;
  retryAfterSec?: number;
  theme: ThemeMode;
  topControls?: ReactNode;
  turnstileSiteKey?: string;
}

export default function Login({
  onLogin,
  onOAuthLogin,
  errorMessage = "",
  errorType = "none",
  homeSubtitle = "主机监控",
  homeTitle = "CyberMonitor",
  siteIcon: siteIconProp,
  oauthProviders = [],
  passwordLoginEnabled = true,
  loginConfigLoaded = true,
  retryAfterSec = 0,
  theme,
  topControls,
  turnstileSiteKey = "",
}: LoginProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [usernameError, setUsernameError] = useState("");
  const [passwordError, setPasswordError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [lockTimeLeft, setLockTimeLeft] = useState(retryAfterSec);
  const [turnstileToken, setTurnstileToken] = useState("");
  const [turnstileError, setTurnstileError] = useState("");
  const usernameInputRef = useRef<HTMLInputElement | null>(null);
  const passwordInputRef = useRef<HTMLInputElement | null>(null);
  const turnstileContainerRef = useRef<HTMLDivElement | null>(null);
  const turnstileWidgetIDRef = useRef<string | number | null>(null);

  useEffect(() => {
    setLockTimeLeft(retryAfterSec);
  }, [retryAfterSec]);

  useEffect(() => {
    if (errorType !== "locked" || lockTimeLeft <= 0) return;
    const timer = window.setTimeout(() => {
      setLockTimeLeft((current) => Math.max(current - 1, 0));
    }, 1000);
    return () => window.clearTimeout(timer);
  }, [errorType, lockTimeLeft]);

  useEffect(() => {
    if (!passwordLoginEnabled || !turnstileSiteKey) {
      setTurnstileToken("");
      setTurnstileError("");
      return;
    }

    let cancelled = false;

    const mountTurnstile = async () => {
      try {
        await loadTurnstileScript();
        if (cancelled || !window.turnstile || !turnstileContainerRef.current) {
          return;
        }

        turnstileContainerRef.current.innerHTML = "";
        turnstileWidgetIDRef.current = window.turnstile.render(turnstileContainerRef.current, {
          sitekey: turnstileSiteKey,
          theme,
          callback: (token) => {
            setTurnstileToken(token);
            setTurnstileError("");
          },
          "expired-callback": () => {
            setTurnstileToken("");
            setTurnstileError("人机验证已过期，请重新完成验证。");
          },
          "error-callback": () => {
            setTurnstileToken("");
            setTurnstileError("人机验证加载失败，请稍后重试。");
          },
        });
      } catch (error) {
        if (!cancelled) {
          setTurnstileToken("");
          setTurnstileError(getErrorMessage(error, "Turnstile 加载失败"));
        }
      }
    };

    void mountTurnstile();

    return () => {
      cancelled = true;
      if (turnstileWidgetIDRef.current != null) {
        window.turnstile?.remove?.(turnstileWidgetIDRef.current);
        turnstileWidgetIDRef.current = null;
      }
    };
  }, [passwordLoginEnabled, theme, turnstileSiteKey]);

  useEffect(() => {
    if (!turnstileSiteKey || errorType === "none") {
      return;
    }
    setTurnstileToken("");
    setTurnstileError("");
    if (turnstileWidgetIDRef.current != null) {
      window.turnstile?.reset(turnstileWidgetIDRef.current);
    }
  }, [errorMessage, errorType, turnstileSiteKey]);

  // A-20 第 5 条（0.1.2 裁定做 shake）：以已有错误状态为触发，错误信息变化时给卡片
  // 切换 class 重播 CSS 抖动动画（见 index.css .cm-login-card-shake）。
  // 纯展示逻辑：不改登录流程、不换 key（避免重挂载丢 Turnstile 挂载点），
  // 双 requestAnimationFrame 保证先移除再添加 class，动画得以重放。
  const [cardShaking, setCardShaking] = useState(false);
  const prevLoginErrorRef = useRef({ message: errorMessage, type: errorType });
  useEffect(() => {
    const prev = prevLoginErrorRef.current;
    if (prev.type === errorType && prev.message === errorMessage) {
      return;
    }
    prevLoginErrorRef.current = { message: errorMessage, type: errorType };
    if (errorType === "none") {
      return;
    }
    setCardShaking(false);
    let raf = 0;
    raf = requestAnimationFrame(() => {
      raf = requestAnimationFrame(() => setCardShaking(true));
    });
    const timer = window.setTimeout(() => setCardShaking(false), 400);
    return () => {
      cancelAnimationFrame(raf);
      window.clearTimeout(timer);
    };
  }, [errorMessage, errorType]);

  const siteIcon = useMemo(() => {
    if (siteIconProp !== undefined) {
      return normalizePublicIconURL(siteIconProp);
    }
    return typeof window === "undefined"
      ? ""
      : normalizePublicIconURL(window.__CM_ADMIN_BOOT__?.settings?.site_icon);
  }, [siteIconProp]);

  // A-20 第 4 条：入场动画类（.cm-login-card-enter，见 index.css）在入场结束后移除，
  // 之后失败抖动切换 .cm-login-card-shake 时不会把 animation-name 变回入场动画重放
  const [cardEntered, setCardEntered] = useState(false);
  useEffect(() => {
    const timer = window.setTimeout(() => setCardEntered(true), 800);
    return () => window.clearTimeout(timer);
  }, []);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!passwordLoginEnabled || submitting || (errorType === "locked" && lockTimeLeft > 0)) {
      return;
    }
    const trimmedUsername = username.trim();
    const nextUsernameError = trimmedUsername ? "" : "请输入账号。";
    const nextPasswordError = password.length > 0 ? "" : "请输入密码。";
    setUsernameError(nextUsernameError);
    setPasswordError(nextPasswordError);
    if (nextUsernameError) {
      usernameInputRef.current?.focus();
      return;
    }
    if (nextPasswordError) {
      passwordInputRef.current?.focus();
      return;
    }
    if (turnstileSiteKey && !turnstileToken) {
      setTurnstileError("请先完成人机验证。");
      return;
    }
    setSubmitting(true);
    try {
      await onLogin(trimmedUsername, password, turnstileToken);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="cm-login-shell relative flex min-h-screen items-center justify-center bg-kumo-canvas px-4 py-20 sm:py-16">
      {/* 右上角语言/主题按钮：topControls 由 App.tsx 传入。
          地标：登录页不经过 App.tsx 外壳，页内需要自带 header + main 才能满足
          axe 的 landmark-one-main / region 规则。 */}
      <header className="cm-gap-bridge-x absolute right-4 top-4 z-20 flex items-center gap-2 [--cm-gap:0.5rem] sm:right-6 sm:top-4">
        {topControls}
      </header>
      {/* 入场动画（cm-login-card-enter）与失败抖动（cm-login-card-shake）见 index.css。
          用 <main> 承载登录主体：这是页面唯一的主要内容区。 */}
      <LayerCard
        render={<main />}
        className={cn(
          "cm-login-card w-[380px] max-w-full space-y-8 rounded-xl bg-kumo-base p-8 shadow-sm ring ring-kumo-line",
          !cardEntered && "cm-login-card-enter",
          cardShaking && "cm-login-card-shake",
        )}
      >
        <div className="flex flex-col items-center text-center">
          {/* 48px Logo 方块；装饰性图片：站点名已在下方 <h1>，alt 留空避免重复朗读 */}
          <span className="flex size-12 shrink-0 items-center justify-center overflow-hidden rounded-lg ring ring-kumo-hairline">
            <img
              alt=""
              className="size-full object-cover"
              src={siteIcon || DEFAULT_SITE_ICON}
              width={48}
              height={48}
              referrerPolicy="no-referrer"
            />
          </span>
          <h1
            className="mt-5 text-[34px] leading-[1.1] font-bold tracking-[-0.03em] text-kumo-default"
            data-admin-i18n-skip=""
          >
            {homeTitle}
          </h1>
          <p
            className="mt-2 text-[15px] leading-relaxed text-kumo-subtle"
            data-admin-i18n-skip={homeSubtitle !== "主机监控" ? true : undefined}
          >
            {homeSubtitle}
          </p>
        </div>

        <div className="space-y-5">
          {errorType === "invalid" && (
            <Banner
              role="alert"
              variant="error"
              icon={<WarningCircleIcon aria-hidden="true" className="size-4" />}
              title="登录失败"
              description={errorMessage || "账号或密码错误，请检查后重试。"}
            />
          )}

          {errorType === "expired" && (
            <Banner
              role="alert"
              variant="alert"
              icon={<WarningCircleIcon aria-hidden="true" className="size-4" />}
              title="登录已失效"
              description={
                errorMessage || "您的登录状态已过期或后台凭证已被修改，请重新登录。"
              }
            />
          )}

          {errorType === "locked" && (
            <Banner
              role="alert"
              variant="error"
              icon={<LockIcon aria-hidden="true" className="size-4" />}
              title="账号已锁定"
              description={
                <>
                  {errorMessage || "连续登录失败次数过多，触发防爆破保护。"}
                  {lockTimeLeft > 0 ? (
                    <span>
                      {` 请在 ${Math.floor(lockTimeLeft / 60)} 分 ${(lockTimeLeft % 60).toString().padStart(2, "0")} 秒后重试。`}
                    </span>
                  ) : null}
                </>
              }
            />
          )}

          {oauthProviders.length > 0 ? (
            <div className="space-y-5">
              <div className="cm-gap-bridge-y grid gap-2 [--cm-gap:0.5rem]">
                {oauthProviders.map((provider) => (
                  <Button
                    key={provider.id}
                    type="button"
                    variant="secondary"
                    className="w-full min-w-0 justify-center"
                    icon={<ShieldCheckIcon aria-hidden="true" className="size-4 shrink-0" />}
                    disabled={errorType === "locked" && lockTimeLeft > 0}
                    onClick={() => onOAuthLogin?.(provider.id)}
                  >
                    {`使用 ${provider.display_name || provider.id} 登录`}
                  </Button>
                ))}
              </div>
              {passwordLoginEnabled ? (
                <div className="flex items-center gap-3 text-xs font-medium text-kumo-subtle">
                  <span className="h-px flex-1 bg-kumo-hairline" />
                  <span>或使用管理员密码</span>
                  <span className="h-px flex-1 bg-kumo-hairline" />
                </div>
              ) : null}
            </div>
          ) : null}

          {loginConfigLoaded && !passwordLoginEnabled && oauthProviders.length === 0 ? (
            <Banner
              role="status"
              variant="alert"
              icon={<WarningCircleIcon aria-hidden="true" className="size-4" />}
              title="没有可用登录方式"
              description="请联系管理员启用密码登录或 OAuth / OIDC 登录。"
            />
          ) : null}

          {passwordLoginEnabled ? (
            <form onSubmit={handleSubmit} className="space-y-4">
              <Input
                ref={usernameInputRef}
                id="username"
                label="账号"
                autoComplete="username"
                name="username"
                size="lg"
                className="h-11 w-full"
                value={username}
                error={usernameError || undefined}
                aria-invalid={Boolean(usernameError) || undefined}
                onChange={(event) => {
                  setUsername(event.target.value);
                  setUsernameError("");
                }}
                disabled={errorType === "locked" && lockTimeLeft > 0}
                spellCheck={false}
              />

              <Input
                ref={passwordInputRef}
                id="password"
                label="密码"
                type="password"
                autoComplete="current-password"
                name="password"
                size="lg"
                className="data-text h-11 w-full"
                value={password}
                error={passwordError || undefined}
                aria-invalid={Boolean(passwordError) || undefined}
                onChange={(event) => {
                  setPassword(event.target.value);
                  setPasswordError("");
                }}
                disabled={errorType === "locked" && lockTimeLeft > 0}
              />

              {turnstileSiteKey ? (
                <div className="space-y-1.5">
                  <Label>人机验证</Label>
                  <div className="rounded-lg border border-kumo-hairline bg-kumo-recessed p-2">
                    <div ref={turnstileContainerRef} />
                  </div>
                  {turnstileError ? (
                    <p className={adminFieldErrorClass} aria-live="polite">
                      {turnstileError}
                    </p>
                  ) : (
                    <p className={adminHelpTextClass}>
                      完成验证后再提交管理员凭证。
                    </p>
                  )}
                </div>
              ) : null}

              <Button
                type="submit"
                variant="primary"
                size="lg"
                className="h-11 w-full justify-center font-medium tracking-tight"
                loading={submitting}
                disabled={errorType === "locked" && lockTimeLeft > 0}
              >
                {submitting ? "正在验证身份…" : "确认登录"}
              </Button>
            </form>
          ) : null}
        </div>
      </LayerCard>
    </div>
  );
}
