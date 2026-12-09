import type { ReactNode } from "react";
import { Toast } from "@cloudflare/kumo/primitives/toast";
import {
  CheckCircleIcon,
  InfoIcon,
  WarningCircleIcon,
  WarningIcon,
  XIcon,
  type Icon as PhosphorIcon,
} from "@phosphor-icons/react";

import type { AdminToastManager, AdminToastVariant } from "@/lib/kumo-toast";
import { cn } from "@/lib/utils";

type VariantStyle = {
  surface: string;
  tint: string;
  title: string;
  close: string;
  icon: PhosphorIcon | null;
};

const VARIANT_STYLES: Record<AdminToastVariant, VariantStyle> = {
  default: {
    surface: "ring-kumo-line bg-kumo-base",
    tint: "",
    title: "text-kumo-default",
    close: "text-kumo-subtle",
    icon: null,
  },
  success: {
    surface: "ring-kumo-success/50 bg-kumo-base",
    tint: "bg-kumo-success-tint/20",
    title: "text-kumo-success",
    close: "text-kumo-success",
    icon: CheckCircleIcon,
  },
  error: {
    surface: "ring-kumo-danger/50 bg-kumo-base",
    tint: "bg-kumo-danger-tint/50",
    title: "text-kumo-danger",
    close: "text-kumo-danger",
    icon: WarningCircleIcon,
  },
  warning: {
    surface: "ring-kumo-warning/50 bg-kumo-base",
    tint: "bg-kumo-warning-tint/50",
    title: "text-kumo-warning",
    close: "text-kumo-warning",
    icon: WarningIcon,
  },
  info: {
    surface: "ring-kumo-info/50 bg-kumo-control",
    tint: "bg-kumo-info-tint/50",
    title: "text-kumo-info",
    close: "text-kumo-info",
    icon: InfoIcon,
  },
};

function resolveVariant(type?: string): AdminToastVariant {
  if (type && type in VARIANT_STYLES) {
    return type as AdminToastVariant;
  }
  return "default";
}

function AdminToastList() {
  const { toasts } = Toast.useToastManager();

  return toasts.map((item) => {
    const variant = resolveVariant(item.type);
    const styles = VARIANT_STYLES[variant];
    const Icon = styles.icon;

    return (
      <Toast.Root
        key={item.id}
        toast={item}
        swipeDirection={["up", "right"]}
        className={cn(
          "pointer-events-auto absolute top-0 left-0 right-0 z-[calc(1000-var(--toast-index))] h-[var(--height)] w-full origin-top rounded-xl select-none motion-reduce:[transition-property:opacity]",
          "[--gap:0.75rem] [--height:var(--toast-frontmost-height,var(--toast-height))] [--offset-y:calc(var(--toast-offset-y)+calc(var(--toast-index)*var(--gap))+var(--toast-swipe-movement-y))] [--peek:0.625rem] [--scale:calc(max(0,1-(var(--toast-index)*0.05)))] [--shrink:calc(1-var(--scale))]",
          "[transform:translateX(var(--toast-swipe-movement-x))_translateY(calc(var(--toast-swipe-movement-y)+(var(--toast-index)*var(--peek))+(var(--shrink)*var(--height))))_scale(var(--scale))] [transition:transform_0.4s_cubic-bezier(0.22,1,0.36,1),opacity_0.35s,height_0.15s]",
          "after:absolute after:bottom-full after:left-0 after:h-[calc(var(--gap)+1px)] after:w-full after:content-['']",
          "data-[ending-style]:opacity-0 data-[expanded]:h-[var(--toast-height)] data-[expanded]:[transform:translateX(var(--toast-swipe-movement-x))_translateY(var(--offset-y))] data-[limited]:opacity-0 data-[starting-style]:[transform:translateY(-150%)] data-[starting-style]:opacity-0",
          "data-[ending-style]:data-[swipe-direction=up]:[transform:translateY(calc(var(--toast-swipe-movement-y)-150%))] data-[expanded]:data-[ending-style]:data-[swipe-direction=up]:[transform:translateY(calc(var(--toast-swipe-movement-y)-150%))]",
          "data-[ending-style]:data-[swipe-direction=right]:[transform:translateX(calc(var(--toast-swipe-movement-x)+150%))_translateY(var(--offset-y))] data-[expanded]:data-[ending-style]:data-[swipe-direction=right]:[transform:translateX(calc(var(--toast-swipe-movement-x)+150%))_translateY(var(--offset-y))]",
          "[&[data-ending-style]:not([data-limited]):not([data-swipe-direction])]:[transform:translateY(-150%)]",
        )}
      >
        <div
          className={cn(
            "relative h-full w-full rounded-xl bg-clip-padding p-3.5 shadow-lg ring",
            styles.surface,
          )}
        >
          <div className={cn("pointer-events-none absolute inset-0 rounded-xl bg-kumo-base/90", styles.tint)} />
          <Toast.Content className="isolate flex flex-col gap-1 pe-7 transition-opacity [transition-duration:250ms] data-[behind]:pointer-events-none data-[behind]:opacity-0 data-[expanded]:pointer-events-auto data-[expanded]:opacity-100">
            <div className="flex items-start gap-2">
              {Icon ? (
                <Icon
                  aria-hidden="true"
                  className={cn("mt-0.5 size-4 shrink-0", styles.title)}
                  weight="fill"
                />
              ) : null}
              <div className="flex min-w-0 flex-col gap-1 overflow-hidden">
                <Toast.Title className={cn("text-sm leading-5 font-medium break-words", styles.title)} />
                <Toast.Description className="text-xs leading-5 break-words text-kumo-subtle" />
              </div>
            </div>
            <Toast.Close
              type="button"
              aria-label="关闭"
              className={cn(
                "absolute top-2.5 right-2.5 inline-flex size-6 items-center justify-center rounded-md transition-colors hover:bg-current/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand",
                styles.close,
              )}
            >
              <XIcon aria-hidden="true" className="size-3.5" />
            </Toast.Close>
          </Toast.Content>
        </div>
      </Toast.Root>
    );
  });
}

type AdminToasterProps = {
  children: ReactNode;
  toastManager: AdminToastManager;
};

export function AdminToaster({ children, toastManager }: AdminToasterProps) {
  return (
    <Toast.Provider toastManager={toastManager}>
      {children}
      <Toast.Portal>
        <Toast.Viewport
          aria-label="通知"
          className="pointer-events-none fixed inset-x-4 top-[60px] z-[65] mx-auto flex sm:left-1/2 sm:right-auto sm:w-[360px] sm:-translate-x-1/2 md:top-4"
        >
          <AdminToastList />
        </Toast.Viewport>
      </Toast.Portal>
    </Toast.Provider>
  );
}
