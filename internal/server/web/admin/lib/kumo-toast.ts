import type { ReactNode } from "react";
import { Toast } from "@cloudflare/kumo/primitives/toast";

export type AdminToastVariant = "success" | "error" | "warning" | "info" | "default";

export type AdminToastOptions = {
  description?: ReactNode;
  id?: string;
  timeout?: number;
};

export const adminToastManager = Toast.createToastManager();
export type AdminToastManager = typeof adminToastManager;

function dispatchToast(
  variant: AdminToastVariant,
  title: ReactNode,
  opts?: AdminToastOptions,
) {
  return adminToastManager.add({
    title,
    description: opts?.description,
    ...(opts?.id !== undefined ? { id: opts.id } : {}),
    ...(opts?.timeout !== undefined ? { timeout: opts.timeout } : {}),
    type: variant,
  });
}

export const toast = {
  success: (title: ReactNode, opts?: AdminToastOptions) => dispatchToast("success", title, opts),
  error: (title: ReactNode, opts?: AdminToastOptions) => dispatchToast("error", title, opts),
  warning: (title: ReactNode, opts?: AdminToastOptions) => dispatchToast("warning", title, opts),
  info: (title: ReactNode, opts?: AdminToastOptions) => dispatchToast("info", title, opts),
  message: (title: ReactNode, opts?: AdminToastOptions) => dispatchToast("default", title, opts),
};
