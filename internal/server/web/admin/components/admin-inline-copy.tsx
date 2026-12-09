import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Text } from "@cloudflare/kumo";
import { CheckIcon, CopySimpleIcon } from "@phosphor-icons/react";

import { MorphIcon } from "@/components/morph-icon";
import { copyTextToClipboard } from "@/lib/admin-format";
import { cn } from "@/lib/utils";

const COPIED_FEEDBACK_MS = 1500;

type AdminInlineCopyTextProps = {
  children: ReactNode;
  value?: string;
  variant?: "mono" | "mono-secondary";
  truncate?: boolean;
  className?: string;
  onCopy?: () => void;
  labels?: {
    copyAction?: string;
    copied?: string;
  };
};

export function AdminInlineCopyText({
  children,
  value,
  variant = "mono-secondary",
  truncate = true,
  className,
  onCopy,
  labels,
}: AdminInlineCopyTextProps) {
  const [copied, setCopied] = useState(false);
  const resetTimerRef = useRef<number | null>(null);
  const copyAction = labels?.copyAction ?? "复制到剪贴板";
  const copiedLabel = labels?.copied ?? "已复制";
  const valueToCopy = value ?? (typeof children === "string" ? children : "");

  useEffect(() => {
    return () => {
      if (resetTimerRef.current !== null) {
        window.clearTimeout(resetTimerRef.current);
      }
    };
  }, []);

  const handleCopy = useCallback(async () => {
    if (!valueToCopy) {
      return;
    }
    if (resetTimerRef.current !== null) {
      window.clearTimeout(resetTimerRef.current);
      resetTimerRef.current = null;
    }
    try {
      await copyTextToClipboard(valueToCopy);
      setCopied(true);
      resetTimerRef.current = window.setTimeout(() => {
        setCopied(false);
        resetTimerRef.current = null;
      }, COPIED_FEEDBACK_MS);
      onCopy?.();
    } catch {
      setCopied(false);
    }
  }, [onCopy, valueToCopy]);

  const textHoverClasses =
    variant === "mono-secondary"
      ? "group-hover/inline-copy:text-kumo-default group-focus-visible/inline-copy:text-kumo-default"
      : undefined;

  return (
    <button
      type="button"
      className={cn(
        "group/inline-copy flex min-w-0 max-w-full cursor-pointer items-center gap-1 rounded-xs border-0 bg-transparent p-0 focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-kumo-brand",
        className,
      )}
      onClick={() => void handleCopy()}
      aria-label={copied ? copiedLabel : copyAction}
    >
      <Text
        as="span"
        truncate={truncate}
        variant={variant}
        DANGEROUS_className={textHoverClasses}
      >
        {children}
      </Text>
      <span
        className={cn(
          "inline-flex shrink-0 items-center justify-center transition-opacity duration-150",
          copied
            ? "opacity-100"
            : "opacity-0 group-hover/inline-copy:opacity-100 group-focus-visible/inline-copy:opacity-100 group-focus-within:opacity-100 group-hover:opacity-100",
        )}
      >
        <MorphIcon
          className="size-3.5"
          activeKey={copied ? "copied" : "copy"}
          items={[
            {
              key: "copy",
              icon: <CopySimpleIcon size={14} className="shrink-0" />,
            },
            {
              key: "copied",
              icon: <CheckIcon size={14} weight="bold" className="shrink-0 text-kumo-success" />,
            },
          ]}
        />
      </span>
      <span className="sr-only" aria-live="polite">
        {copied ? copiedLabel : ""}
      </span>
    </button>
  );
}
