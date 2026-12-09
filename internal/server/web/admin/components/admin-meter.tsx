import { useId, type ReactNode } from "react";

import { cn } from "@/lib/utils";

type AdminMeterProps = {
  value: number;
  min?: number;
  max?: number;
  label: ReactNode;
  customValue?: ReactNode;
  showValue?: boolean;
  className?: string;
  trackClassName?: string;
  indicatorClassName?: string;
};

export function AdminMeter({
  value,
  min = 0,
  max = 100,
  label,
  customValue,
  showValue = true,
  className,
  trackClassName,
  indicatorClassName,
}: AdminMeterProps) {
  const labelId = useId();
  const safeValue = Number.isFinite(value) ? value : min;
  const clamped = Math.min(max, Math.max(min, safeValue));
  const ratio = max > min ? (clamped - min) / (max - min) : 0;
  const percentText = `${Math.round(ratio * 100)}%`;

  return (
    <div
      role="meter"
      aria-labelledby={labelId}
      aria-valuemin={min}
      aria-valuemax={max}
      aria-valuenow={Math.round(clamped * 10) / 10}
      aria-valuetext={typeof customValue === "string" ? customValue : percentText}
      className={cn("flex w-full flex-col gap-2", className)}
    >
      <div className="flex items-center justify-between gap-4">
        <span id={labelId} className="text-xs text-kumo-subtle">
          {label}
        </span>
        {customValue ? (
          <span className="text-sm font-medium text-kumo-default tabular-nums">
            {customValue}
          </span>
        ) : showValue ? (
          <span className="text-sm font-medium text-kumo-default tabular-nums">
            {percentText}
          </span>
        ) : null}
      </div>
      <div
        className={cn(
          "relative h-2 w-full overflow-hidden rounded-full bg-kumo-fill",
          trackClassName,
        )}
      >
        <div
          className={cn(
            "h-full w-full origin-left rounded-full bg-linear-to-r from-kumo-brand via-kumo-brand to-kumo-brand transition-transform duration-300 ease-out will-change-transform",
            indicatorClassName,
          )}
          style={{ transform: `scaleX(${ratio})` }}
        />
      </div>
    </div>
  );
}
