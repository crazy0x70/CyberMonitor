import type { ReactNode } from "react";
import { LayerCard } from "@cloudflare/kumo";

import { cn } from "@/lib/utils";

export type AdminMetricItem = {
  label: ReactNode;
  value: ReactNode;

  tone?: "ok" | "danger" | "warn" | "accent" | "neutral";
  active?: boolean;
  onClick?: () => void;
};

const metricDotToneClass: Record<NonNullable<AdminMetricItem["tone"]>, string> = {
  ok: "bg-kumo-success",
  danger: "bg-kumo-danger",
  warn: "bg-kumo-warning",
  accent: "bg-kumo-info",
  neutral: "bg-kumo-interact",
};

type AdminMetricStripProps = {
  items: ReadonlyArray<AdminMetricItem>;

  ariaLabel?: string;
  className?: string;
};

export function AdminMetricStrip({ items, ariaLabel = "统计摘要", className }: AdminMetricStripProps) {
  return (
    <section
      aria-label={ariaLabel}
      className={cn("grid grid-cols-2 gap-3 sm:grid-cols-4", className)}
    >
      {items.map((item, index) => {
        const cardClass = cn(
          "flex min-w-0 flex-col gap-2 px-4 py-3.5 text-left",
          item.onClick &&
            "cursor-pointer outline-none transition-[background-color,box-shadow] duration-150 hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand",
          item.active && "bg-kumo-elevated ring-2 ring-kumo-brand",
        );
        const content = (
          <>
            <span className="flex min-w-0 items-center gap-1.5 text-xs font-medium text-kumo-subtle">
              <span
                aria-hidden="true"
                className={cn("size-2 shrink-0 rounded-full", metricDotToneClass[item.tone ?? "neutral"])}
              />
              <span className="truncate">{item.label}</span>
            </span>
            <span className="text-[22px] leading-none font-semibold tracking-[-0.015em] tabular-nums text-kumo-strong">
              {item.value}
            </span>
          </>
        );

        if (item.onClick) {
          return (
            <LayerCard
              key={index}
              render={
                <button
                  type="button"
                  aria-pressed={Boolean(item.active)}
                  onClick={item.onClick}
                />
              }
              className={cardClass}
            >
              {content}
            </LayerCard>
          );
        }

        return (
          <LayerCard key={index} className={cardClass}>
            {content}
          </LayerCard>
        );
      })}
    </section>
  );
}
