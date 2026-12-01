import type { ReactNode } from "react";
import { Label, LayerCard } from "@cloudflare/kumo";

import { cn } from "@/lib/utils";

export const adminGroupedCardClass =
  "rounded-lg bg-kumo-base shadow-xs ring ring-kumo-line";

export const adminGroupedCardTitleClass =
  "text-xs font-medium tracking-wide text-kumo-subtle";

export const adminGroupedCardRowClass =
  "relative min-h-[52px] px-4 py-3 [&:not(:last-child)]:after:absolute [&:not(:last-child)]:after:bottom-0 [&:not(:last-child)]:after:left-4 [&:not(:last-child)]:after:right-0 [&:not(:last-child)]:after:h-px [&:not(:last-child)]:after:bg-kumo-hairline [&:not(:last-child)]:after:content-['']";

export const adminGroupedRowLabelClass =
  "text-sm font-medium leading-5 text-kumo-default";

export const adminGroupedRowHintClass =
  "mt-0.5 text-xs leading-relaxed text-kumo-subtle";

export function AdminGroupedCard({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return <LayerCard className={cn("overflow-visible", className)}>{children}</LayerCard>;
}

function renderGroupedLabel(label: ReactNode, htmlFor?: string) {
  if (typeof label !== "string") {
    return label;
  }
  return htmlFor ? (
    <Label htmlFor={htmlFor} className={cn("block", adminGroupedRowLabelClass)}>
      {label}
    </Label>
  ) : (
    <span className={adminGroupedRowLabelClass}>{label}</span>
  );
}

export function AdminGroupedFieldRow({
  label,
  htmlFor,
  hint,
  children,
  className,
}: {
  label: ReactNode;
  htmlFor?: string;
  hint?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        adminGroupedCardRowClass,
        "flex flex-col gap-2 sm:grid sm:grid-cols-[minmax(0,1fr)_min(360px,50%)] sm:items-center sm:gap-x-6",
        className,
      )}
    >
      <div className="min-w-0">
        {renderGroupedLabel(label, htmlFor)}
        {hint ? <p className={adminGroupedRowHintClass}>{hint}</p> : null}
      </div>
      <div className="flex w-full min-w-0 flex-col sm:items-end">{children}</div>
    </div>
  );
}

export function AdminGroupedSwitchRow({
  label,
  htmlFor,
  hint,
  children,
  className,
}: {
  label: ReactNode;
  htmlFor?: string;
  hint?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        adminGroupedCardRowClass,
        "flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 sm:grid sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center sm:gap-x-6",
        className,
      )}
    >
      <div className="min-w-0">
        {renderGroupedLabel(label, htmlFor)}
        {hint ? <p className={adminGroupedRowHintClass}>{hint}</p> : null}
      </div>
      <div className="flex shrink-0 items-center">{children}</div>
    </div>
  );
}

export function AdminSectionPanel({
  label,
  title,
  actions,
  children,
  className,
}: {
  label: string;
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section aria-label={label} className={cn("text-kumo-default", className)}>
      {title || actions ? (
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 pb-3 pl-4">
          {title ? <h3 className={adminGroupedCardTitleClass}>{title}</h3> : null}
          {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
        </div>
      ) : null}
      {children}
    </section>
  );
}
