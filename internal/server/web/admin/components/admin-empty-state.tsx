import type { ReactNode } from "react";
import { Empty } from "@cloudflare/kumo";

import { cn } from "@/lib/utils";

export function AdminEmptyState({
  icon,
  title,
  description,
  action,
  className,
}: {
  icon: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  const iconNode = (
    <span
      aria-hidden="true"
      className="flex size-12 shrink-0 items-center justify-center rounded-lg bg-kumo-recessed text-kumo-subtle ring ring-kumo-hairline [&_svg]:size-6"
    >
      {icon}
    </span>
  );

  if (typeof title === "string" && (description === undefined || typeof description === "string")) {
    return (
      <Empty
        size="sm"
        icon={iconNode}
        title={title}
        description={description}
        contents={action}
        className={cn("border-0 bg-transparent px-4 py-4", className)}
      />
    );
  }

  return (
    <div
      className={cn(
        "flex w-full flex-col items-center justify-center gap-4 px-4 py-4 text-center text-kumo-default",
        className,
      )}
    >
      {iconNode}
      <div className="flex flex-col items-center gap-2">
        <p className="text-[15px] leading-snug font-semibold text-kumo-default">{title}</p>
        {description ? (
          <p className="max-w-80 text-sm leading-relaxed text-kumo-subtle">{description}</p>
        ) : null}
      </div>
      {action ? <div>{action}</div> : null}
    </div>
  );
}
