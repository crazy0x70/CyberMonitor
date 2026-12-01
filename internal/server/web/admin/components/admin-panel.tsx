import type { ReactNode } from "react";

import { adminSectionHeaderClass } from "@/lib/admin-ui";
import { cn } from "@/lib/utils";

type AdminPanelProps = {
  title: ReactNode;

  icon?: ReactNode;

  iconClassName?: string;

  titleClassName?: ReactNode;

  actions?: ReactNode;

  headerClassName?: string;

  className?: string;

  bodyClassName?: string;

  id?: string;
  children: ReactNode;
};

export function AdminPanel({
  title,
  titleClassName,
  actions,
  headerClassName,
  className,
  bodyClassName,
  id,
  children,
}: AdminPanelProps) {
  return (
    <section
      id={id}
      className={cn(
        "text-kumo-default",
        bodyClassName && "flex flex-col",
        className,
      )}
    >
      <div className={cn(adminSectionHeaderClass, headerClassName)}>
        <h2
          className={cn(
            "flex items-center gap-2 text-[15px] leading-snug font-semibold tracking-tight text-kumo-default",
            typeof titleClassName === "string" ? titleClassName : undefined,
          )}
        >
          {title}
        </h2>
        {actions}
      </div>
      {bodyClassName ? (
        <div className={cn("min-h-0", bodyClassName)}>{children}</div>
      ) : (
        children
      )}
    </section>
  );
}
