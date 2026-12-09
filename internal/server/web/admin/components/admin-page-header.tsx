import type { ReactNode } from "react";

import {
  adminMutedTextClass,
  adminPageActionsClass,
  adminPageHeaderClass,
  adminPageTitleClass,
} from "@/lib/admin-ui";
import { cn } from "@/lib/utils";

type AdminPageHeaderProps = {
  breadcrumb?: ReactNode;
  icon?: ReactNode;
  iconClassName?: string;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;

  actionsClassName?: string;

  as?: "div" | "section";
};

export function AdminPageHeader({
  breadcrumb,
  title,
  description,
  actions,
  actionsClassName,
  as: Tag = "div",
}: AdminPageHeaderProps) {
  return (
    <Tag className={adminPageHeaderClass}>
      <div className="min-w-0">
        {breadcrumb ? (
          <div className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-kumo-subtle">
            {breadcrumb}
          </div>
        ) : null}
        <h1 className={adminPageTitleClass}>{title}</h1>
        {description ? (
          <p className={cn("mt-2 text-sm", adminMutedTextClass)}>{description}</p>
        ) : null}
      </div>
      {actions ? (
        <div className={actionsClassName ?? adminPageActionsClass}>{actions}</div>
      ) : null}
    </Tag>
  );
}
