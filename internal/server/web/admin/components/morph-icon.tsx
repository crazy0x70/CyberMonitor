import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

export type MorphIconItem = {
  key: string;
  icon: ReactNode;
};

type MorphIconProps = {
  activeKey: string;
  items: MorphIconItem[];
  className?: string;
};

export function MorphIcon({ activeKey, items, className }: MorphIconProps) {
  return (
    <span className={cn("cm-morph-icon", className)} aria-hidden="true">
      {items.map((item) => (
        <span
          key={item.key}
          className="cm-morph-icon-layer"
          data-active={item.key === activeKey ? "true" : "false"}
        >
          {item.icon}
        </span>
      ))}
    </span>
  );
}
