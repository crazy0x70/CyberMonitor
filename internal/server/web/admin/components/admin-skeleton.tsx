import type { ReactNode } from "react";
import { LayerCard, SkeletonLine } from "@cloudflare/kumo";

import { adminGroupedCardRowClass } from "@/components/admin-section-panel";
import { cn } from "@/lib/utils";

type AdminSkeletonLayoutProps = {
  // 视觉隐藏的加载文案（读屏可访问），来自 App.tsx SectionLoader 的 label
  label?: ReactNode;
  className?: string;
};

function AdminSkeletonShell({
  label,
  className,
  children,
}: AdminSkeletonLayoutProps & { children: ReactNode }) {
  return (
    <div aria-busy="true" className={className}>
      <span className="sr-only">{label ?? "正在加载…"}</span>
      {children}
    </div>
  );
}

// 列表页骨架（节点 / 分组 / 探测 / 日志等）：页头 + 统计区 4 项 + 表格 6 行
export function AdminSkeletonList({ label, className }: AdminSkeletonLayoutProps) {
  return (
    <AdminSkeletonShell label={label} className={className}>
      <div className="space-y-10">
        <SkeletonLine minWidth={100} maxWidth={100} className="h-7 w-52 rounded-md" />
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {Array.from({ length: 4 }, (_, index) => (
            <LayerCard key={index} className="flex flex-col gap-2 px-4 py-3.5">
              <SkeletonLine minWidth={50} maxWidth={70} className="h-3 rounded-sm" />
              <SkeletonLine minWidth={35} maxWidth={55} className="h-6 rounded-md" />
            </LayerCard>
          ))}
        </div>
        <LayerCard className="divide-y divide-kumo-hairline p-0">
          {Array.from({ length: 6 }, (_, index) => (
            <div key={index} className="flex items-center gap-4 px-4 py-3.5">
              <SkeletonLine minWidth={70} maxWidth={100} className="h-4 flex-1 rounded-sm" />
            </div>
          ))}
        </LayerCard>
      </div>
    </AdminSkeletonShell>
  );
}

// 设置页骨架（基础设置 / 通知告警 / 运维助手）：页头 + 2 张分组卡片各 3 行
export function AdminSkeletonSettings({ label, className }: AdminSkeletonLayoutProps) {
  return (
    <AdminSkeletonShell label={label} className={className}>
      <div className="space-y-8">
        <SkeletonLine minWidth={100} maxWidth={100} className="h-7 w-52 rounded-md" />
        {Array.from({ length: 2 }, (_, card) => (
          <LayerCard key={card}>
            {Array.from({ length: 3 }, (_, row) => (
              <div key={row} className={cn(adminGroupedCardRowClass, "flex items-center gap-6")}>
                <SkeletonLine minWidth={100} maxWidth={100} className="h-5 w-28 rounded-sm" />
                <SkeletonLine
                  minWidth={100}
                  maxWidth={100}
                  className="ml-auto h-9 w-[min(360px,50%)] rounded-lg"
                />
              </div>
            ))}
          </LayerCard>
        ))}
      </div>
    </AdminSkeletonShell>
  );
}

// 首页骨架（Dashboard）：页头 + 统计区 4 项 + 内容区面板卡 3 行
export function AdminSkeletonDashboard({ label, className }: AdminSkeletonLayoutProps) {
  return (
    <AdminSkeletonShell label={label} className={className}>
      <div className="space-y-10">
        <SkeletonLine minWidth={100} maxWidth={100} className="h-7 w-52 rounded-md" />
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {Array.from({ length: 4 }, (_, index) => (
            <LayerCard key={index} className="flex flex-col gap-2 px-4 py-3.5">
              <SkeletonLine minWidth={50} maxWidth={70} className="h-3 rounded-sm" />
              <SkeletonLine minWidth={35} maxWidth={55} className="h-6 rounded-md" />
            </LayerCard>
          ))}
        </div>
        <LayerCard>
          {Array.from({ length: 3 }, (_, row) => (
            <div key={row} className={cn(adminGroupedCardRowClass, "flex items-center gap-6")}>
              <SkeletonLine minWidth={100} maxWidth={100} className="h-5 w-24 rounded-sm" />
              <SkeletonLine minWidth={100} maxWidth={100} className="ml-auto h-5 w-40 rounded-sm" />
            </div>
          ))}
        </LayerCard>
      </div>
    </AdminSkeletonShell>
  );
}
