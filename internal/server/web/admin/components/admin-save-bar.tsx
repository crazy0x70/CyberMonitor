import { useState } from "react";
import { Button, Dialog, LayerCard } from "@cloudflare/kumo";

import { toast } from "@/lib/kumo-toast";
import { cn } from "@/lib/utils";

type AdminSaveBarProps = {
  // 「保存更改」点击处理：与原页头按钮完全相同（直接保存或打开确认弹窗）。
  onSave: () => void;
  // 「放弃修改」确认后的处理：调用页面的 discard（回到服务端当前配置）
  // 并清空该页的校验错误 / 侧栏红点。
  onDiscard: () => void;
  // 保存进行中：按钮显示「保存中…」并禁用。
  saving?: boolean;
  // 透传页面原有禁用条件（isBusy、settingsLoaded 等）。
  disabled?: boolean;
  saveLabel?: string;
  savingLabel?: string;
  className?: string;
};

export function AdminSaveBar({
  onSave,
  onDiscard,
  saving = false,
  disabled = false,
  saveLabel = "保存更改",
  savingLabel = "保存中…",
  className,
}: AdminSaveBarProps) {
  const [discardOpen, setDiscardOpen] = useState(false);

  return (
    <LayerCard
      className={cn(
        "sticky bottom-4 z-30 mx-auto flex min-h-[52px] w-fit max-w-full flex-wrap items-center justify-between gap-x-4 gap-y-2 rounded-xl bg-kumo-overlay py-2 pr-2 pl-4 shadow-md ring ring-kumo-line",
        "max-sm:bottom-[calc(12px+env(safe-area-inset-bottom))] max-sm:w-[calc(100%-24px)] max-sm:px-3.5",
        className,
      )}
    >
      <span className="flex min-w-0 items-center gap-2 text-sm font-medium whitespace-nowrap text-kumo-default">
        <span aria-hidden="true" className="size-2 shrink-0 rounded-full bg-kumo-warning" />
        有未保存的修改
      </span>
      <div className="flex shrink-0 items-center gap-2">
        <Dialog.Root role="alertdialog" open={discardOpen} onOpenChange={setDiscardOpen}>
          <Dialog.Trigger
            render={(props) => (
              <Button {...props} variant="ghost" disabled={saving}>
                放弃修改
              </Button>
            )}
          />
          <Dialog className="p-6">
            <Dialog.Title className="text-base font-semibold text-kumo-default">
              放弃未保存的修改？
            </Dialog.Title>
            <Dialog.Description className="mt-2 text-sm leading-relaxed text-kumo-subtle">
              本页所有未保存的修改将丢失，恢复为当前已保存的配置。
            </Dialog.Description>
            <div className="mt-6 flex items-center justify-end gap-2">
              <Dialog.Close
                render={(props) => (
                  <Button variant="secondary" {...props}>
                    继续编辑
                  </Button>
                )}
              />
              <Button
                variant="destructive"
                onClick={() => {
                  setDiscardOpen(false);
                  onDiscard();
                  toast.success("已放弃修改");
                }}
              >
                放弃修改
              </Button>
            </div>
          </Dialog>
        </Dialog.Root>
        <Button
          variant="primary"
          loading={saving}
          onClick={onSave}
          disabled={disabled || saving}
        >
          {saving ? savingLabel : saveLabel}
        </Button>
      </div>
    </LayerCard>
  );
}
