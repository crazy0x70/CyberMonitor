import type { ReactNode } from "react";
import { Button, Dialog, type DialogTriggerProps } from "@cloudflare/kumo";

import { cn } from "@/lib/utils";

type AdminConfirmDialogProps = {
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  trigger?: DialogTriggerProps["render"];
  title: ReactNode;
  description?: ReactNode;
  descriptionClassName?: string;
  children?: ReactNode;
  cancelLabel?: ReactNode;
  confirmLabel: ReactNode;
  confirmVariant?: "destructive" | "primary";
  cancelDisabled?: boolean;
  confirmDisabled?: boolean;
  confirmLoading?: boolean;
  closeOnConfirm?: boolean;
  dialogClassName?: string;
  onConfirm: () => void;
};

export function AdminConfirmDialog({
  open,
  onOpenChange,
  trigger,
  title,
  description,
  descriptionClassName,
  children,
  cancelLabel = "取消",
  confirmLabel,
  confirmVariant = "destructive",
  cancelDisabled = false,
  confirmDisabled = false,
  confirmLoading = false,
  closeOnConfirm = false,
  dialogClassName,
  onConfirm,
}: AdminConfirmDialogProps) {
  return (
    <Dialog.Root role="alertdialog" open={open} onOpenChange={onOpenChange}>
      {trigger ? <Dialog.Trigger render={trigger} /> : null}
      <Dialog className={cn("p-6", dialogClassName)}>
        <Dialog.Title className="text-base font-semibold text-kumo-default">{title}</Dialog.Title>
        {description ? (
          <Dialog.Description
            className={cn("mt-2 text-sm leading-relaxed text-kumo-subtle", descriptionClassName)}
          >
            {description}
          </Dialog.Description>
        ) : null}
        {children}
        <div className="mt-6 flex items-center justify-end gap-2">
          <Dialog.Close
            render={(props) => (
              <Button variant="secondary" disabled={cancelDisabled} {...props}>
                {cancelLabel}
              </Button>
            )}
          />
          {closeOnConfirm ? (
            <Dialog.Close
              render={(props) => (
                <Button
                  {...props}
                  type="button"
                  variant={confirmVariant}
                  loading={confirmLoading}
                  disabled={confirmDisabled}
                  onClick={(event) => {
                    onConfirm();
                    props.onClick?.(event);
                  }}
                >
                  {confirmLabel}
                </Button>
              )}
            />
          ) : (
            <Button
              type="button"
              variant={confirmVariant}
              loading={confirmLoading}
              disabled={confirmDisabled}
              onClick={onConfirm}
            >
              {confirmLabel}
            </Button>
          )}
        </div>
      </Dialog>
    </Dialog.Root>
  );
}
