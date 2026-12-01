import type { ReactNode, Ref } from "react";
import { Button } from "@cloudflare/kumo";
import { Dialog } from "@cloudflare/kumo/primitives/dialog";
import { XIcon } from "@phosphor-icons/react";

import { cn } from "@/lib/utils";

type AdminDrawerProps = {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  description?: ReactNode;

  children: ReactNode;
  footer?: ReactNode;
  className?: string;
  bodyRef?: Ref<HTMLDivElement>;
};

export function AdminDrawer({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  className,
  bodyRef,
}: AdminDrawerProps) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Backdrop className="fixed inset-0 bg-kumo-recessed/80 transition-opacity duration-200 data-ending-style:opacity-0 data-starting-style:opacity-0" />
        <Dialog.Popup
          className={cn(
            "fixed inset-y-2 right-2 flex w-[min(560px,calc(100vw-16px))] flex-col overflow-hidden rounded-xl bg-kumo-base text-kumo-default shadow-xl ring ring-kumo-line outline-none",
            "transition-[transform,opacity] duration-200 ease-out data-ending-style:translate-x-full data-ending-style:opacity-0 data-starting-style:translate-x-full data-starting-style:opacity-0",
            className,
          )}
        >
          <div className="relative flex min-h-16 shrink-0 flex-col justify-center gap-1 border-b border-kumo-hairline bg-kumo-base pt-5 pr-14 pb-4 pl-6">
            <Dialog.Title className="text-[17px] leading-snug font-semibold tracking-tight break-words text-kumo-default">
              {title}
            </Dialog.Title>
            {description ? (
              <Dialog.Description className="text-sm leading-relaxed break-words text-kumo-subtle">
                {description}
              </Dialog.Description>
            ) : null}
            <Dialog.Close
              render={(props) => (
                <Button
                  {...props}
                  variant="ghost"
                  shape="square"
                  size="sm"
                  icon={XIcon}
                  aria-label="关闭"
                  className="absolute top-4 right-4 text-kumo-subtle hover:text-kumo-default"
                />
              )}
            />
          </div>
          <div
            ref={bodyRef}
            className={cn(
              "cm-thin-scroll min-h-0 flex-1 overflow-y-auto overscroll-contain px-6 py-5",
              "[&>section]:space-y-3",
              "[&>section+section]:mt-6 [&>section+section]:border-t [&>section+section]:border-kumo-hairline [&>section+section]:pt-6",
              "[&_.admin-kv-grid]:sm:grid-cols-1 [&_.admin-kv-grid]:sm:gap-y-1.5 [&_.admin-kv-grid_.admin-kv-label]:sm:text-left",
            )}
          >
            {children}
          </div>
          {footer ? (
            <div className="shrink-0 border-t border-kumo-hairline bg-kumo-base px-6 pt-3 pb-[max(0.75rem,env(safe-area-inset-bottom))]">
              {footer}
            </div>
          ) : null}
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
