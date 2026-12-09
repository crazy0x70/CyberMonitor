import {
  useEffect,
  useRef,
  useState,
  type ComponentProps,
} from "react";
import { Input } from "@cloudflare/kumo";
import { CheckIcon, CopyIcon, EyeIcon, EyeSlashIcon } from "@phosphor-icons/react";

import { copyTextToClipboard } from "@/lib/admin-format";
import { cn } from "@/lib/utils";

type BaseInputProps = Omit<ComponentProps<typeof Input>, "type">;

export interface SensitiveInputProps extends BaseInputProps {
  value?: string;
  onValueChange?: (value: string) => void;
}

const actionButtonClass =
  "inline-flex size-7 items-center justify-center rounded-md text-kumo-subtle transition-colors hover:bg-kumo-tint hover:text-kumo-default focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand";

export function SensitiveInput({
  value = "",
  onChange,
  onValueChange,
  className,
  disabled = false,
  autoComplete = "off",
  ref,
  ...inputProps
}: SensitiveInputProps) {
  const [revealed, setRevealed] = useState(false);
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);
  const hasValue = value.length > 0;
  const isInvalid =
    inputProps["aria-invalid"] === true || inputProps["aria-invalid"] === "true";

  useEffect(() => {
    if (!hasValue) {
      setRevealed(false);
    }
  }, [hasValue]);

  useEffect(() => {
    if (isInvalid && hasValue) {
      setRevealed(true);
    }
  }, [isInvalid, hasValue]);

  useEffect(
    () => () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    },
    [],
  );

  const handleChange: NonNullable<BaseInputProps["onChange"]> = (event) => {
    onChange?.(event);
    onValueChange?.(event.target.value);
  };

  const handleCopy = async () => {
    if (!hasValue || disabled) {
      return;
    }
    try {
      await copyTextToClipboard(value);
      setCopied(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        setCopied(false);
      }, 1600);
    } catch {
      // 复制失败静默忽略，不中断当前编辑。
    }
  };

  const showActions = hasValue && !disabled;

  return (
    <div className="relative flex w-full items-center">
      <Input
        ref={ref}
        type={revealed ? "text" : "password"}
        value={value}
        disabled={disabled}
        autoComplete={autoComplete}
        onChange={handleChange}
        className={cn("w-full", showActions && "pr-[4.5rem]", className)}
        {...inputProps}
      />
      {showActions ? (
        <div className="absolute right-1.5 top-1/2 flex -translate-y-1/2 items-center gap-0.5">
          <button
            type="button"
            className={actionButtonClass}
            aria-label={copied ? "已复制" : "复制"}
            title={copied ? "已复制" : "复制"}
            onClick={() => {
              void handleCopy();
            }}
          >
            {copied ? (
              <CheckIcon className="size-3.5 text-kumo-success" aria-hidden="true" />
            ) : (
              <CopyIcon className="size-3.5" aria-hidden="true" />
            )}
          </button>
          <button
            type="button"
            className={actionButtonClass}
            aria-label={revealed ? "隐藏内容" : "显示内容"}
            title={revealed ? "隐藏内容" : "显示内容"}
            aria-pressed={revealed}
            onClick={() => setRevealed((current) => !current)}
          >
            {revealed ? (
              <EyeSlashIcon className="size-3.5" aria-hidden="true" />
            ) : (
              <EyeIcon className="size-3.5" aria-hidden="true" />
            )}
          </button>
        </div>
      ) : null}
    </div>
  );
}
