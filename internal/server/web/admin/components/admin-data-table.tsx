import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { LayerCard, Table } from "@cloudflare/kumo";
import { CaretRightIcon } from "@phosphor-icons/react";

import { cn } from "@/lib/utils";

export type AdminDataTableColumn<Row> = {
  key: string;
  label: ReactNode;

  align?: "left" | "center" | "right";
  width?: string;
  mono?: boolean;
  render: (row: Row, index: number) => ReactNode;
};

type AdminDataTableProps<Row> = {
  columns: ReadonlyArray<AdminDataTableColumn<Row>>;
  rows: ReadonlyArray<Row>;
  rowKey: (row: Row, index: number) => string;

  onRowClick?: (row: Row, index: number) => void;

  rowAttributes?: (row: Row, index: number) => Record<string, string>;

  emptyLabel: ReactNode;
  ariaLabel: string;
  className?: string;
  // 卡片内的底部说明条（与表格同一张卡）：用于「另有 N 个未配置」这类表尾
  // 汇总。不传时保持原有结构（滚动容器直接铺满卡片）。
  footer?: ReactNode;
  // 覆盖 <table> 自身样式，典型用途：列宽之和较大的表格在窄屏下声明更大的最小宽度。
  tableClassName?: string;

  // 作用于表格外层滚动容器，典型用途：卡片高度受控时声明 h-full overflow-y-auto 让表格在卡片内滚动。
  scrollClassName?: string;

  // 内部滚动容器场景下将 sticky th 的 z-index 收敛为 z-[1]。
  stickyHeader?: boolean;

  fixed?: boolean;
  showRowChevron?: boolean;
};

export type AdminStatusBadgeTone = "ok" | "danger" | "warn" | "accent" | "neutral";

const adminStatusBadgeToneClass: Record<AdminStatusBadgeTone, string> = {
  ok: "bg-kumo-success-tint text-kumo-success",
  danger: "bg-kumo-danger-tint text-kumo-danger",
  warn: "bg-kumo-warning-tint text-kumo-warning",
  accent: "bg-kumo-info-tint text-kumo-info",
  neutral: "bg-kumo-tint text-kumo-default",
};

export function adminStatusBadgeClass(tone: AdminStatusBadgeTone) {
  return cn(
    "inline-flex h-5 items-center gap-1.5 rounded-full px-2 text-[11px] font-semibold",
    "before:inline-block before:size-1.5 before:shrink-0 before:rounded-full before:bg-current before:content-['']",
    adminStatusBadgeToneClass[tone],
  );
}

export function AdminDataTable<Row>({
  columns,
  rows,
  rowKey,
  onRowClick,
  rowAttributes,
  emptyLabel,
  ariaLabel,
  className,
  footer,
  tableClassName,
  scrollClassName,
  stickyHeader = false,
  fixed = false,
  showRowChevron = true,
}: AdminDataTableProps<Row>) {
  const clickable = Boolean(onRowClick);
  const rowChevron = clickable && showRowChevron;

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const tableRef = useRef<HTMLTableElement | null>(null);
  const [scrollable, setScrollable] = useState(false);
  const [tailHidden, setTailHidden] = useState(false);

  useEffect(() => {
    const el = scrollRef.current;
    const table = tableRef.current;
    if (!el) {
      return;
    }
    const update = () => {
      const overflowY = el.scrollHeight > el.clientHeight + 1;
      const scrollableNow = overflowY || el.scrollWidth > el.clientWidth + 1;
      const tailHiddenNow = overflowY && el.scrollTop + el.clientHeight < el.scrollHeight - 1;
      setScrollable((prev) => (prev === scrollableNow ? prev : scrollableNow));
      setTailHidden((prev) => (prev === tailHiddenNow ? prev : tailHiddenNow));
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(el);
    if (table) {
      observer.observe(table);
    }
    el.addEventListener("scroll", update, { passive: true });
    return () => {
      observer.disconnect();
      el.removeEventListener("scroll", update);
    };
  }, []);

  const handleRowKeyDown = (event: KeyboardEvent<HTMLTableRowElement>, row: Row, index: number) => {
    if (event.target !== event.currentTarget) {
      return;
    }
    if (event.key !== "Enter" && event.key !== " ") {
      return;
    }
    event.preventDefault();
    onRowClick?.(row, index);
  };

  return (
    <LayerCard className={cn("overflow-visible p-0", className)}>
      <div
        ref={scrollRef}
        {...(scrollable
          ? {
              tabIndex: 0,
              role: "region",
              "aria-label": ariaLabel,
            }
          : {})}
        className={cn(
          "cm-thin-scroll w-full overflow-x-auto",
          "[&.is-scrollable]:[mask-image:linear-gradient(to_bottom,black_calc(100%-16px),transparent)]",
          tailHidden && "is-scrollable",
          scrollable &&
            "outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-kumo-brand",
          scrollClassName,
        )}
      >
        <Table
          ref={tableRef}
          layout={fixed ? "fixed" : "auto"}
          aria-label={ariaLabel}
          className={cn(
            "border-separate border-spacing-0 text-sm",
            "[&_th]:h-9 [&_th]:border-b [&_th]:border-kumo-hairline [&_th]:bg-kumo-elevated [&_th]:px-3 [&_th]:py-0 [&_th]:text-xs [&_th]:font-medium [&_th]:whitespace-nowrap [&_th]:text-kumo-subtle",
            "[&_td]:px-3 [&_td]:py-3.5",
            fixed && "max-md:min-w-[44rem]",
            tableClassName,
          )}
        >
          <Table.Header
            sticky
            className={stickyHeader ? "[&_th]:z-[1]" : "[&_th]:z-10"}
          >
            <Table.Row className="even:bg-transparent">
              {columns.map((column) => (
                <Table.Head
                  key={column.key}
                  style={
                    column.width
                      ? { width: column.width }
                      : fixed
                        ? { width: "100%" }
                        : undefined
                  }
                  className={cn(
                    "first:rounded-tl-lg first:pl-4 last:rounded-tr-lg last:pr-4",
                    column.align === "center" && "text-center",
                    column.align === "right" && "text-right",
                  )}
                >
                  {column.label}
                </Table.Head>
              ))}
              {rowChevron ? (
                <Table.Head
                  aria-hidden="true"
                  className="w-8 rounded-tr-lg py-0 last:pr-4"
                />
              ) : null}
            </Table.Row>
          </Table.Header>
          <Table.Body
            className={cn(
              "[&_tr]:relative [&_tr::after]:pointer-events-none [&_tr::after]:absolute [&_tr::after]:-bottom-px [&_tr::after]:left-4 [&_tr::after]:right-0 [&_tr::after]:h-px [&_tr::after]:bg-kumo-hairline [&_tr::after]:content-['']",
              "[&_tr:last-child::after]:content-none",
              "[&_tr:last-child>td:first-child]:rounded-bl-lg [&_tr:last-child>td:last-child]:rounded-br-lg",
            )}
          >
            {rows.length === 0 ? (
              <Table.Row className="even:bg-transparent">
                <Table.Cell
                  colSpan={columns.length + (rowChevron ? 1 : 0)}
                  className="px-5! py-12! text-center text-sm text-kumo-subtle first:rounded-bl-lg last:rounded-br-lg"
                >
                  {emptyLabel}
                </Table.Cell>
              </Table.Row>
            ) : (
              rows.map((row, index) => (
                <Table.Row
                  key={rowKey(row, index)}
                  tabIndex={clickable ? 0 : undefined}
                  {...(rowAttributes?.(row, index) || {})}
                  className={cn(
                    "group/row h-12",
                    clickable &&
                      cn(
                        "cursor-pointer outline-none",
                        "hover:[&>td]:bg-kumo-tint active:[&>td]:bg-kumo-fill focus-visible:[&>td]:bg-kumo-tint",
                        "focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-kumo-brand",
                      ),
                  )}
                  onClick={clickable ? () => onRowClick?.(row, index) : undefined}
                  onKeyDown={
                    clickable ? (event) => handleRowKeyDown(event, row, index) : undefined
                  }
                >
                  {columns.map((column) => (
                    <Table.Cell
                      key={column.key}
                      className={cn(
                        "whitespace-nowrap text-left text-sm text-kumo-default",
                        "first:pl-4 last:pr-4",
                        fixed && "overflow-hidden text-ellipsis",
                        column.align === "center" && "text-center",
                        column.align === "right" && "text-right",
                        column.mono && "data-text text-[13px] font-normal text-kumo-subtle",
                      )}
                    >
                      {column.render(row, index)}
                    </Table.Cell>
                  ))}
                  {rowChevron ? (
                    <Table.Cell className="w-8 text-right text-kumo-inactive transition-colors duration-150 last:pr-4 group-hover/row:text-kumo-subtle">
                      <CaretRightIcon
                        aria-hidden="true"
                        className="ml-auto h-4 w-4 transition-transform duration-150 group-hover/row:translate-x-0.5"
                      />
                    </Table.Cell>
                  ) : null}
                </Table.Row>
              ))
            )}
          </Table.Body>
        </Table>
      </div>
      {footer ? (
        <div className="flex min-w-0 items-center gap-2 rounded-b-lg border-t border-kumo-hairline bg-kumo-elevated px-4 py-2 text-xs text-kumo-subtle">
          {footer}
        </div>
      ) : null}
    </LayerCard>
  );
}
