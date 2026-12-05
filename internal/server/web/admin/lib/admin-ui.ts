export const adminPageShellClass =
  "mx-auto w-full max-w-[1200px] space-y-10 text-kumo-default";

// 设置类页面窄版外壳（页头、横幅、表单同宽 880px）
export const adminNarrowPageShellClass =
  "mx-auto w-full max-w-[880px] space-y-8 text-kumo-default";

export const adminPageHeaderClass =
  "flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between";

export const adminPageTitleClass =
  "text-[28px] leading-[1.15] font-semibold tracking-[-0.022em] text-kumo-default max-sm:text-2xl";

// 移动端（<sm）页头操作区为 2 列网格：状态徽标（直接子 span）独占整行且内容宽左对齐，
// 唯一操作按钮（主操作）整行铺满，多个操作按钮时各占半宽；
// sm 起恢复 flex 内容宽度左对齐，lg 起由页头的 flex-row justify-between 接管。
export const adminPageActionsClass =
  "grid w-full grid-cols-2 gap-2 [&>span]:col-span-2 [&>span]:justify-self-start [&>button:only-of-type]:col-span-2 sm:flex sm:w-auto sm:flex-wrap sm:items-center sm:justify-start";

// min-h-9（36px）固定标题行高度，保证 AdminPanel 卡片体顶部对齐。
export const adminSectionHeaderClass =
  "flex min-h-9 flex-wrap items-center justify-between gap-x-4 gap-y-2 pb-4";

export const adminMutedTextClass = "text-kumo-subtle";

export const adminFieldErrorClass =
  "flex items-start gap-1.5 text-xs font-medium leading-relaxed text-kumo-danger before:mt-px before:inline-block before:size-3 before:shrink-0 before:bg-current before:content-[''] before:[mask-image:url('data:image/svg+xml,%3Csvg%20xmlns=%27http://www.w3.org/2000/svg%27%20viewBox=%270%200%2024%2024%27%20fill=%27none%27%20stroke=%27black%27%20stroke-width=%272%27%20stroke-linecap=%27round%27%20stroke-linejoin=%27round%27%3E%3Ccircle%20cx=%2712%27%20cy=%2712%27%20r=%2710%27%2F%3E%3Cline%20x1=%2712%27%20y1=%278%27%20x2=%2712%27%20y2=%2712%27%2F%3E%3Cline%20x1=%2712%27%20y1=%2712.01%27%20x2=%2712%27%20y2=%2716%27%2F%3E%3C/svg%3E')] before:[mask-size:100%_100%] before:[mask-repeat:no-repeat]";

export const adminHelpTextClass =
  "text-xs leading-relaxed text-kumo-subtle";

export const adminDrawerSectionTitleClass =
  "text-sm font-semibold text-kumo-default";

export const adminTextButtonClass =
  "inline-flex items-center gap-1 rounded-md px-2 text-sm font-medium text-kumo-info outline-none transition-colors duration-150 hover:bg-kumo-info-tint focus-visible:ring-2 focus-visible:ring-kumo-brand [&_svg]:transition-transform [&_svg]:duration-150 hover:[&_svg]:translate-x-0.5";

export const adminCodeBlockPanelClass =
  "rounded-lg border border-kumo-hairline bg-kumo-elevated p-4 data-text text-[12px] leading-relaxed text-kumo-default";

export const adminSubtleOutlineBadgeClass =
  "border-kumo-line text-kumo-subtle";
