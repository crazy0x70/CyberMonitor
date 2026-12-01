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

export const adminDirtyBadgeClass =
  "inline-flex items-center rounded-md bg-kumo-warning-tint px-2 py-0.5 text-xs font-medium text-kumo-warning ring ring-kumo-warning/25";

export const adminSuccessBadgeClass =
  "border-kumo-success/30 bg-kumo-success-tint text-kumo-success hover:border-kumo-success/50";

export const adminDangerBadgeClass =
  "border-kumo-danger/30 bg-kumo-danger-tint text-kumo-danger hover:border-kumo-danger/50";

export const adminWarningBadgeClass =
  "border-kumo-warning/30 bg-kumo-warning-tint text-kumo-warning hover:border-kumo-warning/50";

export const adminNeutralBadgeClass =
  "border border-kumo-line bg-kumo-tint text-kumo-default hover:bg-kumo-fill";

export const adminSegmentedTrackClass =
  "flex h-8 w-full gap-0.5 rounded-lg bg-kumo-recessed p-[3px] ring ring-kumo-hairline";

export const adminSegmentedItemClass =
  "h-[26px] min-w-0 flex-1 rounded-md px-3 text-xs font-medium";

export const adminSegmentedItemActiveClass =
  "bg-kumo-base text-kumo-default shadow-xs ring ring-kumo-line transition-colors duration-150";

export const adminSegmentedItemInactiveClass =
  "bg-transparent text-kumo-subtle transition-colors duration-150 hover:bg-transparent hover:text-kumo-default";

export const adminPrimaryButtonClass =
  "inline-flex h-9 min-w-[110px] items-center justify-center gap-1.5 rounded-lg border border-transparent bg-kumo-brand px-4 text-sm font-medium text-white shadow-xs outline-none transition-colors duration-150 hover:bg-kumo-brand-hover focus-visible:ring-2 focus-visible:ring-kumo-brand focus-visible:ring-offset-2 focus-visible:ring-offset-kumo-canvas disabled:pointer-events-none disabled:bg-kumo-fill disabled:text-kumo-inactive disabled:shadow-none";

export const adminOutlineButtonClass =
  "h-9 rounded-lg border border-kumo-line bg-kumo-base text-kumo-default shadow-xs outline-none transition-colors duration-150 hover:bg-kumo-tint hover:text-kumo-strong focus-visible:ring-2 focus-visible:ring-kumo-brand focus-visible:ring-offset-2 focus-visible:ring-offset-kumo-canvas disabled:pointer-events-none disabled:opacity-50";

export const adminActionButtonClass =
  `${adminOutlineButtonClass} inline-flex min-w-[110px] items-center justify-center px-4`;

export const adminCompactActionButtonClass =
  `${adminOutlineButtonClass} inline-flex items-center justify-center gap-1.5 h-9 whitespace-nowrap px-4 text-xs font-medium leading-none`;

export const adminDangerOutlineButtonClass =
  "h-9 rounded-lg border border-kumo-line bg-kumo-base text-kumo-danger shadow-xs outline-none transition-colors duration-150 hover:border-kumo-danger/40 hover:bg-kumo-danger-tint hover:text-kumo-danger focus-visible:ring-2 focus-visible:ring-kumo-danger focus-visible:ring-offset-2 focus-visible:ring-offset-kumo-canvas disabled:pointer-events-none disabled:opacity-50";

export const adminTextButtonClass =
  "inline-flex items-center gap-1 rounded-md px-2 text-sm font-medium text-kumo-info outline-none transition-colors duration-150 hover:bg-kumo-info-tint focus-visible:ring-2 focus-visible:ring-kumo-brand [&_svg]:transition-transform [&_svg]:duration-150 hover:[&_svg]:translate-x-0.5";

export const adminLoadingCardClass =
  "w-full max-w-md rounded-lg bg-kumo-base shadow-xs ring ring-kumo-line";

export const adminLoadingCardContentClass =
  "flex items-center justify-center gap-4 py-8 text-sm font-medium text-kumo-subtle";

export const adminInputClass =
  "h-9 rounded-lg border-0 bg-kumo-control px-3 text-sm max-sm:text-base text-kumo-default ring ring-kumo-line outline-none transition-shadow duration-150 placeholder:text-kumo-placeholder placeholder:[font-family:var(--font-ui)] focus:ring-[1.5px] focus:ring-kumo-focus/50 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50";

export const adminWideInputClass = `max-w-xl ${adminInputClass}`;

export const adminTextareaClass =
  "min-h-[88px] resize-y rounded-lg border-0 bg-kumo-control px-3 py-2 text-sm max-sm:text-base leading-relaxed text-kumo-default ring ring-kumo-line outline-none transition-shadow duration-150 placeholder:text-kumo-placeholder placeholder:[font-family:var(--font-ui)] focus:ring-[1.5px] focus:ring-kumo-focus/50 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50";

export const adminSelectTriggerClass =
  "h-9 rounded-lg border-0 bg-kumo-control px-3 text-sm text-kumo-default ring ring-kumo-line outline-none transition-shadow duration-150 focus:ring-[1.5px] focus:ring-kumo-focus/50 disabled:cursor-not-allowed disabled:opacity-50";

export const adminSelectContentClass =
  "rounded-lg border border-kumo-line bg-kumo-overlay text-kumo-default shadow-lg";

export const adminDialogContentClass =
  "overflow-hidden rounded-xl border border-kumo-line bg-kumo-base text-kumo-default p-0 gap-0 shadow-lg";

export const adminDialogHeaderClass =
  "grid-rows-[auto] space-y-2 border-b-0 px-6 pt-6 pb-0 text-left";

export const adminDialogFooterClass =
  "m-0 border-t-0 bg-transparent px-6 pt-4 pb-6";

export const adminDialogCancelClass =
  `${adminOutlineButtonClass} px-4 text-sm font-medium`;

export const adminDialogDangerActionClass =
  "h-9 rounded-lg border border-transparent bg-kumo-danger px-4 text-sm font-medium text-white shadow-xs transition-colors duration-150 hover:bg-kumo-badge-red";

export const adminCodeBlockPanelClass =
  "rounded-lg border border-kumo-hairline bg-kumo-elevated p-4 data-text text-[12px] leading-relaxed text-kumo-default";

export const adminSidebarNavItemClass =
  "group relative flex h-11 min-w-0 flex-1 items-center gap-2.5 rounded-lg px-2.5 text-[16px] font-medium text-kumo-subtle outline-none transition-colors duration-150 hover:bg-kumo-tint hover:text-kumo-default focus-visible:ring-2 focus-visible:ring-kumo-brand md:h-[34px] md:text-[13px]";

export const adminSidebarNavLabelClass = "flex min-w-0 items-center gap-2.5";

export const adminSidebarIconButtonClass =
  "h-9 w-9 rounded-lg border border-kumo-line bg-kumo-base text-kumo-subtle shadow-xs outline-none transition-colors duration-150 hover:bg-kumo-tint hover:text-kumo-default focus-visible:ring-2 focus-visible:ring-kumo-brand";

export const adminThemeToggleButtonClass =
  "h-9 w-9 rounded-lg border border-kumo-line bg-kumo-base text-kumo-subtle shadow-xs outline-none transition-colors duration-150 hover:bg-kumo-tint hover:text-kumo-default focus-visible:ring-2 focus-visible:ring-kumo-brand";

export const adminSidebarSecondaryButtonClass =
  "h-8 w-full justify-start rounded-lg px-2.5 text-[13px] font-medium text-kumo-subtle outline-none transition-colors duration-150 hover:bg-kumo-tint hover:text-kumo-danger focus-visible:ring-2 focus-visible:ring-kumo-brand";

export const adminSubtleOutlineBadgeClass =
  "border-kumo-line text-kumo-subtle";

export const adminDangerIconButtonClass =
  "inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-kumo-line bg-kumo-base text-kumo-danger shadow-xs outline-none transition-colors duration-150 hover:border-kumo-danger/40 hover:bg-kumo-danger-tint hover:text-kumo-danger focus-visible:ring-2 focus-visible:ring-kumo-danger focus-visible:ring-offset-2 focus-visible:ring-offset-kumo-canvas disabled:pointer-events-none disabled:opacity-50";
