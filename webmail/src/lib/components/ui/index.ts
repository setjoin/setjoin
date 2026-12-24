// M1 primitive library barrel — the single import point for all setjoin UI primitives.
// Usage: import { Button, Dialog, showToast } from '$lib/components/ui';

// — Buttons (part 1) —
export { default as Button } from './Button.svelte';
export { default as IconButton } from './IconButton.svelte';
export { default as SplitButton } from './SplitButton.svelte';
export type { SplitButtonItem } from './SplitButton.svelte';

// — Forms (part 2) —
export { default as Input } from './Input.svelte';
export { default as Select } from './Select.svelte';
export { default as Checkbox } from './Checkbox.svelte';
export { default as Switch } from './Switch.svelte';
export { default as Radio } from './Radio.svelte';
export { default as Textarea } from './Textarea.svelte';
export { default as Tag } from './Tag.svelte';
// TAG_COLORS lives in the sibling plain module (not Tag.svelte's script module).
export { TAG_COLORS } from './tag';
export type { TagColor } from './tag';

// — Display & navigation (part 3) —
export { default as Badge } from './Badge.svelte';
export { default as Avatar } from './Avatar.svelte';
export { default as PresenceBadge } from './PresenceBadge.svelte';
export { resolveLocalPresence, LOCAL_PRESENCE_META } from './presence';
export type { LocalPresence, LocalPresenceGlyph, LocalPresenceMeta } from './presence';
export { default as Card } from './Card.svelte';
export { default as Tabs } from './Tabs.svelte';
export type { TabItem } from './Tabs.svelte';
export { default as SidebarItem } from './SidebarItem.svelte';
export { default as Menu } from './Menu.svelte';
export type { MenuItem } from './Menu.svelte';
export { enabledMenuIndices, nextEnabledMenuIndex } from './menuNav';
export type { MenuOption } from './menuNav';
export { default as Tooltip } from './Tooltip.svelte';
export { computeTooltipPosition } from './tooltipPosition';
export type { TooltipPosition, TooltipRect, TooltipSize, TooltipViewport } from './tooltipPosition';
export { default as Resizer } from './Resizer.svelte';
export { default as SplitPane } from './SplitPane.svelte';
export { default as CommandBar } from './CommandBar.svelte';
export { partitionCommandItems, nextToolbarIndex } from './commandBar';
export type {
	CommandBarItem,
	CommandBarItemBase,
	CommandBarItemKind,
	CommandBarMenuOption,
	PartitionCommandOptions,
	PartitionCommandResult
} from './commandBar';

// — Feedback & data display (part 4) —
export { default as Dialog } from './Dialog.svelte';
export { default as Drawer } from './Drawer.svelte';
export type { DrawerMode, DrawerSize } from './types';
export { default as FilterBar } from './FilterBar.svelte';
export { default as FilterDrawer } from './FilterDrawer.svelte';
export { nextFocusAfterChipRemoval, countActiveFilters } from './filterBar';
export type { FilterChip, FilterFocusTarget } from './filterBar';
export { default as ConfirmDestructive } from './ConfirmDestructive.svelte';
export { default as Toast } from './Toast.svelte';
export { showToast, dismissToast, clearToasts, toasts, TOAST_HOST_CONTEXT } from './toasts.svelte';
export type { ToastHandle, ToastItem, ToastOptions } from './toasts.svelte';
export { default as Spinner } from './Spinner.svelte';
export { default as ListSkeleton } from './ListSkeleton.svelte';
export { default as Progress } from './Progress.svelte';
export { default as EmptyState } from './EmptyState.svelte';
export { default as Pagination } from './Pagination.svelte';
export { formatRange, pageCount } from './pagination';
export { default as DateTimePicker } from './DateTimePicker.svelte';
export { buildTimeSlots, combineDateTime, isFuture, toDateStr, toTimeSlot } from './datetime';
export { default as Table } from './Table.svelte';
export {
	nextSort,
	ariaSort,
	computeSelectAllState,
	toggleRowSelection,
	togglePageSelection,
} from './table';
export type { TableColumn, SortDir, SelectionScope, SelectAllState } from './table';

// — Controls (part 5) —
export { default as Slider } from './Slider.svelte';
