import type { Snippet } from 'svelte';
import type { ButtonVariant } from './types';
import type { MenuOption } from './menuNav';

export type CommandBarItemKind = 'button' | 'icon' | 'menu' | 'split' | 'separator';

export interface CommandBarItemBase {
	id: string;
	label: string;
	/** Visual kind: button, icon, menu, split, or separator (non-focusable). Default: 'button'. */
	kind?: CommandBarItemKind;
	/** Button visual variant. At most one visible item may keep 'primary'. */
	variant?: ButtonVariant;
	/** Collapse priority (higher stays visible longer; lower collapses first). Default: 0. */
	priority?: number;
	/** Optional explicit width estimate in px for overflow partitioning. */
	width?: number;
	/** Disabled items cannot be activated and are skipped in roving keyboard navigation. */
	disabled?: boolean;
	/** Active/toggled state (e.g. Starred, active panel). */
	active?: boolean;
	/** Destructive styling when shown in overflow Menu. */
	destructive?: boolean;
	/** Pin item so non-pinned items collapse before it. */
	pinned?: boolean;
	/** Alignment group ('start' default, 'end' pushes remaining items to trailing edge). */
	align?: 'start' | 'end';
}

export type CommandBarMenuOption = MenuOption;

export interface CommandBarItem extends CommandBarItemBase {
	tooltip?: string;
	shortcut?: string;
	icon?: Snippet;
	/** Optional anchored popover snippet (e.g. SnoozePicker, FollowUpPicker, MailWorkRail). */
	popover?: Snippet;
	/** Popover open state for aria-expanded on anchored items. */
	expanded?: boolean;
	onclick?: () => void;
	menuItems?: CommandBarMenuOption[];
	onMenuSelect?: (id: string) => void;
	/** Optional dropdown items and label when kind === 'split'. */
	splitItems?: CommandBarMenuOption[];
	onSplitSelect?: (id: string) => void;
	menuLabel?: string;
}

export interface PartitionCommandOptions {
	/** Width reserved for the trailing overflow Menu trigger when any item collapses. Default: 32. */
	overflowButtonWidth?: number;
	/** Whether caller already supplies static overflowItems so the trailing overflow trigger is always present. */
	hasStaticOverflow?: boolean;
	/** Gap between adjacent items in px. Default: 4. */
	gap?: number;
	/** Fallback width for icon items without explicit width. Default: 30. */
	defaultIconWidth?: number;
	/** Fallback width for button/menu items without explicit width. Default: 88. */
	defaultButtonWidth?: number;
	/** Fallback width for separator items without explicit width. Default: 9. */
	defaultSeparatorWidth?: number;
	/** Measured DOM widths keyed by item id. */
	measuredWidths?: Readonly<Record<string, number>>;
}

export interface PartitionCommandResult<T extends CommandBarItemBase> {
	visible: T[];
	overflow: T[];
}

const DEFAULT_OVERFLOW_BUTTON_WIDTH = 32;
const DEFAULT_GAP = 4;
const DEFAULT_ICON_WIDTH = 30;
const DEFAULT_BUTTON_WIDTH = 88;
const DEFAULT_SEPARATOR_WIDTH = 9;

function itemWidth(item: CommandBarItemBase, opts: PartitionCommandOptions): number {
	const measured = opts.measuredWidths?.[item.id];
	if (typeof measured === 'number' && Number.isFinite(measured) && measured > 0) {
		return measured;
	}
	if (typeof item.width === 'number' && Number.isFinite(item.width) && item.width >= 0) {
		return item.width;
	}
	if (item.kind === 'separator') return opts.defaultSeparatorWidth ?? DEFAULT_SEPARATOR_WIDTH;
	if (item.kind === 'icon') return opts.defaultIconWidth ?? DEFAULT_ICON_WIDTH;
	return opts.defaultButtonWidth ?? DEFAULT_BUTTON_WIDTH;
}

function measureVisibleList<T extends CommandBarItemBase>(
	items: readonly T[],
	opts: PartitionCommandOptions,
	gap: number
): number {
	if (items.length === 0) return 0;
	let total = 0;
	for (let i = 0; i < items.length; i++) {
		total += itemWidth(items[i], opts);
		if (i > 0) total += gap;
	}
	return total;
}

function cleanSeparators<T extends CommandBarItemBase>(items: readonly T[]): T[] {
	const out: T[] = [];
	for (const item of items) {
		if (item.kind === 'separator') {
			if (out.length === 0) continue;
			if (out[out.length - 1].kind === 'separator') continue;
		}
		out.push(item);
	}
	while (out.length > 0 && out[out.length - 1].kind === 'separator') {
		out.pop();
	}
	return out;
}

function enforceSinglePrimary<T extends CommandBarItemBase>(items: readonly T[]): T[] {
	let seenPrimary = false;
	return items.map((item) => {
		if (item.variant === 'primary') {
			if (!seenPrimary) {
				seenPrimary = true;
				return item;
			}
			return { ...item, variant: 'secondary' as ButtonVariant };
		}
		return item;
	});
}

/**
 * Deterministically partition CommandBar items into visible toolbar items and
 * trailing overflow Menu items for `availableWidth`, enforcing at most one
 * `variant === 'primary'` item on the visible bar.
 */
export function partitionCommandItems<T extends CommandBarItemBase>(
	items: readonly T[],
	availableWidth: number,
	options: PartitionCommandOptions = {}
): PartitionCommandResult<T> {
	const gap = options.gap ?? DEFAULT_GAP;
	const overflowButtonWidth = options.overflowButtonWidth ?? DEFAULT_OVERFLOW_BUTTON_WIDTH;

	if (items.length === 0) {
		return { visible: [], overflow: [] };
	}

	const cleanedAll = cleanSeparators(items);
	const fullWidth = measureVisibleList(cleanedAll, options, gap);
	const staticOverflowSlot = options.hasStaticOverflow
		? overflowButtonWidth + (cleanedAll.length > 0 ? gap : 0)
		: 0;
	if (!Number.isFinite(availableWidth) || fullWidth + staticOverflowSlot <= availableWidth) {
		return {
			visible: enforceSinglePrimary(cleanedAll),
			overflow: []
		};
	}

	const collapsedIds = new Set<string>();
	const collapsibleOrder = items
		.map((item, index) => ({ item, index }))
		.filter(({ item }) => item.kind !== 'separator')
		.sort((a, b) => {
			const pinnedA = a.item.pinned ? 1 : 0;
			const pinnedB = b.item.pinned ? 1 : 0;
			if (pinnedA !== pinnedB) return pinnedA - pinnedB;
			const prioA = a.item.priority ?? 0;
			const prioB = b.item.priority ?? 0;
			if (prioA !== prioB) return prioA - prioB;
			return b.index - a.index;
		});

	let visible = cleanSeparators(items);
	for (const candidate of collapsibleOrder) {
		if (candidate.item.pinned) break;
		const neededOverflowSlot =
			collapsedIds.size > 0 || options.hasStaticOverflow
				? overflowButtonWidth + (visible.length > 0 ? gap : 0)
				: 0;
		if (measureVisibleList(visible, options, gap) + neededOverflowSlot <= availableWidth) {
			break;
		}
		collapsedIds.add(candidate.item.id);
		visible = cleanSeparators(items.filter((it) => !collapsedIds.has(it.id)));
	}

	// One more check in case the last non-pinned collapse was not reached
	const overflow = items.filter((it) => it.kind !== 'separator' && collapsedIds.has(it.id));
	return {
		visible: enforceSinglePrimary(visible),
		overflow
	};
}

/**
 * Compute the next focusable toolbar index for roving keyboard navigation
 * (`ArrowRight`, `ArrowLeft`, `Home`, `End`), skipping disabled and separator items.
 */
export function nextToolbarIndex(
	current: number,
	key: string,
	items: readonly Pick<CommandBarItemBase, 'kind' | 'disabled'>[]
): number {
	const focusable: number[] = [];
	for (let i = 0; i < items.length; i++) {
		const it = items[i];
		if (it.kind !== 'separator' && !it.disabled) {
			focusable.push(i);
		}
	}
	if (focusable.length === 0) return -1;

	if (key === 'Home') return focusable[0];
	if (key === 'End') return focusable[focusable.length - 1];

	if (key === 'ArrowRight') {
		const pos = focusable.indexOf(current);
		if (pos === -1) return focusable[0];
		return focusable[(pos + 1) % focusable.length];
	}

	if (key === 'ArrowLeft') {
		const pos = focusable.indexOf(current);
		if (pos === -1) return focusable[focusable.length - 1];
		return focusable[(pos - 1 + focusable.length) % focusable.length];
	}

	return current;
}
