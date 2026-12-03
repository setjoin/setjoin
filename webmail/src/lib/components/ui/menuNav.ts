export interface MenuOption {
	id: string;
	label: string;
	/** Destructive items render in --danger-fg (e.g. Delete). */
	destructive?: boolean;
	/** Disabled items are non-interactive and skipped during arrow navigation. */
	disabled?: boolean;
}

export function enabledMenuIndices(items: readonly Pick<MenuOption, 'disabled'>[]): number[] {
	const indices: number[] = [];
	for (let i = 0; i < items.length; i++) {
		if (!items[i].disabled) indices.push(i);
	}
	return indices;
}

/**
 * Compute the next enabled menu item index for `ArrowDown`, `ArrowUp`, `Home`,
 * or `End`, skipping disabled items. Returns -1 when all items are disabled.
 */
export function nextEnabledMenuIndex(
	items: readonly Pick<MenuOption, 'disabled'>[],
	currentIndex: number,
	key: 'ArrowDown' | 'ArrowUp' | 'Home' | 'End'
): number {
	const enabled = enabledMenuIndices(items);
	if (enabled.length === 0) return -1;

	if (key === 'Home') return enabled[0];
	if (key === 'End') return enabled[enabled.length - 1];

	const pos = enabled.indexOf(currentIndex);
	if (key === 'ArrowDown') {
		return pos === -1 ? enabled[0] : enabled[(pos + 1) % enabled.length];
	}
	return pos === -1 ? enabled[enabled.length - 1] : enabled[(pos - 1 + enabled.length) % enabled.length];
}
