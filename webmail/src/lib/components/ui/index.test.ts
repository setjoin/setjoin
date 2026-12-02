import { describe, it, expect } from 'vitest';
import * as ui from './index';

// Canonical M1 export list — one entry per primitive/constant from all four plan parts.
const expectedExports = [
	'Button',
	'IconButton',
	'Input',
	'Select',
	'Checkbox',
	'Switch',
	'Radio',
	'Textarea',
	'Tag',
	'TAG_COLORS',
	'Badge',
	'Avatar',
	'PresenceBadge',
	'resolveLocalPresence',
	'LOCAL_PRESENCE_META',
	'Card',
	'Tabs',
	'SidebarItem',
	'Menu',
	'enabledMenuIndices',
	'nextEnabledMenuIndex',
	'Tooltip',
	'Resizer',
	'SplitPane',
	'Dialog',
	'Drawer',
	'FilterBar',
	'FilterDrawer',
	'nextFocusAfterChipRemoval',
	'countActiveFilters',
	'Toast',
	'showToast',
	'Spinner',
	'ListSkeleton',
	'Progress',
	'EmptyState',
	'Pagination',
	'DateTimePicker',
	'Table',
	'CommandBar',
	'partitionCommandItems',
	'nextToolbarIndex',
	'SplitButton'
];

describe('ui barrel', () => {
	it.each(expectedExports)('exports %s', (name) => {
		expect((ui as Record<string, unknown>)[name], `missing export: ${name}`).toBeDefined();
	});
});
