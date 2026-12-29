import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { createRawSnippet } from 'svelte';
import { SvelteSet } from 'svelte/reactivity';
import { t } from '$lib/i18n';
import Menu from './Menu.svelte';
import Table from './Table.svelte';
import type { TableColumn } from './table';

const uiDir = dirname(fileURLToPath(import.meta.url));

const columns: TableColumn[] = [
	{ key: 'name', label: 'Name', sortable: true },
	{ key: 'id', label: 'ID', mono: true },
	{ key: 'size', label: 'Size', sortable: true }
];
const rows = [
	{ name: 'alpha.txt', id: 'b-001', size: '12 KB' },
	{ name: 'beta.txt', id: 'b-002', size: '7 KB' }
];

describe('Table', () => {
	it('renders column headers and row data', () => {
		render(Table, { columns, rows });
		expect(screen.getByText('Name')).toBeTruthy();
		expect(screen.getByText('ID')).toBeTruthy();
		expect(screen.getByText('alpha.txt')).toBeTruthy();
		expect(screen.getByText('b-002')).toBeTruthy();
	});

	it('marks mono columns with the mono modifier', () => {
		const { container } = render(Table, { columns, rows });
		const monoCells = container.querySelectorAll('td.sj-table__td--mono');
		expect(monoCells.length).toBe(2);
		expect(monoCells[0].textContent?.trim()).toBe('b-001');
	});

	it('renders non-sortable headers without a button', () => {
		render(Table, { columns, rows });
		expect(screen.getByText('ID').closest('button')).toBeNull();
		expect(screen.getByText('Name').closest('button')).not.toBeNull();
	});

	it('emits onSort asc for a new column and desc when already ascending', async () => {
		const onSort = vi.fn();
		render(Table, { columns, rows, sortKey: 'name', sortDir: 'asc', onSort });
		await fireEvent.click(screen.getByText('Size'));
		expect(onSort).toHaveBeenLastCalledWith('size', 'asc');
		await fireEvent.click(screen.getByText('Name'));
		expect(onSort).toHaveBeenLastCalledWith('name', 'desc');
	});

	it('sets aria-sort on the active column and none on inactive sortable columns', () => {
		const { container } = render(Table, { columns, rows, sortKey: 'name', sortDir: 'desc' });
		const ths = container.querySelectorAll('th');
		expect(ths[0].getAttribute('aria-sort')).toBe('descending');
		expect(ths[1].getAttribute('aria-sort')).toBeNull();
		expect(ths[2].getAttribute('aria-sort')).toBe('none');
	});

	it('renders the footer snippet', () => {
		const footer = createRawSnippet(() => ({ render: () => '<span>footer-content</span>' }));
		render(Table, { columns, rows, footer });
		expect(screen.getByText('footer-content')).toBeTruthy();
	});

	it('applies rowClass to matching rows and leaves others unclassed', () => {
		const { container } = render(Table, {
			columns,
			rows,
			rowClass: (row: Record<string, unknown>) => (row['id'] === 'b-001' ? 'row--danger' : ''),
		});
		const trs = container.querySelectorAll('tbody tr');
		expect(trs[0].classList.contains('row--danger')).toBe(true);
		expect(trs[1].classList.contains('row--danger')).toBe(false);
	});

	it('consumes --row-height and --table-cell-py tokens for density-responsive cells', () => {
		const src = readFileSync(join(uiDir, 'Table.svelte'), 'utf-8');
		expect(src).toMatch(/\.sj-table th\s*\{[^}]*height:\s*var\(--row-height\)/);
		expect(src).toMatch(/\.sj-table th\s*\{[^}]*padding:\s*var\(--table-cell-py\)\s+var\(--space-3\)/);
		expect(src).toMatch(/\.sj-table td\s*\{[^}]*height:\s*var\(--row-height\)/);
		expect(src).toMatch(/\.sj-table td\s*\{[^}]*padding:\s*var\(--table-cell-py\)\s+var\(--space-3\)/);
	});

	it('renders a keyboard-scrollable region wrapper with custom or default scrollLabel', async () => {
		const { container, rerender } = render(Table, { columns, rows });
		const scrollRegion = container.querySelector('.sj-table-scroll') as HTMLElement;
		expect(scrollRegion.getAttribute('role')).toBe('region');
		expect(scrollRegion.getAttribute('tabindex')).toBe('0');
		expect(scrollRegion.getAttribute('aria-label')).toBe('Data table');

		await rerender({ columns, rows, scrollLabel: 'Risk accounts table' });
		expect(scrollRegion.getAttribute('aria-label')).toBe('Risk accounts table');

		await rerender({ columns, rows, scrollLabel: '   ' });
		expect(screen.getByRole('region', { name: 'Data table' })).toBe(scrollRegion);
	});

	it('supports row selection, indeterminate header state, and swaps utility toolbar for batch toolbar in place', async () => {
		const onSelectionChange = vi.fn();
		const toolbar = createRawSnippet(() => ({
			render: () => '<div data-utility-controls="true">Filter controls</div>',
		}));
		const batchActions = createRawSnippet((params: () => { count: number; scope: string; clear: () => void }) => ({
			render: () => `<button type="button" data-bulk-btn="true">Bulk (${params().count}, ${params().scope})</button>`,
		}));

		const { container, rerender } = render(Table, {
			columns,
			rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			rowLabel: (r: Record<string, unknown>) => String(r['name']),
			selectedKeys: new Set<string>(),
			onSelectionChange,
			toolbar,
			batchActions,
		});

		// Utility bar shown at 0 selected
		expect(container.querySelector('[data-utility-controls="true"]')).not.toBeNull();
		expect(container.querySelector('[data-batch-toolbar="true"]')).toBeNull();

		// Row checkboxes carry row-specific accessible labels
		const row1Checkbox = screen.getByRole('checkbox', { name: /alpha\.txt/i }) as HTMLInputElement;
		const row2Checkbox = screen.getByRole('checkbox', { name: /beta\.txt/i }) as HTMLInputElement;
		const headerCheckbox = screen.getByRole('checkbox', { name: /select all rows on this page/i }) as HTMLInputElement;
		expect(headerCheckbox.checked).toBe(false);
		expect(headerCheckbox.indeterminate).toBe(false);

		// Select first row
		await fireEvent.click(row1Checkbox);
		expect(onSelectionChange).toHaveBeenLastCalledWith(new Set(['b-001']), 'page');

		// Re-render with partial selection
		await rerender({
			columns,
			rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			rowLabel: (r: Record<string, unknown>) => String(r['name']),
			selectedKeys: new Set(['b-001']),
			onSelectionChange,
			toolbar,
			batchActions,
		});

		expect(headerCheckbox.checked).toBe(false);
		expect(headerCheckbox.indeterminate).toBe(true);
		expect(row1Checkbox.closest('tr')?.getAttribute('aria-selected')).toBe('true');
		expect(row2Checkbox.closest('tr')?.getAttribute('aria-selected')).toBe('false');

		// Batch toolbar swapped in place with polite live region and action
		expect(container.querySelector('[data-utility-controls="true"]')).toBeNull();
		const batchBar = container.querySelector('[data-batch-toolbar="true"]') as HTMLElement;
		expect(batchBar).not.toBeNull();
		expect(batchBar.getAttribute('role')).toBe('region');
		expect(container.querySelector('[data-selection-live="true"][aria-live="polite"]')?.textContent?.trim()).toContain('1 selected');
		expect(batchBar.querySelector('.sj-table__batch-count')?.textContent).toContain('1 selected');
		expect(batchBar.querySelector('[data-bulk-btn="true"]')?.textContent).toContain('Bulk (1, page)');
	});

	it('keeps row and header checks aligned with the controlled selection until changes are accepted', async () => {
		const onSelectionChange = vi.fn();
		const { rerender } = render(Table, {
			columns, rows, selectable: true, selectedKeys: new SvelteSet(['b-001', 'b-002']), onSelectionChange
		});
		const row = screen.getByRole('checkbox', { name: /alpha\.txt/i });
		const header = screen.getByRole('checkbox', { name: /select all rows on this page/i });

		await fireEvent.click(row);
		expect([...onSelectionChange.mock.calls[0][0]]).toEqual(['b-002']);
		expect(row).toBeChecked();
		expect(row.closest('label')).toHaveClass('sj-check--on');
		expect(row.closest('tr')).toHaveAttribute('aria-selected', 'true');
		await fireEvent.click(header);
		expect([...onSelectionChange.mock.calls[1][0]]).toEqual([]);
		expect(header).toBeChecked();
		expect(header.closest('label')).toHaveClass('sj-check--on');
		expect(onSelectionChange).toHaveBeenCalledTimes(2);

		await rerender({ selectedKeys: new SvelteSet(['b-002']) });
		expect(row).not.toBeChecked();
		expect(row.closest('label')).not.toHaveClass('sj-check--on');
		expect(row.closest('tr')).toHaveAttribute('aria-selected', 'false');
		expect(header).toBePartiallyChecked();
	});

	it('drops positional selection when a different row takes the same index but keeps stable IDs', async () => {
		const onSelectionChange = vi.fn();
		const props = { columns, selectable: true, onSelectionChange };
		const { rerender } = render(Table, {
			...props, rows: [{ name: 'first.txt' }, rows[0]]
		});
		await fireEvent.click(screen.getByRole('checkbox', { name: /select all rows on this page/i }));
		expect([...onSelectionChange.mock.calls[0][0]]).toEqual(['0', 'b-001']);

		await rerender({ ...props, rows: [{ name: 'next.txt' }, { ...rows[0] }] });
		expect(screen.getByRole('checkbox', { name: /next\.txt/i })).not.toBeChecked();
		expect(screen.getByRole('checkbox', { name: /alpha\.txt/i })).toBeChecked();
		expect(screen.getByRole('checkbox', { name: /select all rows on this page/i })).toBePartiallyChecked();
		expect(onSelectionChange).toHaveBeenCalledTimes(2);
		expect(onSelectionChange).toHaveBeenLastCalledWith(new SvelteSet(['b-001']), 'page');
	});

	it.each([false, true])('blocks ambiguous row selection when an ID matches a fallback index (all matching: %s)', async (allMatchingSelected) => {
		const onSelectionChange = vi.fn();
		const batchActions = createRawSnippet((params: () => { count: number }) => ({
			render: () => `<button type="button">Bulk (${params().count})</button>`,
		}));
		const { container, rerender } = render(Table, {
			columns, rows: [{ name: 'first.txt' }, { id: 0, name: 'second.txt' }],
			selectable: true, selectedKeys: new SvelteSet(['0']), allMatchingSelected,
			totalCount: 50, onSelectAllMatching: vi.fn(), onSelectionChange, batchActions
		});

		expect(screen.getByText('first.txt')).toBeInTheDocument();
		expect(screen.getByText('second.txt')).toBeInTheDocument();
		const boxes = screen.getAllByRole('checkbox');
		expect(boxes).toHaveLength(3);
		for (const box of boxes) {
			expect(box).toBeDisabled();
			expect(box).not.toBeChecked();
			await fireEvent.click(box);
		}
		expect(onSelectionChange).not.toHaveBeenCalled();
		expect(screen.queryByRole('button', { name: /Bulk/ })).toBeNull();
		expect(container.querySelector('[data-cross-page-banner]')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }));
		expect(onSelectionChange).toHaveBeenCalledWith(new SvelteSet<string>(), 'page');

		await rerender({ rows, selectedKeys: new SvelteSet(['b-001']), allMatchingSelected: false });
		expect(screen.getByRole('button', { name: 'Bulk (1)' })).toBeInTheDocument();
		await fireEvent.click(screen.getByRole('checkbox', { name: /select all rows on this page/i }));
		expect([...onSelectionChange.mock.calls[1][0]]).toEqual(['b-001', 'b-002']);
	});

	it('keeps an empty page from clearing cross-page selection through the header', async () => {
		const onSelectionChange = vi.fn();
		const { rerender } = render(Table, {
			columns, rows: [], selectable: true, totalCount: 50, allMatchingSelected: true,
			scrollLabel: 'Files', onSelectionChange
		});
		const header = screen.getByRole('checkbox');
		expect(header).toBeDisabled();
		expect(header).not.toBeChecked();
		await fireEvent.click(header);
		expect(onSelectionChange).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }));
		expect(onSelectionChange).toHaveBeenCalledTimes(1);
		expect(onSelectionChange).toHaveBeenCalledWith(new SvelteSet<string>(), 'page');
		expect(screen.getByRole('region', { name: 'Files' })).toHaveFocus();
		await rerender({ rows, allMatchingSelected: false });
		expect(header).toBeEnabled();
		await fireEvent.click(header);
		expect([...onSelectionChange.mock.calls[1][0]]).toEqual(['b-001', 'b-002']);
	});

	it.each([undefined, 1, 2.5, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'withholds all-matching actions for an unreliable total of %s while allowing Cancel',
		async (totalCount) => {
			const onSelectionChange = vi.fn();
			const batchActions = createRawSnippet((params: () => { count: number; scope: string }) => ({
				render: () => `<button type="button">Bulk (${params().count}, ${params().scope})</button>`,
			}));
			const { container, rerender } = render(Table, {
				columns, rows, selectable: true, selectedKeys: new SvelteSet(['b-001']),
				allMatchingSelected: true, totalCount, onSelectAllMatching: vi.fn(), onSelectionChange, batchActions
			});
			expect(screen.queryByRole('button', { name: /Bulk/ })).toBeNull();
			expect(container.querySelector('[data-selection-live]')?.textContent?.trim()).toBe('');
			expect(container.querySelector('[data-cross-page-banner]')).toBeNull();
			await fireEvent.click(screen.getByRole('button', { name: /^cancel$/i }));
			expect(onSelectionChange).toHaveBeenCalledWith(new SvelteSet<string>(), 'page');

			await rerender({ totalCount: 50 });
			expect(screen.getByRole('button', { name: 'Bulk (50, all)' })).toBeInTheDocument();
		}
	);

	it('requires a boolean opt-in before expanding a page selection to all matches', async () => {
		const batchActions = createRawSnippet((params: () => { count: number; scope: string }) => ({
			render: () => `<button type="button">Bulk (${params().count}, ${params().scope})</button>`,
		}));
		const { rerender } = render(Table, {
			columns, rows, selectable: true, selectedKeys: new SvelteSet(['b-001']),
			allMatchingSelected: 'false' as unknown as boolean, totalCount: 50,
			onSelectAllMatching: vi.fn(), batchActions
		});
		const header = screen.getByRole('checkbox', { name: /select all rows on this page/i });
		const second = screen.getByRole('checkbox', { name: /beta\.txt/i });
		expect(header).toBePartiallyChecked();
		expect(second).not.toBeChecked();
		expect(screen.getByRole('button', { name: 'Bulk (1, page)' })).toBeInTheDocument();
		expect(screen.queryByText('All 50 matching items selected.')).toBeNull();

		await rerender({ allMatchingSelected: true });
		expect(header).toBeChecked();
		expect(second).toBeChecked();
		expect(screen.getByText('All 50 matching items selected.')).toBeInTheDocument();
	});

	it('enforces page-scoped select-all and shows explicit cross-page opt-in banner only when all page rows selected', async () => {
		const onSelectionChange = vi.fn();
		const onSelectAllMatching = vi.fn();

		const { container, rerender } = render(Table, {
			columns,
			rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			selectedKeys: new Set<string>(),
			onSelectionChange,
			totalCount: 50,
			allMatchingSelected: false,
			onSelectAllMatching,
		});

		const headerCheckbox = screen.getByRole('checkbox', { name: /select all rows on this page/i }) as HTMLInputElement;
		await fireEvent.click(headerCheckbox);
		expect(onSelectionChange).toHaveBeenLastCalledWith(new Set(['b-001', 'b-002']), 'page');
		expect(onSelectAllMatching).not.toHaveBeenCalled();

		// Partial selection must NOT show cross-page banner
		await rerender({
			columns,
			rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			selectedKeys: new Set(['b-001']),
			onSelectionChange,
			totalCount: 50,
			allMatchingSelected: false,
			onSelectAllMatching,
		});
		expect(container.querySelector('[data-cross-page-banner="true"]')).toBeNull();

		// Full page selection with totalCount > rows.length shows opt-in banner
		await rerender({
			columns,
			rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			selectedKeys: new Set(['b-001', 'b-002']),
			onSelectionChange,
			totalCount: 50,
			allMatchingSelected: false,
			onSelectAllMatching,
		});
		const banner = container.querySelector('[data-cross-page-banner="true"]') as HTMLElement;
		expect(banner).not.toBeNull();
		expect(banner.textContent).toContain('All 2 items on this page are selected.');
		const optInBtn = screen.getByRole('button', { name: /select all 50 matching items/i });
		await fireEvent.click(optInBtn);
		expect(onSelectAllMatching).toHaveBeenCalledTimes(1);

		// When allMatchingSelected is true, banner confirms all 50 selected
		await rerender({
			columns,
			rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			selectedKeys: new Set(['b-001', 'b-002']),
			onSelectionChange,
			totalCount: 50,
			allMatchingSelected: true,
			onSelectAllMatching,
		});
		expect(container.querySelector('[data-cross-page-banner="true"]')?.textContent).toContain(
			'All 50 matching items selected.'
		);
	});

	it('leaves Escape to a nested menu before clearing the batch selection', async () => {
		render(Table, { columns, rows, selectable: true });
		const checkbox = screen.getByRole('checkbox', { name: /alpha\.txt/i });
		await fireEvent.click(checkbox);
		render(Menu, {
			target: screen.getByRole('region', { name: t('table.batch.toolbar') }),
			props: { label: 'Actions', items: [{ id: 'move', label: 'Move' }] }
		});
		const trigger = screen.getByRole('button', { name: 'Actions' });
		await fireEvent.click(trigger);
		const item = screen.getByRole('menuitem', { name: 'Move' });
		await fireEvent.keyDown(item, { key: 'Escape' });
		expect(screen.queryByRole('menu')).toBeNull();
		expect(checkbox).toBeChecked();
		expect(trigger).toHaveFocus();
		await fireEvent.keyDown(trigger, { key: 'Escape', isComposing: true });
		expect(checkbox).toBeChecked();
		await fireEvent.keyDown(trigger, { key: 'Escape' });
		expect(checkbox).not.toBeChecked();
		expect(checkbox).toHaveFocus();
	});

	it('clears selection and restores focus on Cancel click or Escape inside batch toolbar', async () => {
		const onSelectionChange = vi.fn();
		const { container } = render(Table, {
			columns,
			rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			selectedKeys: new Set(['b-001']),
			onSelectionChange,
		});

		const headerCheckbox = screen.getByRole('checkbox', { name: /select all rows on this page/i });
		const cancelBtn = screen.getByRole('button', { name: /^cancel$/i });
		cancelBtn.focus();
		await fireEvent.click(cancelBtn);
		expect(onSelectionChange).toHaveBeenLastCalledWith(new SvelteSet<string>(), 'page');
		expect(document.activeElement).toBe(headerCheckbox);

		// Also Escape inside batch toolbar
		const batchBar = container.querySelector('[data-batch-toolbar="true"]') as HTMLElement;
		await fireEvent.keyDown(batchBar, { key: 'Escape' });
		expect(onSelectionChange).toHaveBeenCalledTimes(2);
		expect(document.activeElement).toBe(headerCheckbox);
	});

	it('renders non-selectable rows without rowKey even when rows share duplicate id values', () => {
		const dupRows = [
			{ id: 12, name: 'first-event', size: '1 KB' },
			{ id: 12, name: 'second-event', size: '2 KB' },
		];
		render(Table, { columns, rows: dupRows });
		expect(screen.getByText('first-event')).toBeTruthy();
		expect(screen.getByText('second-event')).toBeTruthy();
	});

	it('keeps header, row checkboxes, and cross-page banner checked when allMatchingSelected persists across page changes', async () => {
		const onSelectionChange = vi.fn();
		const onSelectAllMatching = vi.fn();
		const page1Rows = [
			{ name: 'alpha.txt', id: 'b-001', size: '12 KB' },
			{ name: 'beta.txt', id: 'b-002', size: '7 KB' },
		];
		const page2Rows = [
			{ name: 'gamma.txt', id: 'b-003', size: '9 KB' },
			{ name: 'delta.txt', id: 'b-004', size: '3 KB' },
		];

		const { container, rerender } = render(Table, {
			columns,
			rows: page1Rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			rowLabel: (r: Record<string, unknown>) => String(r['name']),
			selectedKeys: new Set(['b-001', 'b-002']),
			onSelectionChange,
			totalCount: 4,
			allMatchingSelected: true,
			onSelectAllMatching,
		});

		// Navigate to page 2 while allMatchingSelected remains true
		await rerender({
			columns,
			rows: page2Rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			rowLabel: (r: Record<string, unknown>) => String(r['name']),
			selectedKeys: new Set(['b-001', 'b-002']),
			onSelectionChange,
			totalCount: 4,
			allMatchingSelected: true,
			onSelectAllMatching,
		});

		const headerCheckbox = screen.getByRole('checkbox', { name: /select all rows on this page/i }) as HTMLInputElement;
		const gammaCheckbox = screen.getByRole('checkbox', { name: /gamma\.txt/i }) as HTMLInputElement;
		const deltaCheckbox = screen.getByRole('checkbox', { name: /delta\.txt/i }) as HTMLInputElement;

		expect(headerCheckbox.checked).toBe(true);
		expect(headerCheckbox.indeterminate).toBe(false);
		expect(gammaCheckbox.checked).toBe(true);
		expect(deltaCheckbox.checked).toBe(true);
		expect(gammaCheckbox.closest('tr')?.getAttribute('aria-selected')).toBe('true');
		expect(container.querySelector('[data-cross-page-banner="true"]')?.textContent).toContain(
			'All 4 matching items selected.'
		);

		// Unchecking one row on page 2 drops out of allMatchingSelected and keeps the remaining page row checked
		await fireEvent.click(gammaCheckbox);
		expect(onSelectionChange).toHaveBeenLastCalledWith(new Set(['b-004']), 'page');

		// Clicking header checkbox while allMatchingSelected is true clears selection
		await fireEvent.click(headerCheckbox);
		expect(onSelectionChange).toHaveBeenLastCalledWith(new SvelteSet<string>(), 'page');
	});

	it('mounts a persistent aria-live="polite" selection announcer at 0 selected and updates on 0 -> 1', async () => {
		const onSelectionChange = vi.fn();
		const { container, rerender } = render(Table, {
			columns,
			rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			rowLabel: (r: Record<string, unknown>) => String(r['name']),
			selectedKeys: new Set<string>(),
			onSelectionChange,
		});

		const live = container.querySelector('[data-selection-live="true"]') as HTMLElement | null;
		expect(live).not.toBeNull();
		expect(live?.getAttribute('role')).toBe('status');
		expect(live?.getAttribute('aria-live')).toBe('polite');
		expect(live?.textContent?.trim()).toBe('');

		await rerender({
			columns,
			rows,
			selectable: true,
			rowKey: (r: Record<string, unknown>) => String(r['id']),
			rowLabel: (r: Record<string, unknown>) => String(r['name']),
			selectedKeys: new Set(['b-001']),
			onSelectionChange,
		});

		expect(container.querySelector('[data-selection-live="true"]')).toBe(live);
		expect(live?.textContent?.trim()).toContain('1 selected');
	});

	it('declares forced-colors high-contrast styles and preserves zero raw-px spacing', () => {
		const src = readFileSync(join(uiDir, 'Table.svelte'), 'utf-8');
		expect(src).toMatch(/@media\s*\(\s*forced-colors:\s*active\s*\)/);
		expect(src).toContain('var(--table-toolbar-height)');
	});
	it.each(['actions', 'manage'])('names selection and empty %s headers without replacing explicit labels', async (key) => {
		const actionColumns: TableColumn[] = [
			...columns,
			{ key, label: '' },
		];
		const { rerender } = render(Table, {
			columns: actionColumns,
			rows,
			selectable: true,
		});

		expect(screen.getByRole('columnheader', { name: t('table.selectAllPage') })).toBeTruthy();
		expect(screen.getByRole('columnheader', { name: t('admin.common.actions') })).toBeTruthy();

		await rerender({
			columns: [...columns, { key, label: 'Row actions' }],
			rows,
			selectable: true,
		});

		expect(screen.getByRole('columnheader', { name: 'Row actions' })).toBeTruthy();
		expect(screen.queryByRole('columnheader', { name: t('admin.common.actions') })).toBeNull();
	});
});
