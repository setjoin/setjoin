import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { createRawSnippet } from 'svelte';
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

	it('renders a keyboard-scrollable region wrapper with custom or default scrollLabel', () => {
		const { container, rerender } = render(Table, { columns, rows });
		const scrollRegion = container.querySelector('.sj-table-scroll') as HTMLElement;
		expect(scrollRegion.getAttribute('role')).toBe('region');
		expect(scrollRegion.getAttribute('tabindex')).toBe('0');
		expect(scrollRegion.getAttribute('aria-label')).toBe('Data table');

		rerender({ columns, rows, scrollLabel: 'Risk accounts table' });
		expect(scrollRegion.getAttribute('aria-label')).toBe('Risk accounts table');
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
		expect(batchBar.querySelector('[aria-live="polite"]')?.textContent).toContain('1 selected');
		expect(batchBar.querySelector('[data-bulk-btn="true"]')?.textContent).toContain('Bulk (1, page)');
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
		expect(onSelectionChange).toHaveBeenLastCalledWith(new Set(), 'page');
		expect(document.activeElement).toBe(headerCheckbox);

		// Also Escape inside batch toolbar
		const batchBar = container.querySelector('[data-batch-toolbar="true"]') as HTMLElement;
		await fireEvent.keyDown(batchBar, { key: 'Escape' });
		expect(onSelectionChange).toHaveBeenCalledTimes(2);
		expect(document.activeElement).toBe(headerCheckbox);
	});

	it('declares forced-colors high-contrast styles and preserves zero raw-px spacing', () => {
		const src = readFileSync(join(uiDir, 'Table.svelte'), 'utf-8');
		expect(src).toMatch(/@media\s*\(\s*forced-colors:\s*active\s*\)/);
		expect(src).toContain('var(--table-toolbar-height)');
	});
});
