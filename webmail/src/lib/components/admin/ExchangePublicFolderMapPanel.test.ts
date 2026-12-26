import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import panelSource from './ExchangePublicFolderMapPanel.svelte?raw';
import Panel, { type PublicFolderMapping } from './ExchangePublicFolderMapPanel.svelte';

const mail: PublicFolderMapping = {
	folderId: 'PF-1', path: 'Finance / Invoices', itemCount: 1234, unmappedAclCount: 2,
	hierarchyError: null, target: { kind: 'mailbox', mailbox: 'Accounts', tag: 'Invoices' }
};
const drive: PublicFolderMapping = {
	folderId: 'pf-1', path: 'Finance / Reports', itemCount: 0, unmappedAclCount: 0,
	hierarchyError: null, target: { kind: 'drive', space: 'Annual reports' }
};

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Exchange public folder review', () => {
	it('preserves keyboard focus, cell boundaries and the warning dot in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, forced?: 'none' | 'active') {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === `(forced-colors: ${forced})`);
			const rules = forced ? media?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		}
		for (const selector of ['.scroll:focus-visible', '.review :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, 'none')).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, 'active')).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		for (const selector of [
			'.panel', '.warning', '[role="alert"]', '.data-table th', '.data-table td', '.review :global(button.sj-btn)'
		]) {
			expect(style(selector, 'active')?.border).toBe('1px solid buttonborder');
		}
		expect(style('.blocked', 'active')?.border).toBeUndefined();
		expect(style('.warning::before', 'active')?.border).toBe('1px solid canvastext');
	});

	it('keeps case-sensitive source IDs, target details and counts in their own rows', () => {
		render(Panel, { props: { mappings: [mail, drive] } });
		const table = screen.getByRole('table', { name: 'Exchange public folder mappings' });
		const heading = screen.getByRole('heading', { name: 'Exchange public folder mappings' });
		const scroll = table.closest('[role="region"]');
		expect(scroll).toHaveAttribute('tabindex', '0');
		expect(scroll).toHaveAttribute('aria-labelledby', heading.id);
		expect(scroll).toHaveAccessibleName('Exchange public folder mappings');
		expect(Array.from(table.querySelectorAll('bdi[dir="auto"]'), node => node.textContent))
			.toEqual([mail.path, mail.folderId, 'Accounts', 'Invoices', drive.path, drive.folderId, 'Annual reports']);
		expect(within(table).getAllByRole('columnheader').map(cell => cell.textContent)).toEqual([
			'Public folder', 'Setjoin target', 'Items', 'Permissions'
		]);
		const first = within(table).getByRole('row', { name: /PF-1/ });
		expect(within(first).getByRole('rowheader')).toHaveTextContent(mail.path);
		expect(first).toHaveTextContent('Shared mailbox Accounts');
		expect(first).toHaveTextContent('Tag Invoices');
		expect(within(first).getByRole('cell', { name: '1,234' })).toBeVisible();
		expect(first).toHaveTextContent('Owner review required');
		expect(first).toHaveTextContent('Unmapped ACL entries 2');
		const second = within(table).getByRole('row', { name: /pf-1/ });
		expect(second).toHaveTextContent('Drive space Annual reports');
		expect(within(second).getByRole('cell', { name: '0' })).toBeVisible();
		expect(second).toHaveTextContent('No unmapped permissions');
		expect(second).not.toHaveTextContent('Owner review required');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('opens only the selected ACL review and waits for updated evidence to clear the warning', async () => {
		const onReviewAcl = vi.fn();
		const other = { ...drive, unmappedAclCount: 1 };
		const view = render(Panel, { props: { mappings: [mail, other], onReviewAcl } });
		await view.rerender({ mappings: [other, mail] });
		const button = screen.getByRole('button', { name: /Review permissions.*Reports.*pf-1/ });
		expect(button).toHaveAccessibleDescription('Unmapped ACL entries 1');
		await fireEvent.click(button);
		expect(onReviewAcl).toHaveBeenCalledExactlyOnceWith(drive.folderId);
		expect(screen.getAllByText('Owner review required')).toHaveLength(2);
		await view.rerender({ mappings: [drive, mail] });
		expect(screen.getAllByText('Owner review required')).toHaveLength(1);
		expect(screen.getByRole('button')).toHaveAccessibleName(/Invoices.*PF-1/);
	});

	it('highlights cycles and orphans without offering a provisional placement or losing ACL warnings', () => {
		const mappings: PublicFolderMapping[] = [
			{ ...mail, hierarchyError: 'cycle' },
			{ ...drive, hierarchyError: 'orphan', target: null }
		];
		render(Panel, { props: { mappings, onReviewAcl: vi.fn() } });
		const cycle = screen.getByRole('row', { name: /PF-1/ });
		expect(cycle).toHaveClass('blocked');
		expect(cycle).toHaveTextContent('cycle in the folder hierarchy');
		expect(cycle).toHaveTextContent('Owner review required');
		expect(cycle).not.toHaveTextContent('Accounts');
		const orphan = screen.getByRole('row', { name: /pf-1/ });
		expect(orphan).toHaveClass('blocked');
		expect(orphan).toHaveTextContent('Orphaned folder');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('withdraws stale rows and actions on a null refresh and distinguishes an empty inventory', async () => {
		const view = render(Panel, { props: { mappings: [mail], onReviewAcl: vi.fn() } });
		expect(screen.getByRole('button')).toBeVisible();
		await view.rerender({ mappings: null });
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByText(mail.path)).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await view.rerender({ mappings: [] });
		expect(screen.getByRole('status')).toHaveTextContent('No public folders to review');
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('rejects a duplicate source before rendering keyed rows and recovers on replacement', async () => {
		const view = render(Panel, { props: { mappings: [mail], onReviewAcl: vi.fn() } });
		await view.rerender({ mappings: [mail, { ...drive, folderId: mail.folderId }] });
		expect(screen.getByRole('alert')).toHaveTextContent('Duplicate folder IDs');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await view.rerender({ mappings: [drive] });
		expect(screen.getByText(drive.path)).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('accepts a 512-character RTL path and withdraws the review on an oversized refresh', async () => {
		const row = { ...mail, path: 'س'.repeat(512) };
		const view = render(Panel, { props: { mappings: [row], onReviewAcl: vi.fn() } });
		expect(screen.getByRole('button')).toHaveAccessibleName(`Review permissions ${row.path} ${row.folderId}`);
		await view.rerender({ mappings: [{ ...row, path: row.path + 'س' }] });
		expect(screen.getByRole('alert')).toHaveTextContent('incomplete or invalid');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('rejects inventories above 1000 rows before offering reviews', () => {
		const mappings = Array.from({ length: 1001 }, (_, i) => ({ ...mail, folderId: String(i) }));
		render(Panel, { props: { mappings, onReviewAcl: vi.fn() } });
		expect(screen.getByRole('alert')).toHaveTextContent('incomplete or invalid');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		{ folderId: '\u202e' }, { path: '\u0000' }, { folderId: 'PF-\u202e2' }, { path: 'Finance\u2066 / Reports' },
		{ target: { kind: 'mailbox', mailbox: 'Accounts\u0085Team', tag: 'Invoices' } },
		{ target: { kind: 'mailbox', mailbox: 'Accounts', tag: 'In\u0000voices' } },
		{ target: { kind: 'drive', space: 'Annual\u200f reports' } },
		{ folderId: 'x'.repeat(513) }, { target: { kind: 'drive', space: 'x'.repeat(513) } },
		{ folderId: ' ' }, { path: '' }, { itemCount: -1 }, { itemCount: Number.MAX_SAFE_INTEGER + 1 },
		{ unmappedAclCount: NaN }, { unmappedAclCount: 1.5 }, { unmappedAclCount: -1 },
		{ target: null }, { target: { kind: 'mailbox', mailbox: 'Accounts', tag: ' ' } },
		{ target: { kind: 'drive', space: '' } }, { target: { kind: 'unknown' } },
		{ hierarchyError: 'unknown' }, { hierarchyError: undefined }
	])('fails closed for malformed inventory data %j', (patch) => {
		const malformed = { ...drive, ...patch } as PublicFolderMapping;
		render(Panel, { props: { mappings: [mail, malformed], onReviewAcl: vi.fn() } });
		expect(screen.getByRole('alert')).toHaveTextContent('incomplete or invalid');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('updates labels, numbers and warnings without replacing the focused action', async () => {
		render(Panel, { props: { mappings: [mail, { ...drive, hierarchyError: 'orphan' }], onReviewAcl: vi.fn() } });
		const button = screen.getByRole('button');
		button.focus();
		setLocale('de');
		await tick();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(screen.getByText('Prüfung durch Eigentümer erforderlich')).toBeVisible();
		expect(screen.getByText(/Verwaister Ordner/)).toBeVisible();
		expect(button).toHaveAccessibleName(/Berechtigungen prüfen.*PF-1/);
		setLocale('zh');
		await tick();
		expect(screen.getByText('1,234')).toBeVisible();
		expect(screen.getByText('需所有者审核')).toBeVisible();
		expect(screen.getByText(/缺少父文件夹/)).toBeVisible();
		expect(button).toHaveAccessibleName(/审核权限.*PF-1/);
		expect(button).toHaveFocus();
	});
});
