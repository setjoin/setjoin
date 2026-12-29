import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick, type Component } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import JournalVoucher from '$lib/components/erp/double-entry/JournalVoucher.svelte';
import FiscalPeriods from '$lib/components/erp/fiscal-periods/FiscalPeriods.svelte';
import { scope, snapshot } from '$lib/components/erp/warehouses/fixtures';
import { loadLocale, setLocale, switchLocale } from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import Accounting from './accounting/+page.svelte';
import Banking from './banking/+page.svelte';
import Compliance from './compliance-cn/+page.svelte';
import Expenses from './hr-expenses/+page.svelte';
import Inventory from './inventory/+page.svelte';
import Manufacturing from './manufacturing/+page.svelte';
import Operations from './operations/+page.svelte';
import Purchasing from './purchasing/+page.svelte';
import Sales from './sales/+page.svelte';
import Shell from './shell/+page.svelte';

interface Route {
	path: string;
	Page: Component<{ data?: { enabled?: boolean } }>;
	unscoped: string[];
}

const routes: Route[] = [
	{ path: '/erp/accounting', Page: Accounting, unscoped: ['JV-001'] },
	{ path: '/erp/banking', Page: Banking, unscoped: ['Please check the active company and bank account.'] },
	{ path: '/erp/compliance-cn', Page: Compliance, unscoped: ['This preview is unavailable.', 'Record unavailable'] },
	{ path: '/erp/hr-expenses', Page: Expenses, unscoped: [
		'The directory is unavailable.', 'Expense claims are unavailable for this company.', 'No project is available.'
	] },
	{ path: '/erp/inventory', Page: Inventory, unscoped: ['This preview is unavailable.', 'The count is unavailable.'] },
	{ path: '/erp/manufacturing', Page: Manufacturing, unscoped: ['Preview unavailable.', 'This order is unavailable'] },
	{ path: '/erp/operations', Page: Operations, unscoped: ['The schedule is unavailable.'] },
	{ path: '/erp/purchasing', Page: Purchasing, unscoped: [
		'This information is unavailable.', 'This item is unavailable.'
	] },
	{ path: '/erp/sales', Page: Sales, unscoped: [
		'This quotation is unavailable.', 'The credit note or original invoice is unavailable.'
	] },
	{ path: '/erp/shell', Page: Shell, unscoped: ['ERP is turned off.'] }
];

const sources = import.meta.glob<string>('./*/+page.svelte', {
	eager: true, query: '?raw', import: 'default'
});
const forbidden = new RegExp([
	'Calendar' + 'Set', 'Chat' + 'Set', 'LG' + 'PL', 'Od' + 'oo', 'l10' + 'n_'
].join('|'), 'i');
// Pin the exact disclaimer so new names in the selector copy still fail the check.
const jurisdictionDisclaimer = 'Clean-room implementation based on public standards and tax law. ' +
	'No LG' + 'PL code or assets from Od' + 'oo are included.';
const network = vi.fn<typeof fetch>();
const { proxy } = await vi.importActual<{ proxy<T extends object>(value: T): T }>('svelte/internal/client');

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	try {
		cleanup();
		expect(network).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
		setLocale('en');
	}
});

function expectEmpty(container: HTMLElement) {
	expect(container.childElementCount).toBe(0);
	expect(container.textContent).toBe('');
}

describe('ERP route coverage', () => {
	it('covers every ERP page and rejects forbidden literals in the raw sources', () => {
		const files = routes.map(({ path }) => path.replace('/erp/', './') + '/+page.svelte');
		expect(files).toHaveLength(10);
		expect(Object.keys(sources).sort()).toEqual(files.sort());
		for (const file of files) expect(sources[file], file).not.toMatch(forbidden);
	});

	it.each(['en', 'zh', 'de'] as const)('resolves each browser title from the %s catalog', async (language) => {
		await switchLocale(language);
		// Read the catalog directly so an English fallback cannot mask a missing entry.
		const catalog = await loadLocale(language);
		for (const { path } of routes) {
			const key = 'shell.page.' + path.slice(1).replaceAll(/[/-]/g, '_');
			const label = catalog[key];
			expect(label, path).toMatch(/\S/);
			expect(label, path).not.toBe(key);
			const title = pageTitle(path);
			expect(title, path).toBe(label + ' · Setjoin');
			expect(title, path).not.toMatch(forbidden);
		}
	});
});

for (const { path, Page, unscoped } of routes) {
	describe(path, () => {
		it('defaults off and requires a literal boolean opt-in', async () => {
			const { container, rerender } = render(Page, { props: {} });
			expectEmpty(container);
			await rerender({ data: {} });
			expectEmpty(container);
			for (const enabled of [false, 1, 'true']) {
				// Simulate malformed host data even for pages with a boolean prop.
				await rerender({ data: { enabled: enabled as boolean } });
				expectEmpty(container);
			}
		});

		it('tracks an opt-in added, changed and removed on the same Svelte host', async () => {
			const data = proxy<{ enabled?: boolean }>({});
			const { container } = render(Page, { props: { data } });
			expectEmpty(container);
			data.enabled = true;
			await tick();
			expect(container).toHaveTextContent(unscoped[0]);
			data.enabled = false;
			await tick();
			expectEmpty(container);
			data.enabled = true;
			await tick();
			expect(container).toHaveTextContent(unscoped[0]);
			delete data.enabled;
			await tick();
			expectEmpty(container);
		});

		it('requires the reactive opt-in and own data flag to agree', async () => {
			const flags = new SvelteMap([['enabled', true]]);
			class Host { enabled = false; }
			const host = (enabled: boolean) => new Proxy(Object.assign(new Host(), { enabled }), {
				get(target, key, receiver) {
					return key === 'enabled' ? flags.get(key) : Reflect.get(target, key, receiver);
				}
			});
			const { container, rerender } = render(Page, { props: { data: host(false) } });
			expectEmpty(container);
			await rerender({ data: host(true) });
			expect(container).toHaveTextContent(unscoped[0]);
			flags.set('enabled', false);
			await tick();
			expectEmpty(container);
		});

		it('stays local without session or company scope and clears on disable', async () => {
			const { container, rerender } = render(Page, { props: { data: { enabled: true } } });
			for (const message of unscoped) expect(container).toHaveTextContent(message);
			let text = container.textContent ?? '';
			if (path === '/erp/compliance-cn') text = text.replace(jurisdictionDisclaimer, '');
			expect(text).not.toMatch(forbidden);
			expect(container.querySelector('nav, a[href]')).toBeNull();

			if (path === '/erp/accounting') {
				// This page supplies its own synthetic company and reviewer whenever enabled.
				await fireEvent.click(screen.getByRole('button', { name: 'Preview voucher' }));
				expect(container).toHaveTextContent('This preview does not post the voucher.');
			} else {
				expect(container.querySelector('table, button, select, textarea')).toBeNull();
				// The jurisdiction picker is local and independent of company records.
				const input = path === '/erp/compliance-cn' ? 'input:not([type="radio"])' : 'input';
				expect(container.querySelector(input)).toBeNull();
			}
			await rerender({ data: { enabled: false } });
			expectEmpty(container);
		});
	});
}

describe('ERP company scope', () => {
	it('withdraws an open shell preview when a binding is revoked in place', async () => {
		const company = { tenantId: 'tenant', companyId: 'north', subjectId: 'member' };
		const data = proxy({ enabled: true, snapshot: {
			enabled: true, asOf: '2026-01-01T00:00:00Z',
			session: { ...company, guest: false, companyName: 'North' },
			bindings: [{ ...company, active: true, role: 'accountant' }]
		} });
		const { container } = render(Shell, { props: { data } });
		await fireEvent.click(screen.getByRole('button', { name: 'Accounting' }));
		expect(container).toHaveTextContent('Journal entries');
		data.snapshot.bindings[0].active = false;
		await tick();
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(container).not.toHaveTextContent(/North|Journal entries/);
	});

	it('withdraws Accounting navigation when the session loses its company or subject', async () => {
		const company = { tenantId: 'tenant', companyId: 'north', subjectId: 'member' };
		const session = { ...company, guest: false, companyName: 'North' };
		const grant = {
			enabled: true, session, asOf: '2026-01-01T00:00:00Z',
			bindings: [{ ...company, active: true, role: 'accountant' }]
		};
		const { rerender } = render(Shell, { props: { data: { enabled: true, snapshot: grant } } });
		expect(screen.getByRole('button', { name: 'Accounting' })).toBeVisible();
		for (const missing of [{ companyId: '' }, { subjectId: '' }]) {
			await rerender({ data: { enabled: true, snapshot: { ...grant, session: { ...session, ...missing } } } });
			expect(screen.queryByRole('navigation')).toBeNull();
			expect(screen.queryByText('North')).toBeNull();
			expect(screen.getByRole('status')).toHaveTextContent('Please check your session.');
		}
	});

	it('hides retained warehouse records without either the current company or actor', async () => {
		const data = {
			enabled: true, warehouseScope: scope, warehouseSnapshot: snapshot,
			activeCompanyId: scope.companyId, actorId: scope.actorId
		};
		const { container, rerender } = render(Inventory, { props: { data } });
		expect(container).toHaveTextContent('Central');
		for (const missing of [{ activeCompanyId: null }, { actorId: null }]) {
			await rerender({ data: { ...data, ...missing } });
			expect(container).not.toHaveTextContent('Central');
			expect(screen.queryByRole('combobox')).toBeNull();
		}
	});

	it('withholds retained accounting records when the panels have no company scope', () => {
		const companyId = 'north';
		const voucher = {
			companyId, reference: 'JV-42', date: '2026-01-01', currency: 'EUR', status: 'draft', lines: []
		} as const;
		const period = {
			companyId, id: 'FY-42', start: '2026-01-01', end: '2026-12-31', state: 'open'
		} as const;
		render(JournalVoucher, { props: { enabled: true, voucher } });
		render(FiscalPeriods, { props: { enabled: true, period } });
		expect(screen.getByText('Fiscal period unavailable.')).toBeVisible();
		expect(document.body).not.toHaveTextContent(/JV-42|FY-42/);
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});
});
