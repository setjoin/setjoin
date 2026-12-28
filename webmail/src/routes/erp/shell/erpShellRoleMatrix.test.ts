import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { copy } from '$lib/components/erp/shell-gate/copy';
import type { ErpModule, ErpRole, ErpShellSnapshot } from '$lib/components/erp/shell-gate/shellGate';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const modulesByRole: Record<ErpRole, readonly ErpModule[]> = {
	accountant: ['accounting', 'reports'],
	cfo: ['accounting', 'reports'],
	sales: ['crm', 'sales'],
	buyer: ['purchasing'],
	warehouse: ['inventory'],
	production: ['manufacturing'],
	hr: ['hr', 'expenses'],
	employee: ['expenses'],
	'group-consolidation': ['consolidation']
};

const scope = { tenantId: 'tenant-a', companyId: 'north', subjectId: 'member' };
const group = { ...scope, role: 'group-consolidation', active: true };
const snapshot: ErpShellSnapshot = {
	enabled: true,
	asOf: '2026-04-01T00:05:00Z',
	session: { ...scope, companyName: 'North', guest: false },
	bindings: [group]
};

const network = vi.fn<typeof fetch>();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

function enabledData(bindings: ErpShellSnapshot['bindings']) {
	return { enabled: true, snapshot: { ...snapshot, bindings } };
}

function expectNavigation(modules: readonly ErpModule[]) {
	const nav = screen.getByRole('navigation', { name: copy.en.navigation });
	const buttons = within(nav).getAllByRole('button');
	expect(buttons.map(button => button.textContent?.trim())).toEqual(
		modules.map(module => copy.en.modules[module][0])
	);
	expect(screen.queryByRole('link')).toBeNull();
}

async function previewConsolidation(container: HTMLElement, modules: readonly ErpModule[]) {
	await fireEvent.click(screen.getByRole('button', { name: 'Consolidation' }));
	expect(screen.getByRole('status')).toHaveTextContent('Read-only group financial statements.');
	expectNavigation(modules);
	expect(screen.getAllByRole('button')).toHaveLength(modules.length);
	expect(container.querySelector('form, input, select, textarea, [contenteditable]')).toBeNull();
}

describe('/erp/shell role-scoped previews (#1967)', () => {
	for (const [role, modules] of Object.entries(modulesByRole)) {
		it(`offers only the previews granted to ${role}`, async () => {
			const bindings = [{ ...scope, role, active: true }];
			render(Page, { props: { data: enabledData(bindings) } });
			expectNavigation(modules);

			const status = screen.getByRole('status');
			for (const module of modules) {
				const [name, summary] = copy.en.modules[module];
				const button = screen.getByRole('button', { name });
				await fireEvent.click(button);
				expect(button).toHaveAttribute('aria-current', 'true');
				expect(within(status).getByRole('heading', { name })).toBeInTheDocument();
				expect(status).toHaveTextContent(summary);
			}
		});
	}

	it('merges overlapping grants once in menu order and ignores unrelated bindings', () => {
		const bindings = [
			{ ...scope, role: 'employee', active: true },
			{ ...scope, role: 'hr', active: true },
			{ ...scope, role: 'sales', active: true },
			{ ...scope, role: 'sales', active: true },
			{ ...group, tenantId: 'tenant-b' },
			{ ...group, companyId: 'south' },
			{ ...group, subjectId: 'other' },
			{ ...group, active: false },
			{ ...group, role: 'admin' }
		];
		render(Page, { props: { data: enabledData(bindings) } });
		expectNavigation(['crm', 'sales', 'hr', 'expenses']);
	});

	it('withholds company details and navigation without a live grant or in a guest session', async () => {
		const { container, rerender } = render(Page, { props: { data: enabledData([{ ...group, active: false }]) } });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.denied);
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(container).not.toHaveTextContent(/North|UTC|Consolidation/);

		const session = { ...snapshot.session, guest: true };
		await rerender({ data: { enabled: true, snapshot: { ...snapshot, session } } });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.unavailable);
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(container).not.toHaveTextContent(/North|UTC|Consolidation/);
	});

	it('keeps consolidation read-only even alongside a CFO grant and clears it on revocation', async () => {
		const cfo = { ...scope, role: 'cfo', active: true };
		const { container, rerender } = render(Page, { props: { data: enabledData([group, cfo]) } });
		await previewConsolidation(container, ['accounting', 'reports', 'consolidation']);

		await rerender({ data: enabledData([{ ...group, active: false }, cfo]) });
		expectNavigation(['accounting', 'reports']);
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.choose);
		expect(container).not.toHaveTextContent(/Consolidation|group financial statements/);
	});

	it('hides the shell by default and withdraws the preview when either gate closes', async () => {
		const { container, rerender } = render(Page, { props: { data: { snapshot } } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');

		await rerender({ data: { enabled: true, snapshot } });
		await previewConsolidation(container, ['consolidation']);

		await rerender({ data: { enabled: true, snapshot: { ...snapshot, enabled: false } } });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.off);
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(container).not.toHaveTextContent(/North|Consolidation|group financial statements/);

		await rerender({ data: { enabled: 'true', snapshot } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});
});
