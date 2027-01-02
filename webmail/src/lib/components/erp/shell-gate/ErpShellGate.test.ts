import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import ErpShellGate from './ErpShellGate.svelte';
import type { ErpShellSnapshot } from './shellGate';

const scope = { tenantId: 'tenant-a', companyId: 'north', subjectId: 'member' };
const sales = { ...scope, role: 'sales', active: true };
const snapshot: ErpShellSnapshot = {
	enabled: true,
	asOf: '2026-04-01T00:05:00.000Z',
	session: { ...scope, companyName: 'North', guest: false },
	bindings: [sales, { ...sales, companyId: 'south', role: 'cfo' }]
};

const network = vi.fn();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(network).not.toHaveBeenCalled();
});

describe('ERP shell preview', () => {
	it('defaults to off without a launcher or an enable control', () => {
		render(ErpShellGate);
		const region = screen.getByRole('region', { name: 'ERP preview' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(region).toContainElement(screen.getByRole('heading', { name: 'ERP preview' }));
		expect(screen.getByRole('status')).toHaveTextContent('ERP is turned off.');
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('previews only visible modules and updates the same live region', async () => {
		const onPreview = vi.fn();
		render(ErpShellGate, { props: { snapshot, onPreview } });
		expect(screen.getByRole('navigation', { name: 'ERP modules' })).toBeInTheDocument();
		expect(screen.getAllByRole('button').map(button => button.textContent?.trim())).toEqual(['CRM', 'Sales']);
		expect(screen.queryByRole('link')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('Please select a module');
		expect(onPreview).not.toHaveBeenCalled();

		const crm = screen.getByRole('button', { name: 'CRM' });
		await fireEvent.click(crm);
		expect(crm).toHaveAttribute('aria-current', 'true');
		expect(status).toHaveTextContent('Customer contacts');
		await fireEvent.click(screen.getByRole('button', { name: 'Sales' }));
		expect(crm).not.toHaveAttribute('aria-current');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Quotations and sales orders.');
		expect(onPreview.mock.calls).toEqual([['crm'], ['sales']]);
	});

	it('drops the previous selection on company change, revocation and shutdown', async () => {
		const { rerender } = render(ErpShellGate, { props: { snapshot } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button', { name: 'Sales' }));
		const south = {
			...snapshot,
			session: { ...snapshot.session, companyId: 'south', companyName: 'South' },
			bindings: [...snapshot.bindings, { ...sales, companyId: 'south' }]
		};
		await rerender({ snapshot: south });
		expect(screen.queryByText('North')).toBeNull();
		expect(screen.getByText('South')).toBeInTheDocument();
		expect(status).toHaveTextContent('Please select');
		expect(screen.getByRole('button', { name: 'Sales' })).not.toHaveAttribute('aria-current');
		await fireEvent.click(screen.getByRole('button', { name: 'Accounting' }));
		expect(status).toHaveTextContent('Journal entries');

		await rerender({ snapshot: { ...south, bindings: [] } });
		expect(status).toHaveTextContent('No ERP modules');
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(screen.queryByText('South')).toBeNull();
		expect(screen.queryByText(/Journal entries/)).toBeNull();
		await rerender({ snapshot: { ...snapshot, enabled: false } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('ERP is turned off.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText('North')).toBeNull();
		await rerender({ snapshot: south });
		expect(status).toHaveTextContent('Please select');
	});

	it('removes a revoked module while keeping the remaining company navigation', async () => {
		const buyer = { ...sales, role: 'buyer' };
		const { rerender } = render(ErpShellGate, {
			props: { snapshot: { ...snapshot, bindings: [sales, buyer] } }
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Sales' }));
		await rerender({ snapshot: { ...snapshot, bindings: [{ ...sales, active: false }, buyer] } });
		expect(screen.getByRole('status')).toHaveTextContent('Please select');
		expect(screen.queryByRole('button', { name: 'Sales' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Purchasing' }));
		expect(screen.getByRole('status')).toHaveTextContent('Purchase orders');
	});

	it('clears a revoked preview even if the snapshot repeats the old grant', async () => {
		const { rerender } = render(ErpShellGate, { props: { snapshot } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button', { name: 'Sales' }));
		expect(status).toHaveTextContent('Quotations and sales orders.');

		const bindings = [sales, { ...sales, active: false }, { ...sales, role: 'buyer' }];
		await rerender({ snapshot: { ...snapshot, bindings } });
		expect(screen.getAllByRole('button').map(button => button.textContent?.trim())).toEqual(['Purchasing']);
		expect(status).toHaveTextContent('Please select');
		expect(status).not.toHaveTextContent('Quotations');

		await rerender({ snapshot });
		expect(screen.getByRole('button', { name: 'Sales' })).not.toHaveAttribute('aria-current');
		expect(status).toHaveTextContent('Please select');
	});

	it('withholds company and module metadata for a guest', () => {
		const session = { ...snapshot.session, guest: true };
		render(ErpShellGate, { props: { snapshot: { ...snapshot, session } } });
		expect(screen.getByRole('status')).toHaveTextContent('Please check your session.');
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(screen.queryByText('North')).toBeNull();
		expect(screen.queryByText(/UTC/)).toBeNull();
	});

	it('switches the card, selection, live text and UTC date in place', async () => {
		const { container } = render(ErpShellGate, { props: { snapshot } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button', { name: 'Sales' }));
		for (const [language, title, module, summary] of [
			['zh', 'ERP 预览', '销售', '报价单和销售订单。'],
			['de', 'ERP-Vorschau', 'Vertrieb', 'Angebote und Kundenaufträge.'],
			['en', 'ERP preview', 'Sales', 'Quotations and sales orders.']
		] as const) {
			setLocale(language);
			await tick();
			const region = screen.getByRole('region', { name: title });
			expect(region).toHaveAttribute('lang', language);
			expect(region).toContainElement(screen.getByRole('heading', { name: title }));
			expect(screen.getByRole('button', { name: module })).toHaveAttribute('aria-current', 'true');
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(summary);
			const time = container.querySelector('time');
			const expected = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short'
			}).format(Date.parse(snapshot.asOf));
			expect(time).toHaveAttribute('datetime', snapshot.asOf);
			expect(time?.textContent).toBe(`${expected} UTC`);
		}
	});
});
