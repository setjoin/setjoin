import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import JurisdictionPackSelector from './JurisdictionPackSelector.svelte';

describe('JurisdictionPackSelector', () => {
	beforeEach(() => {
		setLocale('en');
		vi.stubGlobal('fetch', vi.fn());
	});

	afterEach(() => {
		cleanup();
		const network = globalThis.fetch;
		vi.unstubAllGlobals();
		setLocale('en');
		expect(network).not.toHaveBeenCalled();
	});

	it('renders nothing without access and resets the preview to CN after revocation', async () => {
		const onchange = vi.fn();
		const view = render(JurisdictionPackSelector, { onchange });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');

		await view.rerender({ enabled: true, onchange });
		expect(screen.getByRole('radio', { name: 'China (CN)' })).toBeChecked();
		await fireEvent.click(screen.getByRole('radio', { name: 'United States (US)' }));
		expect(screen.getByRole('status')).toHaveTextContent('United States (US) · Standard baseline');

		await view.rerender({ enabled: false, onchange });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');

		await view.rerender({ enabled: true, onchange });
		expect(screen.getByRole('radio', { checked: true })).toHaveAccessibleName('China (CN)');
		expect(screen.getByRole('status')).toHaveTextContent('China (CN) · Enhanced pack');
		expect(onchange.mock.calls).toEqual([['US']]);
	});

	it('shows the enhanced CN preview, reserved slots and public sources on opt-in', () => {
		render(JurisdictionPackSelector, { enabled: true });
		const region = screen.getByRole('region', { name: 'Jurisdiction packs' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('radio')).toHaveLength(3);
		expect(screen.getByRole('radio', { checked: true })).toHaveAccessibleName('China (CN)');
		expect(screen.getByRole('status')).toHaveTextContent('China (CN) · Enhanced pack');
		expect(region).toHaveTextContent('13% / 9% / 6% / 0%');
		expect(region).toHaveTextContent('Chinese Accounting Standards for Business Enterprises (CAS)');
		expect(region).toHaveTextContent('Red-storno vouchers');
		expect(region).toHaveTextContent('Reserved slot for digital invoices and red-letter confirmations');
		expect(region).toHaveTextContent('Corporate income tax reconciliation');
		expect(region).toHaveTextContent('PRC VAT Law, Article 10');
		expect(screen.getByText('January 1, 2026')).toHaveAttribute('datetime', '2026-01-01');
		expect(region).toHaveTextContent('Clean-room implementation');
		expect(region).toHaveTextContent('No code or assets from other ERP systems are included.');
	});

	it('updates the same live region, details and references for each selection', async () => {
		const onchange = vi.fn();
		render(JurisdictionPackSelector, { enabled: true, onchange });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(onchange).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('radio', { name: 'United States (US)' }));
		expect(status).toHaveTextContent('United States (US) · Standard baseline');
		expect(screen.getByText('Sales tax')).toBeInTheDocument();
		expect(screen.getByText(/IRS Form 1099/)).toBeInTheDocument();
		expect(screen.getByText(/South Dakota v. Wayfair/)).toBeInTheDocument();
		expect(screen.queryByText('VAT rates')).toBeNull();
		expect(screen.queryByText(/Reserved slot/)).toBeNull();

		await fireEvent.click(screen.getByRole('radio', { name: 'European Union (EU)' }));
		expect(status).toHaveTextContent('European Union (EU) · Standard baseline');
		expect(screen.getByText('VAT')).toBeInTheDocument();
		expect(screen.getByText('Peppol BIS Billing 3.0')).toBeInTheDocument();
		expect(screen.getByText(/Council Directive 2006\/112\/EC/)).toBeInTheDocument();
		expect(screen.queryByText(/1099/)).toBeNull();

		await fireEvent.click(screen.getByRole('radio', { name: 'China (CN)' }));
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('China (CN) · Enhanced pack');
		expect(onchange.mock.calls).toEqual([['US'], ['EU'], ['CN']]);
	});

	it('switches copy and UTC dates in place without changing the selected jurisdiction', async () => {
		const onchange = vi.fn();
		render(JurisdictionPackSelector, { enabled: true, onchange });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const eu = screen.getByRole('radio', { name: 'European Union (EU)' });
		await fireEvent.click(eu);
		eu.focus();

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('请选择您要预览的国家或地区');
		expect(status).toHaveTextContent('欧盟 (EU) · 标准基础版');
		expect(eu).toHaveAccessibleName('欧盟 (EU)');
		expect(eu).toHaveFocus();
		expect(screen.getByText('2006年11月28日')).toHaveAttribute('datetime', '2006-11-28');

		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Wählen Sie eine Region');
		expect(status).toHaveTextContent('Europäische Union (EU) · Standardpaket');
		expect(eu).toHaveAccessibleName('Europäische Union (EU)');
		expect(eu).toHaveFocus();
		expect(eu).toBeChecked();
		expect(screen.getByText('28. November 2006')).toHaveAttribute('datetime', '2006-11-28');
		expect(onchange.mock.calls).toEqual([['EU']]);
	});

	it('keeps radio groups independent when two previews share a page', async () => {
		const first = within(render(JurisdictionPackSelector, { enabled: true }).container);
		const second = within(render(JurisdictionPackSelector, { enabled: true }).container);
		await fireEvent.click(first.getByRole('radio', { name: 'United States (US)' }));
		expect(first.getByRole('radio', { checked: true })).toHaveAccessibleName('United States (US)');
		expect(second.getByRole('radio', { checked: true })).toHaveAccessibleName('China (CN)');
	});
});
