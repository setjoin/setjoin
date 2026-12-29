import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { locale } from '$lib/i18n';
import JurisdictionPackViewer from './JurisdictionPackViewer.svelte';
import { baselinePacks } from './packs';

const initialLocale = get(locale);
const fetchSpy = vi.fn();

beforeEach(() => {
	locale.set('en');
	vi.stubGlobal('fetch', fetchSpy.mockClear());
});

afterEach(() => {
	cleanup();
	locale.set(initialLocale);
	vi.unstubAllGlobals();
	expect(fetchSpy).not.toHaveBeenCalled();
});

describe('JurisdictionPackViewer', () => {
	it('renders nothing by default and removes the entire preview when disabled', async () => {
		const { container, rerender } = render(JurisdictionPackViewer);
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByRole('region', { name: 'Jurisdiction packs' })).toBeVisible();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('switches both topics and updates the same polite status in place', async () => {
		render(JurisdictionPackViewer, { enabled: true });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('United States · Sample revision December 28, 2026');
		expect(screen.getByRole('radio', { name: 'United States' })).toBeChecked();
		expect(screen.getByText('Sales tax')).toBeVisible();
		expect(screen.getByText('Form 1099')).toBeVisible();
		expect(screen.getByText(/IRS instructions/)).toBeVisible();

		await fireEvent.click(screen.getByRole('radio', { name: 'European Union' }));
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('European Union · Sample revision');
		expect(screen.queryByText('Sales tax')).toBeNull();
		expect(screen.queryByText('Form 1099')).toBeNull();
		expect(screen.getByText('Value added tax (VAT)')).toBeVisible();
		expect(screen.getByText('Peppol e-invoicing')).toBeVisible();
		expect(screen.getByText(/Peppol BIS Billing 3.0/)).toBeVisible();

		await fireEvent.click(screen.getByRole('radio', { name: 'United States' }));
		expect(status).toHaveTextContent('United States');
		expect(screen.queryByText('Peppol e-invoicing')).toBeNull();
		expect(screen.getByText('Form 1099')).toBeVisible();
	});

	it('updates the region, card heading, details and UTC date without resetting selection', async () => {
		render(JurisdictionPackViewer, { enabled: true });
		const section = screen.getByRole('region', { name: 'Jurisdiction packs' });
		expect(section).toHaveAttribute('lang', 'en');
		const heading = within(section).getByRole('heading', { name: 'Jurisdiction packs' });
		await fireEvent.click(screen.getByRole('radio', { name: 'European Union' }));
		const status = screen.getByRole('status');

		locale.set('zh');
		await tick();
		expect(section).toHaveAttribute('lang', 'zh');
		expect(section).toHaveAccessibleName('税务辖区规则包');
		expect(heading).toHaveTextContent('税务辖区规则包');
		expect(screen.getByRole('radio', { name: '欧盟' })).toBeChecked();
		expect(status).toHaveTextContent('欧盟 · 示例修订日期 2026年12月28日');
		expect(screen.getByText('Peppol 电子发票')).toBeVisible();

		locale.set('de');
		await tick();
		expect(section).toHaveAttribute('lang', 'de');
		expect(section).toHaveAccessibleName('Steuerpakete');
		expect(heading).toHaveTextContent('Steuerpakete');
		expect(screen.getByRole('radio', { name: 'Europäische Union' })).toBeChecked();
		expect(status).toHaveTextContent('Europäische Union · Beispielstand 28. Dezember 2026');
		expect(screen.getByText('Mehrwertsteuer (MwSt.)')).toBeVisible();
	});

	it('clears inherited or unreadable entries and recovers when an own entry arrives', async () => {
		const { rerender } = render(JurisdictionPackViewer, { enabled: true });
		const status = screen.getByRole('status');
		expect(screen.getByText('Sales tax')).toBeVisible();

		const inherited = Object.create(baselinePacks) as Partial<typeof baselinePacks>;
		await rerender({ enabled: true, packs: inherited });
		expect(status).toHaveTextContent('United States · Pack missing or invalid');
		expect(screen.queryByText('Sales tax')).toBeNull();
		expect(status.querySelector('time')).toBeNull();

		const packs = {
			US: baselinePacks.US,
			get EU(): never {
				throw new Error('Snapshot unavailable');
			}
		};
		await rerender({ enabled: true, packs });
		expect(screen.getByText('Sales tax')).toBeVisible();
		await fireEvent.click(screen.getByRole('radio', { name: 'European Union' }));
		expect(status).toHaveTextContent('European Union · Pack missing or invalid');
		expect(screen.queryByText('Sales tax')).toBeNull();
		expect(status.querySelector('time')).toBeNull();

		await rerender({ enabled: true, packs: baselinePacks });
		expect(status).toHaveTextContent('European Union · Sample revision');
		expect(screen.getByText('Peppol e-invoicing')).toBeVisible();
	});

	it('hides stale details for invalid or missing snapshots and recovers on replacement', async () => {
		const { rerender } = render(JurisdictionPackViewer, { enabled: true });
		const status = screen.getByRole('status');
		const US = { ...baselinePacks.US, companyId: 'rejected-value' };
		await rerender({ enabled: true, packs: { US } });
		expect(status).toHaveTextContent('United States · Pack missing or invalid');
		expect(screen.queryByText('Sales tax')).toBeNull();
		expect(screen.queryByText(/rejected-value/)).toBeNull();

		await fireEvent.click(screen.getByRole('radio', { name: 'European Union' }));
		expect(status).toHaveTextContent('European Union · Pack missing or invalid');
		expect(screen.queryByText('Peppol e-invoicing')).toBeNull();

		const EU = { ...baselinePacks.EU, revisionDate: '2024-02-29' };
		await rerender({ enabled: true, packs: { EU } });
		expect(status).toHaveTextContent('European Union · Sample revision February 29, 2024');
		expect(screen.getByText('February 29, 2024')).toHaveAttribute('datetime', '2024-02-29');
		expect(screen.getByText('Peppol e-invoicing')).toBeVisible();
	});
});
