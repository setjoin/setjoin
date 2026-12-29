import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const company = { tenantId: 'tenant-a', companyId: 'company-a' };
const record = { ...company, recordId: 'order-7', access: 'granted' } as const;
const identity = { ...company, identityId: 'user-a', revoked: false } as const;
const scopeKey = 'session-a';
const data = {
	enabled: true,
	record,
	references: (['Calendar', 'Chat', 'Approvals'] as const).map((app) => ({
		...record, app, itemId: app, label: `Order review in ${app}`,
		updatedAt: '2026-12-01T09:00:00Z', linked: true
	})),
	scope: { ...identity, canPreview: true },
	subscription: {
		...identity, status: 'draft', cadence: 'monthly', anchor: '2026-12-01', periodIndex: 0,
		currency: 'EUR', priceMinor: 1000n, failedPayments: 0, pauseAfter: 2
	},
	scopeKey,
	snapshot: { scopeKey, tickets: [], slots: [] }
} as const;

const request = vi.fn<typeof fetch>();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', request.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(request).not.toHaveBeenCalled();
});

function expectEmpty(container: Element) {
	expect(container.childElementCount).toBe(0);
	expect(container.textContent).toBe('');
}

describe('ERP operations', () => {
	it('renders nothing by default or without an explicit boolean opt-in', async () => {
		const { container, rerender } = render(Page, { props: {} });
		expectEmpty(container);
		await rerender({ data: { ...data, enabled: 'true' as unknown as boolean } });
		expectEmpty(container);
	});

	it('shows the enabled previews only while their scoped data is available', async () => {
		const { rerender } = render(Page, { props: { data } });
		expect(screen.getByRole('heading', { level: 1, name: 'ERP operations' })).toBeVisible();
		const panel = screen.getByRole('region', { name: 'Suite references' });
		for (const reference of data.references) {
			expect(panel).toHaveTextContent(reference.label);
		}
		expect(screen.getByRole('region', { name: 'Subscription preview' })).toHaveTextContent('Draft');
		expect(screen.getByRole('region', { name: 'Helpdesk SLA deadlines' }))
			.toHaveTextContent('There are no open tickets.');
		expect(screen.getByRole('region', { name: 'Field service calendar' }))
			.toHaveTextContent('There are no Calendar slots.');

		await rerender({ data: { enabled: true } });
		expect(screen.queryByText(/Order review in/)).toBeNull();
		expect(screen.queryByRole('region', { name: 'Subscription preview' })).toBeNull();
		expect(screen.queryByRole('region', { name: 'Field service calendar' })).toBeNull();
		expect(screen.getByText(/The schedule is unavailable/)).toBeVisible();
	});

	it.each(['tenantId', 'companyId'] as const)('hides retained suite references when %s changes locally', async key => {
		const { rerender } = render(Page, { props: { data } });
		expect(screen.getByRole('region', { name: 'Suite references' })).toHaveTextContent(data.references[0].label);
		await rerender({ data: {
			...data, scope: { ...data.scope, [key]: 'other' }, subscription: { ...data.subscription, [key]: 'other' }
		} });
		expect(screen.queryByText(/Order review in/)).toBeNull();
		expect(screen.getByRole('region', { name: 'Subscription preview' })).toHaveTextContent('Draft');
	});

	it('withdraws retained suite references on revocation even when company IDs still match', async () => {
		const { container, rerender } = render(Page, { props: { data } });
		expect(container).toHaveTextContent(data.references[0].label);
		await rerender({ data: { ...data, scope: { ...data.scope, revoked: true } } });
		expect(container).not.toHaveTextContent(/Order review in/);
		expect(screen.queryByRole('region', { name: 'Suite references' })).toBeNull();
		await rerender({ data });
		expect(container).toHaveTextContent(data.references[0].label);
	});

	it('does not restore mismatched references when the host drops company scope', async () => {
		const standalone = { enabled: true, record, references: data.references };
		const { container, rerender } = render(Page, { props: { data: standalone } });
		expect(container).toHaveTextContent(data.references[0].label);
		await rerender({ data: { ...standalone, scope: { ...data.scope, companyId: 'company-b' } } });
		expect(container).not.toHaveTextContent(/Order review in/);
		await rerender({ data: standalone });
		expect(container).not.toHaveTextContent(/Order review in/);
		await rerender({ data });
		expect(container).toHaveTextContent(data.references[0].label);
	});

	it('clears the page and discards local changes when switched off', async () => {
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(screen.getByRole('button', { name: 'Activate' }));
		expect(screen.getByRole('button', { name: 'Pause' })).toBeVisible();
		await rerender({ data: { ...data, enabled: false } });
		expectEmpty(container);
		await rerender({ data });
		expect(screen.getByRole('button', { name: 'Activate' })).toBeVisible();
	});
});
