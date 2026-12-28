import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createV033OpsCnClient } from '$lib/api/erp/v033OpsCn';
import { httpRequest, ProblemError } from '$lib/http';
import { setLocale } from '$lib/i18n';
import Operations from '../../../../routes/erp/operations/+page.svelte';
import SubscriptionPreview from '../subscriptions/SubscriptionPreview.svelte';
import type { PreviewEvent, SubscriptionSnapshot } from '../subscriptions/subscription';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

const company = { tenantId: '41', companyId: '9007199254740993' };
const identity = { ...company, identityId: 'operator', revoked: false } as const;
const scope = { ...identity, canPreview: true };
const subscription = {
	...identity, subId: '9223372036854775807', status: 'active', cadence: 'monthly',
	anchor: '2028-01-31', periodIndex: 0, currency: 'EUR', priceMinor: 2900n,
	failedPayments: 0, pauseAfter: 2
} satisfies SubscriptionSnapshot & { subId: string };
const data = { enabled: true, scope, subscription };
const send = vi.mocked(httpRequest);
const network = vi.fn<typeof fetch>();
const button = (name: string) => screen.getByRole('button', { name });
const price = () => screen.getByLabelText('New price in minor units');
const effective = () => screen.getByLabelText('Effective date (UTC)');

function preview(overrides: Partial<SubscriptionSnapshot> = {}) {
	const events: PreviewEvent[] = [];
	render(SubscriptionPreview, {
		enabled: true, scope, subscription: { ...subscription, ...overrides },
		onPreview: (event: PreviewEvent) => { events.push(event); }
	});
	return { events, status: screen.getByRole('status') };
}

async function quote(value: string, day: string) {
	await fireEvent.input(price(), { target: { value } });
	await fireEvent.input(effective(), { target: { value: day } });
}

beforeEach(() => {
	setLocale('en');
	send.mockReset();
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('Recurring billing preview (#1973)', () => {
	it('prices successive changes from the last rate and restores the month-end anchor on renewal', async () => {
		const { events, status } = preview({ status: 'draft' });
		expect(status).toHaveTextContent('Draft');
		await fireEvent.click(button('Activate'));
		expect(effective()).toHaveAttribute('max', '2028-02-29');
		await quote('5800', '2028-02-19');
		expect(status).toHaveTextContent('Remaining days · 10 / 29');
		expect(status).toHaveTextContent('Prorated adjustment in minor units · EUR 1,000');
		await fireEvent.click(button('Change price'));
		expect(effective()).toHaveAttribute('min', '2028-02-19');

		await quote('4350', '2028-02-18');
		expect(effective()).toHaveAttribute('aria-invalid', 'true');
		expect(button('Change price')).toBeDisabled();
		await fireEvent.input(effective(), { target: { value: '2028-02-24' } });
		await fireEvent.click(button('Change price'));
		expect(status).toHaveTextContent('Last adjustment in minor units · EUR -250');
		await fireEvent.click(button('Renew'));
		expect(events).toMatchObject([
			{ action: 'activate', next: { status: 'active' } },
			{ action: 'changePrice', proration: {
				priceMinor: 5800n, effectiveOn: '2028-02-19', totalDays: 29, remainingDays: 10, adjustmentMinor: 1000n
			} },
			{ action: 'changePrice', proration: {
				priceMinor: 4350n, effectiveOn: '2028-02-24', totalDays: 29, remainingDays: 5, adjustmentMinor: -250n
			} },
			{ action: 'renew', next: {
				periodIndex: 1, periodStart: '2028-02-29', periodEnd: '2028-03-31',
				priceSince: '2028-02-29', priceMinor: 4350n
			} }
		]);
		expect(price()).toHaveValue('4350');
		expect(effective()).toHaveValue('2028-02-29');
		expect(effective()).toHaveAttribute('max', '2028-03-31');
		expect(status).not.toHaveTextContent(/adjustment/i);
		expect(send).not.toHaveBeenCalled();
	});

	it('rounds a half-year credit once and applies a leap-day price only to the next year', async () => {
		const { events, status } = preview({
			cadence: 'yearly', anchor: '2028-02-29', periodIndex: 3, priceMinor: 12_000n
		});
		await quote('11499', '2031-08-30');
		expect(status).toHaveTextContent('Remaining days · 183 / 366');
		await fireEvent.click(button('Change price'));
		expect(status).toHaveTextContent('Last adjustment in minor units · EUR -251');

		await quote('9007199254740993', '2032-02-29');
		expect(status).toHaveTextContent('Prorated adjustment in minor units · EUR 0');
		await fireEvent.click(button('Change price'));
		await fireEvent.click(button('Renew'));
		expect(events).toMatchObject([
			{ action: 'changePrice', proration: { adjustmentMinor: -251n } },
			{ action: 'changePrice', proration: { remainingDays: 0, totalDays: 366, adjustmentMinor: 0n } },
			{ action: 'renew', next: {
				periodIndex: 4, periodStart: '2032-02-29', periodEnd: '2033-02-28',
				priceSince: '2032-02-29', priceMinor: 9007199254740993n
			} }
		]);
		expect(price()).toHaveValue('9007199254740993');
		expect(send).not.toHaveBeenCalled();
	});

	it('carries a missed payment through renewal and distinguishes a manual pause from a hold', async () => {
		const { events, status } = preview();
		await fireEvent.click(button('Simulate failed payment'));
		await fireEvent.click(button('Pause'));
		expect(button('Resume')).toBeEnabled();
		await fireEvent.click(button('Resume'));
		await fireEvent.click(button('Renew'));
		expect(status).toHaveTextContent('1 / 2');
		await fireEvent.click(button('Simulate failed payment'));
		expect(status).toHaveTextContent('Billing is paused');
		expect(button('Resume')).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Renew' })).toBeNull();
		await fireEvent.click(button('Cancel subscription'));
		expect(status).toHaveTextContent('Cancelled');
		expect(screen.getAllByRole('button')).toEqual([button('Reset preview')]);
		await fireEvent.click(button('Reset preview'));
		expect(status).toHaveTextContent('0 / 2');
		expect(effective()).toHaveValue(subscription.anchor);
		expect(events.map(({ action, next }) => [action, next.status, next.failedPayments])).toEqual([
			['fail', 'active', 1], ['pause', 'paused', 1], ['resume', 'active', 1],
			['renew', 'active', 1], ['fail', 'paused', 2], ['cancel', 'cancelled', 2]
		]);
		expect(send).not.toHaveBeenCalled();
	});
});

// Supply fixture routes at the same boundary as the operations host.
const liveClient = createV033OpsCnClient({
	erp_bom_edge_add: '/api/fixtures/bom',
	erp_expense_claim_submit: '/api/fixtures/submit',
	erp_expense_claim_approve: '/api/fixtures/approve',
	erp_timesheet_log: '/api/fixtures/time',
	erp_jurisdiction_pack_activate: '/api/fixtures/pack',
	erp_bank_statement_import: '/api/fixtures/bank',
	erp_subscription_transition: '/api/fixtures/subscription',
	erp_cn_einvoice_issue: '/api/fixtures/invoice',
	erp_cn_seal_record: '/api/fixtures/seal'
});

describe('Live subscription transitions (#1973)', () => {
	it('requires a settled host snapshot even after a successful simulated recovery', async () => {
		const held = { ...data, subscription: { ...subscription, failedPayments: 2 } };
		const { container, rerender } = render(Operations, { props: { data: held } });
		expect(button('Resume')).toBeDisabled();
		await fireEvent.click(button('Settle balance'));
		expect(button('Resume')).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Renew' })).toBeNull();
		await fireEvent.click(button('Resume'));
		expect(button('Renew')).toBeEnabled();

		await rerender({ data: { ...held, liveClient } });
		expect(screen.getByText(/Live changes are unavailable/)).toBeVisible();
		expect(container).not.toHaveTextContent(subscription.subId);
		expect(screen.queryByRole('button')).toBeNull();
		expect(send).not.toHaveBeenCalled();

		await rerender({ data: { ...data, liveClient, subscription: { ...subscription, status: 'paused' } } });
		send.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await fireEvent.click(button('Resume subscription'));
		expect(await screen.findByText('Subscription updated.')).toBeVisible();
		expect(button('Resume subscription')).toBeDisabled();
		expect(send).toHaveBeenCalledExactlyOnceWith('/api/fixtures/subscription', expect.objectContaining({
			method: 'POST', cache: 'no-store',
			headers: expect.objectContaining({ 'X-Tenant-Id': '41', 'X-Company-Id': '9007199254740993' }),
			body: JSON.stringify({ ...company, subId: subscription.subId, state: 'active' })
		}));
	});

	it('keeps an accepted pause unconfirmed and withdraws the target on a denied retry', async () => {
		const { container } = render(Operations, { props: { data: { ...data, liveClient } } });
		expect(container).toHaveTextContent(subscription.subId);
		// A valid unit body isolates the 202 check from JSON decoding failures.
		send.mockResolvedValueOnce(Response.json(null, { status: 202 }))
			.mockRejectedValueOnce(new ProblemError({ status: 403, code: 'Forbidden', detail: 'Billing restricted' }));
		await fireEvent.click(button('Pause subscription'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not confirm the change');
		expect(button('Pause subscription')).toBeEnabled();
		await fireEvent.click(button('Pause subscription'));
		expect(await screen.findByText(/Live changes are unavailable/)).toBeVisible();
		expect(container).not.toHaveTextContent(subscription.subId);
		expect(container).not.toHaveTextContent(/Billing restricted|Subscription updated/);
		expect(screen.queryByRole('button')).toBeNull();
		const body = JSON.stringify({ ...company, subId: subscription.subId, state: 'paused' });
		expect(send.mock.calls.map(([, options]) => options?.body)).toEqual([body, body]);
	});
});
