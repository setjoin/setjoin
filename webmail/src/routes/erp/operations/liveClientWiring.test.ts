import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	V033ProblemError, type createV033OpsCnClient, type SubscriptionTransitionRequest
} from '$lib/api/erp/v033OpsCn';
import { ProblemError } from '$lib/http';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const subscriptionTransition = vi.fn<ReturnType<typeof createV033OpsCnClient>['subscriptionTransition']>();
const liveClient = { subscriptionTransition };
const identity = { tenantId: '1', companyId: '2', identityId: 'actor-a', revoked: false } as const;
const scope = { ...identity, canPreview: true };
const subscription = {
	...identity, subId: '9007199254740993', status: 'active', cadence: 'monthly',
	anchor: '2026-12-01', periodIndex: 0, currency: 'EUR', priceMinor: 1000n,
	failedPayments: 0, pauseAfter: 2
} as const;
const scopeKey = 'session-a';
const snapshot = { scopeKey, tickets: [], slots: [] };
const data = { enabled: true, liveClient, scope, subscription, scopeKey, snapshot };
const pause = () => screen.getByRole('button', { name: 'Pause subscription' });
const network = vi.fn<typeof fetch>();

function expectEmpty(container: Element) {
	expect(container.childElementCount).toBe(0);
	expect(container.textContent).toBe('');
}

beforeEach(() => {
	setLocale('en');
	subscriptionTransition.mockReset();
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('ERP operations live subscription', () => {
	it('renders nothing and never dispatches without literal opt-in, even with a client', async () => {
		const { container, rerender } = render(Page, { props: {} });
		expectEmpty(container);
		for (const enabled of [undefined, false, 'true', 1]) {
			await rerender({ data: { ...data, enabled: enabled as boolean } });
			expectEmpty(container);
		}
		expect(subscriptionTransition).not.toHaveBeenCalled();
	});

	it('ignores inherited opt-ins and never invokes enabled getters', async () => {
		const throwing = vi.fn(() => { throw new Error('Unexpected enabled read'); });
		const returnsTrue = vi.fn(() => true);
		const inputs = { liveClient, scope, subscription, scopeKey, snapshot };
		const inherited = (prototype: object) =>
			Object.create(prototype, Object.getOwnPropertyDescriptors(inputs));
		const { container, rerender } = render(Page, {
			props: { data: inherited(Object.defineProperty({}, 'enabled', { get: throwing })) }
		});
		expectEmpty(container);
		await rerender({ data: inherited({ enabled: true }) });
		expectEmpty(container);
		await rerender({ data: inherited(Object.defineProperty({}, 'enabled', { get: returnsTrue })) });
		expectEmpty(container);
		await rerender({ data: Object.defineProperty({ ...data }, 'enabled', { get: returnsTrue }) });
		expectEmpty(container);
		expect(throwing).not.toHaveBeenCalled();
		expect(returnsTrue).not.toHaveBeenCalled();
		expect(subscriptionTransition).not.toHaveBeenCalled();
	});

	it('ignores inherited client and preview inputs even after explicit opt-in', async () => {
		const read = vi.fn(() => { throw new Error('Unexpected inherited input read'); });
		const prototype = {};
		for (const key of ['liveClient', 'scope', 'subscription', 'record', 'references', 'scopeKey', 'snapshot']) {
			Object.defineProperty(prototype, key, { get: read });
		}
		const { container, rerender } = render(Page, { props: { data: Object.create(prototype) } });
		expectEmpty(container);
		await rerender({ data: Object.create(prototype, { enabled: { value: true } }) });
		expect(screen.getByRole('heading', { name: 'ERP operations' })).toBeVisible();
		expect(screen.getByText(/The schedule is unavailable/)).toBeVisible();
		const client = Object.create(Object.defineProperty({}, 'subscriptionTransition', { get: read }));
		await rerender({ data: { ...data, liveClient: client } });
		expect(screen.getByText(/Live changes are unavailable/)).toBeVisible();
		expect(container).not.toHaveTextContent(subscription.subId);
		expect(screen.queryByRole('button')).toBeNull();
		expect(read).not.toHaveBeenCalled();
		expect(subscriptionTransition).not.toHaveBeenCalled();
	});

	it('rejects nested grant getters before checking or displaying the subscription', async () => {
		const read = vi.fn(() => { throw new Error('Unexpected grant read'); });
		const record = { ...identity, access: 'granted', recordId: 'order-1' } as const;
		const inherited = Object.create(Object.defineProperty({}, 'access', { get: read }));
		Object.assign(inherited, identity, { recordId: record.recordId });
		const { container, rerender } = render(Page, { props: { data } });
		expect(pause()).toBeEnabled();
		for (const change of [
			{ subscription: Object.defineProperty({ ...subscription }, 'revoked', { get: read }) },
			{ scope: Object.defineProperty({ ...scope }, 'companyId', { get: read }), record },
			{ record: inherited }
		]) {
			await rerender({ data: { ...data, ...change } });
			expect(screen.getByText(/Live changes are unavailable/)).toBeVisible();
			expect(container).not.toHaveTextContent(subscription.subId);
			expect(screen.queryByRole('button')).toBeNull();
		}
		expect(read).not.toHaveBeenCalled();
		expect(subscriptionTransition).not.toHaveBeenCalled();
	});

	it('withholds a transition when both records agree on an out-of-range tenant ID', () => {
		const tenantId = '9223372036854775808';
		const { container } = render(Page, { props: { data: {
			...data, scope: { ...scope, tenantId }, subscription: { ...subscription, tenantId }
		} } });
		expect(container).not.toHaveTextContent(subscription.subId);
		expect(screen.queryByRole('button')).toBeNull();
		expect(subscriptionTransition).not.toHaveBeenCalled();
	});

	it('withholds a non-string subscription ID before building the request context', () => {
		const row = { ...subscription };
		Reflect.set(row, 'subId', 42n);
		render(Page, { props: { data: { ...data, subscription: row } } });
		expect(screen.getByText(/Live changes are unavailable/)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(subscriptionTransition).not.toHaveBeenCalled();
	});

	it('rejects a non-string scope key before serializing the live context', () => {
		const host = { ...data };
		Reflect.set(host, 'scopeKey', 42n);
		const { container } = render(Page, { props: { data: host } });
		expect(screen.getByText(/Live changes are unavailable/)).toBeVisible();
		expect(container).not.toHaveTextContent(subscription.subId);
		expect(screen.queryByRole('button')).toBeNull();
		expect(subscriptionTransition).not.toHaveBeenCalled();
	});

	it('withholds subscription details if the client method is not callable', () => {
		const client = { ...liveClient };
		Reflect.set(client, 'subscriptionTransition', { call: subscriptionTransition });
		const { container } = render(Page, { props: { data: { ...data, liveClient: client } } });
		expect(screen.getByText(/Live changes are unavailable/)).toBeVisible();
		expect(container).not.toHaveTextContent(subscription.subId);
		expect(screen.queryByRole('button')).toBeNull();
		expect(subscriptionTransition).not.toHaveBeenCalled();
	});

	it('dispatches only the scoped DTO on click and waits for confirmation across refreshes', async () => {
		const pending = Promise.withResolvers<null>();
		subscriptionTransition.mockReturnValueOnce(pending.promise);
		const { rerender } = render(Page, { props: { data } });
		expect(subscriptionTransition).not.toHaveBeenCalled();
		await fireEvent.click(pause());
		const expected: SubscriptionTransitionRequest = {
			tenantId: '1', companyId: '2', subId: subscription.subId, state: 'paused'
		};
		const [request, options] = subscriptionTransition.mock.calls[0];
		expect(request).toStrictEqual(expected);
		expect(options?.enabled).toBe(true);
		expect(options?.signal?.aborted).toBe(false);
		expect(options?.stillCurrent?.()).toBe(true);
		await rerender({ data: { ...data, subscription: { ...subscription } } });
		expect(screen.getByText('Updating subscription…')).toBeVisible();
		expect(pause()).toBeDisabled();
		await fireEvent.click(pause());
		expect(subscriptionTransition).toHaveBeenCalledTimes(1);
		pending.resolve(null);
		expect(await screen.findByText('Subscription updated.')).toBeVisible();
		expect(pause()).toBeDisabled();
		await rerender({ data: { ...data, subscription: { ...subscription, status: 'paused' } } });
		expect(screen.queryByText('Subscription updated.')).toBeNull();
		subscriptionTransition.mockResolvedValueOnce(null);
		await fireEvent.click(screen.getByRole('button', { name: 'Resume subscription' }));
		expect(subscriptionTransition.mock.calls[1][0]).toStrictEqual({ ...expected, state: 'active' });
	});

	it('reports an unconfirmed result safely and allows a retry', async () => {
		subscriptionTransition.mockRejectedValueOnce(new Error('internal detail')).mockResolvedValueOnce(null);
		const { container } = render(Page, { props: { data } });
		await fireEvent.click(pause());
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not confirm the change');
		expect(container).not.toHaveTextContent('internal detail');
		await fireEvent.click(pause());
		expect(await screen.findByText('Subscription updated.')).toBeVisible();
		expect(subscriptionTransition).toHaveBeenCalledTimes(2);
	});

	it.each([
		{ source: 'V033', status: 401 },
		{ source: 'V033', status: 403 },
		{ source: 'transport', status: 401 },
		{ source: 'transport', status: 403 }
	])('withdraws the subscription and prevents retries after $source $status', async ({ source, status }) => {
		const denial = source === 'V033'
			? new V033ProblemError(new ProblemError({ status, code: 'denied', detail: 'internal detail' }))
			: Object.assign(new Error('internal detail'), { status });
		subscriptionTransition.mockRejectedValueOnce(denial);
		const { container, rerender } = render(Page, { props: { data } });
		expect(container).toHaveTextContent(subscription.subId);
		await fireEvent.click(pause());
		expect(await screen.findByText(/Live changes are unavailable/)).toBeVisible();
		const options = subscriptionTransition.mock.calls[0][1];
		expect(options?.signal?.aborted).toBe(true);
		expect(options?.stillCurrent?.()).toBe(false);
		expect(container).not.toHaveTextContent(subscription.subId);
		expect(container).not.toHaveTextContent('internal detail');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ data: { ...data, subscription: { ...subscription } } });
		expect(container).not.toHaveTextContent(subscription.subId);
		expect(screen.queryByRole('button')).toBeNull();
		const replacement = { subscriptionTransition: vi.fn<ReturnType<typeof createV033OpsCnClient>['subscriptionTransition']>() };
		await rerender({ data: { ...data, liveClient: replacement } });
		expect(container).not.toHaveTextContent(subscription.subId);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ data: { ...data, liveClient: replacement, scopeKey: 'session-b' } });
		expect(pause()).toBeEnabled();
		expect(replacement.subscriptionTransition).not.toHaveBeenCalled();
		expect(subscriptionTransition).toHaveBeenCalledTimes(1);
	});

	it('rejects late success and failure across a company switch and restored access', async () => {
		const first = Promise.withResolvers<null>();
		const second = Promise.withResolvers<null>();
		subscriptionTransition.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(pause());
		const other = { ...scope, companyId: '3' };
		await rerender({ data: { ...data, scope: other } });
		expect(container).not.toHaveTextContent(subscription.subId);
		expect(container).not.toHaveTextContent('Updating subscription');
		expect(screen.queryByRole('button')).toBeNull();
		const previous = subscriptionTransition.mock.calls[0][1];
		expect(previous?.signal?.aborted).toBe(true);
		expect(previous?.stillCurrent?.()).toBe(false);

		const next = { ...data, scope: other, subscription: { ...subscription, companyId: '3', subId: '8' } };
		await rerender({ data: next });
		await fireEvent.click(pause());
		expect(subscriptionTransition.mock.calls[1][0]).toMatchObject({ companyId: '3', subId: '8' });
		first.resolve(null);
		await tick();
		expect(screen.getByText('Updating subscription…')).toBeVisible();
		await rerender({ data: { ...next, scope: { ...other, revoked: true } } });
		expect(screen.getByText(/Live changes are unavailable/)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ data: next });
		expect(subscriptionTransition.mock.calls[1][1]?.stillCurrent?.()).toBe(false);
		second.reject(new Error('late failure'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(pause()).toBeEnabled();
	});

	it('aborts a pending transition when the same host withdraws its scope', async () => {
		const { proxy } = await vi.importActual<{ proxy<T extends object>(value: T): T }>('svelte/internal/client');
		const host = proxy({ ...data });
		const pending = Promise.withResolvers<null>();
		subscriptionTransition.mockReturnValueOnce(pending.promise);
		const { container } = render(Page, { props: { data: host } });
		await fireEvent.click(pause());
		const options = subscriptionTransition.mock.calls[0][1];
		expect(options?.stillCurrent?.()).toBe(true);
		Object.assign(host, { scope: { ...scope, revoked: true } });
		await tick();
		expect(options?.signal?.aborted).toBe(true);
		expect(options?.stillCurrent?.()).toBe(false);
		expect(container).not.toHaveTextContent(subscription.subId);
		pending.resolve(null);
		await tick();
		expect(screen.getByText(/Live changes are unavailable/)).toBeVisible();
		expect(container).not.toHaveTextContent('Subscription updated.');
		expect(subscriptionTransition).toHaveBeenCalledTimes(1);
	});

	it('cancels on disable and ignores the old result after re-enabling the same company', async () => {
		const pending = Promise.withResolvers<null>();
		subscriptionTransition.mockReturnValueOnce(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(pause());
		await rerender({ data: { ...data, enabled: false } });
		expectEmpty(container);
		await rerender({ data });
		expect(subscriptionTransition.mock.calls[0][1]?.signal?.aborted).toBe(true);
		pending.resolve(null);
		await tick();
		expect(pause()).toBeEnabled();
		expect(container).not.toHaveTextContent('Subscription updated.');
		expect(subscriptionTransition).toHaveBeenCalledTimes(1);
	});

	it('keeps the helpdesk snapshot and local subscription simulation without a client', async () => {
		render(Page, { props: { data: { enabled: true, scope, subscription, scopeKey, snapshot } } });
		expect(screen.getByRole('region', { name: 'Helpdesk SLA deadlines' }))
			.toHaveTextContent('There are no open tickets.');
		await fireEvent.click(screen.getByRole('button', { name: 'Pause' }));
		expect(screen.getByRole('button', { name: 'Resume' })).toBeVisible();
		expect(subscriptionTransition).not.toHaveBeenCalled();
	});
});
