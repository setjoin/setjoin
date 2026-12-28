import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { TradeError, type createV032TradeClient, type StockMovePostRequest } from '$lib/api/erp/v032Trade';
import { scope, snapshot } from '$lib/components/erp/warehouses/fixtures';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

const network = vi.fn<typeof fetch>();
const request = {
	tenantId: '12', companyId: '34', productId: '9007199254740993', warehouseId: '56',
	lotId: null, moveKind: 'receipt', qtyMilli: 1250n, unitCostMinor: 50, referenceKey: 'IN-42'
} satisfies StockMovePostRequest;
const actorId = 'keeper';
const identityId = 'session-a';
const moveGrant = { actorId, companyId: request.companyId, canPost: true, revoked: false };
const liveMove = { actorId, identityId, request, idempotencyKey: 'inventory-42' };
const action = { name: 'Post stock move' };

function inventory() {
	const stockMovePost = vi.fn<ReturnType<typeof createV032TradeClient>['stockMovePost']>();
	return {
		enabled: true, activeTenantId: request.tenantId, activeCompanyId: request.companyId,
		actorId, identityId, moveGrant, liveMove, liveClient: { stockMovePost }
	};
}

function inherited<T extends object>(source: T, key: keyof T, get: () => unknown): T {
	const copy = { ...source };
	Reflect.deleteProperty(copy, key);
	Object.setPrototypeOf(copy, Object.defineProperty({}, key, { get }));
	return copy;
}

function refresh(data: ReturnType<typeof inventory>) {
	return {
		...data, moveGrant: { ...data.moveGrant },
		liveMove: { ...data.liveMove, request: { ...data.liveMove.request } }
	};
}

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('inventory live stock moves', () => {
	it('stays empty and never dispatches without an explicit opt-in, even with a prepared move', async () => {
		const data = inventory();
		const { container, rerender } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		for (const enabled of [undefined, false, 1, 'true']) {
			// Include malformed host flags at the route boundary.
			await rerender({ data: { ...data, enabled: enabled as boolean | undefined } });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		}
		expect(data.liveClient.stockMovePost).not.toHaveBeenCalled();
	});

	it('requires an own data flag and never invokes inherited or own accessors to opt in', async () => {
		const data = inventory();
		const enable = vi.fn(() => true);
		const throwing = vi.fn(() => { throw new Error('Unexpected host read'); });
		const { container, rerender } = render(Page, { props: { data } });
		expect(screen.getByRole('button', action)).toBeEnabled();
		for (const input of [
			inherited(data, 'enabled', enable),
			inherited(data, 'enabled', throwing),
			Object.defineProperty({ ...data }, 'enabled', { get: enable }),
			inherited({ ...data, enabled: false }, 'liveClient', throwing)
		]) {
			await rerender({ data: input });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		}
		expect(enable).not.toHaveBeenCalled();
		expect(throwing).not.toHaveBeenCalled();
		expect(data.liveClient.stockMovePost).not.toHaveBeenCalled();
	});

	it('ignores inherited client, scope, grant and command fields while enabled', async () => {
		const data = inventory();
		const read = vi.fn(() => { throw new Error('Unexpected inherited read'); });
		const { container, rerender } = render(Page, { props: { data } });
		expect(screen.getByRole('button', action)).toBeEnabled();
		for (const input of [
			inherited(data, 'liveClient', read), inherited(data, 'liveMove', read),
			inherited(data, 'activeCompanyId', read), inherited(data, 'activeTenantId', read),
			inherited(data, 'actorId', read), inherited(data, 'identityId', read),
			inherited(data, 'moveGrant', read),
			{ ...data, liveClient: inherited(data.liveClient, 'stockMovePost', read) },
			{ ...data, moveGrant: inherited(moveGrant, 'canPost', read) },
			{ ...data, liveMove: inherited(liveMove, 'request', read) },
			{ ...data, liveMove: { ...liveMove, request: inherited(request, 'companyId', read) } }
		]) {
			await rerender({ data: input });
			expect(screen.queryByRole('button', action)).toBeNull();
			expect(container).not.toHaveTextContent('IN-42');
		}
		expect(read).not.toHaveBeenCalled();
		expect(data.liveClient.stockMovePost).not.toHaveBeenCalled();
	});

	it('reads only own warehouse scope and snapshot fields for the local preview', async () => {
		const data = {
			enabled: true, activeCompanyId: scope.companyId, actorId: scope.actorId, warehouseScope: scope, snapshot
		};
		const read = vi.fn(() => { throw new Error('Unexpected warehouse read'); });
		const { container, rerender } = render(Page, { props: { data } });
		expect(container).toHaveTextContent('Central');
		for (const input of [
			inherited(data, 'warehouseScope', read), inherited(data, 'snapshot', read),
			{ ...data, warehouseScope: inherited(scope, 'actorId', read) },
			{ ...data, snapshot: inherited(snapshot, 'warehouses', read) }
		]) {
			await rerender({ data: input });
			expect(container).not.toHaveTextContent('Central');
		}
		expect(read).not.toHaveBeenCalled();
	});

	it('posts only on click, preserves exact fields and retries an unconfirmed move with its original key', async () => {
		const data = inventory();
		const pending = Promise.withResolvers<string>();
		const post = data.liveClient.stockMovePost
			.mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce('9223372036854775807');
		const { container, rerender } = render(Page, { props: { data } });
		const button = screen.getByRole('button', action);
		expect(post).not.toHaveBeenCalled();
		await fireEvent.click(button);
		expect(screen.getByText('Posting stock move…')).toBeVisible();
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(post).toHaveBeenCalledTimes(1);
		const [payload, options] = post.mock.calls[0];
		expect(payload).toStrictEqual(request);
		expect(options.enabled).toBe(true);
		expect(options.idempotencyKey).toBe(liveMove.idempotencyKey);
		expect(options.signal?.aborted).toBe(false);
		expect(options.stillCurrent()).toBe(true);

		pending.reject(new Error('internal failure detail'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not confirm the stock move');
		expect(container).not.toHaveTextContent(/internal failure detail|Move posted/);
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(post).toHaveBeenNthCalledWith(2, request, expect.objectContaining({
			idempotencyKey: liveMove.idempotencyKey
		}));
		expect(await screen.findByText('Move posted. 9223372036854775807')).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(button).toBeDisabled();

		await rerender({ data: { ...data, moveGrant: { ...moveGrant, revoked: true } } });
		expect(container).not.toHaveTextContent(/IN-42|Move posted|9223372036854775807/);
		expect(screen.queryByRole('button', action)).toBeNull();
	});

	it('keeps a denied move unavailable across an equivalent command refresh', async () => {
		const data = inventory();
		const post = data.liveClient.stockMovePost.mockRejectedValueOnce(new TradeError({ status: 403 }));
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(screen.getByRole('button', action));
		expect(await screen.findByText(/We could not verify your company access/)).toBeVisible();
		await rerender({ data: refresh(data) });
		expect(container).toHaveTextContent('We could not verify your company access.');
		expect(container).not.toHaveTextContent('IN-42');
		expect(screen.queryByRole('button', action)).toBeNull();
		expect(post.mock.calls[0][1].stillCurrent()).toBe(false);
		expect(post).toHaveBeenCalledTimes(1);
	});

	it('keeps the pending request and posted receipt locked across equivalent refreshes', async () => {
		const data = inventory();
		const pending = Promise.withResolvers<string>();
		const post = data.liveClient.stockMovePost.mockReturnValueOnce(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(screen.getByRole('button', action));
		const [, options] = post.mock.calls[0];

		await rerender({ data: { ...refresh(data), liveClient: { ...data.liveClient } } });
		expect(options.signal?.aborted).toBe(false);
		expect(options.stillCurrent()).toBe(true);
		expect(screen.getByText('Posting stock move…')).toBeVisible();
		expect(screen.getByRole('button', action)).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', action));
		expect(post).toHaveBeenCalledTimes(1);

		pending.resolve('81234');
		expect(await screen.findByText('Move posted. 81234')).toBeVisible();
		await rerender({ data: refresh(data) });
		expect(screen.getByText('Move posted. 81234')).toBeVisible();
		expect(screen.getByRole('button', action)).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', action));
		expect(post).toHaveBeenCalledTimes(1);

		await rerender({ data: { ...data, liveMove: { ...liveMove, request: { ...request, qtyMilli: 1251n } } } });
		expect(options.signal?.aborted).toBe(true);
		expect(container).not.toHaveTextContent('Move posted. 81234');
		expect(screen.getByRole('button', action)).toBeEnabled();
	});

	it.each([
		{ activeCompanyId: '78' }, { activeTenantId: '90' }, { identityId: 'session-b' },
		{ actorId: 'another-keeper' }, { moveGrant: { ...moveGrant, revoked: true } },
		{ moveGrant: { ...moveGrant, canPost: false } }
	])('invalidates pending work on %j and rejects late success after access returns', async change => {
		const data = inventory();
		const pending = Promise.withResolvers<string>();
		const post = data.liveClient.stockMovePost.mockReturnValueOnce(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(screen.getByRole('button', action));
		const [, options] = post.mock.calls[0];
		await rerender({ data: { ...data, ...change } });
		expect(options.signal?.aborted).toBe(true);
		expect(options.stillCurrent()).toBe(false);
		expect(container).not.toHaveTextContent(/IN-42|Posting stock move/);
		expect(container).toHaveTextContent('We could not verify your company access.');
		expect(screen.queryByRole('button', action)).toBeNull();

		await rerender({ data });
		expect(options.stillCurrent()).toBe(false);
		pending.resolve('81234');
		await tick();
		expect(container).not.toHaveTextContent(/Move posted|81234/);
		expect(screen.getByRole('button', action)).toBeEnabled();
		expect(post).toHaveBeenCalledTimes(1);
	});

	it('ignores a late failure after disabling and treats a current denial as lost access', async () => {
		const data = inventory();
		const pending = Promise.withResolvers<string>();
		const post = data.liveClient.stockMovePost.mockReturnValueOnce(pending.promise)
			.mockRejectedValueOnce(new TradeError({ status: 403 }));
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(screen.getByRole('button', action));
		await rerender({ data: { ...data, enabled: false } });
		expect(container.childElementCount).toBe(0);
		expect(post.mock.calls[0][1].stillCurrent()).toBe(false);
		await rerender({ data });
		pending.reject(new Error('late failure'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		await fireEvent.click(screen.getByRole('button', action));
		expect(await screen.findByText(/We could not verify your company access/)).toBeVisible();
		expect(post.mock.calls[1][1].stillCurrent()).toBe(false);
		expect(screen.queryByRole('button', action)).toBeNull();
		expect(container).not.toHaveTextContent('IN-42');
	});

	it('keeps scoped warehouse records and the local ledger available without a client', async () => {
		const { actorId, companyId } = scope;
		const data = {
			enabled: true, activeCompanyId: companyId, actorId, warehouseScope: scope, snapshot,
			moveGrant: { ...moveGrant, companyId, actorId }
		};
		const { container, rerender } = render(Page, { props: { data } });
		expect(container).toHaveTextContent('Central');
		expect(screen.getByRole('textbox', { name: 'Move reference' })).toBeEnabled();
		expect(screen.queryByRole('button', action)).toBeNull();
		await rerender({ data: { ...data, activeTenantId: 'another-tenant' } });
		expect(container).not.toHaveTextContent('Central');
		await rerender({ data: { ...data, activeCompanyId: 'another-company' } });
		expect(container).not.toHaveTextContent('Central');
		expect(screen.queryByRole('textbox', { name: 'Move reference' })).toBeNull();
	});
});
