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
