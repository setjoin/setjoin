import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	AccountingError, type createV031AccountingClient, type FiscalPeriodTransitionRequest
} from '$lib/api/erp/v031Accounting';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

type Client = ReturnType<typeof createV031AccountingClient>;
const fiscalPeriodTransition = vi.fn<Client['fiscalPeriodTransition']>();
const liveClient = { fiscalPeriodTransition };
const network = vi.fn<typeof fetch>();

function scoped(companyId = '9007199254740993', periodId = '41') {
	const tenantId = '9007199254740992';
	const actorId = 'reviewer';
	return {
		enabled: true, tenantId, activeCompanyId: companyId, actorId,
		membership: { companyId, actorId, revoked: false },
		snapshot: {
			tenantId, actorId,
			period: { companyId, id: periodId, start: '2026-04-01', end: '2026-04-30', state: 'open' as const }
		}
	};
}

const data = { ...scoped(), liveClient };
const start = () => screen.getByRole('button', { name: 'Start closing' });

function withInheritedGetter<T extends object>(source: T, key: keyof T, get: () => unknown): T {
	const fields = Object.getOwnPropertyDescriptors(source);
	Reflect.deleteProperty(fields, key);
	return Object.create(Object.defineProperty({}, key, { get }), fields);
}

beforeEach(() => {
	setLocale('en');
	fiscalPeriodTransition.mockReset();
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('Accounting live client', () => {
	it('stays empty and makes no calls without a literal opt-in, even with a client', async () => {
		const { container, rerender } = render(Page, { props: {} });
		expect(container.childElementCount).toBe(0);
		for (const enabled of [undefined, false, 1, 'true']) {
			await rerender({ data: { ...data, enabled } });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		}
		expect(fiscalPeriodTransition).not.toHaveBeenCalled();
	});

	it('never evaluates inherited or accessor opt-ins, even with a usable snapshot and client', async () => {
		const optIn = vi.fn(() => true);
		const throwing = vi.fn(() => { throw new Error('Unexpected property read'); });
		const { container, rerender } = render(Page, { props: {} });
		for (const candidate of [
			withInheritedGetter(data, 'enabled', optIn),
			withInheritedGetter(data, 'enabled', throwing),
			withInheritedGetter({ ...data, enabled: false }, 'snapshot', throwing),
			withInheritedGetter({ ...data, enabled: false }, 'liveClient', throwing),
			Object.create({ enabled: true }),
			Object.defineProperty({ ...data }, 'enabled', { get: optIn })
		]) {
			await rerender({ data: candidate });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
			expect(optIn).not.toHaveBeenCalled();
			expect(throwing).not.toHaveBeenCalled();
			expect(fiscalPeriodTransition).not.toHaveBeenCalled();
		}
	});

	it('reads only own data fields for the client, snapshot and current scope after opt-in', async () => {
		const throwing = vi.fn(() => { throw new Error('Unexpected inherited read'); });
		const { container, rerender } = render(Page, { props: { data } });
		expect(start()).toBeEnabled();
		const fields = ['snapshot', 'tenantId', 'activeCompanyId', 'actorId', 'membership'] as const;
		for (const candidate of [
			...fields.map(key => withInheritedGetter(data, key, throwing)),
			{ ...data, membership: withInheritedGetter(data.membership, 'revoked', throwing) },
			{ ...data, snapshot: withInheritedGetter(data.snapshot, 'period', throwing) },
			{ ...data, liveClient: withInheritedGetter(liveClient, 'fiscalPeriodTransition', throwing) }
		]) {
			await rerender({ data: candidate });
			expect(screen.getByRole('status')).toHaveTextContent('Accounting unavailable');
			expect(container).not.toHaveTextContent(data.activeCompanyId);
			expect(screen.queryByRole('button')).toBeNull();
		}

		await rerender({ data: withInheritedGetter(data, 'liveClient', throwing) });
		expect(screen.getByRole('region', { name: 'Fiscal period' })).toHaveTextContent('41');
		await fireEvent.click(start());
		expect(throwing).not.toHaveBeenCalled();
		expect(fiscalPeriodTransition).not.toHaveBeenCalled();
	});

	it('submits the exact transition on click and keeps the lock across equivalent refreshes', async () => {
		const pending = Promise.withResolvers<null>();
		fiscalPeriodTransition.mockReturnValueOnce(pending.promise);
		const { rerender } = render(Page, { props: { data } });
		expect(fiscalPeriodTransition).not.toHaveBeenCalled();
		await fireEvent.click(start());
		const request: FiscalPeriodTransitionRequest = {
			tenantId: data.tenantId, companyId: data.activeCompanyId, periodId: '41', state: 'closing'
		};
		const [input, options] = fiscalPeriodTransition.mock.calls[0];
		expect(input).toStrictEqual(request);
		expect(options?.enabled).toBe(true);
		expect(options?.signal?.aborted).toBe(false);
		expect(options?.stillCurrent?.()).toBe(true);
		await rerender({ data: { ...scoped(), liveClient } });
		expect(screen.getByRole('status')).toHaveTextContent('Submitting period change');
		expect(start()).toBeDisabled();
		await fireEvent.click(start());
		expect(fiscalPeriodTransition).toHaveBeenCalledOnce();
		pending.resolve(null);
		await waitFor(() => {
			expect(screen.getByRole('status')).toHaveTextContent('Closing started.');
		});
		expect(start()).toBeDisabled();
		await rerender({ data: { ...scoped('22', '42'), liveClient } });
		expect(screen.getByRole('status')).toHaveTextContent('Open');
		expect(start()).toBeEnabled();
	});

	it('reports an unconfirmed change safely and hides the period on access denial', async () => {
		fiscalPeriodTransition.mockRejectedValueOnce(new Error('internal detail'))
			.mockRejectedValueOnce(new AccountingError({ status: 403 }));
		const { container } = render(Page, { props: { data } });
		await fireEvent.click(start());
		expect(screen.getByRole('alert')).toHaveTextContent('Could not confirm the change');
		expect(container).not.toHaveTextContent('internal detail');
		expect(fiscalPeriodTransition).toHaveBeenCalledOnce();
		await fireEvent.click(start());
		expect(screen.getByRole('status')).toHaveTextContent('Accounting unavailable');
		expect(container).not.toHaveTextContent(data.activeCompanyId);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([401, 403])('keeps denied records hidden across client removal and replacement after %i', async status => {
		const retained = scoped();
		const replacement = { fiscalPeriodTransition: vi.fn<Client['fiscalPeriodTransition']>() };
		fiscalPeriodTransition.mockRejectedValueOnce(new AccountingError({ status }));
		const { container, rerender } = render(Page, { props: { data: { ...retained, liveClient } } });
		expect(container).toHaveTextContent(retained.activeCompanyId);
		await fireEvent.click(start());
		const expectDenied = () => {
			expect(screen.getByRole('status')).toHaveTextContent('Accounting unavailable');
			expect(container).not.toHaveTextContent(retained.activeCompanyId);
			expect(container).not.toHaveTextContent(retained.snapshot.period.start);
			expect(screen.queryByRole('region', { name: 'Fiscal period' })).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		};
		expectDenied();
		await rerender({ data: { ...retained, liveClient: replacement } });
		expectDenied();
		await rerender({ data: retained });
		expectDenied();
		await rerender({ data: { ...retained, liveClient: replacement } });
		expectDenied();
		await rerender({ data: { ...scoped('22', '42'), liveClient: replacement } });
		expect(start()).toBeEnabled();
		await rerender({ data: { ...scoped(), liveClient } });
		expectDenied();
		expect(fiscalPeriodTransition).toHaveBeenCalledOnce();
		expect(replacement.fiscalPeriodTransition).not.toHaveBeenCalled();
	});

	it('drops a late success even after switching away and back to the original company', async () => {
		const pending = Promise.withResolvers<null>();
		fiscalPeriodTransition.mockReturnValueOnce(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(start());
		const options = fiscalPeriodTransition.mock.calls[0][1];
		await rerender({ data: { ...data, activeCompanyId: '22' } });
		expect(screen.getByRole('status')).toHaveTextContent('Accounting unavailable');
		expect(container).not.toHaveTextContent(data.activeCompanyId);
		expect(screen.queryByRole('button')).toBeNull();
		expect(options?.signal?.aborted).toBe(true);
		await rerender({ data });
		expect(options?.stillCurrent?.()).toBe(false);
		pending.resolve(null);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Open');
		expect(start()).toBeEnabled();
	});

	it('clears revoked records and ignores a late failure after access returns', async () => {
		const pending = Promise.withResolvers<null>();
		fiscalPeriodTransition.mockReturnValueOnce(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(start());
		await rerender({ data: { ...data, membership: { ...data.membership, revoked: true } } });
		expect(screen.getByRole('status')).toHaveTextContent('Accounting unavailable');
		expect(container).not.toHaveTextContent(data.activeCompanyId);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ data });
		pending.reject(new AccountingError({ status: 403 }));
		await tick();
		expect(start()).toBeEnabled();
		expect(screen.getByRole('status')).toHaveTextContent('Open');
	});

	it('aborts on disable and never sends the built-in preview through a client', async () => {
		const pending = Promise.withResolvers<null>();
		fiscalPeriodTransition.mockReturnValueOnce(pending.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(start());
		await rerender({ data: { ...data, enabled: false } });
		expect(fiscalPeriodTransition.mock.calls[0][1]?.signal?.aborted).toBe(true);
		pending.resolve(null);
		await tick();
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ data: { enabled: true, liveClient } });
		expect(screen.queryByRole('button')).toBeNull();
		expect(fiscalPeriodTransition).toHaveBeenCalledOnce();
	});

	it('keeps a scoped snapshot local without a client and discards it on scope loss', async () => {
		const scope = scoped();
		const fx = {
			companyId: scope.activeCompanyId, baseCurrency: 'CNY', requiredCurrencies: [], rates: [],
			asOf: '2026-04-30T23:59:59Z', maxAgeMs: 0
		};
		const preview = { ...scope, snapshot: { ...scope.snapshot, fx } };
		const { container, rerender } = render(Page, { props: { data: preview } });
		expect(screen.getByRole('region', { name: 'Fiscal period' })).toHaveTextContent('41');
		await fireEvent.click(start());
		expect(screen.getByRole('button', { name: 'Close period' })).toBeEnabled();
		await rerender({ data: { ...preview, tenantId: '12', snapshot: { ...preview.snapshot, tenantId: '12' } } });
		expect(start()).toBeEnabled();
		await rerender({ data: { ...preview, actorId: 'another' } });
		expect(screen.queryByRole('region', { name: 'Fiscal period' })).toBeNull();
		await rerender({ data: { enabled: true } });
		expect(container).toHaveTextContent('JV-001');
		expect(start()).toBeEnabled();
		expect(fiscalPeriodTransition).not.toHaveBeenCalled();
	});
});
