import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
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

function chartPreview(companyId: string, revenue: string) {
	const scope = scoped(companyId);
	const accounts = { cash: '1001', revenue };
	const voucher = Object.freeze({
		companyId, reference: 'JV-41', date: '2026-04-30', currency: 'CNY', status: 'draft' as const,
		lines: Object.freeze([
			Object.freeze({ account: accounts.cash, debit: '125', credit: '' }),
			Object.freeze({ account: accounts.revenue, debit: '', credit: '125' })
		])
	});
	return { ...scope, snapshot: { ...scope.snapshot, accounts, voucher } };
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

	it('withholds closing when all records agree on an out-of-range company ID', () => {
		render(Page, { props: { data: { ...scoped('9223372036854775808'), liveClient } } });
		expect(screen.getByRole('status')).toHaveTextContent('Accounting unavailable');
		expect(screen.queryByRole('button')).toBeNull();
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
		await rerender({ data: { ...scoped(), liveClient: { fiscalPeriodTransition } } });
		expect(options?.signal?.aborted).toBe(false);
		expect(options?.stillCurrent?.()).toBe(true);
		expect(screen.getByRole('status')).toHaveTextContent('Submitting period change');
		expect(start()).toBeDisabled();
		await fireEvent.click(start());
		expect(fiscalPeriodTransition).toHaveBeenCalledOnce();
		pending.resolve(null);
		await waitFor(() => {
			expect(screen.getByRole('status')).toHaveTextContent('Closing started.');
		});
		await rerender({ data });
		expect(start()).toBeDisabled();
		await rerender({ data: { ...scoped('22', '42'), liveClient } });
		expect(screen.getByRole('status')).toHaveTextContent('Open');
		expect(start()).toBeEnabled();
	});

	it('retires the pending transition when the same client replaces its method in place', async () => {
		const { proxy } = await vi.importActual<{ proxy<T extends object>(value: T): T }>('svelte/internal/client');
		const client = proxy({ ...liveClient });
		const pending = Promise.withResolvers<null>();
		fiscalPeriodTransition.mockReturnValueOnce(pending.promise);
		render(Page, { props: { data: { ...data, liveClient: client } } });
		await fireEvent.click(start());
		const options = fiscalPeriodTransition.mock.calls[0][1];
		const replacement = vi.fn<Client['fiscalPeriodTransition']>().mockResolvedValueOnce(null);
		client.fiscalPeriodTransition = replacement;
		await tick();
		expect(options?.signal?.aborted).toBe(true);
		expect(options?.stillCurrent?.()).toBe(false);
		pending.reject(new AccountingError({ status: 403 }));
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Open');
		await fireEvent.click(start());
		expect(replacement).toHaveBeenCalledOnce();
		expect(screen.getByRole('status')).toHaveTextContent('Closing started.');
	});

	it('requires a null acknowledgment before reporting that closing started', async () => {
		fiscalPeriodTransition.mockResolvedValueOnce(undefined as unknown as null);
		render(Page, { props: { data } });
		await fireEvent.click(start());
		expect(screen.getByRole('alert')).toHaveTextContent('Could not confirm the change');
		expect(screen.queryByText('Closing started.')).toBeNull();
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

	it.each([401, 403])('withdraws the period when the transport rejects with %i', async status => {
		fiscalPeriodTransition.mockRejectedValueOnce(Object.assign(new Error(), { status }));
		const { container } = render(Page, { props: { data } });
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

	it.each([
		{ cash: '   ', revenue: '6001' },
		{ cash: '1001', revenue: '' },
		{ cash: '1001', revenue: '1001' },
		// A host snapshot can contain a number despite the string contract.
		Object.defineProperty({ cash: '1001', revenue: '6001' }, 'revenue', { value: 6001 })
	])('withholds an invalid local chart %o until corrected', async accounts => {
		const scope = scoped();
		const invalid = { ...scope, snapshot: { ...scope.snapshot, accounts } };
		const { rerender } = render(Page, { props: { data: invalid } });
		expect(screen.queryByRole('term')).toBeNull();
		expect(screen.queryByRole('heading', { name: 'Chart of accounts' })).toBeNull();
		expect(start()).toBeEnabled();

		const corrected = { ...scope.snapshot, accounts: { cash: '01001', revenue: '1001' } };
		await rerender({ data: { ...scope, snapshot: corrected } });
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual(['01001', '1001']);
		expect(start()).toBeEnabled();

		// The live period view never uses the optional preview chart.
		await rerender({ data: { ...invalid, liveClient } });
		expect(screen.queryByRole('term')).toBeNull();
		expect(start()).toBeEnabled();
		expect(fiscalPeriodTransition).not.toHaveBeenCalled();
	});

	it('keeps the local snapshot unavailable if a chart field is missing or an accessor', async () => {
		const initial = chartPreview('9007199254740993', '6001');
		const { rerender } = render(Page, { props: { data: initial } });
		const read = vi.fn(() => '6001');
		const missing = { ...initial.snapshot.accounts };
		Reflect.deleteProperty(missing, 'revenue');
		for (const accounts of [
			missing,
			withInheritedGetter(initial.snapshot.accounts, 'revenue', read),
			Object.defineProperty({ ...initial.snapshot.accounts }, 'revenue', { get: read })
		]) {
			await rerender({ data: { ...initial, snapshot: { ...initial.snapshot, accounts } } });
			expect(screen.getByRole('status')).toHaveTextContent('Accounting unavailable');
			expect(screen.queryByRole('term')).toBeNull();
			expect(screen.queryByRole('textbox')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			await rerender({ data: initial });
			expect(start()).toBeEnabled();
		}
		expect(read).not.toHaveBeenCalled();
		expect(fiscalPeriodTransition).not.toHaveBeenCalled();
	});

	it('preserves the draft and closing history through a chart-only refresh and correction', async () => {
		const initial = chartPreview('9007199254740993', '6001');
		const { rerender } = render(Page, { props: { data: initial } });
		const account = () => screen.getByRole('textbox', { name: 'Account 1' });
		const auditEntry = () => within(screen.getByRole('list', { name: 'Audit history' })).getByRole('listitem');
		await fireEvent.input(account(), { target: { value: '1099' } });
		await fireEvent.click(start());
		const at = auditEntry().querySelector('time[datetime]')?.getAttribute('datetime');
		expect(at).toBeTruthy();
		function expectClosing() {
			const period = screen.getByRole('region', { name: 'Fiscal period' });
			expect(within(period).getByRole('status')).toHaveTextContent('Closing');
			const entry = auditEntry();
			expect(entry).toHaveTextContent('Open → Closing');
			expect(entry).toHaveTextContent('reviewer');
			expect(entry.querySelector('time[datetime]')?.getAttribute('datetime')).toBe(at);
		}
		expect(account()).toHaveValue('1099');
		expectClosing();

		for (const revenue of ['', '1001', undefined]) {
			const accounts = revenue === undefined ? undefined : { ...initial.snapshot.accounts, revenue };
			await rerender({ data: { ...initial, snapshot: { ...initial.snapshot, accounts } } });
			expect(screen.queryByRole('term')).toBeNull();
			expect(account()).toHaveValue('1099');
			expectClosing();

			await rerender({ data: initial });
			expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual(['1001', '6001']);
			expect(account()).toHaveValue('1099');
			expectClosing();
		}

		const original = initial.snapshot.voucher;
		const voucher = { ...original, lines: [{ ...original.lines[0], account: '1100' }, original.lines[1]] };
		await rerender({ data: { ...initial, snapshot: { ...initial.snapshot, voucher } } });
		expect(screen.getByText(original.reference)).toBeInTheDocument();
		expect(account()).toHaveValue('1100');
		expectClosing();
		expect(fiscalPeriodTransition).not.toHaveBeenCalled();
	});

	it('refreshes shared account codes and local history for the same period in another company', async () => {
		const chart = () => screen.getAllByRole('term').map(term =>
			[term.textContent, term.nextElementSibling?.textContent]
		);
		const first = chartPreview('9007199254740993', '6001');
		const { rerender } = render(Page, { props: { data: first } });
		expect(chart()).toEqual([['1001', 'Cash'], ['6001', 'Sales revenue']]);
		const account = screen.getByRole('textbox', { name: 'Account 1' });
		await fireEvent.input(account, { target: { value: '1099' } });
		expect(account).toHaveValue('1099');
		await fireEvent.click(start());
		expect(screen.getByRole('list', { name: 'Audit history' })).toHaveTextContent('Open → Closing');

		await rerender({ data: chartPreview('9007199254740992', '7001') });
		expect(chart()).toEqual([['1001', 'Cash'], ['7001', 'Sales revenue']]);
		expect(screen.getByRole('textbox', { name: 'Account 1' })).toHaveValue('1001');
		expect(screen.getByRole('textbox', { name: 'Account 2' })).toHaveValue('7001');
		expect(screen.queryByRole('list', { name: 'Audit history' })).toBeNull();
		expect(start()).toBeEnabled();

		await rerender({ data: scoped(first.activeCompanyId) });
		expect(screen.queryByRole('term')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(start()).toBeEnabled();
		expect(fiscalPeriodTransition).not.toHaveBeenCalled();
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
