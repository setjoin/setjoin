import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, problemFromResponse } from '$lib/http';
import {
	AccountingRequestError, ErpDisabledError, createVoucher, deleteVoucher, getVoucher,
	listAccounts, listFiscalPeriods, listVouchers, postVoucher, reverseVoucher,
	transitionFiscalPeriod, updateVoucher,
	type AccountingScope, type FiscalPeriod, type Voucher, type VoucherDraft
} from './accounting';

vi.mock('$lib/http', () => ({
	httpRequest: vi.fn(),
	problemFromResponse: vi.fn(async (response: Response) => {
		const problem = await response.json() as { detail: string };
		return Object.assign(new Error(problem.detail), problem, { status: response.status });
	})
}));

const request = vi.mocked(httpRequest);
const scope = { companyId: 17, erpEnabled: true };
const draft: VoucherDraft = {
	reference: 'JV-001', date: '2026-01-15', currency: 'CNY',
	lines: [
		{ account: '1001', debit: '9007199254740993', credit: '' },
		{ account: '6001', debit: '', credit: '9007199254740993' }
	]
};
const voucher: Voucher = { ...draft, companyId: '17', id: 'v1', status: 'draft' };
const period: FiscalPeriod = {
	companyId: '17', id: '2026-01', start: '2026-01-01', end: '2026-01-31', state: 'open'
};
const posting = { journalId: 'general', periodId: period.id };
const reversal = { method: 'credit-note', periodId: period.id, date: '2026-01-25' } as const;

beforeEach(() => {
	request.mockReset();
	vi.mocked(problemFromResponse).mockClear();
});

function expectRequest(index: number, method: string, path: string, body?: object) {
	const [url, options] = request.mock.calls[index];
	expect(url).toBe('/api/erp/accounting/' + path);
	expect(options).toMatchObject({ method, cache: 'no-store', onError: problemFromResponse });
	const headers = new Headers(options?.headers);
	expect(headers.get('X-Company-Id')).toBe('17');
	if (body === undefined) {
		expect(options?.body).toBeUndefined();
	} else {
		expect(headers.get('content-type')).toBe('application/json');
		expect(JSON.parse(String(options?.body))).toEqual(body);
	}
}

describe('accounting admission', () => {
	it('defaults every operation off before validating any other input', async () => {
		const off = { companyId: 0 };
		const operations = [
			() => listAccounts(off), () => listFiscalPeriods(off), () => listVouchers(off, { limit: 0 }),
			() => getVoucher(off, ''), () => createVoucher(off, draft), () => updateVoucher(off, '', draft),
			() => deleteVoucher(off, ''), () => postVoucher(off, '', posting),
			() => reverseVoucher(off, '', reversal), () => transitionFiscalPeriod(off, '', { to: 'closing' })
		];
		for (const operation of operations) {
			await expect(operation()).rejects.toBeInstanceOf(ErpDisabledError);
		}
		expect(request).not.toHaveBeenCalled();
	});

	it.each([false, 'true', 1, null])('requires literal true, rejecting %j', async (erpEnabled) => {
		await expect(listVouchers({ ...scope, erpEnabled } as AccountingScope)).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '17', '', null])(
		'rejects companyId %s before dispatch', async (companyId) => {
			await expect(createVoucher({ ...scope, companyId } as AccountingScope, draft)).rejects.toBeInstanceOf(RangeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each(['', '  ', ' v1', '.', '..', 'a'.repeat(129), 'v\n1', 'v\0', 'v\u007f', 'v\u0085'])(
		'rejects invalid IDs in paths and commands (%j)', async (key) => {
			await expect(deleteVoucher(scope, key)).rejects.toBeInstanceOf(TypeError);
			await expect(postVoucher(scope, 'v1', { ...posting, periodId: key })).rejects.toBeInstanceOf(TypeError);
			await expect(transitionFiscalPeriod(scope, key, { to: 'closed' })).rejects.toBeInstanceOf(TypeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each([
		{ limit: 0 }, { limit: 101 }, { limit: 1.5 }, { limit: NaN },
		{ offset: -1 }, { offset: 1_000_001 }, { offset: 0.25 }, { offset: Infinity }
	])('rejects pagination outside the supported range %j', async (page) => {
		await expect(listVouchers(scope, page)).rejects.toBeInstanceOf(RangeError);
		expect(request).not.toHaveBeenCalled();
	});

	it('rejects invalid dates, malformed amounts and blank reopening reasons locally', async () => {
		await expect(createVoucher(scope, { ...draft, date: '2026-02-30' })).rejects.toThrow();
		const lines = [{ ...draft.lines[0], debit: '1.5' }, draft.lines[1]];
		await expect(updateVoucher(scope, 'v1', { ...draft, lines })).rejects.toThrow();
		await expect(transitionFiscalPeriod(scope, period.id, { to: 'open', reason: '  ' })).rejects.toThrow();
		expect(request).not.toHaveBeenCalled();
	});

	it('refuses posted snapshots and drafts from a different voucher or company', async () => {
		const posted = { ...voucher, status: 'posted' };
		const foreign = { ...voucher, companyId: '18' };
		await expect(updateVoucher(scope, 'v1', posted)).rejects.toThrow();
		await expect(updateVoucher(scope, 'v2', voucher)).rejects.toThrow();
		await expect(updateVoucher(scope, 'v1', foreign)).rejects.toThrow();
		expect(request).not.toHaveBeenCalled();
	});
});

describe('company-scoped accounting requests', () => {
	it('reads paginated accounts, vouchers and periods with the selected company on each call', async () => {
		const account = { id: 'a1', companyId: '17', code: '1001', name: 'Cash', accountType: 'asset' };
		request.mockResolvedValueOnce(Response.json([account]))
			.mockResolvedValueOnce(Response.json([voucher]))
			.mockResolvedValueOnce(Response.json([period]));
		await expect(listAccounts(scope)).resolves.toEqual([account]);
		await expect(listVouchers(scope, { offset: 1_000_000, limit: 100 })).resolves.toEqual([voucher]);
		await expect(listFiscalPeriods(scope, { limit: 1 })).resolves.toEqual([period]);
		expectRequest(0, 'GET', 'accounts?limit=50&offset=0');
		expectRequest(1, 'GET', 'vouchers?limit=100&offset=1000000');
		expectRequest(2, 'GET', 'fiscal-periods?limit=1&offset=0');
	});

	it('encodes the ID as one segment and forwards cancellation', async () => {
		const item = { ...voucher, id: 'JV/1 ?#%' };
		const { signal } = new AbortController();
		request.mockResolvedValueOnce(Response.json(item));
		await expect(getVoucher({ ...scope, signal }, item.id)).resolves.toEqual(item);
		expectRequest(0, 'GET', 'vouchers/JV%2F1%20%3F%23%25');
		expect(request.mock.calls[0][1]?.signal).toBe(signal);
	});

	it('keeps concurrent reads of the same ID isolated by company', async () => {
		const other = { ...voucher, companyId: '18', reference: 'JV-018' };
		request.mockResolvedValueOnce(Response.json(voucher)).mockResolvedValueOnce(Response.json(other));
		const first = getVoucher(scope, 'v1');
		const second = getVoucher({ ...scope, companyId: 18 }, 'v1');
		await expect(Promise.all([first, second])).resolves.toEqual([voucher, other]);
		expect(request.mock.calls.map(([, options]) => new Headers(options?.headers).get('X-Company-Id')))
			.toEqual(['17', '18']);
	});

	it('preserves exact minor units and sends only editable fields when saving drafts', async () => {
		const edited = { ...voucher, reference: 'JV-002' };
		request.mockResolvedValueOnce(Response.json(voucher, { status: 201 }))
			.mockResolvedValueOnce(Response.json(edited))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(createVoucher(scope, draft)).resolves.toEqual(voucher);
		await expect(updateVoucher(scope, 'v1', edited)).resolves.toEqual(edited);
		await expect(deleteVoucher(scope, 'v1')).resolves.toBeUndefined();
		expectRequest(0, 'POST', 'vouchers', draft);
		expectRequest(1, 'PUT', 'vouchers/v1', { ...draft, reference: edited.reference });
		expectRequest(2, 'DELETE', 'vouchers/v1');
	});

	it('requires server receipts for posting and linked reversal', async () => {
		const posted = { ...voucher, status: 'posted' };
		const receipt = { companyId: '17', id: 'v2', originalId: 'v1', method: reversal.method };
		request.mockResolvedValueOnce(Response.json(posted))
			.mockResolvedValueOnce(Response.json(receipt, { status: 201 }));
		await expect(postVoucher(scope, 'v1', posting)).resolves.toEqual(posted);
		await expect(reverseVoucher(scope, 'v1', reversal)).resolves.toEqual(receipt);
		expectRequest(0, 'POST', 'vouchers/v1/post', posting);
		expectRequest(1, 'POST', 'vouchers/v1/reverse', reversal);
	});

	it('requests each fiscal transition and sends a trimmed reason only on reopen', async () => {
		const path = 'fiscal-periods/2026-01/transition';
		for (const to of ['closing', 'closed'] as const) {
			const changed = { ...period, state: to };
			request.mockResolvedValueOnce(Response.json(changed));
			await expect(transitionFiscalPeriod(scope, period.id, { to })).resolves.toEqual(changed);
			expectRequest(to === 'closing' ? 0 : 1, 'POST', path, { to });
		}
		request.mockResolvedValueOnce(Response.json(period));
		await expect(transitionFiscalPeriod(scope, period.id, { to: 'open', reason: ' Correction ' })).resolves.toEqual(period);
		expectRequest(2, 'POST', path, { to: 'open', reason: 'Correction' });
	});
});

describe('refusals and unconfirmed accounting responses', () => {
	it.each([401, 403, 404, 409])('rejects HTTP %i without exposing the problem body or retrying', async (status) => {
		const response = Response.json({ detail: 'Other company', extensions: { voucher } }, { status });
		request.mockResolvedValueOnce(response);
		const result = status === 404 ? listVouchers(scope) : postVoucher(scope, 'v1', posting);
		await expect(result).rejects.toBeInstanceOf(AccountingRequestError);
		await expect(result).rejects.toMatchObject({ status, message: `Accounting request failed (${status})` });
		await expect(result).rejects.not.toHaveProperty('extensions');
		expect(problemFromResponse).toHaveBeenCalledWith(response);
		expect(request).toHaveBeenCalledOnce();
	});

	it('handles transport-thrown refusals and preserves cancellation', async () => {
		const aborted = new DOMException('Cancelled', 'AbortError');
		request.mockRejectedValueOnce(Object.assign(new Error('Session expired'), { status: 401 }))
			.mockImplementationOnce(async (_, options) => {
				throw await options?.onError?.(Response.json({ detail: 'Conflict' }, { status: 409 }));
			})
			.mockRejectedValueOnce(aborted);
		await expect(getVoucher(scope, 'v1')).rejects.toMatchObject({ status: 401 });
		await expect(updateVoucher(scope, 'v1', draft)).rejects.toMatchObject({ status: 409 });
		await expect(deleteVoucher(scope, 'v1')).rejects.toBe(aborted);
		expect(request).toHaveBeenCalledTimes(3);
	});

	it('rejects mixed lists, missing scope and mismatched company receipts without returning partial data', async () => {
		const other = { ...voucher, companyId: '18' };
		request.mockResolvedValueOnce(Response.json([voucher, other]))
			.mockResolvedValueOnce(Response.json({ ...voucher, companyId: undefined }))
			.mockResolvedValueOnce(Response.json(other))
			.mockResolvedValueOnce(Response.json([{ ...period, companyId: '18' }]));
		await expect(listVouchers(scope)).rejects.toThrow();
		await expect(getVoucher(scope, 'v1')).rejects.toThrow();
		await expect(createVoucher(scope, draft)).rejects.toThrow();
		await expect(listFiscalPeriods(scope)).rejects.toThrow();
		expect(request).toHaveBeenCalledTimes(4);
	});

	it('discards an in-flight result when the company or session changes', async () => {
		const active = { ...scope };
		request.mockResolvedValueOnce(Response.json(voucher));
		const pending = getVoucher(active, 'v1');
		active.companyId = 18;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(request.mock.calls[0][1]?.stillCurrent?.()).toBe(false);
		await expect(listAccounts({ ...scope, stillCurrent: () => false })).rejects.toMatchObject({ name: 'AbortError' });
		expect(request).toHaveBeenCalledOnce();
	});

	it('rejects wrong IDs, unchanged states and reversals linked to a different voucher', async () => {
		request.mockResolvedValueOnce(Response.json({ ...voucher, id: 'v2' }))
			.mockResolvedValueOnce(Response.json(voucher))
			.mockResolvedValueOnce(Response.json({ companyId: '17', id: 'v3', originalId: 'v2', method: reversal.method }))
			.mockResolvedValueOnce(Response.json(period));
		await expect(updateVoucher(scope, 'v1', draft)).rejects.toThrow();
		await expect(postVoucher(scope, 'v1', posting)).rejects.toThrow();
		await expect(reverseVoucher(scope, 'v1', reversal)).rejects.toThrow();
		await expect(transitionFiscalPeriod(scope, period.id, { to: 'closing' })).rejects.toThrow();
	});

	it('rejects malformed payloads, oversized pages and unconfirmed success statuses', async () => {
		request.mockResolvedValueOnce(new Response('invalid JSON'))
			.mockResolvedValueOnce(Response.json({ ...voucher, lines: [{}, {}] }))
			.mockResolvedValueOnce(Response.json([voucher, voucher]))
			.mockResolvedValueOnce(Response.json(voucher, { status: 202 }))
			.mockResolvedValueOnce(new Response(null, { status: 202 }));
		await expect(getVoucher(scope, 'v1')).rejects.toThrow();
		await expect(getVoucher(scope, 'v1')).rejects.toThrow();
		await expect(listVouchers(scope, { limit: 1 })).rejects.toThrow();
		await expect(createVoucher(scope, draft)).rejects.toThrow();
		await expect(deleteVoucher(scope, 'v1')).rejects.toThrow();
	});
});
