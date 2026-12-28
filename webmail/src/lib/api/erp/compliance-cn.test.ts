import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, problemFromResponse } from '$lib/http';
import {
	createInvoiceDraft, deleteInvoiceDraft, ErpDisabledError, getInvoiceDraft, getInvoiceSnapshot,
	listInvoiceDrafts, recordSealUsage, updateInvoiceDraft,
	type ComplianceCnContext, type InvoiceDraftInput, type InvoiceSnapshot, type SealPreview
} from './compliance-cn';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn(), problemFromResponse: vi.fn(actual.problemFromResponse) };
});

const request = vi.mocked(httpRequest);
const base = '/api/erp/compliance-cn';
const drafts = base + '/invoice-drafts';
const context = { companyId: 17, erpEnabled: true };
const blue = { invoiceId: 'invoice-1', kind: 'blue', vatRate: 13 } satisfies InvoiceDraftInput;
const red = {
	invoiceId: 'invoice-1', kind: 'red', vatRate: 6,
	originalNumber: '00123456789012345678', reason: 'return'
} satisfies InvoiceDraftInput;
const draft = { ...blue, companyId: '17', id: 'draft-1' };
const page = { companyId: '17', items: [draft], nextCursor: null };
const snapshot = {
	kind: 'available',
	scope: { tenantId: 'tenant-1', companyId: '17', identityId: 'user-1' },
	originals: [{ number: red.originalNumber, vatRate: red.vatRate, redLetterStatus: 'eligible' }],
	bank: { status: 'pending', checkedAtMs: null }
} satisfies InvoiceSnapshot;
const seal = {
	contractId: 'contract/1', sealId: 'seal-1', approvalId: 'approval-1',
	pdfSetReceiptId: 'receipt-1', driveVersionId: 'version-1',
	signedSha256: 'b'.repeat(64), note: 'Supply agreement'
} satisfies SealPreview;
const receipt = {
	id: 'usage-1', companyId: '17', contractId: seal.contractId,
	signedSha256: seal.signedSha256, recordedAt: Date.UTC(2026, 5, 30)
};

beforeEach(() => {
	request.mockReset();
	vi.mocked(problemFromResponse).mockClear();
});

function checkRequest(call: number, method: string, url: string, body?: object) {
	const [path, options] = request.mock.calls[call];
	expect(path).toBe(url);
	expect(options).toMatchObject({ method, cache: 'no-store', onError: problemFromResponse });
	const headers = new Headers(options?.headers);
	expect(headers.get('X-Company-Id')).toBe('17');
	if (body) {
		expect(headers.get('content-type')).toBe('application/json');
		expect(JSON.parse(String(options?.body))).toEqual(body);
	} else {
		expect(options?.body).toBeUndefined();
	}
}

describe('CN compliance request admission', () => {
	async function rejectsAll(scope: ComplianceCnContext, error: typeof RangeError | typeof ErpDisabledError) {
		for (const operation of [
			() => listInvoiceDrafts(scope), () => getInvoiceSnapshot(scope),
			() => getInvoiceDraft(scope, draft.id), () => createInvoiceDraft(scope, blue),
			() => updateInvoiceDraft(scope, draft.id, red), () => deleteInvoiceDraft(scope, draft.id),
			() => recordSealUsage(scope, seal)
		]) {
			await expect(operation()).rejects.toBeInstanceOf(error);
		}
		expect(request).not.toHaveBeenCalled();
	}

	it('defaults every operation to off and requires an explicit boolean true', async () => {
		await rejectsAll({ companyId: 17 }, ErpDisabledError);
		await rejectsAll({ companyId: 17, erpEnabled: false }, ErpDisabledError);
		await rejectsAll({ companyId: 17, erpEnabled: 'true' as unknown as boolean }, ErpDisabledError);
		await expect(getInvoiceDraft({ companyId: 0 }, '')).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '17', null])(
		'rejects companyId %s before dispatch',
		async (companyId) => {
			await rejectsAll({ ...context, companyId: companyId as number }, RangeError);
		}
	);

	it.each(['', ' ', ' x', 'x ', '.', '..', 'a\nb', 'x\u0000', 'a\u007fb', 'a\u0085b', 'a'.repeat(129)])(
		'rejects invalid record IDs, linked IDs and cursors %j', async (id) => {
			await expect(getInvoiceDraft(context, id)).rejects.toBeInstanceOf(TypeError);
			await expect(updateInvoiceDraft(context, id, blue)).rejects.toBeInstanceOf(TypeError);
			await expect(deleteInvoiceDraft(context, id)).rejects.toBeInstanceOf(TypeError);
			await expect(createInvoiceDraft(context, { ...blue, invoiceId: id })).rejects.toBeInstanceOf(TypeError);
			await expect(recordSealUsage(context, { ...seal, approvalId: id })).rejects.toBeInstanceOf(TypeError);
			await expect(listInvoiceDrafts(context, { cursor: id })).rejects.toBeInstanceOf(TypeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each([0, -1, 1.5, 101, NaN, Infinity])('rejects limit %s', async (limit) => {
		await expect(listInvoiceDrafts(context, { limit })).rejects.toBeInstanceOf(RangeError);
		expect(request).not.toHaveBeenCalled();
	});

	it('rejects malformed corrections, VAT, evidence and notes locally', async () => {
		for (const input of [{ ...red, originalNumber: '123' }, { ...red, reason: 'other' }, { ...blue, vatRate: 7 }]) {
			await expect(createInvoiceDraft(context, input as InvoiceDraftInput)).rejects.toBeInstanceOf(TypeError);
		}
		for (const change of [{ signedSha256: 'abc' }, { note: '  ' }, { note: 'x'.repeat(241) }]) {
			await expect(recordSealUsage(context, { ...seal, ...change })).rejects.toBeInstanceOf(TypeError);
		}
		expect(request).not.toHaveBeenCalled();
	});
});

describe('CN invoice drafts and compliance projections', () => {
	it('accepts the largest exact company ID and the minimum page size', async () => {
		const companyId = Number.MAX_SAFE_INTEGER;
		request.mockResolvedValueOnce(Response.json({ companyId: String(companyId), items: [], nextCursor: null }));
		await expect(listInvoiceDrafts({ ...context, companyId }, { limit: 1 })).resolves.toEqual({
			items: [], nextCursor: null
		});
		expect(request.mock.calls[0][1]?.headers).toEqual({ 'X-Company-Id': String(companyId) });
	});

	it('bounds pagination, encodes the opaque cursor and forwards cancellation', async () => {
		const { signal } = new AbortController();
		request.mockResolvedValueOnce(Response.json({ ...page, nextCursor: 'a+b&c' }))
			.mockResolvedValueOnce(Response.json(page));
		await expect(listInvoiceDrafts({ ...context, signal })).resolves.toEqual({
			items: [draft], nextCursor: 'a+b&c'
		});
		await expect(listInvoiceDrafts(context, { limit: 100, cursor: 'a+b&c' })).resolves.toEqual({
			items: [draft], nextCursor: null
		});
		checkRequest(0, 'GET', drafts + '?limit=50');
		expect(request.mock.calls[0][1]?.signal).toBe(signal);
		checkRequest(1, 'GET', drafts + '?limit=100&cursor=a%2Bb%26c');
	});

	it('keeps an opaque ID in one path segment', async () => {
		const id = 'draft/1?#';
		request.mockResolvedValueOnce(Response.json({ ...draft, id }));
		await expect(getInvoiceDraft(context, id)).resolves.toEqual({ ...draft, id });
		checkRequest(0, 'GET', drafts + '/draft%2F1%3F%23');
	});

	it('writes only draft fields and requires a confirmed deletion', async () => {
		const input = { ...blue, companyId: '88', tenantId: 'other', id: 'ignored' };
		const updated = { ...draft, ...red };
		request.mockResolvedValueOnce(Response.json(draft, { status: 201 }))
			.mockResolvedValueOnce(Response.json(updated))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(createInvoiceDraft(context, input)).resolves.toEqual(draft);
		await expect(updateInvoiceDraft(context, draft.id, red)).resolves.toEqual(updated);
		await expect(deleteInvoiceDraft(context, draft.id)).resolves.toBeUndefined();
		checkRequest(0, 'POST', drafts, blue);
		checkRequest(1, 'PUT', drafts + '/draft-1', red);
		checkRequest(2, 'DELETE', drafts + '/draft-1');
	});

	it('returns originals with bank status and strips revoked metadata', async () => {
		request.mockResolvedValueOnce(Response.json(snapshot))
			.mockResolvedValueOnce(Response.json({ ...snapshot, kind: 'revoked' }));
		await expect(getInvoiceSnapshot(context)).resolves.toEqual(snapshot);
		await expect(getInvoiceSnapshot(context)).resolves.toEqual({ kind: 'revoked' });
		checkRequest(0, 'GET', base + '/invoice-snapshot');
	});

	it('records seal usage against the approved contract and signed archive', async () => {
		request.mockResolvedValueOnce(Response.json(receipt, { status: 201 }));
		const { contractId, ...evidence } = seal;
		const input = { ...evidence, contractId, note: '  Supply agreement ', operator: 'ignored' };
		await expect(recordSealUsage(context, input)).resolves.toEqual(receipt);
		checkRequest(0, 'POST', base + '/contracts/contract%2F1/seal-usages', evidence);
	});
});

describe('refusals and unconfirmed results', () => {
	it.each([403, 404, 409])('propagates the HTTP problem for %i without retry or fallback', async (status) => {
		const response = Response.json({ code: 'refused', detail: 'Request refused' }, { status });
		request.mockImplementationOnce(async (_url, options) => {
			if (!options?.onError) throw new Error('Missing problem handler');
			throw await options.onError(response);
		});
		await expect(updateInvoiceDraft(context, draft.id, red)).rejects.toMatchObject({
			status, code: 'refused', detail: 'Request refused'
		});
		expect(problemFromResponse).toHaveBeenCalledWith(response);
		expect(request).toHaveBeenCalledOnce();
	});

	it('preserves session expiry and never turns a list 404 into an empty page', async () => {
		const expired = Object.assign(new Error('Session expired'), { status: 401 });
		request.mockRejectedValueOnce(expired).mockResolvedValueOnce(Response.json({}, { status: 404 }));
		await expect(getInvoiceSnapshot(context)).rejects.toBe(expired);
		await expect(listInvoiceDrafts(context)).rejects.toMatchObject({ status: 404 });
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('discards late data and problem details after a company switch', async () => {
		let current = true;
		const stillCurrent = () => current;
		request.mockResolvedValueOnce(Response.json(draft))
			.mockRejectedValueOnce(Object.assign(new Error('Previous company conflict'), { status: 409 }));
		const pending = getInvoiceDraft({ ...context, stillCurrent }, draft.id);
		const conflict = updateInvoiceDraft({ ...context, stillCurrent }, draft.id, red);
		current = false;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		await expect(conflict).rejects.toMatchObject({ name: 'AbortError' });
		expect(request.mock.calls[0][1]?.stillCurrent).toBe(stillCurrent);
	});

	it('rejects foreign pages, mixed companies, oversized pages and broken cursors', async () => {
		for (const change of [
			{ companyId: '18' }, { items: [{ ...draft, companyId: '18' }] },
			{ items: [draft, draft] }, { nextCursor: '' }, { nextCursor: 'same' }, { items: null }
		]) {
			request.mockResolvedValueOnce(Response.json({ ...page, ...change }));
			await expect(listInvoiceDrafts(context, { limit: 1, cursor: 'same' })).rejects.toThrow();
		}
	});

	it('rejects foreign, duplicate and incomplete snapshot data', async () => {
		for (const change of [
			{ scope: { ...snapshot.scope, companyId: '18' } },
			{ originals: [...snapshot.originals, ...snapshot.originals] }, { bank: {} }
		]) {
			request.mockResolvedValueOnce(Response.json({ ...snapshot, ...change }));
			await expect(getInvoiceSnapshot(context)).rejects.toThrow();
		}
	});

	it('rejects malformed, mismatched and pending receipts', async () => {
		request.mockResolvedValueOnce(new Response('broken'))
			.mockResolvedValueOnce(Response.json({ ...draft, companyId: '18' }))
			.mockResolvedValueOnce(Response.json({ ...draft, invoiceId: 'other' }, { status: 201 }))
			.mockResolvedValueOnce(Response.json({ ...draft, ...red, id: 'other' }))
			.mockResolvedValueOnce(Response.json({ ...draft, ...red, reason: 'discount' }))
			.mockResolvedValueOnce(new Response(null, { status: 202 }));
		await expect(getInvoiceDraft(context, draft.id)).rejects.toThrow();
		await expect(getInvoiceDraft(context, draft.id)).rejects.toThrow();
		await expect(createInvoiceDraft(context, blue)).rejects.toThrow();
		await expect(updateInvoiceDraft(context, draft.id, red)).rejects.toThrow();
		await expect(updateInvoiceDraft(context, draft.id, red)).rejects.toThrow();
		await expect(deleteInvoiceDraft(context, draft.id)).rejects.toThrow();
	});

	it('rejects an unrelated seal usage receipt', async () => {
		for (const change of [{ companyId: '18' }, { contractId: 'other' }, { signedSha256: 'a'.repeat(64) }]) {
			request.mockResolvedValueOnce(Response.json({ ...receipt, ...change }, { status: 201 }));
			await expect(recordSealUsage(context, seal)).rejects.toThrow();
		}
	});
});
