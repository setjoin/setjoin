import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, ProblemError, problemFromResponse } from '$lib/http';
import {
	createShellShortcut, deleteShellShortcut, ErpDisabledError, getErpShell, getShellShortcut,
	listShellShortcuts, setDefaultShellShortcut, updateShellShortcut,
	type ErpShellOptions, type ShellShortcut, type ShellShortcutInput
} from './shell';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return {
		...actual,
		httpRequest: vi.fn(),
		problemFromResponse: vi.fn(actual.problemFromResponse)
	};
});

const request = vi.mocked(httpRequest);
const enabled = { companyId: 42, erpEnabled: true };
const input = { module: 'sales', label: 'Orders' } satisfies ShellShortcutInput;
const row = { ...input, id: 'nav-1', companyId: '42', isDefault: false } satisfies ShellShortcut;
const base = '/api/erp/shell';

beforeEach(() => {
	request.mockReset();
	vi.mocked(problemFromResponse).mockClear();
});

describe('ERP shell admission', () => {
	it('checks the explicit flag before company, pagination, ID and draft validation on every operation', async () => {
		const off = { companyId: 0 };
		await expect(getErpShell(off)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(listShellShortcuts(off, { limit: 0 })).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(getShellShortcut(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(createShellShortcut(off, { ...input, label: '' })).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(updateShellShortcut(off, '', input)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(deleteShellShortcut(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(setDefaultShellShortcut(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it('rejects absent, inherited and truthy non-boolean flags for a valid company', async () => {
		for (const options of [
			{ companyId: 42 }, { companyId: 42, __proto__: enabled },
			...[undefined, false, 1, 'true', {}].map(erpEnabled => ({ companyId: 42, erpEnabled }))
		]) {
			await expect(getErpShell(options as ErpShellOptions)).rejects.toBeInstanceOf(ErpDisabledError);
		}
		expect(request).not.toHaveBeenCalled();
	});

	it('accepts only positive safe integer company selectors', async () => {
		for (const companyId of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '42', null]) {
			const options = { ...enabled, companyId } as ErpShellOptions;
			await expect(getErpShell(options)).rejects.toThrow(RangeError);
			await expect(createShellShortcut(options, input)).rejects.toThrow(RangeError);
		}
		expect(request).not.toHaveBeenCalled();
	});

	it('rejects malformed path segments and never turns a missing update ID into a create', async () => {
		for (const id of ['', ' ', 'a'.repeat(129), 'a\nb', 'a\u0000', 'a\u007f', '..', 'a/b', 'a?b', 'a%2Fb', undefined]) {
			await expect(getShellShortcut(enabled, id as string)).rejects.toThrow(TypeError);
			await expect(updateShellShortcut(enabled, id as string, input)).rejects.toThrow(TypeError);
			await expect(deleteShellShortcut(enabled, id as string)).rejects.toThrow(TypeError);
			await expect(setDefaultShellShortcut(enabled, id as string)).rejects.toThrow(TypeError);
		}
		expect(request).not.toHaveBeenCalled();
	});

	it('bounds both pagination fields before dispatch', async () => {
		for (const limit of [0, -1, 101, NaN, Infinity, 1.2]) {
			await expect(listShellShortcuts(enabled, { limit })).rejects.toThrow(RangeError);
		}
		for (const offset of [-1, 1_000_001, 0.1, NaN, Infinity]) {
			await expect(listShellShortcuts(enabled, { offset })).rejects.toThrow(RangeError);
		}
		expect(request).not.toHaveBeenCalled();
	});

	it('rejects unknown modules and unusable labels', async () => {
		for (const draft of [
			{ ...input, module: 'constructor' }, { ...input, module: 'unknown' },
			{ ...input, label: ' ' }, { ...input, label: 'a\rb' }, { ...input, label: 'a'.repeat(129) }
		]) {
			await expect(createShellShortcut(enabled, draft as ShellShortcutInput)).rejects.toThrow(TypeError);
		}
		expect(request).not.toHaveBeenCalled();
	});
});

describe('company-scoped navigation', () => {
	it('reads only the ordered module IDs from the query-free gate', async () => {
		const signal = new AbortController().signal;
		request.mockResolvedValueOnce(Response.json(['crm', 'sales']));
		await expect(getErpShell({ ...enabled, signal, companyId: Number.MAX_SAFE_INTEGER }))
			.resolves.toEqual(['crm', 'sales']);
		expect(request).toHaveBeenCalledWith(base, expect.objectContaining({
			method: 'GET', signal, cache: 'no-store', body: undefined,
			headers: { 'X-Company-Id': String(Number.MAX_SAFE_INTEGER) }
		}));
	});

	it('lists, gets, creates, replaces, selects a default and deletes within the same company', async () => {
		const edited = { ...row, label: 'My sales' };
		const selected = { ...edited, isDefault: true };
		request.mockResolvedValueOnce(Response.json([row]))
			.mockResolvedValueOnce(Response.json({ ...row, extra: 'discard' }))
			.mockResolvedValueOnce(Response.json(row, { status: 201 }))
			.mockResolvedValueOnce(Response.json(edited))
			.mockResolvedValueOnce(Response.json(selected))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));

		await expect(listShellShortcuts(enabled, { limit: 100, offset: 1_000_000 })).resolves.toEqual([row]);
		await expect(getShellShortcut(enabled, row.id)).resolves.toEqual(row);
		const draft = { ...row, companyId: '99', isDefault: true };
		await expect(createShellShortcut(enabled, draft)).resolves.toEqual(row);
		await expect(updateShellShortcut(enabled, row.id, edited)).resolves.toEqual(edited);
		await expect(setDefaultShellShortcut(enabled, row.id)).resolves.toEqual(selected);
		await expect(deleteShellShortcut(enabled, row.id)).resolves.toBeUndefined();

		const collection = base + '/shortcuts';
		const item = collection + '/nav-1';
		expect(request.mock.calls.map(([path, options]) => [path, options?.method, options?.body])).toEqual([
			[collection + '?limit=100&offset=1000000', 'GET', undefined],
			[item, 'GET', undefined],
			[collection, 'POST', JSON.stringify(input)],
			[item, 'PUT', JSON.stringify({ ...input, label: edited.label })],
			[item + '/default', 'POST', undefined],
			[item, 'DELETE', undefined]
		]);
		for (const [, options] of request.mock.calls) {
			const headers = new Headers(options?.headers);
			expect(headers.get('X-Company-Id')).toBe('42');
			expect(headers.get('content-type')).toBe(options?.body ? 'application/json' : null);
			expect(options?.cache).toBe('no-store');
		}
	});

	it('keeps concurrent reads independent and applies default pagination', async () => {
		const other = { ...row, companyId: '7', label: 'Other' };
		request.mockResolvedValueOnce(Response.json([row])).mockResolvedValueOnce(Response.json([other]));
		await expect(Promise.all([
			listShellShortcuts(enabled), listShellShortcuts({ ...enabled, companyId: 7 })
		])).resolves.toEqual([[row], [other]]);
		expect(request.mock.calls.map(([url, options]) => [url, options?.headers])).toEqual([
			[base + '/shortcuts?limit=25&offset=0', { 'X-Company-Id': '42' }],
			[base + '/shortcuts?limit=25&offset=0', { 'X-Company-Id': '7' }]
		]);
	});

	it('discards a result after a company switch and blocks subsequent stale requests', async () => {
		let company = 42;
		const options = { ...enabled, stillCurrent: () => company === 42 };
		request.mockResolvedValueOnce(Response.json(row));
		const pending = getShellShortcut(options, row.id);
		company = 7;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		await expect(deleteShellShortcut(options, row.id)).rejects.toMatchObject({ name: 'AbortError' });
		expect(request).toHaveBeenCalledOnce();
	});

	it('checks cancellation again after the body is read', async () => {
		const controller = new AbortController();
		const response = Response.json(row);
		vi.spyOn(response, 'json').mockImplementationOnce(async () => {
			controller.abort();
			return row;
		});
		request.mockResolvedValueOnce(response);
		const options = { ...enabled, signal: controller.signal };
		await expect(getShellShortcut(options, row.id)).rejects.toMatchObject({ name: 'AbortError' });
		await expect(getErpShell(options)).rejects.toMatchObject({ name: 'AbortError' });
		expect(request).toHaveBeenCalledOnce();
	});
});

describe('ERP shell refusals and receipts', () => {
	it('propagates the transport 401 without replaying the operation', async () => {
		const error = Object.assign(new Error('Session expired'), { status: 401 });
		request.mockRejectedValueOnce(error);
		await expect(createShellShortcut(enabled, input)).rejects.toBe(error);
		expect(request).toHaveBeenCalledOnce();
	});

	it.each([403, 404, 409])('keeps problem metadata for %i without exposing record details', async status => {
		const response = Response.json(
			{ code: 'refused', detail: 'Other company', record: { ...row, companyId: '7' } },
			{ status, headers: { 'x-request-id': 'req-1' } }
		);
		request.mockImplementationOnce(async (_, options) => {
			if (!options?.onError || options.allowStatuses?.includes(status)) return response;
			throw await options.onError(response);
		});
		const pending = updateShellShortcut(enabled, row.id, input);
		await expect(pending).rejects.toBeInstanceOf(ProblemError);
		await expect(pending).rejects.toMatchObject({
			status, code: 'refused', requestId: 'req-1', extensions: {},
			detail: `ERP shell request failed (${status})`
		});
		expect(problemFromResponse).toHaveBeenCalledWith(response);
		expect(request).toHaveBeenCalledOnce();
	});

	it('never accepts unknown, duplicate or missing navigation modules or a foreign company header', async () => {
		for (const body of [[], ['sales', 'sales'], ['unknown'], ['toString'], null, { modules: ['sales'] }]) {
			request.mockResolvedValueOnce(Response.json(body));
			await expect(getErpShell(enabled)).rejects.toThrow('Unexpected ERP shell response');
		}
		request.mockResolvedValueOnce(Response.json(['sales'], { headers: { 'X-Company-Id': '7' } }));
		await expect(getErpShell(enabled)).rejects.toThrow('Unexpected ERP shell response');
	});

	it('rejects the entire page for a foreign or malformed row or excess records', async () => {
		for (const bad of [{ companyId: '7' }, { companyId: 42 }, { id: '' }, { isDefault: 1 }, { label: null }]) {
			request.mockResolvedValueOnce(Response.json([row, { ...row, ...bad }]));
			await expect(listShellShortcuts(enabled)).rejects.toThrow('Unexpected ERP shell response');
		}
		request.mockResolvedValueOnce(Response.json([row, row]));
		await expect(listShellShortcuts(enabled, { limit: 1 })).rejects.toThrow('Unexpected ERP shell response');
	});

	it('rejects incorrect targets, unconfirmed changes, incomplete responses and failed deletes', async () => {
		request.mockResolvedValueOnce(Response.json({ ...row, id: 'other' }))
			.mockResolvedValueOnce(Response.json({ ...row, companyId: '7' }))
			.mockResolvedValueOnce(Response.json({ ...row, label: 'Old' }))
			.mockResolvedValueOnce(Response.json(row))
			.mockResolvedValueOnce(Response.json(row, { status: 202 }))
			.mockResolvedValueOnce(new Response('invalid'))
			.mockResolvedValueOnce(new Response(null, { status: 202 }))
			.mockResolvedValueOnce(Response.json({}, { status: 404 }));
		const message = 'Unexpected ERP shell response';
		await expect(getShellShortcut(enabled, row.id)).rejects.toThrow(message);
		await expect(createShellShortcut(enabled, input)).rejects.toThrow(message);
		await expect(updateShellShortcut(enabled, row.id, input)).rejects.toThrow(message);
		await expect(setDefaultShellShortcut(enabled, row.id)).rejects.toThrow(message);
		await expect(createShellShortcut(enabled, input)).rejects.toThrow(message);
		await expect(createShellShortcut(enabled, input)).rejects.toThrow(message);
		await expect(deleteShellShortcut(enabled, row.id)).rejects.toThrow(message);
		await expect(deleteShellShortcut(enabled, row.id)).rejects.toMatchObject({ status: 404 });
	});
});
