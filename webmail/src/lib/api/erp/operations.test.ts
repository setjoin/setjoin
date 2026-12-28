import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, ProblemError, problemFromResponse } from '$lib/http';
import {
	changeSuiteBinding, createTicket, dispatchTicket, ErpDisabledError, getTicket,
	listTickets, transitionSubscription, updateTicketState,
	type BindingChange, type OperationsScope, type Ticket, type TicketDraft
} from './operations';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn() };
});

const request = vi.mocked(httpRequest);
const scope = { erpEnabled: true, companyId: 17 };
const draft: TicketDraft = {
	subject: 'Replace display', dueUtc: '2026-12-30T11:00:00Z', priority: 'high', assigneeUserId: 'tech-4'
};
const ticket: Ticket = { ...draft, companyId: 17, id: 'case/7?#', state: 'open' };
const page = { companyId: 17, items: [ticket], nextCursor: null };
const binding: BindingChange = { recordId: 'order/7', app: 'Calendar', itemId: 'visit#1', action: 'link' };
const visit = {
	companyId: 17, ticketId: ticket.id, slotId: 'slot-1', technicianId: 'tech-4',
	startUtc: '2026-12-30T09:00:00Z', endUtc: '2026-12-30T10:00:00Z'
};

beforeEach(() => {
	request.mockReset();
});

describe('ERP operations admission', () => {
	it.each([undefined, false, 'true', 1])('requires a boolean opt-in on every call (%s)', async (flag) => {
		const off: OperationsScope = flag === undefined
			? { companyId: 17 }
			: { companyId: 0, erpEnabled: flag as boolean };
		await expect(listTickets(off, { limit: 0 })).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(getTicket(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(createTicket(off, draft)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(updateTicketState(off, '', 'closed')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(dispatchTicket(off, '', '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(changeSuiteBinding(off, binding)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(transitionSubscription(off, '', 'pause')).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([0, -1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '17', null])(
		'rejects companyId %s without dispatch', async (value) => {
			const invalid = { ...scope, companyId: value as number };
			await expect(listTickets(invalid)).rejects.toThrow(RangeError);
			await expect(createTicket(invalid, draft)).rejects.toThrow(RangeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each(['', ' ', '.', '..', 'a\nb', 'a\u0000', 'a\u007f', 'a\u0085', 'a\u200b', 'x'.repeat(129)])(
		'rejects invalid path, body and cursor identifiers %j', async (id) => {
			await expect(getTicket(scope, id)).rejects.toThrow(TypeError);
			await expect(createTicket(scope, { ...draft, assigneeUserId: id })).rejects.toThrow(TypeError);
			await expect(dispatchTicket(scope, ticket.id, id)).rejects.toThrow(TypeError);
			await expect(changeSuiteBinding(scope, { ...binding, itemId: id })).rejects.toThrow(TypeError);
			await expect(transitionSubscription(scope, id, 'resume')).rejects.toThrow(TypeError);
			await expect(listTickets(scope, { cursor: id })).rejects.toThrow(TypeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each([-1, 0, 1.5, 101, Infinity, NaN])('rejects limit %s', async (limit) => {
		await expect(listTickets(scope, { limit })).rejects.toThrow(RangeError);
		expect(request).not.toHaveBeenCalled();
	});

	it('refuses invalid dates, blank subjects and unrecognized actions before sending', async () => {
		await expect(createTicket(scope, { ...draft, dueUtc: '2026-02-30T10:00:00Z' })).rejects.toThrow();
		await expect(createTicket(scope, { ...draft, subject: '  ' })).rejects.toThrow();
		await expect(changeSuiteBinding(scope, { ...binding, action: 'other' as 'link' })).rejects.toThrow();
		await expect(transitionSubscription(scope, 'sub-2', 'fail' as 'pause')).rejects.toThrow();
		expect(request).not.toHaveBeenCalled();
	});
});

describe('company-scoped operations', () => {
	it('accepts the smallest page and rejects an overfilled response', async () => {
		request.mockResolvedValueOnce(Response.json(page))
			.mockResolvedValueOnce(Response.json({ ...page, items: [ticket, { ...ticket, id: 'case-8' }] }));
		await expect(listTickets(scope, { limit: 1 })).resolves.toEqual({ items: [ticket], nextCursor: null });
		await expect(listTickets(scope, { limit: 1 })).rejects.toThrow();
	});

	it('encodes filters and identifiers, forwards cancellation, and only returns ticket fields', async () => {
		const signal = new AbortController().signal;
		request.mockResolvedValueOnce(Response.json({ ...page, nextCursor: 'next' }))
			.mockResolvedValueOnce(Response.json({ ...ticket, internalNote: 'omitted' }));
		await expect(listTickets({ ...scope, signal }, { limit: 100, cursor: 'p/1&x=2', state: 'open' }))
			.resolves.toEqual({ items: [ticket], nextCursor: 'next' });
		await expect(getTicket(scope, ticket.id)).resolves.toEqual(ticket);
		expect(request).toHaveBeenNthCalledWith(1, '/api/erp/operations/tickets?limit=100&cursor=p%2F1%26x%3D2&state=open',
			expect.objectContaining({ method: 'GET', signal, cache: 'no-store', onError: problemFromResponse }));
		expect(request).toHaveBeenNthCalledWith(2, '/api/erp/operations/tickets/case%2F7%3F%23',
			expect.objectContaining({ method: 'GET' }));
		for (const [, options] of request.mock.calls) {
			expect(new Headers(options?.headers).get('X-Company-Id')).toBe('17');
			expect(options?.body).toBeUndefined();
		}
	});

	it('creates and transitions a ticket without forwarding caller-supplied ownership or state', async () => {
		const input = { ...draft, companyId: 93, tenantId: 'another', state: 'closed' };
		const updated = { ...ticket, state: 'in_progress' };
		request.mockResolvedValueOnce(Response.json(ticket, { status: 201 }))
			.mockResolvedValueOnce(Response.json(updated));
		await expect(createTicket(scope, input)).resolves.toEqual(ticket);
		await expect(updateTicketState(scope, ticket.id, 'in_progress')).resolves.toEqual(updated);
		expect(request).toHaveBeenNthCalledWith(1, '/api/erp/operations/tickets',
			expect.objectContaining({ method: 'POST', body: JSON.stringify(draft) }));
		expect(request).toHaveBeenNthCalledWith(2, '/api/erp/operations/tickets/case%2F7%3F%23',
			expect.objectContaining({ method: 'PATCH', body: JSON.stringify({ state: 'in_progress' }) }));
		for (const [, options] of request.mock.calls) {
			const headers = new Headers(options?.headers);
			expect(headers.get('X-Company-Id')).toBe('17');
			expect(headers.get('Content-Type')).toBe('application/json');
		}
	});

	it('confirms the server-assigned visit and sends only the selected slot', async () => {
		request.mockResolvedValueOnce(Response.json(visit, { status: 201 }));
		await expect(dispatchTicket(scope, ticket.id, visit.slotId)).resolves.toEqual({
			ticketId: ticket.id, slotId: visit.slotId, technicianId: visit.technicianId,
			startUtc: visit.startUtc, endUtc: visit.endUtc
		});
		expect(request).toHaveBeenCalledWith('/api/erp/operations/tickets/case%2F7%3F%23/dispatch',
			expect.objectContaining({
				method: 'POST', body: JSON.stringify({ slotId: visit.slotId }),
				headers: expect.objectContaining({ 'X-Company-Id': '17' })
			}));
	});

	it('links and unlinks a reference in the selected company only', async () => {
		for (const action of ['link', 'unlink'] as const) {
			request.mockResolvedValueOnce(new Response(null, { status: 204 }));
			await expect(changeSuiteBinding(scope, { ...binding, action })).resolves.toBeUndefined();
			expect(request).toHaveBeenLastCalledWith('/api/erp/operations/records/order%2F7/references/Calendar/visit%231',
				expect.objectContaining({
					method: action === 'link' ? 'PUT' : 'DELETE', headers: { 'X-Company-Id': '17' }
				}));
		}
	});

	it('uses a fresh company header for the next call and checks the subscription receipt', async () => {
		const receipt = { companyId: 29, id: 'sub-2', status: 'paused' };
		request.mockResolvedValueOnce(Response.json(page)).mockResolvedValueOnce(Response.json(receipt));
		await listTickets(scope);
		await expect(transitionSubscription({ ...scope, companyId: 29 }, 'sub-2', 'pause')).resolves.toEqual(receipt);
		expect(request).toHaveBeenLastCalledWith('/api/erp/operations/subscriptions/sub-2/actions',
			expect.objectContaining({
				method: 'POST', body: JSON.stringify({ action: 'pause' }),
				headers: expect.objectContaining({ 'X-Company-Id': '29' })
			}));
	});
});

describe('refusals and unconfirmed operations', () => {
	it('propagates the shared 401 handler without opting out of session handling', async () => {
		const expired = Object.assign(new Error('Session expired'), { status: 401 });
		request.mockRejectedValueOnce(expired);
		await expect(listTickets(scope)).rejects.toBe(expired);
		expect(request.mock.calls[0][1]?.allowStatuses).toBeUndefined();
		expect(request.mock.calls[0][1]?.loginRedirect).toBeUndefined();
		expect(request).toHaveBeenCalledOnce();
	});

	it.each([403, 404, 409])('preserves problem status %i and code without disclosing record data', async (status) => {
		request.mockImplementationOnce(async (_, options) => {
			const response = Response.json(
				{ code: 'refused', detail: 'Other company', current: { ...ticket, companyId: 29 } },
				{ status, headers: { 'x-request-id': 'request-7' } }
			);
			expect(options?.allowStatuses).toBeUndefined();
			expect(options?.onError).toBe(problemFromResponse);
			throw await options?.onError?.(response);
		});
		const result = updateTicketState(scope, ticket.id, 'resolved');
		await expect(result).rejects.toBeInstanceOf(ProblemError);
		await expect(result).rejects.toMatchObject({
			status, code: 'refused', requestId: 'request-7', detail: 'ERP operations request failed'
		});
		await expect(result).rejects.toHaveProperty('extensions', {});
		expect(request).toHaveBeenCalledOnce();
	});

	it('refuses stale work before dispatch and after a company switch during a read', async () => {
		let current = false;
		const context = { ...scope, stillCurrent: () => current };
		await expect(listTickets(context)).rejects.toMatchObject({ name: 'AbortError' });
		expect(request).not.toHaveBeenCalled();
		current = true;
		request.mockResolvedValueOnce(Response.json(page));
		const pending = listTickets(context);
		current = false;
		expect(request.mock.calls[0][1]?.stillCurrent?.()).toBe(false);
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
	});

	it('discards a body that completes after cancellation', async () => {
		const controller = new AbortController();
		const response = Response.json(page);
		vi.spyOn(response, 'json').mockImplementationOnce(async () => {
			controller.abort();
			return page;
		});
		request.mockResolvedValueOnce(response);
		await expect(listTickets({ ...scope, signal: controller.signal })).rejects.toMatchObject({ name: 'AbortError' });
	});

	it.each([
		{ ...page, companyId: 29 }, { ...page, items: [ticket, { ...ticket, companyId: 29, id: 'other' }] },
		{ ...page, items: [ticket, ticket] }, { ...page, items: [{ ...ticket, dueUtc: 'tomorrow' }] },
		{ ...page, nextCursor: '\n' }, { ...page, items: null }
	])('rejects a malformed or mixed-company page as a whole (%#)', async (data) => {
		request.mockResolvedValueOnce(Response.json(data));
		await expect(listTickets(scope)).rejects.toThrow();
	});

	it('does not accept a different record, company, slot or state as confirmation', async () => {
		request.mockResolvedValueOnce(Response.json({ ...ticket, id: 'other' }))
			.mockResolvedValueOnce(Response.json({ ...ticket, companyId: 29 }, { status: 201 }))
			.mockResolvedValueOnce(Response.json(ticket))
			.mockResolvedValueOnce(Response.json({ ...visit, slotId: 'other' }, { status: 201 }))
			.mockResolvedValueOnce(Response.json({ companyId: 17, id: 'sub-2', status: 'active' }));
		await expect(getTicket(scope, ticket.id)).rejects.toThrow();
		await expect(createTicket(scope, draft)).rejects.toThrow();
		await expect(updateTicketState(scope, ticket.id, 'closed')).rejects.toThrow();
		await expect(dispatchTicket(scope, ticket.id, visit.slotId)).rejects.toThrow();
		await expect(transitionSubscription(scope, 'sub-2', 'cancel')).rejects.toThrow();
	});

	it('rejects pending writes, malformed JSON and transport loss without replay', async () => {
		request.mockResolvedValueOnce(Response.json(ticket, { status: 202 }))
			.mockResolvedValueOnce(new Response(null, { status: 202 }))
			.mockResolvedValueOnce(new Response('{', { status: 201 }))
			.mockRejectedValueOnce(new TypeError('Connection lost'));
		await expect(createTicket(scope, draft)).rejects.toThrow();
		await expect(changeSuiteBinding(scope, binding)).rejects.toThrow();
		await expect(createTicket(scope, draft)).rejects.toThrow();
		await expect(createTicket(scope, draft)).rejects.toThrow('Connection lost');
		expect(request).toHaveBeenCalledTimes(4);
	});
});
