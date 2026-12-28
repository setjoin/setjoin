import { assert, beforeEach, describe, expect, it, vi } from 'vitest';
import { createV033OpsCnClient } from '$lib/api/erp/v033OpsCn';
import { createV034Phase2Client } from '$lib/api/erp/v034Phase2';
import { httpRequest } from '$lib/http';
import {
	availability, prepareBoard, slaCountdown, utcMillis, validateDispatch, type CalendarSlot
} from '../helpdesk-field-service/dispatch';
import { validateTimesheet, type TimesheetProject } from '../project-timesheets/timesheet';
import { validateAllocation, type Allocation } from '../resource-planning/capacity';
import {
	dunningHold, previewPriceChange, transition, validateSubscription, type SubscriptionSnapshot
} from '../subscriptions/subscription';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

// The host supplies the routes. Only the transport is mocked.
const operations = createV033OpsCnClient({
	erp_bom_edge_add: '/api/fixture/bom',
	erp_expense_claim_submit: '/api/fixture/claims',
	erp_expense_claim_approve: '/api/fixture/approve',
	erp_timesheet_log: '/api/fixture/time',
	erp_jurisdiction_pack_activate: '/api/fixture/pack',
	erp_bank_statement_import: '/api/fixture/bank',
	erp_subscription_transition: '/api/fixture/subscriptions/state',
	erp_cn_einvoice_issue: '/api/fixture/invoice',
	erp_cn_seal_record: '/api/fixture/seal'
});
const helpdesk = createV034Phase2Client({
	erp_migration_batch_create: '/api/fixture/batches',
	erp_migration_mapping_add: '/api/fixture/mappings',
	erp_migration_batch_transition: '/api/fixture/batches/state',
	erp_consolidation_group_create: '/api/fixture/groups',
	erp_intercompany_elimination_post: '/api/fixture/eliminations',
	erp_group_consolidation_totals: '/api/fixture/totals',
	erp_fixed_asset_register: '/api/fixture/assets',
	erp_fixed_asset_depreciate: '/api/fixture/depreciation',
	erp_payroll_run_prepare: '/api/fixture/payroll',
	erp_payroll_run_approve: '/api/fixture/payroll/approve',
	erp_helpdesk_ticket_create: '/api/fixture/tickets',
	erp_helpdesk_ticket_transition: '/api/fixture/tickets/state',
	erp_custom_field_define: '/api/fixture/fields'
});
const send = vi.mocked(httpRequest);
const enabled = { enabled: true };
const company = { tenantId: '42', companyId: '9007199254740993' };
const scope = { ...company, identityId: 'operator', canPreview: true, revoked: false };
const snapshot: SubscriptionSnapshot = {
	...company, identityId: scope.identityId, revoked: false, status: 'active',
	anchor: '2028-01-31', cadence: 'monthly', periodIndex: 0, currency: 'EUR',
	priceMinor: 3100n, failedPayments: 0, pauseAfter: 2
};

beforeEach(() => {
	send.mockReset();
});

describe('Recurring subscriptions (#1973)', () => {
	it('prorates a downgrade after leap-day renewal and carries the new rate into April', () => {
		const initial = validateSubscription(scope, snapshot);
		assert(initial && initial !== 'revoked');
		const renewed = transition(initial, 'renew');
		assert(renewed);
		expect(renewed).toMatchObject({ periodStart: '2028-02-29', periodEnd: '2028-03-31' });
		const change = previewPriceChange(renewed, '1550', '2028-03-16');
		assert(change);
		expect(change.proration).toMatchObject({ totalDays: 31, remainingDays: 15, adjustmentMinor: -750n });
		expect(transition(change.next, 'renew')).toMatchObject({
			periodIndex: 2, periodStart: '2028-03-31', periodEnd: '2028-04-30',
			priceSince: '2028-03-31', priceMinor: 1550n
		});
		expect(send).not.toHaveBeenCalled();
	});

	it('sends a pause at the payment threshold and resumes only after explicit recovery', async () => {
		const current = validateSubscription(scope, { ...snapshot, failedPayments: 1 });
		assert(current && current !== 'revoked');
		const held = transition(current, 'fail');
		assert(held);
		expect(dunningHold(held)).toBe(true);
		expect(transition(held, 'renew')).toBeNull();
		expect(transition(held, 'resume')).toBeNull();
		const subscription = { ...company, subId: '9223372036854775807' };
		send.mockResolvedValueOnce(Response.json(null)).mockResolvedValueOnce(Response.json(null));
		await expect(operations.subscriptionTransition({ ...subscription, state: held.status }, enabled))
			.resolves.toBeNull();

		const settled = transition(held, 'settle');
		assert(settled);
		expect(settled).toMatchObject({ status: 'paused', failedPayments: 0 });
		expect(transition(settled, 'renew')).toBeNull();
		const resumed = transition(settled, 'resume');
		assert(resumed);
		await expect(operations.subscriptionTransition({ ...subscription, state: resumed.status }, enabled))
			.resolves.toBeNull();
		expect(send.mock.calls.map(([path, options]) => [path, options?.body])).toEqual([
			['/api/fixture/subscriptions/state', JSON.stringify({ ...subscription, state: 'paused' })],
			['/api/fixture/subscriptions/state', JSON.stringify({ ...subscription, state: 'active' })]
		]);
	});
});

const slot: CalendarSlot = {
	id: 'morning', technicianId: '81', technicianName: 'Lee', busy: false,
	startUtc: '2028-02-29T09:00:00Z', endUtc: '2028-02-29T10:30:00Z'
};
const request = {
	...company, subject: 'Restore pump service', priority: 'high',
	dueAt: '2028-02-29T10:00:00Z', assigneeUserId: slot.technicianId
};
const scopeKey = 'dispatch-a';
const now = Date.parse('2028-02-29T08:00:00Z');

function dispatchBoard(ticketId: string, slots: CalendarSlot[]) {
	const tickets = [{ id: ticketId, subject: request.subject, dueUtc: request.dueAt }];
	const board = prepareBoard(scopeKey, { scopeKey, tickets, slots });
	assert(board);
	return board;
}

describe('Helpdesk SLA and field service (#1974)', () => {
	it('keeps the SLA clock running when a visit is proposed and work starts', async () => {
		send.mockResolvedValueOnce(Response.json('9007199254740995'));
		const ticketId = await helpdesk.helpdeskTicketCreate(request, enabled);
		const board = dispatchBoard(ticketId, [slot]);
		const visit = validateDispatch(availability(board, []), ticketId, slot.id, now);
		assert(visit);
		const proposed = availability(board, [visit]);
		const [ticket] = proposed.tickets;
		expect(ticket).toMatchObject({ id: '9007199254740995', proposed: true, assigned: false });
		expect(slaCountdown(ticket.due, utcMillis(visit.startUtc))).toEqual({
			state: 'remaining', clock: '01:00:00'
		});
		expect(send).toHaveBeenCalledExactlyOnceWith('/api/fixture/tickets', expect.objectContaining({
			body: JSON.stringify(request)
		}));

		send.mockResolvedValueOnce(Response.json(null));
		await expect(helpdesk.helpdeskTicketTransition({
			...company, ticketId: visit.ticketId, state: 'in_progress'
		}, enabled)).resolves.toBeNull();
		expect(send).toHaveBeenLastCalledWith('/api/fixture/tickets/state', expect.objectContaining({
			body: JSON.stringify({ ...company, ticketId: '9007199254740995', state: 'in_progress' })
		}));
		expect(slaCountdown(ticket.due, Date.parse(request.dueAt))).toEqual({ state: 'due', clock: '00:00:00' });
		expect(slaCountdown(ticket.due, utcMillis(visit.endUtc))).toEqual({ state: 'overdue', clock: '00:30:00' });
	});

	it('discards both pending receipts when the active company changes', async () => {
		let active = company;
		const options = { ...enabled, stillCurrent: () => active.companyId === company.companyId };
		send.mockResolvedValueOnce(Response.json('85')).mockResolvedValueOnce(Response.json(null));
		const ticket = helpdesk.helpdeskTicketCreate(request, options);
		const pause = operations.subscriptionTransition({ ...company, subId: '87', state: 'paused' }, options);
		expect(send).toHaveBeenCalledTimes(2);
		for (const [, init] of send.mock.calls) {
			expect(init?.headers).toMatchObject({ 'X-Company-Id': company.companyId });
			expect(init?.stillCurrent).toBe(options.stillCurrent);
		}
		active = { ...company, companyId: '9007199254740992' };
		expect(validateSubscription({ ...scope, ...active }, snapshot)).toBeNull();
		await Promise.all([
			expect(ticket).rejects.toMatchObject({ name: 'AbortError' }),
			expect(pause).rejects.toMatchObject({ name: 'AbortError' })
		]);
	});
});

describe('Field service capacity and resource billing (#1975)', () => {
	const resource = { id: slot.technicianId, name: slot.technicianName, capacity: 1 };
	const project: TimesheetProject = {
		id: 'service', name: 'Maintenance', billableCap: 1.25,
		tasks: [{ available: true, projectId: 'service', id: 'repair', title: request.subject }]
	};

	it.each([
		{ endUtc: '2028-02-29T09:00:00.001Z', blocked: true },
		{ endUtc: '2028-02-29T09:00:00.000Z', blocked: false }
	])('checks the same technician boundary in dispatch and planning at $endUtc', ({ endUtc, blocked }) => {
		const prior = { ...slot, id: 'prior', busy: true, startUtc: '2028-02-29T08:00:00Z', endUtc };
		const board = dispatchBoard('85', [slot, prior]);
		const visit = validateDispatch(availability(board, []), '85', slot.id, now);
		const allocation: Allocation = {
			resourceId: resource.id, startUtc: prior.startUtc, endUtc: prior.endUtc, units: 1
		};
		const capacity = validateAllocation({ resources: [resource], allocations: [allocation] }, {
			...allocation, startUtc: slot.startUtc, endUtc: slot.endUtc
		});
		if (blocked) expect(visit).toBeNull();
		else expect(visit).toMatchObject({ technicianId: resource.id, slotId: slot.id });
		expect(capacity).toEqual(blocked
			? { kind: 'conflict', available: 0, peakAt: Date.parse(slot.startUtc) }
			: { kind: 'available', available: 1 });
	});

	it('logs separate billable and nonbillable minutes for a capped 90-minute visit', async () => {
		const board = dispatchBoard('85', [slot]);
		const visit = validateDispatch(availability(board, []), '85', slot.id, now);
		assert(visit);
		const hours = (utcMillis(visit.endUtc) - utcMillis(visit.startUtc)) / 3_600_000;
		const draft = {
			taskId: 'repair', workDate: visit.startUtc.slice(0, 10), hours: String(hours), billableHours: '1.50'
		};
		expect(validateTimesheet(draft, project)).toEqual({ ok: false, error: 'overCap' });
		const result = validateTimesheet({ ...draft, billableHours: '1.25' }, project);
		assert(result.ok);
		const { entry } = result;
		const work = {
			...company, employeeUserId: visit.technicianId, workDate: entry.workDate, noteRefId: entry.noteSetTaskId
		};
		send.mockResolvedValueOnce(Response.json('91')).mockResolvedValueOnce(Response.json('92'));
		await expect(operations.timesheetLog({
			...work, minutes: entry.billableHours * 60, billable: true
		}, enabled)).resolves.toBe('91');
		await expect(operations.timesheetLog({
			...work, minutes: (entry.hours - entry.billableHours) * 60
		}, enabled)).resolves.toBe('92');
		const expected = { ...company, employeeUserId: '81', workDate: '2028-02-29' };
		expect(send.mock.calls.map(([path, options]) => [path, options?.body])).toEqual([
			['/api/fixture/time', JSON.stringify({ ...expected, minutes: 75, billable: true, noteRefId: 'repair' })],
			['/api/fixture/time', JSON.stringify({ ...expected, minutes: 15, billable: false, noteRefId: 'repair' })]
		]);
	});

	it('rejects fractional minutes even when the preview accepts hundredths of an hour', async () => {
		const result = validateTimesheet({
			taskId: 'repair', workDate: '2028-02-29', hours: '1.50', billableHours: '1.01'
		}, project);
		assert(result.ok);
		const { entry } = result;
		await expect(operations.timesheetLog({
			...company, employeeUserId: resource.id, workDate: entry.workDate,
			minutes: entry.billableHours * 60, billable: true, noteRefId: entry.noteSetTaskId
		}, enabled)).rejects.toThrow('Expected ERP i32');
		expect(send).not.toHaveBeenCalled();
	});
});
