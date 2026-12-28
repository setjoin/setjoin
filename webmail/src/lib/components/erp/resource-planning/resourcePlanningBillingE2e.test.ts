import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createV033OpsCnClient } from '$lib/api/erp/v033OpsCn';
import { setLocale } from '$lib/i18n';
import ProjectTimesheets from '../project-timesheets/ProjectTimesheets.svelte';
import type { TimesheetEntry, TimesheetProject, TimesheetScope } from '../project-timesheets/timesheet';
import ResourcePlanning from './ResourcePlanning.svelte';
import type { Allocation, Schedule } from './capacity';

const scope: TimesheetScope = {
	companyId: '42', identityId: '81', capabilityKey: 'planning', scopeKey: 'workshop'
};
const project: TimesheetProject = {
	id: 'maintenance', name: 'Maintenance', billableCap: 1.75,
	tasks: [{ available: true, projectId: 'maintenance', id: 'calibrate', title: 'Calibrate meters' }]
};
const schedule: Schedule = {
	resources: [{ id: 'meters', name: 'Test meters', capacity: 4 }],
	allocations: [
		{ resourceId: 'meters', startUtc: '2028-02-29T09:30Z', endUtc: '2028-02-29T11:00Z', units: 1 },
		{ resourceId: 'meters', startUtc: '2028-02-29T08:00Z', endUtc: '2028-02-29T10:00Z', units: 1 }
	]
};
const api = createV033OpsCnClient({
	erp_bom_edge_add: '/api/fixture/bom',
	erp_expense_claim_submit: '/api/fixture/submit',
	erp_expense_claim_approve: '/api/fixture/approve',
	erp_timesheet_log: '/api/fixture/time',
	erp_jurisdiction_pack_activate: '/api/fixture/pack',
	erp_bank_statement_import: '/api/fixture/bank',
	erp_subscription_transition: '/api/fixture/subscription',
	erp_cn_einvoice_issue: '/api/fixture/invoice',
	erp_cn_seal_record: '/api/fixture/seal'
});
const send = vi.fn<typeof fetch>();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', send.mockReset());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

const input = (label: string, value: string) =>
	fireEvent.input(screen.getByLabelText(label), { target: { value } });

async function planMeters(units: string) {
	const onallocate = vi.fn<(proposal: Allocation) => void>();
	render(ResourcePlanning, {
		enabled: true, schedule, onallocate, companyId: scope.companyId,
		identityKey: scope.identityId, capabilityKey: scope.capabilityKey, scopeKey: scope.scopeKey
	});
	await input('Start (UTC)', '2028-02-29T08:30');
	await input('End (UTC)', '2028-02-29T10:45');
	await input('Units', units);
	return { onallocate, add: screen.getByRole('button', { name: 'Add to preview' }) };
}

async function enterWork() {
	const { onallocate, add } = await planMeters('2');
	await fireEvent.click(add);
	expect(onallocate).toHaveBeenCalledExactlyOnceWith({
		resourceId: 'meters', startUtc: '2028-02-29T08:30Z', endUtc: '2028-02-29T10:45Z', units: 2
	});
	// One employee worked the full interval using both meters. The host enters that time separately.
	const [[proposal]] = onallocate.mock.calls;
	const hours = (Date.parse(proposal.endUtc) - Date.parse(proposal.startUtc)) / 3_600_000;
	const onPreview = vi.fn<(entry: TimesheetEntry) => void>();
	const { rerender } = render(ProjectTimesheets, { props: { enabled: true, scope, project, onPreview } });
	const sheet = within(screen.getByRole('region', { name: 'Project timesheet' }));
	await fireEvent.change(sheet.getByLabelText('NoteSet task'), { target: { value: 'calibrate' } });
	await input('Work date (UTC)', proposal.startUtc.slice(0, 10));
	await input('Hours worked', String(hours));
	return {
		onPreview, rerender, status: sheet.getByRole('status'),
		preview: sheet.getByRole('button', { name: 'Preview entry' })
	};
}

describe('Resource planning and timesheet billing (#1975)', () => {
	it('checks peak demand again when a second proposal touches or crosses a release', async () => {
		const { onallocate, add } = await planMeters('3');
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('09:30 UTC. 2 units are available');
		expect(add).toBeDisabled();
		await fireEvent.submit(screen.getByRole('form'));
		expect(onallocate).not.toHaveBeenCalled();

		await input('Units', '2');
		await fireEvent.click(add);
		expect(screen.getByRole('listitem')).toHaveTextContent('Test meters');
		await input('Units', '1');
		await input('Start (UTC)', '2028-02-29T09:59');
		await input('End (UTC)', '2028-02-29T10:45');
		expect(status).toHaveTextContent('09:59 UTC. 0 units are available');
		await fireEvent.submit(screen.getByRole('form'));
		expect(onallocate).toHaveBeenCalledTimes(1);

		await input('Start (UTC)', '2028-02-29T10:00');
		expect(status).toHaveTextContent('1 unit is available throughout this period. 0 would remain.');
		await fireEvent.click(add);
		expect(onallocate).toHaveBeenNthCalledWith(2, {
			resourceId: 'meters', startUtc: '2028-02-29T10:00Z', endUtc: '2028-02-29T10:45Z', units: 1
		});
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		expect(send).not.toHaveBeenCalled();
	});

	it('logs 105 billable and 30 nonbillable minutes for one employee using two meters', async () => {
		const { onPreview, preview, status } = await enterWork();
		await input('Billable hours', '2.26');
		expect(status).toHaveTextContent('Billable hours cannot exceed hours worked.');
		expect(preview).toBeDisabled();
		await input('Billable hours', '1.76');
		expect(status).toHaveTextContent('Billable hours exceed the project limit.');
		expect(preview).toBeDisabled();
		await input('Billable hours', '1,75');
		await fireEvent.click(preview);
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			projectId: 'maintenance', noteSetTaskId: 'calibrate', workDate: '2028-02-29',
			hours: 2.25, billableHours: 1.75
		});
		expect(send).not.toHaveBeenCalled();

		// Only explicit host commands log time. Both portions retain the same task and work date.
		const [[entry]] = onPreview.mock.calls;
		const work = {
			tenantId: '17', companyId: scope.companyId, employeeUserId: scope.identityId,
			workDate: entry.workDate, noteRefId: entry.noteSetTaskId
		};
		send.mockResolvedValueOnce(Response.json('91')).mockResolvedValueOnce(Response.json('92'));
		await expect(api.timesheetLog({
			...work, minutes: entry.billableHours * 60, billable: true
		}, { enabled: true })).resolves.toBe('91');
		await expect(api.timesheetLog({
			...work, minutes: (entry.hours - entry.billableHours) * 60
		}, { enabled: true })).resolves.toBe('92');
		const expected = {
			tenantId: '17', companyId: '42', employeeUserId: '81',
			workDate: '2028-02-29', noteRefId: 'calibrate'
		};
		expect(send.mock.calls.map(([path, options]) => {
			expect(path).toBe('/api/fixture/time');
			expect(options?.method).toBe('POST');
			return JSON.parse(String(options?.body));
		})).toStrictEqual([
			{ ...expected, minutes: 105, billable: true },
			{ ...expected, minutes: 30, billable: false }
		]);
	});

	it('invalidates a billable preview when the cap drops to zero but keeps the hours worked', async () => {
		const { onPreview, preview, status, rerender } = await enterWork();
		await input('Billable hours', '1.75');
		await fireEvent.click(preview);
		expect(status).toHaveTextContent('2.25 h · 1.75 h billable');
		await rerender({ project: { ...project, billableCap: 0 } });
		expect(status).toHaveTextContent('Billable hours exceed the project limit.');
		expect(preview).toBeDisabled();
		const form = preview.closest('form');
		if (!form) throw new Error('Missing timesheet form');
		await fireEvent.submit(form);
		expect(onPreview).toHaveBeenCalledTimes(1);
		expect(screen.getByLabelText('Billable hours')).toHaveValue('1.75');
		await input('Billable hours', '0');
		await fireEvent.click(preview);
		expect(onPreview).toHaveBeenNthCalledWith(2, {
			projectId: 'maintenance', noteSetTaskId: 'calibrate', workDate: '2028-02-29',
			hours: 2.25, billableHours: 0
		});
		expect(screen.getByRole('listitem')).toHaveTextContent('Test meters');
		expect(send).not.toHaveBeenCalled();
	});
});
