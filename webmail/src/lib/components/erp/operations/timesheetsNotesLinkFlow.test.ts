import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	createV033OpsCnClient, type TimesheetLogRequest, type V033Routes
} from '$lib/api/erp/v033OpsCn';
import ProjectTimesheets from '../project-timesheets/ProjectTimesheets.svelte';
import {
	taskChoices, validateTimesheet,
	type TimesheetDraft, type TimesheetEntry, type TimesheetProject, type TimesheetScope
} from '../project-timesheets/timesheet';

const routes = {
	erp_bom_edge_add: '/api/fixtures/bom',
	erp_expense_claim_submit: '/api/fixtures/submit',
	erp_expense_claim_approve: '/api/fixtures/approve',
	erp_timesheet_log: '/api/fixtures/time',
	erp_jurisdiction_pack_activate: '/api/fixtures/pack',
	erp_bank_statement_import: '/api/fixtures/bank',
	erp_subscription_transition: '/api/fixtures/subscription',
	erp_cn_einvoice_issue: '/api/fixtures/invoice',
	erp_cn_seal_record: '/api/fixtures/seal'
} satisfies V033Routes;
const api = createV033OpsCnClient(routes);
const send = vi.fn<typeof fetch>();
const tenantId = '9007199254740992';
const scope: TimesheetScope = {
	companyId: '9007199254740993', identityId: '27', capabilityKey: 'grant-a', scopeKey: 'session-a'
};
const task = { available: true, projectId: 'launch', id: 'note-review', title: 'Review brief' } as const;
const peer = { ...task, id: 'note-proof', title: 'Proofread' };
const foreign = { ...task, projectId: 'archive', title: 'Archived review' };
const project: TimesheetProject = {
	id: task.projectId, name: 'Launch', billableCap: 1.25, tasks: [foreign, task, peer]
};
const revoked: TimesheetProject = {
	...project, tasks: [foreign, { available: false }, peer]
};
const draft: TimesheetDraft = {
	taskId: task.id, workDate: '2028-02-29', hours: '1,25', billableHours: '1.25'
};

// The host supplies the command separately from the preview. This fixture is fully billable.
function linkedRequest(): TimesheetLogRequest {
	const result = validateTimesheet(draft, project);
	if (!result.ok) throw new Error(result.error);
	const { noteSetTaskId, workDate, hours, billableHours } = result.entry;
	return {
		tenantId, companyId: scope.companyId, employeeUserId: scope.identityId,
		workDate, minutes: hours * 60, billable: billableHours === hours, noteRefId: noteSetTaskId
	};
}

beforeEach(() => {
	vi.stubGlobal('fetch', send.mockReset());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

describe('Project timesheets and NoteSet references (#1960)', () => {
	it('resolves a reused ID only in the selected project and drops ambiguous local links', () => {
		expect(taskChoices(project)).toStrictEqual({ available: [task, peer], hasRevoked: false });
		const ambiguous = { ...project, tasks: [...project.tasks, { ...task, title: 'Duplicate' }] };
		expect(taskChoices(ambiguous)).toStrictEqual({ available: [peer], hasRevoked: false });
		expect(validateTimesheet(draft, ambiguous)).toStrictEqual({ ok: false, error: 'task' });
		expect(taskChoices(revoked)).toStrictEqual({ available: [peer], hasRevoked: true });
		expect(validateTimesheet(draft, revoked)).toStrictEqual({ ok: false, error: 'task' });
	});

	it('clears a revoked preview even when another project still offers the same task ID', async () => {
		const onPreview = vi.fn<(entry: TimesheetEntry) => void>();
		const { container, rerender } = render(ProjectTimesheets, {
			props: { enabled: true, scope, project, onPreview }
		});
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: draft.taskId } });
		await fireEvent.input(screen.getByLabelText('Work date (UTC)'), { target: { value: draft.workDate } });
		await fireEvent.input(screen.getByLabelText('Hours worked'), { target: { value: draft.hours } });
		await fireEvent.input(screen.getByLabelText('Billable hours'), { target: { value: draft.billableHours } });
		await fireEvent.click(screen.getByRole('button'));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			projectId: 'launch', noteSetTaskId: 'note-review', workDate: '2028-02-29',
			hours: 1.25, billableHours: 1.25
		});
		expect(screen.getByRole('status')).toHaveTextContent(task.title);

		await rerender({ project: revoked });
		expect(screen.getByRole('status')).toHaveTextContent('A NoteSet task is no longer available.');
		expect(container.innerHTML).not.toMatch(/note-review|Review brief|Archived review/);
		expect(screen.getByRole('option', { name: peer.title })).toBeInTheDocument();
		expect(screen.getByRole('button')).toBeDisabled();
		const form = container.querySelector('form');
		if (!form) throw new Error('Expected the timesheet form for the remaining task');
		await fireEvent.submit(form);
		await rerender({ project });
		expect(screen.getByRole('combobox')).toHaveValue('');
		expect(screen.getByLabelText('Work date (UTC)')).toHaveValue('');
		expect(screen.getByLabelText('Hours worked')).toHaveValue('');
		expect(screen.getByLabelText('Billable hours')).toHaveValue('0');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(onPreview).toHaveBeenCalledTimes(1);
		expect(send).not.toHaveBeenCalled();
	});

	it('posts only the scoped V033 fields and omits a cleared reference on the next log', async () => {
		const request = linkedRequest();
		send.mockResolvedValueOnce(Response.json('9007199254740995')).mockResolvedValueOnce(Response.json('8'));
		await expect(api.timesheetLog(request, { enabled: true })).resolves.toBe('9007199254740995');
		await expect(api.timesheetLog({ ...request, noteRefId: null }, { enabled: true })).resolves.toBe('8');

		const fields = {
			tenantId, companyId: scope.companyId, employeeUserId: '27',
			workDate: '2028-02-29', minutes: 75, billable: true
		};
		expect(send).toHaveBeenCalledTimes(2);
		for (const [path, options] of send.mock.calls) {
			expect(path).toBe(routes.erp_timesheet_log);
			expect(options).toMatchObject({ method: 'POST', cache: 'no-store' });
			const headers = new Headers(options?.headers);
			expect(headers.get('X-Tenant-Id')).toBe(tenantId);
			expect(headers.get('X-Company-Id')).toBe(scope.companyId);
		}
		expect(send.mock.calls.map(([, options]) => JSON.parse(String(options?.body)))).toStrictEqual([
			{ ...fields, noteRefId: 'note-review' }, fields
		]);
	});

	it('refuses a stale link before dispatch without falling back to an unlinked log', async () => {
		const request = linkedRequest();
		const stillCurrent = () => validateTimesheet(draft, revoked).ok;
		await expect(api.timesheetLog(request, { enabled: true, stillCurrent }))
			.rejects.toMatchObject({ name: 'AbortError' });
		expect(send).not.toHaveBeenCalled();
	});

	it.each([200, 409])('leaves the %i body unread when the task is revoked in flight', async status => {
		let current = project;
		const stillCurrent = () => validateTimesheet(draft, current).ok;
		const response = Response.json(status === 200 ? '9' : { detail: task.title }, { status });
		send.mockImplementationOnce(async () => {
			current = revoked;
			return response;
		});
		await expect(api.timesheetLog(linkedRequest(), { enabled: true, stillCurrent }))
			.rejects.toMatchObject({ name: 'AbortError' });
		expect(send).toHaveBeenCalledTimes(1);
		expect(response.bodyUsed).toBe(false);
	});

	it('discards a receipt if the company changes while reading it, even with the same task ID', async () => {
		const request = linkedRequest();
		let activeCompanyId = request.companyId;
		const response = Response.json('9');
		vi.spyOn(response, 'json').mockImplementationOnce(async () => {
			activeCompanyId = '9007199254740992';
			return '9';
		});
		send.mockResolvedValueOnce(response);
		await expect(api.timesheetLog(request, {
			enabled: true, stillCurrent: () => activeCompanyId === request.companyId
		})).rejects.toMatchObject({ name: 'AbortError' });
		expect(response.json).toHaveBeenCalledTimes(1);
		expect(send).toHaveBeenCalledTimes(1);
	});
});
