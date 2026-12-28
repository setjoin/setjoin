import { describe, expect, it } from 'vitest';
import { buildCompanyHeaders, validateTenantId } from '$lib/api/erp/shared-types';
import { reportingLine, summarizeDirectory, validateLeave, type Employee } from '../hr-leave/hrLeave';
import {
	validateBinding, validateProjectKnowledge, type CompanyTx, type ProjectKnowledge
} from '../project-knowledge/projectKnowledge';
import {
	validateTimesheet, type TimesheetDraft, type TimesheetProject
} from '../project-timesheets/timesheet';
import {
	projectReviews, validateReview, type ReviewDraft, type ReviewScope
} from '../recruitment-appraisal/review';
import { appraisal } from '../recruitment-appraisal/review.fixtures';
import { validateAllocation, type Allocation, type Schedule } from '../resource-planning/capacity';
import {
	expenseChoices, validateExpenseClaim, type ExpenseContext, type ExpenseDraft
} from './expenseClaim';

const scope = { tenantId: '9007199254740996', companyId: '9007199254740993' };
const employee: Employee = {
	id: appraisal.employeeId, name: appraisal.name, managerId: appraisal.viewerId,
	department: 'Design', jobTitle: 'Designer', availableDays: 5, timeOff: []
};
const manager: Employee = {
	...employee, id: appraisal.viewerId, name: 'Sam Lee', managerId: null, jobTitle: 'Design lead'
};
const reviewer: ReviewScope = {
	...scope, viewerId: manager.id, access: 'granted', capabilities: ['manager', 'changeStage']
};
const review = { enabled: true, scope: reviewer, records: [{ ...appraisal, ...scope }] };

const ticket = { fileId: 'rail-ticket', sha256: 'AB'.repeat(32) };
const approver = { ...scope, userId: manager.id, name: manager.name, canApprove: true };
const expenses: ExpenseContext = {
	...scope, requesterId: employee.id, canSubmit: true, approvers: [approver],
	receipts: [{ ...scope, ...ticket, name: 'Rail ticket', available: true }]
};
const claim: ExpenseDraft = {
	purpose: 'Site visit', expenseDate: '2028-02-29', amount: '42,05', currency: 'EUR',
	receipt: ticket, approverId: manager.id
};

const tx: CompanyTx = { ...scope, identityKey: employee.id, canBind: true };
const project = { ...scope, access: 'granted', id: 'studio', title: 'Studio' } as const;
const milestone = {
	...scope, access: 'granted', projectId: project.id, id: 'inspection', title: 'Inspection',
	dueDate: '2028-02-29', pageId: null
} as const;
const page = { ...scope, access: 'granted', id: 'brief', title: 'Site brief' } as const;
const knowledge: ProjectKnowledge = { project, milestones: [milestone], pages: [page] };
const timesheet: TimesheetProject = {
	id: project.id, name: project.title, billableCap: 6.25,
	tasks: [{ available: true, projectId: project.id, id: 'survey', title: 'Site survey' }]
};
const work: TimesheetDraft = {
	taskId: 'survey', workDate: milestone.dueDate, hours: '7,50', billableHours: '6.25'
};

describe('HR and project previews', () => {
	it('uses the exclusive Calendar leave end as the first free instant in resource planning', () => {
		const leave = validateLeave(employee, '2028-02-25', '2028-02-28');
		if (!leave.ok) throw new Error(leave.reason);
		const { employeeId, start, endExclusive } = leave.preview;
		expect(leave.preview).toEqual({
			employeeId: employee.id, start: '2028-02-25', endExclusive: '2028-02-29',
			days: 2, remainingDays: 3
		});

		const schedule: Schedule = {
			resources: [{ id: employee.id, name: employee.name, capacity: 1 }],
			allocations: [{
				resourceId: employeeId, units: 1,
				startUtc: `${start}T00:00Z`, endUtc: `${endExclusive}T00:00Z`
			}]
		};
		const shift: Allocation = {
			resourceId: employee.id, units: 1,
			startUtc: '2028-02-28T23:59Z', endUtc: '2028-02-29T08:00Z'
		};
		expect(validateAllocation(schedule, shift)).toEqual({
			kind: 'conflict', available: 0, peakAt: Date.parse(shift.startUtc)
		});
		expect(validateAllocation(schedule, { ...shift, startUtc: `${work.workDate}T00:00Z` }))
			.toEqual({ kind: 'available', available: 1 });
	});

	it('keeps the milestone page separate from the billable task on the same project visit', () => {
		const view = validateProjectKnowledge(tx, knowledge);
		const row = view?.milestones[0];
		if (!view || row?.kind !== 'milestone') throw new Error('Expected a visible milestone');
		const binding = validateBinding(view, row.id, page.id);
		if (!binding) throw new Error('Expected a page binding');
		expect(binding).toEqual({ projectId: 'studio', milestoneId: 'inspection', pageId: 'brief' });

		const draft = { ...work, workDate: row.dueDate };
		expect(validateTimesheet({ ...draft, taskId: binding.pageId }, timesheet))
			.toEqual({ ok: false, error: 'task' });
		const result = validateTimesheet(draft, timesheet);
		if (!result.ok) throw new Error(result.error);
		expect(result.entry).toStrictEqual({
			projectId: binding.projectId, noteSetTaskId: 'survey', workDate: '2028-02-29',
			hours: 7.5, billableHours: 6.25
		});

		expect(validateExpenseClaim(expenses, { ...claim, expenseDate: result.entry.workDate }))
			.toStrictEqual({
				ok: true,
				claim: {
					purpose: 'Site visit', expenseDate: '2028-02-29', amountMinor: 4205n, currency: 'EUR',
					receipt: { fileId: 'rail-ticket', sha256: 'ab'.repeat(32) }, approverId: manager.id
				}
			});
	});

	it('requires a separate expense grant for the manager who can complete the appraisal', () => {
		const directory = summarizeDirectory([employee, manager]);
		if (!directory) throw new Error('Expected a directory');
		const line = reportingLine(directory, expenses.requesterId);
		if (line?.length !== 2) throw new Error('Expected a manager and direct report');
		const [lead, report] = line;
		const input = {
			...review, scope: { ...reviewer, viewerId: lead.id },
			records: [{ ...appraisal, ...scope, employeeId: report.id }]
		};
		const [row] = projectReviews(input).rows;
		const draft: ReviewDraft = { key: row.key, nextStage: 'completed', audience: '', text: '' };
		expect(validateReview(input, draft)).toStrictEqual({
			ok: true,
			intent: { kind: 'appraisal', id: appraisal.id, revision: appraisal.revision, nextStage: 'completed' }
		});

		const selected = { ...claim, approverId: lead.id };
		expect(validateExpenseClaim(expenses, selected).ok).toBe(true);
		const revoked = { ...expenses, approvers: [{ ...approver, canApprove: false }] };
		expect(expenseChoices(revoked).approvers).toEqual([]);
		expect(validateExpenseClaim(revoked, selected)).toEqual({ ok: false, issue: 'missingApprover' });
	});

	it('prevents the selected approver from approving their own claim or managing their own appraisal', () => {
		const result = validateExpenseClaim(expenses, claim);
		if (!result.ok) throw new Error(result.issue);
		const { approverId } = result.claim;
		expect(validateExpenseClaim({ ...expenses, requesterId: approverId }, claim))
			.toEqual({ ok: false, issue: 'selfApproval' });
		expect(projectReviews({
			...review, records: [{ ...appraisal, ...scope, employeeId: approverId }]
		}).rows).toEqual([]);
	});

	// Each adjacent pair would collapse to one value if converted to a JS number.
	it.each([
		{ ...scope, companyId: '9007199254740992' },
		{ ...scope, tenantId: '9007199254740995' }
	])('drops stale references after switching to tenant $tenantId, company $companyId', (next) => {
		const active = {
			tenantId: String(validateTenantId(next.tenantId)),
			companyId: buildCompanyHeaders(next.companyId)['X-Company-Id']
		};
		expect(active).toEqual(next);
		expect(expenseChoices({ ...expenses, ...active })).toEqual({ receipts: [], approvers: [] });
		expect(validateProjectKnowledge({ ...tx, ...active }, knowledge)).toBeNull();

		const [original] = projectReviews(review).rows;
		const switched = { ...review, scope: { ...reviewer, ...active } };
		expect(projectReviews(switched).rows).toEqual([]);
		const refreshed = { ...switched, records: [{ ...appraisal, ...active }] };
		expect(projectReviews(refreshed).rows).toHaveLength(1);
		expect(validateReview(refreshed, {
			key: original.key, nextStage: 'completed', audience: '', text: ''
		})).toEqual({ ok: false, error: 'unavailable' });
	});

	it('rejects a nonexistent visit day across leave, planning, timesheets and expenses', () => {
		const day = '2028-02-30';
		expect(validateLeave(employee, day, day)).toEqual({ ok: false, reason: 'invalidDate' });
		expect(validateAllocation({
			resources: [{ id: employee.id, name: employee.name, capacity: 1 }], allocations: []
		}, {
			resourceId: employee.id, units: 1, startUtc: `${day}T09:00Z`, endUtc: `${day}T10:00Z`
		})).toEqual({ kind: 'invalidRange' });
		expect(validateTimesheet({ ...work, workDate: day }, timesheet))
			.toEqual({ ok: false, error: 'date' });
		expect(validateExpenseClaim(expenses, { ...claim, expenseDate: day }))
			.toEqual({ ok: false, issue: 'invalidDate' });
	});
});
