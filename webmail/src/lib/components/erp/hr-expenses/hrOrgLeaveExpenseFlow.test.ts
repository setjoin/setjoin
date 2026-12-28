import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { context, first, policy, second } from '../approvals-policy/fixtures';
import { validatePolicy, type ActivePolicy } from '../approvals-policy/policy';
import HrLeavePreview from '../hr-leave/HrLeavePreview.svelte';
import {
	reportingLine, summarizeDirectory, type DirectorySnapshot, type Employee, type LeavePreview
} from '../hr-leave/hrLeave';
import {
	expenseChoices, validateExpenseClaim, type ExpenseContext, type ExpenseDraft
} from './expenseClaim';

const director: Employee = {
	id: 'director', name: 'Lee Park', department: 'Operations', jobTitle: 'Director',
	managerId: null, availableDays: 5, timeOff: []
};
const lead: Employee = {
	...director, id: 'lead', name: 'Robin Lin', department: 'Design', jobTitle: 'Team lead',
	managerId: director.id
};
const member: Employee = {
	...lead, id: 'member', name: 'Kai Hart', jobTitle: 'Designer', managerId: lead.id
};
const snapshot: DirectorySnapshot = {
	scopeKey: 'design-team', employees: [member, director, lead]
};

async function selectEmployee(person: Employee) {
	await fireEvent.change(screen.getByRole('combobox', { name: 'Employee' }), {
		target: { value: person.id }
	});
}

async function enterLeave(firstDay: string, lastDay: string) {
	await fireEvent.input(screen.getByLabelText('First day off'), { target: { value: firstDay } });
	await fireEvent.input(screen.getByLabelText('Last day off'), { target: { value: lastDay } });
}

describe('employee directory and Calendar leave (#1958)', () => {
	afterEach(cleanup);

	it('hides both org chart lists on a cycle and rebuilds them after reassignment', async () => {
		const { rerender } = render(HrLeavePreview, { props: { enabled: true, snapshot } });
		await selectEmployee(lead);
		const line = () => screen.getByRole('list', { name: 'Reporting line' });
		const reports = () => screen.getByRole('list', { name: 'Direct reports' });
		const chain = within(line()).getAllByRole('listitem');
		expect(chain).toHaveLength(2);
		expect(chain[0]).toHaveTextContent(director.name);
		expect(chain[1]).toHaveTextContent(lead.name);
		expect(within(reports()).getByRole('listitem')).toHaveTextContent(member.name);

		const cyclic = [member, lead, { ...director, managerId: lead.id }];
		await rerender({ snapshot: { ...snapshot, employees: cyclic } });
		expect(screen.getByText('The reporting line is incomplete or inconsistent.')).toBeVisible();
		expect(screen.queryByRole('list')).toBeNull();

		const reassigned = [
			{ ...lead, managerId: null }, { ...director, managerId: lead.id },
			{ ...member, managerId: director.id }
		];
		await rerender({ snapshot: { ...snapshot, employees: reassigned } });
		expect(screen.getByRole('combobox')).toHaveValue(lead.id);
		expect(within(line()).getByRole('listitem')).toHaveTextContent(lead.name);
		expect(within(reports()).getByRole('listitem')).toHaveTextContent(director.name);
	});

	it('blocks a replay after Calendar refresh and allows leave starting at the exclusive end', async () => {
		const onpreview = vi.fn<(entry: LeavePreview) => void>();
		const { rerender } = render(HrLeavePreview, { props: { enabled: true, snapshot, onpreview } });
		await selectEmployee(member);
		await enterLeave('2028-03-10', '2028-03-13');
		const preview = screen.getByRole('button', { name: 'Preview Calendar entry' });
		await fireEvent.click(preview);
		expect(onpreview).toHaveBeenCalledExactlyOnceWith({
			employeeId: member.id, start: '2028-03-10', endExclusive: '2028-03-14',
			days: 2, remainingDays: 3
		});

		// The host supplies the updated balance and all-day interval together.
		const [{ start, endExclusive, remainingDays }] = onpreview.mock.calls[0];
		const booked = { ...member, availableDays: remainingDays, timeOff: [{ start, endExclusive }] };
		await rerender({ snapshot: { ...snapshot, employees: [director, lead, booked] } });
		expect(screen.getByRole('status')).toHaveTextContent('overlap existing time off');
		expect(preview).toBeDisabled();
		await fireEvent.click(preview);
		expect(onpreview).toHaveBeenCalledTimes(1);

		await enterLeave(endExclusive, '2028-03-16');
		expect(preview).toBeEnabled();
		await fireEvent.click(preview);
		expect(onpreview).toHaveBeenCalledTimes(2);
		expect(onpreview).toHaveBeenLastCalledWith({
			employeeId: member.id, start: '2028-03-14', endExclusive: '2028-03-17',
			days: 3, remainingDays: 0
		});

		await selectEmployee(lead);
		await enterLeave(start, '2028-03-13');
		await fireEvent.click(screen.getByRole('button', { name: 'Preview Calendar entry' }));
		expect(onpreview).toHaveBeenLastCalledWith({
			employeeId: lead.id, start, endExclusive, days: 2, remainingDays: 3
		});
	});
});

const scope = { tenantId: context.tenantId, companyId: context.companyId };
const receipt = { fileId: 'rail-ticket', sha256: 'AB'.repeat(32) };
const reviewer = { ...scope, userId: lead.id, name: lead.name, canApprove: true };
const expenses: ExpenseContext = {
	...scope, requesterId: member.id, canSubmit: true, approvers: [reviewer],
	receipts: [{ ...scope, ...receipt, name: 'Rail ticket', available: true }]
};
const draft: ExpenseDraft = {
	purpose: 'Client visit', expenseDate: '2028-03-09', amount: '500,00', currency: 'EUR',
	receipt, approverId: lead.id
};

describe('expense approvals (#1959)', () => {
	it('requires a current company grant even for the direct manager in the directory', () => {
		const directory = summarizeDirectory(snapshot.employees);
		if (!directory) throw new Error('Expected a directory');
		const line = reportingLine(directory, expenses.requesterId);
		expect(line).toEqual([director, lead, member]);
		const manager = line?.at(-2);
		if (!manager) throw new Error('Expected a direct manager');
		const selected = { ...draft, approverId: manager.id };
		const foreign = { ...reviewer, companyId: 'company-b' };
		const self = { ...reviewer, userId: member.id, name: member.name };
		const grants = { ...expenses, approvers: [foreign, self, reviewer] };
		expect(expenseChoices(grants).approvers).toEqual([reviewer]);
		expect(validateExpenseClaim(grants, selected))
			.toMatchObject({ ok: true, claim: { approverId: lead.id } });
		expect(validateExpenseClaim(grants, { ...selected, approverId: self.userId }))
			.toEqual({ ok: false, issue: 'selfApproval' });

		const revoked = { ...expenses, approvers: [foreign, self, { ...reviewer, canApprove: false }] };
		expect(expenseChoices(revoked).approvers).toEqual([]);
		expect(validateExpenseClaim(revoked, selected)).toEqual({ ok: false, issue: 'missingApprover' });
	});

	it('requires an independent finance reviewer at the exact expense threshold', () => {
		const result = validateExpenseClaim(expenses, draft);
		if (!result.ok) throw new Error(result.issue);
		const { claim } = result;
		expect(claim).toStrictEqual({
			purpose: 'Client visit', expenseDate: '2028-03-09', amountMinor: 50_000n, currency: 'EUR',
			receipt: { fileId: 'rail-ticket', sha256: 'ab'.repeat(32) }, approverId: lead.id
		});
		const request: ActivePolicy = {
			...policy, requestId: 'expense-1', requesterId: expenses.requesterId, subject: claim.purpose,
			amountMinor: claim.amountMinor, currency: claim.currency,
			tiers: [{ ...first, approvers: [lead] }, { ...second, approvers: [lead, director] }]
		};
		const below = { ...request, amountMinor: claim.amountMinor - 1n };
		expect(validatePolicy(context, below, [claim.approverId])).toMatchObject({
			outcome: 'ready',
			preview: { assignments: [{ tierId: first.id, approverId: lead.id }] }
		});
		expect(validatePolicy(context, request, [claim.approverId]))
			.toMatchObject({ outcome: 'missing', preview: null });
		expect(validatePolicy(context, request, [claim.approverId, claim.approverId]))
			.toMatchObject({ outcome: 'repeated', preview: null });
		const route = validatePolicy(context, request, [claim.approverId, director.id]);
		expect(route).toMatchObject({
			outcome: 'ready',
			preview: {
				requestId: 'expense-1', revision: request.revision,
				assignments: [
					{ tierId: first.id, approverId: lead.id },
					{ tierId: second.id, approverId: director.id }
				]
			}
		});
	});
});
