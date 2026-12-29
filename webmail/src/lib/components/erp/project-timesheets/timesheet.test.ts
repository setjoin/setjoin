import { describe, expect, it } from 'vitest';
import {
	capHundredths,
	validateTimesheet,
	type TimesheetDraft,
	type TimesheetProject
} from './timesheet';

const project: TimesheetProject = {
	id: 'alpha',
	name: 'Alpha',
	tasks: [
		{ available: true, projectId: 'alpha', id: 'review', title: 'Review' },
		{ available: true, projectId: 'beta', id: 'other', title: 'Other' },
		{ available: false }
	]
};
const draft: TimesheetDraft = {
	taskId: 'review',
	workDate: '2028-02-29',
	hours: '7.50',
	billableHours: '6,25'
};

describe('validateTimesheet', () => {
	it('returns only the project, NoteSet link, UTC day and normalized hours', () => {
		const input = Object.freeze({ ...draft, companyId: 'ignored', tenantId: 'ignored' });
		expect(validateTimesheet(input, project)).toEqual({
			ok: true,
			entry: {
				projectId: 'alpha',
				noteSetTaskId: 'review',
				workDate: '2028-02-29',
				hours: 7.5,
				billableHours: 6.25
			}
		});
	});

	it.each(['', ' ', 'missing', 'other', ' review '])('rejects an unlisted task %j', (taskId) => {
		expect(validateTimesheet({ ...draft, taskId }, project)).toEqual({ ok: false, error: 'task' });
	});

	it('rechecks availability against the latest snapshot', () => {
		expect(validateTimesheet(draft, { ...project, tasks: [{ available: false }] }))
			.toEqual({ ok: false, error: 'task' });
	});

	it('rejects an ambiguous link when the same task ID occurs twice', () => {
		expect(validateTimesheet(draft, { ...project, tasks: [...project.tasks, project.tasks[0]] }))
			.toEqual({ ok: false, error: 'task' });
	});

	it.each([project.id, null, ' '])(
		'rejects a revoked link in either row order with tombstone project %j',
		(projectId) => {
			const revoked = { available: false, id: draft.taskId, projectId } as const;
			for (const tasks of [[revoked, ...project.tasks], [...project.tasks, revoked]]) {
				expect(validateTimesheet(draft, { ...project, tasks }))
					.toEqual({ ok: false, error: 'task' });
			}
		}
	);

	it.each([
		'', '0000-01-01', '2027-02-29', '2100-02-29', '2028-04-31', '2028-13-01',
		'2028-01-00', '2028-2-9', '2028-02-29T00:00:00Z', '2028-02-29+08:00'
	])('rejects impossible or non-calendar input %j', (workDate) => {
		expect(validateTimesheet({ ...draft, workDate }, project)).toEqual({ ok: false, error: 'date' });
	});

	it.each(['', ' ', '-1', 'Infinity', 'NaN', '0x10', '1e1', '3h', '1.234', '1,2.3'])(
		'rejects malformed hours in either field %j',
		(value) => {
			expect(validateTimesheet({ ...draft, hours: value }, project))
				.toEqual({ ok: false, error: 'hours' });
			expect(validateTimesheet({ ...draft, billableHours: value }, project))
				.toEqual({ ok: false, error: 'billable' });
		}
	);

	it.each(['0', '0.00', '24.01', '25'])('rejects %s hours for one day', (hours) => {
		expect(validateTimesheet({ ...draft, hours }, project)).toEqual({ ok: false, error: 'hours' });
	});

	it('rejects oversized decimal input while preserving leading zeros and fixed-point caps', () => {
		const oversized = '9'.repeat(4096);
		expect(validateTimesheet({ ...draft, hours: oversized }, project))
			.toEqual({ ok: false, error: 'hours' });
		expect(validateTimesheet({ ...draft, billableHours: oversized }, project))
			.toEqual({ ok: false, error: 'billable' });
		expect(validateTimesheet({ ...draft, hours: '0'.repeat(4096) + draft.hours }, project))
			.toEqual(validateTimesheet(draft, project));
		expect(capHundredths(1e20)).toBe(10n ** 22n);
	});

	it.each([
		{ hours: '0.01', billableHours: '0', billableCap: 0 },
		{ hours: '.29', billableHours: '0,29', billableCap: 0.29 },
		{ hours: '24', billableHours: '24', billableCap: 24 },
		{ hours: '7,5', billableHours: '6.25', billableCap: 6.25 }
	])('accepts inclusive limits for $hours hours', ({ hours, billableHours, billableCap }) => {
		expect(validateTimesheet({ ...draft, hours, billableHours }, { ...project, billableCap }).ok)
			.toBe(true);
	});

	it('rejects excess billing without silently reducing the entry', () => {
		expect(validateTimesheet({ ...draft, billableHours: '7.51' }, project))
			.toEqual({ ok: false, error: 'overHours' });
		expect(validateTimesheet(draft, { ...project, billableCap: 6.24 }))
			.toEqual({ ok: false, error: 'overCap' });
	});

	it.each([-1, NaN, Infinity, 6.2499, 6.251, 0.001])(
		'fails closed for an invalid project cap %s',
		(billableCap) => {
			expect(validateTimesheet(draft, { ...project, billableCap }))
				.toEqual({ ok: false, error: 'invalidCap' });
		}
	);
});
