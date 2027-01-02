import { describe, expect, it } from 'vitest';
import { reportingLine, summarizeDirectory, validateLeave, type Employee } from './hrLeave';

const employee: Employee = {
	id: 'lead',
	name: 'Toni Lin',
	department: 'Design',
	jobTitle: 'Team lead',
	managerId: 'head',
	availableDays: 5,
	timeOff: [],
};

describe('employee directory', () => {
	it('counts distinct departments and visible managers independently of row order', () => {
		const head = { ...employee, id: 'head', department: 'Operations', managerId: null };
		const member = { ...employee, id: 'member', managerId: employee.id };
		const peer = { ...member, id: 'peer' };
		const directory = summarizeDirectory([member, head, peer, employee]);
		if (!directory) throw new Error('Expected a directory');
		expect(directory.byId.size).toBe(4);
		expect(directory.departmentCount).toBe(2);
		expect(directory.managerCount).toBe(2);
		expect(directory.reports.get(employee.id)).toEqual([member, peer]);
		expect(reportingLine(directory, member.id)).toEqual([head, employee, member]);
		expect(reportingLine(directory, head.id)).toEqual([head]);
		expect(reportingLine(directory, 'unknown')).toBeNull();
	});

	it('rejects ambiguous identifiers', () => {
		expect(summarizeDirectory([employee, { ...employee }])).toBeNull();
		expect(summarizeDirectory([{ ...employee, id: ' ' }])).toBeNull();
	});

	it('excludes self-reports from manager totals without hiding a broken reporting line', () => {
		const self = { ...employee, managerId: employee.id };
		const alone = summarizeDirectory([self]);
		if (!alone) throw new Error('Expected a directory');
		expect(alone.managerCount).toBe(0);
		expect(alone.reports.has(self.id)).toBe(false);
		expect(reportingLine(alone, self.id)).toBeNull();

		const member = { ...employee, id: 'member', managerId: self.id };
		const team = summarizeDirectory([member, self]);
		if (!team) throw new Error('Expected a directory');
		expect(team.managerCount).toBe(1);
		expect(team.reports.get(self.id)).toEqual([member]);
		expect(reportingLine(team, member.id)).toBeNull();
	});

	it.each([
		{ employees: [employee] },
		{ employees: [{ ...employee, managerId: employee.id }] },
		{ employees: [employee, { ...employee, id: 'head', managerId: employee.id }] },
	])('stops on missing or cyclic managers %#', ({ employees }) => {
		const directory = summarizeDirectory(employees);
		if (!directory) throw new Error('Expected distinct employees');
		expect(reportingLine(directory, employee.id)).toBeNull();
	});
});

describe('Calendar leave estimates', () => {
	it.each([
		['', '2028-02-29', 'incomplete'],
		['2028-02-29', '', 'incomplete'],
		['2027-02-29', '2027-03-01', 'invalidDate'],
		['2028-02-29', '2028-02-30', 'invalidDate'],
		['2028-2-29', '2028-03-01', 'invalidDate'],
		['2028-02-29T00:00:00Z', '2028-03-01', 'invalidDate'],
		['0000-01-01', '2028-03-01', 'invalidDate'],
		['9999-12-30', '9999-12-31', 'invalidDate'],
		['2028-03-01', '2028-02-29', 'reversed'],
		['2028-03-04', '2028-03-05', 'noWorkdays'],
	])('rejects %s through %s as %s', (first, last, reason) => {
		expect(validateLeave(employee, first, last)).toEqual({ ok: false, reason });
	});

	it.each([
		{ first: '2028-02-29', last: '2028-02-29', endExclusive: '2028-03-01', days: 1 },
		{ first: '2028-02-28', last: '2028-03-05', endExclusive: '2028-03-06', days: 5 },
		{ first: '2028-03-10', last: '2028-03-13', endExclusive: '2028-03-14', days: 2 },
		{ first: '2027-12-31', last: '2028-01-03', endExclusive: '2028-01-04', days: 2 },
	])('converts $first through $last to an all-day interval', ({ first, last, endExclusive, days }) => {
		expect(validateLeave(employee, first, last)).toEqual({
			ok: true,
			preview: { employeeId: 'lead', start: first, endExclusive, days, remainingDays: 5 - days },
		});
	});

	it('accepts adjacent entries and rejects partial, contained and enclosing overlaps', () => {
		const booked = {
			...employee,
			timeOff: [{ start: '2028-03-07', endExclusive: '2028-03-10' }],
		};
		expect(validateLeave(booked, '2028-03-06', '2028-03-06').ok).toBe(true);
		expect(validateLeave(booked, '2028-03-10', '2028-03-10').ok).toBe(true);
		for (const [first, last] of [
			['2028-03-06', '2028-03-07'],
			['2028-03-08', '2028-03-08'],
			['2028-03-09', '2028-03-10'],
			['2028-03-06', '2028-03-10'],
		]) {
			expect(validateLeave(booked, first, last)).toEqual({ ok: false, reason: 'overlap' });
		}
	});

	it.each([-1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])('rejects a balance of %s', (availableDays) => {
		expect(validateLeave({ ...employee, availableDays }, '2028-02-29', '2028-02-29'))
			.toEqual({ ok: false, reason: 'unavailable' });
	});

	it('does not approve dates against inconsistent Calendar entries', () => {
		const timeOff = [{ start: '2028-03-05', endExclusive: '2028-03-05' }];
		expect(validateLeave({ ...employee, timeOff }, '2028-02-29', '2028-02-29'))
			.toEqual({ ok: false, reason: 'unavailable' });
	});

	it('reports the shortfall without consuming the balance', () => {
		expect(validateLeave(Object.freeze({ ...employee }), '2028-02-28', '2028-03-07'))
			.toEqual({ ok: false, reason: 'insufficient', days: 7, shortfall: 2 });
		expect(validateLeave({ ...employee, availableDays: 0 }, '2028-02-29', '2028-02-29'))
			.toEqual({ ok: false, reason: 'insufficient', days: 1, shortfall: 1 });
	});
});
