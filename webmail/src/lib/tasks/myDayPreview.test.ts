import { describe, expect, it } from 'vitest';
import type { Task } from '$lib/types/jmap';
import { myDayDue, myDayPreview } from './myDayPreview';

const atMs = Date.parse('2024-03-01T00:00:00Z');
const owner = { apiUrl: '/first/jmap', username: 'member@example.test', accountId: '71' };
const row: Task = {
	id: '11', title: 'Review draft', priority: 5, status: 'needs-action',
	dueAt: '2024-02-29T19:30:00.123456-05:00',
	linkedMessageId: '12', linkedMessageReceivedAt: '2023-10-01T09:00:00Z',
	description: 'Mail content', reminderAt: '2024-02-29T12:00:00Z'
};

describe('My Day due dates', () => {
	it('normalizes offsets before comparing the instant with the account day', () => {
		const utc = '2024-03-01T00:30:00.123Z';
		for (const value of [utc, row.dueAt, '2024-03-01T09:30:00.123+0900']) {
			expect(myDayDue(value, 'UTC')).toEqual({ day: '2024-03-01', utc });
			expect(myDayDue(value, 'America/New_York')).toEqual({ day: '2024-02-29', utc });
		}
		expect(myDayDue('2024-01-01T00:15:00+01:00', 'UTC')).toEqual({
			day: '2023-12-31', utc: '2023-12-31T23:15:00.000Z'
		});
	});

	it('keeps floating calendar input separate from UTC instants', () => {
		for (const value of ['2024-02-29', '2024-02-29T23:30']) {
			expect(myDayDue(value, 'Asia/Shanghai')).toEqual({ day: '2024-02-29', utc: null });
		}
	});

	it.each([null, undefined, '', '2023-02-29', '2024-04-31T12:00:00Z', '2024-01-01T24:00Z',
		'2024-01-01T00:00:00+24:00', '2024-01-01T00:00:00Z extra', '0000-01-01T00:00:00Z'
	])('does not roll over or guess a due day for %s', value => {
		expect(myDayDue(value, 'UTC')).toBeNull();
	});
});

describe('My Day personal read projection', () => {
	it('projects task identity only, even when a mail ID collides with another task ID', () => {
		const other = { ...row, id: '12', dueAt: null, title: 'Schedule review' };
		const view = myDayPreview(owner, owner, atMs, ['12', '11'], [row, other]);
		expect(view?.planner.sourceTasks).toEqual([
			{ id: '11', status: 'needs-action' }, { id: '12', status: 'needs-action' }
		]);
		expect(view?.tasks).toStrictEqual([
			{ accountId: '71', id: '11', title: 'Review draft', priority: 5, status: 'needs-action',
				dueAt: '2024-03-01T00:30:00.123Z' },
			{ accountId: '71', id: '12', title: 'Schedule review', priority: 5, status: 'needs-action', dueAt: null }
		]);
		expect(view?.tasks.every(Object.isFrozen)).toBe(true);
		expect(Object.isFrozen(view?.tasks)).toBe(true);
		expect(JSON.stringify(view)).not.toMatch(/linkedMessage|Mail content|2023-10-01|reminderAt/);
		expect(row.dueAt).toBe('2024-02-29T19:30:00.123456-05:00');
	});

	it('rejects a different deployment, user or mailbox even when task IDs overlap', () => {
		for (const source of [null, { ...owner, apiUrl: '/second/jmap' },
			{ ...owner, username: 'other@example.test' }, { ...owner, accountId: '72' }]) {
			expect(myDayPreview(owner, source, atMs, ['11'], [row])).toBeNull();
		}
	});

	it('distinguishes verified empty results from incomplete, ambiguous or foreign batches', () => {
		expect(myDayPreview(owner, owner, atMs, [], [])?.tasks).toEqual([]);
		expect(myDayPreview(owner, owner, atMs, ['11'], [])).toBeNull();
		expect(myDayPreview(owner, owner, atMs, ['12'], [row])).toBeNull();
		expect(myDayPreview(owner, owner, atMs, ['11', '11'], [row, row])).toBeNull();
		expect(myDayPreview(owner, owner, NaN, [], [])).toBeNull();
		for (const extra of [{ listId: 'shared' }, { tenantId: 2 }, { userId: 2 }, { priority: 10 }]) {
			expect(myDayPreview(owner, owner, atMs, ['11'], [{ ...row, ...extra }])).toBeNull();
		}
	});
});
