import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { describe, expect, it, vi } from 'vitest';
import { createMyDayPlanner, updateMyDayPlanner, type MyDayPlanner } from '$lib/tasks/myDayPlanner';
import type { Task } from '$lib/types/jmap';
import MyDayPlannerPanel from './MyDayPlannerPanel.svelte';

const accountId = 'personal';
const zone = 'Asia/Shanghai';
const atMs = Date.parse('2026-04-09T16:00:00Z');
const tasks: readonly (Task & { accountId: string })[] = [
	{ accountId, id: 'a', title: 'Review brief', status: 'in-progress', priority: 9,
		dueAt: '2026-04-09T15:59:59Z', listId: 'restricted-list', linkedMessageId: 'private-message',
		linkedMessageReceivedAt: '2025-02-11T06:42:01Z', description: 'Confidential mail body' },
	{ accountId, id: 'b', title: 'Call Lee', status: 'needs-action', priority: 5, dueAt: '2026-04-09T16:00:00Z' },
	{ accountId, id: 'c', title: 'Book room', status: 'needs-action', priority: 9 },
	{ accountId, id: 'd', title: 'File receipts', status: 'needs-action', priority: 1, dueAt: '2026-04-11' },
	{ accountId, id: 'e', title: 'Archived', status: 'completed', priority: 9 },
	{ accountId, id: 'f', title: 'Withdrawn', status: 'cancelled', priority: 9 },
	{ accountId: 'other', id: 'a', title: 'Foreign title', status: 'needs-action', priority: 9 },
];

function plan(time: number, ...ids: string[]) {
	let snapshot = createMyDayPlanner(accountId, zone, time, tasks);
	for (const taskId of ids) {
		snapshot = updateMyDayPlanner(snapshot, { accountId, atMs: time, type: 'add', taskId });
	}
	return snapshot;
}

const button = (name: string) => screen.getByRole('button', { name });
const tab = (name: string) => screen.getByRole('tab', { name });
const checkbox = (name: string) => screen.getByRole('checkbox', { name });
const status = () => screen.getByRole('status');

// jsdom does not synthesize the native click for keyboard activation.
async function activate(control: HTMLElement, key: 'Enter' | ' ') {
	control.focus();
	expect(control).toHaveFocus();
	if (!await fireEvent.keyDown(control, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(control, { key })) return;
	await fireEvent.click(control);
}

describe('My Day planner', () => {
	it('uses the account day, preserves plan order and suggests each eligible task once', () => {
		render(MyDayPlannerPanel, { planner: plan(atMs, 'd', 'c'), tasks, atMs });
		const panel = screen.getByRole('region', { name: 'My Day' });
		expect(panel).toHaveTextContent('2026-04-10');
		expect(panel).toHaveTextContent('0 of 2 complete');
		const planned = within(screen.getByRole('list', { name: 'Planned tasks' }));
		expect(planned.getAllByRole('listitem').map(row => row.textContent)).toEqual([
			expect.stringContaining('File receipts'), expect.stringContaining('Book room'),
		]);
		const suggested = within(screen.getByRole('tabpanel', { name: 'Suggested' }));
		expect(suggested.getAllByRole('listitem')).toHaveLength(2);
		expect(suggested.getByText('Overdue · Important')).toBeVisible();
		expect(suggested.getByText('Due today')).toBeVisible();
		expect(panel).not.toHaveTextContent(/Archived|Withdrawn|Foreign title/);
		expect(status()).toHaveAttribute('aria-live', 'polite');
		expect(status()).toHaveAttribute('aria-atomic', 'true');
	});

	it('navigates filters with roving focus and resets with Escape', async () => {
		render(MyDayPlannerPanel, { planner: plan(atMs), tasks, atMs });
		const filters = screen.getByRole('tablist', { name: 'Suggestions' });
		expect(within(filters).getAllByRole('tab', { selected: true })).toEqual([tab('Suggested')]);
		tab('Suggested').focus();
		await fireEvent.keyDown(tab('Suggested'), { key: 'ArrowRight' });
		expect(tab('Overdue')).toHaveFocus();
		expect(tab('Suggested')).toHaveAttribute('tabindex', '-1');
		expect(tab('Overdue')).toHaveAttribute('aria-controls', screen.getByRole('tabpanel').id);
		expect(status()).toHaveTextContent('Overdue, 1 task.');
		expect(button('Add to My Day — Review brief')).toBeEnabled();
		await fireEvent.keyDown(tab('Overdue'), { key: 'ArrowRight' });
		expect(tab('Due today')).toHaveAttribute('aria-selected', 'true');
		expect(screen.queryByText('Review brief')).toBeNull();
		expect(button('Add to My Day — Call Lee')).toBeVisible();
		await fireEvent.click(tab('Important'));
		expect(status()).toHaveTextContent('Important, 2 tasks.');
		await fireEvent.keyDown(tab('Important'), { key: 'Escape' });
		expect(tab('Suggested')).toHaveFocus();
		await fireEvent.keyDown(tab('Suggested'), { key: 'ArrowLeft' });
		expect(tab('All open')).toHaveFocus();
		expect(screen.getByText('File receipts')).toBeVisible();
		await fireEvent.keyDown(tab('All open'), { key: 'Home' });
		expect(tab('Suggested')).toHaveFocus();
		await fireEvent.keyDown(tab('Suggested'), { key: 'End' });
		expect(tab('All open')).toHaveFocus();
	});

	it('adds, completes, reopens and removes without mutating inputs or exposing mail references', async () => {
		const planner = plan(atMs);
		const onChange = vi.fn<(next: MyDayPlanner) => void>();
		const { container } = render(MyDayPlannerPanel, { planner, tasks, atMs, onChange });
		const privateFields = /restricted-list|private-message|2025-02-11|Confidential mail body|Foreign title/;
		expect(container.innerHTML).not.toMatch(privateFields);
		expect(screen.getByText('Choose a task below to plan your day.')).toBeVisible();
		await activate(button('Add to My Day — Review brief'), 'Enter');
		expect(status()).toHaveTextContent('Added Review brief to My Day.');
		expect(tab('Suggested')).toHaveFocus();
		expect(onChange.mock.calls[0][0].taskIds).toEqual(['a']);
		expect(screen.queryByRole('button', { name: 'Add to My Day — Review brief' })).toBeNull();
		await activate(checkbox('Complete — Review brief'), ' ');
		expect(checkbox('Reopen — Review brief')).toBeChecked();
		expect(checkbox('Reopen — Review brief')).toHaveFocus();
		expect(status()).toHaveTextContent('Completed Review brief.');
		expect(screen.getByText('1 of 1 complete')).toBeVisible();
		expect(onChange.mock.calls[1][0].sourceTasks[0]).toEqual({ id: 'a', status: 'completed' });
		expect(container.innerHTML).not.toMatch(privateFields);
		await fireEvent.click(checkbox('Reopen — Review brief'));
		expect(checkbox('Complete — Review brief')).not.toBeChecked();
		expect(checkbox('Complete — Review brief')).toHaveFocus();
		expect(onChange.mock.calls[2][0].sourceTasks[0]).toEqual({ id: 'a', status: 'needs-action' });
		await activate(button('Remove from My Day — Review brief'), ' ');
		expect(status()).toHaveTextContent('Removed Review brief from My Day.');
		expect(button('Add to My Day — Review brief')).toBeEnabled();
		expect(onChange).toHaveBeenCalledTimes(4);
		expect(onChange.mock.calls[3][0].taskIds).toEqual([]);
		expect(JSON.stringify(onChange.mock.calls)).not.toMatch(privateFields);
		expect(planner.taskIds).toEqual([]);
		expect(planner.sourceTasks[0].status).toBe('in-progress');
	});

	it.each(['Complete', 'Reopen'])('retires a held %s checkbox when a refresh reverses its action', async action => {
		const open = plan(atMs, 'a');
		const done = updateMyDayPlanner(open, { accountId, atMs, type: 'complete', taskId: 'a' });
		const planner = action === 'Complete' ? open : done;
		const onChange = vi.fn();
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks, atMs, onChange });
		const first = checkbox(`${action} — Review brief`);
		first.focus();
		await fireEvent.keyDown(first, { key: ' ' });
		await rerender({ planner: { ...planner } });
		expect(first).toHaveFocus();

		await rerender({ planner: action === 'Complete' ? done : open });
		expect(first).not.toBeInTheDocument();
		const next = checkbox(action === 'Complete' ? 'Reopen — Review brief' : 'Complete — Review brief');
		expect(next).not.toHaveFocus();
		expect(onChange).not.toHaveBeenCalled();
		await activate(next, ' ');
		expect(onChange).toHaveBeenCalledOnce();
		expect(checkbox(`${action} — Review brief`)).toHaveFocus();
	});

	it.each(['Carry over', 'Start fresh'])('offers %s at account midnight for unfinished tasks only', async choice => {
		const yesterday = atMs - 1;
		const planner = updateMyDayPlanner(plan(yesterday, 'c', 'b', 'a'), {
			accountId, atMs: yesterday, type: 'complete', taskId: 'b',
		});
		const onChange = vi.fn<(next: MyDayPlanner) => void>();
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks, atMs: yesterday, onChange });
		expect(checkbox('Reopen — Call Lee')).toBeChecked();
		await rerender({ atMs });
		expect(screen.getByRole('group', { name: /unfinished tasks from yesterday/ })).toBeVisible();
		expect(screen.queryByText('Call Lee')).toBeNull();
		expect(checkbox('Complete — Book room')).toBeDisabled();
		expect(onChange).not.toHaveBeenCalled();
		await fireEvent.click(button(choice));
		expect(screen.queryByRole('group')).toBeNull();
		expect(screen.getByRole('heading', { name: 'Planned' })).toHaveFocus();
		expect(onChange).toHaveBeenCalledOnce();
		const next = onChange.mock.calls[0][0];
		expect(next.day).toBe('2026-04-10');
		expect(next.taskIds).toEqual(choice === 'Carry over' ? ['c', 'a'] : []);
		expect(next.sourceTasks).toBe(planner.sourceTasks);
		expect(screen.queryByText('Call Lee')).toBeNull();
	});

	it('distinguishes no filter matches from an empty account', async () => {
		const { rerender } = render(MyDayPlannerPanel, { planner: plan(atMs, 'a'), tasks, atMs });
		await fireEvent.click(tab('Overdue'));
		expect(screen.getByText('No matches. Try another filter.')).toBeVisible();
		await rerender({ planner: createMyDayPlanner(accountId, zone, atMs, []), tasks: [] });
		expect(screen.getByText('No more open tasks.')).toBeVisible();
		expect(screen.queryByRole('checkbox')).toBeNull();
	});

	it('requires matching unplanned sources and details before reporting a read-only preview', async () => {
		const planner = createMyDayPlanner(accountId, zone, atMs, [tasks[0]]);
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks: [], atMs, readOnly: true });
		for (const details of [[], [tasks[1], tasks[6]], [tasks[0], tasks[1]]]) {
			await rerender({ tasks: details });
			expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
			expect(screen.queryByText('No more open tasks.')).toBeNull();
			expect(screen.queryByRole('tablist')).toBeNull();
		}

		await rerender({ tasks: [tasks[0], tasks[6]] });
		expect(button('Add to My Day — Review brief')).toBeDisabled();
		await rerender({ planner: createMyDayPlanner(accountId, zone, atMs, []), tasks: [] });
		expect(screen.getByText('No more open tasks.')).toBeVisible();
	});

	it('does not report an empty preview when a detail has no account identity', async () => {
		const planner = createMyDayPlanner(accountId, zone, atMs, []);
		const unowned = { ...tasks[0] };
		Reflect.deleteProperty(unowned, 'accountId');
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks: [unowned], atMs, readOnly: true });
		expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
		expect(screen.queryByText('No more open tasks.')).toBeNull();
		await rerender({ tasks: [tasks[6]] });
		expect(screen.getByText('No more open tasks.')).toBeVisible();
	});

	it.each([false, true])('withholds suggestions on malformed priority and recovers (readOnly=%s)', async readOnly => {
		const task = tasks[2];
		const planner = createMyDayPlanner(accountId, zone, atMs, [task]);
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks: [task], atMs, readOnly });
		for (const priority of [undefined, '9', NaN, -1, 8.5, 10]) {
			const malformed = { ...task };
			Reflect.set(malformed, 'priority', priority);
			await rerender({ tasks: [malformed] });
			expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
			expect(screen.queryByRole('tablist')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		}

		await rerender({ tasks: [{ ...task, priority: 0 }] });
		expect(screen.getByText('No matches. Try another filter.')).toBeVisible();
		await rerender({ tasks: [task] });
		expect(button('Add to My Day — Book room')).toBeVisible();
		await fireEvent.click(tab('Important'));
		expect(button('Add to My Day — Book room')).toBeVisible();
	});

	it('keeps floating dates on the account calendar and ignores unusable due times', async () => {
		const dated = [
			{ ...tasks[0], dueAt: '2026-04-10' },
			{ ...tasks[1], dueAt: '2026-04-10T23:30' },
			{ ...tasks[3], dueAt: '0000-01-01T12:00:00Z' },
		];
		render(MyDayPlannerPanel, { planner: plan(atMs), tasks: dated, atMs });
		await fireEvent.click(tab('Due today'));
		expect(button('Add to My Day — Review brief')).toBeVisible();
		expect(button('Add to My Day — Call Lee')).toBeVisible();
		await fireEvent.click(tab('Overdue'));
		expect(screen.queryByRole('button')).toBeNull();
		await fireEvent.click(tab('All open'));
		expect(button('Add to My Day — File receipts')).toBeVisible();
	});

	it('keeps an older plan intact while rollover is read-only', async () => {
		const planner = plan(Date.parse('2026-04-06T12:00:00Z'), 'a');
		const onChange = vi.fn();
		render(MyDayPlannerPanel, { planner, tasks, atMs, readOnly: true, onChange });
		expect(screen.getByRole('group', { name: /from 2026-04-06/ })).toBeVisible();
		expect(button('Carry over')).toBeDisabled();
		expect(button('Start fresh')).toBeDisabled();
		await fireEvent.click(button('Start fresh'));
		expect(onChange).not.toHaveBeenCalled();
		expect(checkbox('Complete — Review brief')).toBeDisabled();
	});

	it.each([atMs, atMs - 1])('blocks a foreign status for a matching planned ID from %i', async time => {
		const planner = plan(time, 'a');
		const [first, ...rest] = planner.sourceTasks;
		const foreign = { ...first, accountId: 'other', status: 'completed' as const };
		const { rerender } = render(MyDayPlannerPanel, {
			planner: { ...planner, sourceTasks: [foreign, ...rest] }, tasks, atMs,
		});
		expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();

		const local = { ...first, accountId };
		await rerender({ planner: { ...planner, sourceTasks: [local, ...rest] } });
		expect(checkbox('Complete — Review brief')).toBeVisible();
	});

	it('blocks rollover until every planned member has details for this account', async () => {
		const planner = plan(atMs - 1, 'a', 'b');
		const onChange = vi.fn<(next: MyDayPlanner) => void>();
		// The other account's matching ID cannot stand in for the missing member.
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks: tasks.slice(1), atMs, onChange });
		expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText('Foreign title')).toBeNull();
		expect(onChange).not.toHaveBeenCalled();

		await rerender({ tasks });
		expect(screen.getAllByRole('checkbox')).toHaveLength(2);
		await fireEvent.click(button('Start fresh'));
		expect(onChange).toHaveBeenCalledOnce();
		expect(onChange.mock.calls[0][0].taskIds).toEqual([]);
		expect(planner.taskIds).toEqual(['a', 'b']);
	});

	it('keeps local additions blocked on missing details until recovery and drops them on revocation', async () => {
		const onChange = vi.fn();
		const { rerender } = render(MyDayPlannerPanel, { planner: plan(atMs), tasks, atMs, onChange });
		await fireEvent.click(button('Add to My Day — Review brief'));
		await rerender({ tasks: tasks.slice(1) });
		expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(status().textContent).toBe('');

		await rerender({ tasks });
		expect(checkbox('Complete — Review brief')).toBeEnabled();
		await rerender({ revoked: true });
		await rerender({ revoked: false });
		expect(button('Add to My Day — Review brief')).toBeEnabled();
		expect(onChange).toHaveBeenCalledOnce();
	});

	it('does not restore yesterday’s writable plan when the clock moves back after Start fresh', async () => {
		const planner = plan(atMs - 1, 'a');
		const onChange = vi.fn();
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks, atMs, onChange });
		await fireEvent.click(button('Start fresh'));
		await rerender({ atMs: atMs - 1 });
		expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();

		await rerender({ atMs });
		expect(screen.queryByRole('group')).toBeNull();
		expect(button('Add to My Day — Review brief')).toBeEnabled();
		expect(onChange).toHaveBeenCalledOnce();
	});

	it('rejects invalid dates, duplicate identities and missing or invalid sources before rendering rows', async () => {
		const planner = plan(atMs, 'a');
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks, atMs });
		for (const patch of [
			{ day: '2026-02-30' },
			{ taskIds: ['a', 'a'] },
			{ sourceTasks: planner.sourceTasks.slice(1) },
			{ sourceTasks: [...planner.sourceTasks, planner.sourceTasks[0]] },
			{ sourceTasks: [...planner.sourceTasks, { ...planner.sourceTasks[0], id: ' ' }] },
			{ sourceTasks: [{ id: 'a', status: 'unknown' as MyDayPlanner['sourceTasks'][number]['status'] }] },
		]) {
			await rerender({ planner: { ...planner, ...patch } });
			expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
			expect(screen.queryByRole('checkbox')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		}
	});

	it.each([atMs, atMs - 1])('rejects malformed plan fields before rendering or rolling over a plan from %i', async time => {
		const planner = plan(time, 'a');
		const onChange = vi.fn();
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks, atMs, onChange });
		const splitIds = { planner: { ...planner }, tasks };
		Reflect.set(splitIds.planner, 'taskIds', 'a');
		const incomplete = ['planner', 'tasks', 'accountId', 'timeZone', 'day', 'sourceTasks', 'taskIds'].map(field => {
			const props = { planner: { ...planner }, tasks };
			if (field === 'planner' || field === 'tasks') Reflect.set(props, field, null);
			else Reflect.deleteProperty(props.planner, field);
			return props;
		});
		for (const props of [splitIds, ...incomplete]) {
			await rerender(props);
			expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByText('Review brief')).toBeNull();
		}
		await rerender({ planner, tasks });
		expect(checkbox('Complete — Review brief')).toBeVisible();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('withholds actions on incomplete task rows and recovers with a complete snapshot', async () => {
		const planner = plan(atMs, 'a');
		const onChange = vi.fn();
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks, atMs, onChange });
		const details = tasks.slice();
		const sources = planner.sourceTasks.slice();
		details.length += 1;
		sources.length += 1;
		const missingId = { ...tasks[0] };
		const missingTitle = { ...tasks[0] };
		Reflect.deleteProperty(missingId, 'id');
		Reflect.deleteProperty(missingTitle, 'title');
		for (const props of [
			{ planner, tasks: details },
			{ planner: { ...planner, sourceTasks: sources }, tasks },
			{ planner, tasks: [missingId, ...tasks.slice(1)] },
			{ planner, tasks: [missingTitle, ...tasks.slice(1)] },
		]) {
			await rerender(props);
			expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
			expect(screen.queryByRole('checkbox')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		}
		await rerender({ planner, tasks });
		expect(checkbox('Complete — Review brief')).toBeEnabled();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('blocks writes in read-only mode and clears content and announcements on revocation', async () => {
		const onChange = vi.fn();
		const { rerender, container } = render(MyDayPlannerPanel, { planner: plan(atMs, 'b'), tasks, atMs, onChange });
		await fireEvent.click(button('Add to My Day — Review brief'));
		expect(status()).toHaveTextContent('Review brief');
		await rerender({ readOnly: true });
		expect(screen.getByText('My Day is read-only.')).toBeVisible();
		expect(checkbox('Complete — Call Lee')).toBeDisabled();
		expect(button('Add to My Day — Book room')).toBeDisabled();
		const remove = button('Remove from My Day — Review brief');
		expect(remove).toBeDisabled();
		await fireEvent.click(remove);
		await fireEvent.click(tab('Important'));
		expect(tab('Important')).toHaveAttribute('aria-selected', 'true');
		await rerender({ revoked: true, readOnly: false });
		expect(screen.getByRole('alert')).toHaveTextContent('revoked');
		expect(status().textContent).toBe('');
		expect(container.innerHTML).not.toMatch(/Review brief|Call Lee|Book room/);
		expect(screen.queryByRole('button')).toBeNull();
		expect(onChange).toHaveBeenCalledOnce();
	});

	it.each(['Carry over', 'Start fresh'])('retires %s when a refresh replaces unfinished tasks in the same account', async choice => {
		const onChange = vi.fn<(next: MyDayPlanner) => void>();
		const { rerender } = render(MyDayPlannerPanel, { planner: plan(atMs - 1, 'a'), tasks, atMs, onChange });
		const first = button(choice);
		first.focus();
		await fireEvent.keyDown(first, { key: ' ' });
		await rerender({ planner: plan(atMs - 1, 'a') });
		expect(first).toHaveFocus();

		await rerender({ planner: plan(atMs - 1, 'b') });
		expect(first).not.toBeInTheDocument();
		expect(button(choice)).not.toHaveFocus();
		expect(checkbox('Complete — Call Lee')).toBeDisabled();
		expect(onChange).not.toHaveBeenCalled();
		await activate(button(choice), ' ');
		expect(onChange).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
			taskIds: choice === 'Carry over' ? ['b'] : [],
		}));
	});

	it('retires the focused Start fresh button when another account also has unfinished tasks', async () => {
		const onChange = vi.fn<(next: MyDayPlanner) => void>();
		const { rerender } = render(MyDayPlannerPanel, { planner: plan(atMs - 1, 'a'), tasks, atMs, onChange });
		const first = button('Start fresh');
		first.focus();
		await fireEvent.keyDown(first, { key: ' ' });
		await rerender({ planner: plan(atMs - 1, 'a') });
		expect(first).toHaveFocus();

		const other = createMyDayPlanner('other', zone, atMs - 1, tasks);
		await rerender({ planner: { ...other, taskIds: ['a'] } });
		expect(first).not.toBeInTheDocument();
		expect(button('Start fresh')).not.toHaveFocus();
		expect(onChange).not.toHaveBeenCalled();
		await activate(button('Start fresh'), ' ');
		expect(onChange).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ accountId: 'other', taskIds: [] }));
	});

	it('discards local state and live text on replacement with overlapping account IDs', async () => {
		const { rerender, container } = render(MyDayPlannerPanel, { planner: plan(atMs), tasks, atMs });
		await fireEvent.click(tab('Overdue'));
		await rerender({ planner: plan(atMs) });
		expect(tab('Overdue')).toHaveAttribute('aria-selected', 'true');
		await fireEvent.click(button('Add to My Day — Review brief'));
		await rerender({ planner: createMyDayPlanner('other', zone, atMs, tasks) });
		expect(container.innerHTML).not.toContain('Review brief');
		expect(tab('Suggested')).toHaveAttribute('aria-selected', 'true');
		expect(button('Add to My Day — Foreign title')).toBeEnabled();
		expect(screen.queryByRole('checkbox')).toBeNull();
	});

	it('fails closed on invalid or backward clocks, invalid zones and ambiguous task metadata', async () => {
		const planner = plan(atMs, 'a');
		const { rerender } = render(MyDayPlannerPanel, { planner, tasks, atMs: NaN });
		for (const props of [
			{ planner, tasks, atMs: NaN },
			{ planner, tasks, atMs: atMs - 1 },
			{ planner: { ...planner, timeZone: 'Invalid/Zone' }, tasks, atMs },
			{ planner, tasks: [...tasks, tasks[0]], atMs },
		]) {
			await rerender(props);
			expect(screen.getByRole('alert')).toHaveTextContent('My Day is unavailable');
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByText('Review brief')).toBeNull();
		}
		await rerender({ planner, tasks, atMs });
		expect(checkbox('Complete — Review brief')).toBeEnabled();
	});
});
