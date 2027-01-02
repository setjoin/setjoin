import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { locale } from '$lib/i18n';
import { createMyDayPlanner, updateMyDayPlanner } from '$lib/tasks/myDayPlanner';
import MyDayFocus from './MyDayFocus.svelte';
import type { Completion } from './planner';

const atMs = Date.parse('2028-12-31T23:59:59.999Z');
function snapshot(accountId = 'personal') {
	const base = { accountId, status: 'needs-action', priority: 5 } as const;
	const tasks = [
		{ ...base, id: 'a', title: 'Review brief', href: '/tasks' },
		{ ...base, id: 'b', title: 'Book room', href: '//example.invalid/tasks' },
	];
	const planner = { ...createMyDayPlanner(accountId, 'UTC', atMs, tasks), taskIds: ['a', 'b'] };
	return { planner, tasks, atMs };
}

const receipt: Completion = { accountId: 'personal', taskId: 'a', status: 'completed' };
const button = (name: string) => screen.getByRole('button', { name });
const submit = () => button('Mark done — Review brief');

afterEach(() => locale.set('en'));

describe('My Day focus', () => {
	it('locks synchronously per task, keeps focus and retains success across stale reads', async () => {
		const response = Promise.withResolvers<Completion>();
		const onComplete = vi.fn(() => response.promise);
		const { rerender } = render(MyDayFocus, { ...snapshot(), onComplete });
		const first = submit();
		first.focus();
		first.click();
		first.click();
		await tick();
		expect(first).toBeDisabled();
		expect(first.closest('li')).toHaveFocus();
		expect(button('Mark done — Book room')).toBeEnabled();
		await fireEvent.click(first);
		expect(onComplete).toHaveBeenCalledExactlyOnceWith(receipt);
		expect(screen.getByRole('status')).toHaveTextContent('0 of 2 complete');

		response.resolve(receipt);
		expect(await screen.findByText('Completed')).toBeVisible();
		await rerender(snapshot());
		expect(screen.getByRole('status')).toHaveTextContent('1 of 2 complete');
		expect(screen.getAllByRole('button')).toEqual([button('Mark done — Book room')]);
		await rerender({ atMs: atMs + 1 });
		expect(screen.queryByText('Review brief')).toBeNull();
		expect(screen.getByText('Carried over')).toBeVisible();
		expect(onComplete).toHaveBeenCalledTimes(1);
	});

	it.each(['before', 'after'])('allows a reopened task when the receipt arrives %s the planner refresh', async timing => {
		const response = Promise.withResolvers<Completion>();
		const onComplete = vi.fn(() => response.promise);
		const initial = snapshot();
		const { rerender } = render(MyDayFocus, { ...initial, onComplete });
		await fireEvent.click(submit());
		if (timing === 'before') {
			response.resolve(receipt);
			expect(await screen.findByText('Completed')).toBeVisible();
		}

		const planner = updateMyDayPlanner(initial.planner, {
			accountId: 'personal', atMs, type: 'complete', taskId: 'a',
		});
		await rerender({ planner });
		expect(screen.getByRole('status')).toHaveTextContent('1 of 2 complete');
		await rerender(snapshot());
		if (timing === 'after') {
			expect(button('Saving… — Review brief')).toBeDisabled();
			response.resolve(receipt);
			await response.promise;
			await tick();
		}
		expect(screen.getByRole('status')).toHaveTextContent('0 of 2 complete');
		expect(submit()).toBeEnabled();
		await rerender({ atMs: atMs + 1 });
		await fireEvent.click(submit());
		expect(onComplete.mock.calls).toEqual([[receipt], [receipt]]);
	});

	it('keeps one in-flight submission across midnight', async () => {
		const response = Promise.withResolvers<Completion>();
		const onComplete = vi.fn(() => response.promise);
		const { rerender } = render(MyDayFocus, { ...snapshot(), onComplete });
		await fireEvent.click(submit());
		await rerender({ atMs: atMs + 1 });
		expect(button('Saving… — Review brief')).toBeDisabled();
		response.resolve(receipt);
		await response.promise;
		await tick();
		expect(screen.queryByText('Review brief')).toBeNull();
		expect(onComplete).toHaveBeenCalledTimes(1);
	});

	it('allows explicit retry after rejection or a mismatched receipt without exposing error details', async () => {
		const onComplete = vi.fn<(request: Completion) => Promise<Completion>>()
			.mockRejectedValueOnce(new Error('Backend details'))
			.mockResolvedValueOnce({ ...receipt, taskId: 'b' })
			.mockResolvedValueOnce({ ...receipt, accountId: 'other' })
			.mockResolvedValueOnce(receipt);
		render(MyDayFocus, { ...snapshot(), onComplete });
		await fireEvent.click(submit());
		for (let attempt = 1; attempt <= 3; attempt++) {
			expect(await screen.findByRole('alert')).toHaveTextContent('Completion could not be confirmed');
			expect(screen.queryByText(/Backend details/)).toBeNull();
			expect(screen.getByRole('status')).toHaveTextContent('0 of 2 complete');
			expect(onComplete).toHaveBeenCalledTimes(attempt);
			await fireEvent.click(button('Retry — Review brief'));
		}
		expect(await screen.findByText('Completed')).toBeVisible();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(onComplete.mock.calls).toEqual([[receipt], [receipt], [receipt], [receipt]]);
	});

	it('keeps the pending lock when a missing planner recovers for the same account', async () => {
		const response = Promise.withResolvers<Completion>();
		const onComplete = vi.fn(() => response.promise);
		const { rerender } = render(MyDayFocus, { ...snapshot(), onComplete });
		await fireEvent.click(submit());
		const partial = snapshot();
		Reflect.set(partial, 'planner', null);
		await rerender(partial);
		expect(screen.getByRole('alert')).toHaveTextContent('Your plan is unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender(snapshot());
		const pending = button('Saving… — Review brief');
		expect(pending).toBeDisabled();
		await fireEvent.click(pending);
		expect(onComplete).toHaveBeenCalledExactlyOnceWith(receipt);
		response.resolve(receipt);
		expect(await screen.findByText('Completed')).toBeVisible();
	});

	it.each(['personal', 'other'])('discards pre-revocation receipts after restoring %s', async accountId => {
		const response = Promise.withResolvers<Completion>();
		const { rerender } = render(MyDayFocus, { ...snapshot(), onComplete: () => response.promise });
		await fireEvent.click(submit());
		await rerender({ revoked: true });
		expect(screen.queryByText('Review brief')).toBeNull();
		expect(screen.queryByRole('link')).toBeNull();
		await rerender({ ...snapshot(accountId), revoked: false });
		response.resolve(receipt);
		await response.promise;
		await tick();
		expect(submit()).toBeEnabled();
		expect(screen.getByRole('status')).toHaveTextContent('0 of 2 complete');
	});

	it('keeps keyboard focus through refresh but retires the button when another account reuses the ID', async () => {
		const onComplete = vi.fn(async (request: Completion) => request);
		const { rerender } = render(MyDayFocus, { ...snapshot(), onComplete });
		const first = submit();
		first.focus();
		await fireEvent.keyDown(first, { key: ' ' });
		await rerender(snapshot());
		expect(first).toHaveFocus();

		await rerender(snapshot('other'));
		expect(first).not.toBeInTheDocument();
		expect(submit()).not.toHaveFocus();
		expect(onComplete).not.toHaveBeenCalled();
		await fireEvent.click(submit());
		expect(onComplete).toHaveBeenCalledExactlyOnceWith({ ...receipt, accountId: 'other' });
	});

	it('keeps locks separate when a replacement account reuses a task ID', async () => {
		const response = Promise.withResolvers<Completion>();
		const onComplete = vi.fn<(request: Completion) => Promise<Completion>>()
			.mockReturnValueOnce(response.promise)
			.mockImplementationOnce(async request => request);
		const { rerender } = render(MyDayFocus, { ...snapshot(), onComplete });
		await fireEvent.click(submit());
		await rerender(snapshot('other'));
		await fireEvent.click(submit());
		expect(await screen.findByText('Completed')).toBeVisible();
		response.resolve({ ...receipt, taskId: 'b' });
		await response.promise;
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('1 of 2 complete');
		expect(onComplete.mock.calls).toEqual([[receipt], [{ ...receipt, accountId: 'other' }]]);
	});

	it.each(['planner', 'tasks'])('withholds completion until a missing %s prop recovers', async field => {
		const onComplete = vi.fn(async (request: Completion) => request);
		const { rerender } = render(MyDayFocus, { ...snapshot(), onComplete });
		const partial = snapshot();
		Reflect.set(partial, field, null);
		await rerender(partial);
		expect(screen.getByRole('alert')).toHaveTextContent('Your plan is unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		await rerender(snapshot());
		expect(submit()).toBeEnabled();
		expect(onComplete).not.toHaveBeenCalled();
	});

	it('renders safe destinations only, and keeps read-only, unavailable and empty states distinct', async () => {
		const { rerender } = render(MyDayFocus, snapshot());
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('link', { name: 'Open Tasks — Review brief' })).toHaveAttribute('href', '/tasks');
		expect(screen.getAllByRole('link')).toHaveLength(1);
		expect(screen.getByText('Book room')).toBeVisible();
		await rerender({ atMs: NaN });
		expect(screen.getByRole('alert')).toHaveTextContent('Your plan is unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		await rerender({ atMs, planner: createMyDayPlanner('personal', 'UTC', atMs, []), tasks: [] });
		expect(screen.getByRole('status')).toHaveTextContent('You have no tasks planned or due today.');
	});

	it('switches formal copy in place without unlocking a pending task', async () => {
		const response = Promise.withResolvers<Completion>();
		const { rerender } = render(MyDayFocus, { ...snapshot(), onComplete: () => response.promise });
		await fireEvent.click(submit());
		locale.set('zh');
		await tick();
		expect(button('正在保存… — Review brief')).toBeDisabled();
		await rerender({ readOnly: true });
		expect(screen.getByText('您只能查看此计划。')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		locale.set('de');
		await tick();
		expect(screen.getByText('Sie können diesen Tagesplan nur ansehen.')).toBeVisible();
		response.resolve(receipt);
		expect(await screen.findByText('Erledigt')).toBeVisible();
	});
});
