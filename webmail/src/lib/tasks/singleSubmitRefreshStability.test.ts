import { describe, expect, it } from 'vitest';
import {
	createSingleSubmitCheck,
	isObservingSingleSubmit,
	updateSingleSubmitCheck as step,
	type SingleSubmitCheck,
	type SingleSubmitEvent,
} from './singleSubmitRefreshStability';

const scope = { accountId: 'a', token: 'create-1' } as const;
const submit = { ...scope, type: 'submit' } as const;
const post = { type: 'post' } as const;
const receipt = { ...scope, type: 'receipt', createdId: '42' } as const;
const refresh = { ...scope, type: 'refresh-started' } as const;
const finish = { type: 'finish' } as const;

function board(generation: number, ...taskIds: string[]): SingleSubmitEvent {
	return { ...scope, type: 'rendered', refresh: generation, taskIds };
}

function run(...events: readonly SingleSubmitEvent[]): SingleSubmitCheck {
	return events.reduce(step, createSingleSubmitCheck(scope.accountId, scope.token));
}

describe('single-submit observation through the task board refresh (#945)', () => {
	it('admits one write, suppresses Enter while in flight and observes through the render', () => {
		const pending = run(submit, post);
		expect(pending.phase).toBe('submitting');
		expect(isObservingSingleSubmit(pending)).toBe(true);
		const duplicate = step(pending, submit);
		expect(duplicate.duplicateWhileInFlight).toBe(true);
		expect(duplicate.postCount).toBe(1);
		expect(step(duplicate, submit)).toBe(duplicate);

		const confirmed = step(duplicate, receipt);
		expect(confirmed.createdTaskId).toBe('42');
		expect(confirmed.phase).toBe('refreshing');
		expect(isObservingSingleSubmit(confirmed)).toBe(true);
		expect(step(confirmed, submit)).toBe(confirmed);
		expect(step(confirmed, receipt)).toBe(confirmed);
		const loading = step(confirmed, refresh);
		const empty = step(loading, board(loading.refresh, '7'));
		expect(empty.matchingCards).toBe(0);
		expect(isObservingSingleSubmit(empty)).toBe(true);
		expect(step(empty, submit)).toBe(empty);
		const rendered = step(empty, board(loading.refresh, '7', '42'));
		expect(isObservingSingleSubmit(rendered)).toBe(true);
		const result = step(rendered, finish);
		expect(result.phase).toBe('passed');
		expect(result.postCount).toBe(1);
		expect(result.matchingCards).toBe(1);
		expect(isObservingSingleSubmit(result)).toBe(false);
		expect(step(result, submit)).toBe(result);
		expect(step(result, finish)).toBe(result);
	});

	it('fails early teardown at receipt or on a missing or duplicated card and retains cleanup', () => {
		const confirmed = run(submit, post, submit, receipt);
		const loading = step(confirmed, refresh);
		for (const state of [confirmed, loading, step(loading, board(1, '7')), step(loading, board(1, '42', '42'))]) {
			const result = step(state, finish);
			expect(result.phase).toBe('failed');
			expect(result.createdTaskId).toBe('42');
			expect(isObservingSingleSubmit(result)).toBe(false);
			expect(step(result, board(1, '42'))).toBe(result);
			expect(step(result, submit)).toBe(result);
		}
	});

	it('requires a duplicate attempt between the observed POST and receipt', () => {
		expect(run(submit, submit, post, receipt, refresh, board(1, '42'), finish).phase).toBe('failed');
		expect(run(submit, post, receipt, submit, refresh, board(1, '42'), finish).phase).toBe('failed');
		expect(run(submit, receipt, refresh, board(1, '42'), finish).phase).toBe('failed');
	});

	it('counts a second POST even during refresh or after the matching render', () => {
		for (const result of [
			run(submit, post, submit, post, receipt, refresh, board(1, '42'), finish),
			run(submit, post, submit, receipt, refresh, post, board(1, '42'), finish),
			run(submit, post, submit, receipt, refresh, board(1, '42'), post, finish),
		]) {
			expect(result.postCount).toBe(2);
			expect(result.phase).toBe('failed');
			expect(result.createdTaskId).toBe('42');
		}
	});

	it('cannot confirm creation from an invalid receipt or a rendered card alone', () => {
		for (const createdId of [null, '', ' ', '0', '042', '9223372036854775808']) {
			const result = run(submit, post, submit, { ...receipt, createdId }, refresh, board(1, '42'));
			expect(result.phase).toBe('failed');
			expect(result.createdTaskId).toBeNull();
		}
		expect(run(submit, post, submit, refresh, board(1, '42'), finish).phase).toBe('failed');
	});

	it('requires a current render after the receipt and invalidates a superseded match', () => {
		const confirmed = run(submit, post, submit, receipt);
		expect(step(confirmed, board(0, '42'))).toBe(confirmed);
		const first = step(step(confirmed, refresh), board(1, '42'));
		const second = step(first, refresh);
		expect(second.matchingCards).toBe(0);
		expect(step(second, board(1, '42'))).toBe(second);
		expect(step(second, finish).phase).toBe('failed');
		const current = step(second, board(2, '42'));
		expect(step(current, board(1))).toBe(current);
		expect(step(current, finish).phase).toBe('passed');
	});

	it('isolates accounts and tokens across attempts', () => {
		expect(() => createSingleSubmitCheck(' ', 'create-1')).toThrow(RangeError);
		expect(() => createSingleSubmitCheck('a', '')).toThrow(RangeError);
		const pending = run(submit, post);
		const loading = run(submit, post, submit, receipt, refresh);
		for (const foreign of [{ ...scope, accountId: 'b' }, { ...scope, token: 'create-2' }]) {
			expect(step(pending, { ...submit, ...foreign })).toBe(pending);
			expect(step(pending, { ...receipt, ...foreign })).toBe(pending);
			expect(step(loading, { ...refresh, ...foreign })).toBe(loading);
			expect(step(loading, { ...foreign, type: 'rendered', refresh: 1, taskIds: ['42'] })).toBe(loading);
		}
	});

	it('freezes snapshots without retaining the caller’s board', () => {
		const ids = ['42'];
		const loading = run(submit, post, submit, receipt, refresh);
		const rendered = step(loading, { ...scope, type: 'rendered', refresh: 1, taskIds: ids });
		ids.push('42');
		expect(loading.matchingCards).toBe(0);
		expect(rendered.matchingCards).toBe(1);
		for (const state of [run(), run(submit), loading, rendered, step(rendered, finish)]) {
			expect(Object.isFrozen(state)).toBe(true);
		}
	});
});
