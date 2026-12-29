import { afterEach, describe, expect, it, vi } from 'vitest';
import { goto } from '$app/navigation';
import { consumePendingPushAction, installPushActionHandler } from './pushAction.svelte';

vi.mock('$app/navigation', () => ({ goto: vi.fn(async () => {}) }));

const bridge = window as Window & { __setjoinPushAction?: (action: string, id: string) => void };
let dispose: (() => void) | undefined;

afterEach(() => {
	dispose?.();
	vi.clearAllMocks();
});

describe('native push actions', () => {
	it('lets a later open supersede an unconsumed archive', () => {
		dispose = installPushActionHandler();
		bridge.__setjoinPushAction!('archive', 'a&b');
		bridge.__setjoinPushAction!('open', 'a&b');
		expect(vi.mocked(goto).mock.calls).toEqual([['/inbox?t=a%26b'], ['/inbox?t=a%26b']]);
		expect(consumePendingPushAction()).toBeNull();
	});

	it.each(['', '   ', '\ud800'])('does not queue or navigate to a malformed message ID %j', (id) => {
		dispose = installPushActionHandler();
		bridge.__setjoinPushAction!('archive', id);
		expect(goto).not.toHaveBeenCalled();
		expect(consumePendingPushAction()).toBeNull();
	});

	it('clears the archive when navigation rejects', async () => {
		dispose = installPushActionHandler();
		vi.mocked(goto).mockRejectedValueOnce(new Error('cancelled'));
		bridge.__setjoinPushAction!('archive', 'a');
		await Promise.resolve();
		await Promise.resolve();
		expect(consumePendingPushAction()).toBeNull();
	});

	it('keeps a newer archive for the same message when the first navigation fails', async () => {
		dispose = installPushActionHandler();
		vi.mocked(goto).mockRejectedValueOnce(new Error('superseded'));
		bridge.__setjoinPushAction!('archive', 'a');
		bridge.__setjoinPushAction!('archive', 'a');
		await Promise.resolve();
		await Promise.resolve();
		expect(consumePendingPushAction()).toEqual({ actionId: 'archive', messageId: 'a' });
		expect(consumePendingPushAction()).toBeNull();
	});

	it('discards an archive if the callback is replaced before disposal', () => {
		dispose = installPushActionHandler();
		const handler = bridge.__setjoinPushAction!;
		handler('archive', 'a');
		bridge.__setjoinPushAction = vi.fn();
		try {
			expect(consumePendingPushAction()).toBeNull();
		} finally {
			bridge.__setjoinPushAction = handler;
		}
		expect(consumePendingPushAction()).toBeNull();
	});

	it('clears its archive on disposal without deleting a replacement callback', () => {
		dispose = installPushActionHandler();
		bridge.__setjoinPushAction!('archive', 'a');
		const replacement = vi.fn();
		bridge.__setjoinPushAction = replacement;
		try {
			dispose();
			expect(bridge.__setjoinPushAction).toBe(replacement);
			expect(consumePendingPushAction()).toBeNull();
		} finally {
			delete bridge.__setjoinPushAction;
		}
	});

	it('scopes pending actions and cleanup to the installed handler', () => {
		const oldDispose = installPushActionHandler();
		const oldHandler = bridge.__setjoinPushAction!;
		oldHandler('archive', 'a');
		dispose = installPushActionHandler();
		expect(consumePendingPushAction()).toBeNull();
		oldDispose();
		bridge.__setjoinPushAction!('archive', 'b');
		oldHandler('archive', 'a');
		expect(consumePendingPushAction()?.messageId).toBe('b');
		bridge.__setjoinPushAction!('archive', 'c');
		dispose();
		expect(bridge.__setjoinPushAction).toBeUndefined();
		expect(consumePendingPushAction()).toBeNull();
	});
});
