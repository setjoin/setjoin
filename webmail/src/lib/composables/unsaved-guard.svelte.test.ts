import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';

const nav = vi.hoisted(() => {
	type NavArg = {
		cancel: () => void;
		to: { url: URL } | null;
		type: string;
	};
	return {
		callbacks: [] as Array<(arg: NavArg) => void>,
		beforeNavigate: vi.fn((cb: (arg: NavArg) => void) => {
			nav.callbacks.push(cb);
		}),
		goto: vi.fn(async () => {}),
	};
});

vi.mock('$app/navigation', () => ({
	beforeNavigate: nav.beforeNavigate,
	goto: nav.goto,
}));

import Harness from './unsaved-guard.harness.svelte';

describe('useUnsavedGuard', () => {
	beforeEach(() => {
		nav.callbacks.length = 0;
		nav.beforeNavigate.mockClear();
		nav.goto.mockClear();
	});

	afterEach(() => {
		cleanup();
	});

	it('allows navigation and beforeunload when clean', () => {
		render(Harness, { props: { dirty: false } });
		expect(nav.callbacks).toHaveLength(1);

		const cancel = vi.fn();
		nav.callbacks[0]({
			cancel,
			to: { url: new URL('/inbox', window.location.origin) },
			type: 'link',
		});
		expect(cancel).not.toHaveBeenCalled();
		expect(screen.queryByRole('dialog')).toBeNull();

		const unloadEvent = new Event('beforeunload', { cancelable: true });
		window.dispatchEvent(unloadEvent);
		expect(unloadEvent.defaultPrevented).toBe(false);
	});

	it('cancels in-app navigation when dirty, opens Dialog, and supports Stay vs Leave', async () => {
		render(Harness, { props: { dirty: true } });
		const cancel = vi.fn();
		nav.callbacks[0]({
			cancel,
			to: { url: new URL('/settings/rules?tab=1#top', window.location.origin) },
			type: 'link',
		});

		expect(cancel).toHaveBeenCalledTimes(1);
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toBeInTheDocument();

		// Stay closes the dialog without navigating.
		await fireEvent.click(screen.getByRole('button', { name: 'Stay on page' }));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(nav.goto).not.toHaveBeenCalled();

		// Navigate again while still dirty, then confirm Leave.
		const cancel2 = vi.fn();
		nav.callbacks[0]({
			cancel: cancel2,
			to: { url: new URL('/settings/rules?tab=1#top', window.location.origin) },
			type: 'link',
		});
		expect(cancel2).toHaveBeenCalledTimes(1);
		await screen.findByRole('dialog');

		// Simulate SvelteKit calling beforeNavigate synchronously during goto().
		nav.goto.mockImplementationOnce(async () => {
			const bypassCancel = vi.fn();
			nav.callbacks[0]({
				cancel: bypassCancel,
				to: { url: new URL('/settings/rules?tab=1#top', window.location.origin) },
				type: 'goto',
			});
			expect(bypassCancel).not.toHaveBeenCalled();
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }));
		await waitFor(() =>
			expect(nav.goto).toHaveBeenCalledWith('/settings/rules?tab=1#top')
		);
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('bypasses only the confirmed goto once while other navigations compete', async () => {
		render(Harness, { props: { dirty: true } });
		const to = { url: new URL('/settings?tab=1', window.location.origin) };
		const other = { url: new URL('/settings?tab=2', window.location.origin) };
		const navigate = nav.callbacks[0];
		navigate({ cancel: vi.fn(), to, type: 'link' });
		const discard = await screen.findByRole('button', { name: 'Discard changes' });
		const pending = Promise.withResolvers<void>();
		nav.goto.mockReturnValueOnce(pending.promise);
		try {
			await fireEvent.click(discard);
			expect(nav.goto).toHaveBeenCalledWith('/settings?tab=1');
			const cancelOther = vi.fn();
			const cancelLink = vi.fn();
			const cancelConfirmed = vi.fn();
			navigate({ cancel: cancelOther, to: other, type: 'goto' });
			navigate({ cancel: cancelLink, to, type: 'link' });
			navigate({ cancel: cancelConfirmed, to, type: 'goto' });
			expect(cancelOther).toHaveBeenCalledTimes(1);
			expect(cancelLink).toHaveBeenCalledTimes(1);
			expect(cancelConfirmed).not.toHaveBeenCalled();
			navigate({ cancel: cancelConfirmed, to, type: 'goto' });
			expect(cancelConfirmed).toHaveBeenCalledTimes(1);
		} finally {
			pending.resolve();
		}
	});

	it('preserves the origin when resuming a path with two leading slashes', async () => {
		render(Harness, { props: { dirty: true } });
		const url = new URL(`${window.location.origin}//settings/rules?tab=1#top`);
		nav.callbacks[0]({ cancel: vi.fn(), to: { url }, type: 'link' });
		await fireEvent.click(await screen.findByRole('button', { name: 'Discard changes' }));
		expect(nav.goto).toHaveBeenCalledWith(url.href);
	});

	it('cancels browser leave navigation without opening the in-app Dialog', () => {
		render(Harness, { props: { dirty: true } });
		const cancel = vi.fn();
		nav.callbacks[0]({
			cancel,
			to: null,
			type: 'leave',
		});
		expect(cancel).toHaveBeenCalledTimes(1);
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('prevents beforeunload when dirty and cleans up listener on unmount', () => {
		const view = render(Harness, { props: { dirty: true } });
		const dirtyUnload = new Event('beforeunload', { cancelable: true });
		window.dispatchEvent(dirtyUnload);
		expect(dirtyUnload.defaultPrevented).toBe(true);

		view.unmount();
		const afterUnmount = new Event('beforeunload', { cancelable: true });
		window.dispatchEvent(afterUnmount);
		expect(afterUnmount.defaultPrevented).toBe(false);
	});
});
