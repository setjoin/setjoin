// LobbyWaiting.test.ts — Meet B1 Task 16 named test: the member state
// machine (pending → admitted / denied / expired). Design #2: this is the
// SAME component the guest join page (Task 17) reuses — its own fuller
// backoff/network-error/ask-again suite lands there.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import { createRawSnippet, mount, tick, unmount } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import LobbyWaiting from './LobbyWaiting.svelte';
import { MeetError } from '$lib/meet/api';

const guestPoll = vi.fn();
vi.mock('$lib/meet/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/meet/api')>('$lib/meet/api');
	return { ...actual, guestPoll: (...a: unknown[]) => guestPoll(...a) };
});

afterEach(() => vi.clearAllMocks());

describe('LobbyWaiting', () => {
	it('renders the pending state and polls guestPoll(slug, requestId, secret)', () => {
		guestPoll.mockReturnValue(new Promise(() => {})); // never resolves — stays pending
		render(LobbyWaiting, { slug: 's1', requestId: 7, secret: 'sec', onAdmitted: vi.fn() });
		expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('pending');
		expect(guestPoll).toHaveBeenCalledWith('s1', 7, 'sec');
	});

	it('transitions to admitted and calls onAdmitted with the token (and recordingActive, captionsOn, ccIdentity) on an admitted poll result', async () => {
		guestPoll.mockResolvedValue({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later' });
		const onAdmitted = vi.fn();
		render(LobbyWaiting, { slug: 's1', requestId: 7, secret: 'sec', onAdmitted });
		await vi.waitFor(() => expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('admitted'));
		expect(onAdmitted).toHaveBeenCalledWith({ token: 'tok', wsPath: '/rtc', expiresAt: 'later' }, false, false, '');
	});

	it('never polls or delivers an admission again if the admission callback throws', async () => {
		vi.useFakeTimers();
		try {
			guestPoll.mockResolvedValue({ state: 'admitted', token: String(1), wsPath: '/rtc', expiresAt: 'later' });
			const onAdmitted = vi.fn(() => { throw new Error('Connection failed'); });
			render(LobbyWaiting, { slug: 'sample', requestId: 1, secret: String(1), onAdmitted });
			await vi.advanceTimersByTimeAsync(0);
			expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('admitted');
			await vi.advanceTimersByTimeAsync(11000);
			expect(guestPoll).toHaveBeenCalledOnce();
			expect(onAdmitted).toHaveBeenCalledOnce();
		} finally {
			vi.useRealTimers();
		}
	});

	// Meet B2 Task 10, D5's flicker-window belt.
	it('the pending screen shows the recording consent line when the poll carries recordingActive', async () => {
		guestPoll.mockResolvedValue({ state: 'pending', recordingActive: true });
		render(LobbyWaiting, { slug: 's1', requestId: 7, secret: 'sec', onAdmitted: vi.fn() });
		await vi.waitFor(() => expect(screen.getByText('This meeting is being recorded')).toBeTruthy());
	});

	it('onAdmitted carries recordingActive=true when the admitted grant carries it', async () => {
		guestPoll.mockResolvedValue({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later', recordingActive: true });
		const onAdmitted = vi.fn();
		render(LobbyWaiting, { slug: 's1', requestId: 7, secret: 'sec', onAdmitted });
		await vi.waitFor(() =>
			expect(onAdmitted).toHaveBeenCalledWith({ token: 'tok', wsPath: '/rtc', expiresAt: 'later' }, true, false, ''),
		);
	});

	// B3 Task 15, DN3: the captions indicator rides the SAME admitted grant.
	it('onAdmitted carries captionsOn=true when the admitted grant carries it', async () => {
		guestPoll.mockResolvedValue({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later', captionsOn: true });
		const onAdmitted = vi.fn();
		render(LobbyWaiting, { slug: 's1', requestId: 7, secret: 'sec', onAdmitted });
		await vi.waitFor(() =>
			expect(onAdmitted).toHaveBeenCalledWith({ token: 'tok', wsPath: '/rtc', expiresAt: 'later' }, false, true, ''),
		);
	});

	// B3 retro fix (design findings #4/#5): ccIdentity rides the SAME
	// admitted grant, unconditional on captionsOn — the guest-captions
	// attestation ceiling fix.
	it('onAdmitted carries ccIdentity when the admitted grant carries it', async () => {
		guestPoll.mockResolvedValue({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later', ccIdentity: 'cc:42' });
		const onAdmitted = vi.fn();
		render(LobbyWaiting, { slug: 's1', requestId: 7, secret: 'sec', onAdmitted });
		await vi.waitFor(() =>
			expect(onAdmitted).toHaveBeenCalledWith(
				{ token: 'tok', wsPath: '/rtc', expiresAt: 'later' },
				false,
				false,
				'cc:42',
			),
		);
	});

	it('transitions to denied on a denied poll result', async () => {
		guestPoll.mockResolvedValue({ state: 'denied' });
		render(LobbyWaiting, { slug: 's1', requestId: 7, secret: 'sec', onAdmitted: vi.fn() });
		await vi.waitFor(() => expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('denied'));
	});

	it('transitions to expired on an expired poll result', async () => {
		guestPoll.mockResolvedValue({ state: 'expired' });
		render(LobbyWaiting, { slug: 's1', requestId: 7, secret: 'sec', onAdmitted: vi.fn() });
		await vi.waitFor(() => expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('expired'));
	});

	// Task 17's fuller backoff/network-error suite, promised by this file's
	// own header comment.
	it('a network error just retries at the base 3s+jitter cadence — never surfaced as an error', async () => {
		vi.useFakeTimers();
		guestPoll.mockRejectedValueOnce(new Error('offline blip')).mockResolvedValue({ state: 'pending' });
		render(LobbyWaiting, { slug: 's1', requestId: 7, secret: 'sec', onAdmitted: vi.fn() });
		await vi.waitFor(() => expect(guestPoll).toHaveBeenCalledTimes(1));
		expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('pending'); // no error flash
		await vi.advanceTimersByTimeAsync(3600); // base 3000ms + up to 500ms jitter
		await vi.waitFor(() => expect(guestPoll).toHaveBeenCalledTimes(2));
		expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('pending');
		vi.useRealTimers();
	});

	it('a 429 backs off to 10s, keeping the SAME pending copy (design #16 — never an error flash)', async () => {
		vi.useFakeTimers();
		guestPoll
			.mockRejectedValueOnce(new MeetError({ status: 429, code: '', detail: 'rate limited' }))
			.mockResolvedValue({ state: 'pending' });
		render(LobbyWaiting, { slug: 's1', requestId: 7, secret: 'sec', onAdmitted: vi.fn() });
		await vi.waitFor(() => expect(guestPoll).toHaveBeenCalledTimes(1));
		expect(screen.getByText('Waiting for the host to let you in…')).toBeTruthy();
		await vi.advanceTimersByTimeAsync(3600); // base cadence alone must NOT have fired the retry yet
		expect(guestPoll).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(6500); // …but the full 10s backoff does
		await vi.waitFor(() => expect(guestPoll).toHaveBeenCalledTimes(2));
		expect(screen.getByText('Waiting for the host to let you in…')).toBeTruthy(); // same copy, no error
		vi.useRealTimers();
	});

	// Task 17: the `expired` snippet the guest join page renders an "Ask
	// again" button through — LobbyWaiting itself is agnostic to what's in it.
	it('renders the `expired` snippet only while state === expired', async () => {
		guestPoll.mockResolvedValue({ state: 'expired' });
		render(LobbyWaiting, {
			slug: 's1',
			requestId: 7,
			secret: 'sec',
			onAdmitted: vi.fn(),
			expired: createRawSnippet(() => ({ render: () => `<button>ask-again-marker</button>` })),
		});
		await vi.waitFor(() => expect(screen.getByText('ask-again-marker')).toBeTruthy());
	});

	it('preserves backoff and delivers admission once across refreshes of the same meeting', async () => {
		const meeting = fromStore(writable({ slug: 'sample' }));
		const onAdmitted = vi.fn();
		guestPoll.mockRejectedValueOnce(new MeetError({ status: 429, code: '', detail: 'rate limited' }))
			.mockResolvedValue({ state: 'admitted', token: String(1), wsPath: '/rtc', expiresAt: 'later' });
		vi.useFakeTimers();
		try {
			const panel = mount(LobbyWaiting, {
				target: document.body,
				props: { get slug() { return meeting.current.slug; }, requestId: 1, secret: String(1), onAdmitted },
			});
			try {
				await tick();
				await vi.advanceTimersByTimeAsync(5000);
				meeting.current = { slug: 'sample' };
				await tick();
				expect(guestPoll).toHaveBeenCalledOnce();
				await vi.advanceTimersByTimeAsync(5000);
				expect(onAdmitted).toHaveBeenCalledOnce();
				meeting.current = { slug: 'sample' };
				await tick();
				expect(guestPoll).toHaveBeenCalledTimes(2);
				expect(onAdmitted).toHaveBeenCalledOnce();
			} finally {
				await unmount(panel);
			}
		} finally {
			vi.useRealTimers();
		}
	});

	it('polls replacement credentials immediately and ignores a late admission from the old knock', async () => {
		const previous = Promise.withResolvers<unknown>();
		const current = Promise.withResolvers<unknown>();
		guestPoll.mockReturnValueOnce(previous.promise).mockReturnValueOnce(current.promise);
		const onAdmitted = vi.fn();
		const { rerender } = render(LobbyWaiting, { slug: 'sample', requestId: 1, secret: String(1), onAdmitted });
		await rerender({ slug: 'sample', requestId: 2, secret: String(2), onAdmitted });
		expect(guestPoll.mock.calls).toEqual([['sample', 1, String(1)], ['sample', 2, String(2)]]);
		previous.resolve({ state: 'admitted', token: String(1), wsPath: '/rtc', expiresAt: 'later' });
		await previous.promise;
		expect(onAdmitted).not.toHaveBeenCalled();
		current.resolve({ state: 'denied' });
		await vi.waitFor(() => expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('denied'));
	});

	it('ignores an already pending admission when the waiting component is no longer mounted', async () => {
		const result = { state: 'admitted', token: String(1), wsPath: '/rtc', expiresAt: 'later' };
		const pending = Promise.withResolvers<typeof result>();
		guestPoll.mockReturnValueOnce(pending.promise);
		const onAdmitted = vi.fn();
		const { unmount } = render(LobbyWaiting, { slug: 'sample', requestId: 1, secret: String(1), onAdmitted });
		expect(guestPoll).toHaveBeenCalledOnce();
		unmount();
		pending.resolve(result);
		await pending.promise;
		expect(onAdmitted).not.toHaveBeenCalled();
	});

	it('removes the pending polling timer on exit', async () => {
		vi.useFakeTimers();
		try {
			guestPoll.mockResolvedValue({ state: 'pending' });
			const { unmount } = render(LobbyWaiting, { slug: 'sample', requestId: 1, secret: String(1), onAdmitted: vi.fn() });
			await vi.advanceTimersByTimeAsync(0);
			expect(guestPoll).toHaveBeenCalledOnce();
			unmount();
			await vi.advanceTimersByTimeAsync(11000);
			expect(guestPoll).toHaveBeenCalledOnce();
		} finally {
			vi.useRealTimers();
		}
	});
});
