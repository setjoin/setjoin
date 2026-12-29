import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import * as login from '$lib/offline/mailLogin';
import type { AuthUser } from '$lib/stores/auth';
import Page, { MEET_RECORDINGS, type MeetRecordingsHost, type RecordingView } from './+page.svelte';

const stores = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		authenticated: writable(true),
		authInitializing: writable(false),
		user: writable<AuthUser | null>(null),
		authGeneration: writable(1),
		discoveryRevision: writable(1),
		sessionResolved: writable(false),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['meet'] })
	};
});
vi.mock('$lib/stores/auth', () => stores);
vi.mock('$lib/stores/session', () => stores);

const member: AuthUser = { email: 'member@example.test', hasMailbox: true, isAdmin: false };

function recording() {
	const epoch = { presentationId: 42, presenterGeneration: 3 };
	return {
		recordingId: 7,
		deck: {
			presenterEpoch: epoch,
			recordingCue: { presentationId: 42, checkpointSeq: 12 },
			presentation: {
				enabled: true, pageCount: 4, pageState: 'current', resyncing: false,
				pendingGrant: null, handoffReason: '', assertiveMessage: '',
				checkpoint: {
					...epoch, status: 'ACTIVE', checkpointSeq: 12, pageIndex: 1,
					myParticipantId: 9, presenterParticipantId: 9, amPresenter: true,
					manifestGeneration: 1, manifestDigest: 'digest', driveNodeId: 4, driveVersionId: 9
				},
				changePage: vi.fn(async (_page: number) => {}),
				grantPresenter: vi.fn(async (_id: number) => {}),
				end: vi.fn(async () => {})
			}
		},
		timeline: {
			durationUs: 20_000_000, currentUs: 0, onSeek: vi.fn<(us: number) => void>(),
			cues: [{ atUs: 8_000_123, kind: 'slide', label: 'Agenda' }]
		}
	} satisfies RecordingView;
}

function mountHost(host = vi.fn<MeetRecordingsHost>()) {
	const result = render(Page, { context: new Map([[MEET_RECORDINGS, host]]) });
	return { host, ...result };
}

function expectClosed() {
	expect(screen.getByRole('heading', { level: 1 })).toHaveClass('sr-only');
	expect(screen.queryByRole('slider')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
	expect(screen.queryByText(/Agenda/)).toBeNull();
	expect(screen.queryByRole('region', { name: 'Presentation controls' })).toBeNull();
}

beforeEach(() => {
	stores.authenticated.set(true);
	stores.authInitializing.set(false);
	stores.user.set(member);
	stores.authGeneration.set(1);
	stores.discoveryRevision.set(1);
	stores.sessionResolved.set(true);
	stores.isGuestSession.set(false);
	stores.effectiveCaps.set({ enabledApps: ['meet'] });
});

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Meet recordings route', () => {
	it.each([
		['unresolved session', () => stores.sessionResolved.set(false)],
		['signed out with cached user', () => stores.authenticated.set(false)],
		['missing user', () => stores.user.set(null)],
		['guest account', () => stores.user.set({ ...member, accountType: 'guest' })],
		['guest session', () => stores.isGuestSession.set(true)],
		['Meet disabled', () => stores.effectiveCaps.set({ enabledApps: ['mail'] })]
	] as const)('does not subscribe or offer actions for %s', async (mode, deny) => {
		deny();
		const { host } = mountHost();
		await tick();
		expectClosed();
		expect(screen.queryByRole('link')).toBeNull();
		if (mode !== 'unresolved session') {
			expect(screen.getByRole('alert')).toHaveTextContent('Recordings unavailable');
		}
		expect(host).not.toHaveBeenCalled();
	});

	it('retires the recording while authentication is rechecked with discovery still cached', async () => {
		const { host } = mountHost();
		const [, signal, publish] = host.mock.calls[0];
		publish(recording());
		await tick();
		expect(screen.getByRole('slider')).toBeVisible();
		stores.authInitializing.set(true);
		await tick();
		expect(signal.aborted).toBe(true);
		expectClosed();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Checking access…');
		expect(screen.getByRole('alert')).toBeEmptyDOMElement();
		stores.authInitializing.set(false);
		await tick();
		expect(host).toHaveBeenCalledTimes(2);
		publish(recording());
		await tick();
		expectClosed();
	});

	it.each([
		['authentication', stores.authInitializing, true],
		['discovery', stores.sessionResolved, false]
	] as const)('retires a publisher when a %s recheck finishes before render', async (_, store, checking) => {
		const { host } = mountHost();
		const [, signal, publish] = host.mock.calls[0];
		publish(recording());
		await tick();
		expect(screen.getByRole('slider')).toBeVisible();
		store.set(checking);
		store.set(!checking);
		await tick();
		expect(signal.aborted).toBe(true);
		expect(host).toHaveBeenCalledTimes(2);
		expectClosed();
		publish(recording());
		await tick();
		expectClosed();
		host.mock.calls[1][2](recording());
		await tick();
		expect(screen.getByRole('slider')).toBeVisible();
	});

	it('does not connect a host for an already ended login', () => {
		vi.spyOn(login, 'mailLoginSignal').mockReturnValue(AbortSignal.abort());
		const { host } = mountHost();
		expect(host).not.toHaveBeenCalled();
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent('Recordings unavailable');
		expect(screen.queryByRole('link')).toBeNull();
	});

	it('aborts on login rotation, announces revocation in place and rejects late publications', async () => {
		const { host } = mountHost();
		const [, signal, publish] = host.mock.calls[0];
		const alert = screen.getByRole('alert');
		publish(recording());
		await tick();
		expect(screen.getByRole('slider')).toBeVisible();
		expect(alert).toBeEmptyDOMElement();
		login.rotateLoginActivity()(2);
		expect(signal.aborted).toBe(true);
		await tick();
		expectClosed();
		expect(screen.getByRole('alert')).toBe(alert);
		expect(alert).toHaveTextContent('Recordings unavailable');
		expect(screen.queryByRole('link')).toBeNull();
		publish(recording());
		await tick();
		expectClosed();
		expect(host).toHaveBeenCalledOnce();
	});

	it('withdraws a synchronous publication if the host ends the login while connecting', async () => {
		const { host } = mountHost(vi.fn<MeetRecordingsHost>((_, _signal, publish) => {
			publish(recording());
			login.rotateLoginActivity()(3);
			publish(recording());
		}));
		await tick();
		expect(host.mock.calls[0][1].aborted).toBe(true);
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent('Recordings unavailable');
	});

	it('ignores a delayed abort for the previous owner', async () => {
		const { host } = mountHost();
		const finishOldLogin = login.rotateLoginActivity();
		stores.authGeneration.set(2);
		await tick();
		const [, signal, publish] = host.mock.calls[1];
		publish(recording());
		finishOldLogin(3);
		await tick();
		expect(signal.aborted).toBe(false);
		expect(screen.getByRole('slider')).toBeVisible();
	});

	it('localizes the unavailable page without a mounted host', async () => {
		render(Page);
		for (const [language, heading, message] of [
			['en', 'Meet recordings', 'Recordings unavailable'],
			['zh', '会议录制', '录制暂不可用'],
			['de', 'Meet-Aufnahmen', 'Aufnahmen nicht verfügbar']
		] as const) {
			setLocale(language);
			await tick();
			expectClosed();
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(heading);
			expect(screen.getByRole('status')).toHaveTextContent(message);
			expect(screen.getByRole('link')).toHaveAttribute('href', '/meet');
		}
	});

	it('uses the live grant and waits for player confirmation after a seek', async () => {
		const { host } = mountHost();
		const [, , publish] = host.mock.calls[0];
		const view = recording();
		publish(view);
		await tick();
		expect(screen.getByText('Recording cues synced')).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
		expect(view.deck.presentation.changePage).toHaveBeenCalledWith(2);
		await fireEvent.click(screen.getByRole('button', { name: /Slide Agenda/ }));
		expect(view.timeline.onSeek).toHaveBeenCalledWith(8_000_123);
		const slider = screen.getByRole('slider');
		expect(slider).toHaveValue('0');
		publish({
			...view, deck: { ...view.deck, presenterEpoch: null },
			timeline: { ...view.timeline, currentUs: 8_000_123 }
		});
		await tick();
		expect(screen.getByRole('slider')).toBe(slider);
		expect(slider).toHaveValue('8000123');
		expect(screen.queryByRole('button', { name: 'Next page' })).toBeNull();
		publish(null);
		await tick();
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent('Recordings unavailable');
	});

	it('withholds both surfaces for a missing checkpoint, revocation or unavailable player', async () => {
		const { host } = mountHost();
		const [, , publish] = host.mock.calls[0];
		const view = recording();
		const { deck, timeline } = view;
		for (const update of [
			{ deck: { ...deck, presentation: { ...deck.presentation, checkpoint: null } } },
			{ deck: { ...deck, presentation: { ...deck.presentation, enabled: false } } },
			{ deck: { ...deck, revoked: true } },
			{ timeline: { ...timeline, durationUs: 0 } }
		]) {
			publish({ ...view, ...update });
			await tick();
			expectClosed();
			expect(screen.getByRole('alert')).toHaveTextContent('Recordings unavailable');
		}
	});

	it.each(['deck revocation', 'player failure'])('rechecks a republished view after %s', async (reason) => {
		const { host } = mountHost();
		const [, , publish] = host.mock.calls[0];
		const view: RecordingView = recording();
		publish(view);
		await tick();
		expect(screen.getByRole('slider')).toBeVisible();
		if (reason === 'deck revocation') view.deck = { ...view.deck, revoked: true };
		else view.timeline = { ...view.timeline, durationUs: 0 };
		publish(view);
		await tick();
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent('Recordings unavailable');
	});

	it.each(['enabled', 'revoked'])('withdraws the deck and timeline on a malformed %s flag', async (flag) => {
		const { host } = mountHost();
		const [, , publish] = host.mock.calls[0];
		publish(recording());
		await tick();
		expect(screen.getByRole('slider')).toBeVisible();
		const invalid = recording();
		if (flag === 'enabled') Object.assign(invalid.deck.presentation, { enabled: 'false' });
		else Object.assign(invalid.deck, { revoked: 0 });
		publish(invalid);
		await tick();
		expectClosed();
		expect(screen.getByRole('alert')).toHaveTextContent('Recordings unavailable');
	});

	it('discards a keyboard preview when the host switches recordings', async () => {
		const { host } = mountHost();
		const [, , publish] = host.mock.calls[0];
		const view = recording();
		publish(view);
		await tick();
		await fireEvent.keyDown(screen.getByRole('slider'), { key: 'ArrowRight' });
		expect(screen.getByRole('slider')).toHaveValue('5000000');
		publish({ ...view, recordingId: 8 });
		await tick();
		expect(screen.getByRole('slider')).toHaveValue('0');
		expect(view.timeline.onSeek).not.toHaveBeenCalled();
	});

	it.each(['withdrawal', 'revocation', 'recording switch'])(
		'discards a keyboard preview when the same recording returns before render after %s', async (reason) => {
			const { host } = mountHost();
			const [, , publish] = host.mock.calls[0];
			const view = recording();
			publish(view);
			await tick();
			const slider = screen.getByRole('slider');
			await fireEvent.keyDown(slider, { key: 'ArrowRight' });
			expect(slider).toHaveValue('5000000');
			publish(reason === 'withdrawal' ? null : reason === 'revocation'
				? { ...view, deck: { ...view.deck, revoked: true } }
				: { ...view, recordingId: 8 });
			publish(view);
			await tick();
			expect(slider).not.toBeInTheDocument();
			expect(screen.getByRole('slider')).toHaveValue('0');
			expect(view.timeline.onSeek).not.toHaveBeenCalled();
		}
	);

	it.each([
		['sign-out with cached user', () => stores.authenticated.set(false)],
		['member', () => stores.user.set({ ...member, email: 'other@example.test' })],
		['login', () => stores.authGeneration.set(2)],
		['discovery', () => stores.discoveryRevision.set(2)],
		['guest status', () => stores.isGuestSession.set(true)],
		['entitlement', () => stores.effectiveCaps.set({ enabledApps: [] })]
	] as const)('aborts and discards late updates after a change in %s', async (_, replace) => {
		const { host } = mountHost();
		const [, signal, publish] = host.mock.calls[0];
		publish(recording());
		await tick();
		expect(screen.getByRole('slider')).toBeVisible();
		replace();
		await tick();
		expect(signal.aborted).toBe(true);
		publish(recording());
		await tick();
		expectClosed();
	});

	it('aborts a failed mount and clears a partially published view', async () => {
		const { host } = mountHost(vi.fn<MeetRecordingsHost>((_, _signal, publish) => {
			publish(recording());
			throw new Error('host disconnected');
		}));
		await tick();
		expect(host.mock.calls[0][1].aborted).toBe(true);
		expectClosed();
	});

	it('subscribes only after resolution and aborts on unmount', async () => {
		stores.sessionResolved.set(false);
		const { host, unmount } = mountHost();
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		stores.sessionResolved.set(true);
		await tick();
		expect(host).toHaveBeenCalledTimes(1);
		const [owner, signal] = host.mock.calls[0];
		expect(owner).toEqual({ user: member, authGeneration: 1, discoveryRevision: 1 });
		unmount();
		expect(signal.aborted).toBe(true);
	});
});
