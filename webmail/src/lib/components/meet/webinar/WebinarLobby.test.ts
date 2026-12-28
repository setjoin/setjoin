import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import type { WebinarRegistration, WebinarSnapshot } from '$lib/collab/webinarLargeEvent';
import { setLocale } from '$lib/i18n';
import { decideKnock, previewLobby, type GuestKnock, type WebinarLobby } from './admission';
import { copy } from './copy';
import Lobby from './WebinarLobby.svelte';

function registration(
	participantId: number,
	role: WebinarRegistration['role'],
	state: 'admitted' | 'waiting',
): WebinarRegistration {
	return {
		participantId, role, generation: 2, status: 'registered',
		admission: { eventId: 10, participantId, generation: 2, state },
	};
}

const event = {
	syntheticPreview: true, eventId: 10, organizerId: 1,
	capacity: 5, verifiedLimit: 5, licenseVerified: true, mediaVerified: true,
	registrations: [
		registration(2, 'speaker', 'admitted'),
		registration(3, 'attendee', 'admitted'),
		registration(4, 'attendee', 'admitted'),
		registration(5, 'attendee', 'waiting'),
		registration(6, 'speaker', 'waiting'),
		{ ...registration(7, 'attendee', 'admitted'), status: 'cancelled' },
		{ ...registration(8, 'speaker', 'waiting'), admission: null },
	],
	questions: [],
} as const satisfies WebinarSnapshot;

const first = {
	eventId: 10, participantId: 6, generation: 2, requestId: 21, displayName: 'Lin', revoked: false,
} as const;
const second = { ...first, participantId: 5, requestId: 22, displayName: 'Sam' } as const;
const lobby: WebinarLobby = {
	event, viewer: { participantId: 1, link: null }, knocks: [first, second],
};
const presenter = {
	eventId: 10, participantId: 6, generation: 2, requestId: 21, displayName: 'Lin', role: 'presenter',
} as const;
const attendee = { ...presenter, participantId: 5, requestId: 22, displayName: 'Sam', role: 'attendee' } as const;

function withEvent(change: Partial<WebinarSnapshot>): WebinarLobby {
	return { ...lobby, event: { ...event, ...change } };
}

const ready = {
	kind: 'ready', counts: { attendee: 2, presenter: 1, organizer: 1 },
	occupied: 4, capacity: 5, canAdmit: true, queue: [presenter, attendee],
};
const unavailable = { kind: 'blocked', reason: 'unavailable' };

describe('webinar admission preview', () => {
	it('counts only admitted roles and the organizer, preserving knock order and stripping extra fields', () => {
		const claim = { ...second, role: 'organizer', notes: 'Hidden' };
		expect(previewLobby({ ...lobby, knocks: [first, claim] })).toStrictEqual(ready);
	});

	it('defaults off and never discloses the queue to presenters, attendees or linked organizers', () => {
		expect(previewLobby(null)).toStrictEqual({ kind: 'off' });
		expect(previewLobby(withEvent({ syntheticPreview: undefined }))).toStrictEqual({ kind: 'off' });
		for (const participantId of [1, 2, 3, 5, 6]) {
			const viewer = { participantId, link: { participantId, eventId: 10, generation: 2 }, role: 'organizer' };
			const other = { ...lobby, viewer };
			expect(previewLobby(other)).toStrictEqual({ kind: 'blocked', reason: 'restricted' });
			expect(decideKnock(other, presenter, 'admit')).toBeNull();
			expect(decideKnock(other, presenter, 'deny')).toBeNull();
		}
	});

	it('requires verified capacity, license, media and an unambiguous roster', () => {
		for (const change of [
			{ capacity: 0 }, { capacity: 4.5 }, { capacity: NaN }, { capacity: Infinity },
			{ verifiedLimit: null }, { verifiedLimit: 4 }, { licenseVerified: false }, { mediaVerified: false },
			{ registrations: [...event.registrations, registration(6, 'attendee', 'waiting')] },
		]) {
			expect(previewLobby(withEvent(change))).toStrictEqual(unavailable);
			expect(decideKnock(withEvent(change), presenter, 'admit')).toBeNull();
		}
	});

	it('blocks every decision on overflow and permits only denial at exactly full capacity', () => {
		const overflow = withEvent({ capacity: 3 });
		expect(previewLobby(overflow)).toStrictEqual({ kind: 'blocked', reason: 'overflow' });
		expect(decideKnock(overflow, presenter, 'admit')).toBeNull();
		expect(decideKnock(overflow, presenter, 'deny')).toBeNull();
		const full = withEvent({ capacity: 4 });
		expect(previewLobby(full)).toStrictEqual({ ...ready, capacity: 4, canAdmit: false });
		expect(decideKnock(full, presenter, 'admit')).toBeNull();
		const denied = decideKnock(full, presenter, 'deny');
		expect(denied?.event.registrations.find(row => row.participantId === 6)?.admission).toBeNull();
		expect(previewLobby(denied)).toStrictEqual({ ...ready, capacity: 4, canAdmit: false, queue: [attendee] });
	});

	it('consumes the last seat once, rejects replay and leaves the source snapshot unchanged', () => {
		const next = decideKnock(lobby, presenter, 'admit');
		expect(previewLobby(next)).toStrictEqual({
			...ready, counts: { attendee: 2, presenter: 2, organizer: 1 },
			occupied: 5, canAdmit: false, queue: [attendee],
		});
		expect(decideKnock(next, presenter, 'deny')).toBeNull();
		expect(decideKnock(next, attendee, 'admit')).toBeNull();
		expect(previewLobby(lobby)).toStrictEqual(ready);
	});

	it('excludes revoked, unverified, stale, cancelled, registered-only and already admitted guests', () => {
		for (const change of [
			{ revoked: true }, { revoked: undefined }, { generation: 1 }, { eventId: 11 },
			{ participantId: 7 }, { participantId: 8 }, { participantId: 2 }, { displayName: '\u202e ' },
		]) {
			const changed = { ...lobby, knocks: [{ ...first, ...change } as GuestKnock, second] };
			expect(previewLobby(changed)).toStrictEqual({ ...ready, queue: [attendee] });
			expect(decideKnock(changed, presenter, 'admit')).toBeNull();
			expect(decideKnock(changed, presenter, 'deny')).toBeNull();
		}
	});

	it('rejects duplicate or invalid request IDs and conflicting revocations', () => {
		for (const extra of [
			{ ...second, requestId: 21 }, { ...first, requestId: 23, revoked: true },
			{ ...second, requestId: 0 }, { ...second, requestId: 1.5 },
		]) {
			const changed = { ...lobby, knocks: [first, extra] };
			expect(previewLobby(changed)).toStrictEqual(unavailable);
			expect(decideKnock(changed, presenter, 'admit')).toBeNull();
		}
	});

	it('rechecks the entire request identity and role on each action', () => {
		for (const change of [{ eventId: 11 }, { participantId: 5 }, { requestId: 22 }, { generation: 1 }]) {
			expect(decideKnock(lobby, { ...presenter, ...change }, 'admit')).toBeNull();
		}
		expect(decideKnock(lobby, { ...presenter, role: 'attendee' }, 'admit')).toBeNull();
	});
});

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('webinar lobby panel', () => {
	it('hides the panel by default and removes names and controls as access changes', async () => {
		const { rerender } = render(Lobby, { props: { lobby: null } });
		expect(screen.queryByRole('region')).toBeNull();
		await rerender({ lobby });
		expect(screen.getByRole('list', { name: 'Waiting room (2)' })).toBeVisible();
		await rerender({ lobby: { ...lobby, knocks: [{ ...first, revoked: true }, second] } });
		expect(screen.queryByText('Lin')).toBeNull();
		expect(screen.getByText('Sam')).toBeVisible();
		await rerender({ lobby: withEvent({ capacity: 3 }) });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.overflow);
		expect(screen.queryByText('Sam')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ lobby: { ...lobby, viewer: { participantId: 3, link: null } } });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.restricted);
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByText('Attendees')).toBeNull();
	});

	it('updates role totals, restores focus and disables further admissions on the last seat', async () => {
		render(Lobby, { props: { lobby } });
		const rows = screen.getAllByRole('listitem');
		expect(rows).toHaveLength(2);
		await fireEvent.click(within(rows[0]).getByRole('button', { name: /Admit.*Lin.*Presenter/ }));
		expect(screen.getByRole('heading', { name: 'Waiting room (1)' })).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('5 of 5 seats filled');
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.full);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toStrictEqual(['2', '2', '1']);
		expect(screen.getByRole('button', { name: /Admit.*Sam/ })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: /Deny.*Sam/ }));
		expect(screen.getByText(copy.en.empty)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('isolates guest text and switches formal copy and number formatting in place', async () => {
		const large = withEvent({ capacity: 2000, verifiedLimit: 2000 });
		const knock = { ...first, displayName: '\u202e<em>Lin</em>' };
		render(Lobby, { props: { lobby: { ...large, knocks: [knock] } } });
		const panel = screen.getByRole('region', { name: copy.en.title });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.getByText('<em>Lin</em>')).toHaveAttribute('dir', 'auto');
		expect(panel.querySelector('em')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('4 of 2,000 seats filled');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('您');
		expect(screen.getByRole('button', { name: /允许入场.*Lin/ })).toBeEnabled();
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveTextContent('Sie');
		expect(screen.getByRole('status')).toHaveTextContent('4 von 2.000 Plätzen belegt');
		expect(screen.getByRole('button', { name: /Einlassen.*Lin/ })).toBeEnabled();
	});
});
