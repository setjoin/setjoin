// G19 Stage 0. Synthetic observations only. No link here is a credential.
import { SvelteSet } from 'svelte/reactivity';

export interface WebinarLink {
	readonly eventId: number;
	readonly participantId: number;
	readonly generation: number;
}

export interface WebinarRegistration {
	readonly participantId: number;
	readonly role: 'speaker' | 'attendee';
	readonly status: 'registered' | 'cancelled';
	/** A fresh registration after cancellation requires a new generation. */
	readonly generation: number;
	readonly admission: (WebinarLink & { readonly state: 'waiting' | 'admitted' }) | null;
}

export interface WebinarSnapshot {
	readonly syntheticPreview?: boolean;
	readonly eventId: number;
	readonly organizerId: number;
	/** Both limits count the organizer and admitted speakers and attendees. */
	readonly capacity: number;
	readonly verifiedLimit: number | null;
	readonly licenseVerified: boolean;
	readonly mediaVerified: boolean;
	readonly registrations: readonly WebinarRegistration[];
	readonly questions: readonly {
		readonly id: number;
		readonly status: 'pending' | 'approved' | 'rejected';
	}[];
}

export interface WebinarViewer {
	/** Independent of the presented link. Roles come only from the snapshot. */
	readonly participantId: number;
	readonly link: WebinarLink | null;
}

type Blocker = 'off' | 'capacity-unverified' | 'license-unverified' | 'media-unverified'
	| 'invalid-snapshot' | 'over-capacity' | 'access-denied';
type Phase = 'registered' | 'waiting' | 'admitted' | 'cancelled';

interface RosterEntry {
	readonly participantId: number;
	readonly role: WebinarRegistration['role'];
	readonly phase: Phase;
}

function blocked(reason: Blocker) {
	return Object.freeze({ kind: 'blocked' as const, reason });
}

function positive(value: number | null): value is number {
	return value !== null && Number.isSafeInteger(value) && value > 0;
}

function matches(link: WebinarLink | null, eventId: number, row: WebinarRegistration): boolean {
	return link?.eventId === eventId && link.participantId === row.participantId
		&& link.generation === row.generation;
}

function phase(eventId: number, row: WebinarRegistration): Phase {
	if (row.status === 'cancelled') return 'cancelled';
	const decision = row.admission;
	if (decision && matches(decision, eventId, row)) {
		if (decision.state === 'waiting' || decision.state === 'admitted') return decision.state;
	}
	return 'registered';
}

/** Preview one event at one instant. Only the organizer sees the roster and review queue. */
export function previewWebinar(event: WebinarSnapshot, viewer: WebinarViewer) {
	if (event.syntheticPreview !== true) return blocked('off');
	if (!positive(event.capacity) || !positive(event.verifiedLimit)
		|| event.capacity > event.verifiedLimit) return blocked('capacity-unverified');
	if (event.licenseVerified !== true) return blocked('license-unverified');
	if (event.mediaVerified !== true) return blocked('media-unverified');
	if (!positive(event.eventId) || !positive(event.organizerId)) return blocked('invalid-snapshot');

	const organizer = viewer.participantId === event.organizerId && viewer.link === null;
	const seen = new SvelteSet([event.organizerId]);
	const roster: RosterEntry[] = [];
	let occupied = 1;
	let own: RosterEntry | undefined;
	for (const row of event.registrations) {
		if (!row || !positive(row.participantId) || !positive(row.generation) || seen.has(row.participantId)
			|| (row.role !== 'speaker' && row.role !== 'attendee')
			|| (row.status !== 'registered' && row.status !== 'cancelled')) {
			return blocked('invalid-snapshot');
		}
		seen.add(row.participantId);
		const current = phase(event.eventId, row);
		if (current === 'admitted') occupied++;
		if (organizer || (viewer.participantId === row.participantId && matches(viewer.link, event.eventId, row))) {
			const entry = Object.freeze({ participantId: row.participantId, role: row.role, phase: current });
			if (organizer) roster.push(entry);
			else own = entry;
		}
	}
	if (occupied > event.capacity) return blocked('over-capacity');
	let role: 'organizer' | WebinarRegistration['role'];
	if (organizer) {
		role = 'organizer';
	} else {
		if (!own || own.phase === 'cancelled') return blocked('access-denied');
		if (own.phase === 'registered') return Object.freeze({ kind: 'registered' as const });
		if (own.phase === 'waiting') {
			return Object.freeze({ kind: 'waiting' as const, full: occupied === event.capacity });
		}
		role = own.role;
	}

	const questionIds = new SvelteSet<number>();
	const approved: number[] = [];
	const pending: number[] = [];
	for (const question of event.questions) {
		if (!question || !positive(question.id) || questionIds.has(question.id)) return blocked('invalid-snapshot');
		questionIds.add(question.id);
		if (question.status === 'approved') approved.push(question.id);
		if (organizer && question.status === 'pending') pending.push(question.id);
	}
	return Object.freeze({
		kind: 'live' as const,
		role,
		canPublishMedia: role === 'speaker' || organizer,
		canAccessBackstage: role === 'speaker' || organizer,
		canAdmit: organizer && occupied < event.capacity,
		canModerate: organizer,
		questionSubmission: 'review-required' as const,
		approvedQuestionIds: Object.freeze(approved),
		pendingQuestionIds: Object.freeze(pending),
		roster: Object.freeze(roster),
	});
}
