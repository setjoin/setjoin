import {
	previewWebinar,
	type WebinarLink,
	type WebinarSnapshot,
	type WebinarViewer,
} from '$lib/collab/webinarLargeEvent';

/** Synthetic guest requests in arrival order. The registration owns the role. */
export interface GuestKnock extends WebinarLink {
	readonly requestId: number;
	readonly displayName: string;
	readonly revoked: boolean;
}

export interface WebinarLobby {
	readonly event: WebinarSnapshot;
	readonly viewer: WebinarViewer;
	readonly knocks: readonly GuestKnock[];
}

export interface QueueEntry extends Omit<GuestKnock, 'revoked'> {
	readonly role: 'attendee' | 'presenter';
}

function blocked(reason: 'restricted' | 'unavailable' | 'overflow') {
	return { kind: 'blocked', reason } as const;
}

function validRows(rows: readonly unknown[]): boolean {
	if (!Array.isArray(rows)) return false;
	for (const row of rows) {
		if (!row || typeof row !== 'object') return false;
	}
	return true;
}

export function previewLobby(lobby: WebinarLobby | null) {
	if (lobby?.event?.syntheticPreview !== true) return { kind: 'off' } as const;
	const { event, viewer, knocks } = lobby;
	if (!viewer || viewer.participantId !== event.organizerId || viewer.link !== null) return blocked('restricted');
	if (!validRows(event.registrations) || !validRows(event.questions) || !validRows(knocks)) {
		return blocked('unavailable');
	}

	const preview = previewWebinar(event, viewer);
	if (preview.kind === 'blocked' && preview.reason === 'over-capacity') return blocked('overflow');
	if (preview.kind !== 'live' || preview.role !== 'organizer') return blocked('unavailable');

	const counts = { attendee: 0, presenter: 0, organizer: 1 };
	const waiting = new Map<number, Pick<QueueEntry, 'generation' | 'role'>>();
	for (const [index, row] of preview.roster.entries()) {
		const role = row.role === 'speaker' ? 'presenter' : 'attendee';
		if (row.phase === 'admitted') counts[role]++;
		if (row.phase === 'waiting') {
			const registration = event.registrations[index];
			if (registration.participantId !== row.participantId) return blocked('unavailable');
			waiting.set(row.participantId, { role, generation: registration.generation });
		}
	}

	const queue: QueueEntry[] = [];
	const requests = new Set<number>();
	const participants = new Set<number>();
	for (const knock of knocks) {
		const { eventId, participantId, generation, requestId } = knock;
		// A second copy must never undo a revocation or give two controls the same target.
		if (!Number.isSafeInteger(requestId) || requestId <= 0 || requests.has(requestId)) return blocked('unavailable');
		requests.add(requestId);
		const current = waiting.get(participantId);
		if (eventId !== event.eventId || !current || generation !== current.generation) continue;
		if (participants.has(participantId)) return blocked('unavailable');
		participants.add(participantId);
		if (knock.revoked !== false || typeof knock.displayName !== 'string') continue;
		const displayName = knock.displayName.replace(/[\p{Cc}\p{Cs}\p{Bidi_Control}\u200b\ufeff]/gu, '').trim();
		if (!displayName) continue;
		queue.push({ eventId, participantId, generation, requestId, displayName, role: current.role });
	}
	return {
		kind: 'ready',
		counts,
		occupied: counts.attendee + counts.presenter + counts.organizer,
		capacity: event.capacity,
		canAdmit: preview.canAdmit,
		queue,
	} as const;
}

/** Recheck the latest snapshot on click. Only simulation state changes, never live access. */
export function decideKnock(
	lobby: WebinarLobby | null,
	target: QueueEntry,
	action: 'admit' | 'deny',
): WebinarLobby | null {
	if (!lobby || (action !== 'admit' && action !== 'deny')) return null;
	const view = previewLobby(lobby);
	if (view.kind !== 'ready' || (action === 'admit' && !view.canAdmit)) return null;
	const current = view.queue.find(row => row.requestId === target.requestId);
	if (!current || current.eventId !== target.eventId || current.participantId !== target.participantId
		|| current.generation !== target.generation || current.role !== target.role) return null;

	const { eventId, participantId, generation } = current;
	const admission = action === 'admit' ? { eventId, participantId, generation, state: 'admitted' as const } : null;
	return {
		...lobby,
		event: {
			...lobby.event,
			registrations: lobby.event.registrations.map(row =>
				row.participantId === participantId ? { ...row, admission } : row),
		},
		knocks: lobby.knocks.filter(knock => knock.requestId !== current.requestId),
	};
}
