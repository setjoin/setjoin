import { describe, expect, it } from 'vitest';
import { previewWebinar, type WebinarSnapshot } from './webinarLargeEvent';

const organizer = { participantId: 1, link: null } as const;
const speakerLink = { eventId: 10, participantId: 2, generation: 1 } as const;
const attendeeLink = { eventId: 10, participantId: 3, generation: 2 } as const;
const speaker = {
	participantId: 2, generation: 1, role: 'speaker', status: 'registered',
	admission: { ...speakerLink, state: 'admitted' },
	privateNotes: 'synthetic rehearsal notes',
} as const;
const attendee = {
	participantId: 3, generation: 2, role: 'attendee', status: 'registered',
	admission: { ...attendeeLink, state: 'admitted' },
	email: 'synthetic@example.invalid',
} as const;
const viewer = { participantId: 3, link: attendeeLink } as const;
const event = {
	syntheticPreview: true, eventId: 10, organizerId: 1,
	capacity: 4, verifiedLimit: 4, licenseVerified: true, mediaVerified: true,
	registrations: [speaker, attendee],
	questions: [
		{ id: 21, status: 'pending' },
		{ id: 22, status: 'approved' },
		{ id: 23, status: 'rejected' },
	],
} as const satisfies WebinarSnapshot;
const denied = { kind: 'blocked', reason: 'access-denied' } as const;

describe('webinar registration and admission', () => {
	it('keeps registration and waiting separate from live access', () => {
		const registered = { ...attendee, admission: null };
		const waiting = { ...attendee, admission: { ...attendeeLink, state: 'waiting' } } as const;
		expect(previewWebinar({ ...event, registrations: [registered] }, viewer))
			.toEqual({ kind: 'registered' });
		expect(previewWebinar({ ...event, registrations: [waiting] }, viewer))
			.toEqual({ kind: 'waiting', full: false });
		expect(previewWebinar(event, viewer)).toMatchObject({ kind: 'live', role: 'attendee' });
	});

	it('revokes an admitted link and ignores stale admission after re-registration', () => {
		const cancelled = { ...attendee, status: 'cancelled' } as const;
		const revoked = { ...event, capacity: 2, registrations: [speaker, cancelled] };
		expect(previewWebinar(revoked, viewer)).toEqual(denied);
		expect(previewWebinar(revoked, organizer)).toMatchObject({
			roster: [{ phase: 'admitted' }, { phase: 'cancelled' }],
		});
		const renewed = { ...event, registrations: [{ ...attendee, generation: 3 }] };
		expect(previewWebinar(renewed, viewer)).toEqual(denied);
		expect(previewWebinar(renewed, { ...viewer, link: { ...attendeeLink, generation: 3 } }))
			.toEqual({ kind: 'registered' });
	});

	it('checks the actor, event and generation independently for links and admission decisions', () => {
		for (const link of [speakerLink, { ...attendeeLink, eventId: 11 },
			{ ...attendeeLink, participantId: 2 }, { ...attendeeLink, generation: 1 }]) {
			expect(previewWebinar(event, { ...viewer, link })).toEqual(denied);
			const row = { ...attendee, admission: { ...link, state: 'admitted' } } as const;
			expect(previewWebinar({ ...event, registrations: [row] }, viewer)).toEqual({ kind: 'registered' });
		}
		expect(previewWebinar(event, { ...viewer, link: null })).toEqual(denied);
		expect(previewWebinar(event, { ...viewer, participantId: 9 })).toEqual(denied);
		expect(previewWebinar(event, { ...organizer, link: attendeeLink })).toEqual(denied);
	});
});

describe('webinar privacy and moderated questions', () => {
	it('exposes only approved question references to the audience and speakers', () => {
		const audience = {
			kind: 'live', role: 'attendee', canPublishMedia: false, canAccessBackstage: false,
			canAdmit: false, canModerate: false, questionSubmission: 'review-required',
			approvedQuestionIds: [22], pendingQuestionIds: [], roster: [],
		} as const;
		const claimedSpeaker = { ...viewer, role: 'speaker' } as const;
		expect(previewWebinar(event, claimedSpeaker)).toStrictEqual(audience);
		expect(previewWebinar(event, { participantId: 2, link: speakerLink })).toStrictEqual({
			...audience, role: 'speaker', canPublishMedia: true, canAccessBackstage: true,
		});
	});

	it('gives only the organizer a frozen, minimal roster and pending queue', () => {
		const waiting = { ...attendee, admission: { ...attendeeLink, state: 'waiting' } } as const;
		const result = previewWebinar({ ...event, registrations: [speaker, waiting] }, organizer);
		expect(result).toStrictEqual({
			kind: 'live', role: 'organizer', canPublishMedia: true, canAccessBackstage: true,
			canAdmit: true, canModerate: true, questionSubmission: 'review-required',
			approvedQuestionIds: [22], pendingQuestionIds: [21],
			roster: [
				{ participantId: 2, role: 'speaker', phase: 'admitted' },
				{ participantId: 3, role: 'attendee', phase: 'waiting' },
			],
		});
		if (result.kind !== 'live') throw new Error('Expected organizer preview');
		for (const value of [result, result.roster, ...result.roster, result.approvedQuestionIds,
			result.pendingQuestionIds, previewWebinar(event, { ...viewer, link: null })]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});

	it('rejects conflicting roles and ambiguous moderation records', () => {
		const conflict = { ...attendee, role: 'speaker' } as const;
		const invalid = { kind: 'blocked', reason: 'invalid-snapshot' } as const;
		const registrations = [...event.registrations];
		const questions = [...event.questions];
		registrations.length += 1;
		questions.length += 1;
		expect(previewWebinar({ ...event, registrations }, viewer)).toStrictEqual(invalid);
		expect(previewWebinar({ ...event, questions }, organizer)).toStrictEqual(invalid);
		expect(previewWebinar({ ...event, registrations: [attendee, conflict] }, viewer)).toEqual(invalid);
		expect(previewWebinar({ ...event, organizerId: 2 }, viewer)).toEqual(invalid);
		expect(previewWebinar({
			...event, questions: [...event.questions, { id: 21, status: 'approved' }],
		}, viewer)).toEqual(invalid);
	});
});

describe('webinar opening gates', () => {
	it('defaults off and requires independent license and media verification', () => {
		const disabled: WebinarSnapshot = { ...event, syntheticPreview: undefined };
		expect(previewWebinar(disabled, organizer)).toEqual({ kind: 'blocked', reason: 'off' });
		expect(previewWebinar({ ...event, syntheticPreview: false }, viewer))
			.toEqual({ kind: 'blocked', reason: 'off' });
		expect(previewWebinar({ ...event, licenseVerified: false }, organizer))
			.toEqual({ kind: 'blocked', reason: 'license-unverified' });
		expect(previewWebinar({ ...event, mediaVerified: false }, viewer))
			.toEqual({ kind: 'blocked', reason: 'media-unverified' });
	});

	it('requires a positive safe integer capacity within a verified limit', () => {
		const blocked = { kind: 'blocked', reason: 'capacity-unverified' } as const;
		for (const value of [0, -1, 4.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expect(previewWebinar({ ...event, capacity: value }, organizer)).toEqual(blocked);
			expect(previewWebinar({ ...event, verifiedLimit: value }, organizer)).toEqual(blocked);
		}
		expect(previewWebinar({ ...event, verifiedLimit: null }, organizer)).toEqual(blocked);
		expect(previewWebinar({ ...event, capacity: 5 }, viewer)).toEqual(blocked);
	});

	it('counts the organizer and admitted participants once, without seating the lobby', () => {
		const full = { ...event, capacity: 3 };
		expect(previewWebinar(full, organizer)).toMatchObject({ kind: 'live', canAdmit: false });
		expect(previewWebinar(full, viewer)).toMatchObject({ kind: 'live' });
		const waiting = { ...attendee, admission: { ...attendeeLink, state: 'waiting' } } as const;
		expect(previewWebinar({ ...event, capacity: 2, registrations: [speaker, waiting] }, viewer))
			.toEqual({ kind: 'waiting', full: true });
		expect(previewWebinar({ ...event, capacity: 2 }, viewer))
			.toEqual({ kind: 'blocked', reason: 'over-capacity' });
	});
});
