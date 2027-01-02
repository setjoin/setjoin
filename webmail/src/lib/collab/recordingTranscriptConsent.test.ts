import { describe, expect, it } from 'vitest';
import {
	recordingTranscriptConsent,
	type CapabilityEvidence,
	type ConsentParticipant,
	type MeetingCapability,
	type MeetingConsentSnapshot,
} from './recordingTranscriptConsent';

const asOf = '2024-06-15T12:00:00.000Z';
const policy = {
	confirmed: true,
	audienceIds: ['member'],
	expiresAt: '2024-06-16T12:00:00.000Z',
} as const;
const active: CapabilityEvidence = {
	spC: 'approved', activity: 'active', policy, deletion: 'none', legalHold: false,
};
const grants = { recording: 'granted', transcription: 'granted', liveCaptions: 'granted' } as const;
const host: ConsentParticipant = { id: 'organizer', role: 'host', consent: grants };
const member: ConsentParticipant = { id: 'member', role: 'participant', consent: grants };
const meeting: MeetingConsentSnapshot = {
	asOf,
	participants: [host, member],
	capabilities: { recording: active, transcription: active, liveCaptions: active },
};

function recording(change: Partial<CapabilityEvidence>) {
	return recordingTranscriptConsent({
		...meeting, capabilities: { recording: { ...active, ...change } },
	}).recording;
}

describe('G16 independent meeting consent', () => {
	it('defaults every capability to unavailable without evidence', () => {
		const result = recordingTranscriptConsent({ ...meeting, capabilities: {} });
		for (const decision of Object.values(result)) {
			expect(decision).toMatchObject({
				spC: 'pending', activity: 'unknown', retention: 'unconfirmed', expiresAt: null,
				captureAllowed: false, audienceIds: [], externalTransferAllowed: false,
				investigationAllowed: false, deletion: 'unknown',
			});
		}
	});

	const capabilities: readonly MeetingCapability[] = ['recording', 'transcription', 'liveCaptions'];
	for (const capability of capabilities) {
		it(`requires separate SP-C approval for ${capability}`, () => {
			const result = recordingTranscriptConsent({
				...meeting, capabilities: { [capability]: { ...active, activity: 'idle' } },
			});
			for (const key of capabilities) {
				expect(result[key].captureAllowed).toBe(key === capability);
			}
		});

		it(`withdraws ${capability} alone without claiming a stop`, () => {
			const result = recordingTranscriptConsent({
				...meeting,
				participants: [host, { ...member, consent: { ...grants, [capability]: 'withdrawn' } }],
			});
			expect(result[capability]).toMatchObject({
				consent: 'withdrawn', activity: 'active', captureAllowed: false,
				stopRequired: true, audienceIds: [], externalTransferAllowed: false,
			});
			for (const key of capabilities.filter(key => key !== capability)) {
				expect(result[key]).toMatchObject({
					captureAllowed: true, stopRequired: false, audienceIds: ['member'],
				});
			}
		});
	}

	it('discloses intended recipients before consent without granting them access', () => {
		const result = recordingTranscriptConsent({
			...meeting,
			participants: [host, { ...member, consent: { liveCaptions: 'granted' } }],
			capabilities: { recording: { ...active, activity: 'idle' }, liveCaptions: active },
		});
		expect(result.recording).toMatchObject({
			activity: 'idle', consent: 'missing', policyAudienceIds: ['member'], expiresAt: policy.expiresAt,
			captureAllowed: false, audienceIds: [], externalTransferAllowed: false,
		});
		expect(result.liveCaptions.captureAllowed).toBe(true);
	});

	it('rejects a missing vote, a refusal and an empty or ambiguous roster', () => {
		const cases: readonly (readonly [readonly ConsentParticipant[], string])[] = [
			[[host, { ...member, consent: { liveCaptions: 'granted' } }], 'missing'],
			[[{ ...host, consent: { recording: 'refused' } }, member], 'refused'],
			[[], 'missing'],
			[[host, member, member], 'invalid-roster'],
			[[host, member, { ...member, id: ' ' }], 'invalid-roster'],
			[[host, { ...member, role: 'guest' }], 'guest-present'],
			[[host, { ...member, role: 'external' } as unknown as ConsentParticipant], 'invalid-roster'],
			[[host, { id: member.id, role: member.role } as ConsentParticipant], 'missing'],
		];
		for (const [participants, consent] of cases) {
			expect(recordingTranscriptConsent({ ...meeting, participants }).recording).toMatchObject({
				consent, captureAllowed: false, audienceIds: [], externalTransferAllowed: false,
			});
		}
	});

	it('stops every active capture when a roster entry is missing', () => {
		const participants = [host, member];
		participants.length = 3;
		const result = recordingTranscriptConsent({ ...meeting, participants });
		for (const capability of capabilities) {
			expect(result[capability]).toMatchObject({
				consent: 'invalid-roster', captureAllowed: false, stopRequired: true,
				policyAudienceIds: [], audienceIds: [],
			});
		}
	});

	it('rejects the entire audience when a recipient is missing', () => {
		const audienceIds = ['member'];
		audienceIds.length = 2;
		expect(recording({ policy: { ...policy, audienceIds } })).toMatchObject({
			captureAllowed: false, stopRequired: true, policyAudienceIds: [], audienceIds: [],
		});
	});

	it('uses only the confirmed internal audience and never elevates the host', () => {
		expect(recording({})).toMatchObject({
			activity: 'active', captureAllowed: true, audienceIds: ['member'], expiresAt: policy.expiresAt,
			investigationAllowed: false, externalTransferAllowed: false,
		});
		for (const audienceIds of [[], ['member', 'outside'], ['member', 'member']]) {
			expect(recording({ policy: { ...policy, audienceIds } })).toMatchObject({
				captureAllowed: false, audienceIds: [],
			});
		}
	});

	it('distinguishes pending, denied and revoked approval from a confirmed stop', () => {
		for (const spC of ['pending', 'denied', 'revoked'] as const) {
			expect(recording({ spC, activity: 'requested' })).toMatchObject({
				spC, captureAllowed: false, stopRequired: true, activity: 'requested', audienceIds: [],
			});
		}
		expect(recording({ spC: 'revoked', activity: 'stopping' })).toMatchObject({
			captureAllowed: false, stopRequired: true, activity: 'stopping',
		});
		expect(recording({ spC: 'revoked', activity: 'stopped' })).toMatchObject({
			captureAllowed: false, stopRequired: false, activity: 'stopped', audienceIds: [],
		});
	});

	it('does not infer deletion at expiry or trust unconfirmed and invalid timestamps', () => {
		for (const expiresAt of [asOf, '2024-06-14T12:00:00.000Z']) {
			expect(recording({ policy: { ...policy, expiresAt } })).toMatchObject({
				retention: 'expired', expiresAt, captureAllowed: false, stopRequired: true,
				audienceIds: [], deletion: 'none',
			});
		}
		for (const readback of [
			undefined,
			{ ...policy, confirmed: false },
			{ ...policy, expiresAt: '2024-06-16' },
		]) {
			expect(recording({ policy: readback })).toMatchObject({
				retention: 'unconfirmed', expiresAt: null, captureAllowed: false, audienceIds: [],
			});
		}
		expect(recordingTranscriptConsent({ ...meeting, asOf: 'invalid' }).recording.captureAllowed).toBe(false);
	});

	it('keeps deletion pending without confirmation and treats a hold as a conflict', () => {
		const stopped = { activity: 'stopped' } as const;
		expect(recording({ ...stopped, deletion: 'requested' }).deletion).toBe('pending');
		expect(recording({ ...stopped, deletion: 'failed' }).deletion).toBe('failed');
		expect(recording({ deletion: 'confirmed' })).toMatchObject({
			deletion: 'pending', captureAllowed: false, stopRequired: true,
		});
		for (const deletion of ['requested', 'confirmed'] as const) {
			expect(recording({ ...stopped, deletion, legalHold: true })).toMatchObject({
				deletion: 'hold-conflict', audienceIds: [], investigationAllowed: false,
			});
		}
		expect(recording({ ...stopped, deletion: 'confirmed', legalHold: 'unknown' }).deletion).toBe('unknown');
		expect(recording({ ...stopped, deletion: 'confirmed' })).toMatchObject({
			deletion: 'deleted', audienceIds: [], captureAllowed: false,
		});
	});

	it('never restores withdrawn access to material retained under a hold', () => {
		const result = recordingTranscriptConsent({
			...meeting,
			participants: [host, { ...member, consent: { recording: 'withdrawn' } }],
			capabilities: { recording: { ...active, activity: 'stopped', legalHold: true } },
		});
		expect(result.recording).toMatchObject({
			consent: 'withdrawn', deletion: 'none', audienceIds: [], investigationAllowed: false,
		});
	});

	it('does not turn ended live captions into a readable transcript', () => {
		const stopped = { ...active, activity: 'stopped' } as const;
		const result = recordingTranscriptConsent({
			...meeting, capabilities: { recording: stopped, liveCaptions: stopped },
		});
		expect(result.recording.audienceIds).toEqual(['member']);
		expect(result.liveCaptions.audienceIds).toEqual([]);
		expect(result.transcription.audienceIds).toEqual([]);
	});

	it('freezes decisions and copies the audience without freezing caller data', () => {
		const audienceIds = ['member'];
		const result = recordingTranscriptConsent({
			...meeting, capabilities: { recording: { ...active, policy: { ...policy, audienceIds } } },
		});
		audienceIds.push('organizer');
		expect(result.recording.audienceIds).toEqual(['member']);
		expect(Object.isFrozen(result)).toBe(true);
		for (const decision of Object.values(result)) {
			expect(Object.isFrozen(decision)).toBe(true);
			expect(Object.isFrozen(decision.policyAudienceIds)).toBe(true);
			expect(Object.isFrozen(decision.audienceIds)).toBe(true);
		}
	});
});
