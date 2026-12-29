import { describe, expect, it } from 'vitest';
import {
	assessMediaQualityCapacity as assess,
	type MediaMeasurement,
	type MediaPlan,
	type MediaReview
} from './mediaQualityCapacity';

// Synthetic boundary values only. No product defaults or live observations.
const conditions = {
	registrationId: 'sp-b-fixture-1',
	scenario: 'weak-network',
	sampleId: 'synthetic-1',
	sampleSha256: 'a'.repeat(64),
	stepsId: 'redacted-steps-1',
	terminalId: 'device-1',
	cameraId: 'camera-1',
	networkId: 'shaped-1',
	role: 'attendee',
	language: 'zh',
	region: 'CN',
	load: 8,
	windowMs: 60_000
} as const;

const plan: MediaPlan = {
	stage: 'SP-B',
	authorizationId: 'synthetic-scope',
	reviewerId: 'reviewer-1',
	registeredAtMs: Date.parse('2024-06-15T08:00:00Z'),
	conditions,
	thresholds: {
		participants: 8, bandwidthKbps: 512, jitterMs: 30, latencyMs: 150,
		droppedFrames: 4, disconnects: 1, reconnectMs: 2000
	},
	reference: {
		client: 'teams', build: '1.2.3', audioCodec: 'silk', videoCodec: 'h264',
		isolatedLabId: 'lab-r', configId: 'config-r', licenseId: 'license-r'
	},
	candidate: {
		client: 'setjoin', build: '4.5.6', audioCodec: 'opus', videoCodec: 'vp9',
		isolatedLabId: 'lab-c', configId: 'config-c'
	}
};

const candidate = {
	conditions,
	registeredThresholds: { ...plan.thresholds },
	endpoint: plan.candidate,
	copyId: 'copy-c',
	startedAtMs: Date.parse('2024-06-15T09:00:00Z'),
	operation: 'completed',
	outcome: 'normal',
	bandwidthKbps: 512,
	jitterMs: 30,
	session: { participants: 8, latencyMs: 150, droppedFrames: 4, disconnects: 1, reconnectMs: 2000 }
} as const satisfies MediaMeasurement;

const reference = { ...candidate, endpoint: plan.reference, copyId: 'copy-r' } as const;

function reviewOf(registration: MediaPlan, local: MediaMeasurement, original: MediaMeasurement): MediaReview {
	return structuredClone({
		registrationId: registration.conditions.registrationId,
		candidateCopyId: local.copyId,
		referenceCopyId: original.copyId,
		reviewerId: registration.reviewerId,
		reviewedPlan: registration,
		reviewedCandidate: local,
		reviewedReference: original,
		conclusion: 'matched' as const
	});
}

const review = reviewOf(plan, candidate, reference);

describe('G14 synthetic SP-B case', () => {
	it('includes exact limits and freezes every output without qualifying a supported scale', () => {
		const result = assess(plan, candidate, reference, review);
		expect(result).toMatchObject({
			status: 'unverified', supportedParticipants: null, comparison: 'consistent',
			candidate: { boundary: 'within-limits', breaches: [], build: '4.5.6', videoCodec: 'vp9', load: 8 },
			reference: { boundary: 'within-limits', breaches: [] }
		});
		expect(result.readings).toHaveLength(7);
		for (const value of [
			result, result.candidate, result.reference, result.candidate?.breaches,
			result.reference?.breaches, result.readings, ...result.readings
		]) expect(Object.isFrozen(value)).toBe(true);
	});

	it('does not apply relaxed limits retroactively under the same registration', () => {
		const relaxed = { ...plan, thresholds: { ...plan.thresholds, jitterMs: 40 } };
		expect(assess(relaxed, candidate, reference, review)).toMatchObject({
			comparison: 'pending', candidate: null, reference: null
		});
	});

	it('keeps missing prerequisites, invalid thresholds and late registration pending', () => {
		for (const invalid of [
			null, { ...plan, authorizationId: '' }, { ...plan, reviewerId: ' ' },
			{ ...plan, reference: { ...plan.reference, licenseId: '' } },
			{ ...plan, candidate: { ...plan.candidate, isolatedLabId: '' } },
			{ ...plan, registeredAtMs: candidate.startedAtMs },
			{ ...plan, conditions: { ...conditions, sampleSha256: 'invalid' } },
			{ ...plan, conditions: { ...conditions, windowMs: 0 } },
			{ ...plan, conditions: { ...conditions, load: 2.5 } },
			{ ...plan, thresholds: { ...plan.thresholds, participants: 0 } },
			{ ...plan, thresholds: { ...plan.thresholds, bandwidthKbps: NaN } },
			{ ...plan, thresholds: { ...plan.thresholds, jitterMs: -1 } },
			{ ...plan, thresholds: { ...plan.thresholds, reconnectMs: Infinity } }
		]) {
			expect(assess(invalid, candidate, reference, review)).toMatchObject({
				comparison: 'pending', candidate: null, reference: null, readings: []
			});
		}
	});

	it('keeps the local result separate from missing or reused reference evidence', () => {
		for (const other of [null, { ...reference, copyId: candidate.copyId }]) {
			expect(assess(plan, candidate, other, review)).toMatchObject({
				candidate: { boundary: 'within-limits' }, comparison: 'pending', readings: [], status: 'unverified'
			});
		}
		expect(assess(plan, null, reference, review).comparison).toBe('pending');
	});

	it('binds each client build and negotiated codecs, including fallback', () => {
		for (const change of [
			{ build: '4.5.7' }, { videoCodec: 'vp8' }, { audioCodec: 'aac' }, { configId: 'config-2' }
		]) {
			const other = { ...candidate, endpoint: { ...candidate.endpoint, ...change } };
			expect(assess(plan, other, reference, review).candidate).toBeNull();
		}
		const skype = { ...plan.reference, client: 'skype-for-business', build: '16.0' } as const;
		const skypePlan = { ...plan, reference: skype };
		const skypeRun = { ...reference, endpoint: skype };
		expect(assess(skypePlan, candidate, reference, review).comparison).toBe('pending');
		expect(assess(skypePlan, candidate, skypeRun, review).comparison).toBe('pending');
		expect(assess(skypePlan, candidate, skypeRun, reviewOf(skypePlan, candidate, skypeRun)))
			.toMatchObject({ comparison: 'consistent', status: 'unverified', supportedParticipants: null });
	});

	it('does not reuse a decision when the same IDs describe a different registered pair', () => {
		const revisions: MediaPlan[] = [
			{ ...plan, reference: { ...plan.reference, client: 'skype-for-business' } },
			{ ...plan, reference: { ...plan.reference, build: '1.2.4' } },
			{ ...plan, reference: { ...plan.reference, audioCodec: 'opus' } },
			{ ...plan, reference: { ...plan.reference, licenseId: 'another-license' } },
			{ ...plan, candidate: { ...plan.candidate, build: '4.5.7' } },
			{ ...plan, candidate: { ...plan.candidate, videoCodec: 'vp8' } },
			{ ...plan, candidate: { ...plan.candidate, configId: 'config-2' } },
			{ ...plan, candidate: { ...plan.candidate, isolatedLabId: 'another-lab' } },
			{ ...plan, authorizationId: 'another-authorization' },
			{ ...plan, registeredAtMs: plan.registeredAtMs + 1 },
			{ ...plan, conditions: { ...conditions, scenario: 'device-hotplug' } },
			{ ...plan, conditions: { ...conditions, cameraId: 'camera-2' } },
			{ ...plan, conditions: { ...conditions, windowMs: 59_999 } },
			{ ...plan, thresholds: { ...plan.thresholds, jitterMs: 40 } }
		];
		for (const revised of revisions) {
			const context = { conditions: revised.conditions, registeredThresholds: revised.thresholds };
			const local = { ...candidate, ...context, endpoint: revised.candidate };
			const original = { ...reference, ...context, endpoint: revised.reference };
			const stale = assess(revised, local, original, review);
			expect(stale.comparison).toBe('pending');
			expect(stale.readings).toHaveLength(7);
			expect(assess(revised, local, original, reviewOf(revised, local, original)).comparison).toBe('consistent');
		}
	});

	it('keeps explanations and approvals specific to the reviewed observations on both copies', () => {
		const local = { ...candidate, jitterMs: 25 };
		const reviewed = reviewOf(plan, local, reference);
		for (const decision of [
			{ ...reviewed, conclusion: 'explained', explanationId: 'explanation-1' },
			{ ...reviewed, conclusion: 'intentional', approvedDecisionId: 'decision-1' }
		] as const) {
			expect(assess(plan, local, reference, decision).comparison).toBe('consistent');
			expect(assess(plan, { ...local, jitterMs: 24 }, reference, decision).comparison).toBe('pending');
			const other = { ...reference, session: { ...reference.session, latencyMs: 145 } };
			expect(assess(plan, local, other, decision).comparison).toBe('pending');
			const rerun = { ...local, startedAtMs: local.startedAtMs + 1 };
			expect(assess(plan, rerun, reference, decision).comparison).toBe('pending');
			expect(assess(plan, local, { ...reference, outcome: 'degraded' }, decision).comparison).toBe('pending');
		}
	});

	it('never interpolates a load or combines different samples, steps, devices or windows', () => {
		for (const change of [
			{ registrationId: 'older' }, { load: 9 }, { windowMs: 59_999 }, { networkId: 'wired' },
			{ cameraId: 'camera-2' }, { terminalId: 'device-2' }, { stepsId: 'other' },
			{ sampleSha256: 'b'.repeat(64) }, { sampleId: 'new' }, { role: 'host' },
			{ language: 'en' }, { region: 'DE' }, { scenario: 'device-hotplug' }
		] as const) {
			const other = { ...reference, conditions: { ...conditions, ...change } };
			expect(assess(plan, candidate, other, review)).toMatchObject({
				reference: null, comparison: 'pending', supportedParticipants: null
			});
		}
	});

	it('keeps malformed or contradictory readings out of comparisons', () => {
		for (const run of [
			{ ...candidate, jitterMs: NaN }, { ...candidate, bandwidthKbps: -1 },
			{ ...candidate, session: { ...candidate.session, participants: 9 } },
			{ ...candidate, session: { ...candidate.session, droppedFrames: 0.5 } },
			{ ...candidate, session: { ...candidate.session, latencyMs: Infinity } },
			{ ...candidate, session: { ...candidate.session, disconnects: 0 } },
			{ ...candidate, session: { ...candidate.session, reconnectMs: 60_001 } }
		]) expect(assess(plan, run, reference, review).candidate).toBeNull();
	});

	it('requires an explicit response to every breach and blocks incomplete recovery', () => {
		const weak = {
			...candidate, bandwidthKbps: 511, jitterMs: 31,
			session: { ...candidate.session, latencyMs: 151, droppedFrames: 5, disconnects: 2, reconnectMs: 2001 }
		};
		const explained = {
			...reviewOf(plan, weak, reference), conclusion: 'explained', explanationId: 'review-1'
		} as const;
		expect(assess(plan, weak, reference, explained)).toMatchObject({
			candidate: {
				boundary: 'failed',
				breaches: ['bandwidthKbps', 'jitterMs', 'latencyMs', 'droppedFrames', 'disconnects', 'reconnectMs']
			},
			comparison: 'blocked'
		});
		const degraded = { ...weak, outcome: 'degraded' } as const;
		expect(assess(plan, degraded, reference, explained)).toMatchObject({
			candidate: { boundary: 'contained' }, comparison: 'pending'
		});
		const updated = { ...explained, reviewedCandidate: degraded };
		expect(assess(plan, degraded, reference, updated).comparison).toBe('consistent');
		const lost = { ...degraded, session: { ...weak.session, reconnectMs: null } };
		expect(assess(plan, lost, reference, explained).comparison).toBe('blocked');
	});

	it('distinguishes a refusal, bounded degradation and admission above the cap', () => {
		const overload = { ...conditions, scenario: 'load-limit', load: 9 } as const;
		const loadPlan = { ...plan, conditions: overload };
		const rejected = { ...candidate, conditions: overload, outcome: 'rejected', session: null } as const;
		const other = { ...rejected, endpoint: reference.endpoint, copyId: reference.copyId };
		expect(assess(loadPlan, rejected, other, review).comparison).toBe('pending');
		const refusalReview = reviewOf(loadPlan, rejected, other);
		const result = assess(loadPlan, rejected, other, refusalReview);
		expect(result).toMatchObject({
			candidate: { boundary: 'contained', breaches: ['participants'] },
			comparison: 'consistent', supportedParticipants: null
		});
		expect(result.readings).toContainEqual({
			metric: 'latencyMs', limit: 150, candidate: null, reference: null, delta: null
		});
		const larger = { ...overload, load: 10 };
		expect(assess(
			{ ...loadPlan, conditions: larger }, { ...rejected, conditions: larger },
			{ ...other, conditions: larger }, refusalReview
		)).toMatchObject({ comparison: 'pending', candidate: { load: 10, boundary: 'contained' } });
		const bounded = { ...candidate, conditions: overload, outcome: 'degraded' } as const;
		expect(assess(loadPlan, bounded, other, review).candidate?.boundary).toBe('contained');
		const unsafe = { ...bounded, session: { ...candidate.session, participants: 9 } };
		expect(assess(loadPlan, unsafe, other, review).candidate?.boundary).toBe('failed');
		expect(assess(plan, { ...rejected, conditions }, reference, review).comparison).toBe('blocked');
	});

	for (const scenario of ['device-hotplug', 'audio-video-switch'] as const) {
		it(`blocks a failed ${scenario} even when the media metrics agree`, () => {
			const context = { ...conditions, scenario };
			const failed = { ...candidate, conditions: context, operation: 'failed' } as const;
			const other = { ...reference, conditions: context };
			expect(assess({ ...plan, conditions: context }, failed, other, review).comparison).toBe('blocked');
		});
	}

	it('requires review of this exact pair and an approved decision for intentional differences', () => {
		const faster = { ...candidate, session: { ...candidate.session, latencyMs: 140 } };
		const fresh = reviewOf(plan, faster, reference);
		const result = assess(plan, faster, reference, fresh);
		expect(result.readings).toContainEqual({
			metric: 'latencyMs', limit: 150, candidate: 140, reference: 150, delta: -10
		});
		expect(result.comparison).toBe('blocked');
		for (const stale of [
			null, review, { ...fresh, reviewerId: 'other' }, { ...fresh, candidateCopyId: 'other' },
			{ ...fresh, referenceCopyId: 'other' }, { ...fresh, registrationId: 'older' }
		]) expect(assess(plan, faster, reference, stale).comparison).toBe('pending');
		const intentional = { ...fresh, conclusion: 'intentional' } as const;
		expect(assess(plan, faster, reference, intentional).comparison).toBe('blocked');
		expect(assess(plan, faster, reference, { ...fresh, conclusion: 'explained' }).comparison).toBe('blocked');
		expect(assess(plan, candidate, reference, { ...review, conclusion: 'failed' }).comparison).toBe('blocked');
		expect(assess(plan, faster, reference, { ...intentional, approvedDecisionId: 'decision-1' }))
			.toMatchObject({ comparison: 'consistent', status: 'unverified', supportedParticipants: null });
	});
});
