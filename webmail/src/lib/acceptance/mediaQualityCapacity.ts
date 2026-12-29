import type { MeetCodec } from '../meet/codecProbe';

// G14 Stage 0. One synthetic case, one exact load and one reference product.
// Identifiers refer to redacted records. This module cannot authenticate them.
export type MediaScenario = 'weak-network' | 'device-hotplug' | 'audio-video-switch' | 'load-limit';

type Conditions = Readonly<{
	/** Identifies the fixed SP-B registration, including threshold revision. */
	registrationId: string;
	scenario: MediaScenario;
	sampleId: string;
	sampleSha256: string;
	stepsId: string;
	terminalId: string;
	cameraId: string;
	networkId: string;
	role: string;
	language: string;
	region: string;
	load: number;
	windowMs: number;
}>;

type Endpoint = Readonly<{
	client: 'teams' | 'skype-for-business' | 'setjoin';
	build: string;
	audioCodec: string;
	videoCodec: string;
	isolatedLabId: string;
	configId: string;
}>;

type Network = Readonly<{ bandwidthKbps: number; jitterMs: number }>;
type Session = Readonly<{
	participants: number;
	latencyMs: number;
	droppedFrames: number;
	disconnects: number;
	/** Worst recovery time, zero for no disconnects, null for incomplete recovery. */
	reconnectMs: number | null;
}>;

/** Available bandwidth is a floor. All other limits are inclusive ceilings. */
export type MediaThresholds = Network & Session & Readonly<{ reconnectMs: number }>;

export type MediaPlan = Readonly<{
	stage: 'SP-B';
	authorizationId: string;
	reviewerId: string;
	registeredAtMs: number;
	conditions: Conditions;
	thresholds: MediaThresholds;
	reference: Endpoint & { readonly client: 'teams' | 'skype-for-business'; readonly licenseId: string };
	candidate: Endpoint & { readonly client: 'setjoin'; readonly videoCodec: MeetCodec };
}>;

type Observation = Network & Readonly<{
	startedAtMs: number;
	operation: 'completed' | 'failed';
}> & (
	| Readonly<{ outcome: 'normal' | 'degraded'; session: Session }>
	| Readonly<{ outcome: 'rejected'; session: null }>
);

export type MediaMeasurement = Observation & Readonly<{
	conditions: Conditions;
	/** Snapshot recorded with this copy, before sampling. */
	registeredThresholds: MediaThresholds;
	endpoint: Endpoint;
	copyId: string;
}>;

export type MediaReview = Readonly<{
	registrationId: string;
	candidateCopyId: string;
	referenceCopyId: string;
	reviewerId: string;
	/** Independent snapshots captured when the reviewer made this decision. */
	reviewedPlan: MediaPlan;
	reviewedCandidate: Observation;
	reviewedReference: Observation;
	conclusion: 'matched' | 'explained' | 'intentional' | 'failed';
	explanationId?: string;
	approvedDecisionId?: string;
}>;

const scenarios: readonly MediaScenario[] = ['weak-network', 'device-hotplug', 'audio-video-switch', 'load-limit'];
const contextKeys = [
	'registrationId', 'sampleId', 'sampleSha256', 'stepsId', 'terminalId', 'cameraId',
	'networkId', 'role', 'language', 'region'
] as const;
const endpointKeys = ['client', 'build', 'audioCodec', 'videoCodec', 'isolatedLabId', 'configId'] as const;
const metrics = [
	'participants', 'bandwidthKbps', 'jitterMs', 'latencyMs', 'droppedFrames', 'disconnects', 'reconnectMs'
] as const;
type Metric = (typeof metrics)[number];

function present(value: string | undefined): boolean {
	return typeof value === 'string' && value.length > 0 && value === value.trim();
}

function positiveInteger(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function nonnegative(value: number): boolean {
	return Number.isFinite(value) && value >= 0;
}

function validSession(session: Session): boolean {
	return positiveInteger(session.participants) && nonnegative(session.latencyMs)
		&& Number.isSafeInteger(session.droppedFrames) && session.droppedFrames >= 0
		&& Number.isSafeInteger(session.disconnects) && session.disconnects >= 0
		&& (session.reconnectMs === null || nonnegative(session.reconnectMs));
}

function validPlan(plan: MediaPlan): boolean {
	const { conditions, thresholds, reference, candidate } = plan;
	return plan.stage === 'SP-B' && positiveInteger(plan.registeredAtMs)
		&& present(plan.authorizationId) && present(plan.reviewerId)
		&& (reference?.client === 'teams' || reference?.client === 'skype-for-business')
		&& present(reference.licenseId) && candidate?.client === 'setjoin'
		&& ['vp8', 'vp9', 'av1'].includes(candidate.videoCodec)
		&& endpointKeys.every((key) => present(reference[key]) && present(candidate[key]))
		&& scenarios.includes(conditions?.scenario) && contextKeys.every((key) => present(conditions[key]))
		&& /^[a-f0-9]{64}$/.test(conditions.sampleSha256)
		&& positiveInteger(conditions.load) && positiveInteger(conditions.windowMs)
		&& nonnegative(thresholds?.bandwidthKbps) && thresholds.bandwidthKbps > 0
		&& nonnegative(thresholds.jitterMs) && validSession(thresholds) && thresholds.reconnectMs !== null;
}

function validObservation(run: MediaMeasurement): boolean {
	if (!nonnegative(run.bandwidthKbps) || !nonnegative(run.jitterMs)) return false;
	if (run.operation !== 'completed' && run.operation !== 'failed') return false;
	if (run.outcome === 'rejected') return run.session === null;
	if (run.outcome !== 'normal' && run.outcome !== 'degraded') return false;
	const session = run.session;
	if (!session || !validSession(session) || session.participants > run.conditions.load) return false;
	if (session.disconnects === 0) return session.reconnectMs === 0;
	return session.reconnectMs === null || (session.reconnectMs > 0 && session.reconnectMs <= run.conditions.windowMs);
}

function matches(plan: MediaPlan, endpoint: Endpoint, run: MediaMeasurement): boolean {
	const { conditions } = run;
	return present(run.copyId) && positiveInteger(run.startedAtMs) && run.startedAtMs > plan.registeredAtMs
		&& endpointKeys.every((key) => run.endpoint?.[key] === endpoint[key])
		&& metrics.every((key) => run.registeredThresholds?.[key] === plan.thresholds[key])
		&& conditions?.scenario === plan.conditions.scenario && conditions.load === plan.conditions.load
		&& conditions.windowMs === plan.conditions.windowMs
		&& contextKeys.every((key) => conditions[key] === plan.conditions[key])
		&& validObservation(run);
}

function reading(run: Observation, key: Metric): number | null {
	if (key === 'bandwidthKbps' || key === 'jitterMs') return run[key];
	return run.session ? run.session[key] : null;
}

function inspect(run: MediaMeasurement, limits: MediaThresholds) {
	const breaches = metrics.filter((key) => {
		// Refusing excess demand must not erase the attempted load.
		const value = key === 'participants' ? run.conditions.load : reading(run, key);
		if (value === null) return key === 'reconnectMs' && run.session !== null;
		return key === 'bandwidthKbps' ? value < limits[key] : value > limits[key];
	});
	const session = run.session;
	const failed = run.operation === 'failed' || session?.reconnectMs === null
		|| (session !== null && session.participants > limits.participants)
		|| (run.outcome === 'normal' && (breaches.length > 0 || session?.participants !== run.conditions.load))
		|| (run.outcome === 'rejected' && breaches.length === 0);
	return Object.freeze({
		registrationId: run.conditions.registrationId,
		scenario: run.conditions.scenario,
		load: run.conditions.load,
		copyId: run.copyId,
		client: run.endpoint.client,
		build: run.endpoint.build,
		audioCodec: run.endpoint.audioCodec,
		videoCodec: run.endpoint.videoCodec,
		operation: run.operation,
		outcome: run.outcome,
		breaches: Object.freeze(breaches),
		boundary: failed ? 'failed' : breaches.length ? 'contained' : 'within-limits'
	} as const);
}

function compare(reference: MediaMeasurement, candidate: MediaMeasurement, limits: MediaThresholds) {
	return Object.freeze(metrics.map((metric) => {
		const expected = reading(reference, metric);
		const actual = reading(candidate, metric);
		return Object.freeze({
			metric, limit: limits[metric], reference: expected, candidate: actual,
			delta: expected === null || actual === null ? null : actual - expected
		});
	}));
}

function sameObservation(reviewed: Observation, run: MediaMeasurement): boolean {
	return reviewed?.startedAtMs === run.startedAtMs && reviewed.operation === run.operation
		&& reviewed.outcome === run.outcome && (run.session !== null || reviewed.session === null)
		&& metrics.every((key) => reading(reviewed, key) === reading(run, key));
}

function coversPair(review: MediaReview, plan: MediaPlan, candidate: MediaMeasurement, reference: MediaMeasurement): boolean {
	const prior = review.reviewedPlan;
	// An identifier alone cannot distinguish a revised registration or a rerun.
	return review.reviewerId === plan.reviewerId && review.registrationId === plan.conditions.registrationId
		&& review.candidateCopyId === candidate.copyId && review.referenceCopyId === reference.copyId
		&& !!prior && validPlan(prior) && prior.reviewerId === plan.reviewerId
		&& prior.authorizationId === plan.authorizationId && prior.registeredAtMs === plan.registeredAtMs
		&& prior.reference.licenseId === plan.reference.licenseId
		&& matches(prior, prior.candidate, candidate) && matches(prior, prior.reference, reference)
		&& sameObservation(review.reviewedCandidate, candidate) && sameObservation(review.reviewedReference, reference);
}

function reviewCase(review: MediaReview, differs: boolean) {
	switch (review.conclusion) {
		case 'failed': return 'blocked';
		case 'matched': return differs ? 'blocked' : 'consistent';
		case 'explained': return present(review.explanationId) ? 'consistent' : 'blocked';
		case 'intentional': return present(review.approvedDecisionId) ? 'consistent' : 'blocked';
		default: return 'pending';
	}
}

/** A consistent synthetic record never verifies a product or a supported scale. */
export function assessMediaQualityCapacity(
	plan: MediaPlan | null,
	candidate: MediaMeasurement | null,
	reference: MediaMeasurement | null,
	review: MediaReview | null
) {
	const pending = Object.freeze({
		status: 'unverified', supportedParticipants: null, comparison: 'pending',
		candidate: null, reference: null, readings: Object.freeze([])
	} as const);
	if (!plan || !validPlan(plan)) return pending;
	const local = candidate && matches(plan, plan.candidate, candidate) ? inspect(candidate, plan.thresholds) : null;
	const original = reference && matches(plan, plan.reference, reference) ? inspect(reference, plan.thresholds) : null;
	if (!candidate || !reference || !local || !original || candidate.copyId === reference.copyId) {
		return Object.freeze({ ...pending, candidate: local, reference: original });
	}
	const readings = compare(reference, candidate, plan.thresholds);
	const differs = candidate.outcome !== reference.outcome
		|| readings.some((row) => row.candidate !== row.reference);
	const boundReview = review && coversPair(review, plan, candidate, reference) ? review : null;
	const comparison = local.boundary === 'failed' || original.boundary === 'failed'
		? 'blocked' : boundReview ? reviewCase(boundReview, differs) : 'pending';
	return Object.freeze({ ...pending, comparison, candidate: local, reference: original, readings });
}
