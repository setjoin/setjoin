/** Stage-0 pure synthetic TypeScript ERP boundary model. No execution authority. */
export const erpCardT15Posture = Object.freeze({
	stage: 0,
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
	execution: 'hold',
	card: 'T15',
	denominator: 24
} as const);

// Fixture identifiers only. The effective view is deliberately distinct from ordinary picking.
export const t15Sample = Object.freeze({
	sampleKey: 'T15-special-tracking',
	module: 'stock_delivery',
	model: 'stock.picking',
	effectiveView: 'special-delivery-tracking',
	companyId: 1,
	role: 'shipping',
	language: 'zh-CN',
	pickingId: 15,
	temporaryRowKey: 'draft-15',
	control: 'carrier_tracking_ref'
} as const);

type Entry = Readonly<{ [K in keyof typeof t15Sample]:
	(typeof t15Sample)[K] extends number ? number : string }>;

type OwnerReceipt = Readonly<{
	id: string;
	source: 'T12';
	card: 'T15';
	owner: 'sample-owner';
	sampleKey: string;
	denominator: number;
}>;

type Grant = OwnerReceipt & Readonly<{
	decision: 'allow-retest';
	actorId: number;
	companyId: number;
	role: string;
	validFrom: string;
	expiresOn: string;
	revoked: boolean;
	revision: number;
}>;

type Hold = OwnerReceipt & Readonly<{
	decision: 'paused' | 'redirected';
	destination: string;
}>;

type TrackingRow = Readonly<{
	value: string | null;
	warning: 'unverified' | null;
	revision: number;
}>;

type Scenario = 'save' | 'cancel' | 'error';

export interface T15Observation {
	readonly scenario: Scenario;
	readonly draftValue: string;
	readonly receipt: (Entry & Readonly<{
		id: string;
		grantId: string;
		actorId: number;
		baseRevision: number;
		draftValue: string;
		outcome: 'saved' | 'cancelled' | 'rejected';
		warning: 'invalid-tracking-reference' | null;
		carrierCalls: number;
	}>) | null;
	readonly reread: (Entry & TrackingRow & Readonly<{ receiptId: string }>) | null;
}

export interface T15Review {
	readonly asOf: string;
	readonly ownerReceipt: Grant | Hold | null;
	readonly actor: Readonly<{ id: number; companyId: number; role: string }>;
	readonly entry: Entry;
	readonly controlAvailability: 'standard' | 'missing' | 'custom-only';
	readonly carrierMode: 'synthetic' | 'live';
	readonly before: TrackingRow;
	readonly observations: readonly T15Observation[];
}

function validRef(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(value);
}

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(day)) return false;
	const date = new Date(day);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

// Flat evidence has a closed shape. Extra fields could assert a conflicting result.
function matches(actual: unknown, expected: Readonly<Record<string, unknown>>): boolean {
	return actual !== null && typeof actual === 'object' && !Array.isArray(actual)
		&& Reflect.ownKeys(actual).length === Object.keys(expected).length
		&& Object.entries(expected).every(([key, value]) =>
			Object.getOwnPropertyDescriptor(actual, key)?.value === value);
}

function validGrant(grant: Grant, review: T15Review): boolean {
	const { actor, asOf, before } = review;
	return Number.isSafeInteger(actor?.id) && actor.id > 0
		&& actor.companyId === t15Sample.companyId && actor.role === t15Sample.role
		&& grant.actorId === actor.id && grant.companyId === actor.companyId && grant.role === actor.role
		&& grant.revoked === false && validDay(asOf) && validDay(grant.validFrom)
		&& validDay(grant.expiresOn) && grant.validFrom <= asOf && asOf < grant.expiresOn
		&& Number.isSafeInteger(before?.revision) && before.revision > 0
		&& Number.isSafeInteger(before.revision + 1) && grant.revision === before.revision
		&& (before.value === null || validRef(before.value))
		&& (before.warning === null || before.warning === 'unverified');
}

const outcomes = Object.freeze({ save: 'saved', cancel: 'cancelled', error: 'rejected' } as const);

function checkObservation(observation: T15Observation, grant: Grant, before: TrackingRow) {
	const { scenario, draftValue, receipt, reread } = observation;
	if (!receipt || !validRef(receipt.id) || !validRef(draftValue) || draftValue === before.value) {
		return null;
	}

	const warning = scenario === 'error' ? 'invalid-tracking-reference' : null;
	if (!matches(receipt, {
		...t15Sample, id: receipt.id, grantId: grant.id, actorId: grant.actorId,
		baseRevision: before.revision, draftValue, outcome: outcomes[scenario], warning, carrierCalls: 0
	})) return null;

	// Each scenario starts from the same isolated baseline. Only a save advances it.
	const row = Object.freeze(scenario === 'save'
		? { value: draftValue, warning: null, revision: before.revision + 1 }
		: { value: before.value, warning: before.warning, revision: before.revision });
	if (!matches(reread, { ...t15Sample, receiptId: receipt.id, ...row })) return null;
	return Object.freeze({ scenario, receiptId: receipt.id, warning, row });
}

type StopReason = 'owner-receipt' | 'grant-or-baseline' | 'wrong-entry' | 'carrier'
	| 'control-unavailable' | 'incomplete-evidence' | 'conflicting-evidence';

function stop(reason: StopReason) {
	return Object.freeze({ ...erpCardT15Posture, status: 'stopped', reason } as const);
}

/** Assess one T12 disposition and three independent GRID observations. */
export function assessErpCardT15(review: T15Review) {
	const owner = review?.ownerReceipt;
	if (!owner || !validRef(owner.id) || owner.source !== 'T12' || owner.card !== 'T15'
		|| owner.owner !== 'sample-owner' || owner.sampleKey !== t15Sample.sampleKey
		|| owner.denominator !== erpCardT15Posture.denominator) return stop('owner-receipt');

	if (owner.decision === 'paused' || owner.decision === 'redirected') {
		if (!validRef(owner.destination)) return stop('owner-receipt');
		return Object.freeze({
			...erpCardT15Posture, status: 'paused', decision: owner.decision,
			destination: owner.destination, receiptId: owner.id
		} as const);
	}
	if (owner.decision !== 'allow-retest' || 'destination' in owner || !validGrant(owner, review)) {
		return stop('grant-or-baseline');
	}
	if (!matches(review.entry, t15Sample)) return stop('wrong-entry');
	if (review.carrierMode !== 'synthetic') return stop('carrier');
	if (review.controlAvailability !== 'standard') return stop('control-unavailable');

	const { observations, before } = review;
	if (!Array.isArray(observations) || observations.length !== 3) return stop('incomplete-evidence');
	const scenarios = new Set<Scenario>();
	const receipts = new Set([owner.id]);
	const evidence: NonNullable<ReturnType<typeof checkObservation>>[] = [];
	for (let index = 0; index < 3; index++) {
		const observation: T15Observation = observations[index];
		const scenario = observation?.scenario;
		if (scenario !== 'save' && scenario !== 'cancel' && scenario !== 'error') {
			return stop('incomplete-evidence');
		}
		const result = checkObservation(observation, owner, before);
		if (!result || scenarios.has(scenario) || receipts.has(result.receiptId)) {
			return stop('conflicting-evidence');
		}
		scenarios.add(scenario);
		receipts.add(result.receiptId);
		evidence.push(result);
	}
	return Object.freeze({
		...erpCardT15Posture, status: 'synthetic-aligned', grantId: owner.id,
		entry: Object.freeze({ ...t15Sample }), evidence: Object.freeze(evidence)
	} as const);
}
