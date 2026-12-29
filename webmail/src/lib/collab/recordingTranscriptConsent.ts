import { SvelteDate, SvelteSet } from 'svelte/reactivity';

/** G16 Stage 0. One synthetic meeting snapshot, with no authority over live media. */
export type MeetingCapability = 'recording' | 'transcription' | 'liveCaptions';
type Consent = 'granted' | 'refused' | 'withdrawn';
type Activity = 'idle' | 'requested' | 'active' | 'stopping' | 'stopped' | 'unknown';

export interface ConsentParticipant {
	readonly id: string;
	readonly role: 'host' | 'cohost' | 'participant' | 'guest';
	readonly consent: Readonly<Partial<Record<MeetingCapability, Consent>>>;
}

export interface CapabilityEvidence {
	readonly spC: 'pending' | 'approved' | 'denied' | 'revoked';
	readonly activity: Activity;
	readonly policy?: {
		readonly confirmed: boolean;
		readonly audienceIds: readonly string[];
		readonly expiresAt: string;
	};
	readonly deletion: 'none' | 'requested' | 'failed' | 'confirmed' | 'unknown';
	readonly legalHold: boolean | 'unknown';
}

export interface MeetingConsentSnapshot {
	/** Include everyone whose consent is required, including prior subjects of retained material. */
	readonly participants: readonly ConsentParticipant[];
	readonly capabilities: Readonly<Partial<Record<MeetingCapability, CapabilityEvidence>>>;
	/** Canonical UTC ISO timestamp, including milliseconds, just like policy.expiresAt. */
	readonly asOf: string;
}

type ConsentStatus = Consent | 'missing' | 'invalid-roster' | 'guest-present';
type DeletionStatus = 'none' | 'pending' | 'failed' | 'deleted' | 'hold-conflict' | 'unknown';

export interface CapabilityDecision {
	readonly spC: CapabilityEvidence['spC'];
	readonly consent: ConsentStatus;
	readonly activity: Activity;
	readonly retention: 'current' | 'expired' | 'unconfirmed';
	readonly expiresAt: string | null;
	readonly deletion: DeletionStatus;
	readonly captureAllowed: boolean;
	readonly stopRequired: boolean;
	/** Disclose the confirmed policy before asking participants for consent. */
	readonly policyAudienceIds: readonly string[];
	/** Effective internal audience. Live captions confer no access to a saved transcript. */
	readonly audienceIds: readonly string[];
	readonly externalTransferAllowed: false;
	readonly investigationAllowed: false;
}

function consentStatus(participants: readonly ConsentParticipant[], capability: MeetingCapability): ConsentStatus {
	const choices = participants.map(person => person.consent?.[capability]);
	if (choices.includes('withdrawn')) return 'withdrawn';
	if (choices.includes('refused')) return 'refused';
	return choices.length && choices.every(choice => choice === 'granted') ? 'granted' : 'missing';
}

function utcMillis(value: string): number {
	const time = Date.parse(value);
	return Number.isFinite(time) && new SvelteDate(time).toISOString() === value ? time : NaN;
}

function deletionStatus(evidence: CapabilityEvidence | undefined): DeletionStatus {
	if (!evidence || evidence.deletion === 'unknown') return 'unknown';
	if (evidence.deletion === 'none') return 'none';
	if (evidence.legalHold === true) return 'hold-conflict';
	if (evidence.legalHold !== false) return 'unknown';
	if (evidence.deletion === 'failed') return 'failed';
	if (evidence.deletion === 'confirmed' && evidence.activity === 'stopped') return 'deleted';
	return 'pending';
}

function decide(
	capability: MeetingCapability,
	evidence: CapabilityEvidence | undefined,
	consent: ConsentStatus,
	participantIds: ReadonlySet<string>,
	now: number,
): CapabilityDecision {
	const spC = evidence?.spC ?? 'pending';
	const activity = evidence?.activity ?? 'unknown';
	const deletion = deletionStatus(evidence);
	const policy = evidence?.policy?.confirmed === true ? evidence.policy : undefined;
	const expiry = policy ? utcMillis(policy.expiresAt) : NaN;
	const expiresAt = policy && Number.isFinite(expiry) ? policy.expiresAt : null;
	const retention = expiresAt === null || !Number.isFinite(now)
		? 'unconfirmed'
		: now >= expiry ? 'expired' : 'current';

	// A host's meeting role never adds a reader or supplies a missing vote.
	const audience: string[] = Array.isArray(policy?.audienceIds) ? [...policy.audienceIds] : [];
	const validAudience = consent !== 'invalid-roster' && consent !== 'guest-present'
		&& new SvelteSet(audience).size === audience.length && audience.every(id => participantIds.has(id));
	const policyAudienceIds = Object.freeze(validAudience ? audience : []);
	const authorized = spC === 'approved' && consent === 'granted' && retention === 'current'
		&& policyAudienceIds.length > 0 && deletion === 'none' && typeof evidence?.legalHold === 'boolean';
	const inFlight = activity === 'requested' || activity === 'active' || activity === 'stopping';
	const captureAllowed = authorized && (activity === 'idle' || activity === 'requested' || activity === 'active');
	const retained = activity === 'stopped' && capability !== 'liveCaptions';

	return Object.freeze({
		spC, consent, activity, retention, expiresAt, deletion, captureAllowed,
		// Losing consent cannot confirm that the capture service has actually stopped.
		stopRequired: inFlight && !captureAllowed,
		policyAudienceIds,
		audienceIds: authorized && (activity === 'active' || retained) ? policyAudienceIds : Object.freeze([]),
		externalTransferAllowed: false,
		investigationAllowed: false,
	});
}

export function recordingTranscriptConsent(
	snapshot: MeetingConsentSnapshot,
): Readonly<Record<MeetingCapability, CapabilityDecision>> {
	const { participants, capabilities } = snapshot;
	const ids = new SvelteSet<string>();
	let guest = false;
	// Iterate every slot. Array callbacks skip missing participants and their votes.
	for (const person of participants) {
		if (!person || typeof person.id !== 'string' || !person.id || person.id.trim() !== person.id
			|| !['host', 'cohost', 'participant', 'guest'].includes(person.role)) break;
		ids.add(person.id);
		if (person.role === 'guest') guest = true;
	}
	const invalid = ids.size !== participants.length;
	const now = utcMillis(snapshot.asOf);
	function project(key: MeetingCapability): CapabilityDecision {
		const consent = invalid ? 'invalid-roster' : guest ? 'guest-present' : consentStatus(participants, key);
		return decide(key, capabilities[key], consent, ids, now);
	}
	return Object.freeze({
		recording: project('recording'),
		transcription: project('transcription'),
		liveCaptions: project('liveCaptions'),
	});
}
