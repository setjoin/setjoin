/** A12 (#1058). Read-only review of synthetic records on existing acceptance tickets. */
type Platform = 'windows' | 'mac';
type Scenario = 'freshDirect' | 'zeroReconfiguration' | 'adminAdjustment' | 'rebuild'
	| 'cacheReuse' | 'fullRedownload';
type DownloadScope = 'none' | 'partial' | 'full';

export interface LegacyProfileTrial {
	/** Ticket-local reference to the redacted steps, values, differences and review. */
	readonly receipt: string;
	readonly connection: 'classic-direct' | 'imap' | 'ews-only' | 'proxy' | 'simulated';
	/** Each copy identifies an independent synthetic profile and cache pair. */
	readonly referenceCopy: string;
	readonly candidateCopy: string;
	readonly sameSample: boolean;
	readonly sameOperations: boolean;
	/** Comparable result codes from the same operation on the ticket's sample. */
	readonly referenceValue: string;
	readonly observedValue: string;
	readonly difference: 'none' | 'intentional' | 'unexplained';
	readonly approvedDecisionRef?: string;
	readonly review: 'accepted' | 'rejected' | 'pending';
	/** Legacy trials need both counts and a ledger reference for nonempty sets. */
	readonly unsyncedItems?: number;
	readonly reconciledItems?: number;
	readonly reconciliationRef?: string;
	readonly redownload?: DownloadScope;
	readonly reusedCache?: boolean;
}

/** One platform, environment, build pair and sample per existing ticket. */
export interface LegacyProfileTicket {
	readonly platform: Platform;
	readonly existingTicketRef: string;
	readonly isolatedSynthetic: boolean;
	readonly environmentRef: string;
	readonly authorizationRef: string;
	readonly reviewerRef: string;
	readonly referenceBuild: string;
	readonly candidateBuild: string;
	readonly role: string;
	readonly language: string;
	readonly region: string;
	readonly configurationRef: string;
	readonly sampleId: string;
	readonly sampleSha256: string;
	readonly trials: Readonly<Partial<Record<Scenario, LegacyProfileTrial>>>;
}

type Finding = 'missing-ticket' | 'wrong-platform' | 'shared-ticket' | 'incomplete-environment'
	| 'missing-trial' | 'direct-unproven' | 'incomplete-comparison' | 'shared-copy'
	| 'unreconciled-items' | 'missing-download-scope' | 'missing-cache-result' | 'download-mismatch'
	| 'unexplained-difference' | 'missing-decision' | 'review-pending' | 'rejected';

export interface LegacyProfileResult {
	readonly status: 'pending' | 'failed' | 'consistent';
	readonly findings: readonly Finding[];
	readonly receipt: string | null;
	readonly redownload: DownloadScope | null;
}

// Only carry opaque references into the report. Detailed records stay on the ticket.
function validRef(value: unknown): value is string {
	return typeof value === 'string' && /^#?[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value);
}

function scopeFinding(
	platform: Platform, ticket: LegacyProfileTicket | undefined, otherRef: string | undefined
): Finding | null {
	if (!ticket || !validRef(ticket.existingTicketRef)) return 'missing-ticket';
	if (ticket.platform !== platform) return 'wrong-platform';
	if (ticket.existingTicketRef === otherRef) return 'shared-ticket';
	if (ticket.isolatedSynthetic !== true || ![
		ticket.environmentRef, ticket.authorizationRef, ticket.reviewerRef, ticket.referenceBuild,
		ticket.candidateBuild, ticket.role, ticket.language, ticket.region, ticket.configurationRef,
		ticket.sampleId
	].every(validRef) || typeof ticket.sampleSha256 !== 'string' ||
		!/^[a-f0-9]{64}$/.test(ticket.sampleSha256)) return 'incomplete-environment';
	return null;
}

function checkLegacyOutcome(
	scenario: Scenario, trial: LegacyProfileTrial, findings: Finding[]
): DownloadScope | null {
	const { unsyncedItems, reconciledItems, reconciliationRef, reusedCache } = trial;
	const value = trial.redownload;
	const redownload = value === 'none' || value === 'partial' || value === 'full' ? value : null;
	if (unsyncedItems === undefined || !Number.isSafeInteger(unsyncedItems)
		|| unsyncedItems < 0 || reconciledItems !== unsyncedItems
		|| (unsyncedItems > 0 && !validRef(reconciliationRef))) {
		findings.push('unreconciled-items');
	}
	if (redownload === null) findings.push('missing-download-scope');
	if (scenario !== 'cacheReuse' && scenario !== 'fullRedownload') return redownload;
	if (typeof reusedCache !== 'boolean') findings.push('missing-cache-result');
	if (scenario === 'cacheReuse' && (reusedCache === false || redownload === 'full')) {
		findings.push('download-mismatch');
	}
	if (scenario === 'fullRedownload' && (reusedCache === true || redownload === 'none' || redownload === 'partial')) {
		findings.push('download-mismatch');
	}
	return redownload;
}

function assessTrial(
	scenario: Scenario, trial: LegacyProfileTrial | undefined, scope: Finding | null,
	copies: readonly string[]
): LegacyProfileResult {
	const findings: Finding[] = [];
	let redownload: DownloadScope | null = null;
	if (scope) findings.push(scope);
	if (!trial) findings.push('missing-trial');
	if (trial && !scope) {
		if (trial.connection !== 'classic-direct') findings.push('direct-unproven');
		const comparable = trial.sameSample === true && trial.sameOperations === true && [
			trial.receipt, trial.referenceCopy, trial.candidateCopy, trial.referenceValue, trial.observedValue
		].every(validRef);
		if (!comparable) findings.push('incomplete-comparison');
		if ([trial.referenceCopy, trial.candidateCopy].some(id => copies.indexOf(id) !== copies.lastIndexOf(id))) {
			findings.push('shared-copy');
		}
		if (scenario !== 'freshDirect') redownload = checkLegacyOutcome(scenario, trial, findings);
		if (trial.difference === 'intentional') {
			if (!validRef(trial.approvedDecisionRef)) findings.push('missing-decision');
		} else if (comparable && (trial.difference !== 'none' || trial.referenceValue !== trial.observedValue)) {
			findings.push('unexplained-difference');
		}
		if (trial.review === 'rejected') findings.push('rejected');
		else if (trial.review !== 'accepted') findings.push('review-pending');
	}
	const failed = findings.some(reason => reason === 'rejected'
		|| reason === 'unexplained-difference' || reason === 'download-mismatch');
	return Object.freeze({
		status: failed ? 'failed' : findings.length ? 'pending' : 'consistent',
		findings: Object.freeze(findings),
		receipt: !scope && trial && validRef(trial.receipt) ? trial.receipt : null,
		redownload
	});
}

function assessPlatform(
	platform: Platform, ticket: LegacyProfileTicket | undefined, otherRef: string | undefined
) {
	const scope = scopeFinding(platform, ticket, otherRef);
	const trials: LegacyProfileTicket['trials'] = ticket?.trials ?? {};
	const copies = Object.values(trials).flatMap(trial => trial ? [trial.referenceCopy, trial.candidateCopy] : []);
	const result = (scenario: Scenario) => assessTrial(scenario, trials[scenario], scope, copies);
	return Object.freeze({
		platform,
		existingTicketRef: ticket && validRef(ticket.existingTicketRef) ? ticket.existingTicketRef : null,
		freshDirect: result('freshDirect'),
		profile: Object.freeze({
			zeroReconfiguration: result('zeroReconfiguration'),
			adminAdjustment: result('adminAdjustment'),
			rebuild: result('rebuild')
		}),
		cache: Object.freeze({
			cacheReuse: result('cacheReuse'),
			fullRedownload: result('fullRedownload')
		})
	});
}

/** Consistency is local to one trial. It cannot authorize a pilot or source retirement. */
export function assessLegacyProfileCacheScope(
	tickets: Readonly<Partial<Record<Platform, LegacyProfileTicket>>> = {}
) {
	return Object.freeze({
		scope: 'synthetic-only',
		enabled: false,
		retainSourceSystem: true,
		comparison: 'pending',
		windows: assessPlatform('windows', tickets.windows, tickets.mac?.existingTicketRef),
		mac: assessPlatform('mac', tickets.mac, tickets.windows?.existingTicketRef),
		pending: Object.freeze(['server', 'ui', 'windows-device', 'mac-device', 'second-device',
			'peripherals', 'licensing', 'isolated-comparison'] as const)
	});
}
