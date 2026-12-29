import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { SvelteSet } from 'svelte/reactivity';

// H13 Stage 0. Synthetic evidence only. A preview never grants access or releases a source.
type Operation = 'archive' | 'convert';
type Access = 'playback' | 'search' | 'export';
type Audience = Readonly<Record<Access, readonly number[]>>;

interface ArtifactRef {
	readonly meetingId: number;
	readonly kind: 'recording' | 'transcript' | 'captions' | 'investigation';
	readonly artifactId: number;
	/** Changes with content, policy, consent or custody evidence. */
	readonly revision: number;
}

interface Policy {
	readonly consentRecordId: number | null;
	/** First day due for review (YYYY-MM-DD), or "indefinite". Null means unknown. */
	readonly expiresOn: string | null;
	/** All active case holds. An empty list confirms no holds. */
	readonly holdIds: readonly number[] | null;
	readonly audience: Audience;
}

export interface MigrationCandidate extends ArtifactRef, Policy {
	readonly bytes: Uint8Array;
	readonly sourceSha256: string;
	readonly custodyVerified: boolean;
	readonly expirySuspended: boolean;
	/** Reviewed conversion fidelity, including applicable timeline and caption checks. */
	readonly conversionVerified: boolean;
}

export interface RecordingMigrationItem {
	readonly source: ArtifactRef & Policy & {
		readonly bytes: Uint8Array;
		readonly sha256: string;
		readonly custodianId: number;
		readonly consent: 'granted' | 'refused' | 'withdrawn' | 'unknown';
	};
	readonly operation: Operation;
	readonly approval: (ArtifactRef & {
		readonly custodianId: number;
		readonly operation: Operation;
		readonly approved: boolean;
		readonly sourceSha256: string;
		readonly targetSha256: string;
	}) | null;
	readonly candidate: MigrationCandidate | null;
	/** Existing source controls remain authoritative, including any access restrictions. */
	readonly sourceReview: (ArtifactRef & {
		readonly locationId: number;
		readonly approved: boolean;
		readonly readOnly: boolean;
	}) | null;
}

type Issue =
	| 'invalid-reference' | 'duplicate-source' | 'approval' | 'consent'
	| 'retention-unknown' | 'expiry-due' | 'retention-changed' | 'hold-unknown' | 'hold-changed'
	| 'source-digest' | 'target-digest' | 'missing-candidate' | 'custody' | 'conversion'
	| `${Access}-audience` | 'no-controlled-source';

export interface MigrationDecision extends ArtifactRef {
	readonly operation: Operation;
	readonly disposition: 'ready' | 'source-read-only' | 'blocked';
	readonly sourceReviewLocationId: number | null;
	readonly issues: readonly Issue[];
}

function validId(value: number | null): boolean {
	return value !== null && Number.isSafeInteger(value) && value > 0;
}

function validDay(value: string): boolean {
	if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function matches(source: ArtifactRef, receipt: ArtifactRef): boolean {
	return source.meetingId === receipt.meetingId && source.kind === receipt.kind
		&& source.artifactId === receipt.artifactId && source.revision === receipt.revision;
}

function validIds(ids: readonly number[]): boolean {
	return Array.isArray(ids) && [...ids].every(validId) && new SvelteSet(ids).size === ids.length;
}

function isSubset(original: readonly number[], proposed: readonly number[]): boolean {
	const allowed = new Set(original);
	return proposed.every(id => allowed.has(id));
}

function digest(bytes: Uint8Array): string {
	return bytesToHex(sha256(bytes));
}

function assess(item: RecordingMigrationItem, asOf: string, duplicate: boolean): MigrationDecision {
	const { source, approval, operation, candidate, sourceReview } = item;
	const { meetingId, artifactId, kind, revision, expiresOn, holdIds } = source;
	const issues: Issue[] = [];
	const validRef = validId(meetingId) && validId(artifactId) && validId(revision)
		&& ['recording', 'transcript', 'captions', 'investigation'].includes(kind);
	if (!validRef) issues.push('invalid-reference');
	if (duplicate) issues.push('duplicate-source');
	if ((operation !== 'archive' && operation !== 'convert')
		|| !approval || approval.approved !== true || !matches(source, approval)
		|| !validId(source.custodianId) || approval.custodianId !== source.custodianId
		|| approval.operation !== operation || approval.sourceSha256 !== source.sha256) {
		issues.push('approval');
	}
	if (source.consent !== 'granted' || !validId(source.consentRecordId)
		|| (candidate && candidate.consentRecordId !== source.consentRecordId)) {
		issues.push('consent');
	}
	if (!validDay(asOf) || expiresOn === null || (expiresOn !== 'indefinite' && !validDay(expiresOn))) {
		issues.push('retention-unknown');
	} else if (expiresOn !== 'indefinite' && asOf >= expiresOn) {
		// Even under hold, route a due record for explicit review without expiring it.
		issues.push('expiry-due');
	}
	if (holdIds === null || !validIds(holdIds)) {
		issues.push('hold-unknown');
	} else if (candidate && (candidate.holdIds === null || !validIds(candidate.holdIds)
		|| candidate.holdIds.length !== holdIds.length
		|| !isSubset(holdIds, candidate.holdIds)
		|| (holdIds.length > 0 && candidate.expirySuspended !== true))) {
		issues.push('hold-changed');
	}
	if (digest(source.bytes) !== source.sha256) issues.push('source-digest');
	if (!candidate) {
		issues.push('missing-candidate');
	} else {
		const targetSha256 = digest(candidate.bytes);
		if ((approval && targetSha256 !== approval.targetSha256)
			|| (operation === 'archive' && targetSha256 !== source.sha256)) {
			issues.push('target-digest');
		}
		if (!matches(source, candidate) || candidate.custodyVerified !== true
			|| candidate.sourceSha256 !== source.sha256) issues.push('custody');
		if (operation === 'convert' && candidate.conversionVerified !== true) issues.push('conversion');
		if (candidate.expiresOn !== expiresOn) issues.push('retention-changed');
		for (const access of ['playback', 'search', 'export'] as const) {
			const original = source.audience?.[access];
			const proposed = candidate.audience?.[access];
			if (!validIds(original) || !validIds(proposed) || !isSubset(original, proposed)) {
				issues.push(`${access}-audience`);
			}
		}
	}

	const ready = issues.length === 0;
	const location = !ready && validRef && !duplicate && sourceReview?.approved === true
		&& sourceReview.readOnly === true && matches(source, sourceReview) && validId(sourceReview.locationId)
		? sourceReview.locationId : null;
	if (!ready && location === null) issues.push('no-controlled-source');
	return Object.freeze({
		meetingId, kind, artifactId, revision, operation,
		disposition: ready ? 'ready' : location === null ? 'blocked' : 'source-read-only',
		sourceReviewLocationId: location,
		issues: Object.freeze(issues),
	});
}

/** Supply one row per expected source, including sources with no candidate. */
export function previewRecordingComplianceMigration(input: {
	readonly syntheticEnabled?: boolean;
	readonly asOf: string;
	readonly items: readonly RecordingMigrationItem[];
}) {
	const enabled = input.syntheticEnabled === true;
	const items = enabled ? input.items : [];
	const key = ({ source }: RecordingMigrationItem) =>
		`${source.meetingId}:${source.kind}:${source.artifactId}`;
	const seen = new Set<string>();
	const duplicates = new Set<string>();
	for (const item of items) {
		const id = key(item);
		if (seen.has(id)) duplicates.add(id);
		seen.add(id);
	}
	const decisions = Object.freeze(items.map(item => assess(item, input.asOf, duplicates.has(key(item)))));
	return Object.freeze({
		enabled,
		decisions,
		allReady: decisions.length > 0 && decisions.every(row => row.disposition === 'ready'),
		targetWrites: 0,
		migrationComplete: false,
	} as const);
}
