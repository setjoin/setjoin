import { SvelteSet } from 'svelte/reactivity';

/** T09 (#20). Opaque synthetic references only. No migration or routing controls. */
export interface MailRecoveryScope {
	readonly runId: string;
	readonly sampleId: string;
	readonly sourceFingerprint: string;
	readonly sourceVersion: string;
	readonly targetVersion: string;
	readonly environment: string;
}

export interface MailFailureRecoverySample {
	readonly before: MailRecoveryScope | null;
	readonly after: MailRecoveryScope | null;
	readonly evidence: 'current' | 'historical' | 'not-run' | 'unknown';
	/** Ordered source manifest. The checkpoint counts the committed prefix. */
	readonly sourceIds: readonly string[];
	readonly checkpoint: number | null;
	/** Only newly committed inserts, excluding idempotent no-ops. */
	readonly resume: {
		readonly from: number;
		readonly writtenIds: readonly string[];
	} | null;
	/** Event positions in the same run, in strictly increasing order. */
	readonly cutover: number | null;
	readonly delta: {
		readonly id: string;
		readonly accepted: number | null;
		readonly acceptedBy: 'target' | 'source' | 'unknown';
		readonly queue: 'delivered' | 'queued' | 'lost' | 'unknown';
		readonly writeOwner: 'target' | 'source' | 'both' | 'unknown';
	};
	readonly failure: number | null;
	readonly recovery: number | null;
	readonly method: 'checkpoint-resume' | 'dns-only' | 'unknown';
	/** One row per observed copy after recovery, including the accepted delta. */
	readonly readback: readonly {
		readonly id: string;
		readonly readable: boolean | null;
	}[] | null;
}

type Gap = 'scope' | 'historical' | 'not-run' | 'unknown' | 'manifest' | 'timeline'
	| 'acceptance' | 'queue' | 'write-owner' | 'method' | 'checkpoint' | 'resume'
	| 'readback' | 'readability';
type Difference = 'event-order' | 'wrong-acceptor' | 'still-queued' | 'queue-loss'
	| 'wrong-write-owner' | 'dns-only' | 'resume-offset' | 'resume-writes' | 'copies' | 'unreadable';

export interface MailIdDiff {
	readonly missingIds: readonly string[];
	readonly duplicateIds: readonly string[];
	readonly unexpectedIds: readonly string[];
}

export interface MailFailureRecoveryReport {
	readonly scope: MailRecoveryScope | null;
	readonly changedFields: readonly (keyof MailRecoveryScope)[];
	readonly comparison: 'STALE' | 'incomplete' | 'different' | 'matching';
	readonly disposition: 'return-to-root' | 'collect-evidence' | 'reconcile-and-recheck' | 'await-lab';
	readonly liveExchangeLab: 'pending';
	readonly authorizesSourceRetirement: false;
	readonly provesFullRecovery: false;
	readonly gaps: readonly Gap[];
	readonly differences: readonly Difference[];
	readonly resumeDiff: MailIdDiff | null;
	readonly readbackDiff: MailIdDiff | null;
	readonly unreadableIds: readonly string[];
	readonly unknownReadIds: readonly string[];
}

function validRef(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(value);
}

// Copy only the declared references, even when the caller supplies a wider object.
function snapshotScope(scope: MailRecoveryScope | null): MailRecoveryScope | null {
	if (!scope) return null;
	const { runId, sampleId, sourceFingerprint, sourceVersion, targetVersion, environment } = scope;
	const snapshot = { runId, sampleId, sourceFingerprint, sourceVersion, targetVersion, environment };
	return Object.values(snapshot).every(validRef) ? Object.freeze(snapshot) : null;
}

function sortedIds(ids: Iterable<string>): readonly string[] {
	return Object.freeze([...new Set(ids)].sort());
}

function compareIds(expected: readonly string[], observed: readonly string[]): MailIdDiff {
	const wanted = new Set(expected);
	const seen = new Set<string>();
	const duplicates = new Set<string>();
	for (const id of observed) {
		if (seen.has(id)) duplicates.add(id);
		seen.add(id);
	}
	return Object.freeze({
		missingIds: sortedIds(expected.filter((id) => !seen.has(id))),
		duplicateIds: sortedIds(duplicates),
		unexpectedIds: sortedIds([...seen].filter((id) => !wanted.has(id))),
	});
}

function differs(diff: MailIdDiff): boolean {
	return diff.missingIds.length + diff.duplicateIds.length + diff.unexpectedIds.length > 0;
}

function isPosition(value: number | null): value is number {
	return value !== null && Number.isSafeInteger(value) && value >= 0;
}

function checkCutover(sample: MailFailureRecoverySample, gaps: Gap[], differences: Difference[]) {
	const { cutover, delta, failure, recovery, method } = sample;
	if (!isPosition(cutover) || !isPosition(delta.accepted) || !isPosition(failure) || !isPosition(recovery)) {
		gaps.push('timeline');
	} else if (cutover >= delta.accepted || delta.accepted >= failure || failure >= recovery) {
		differences.push('event-order');
	}
	if (delta.acceptedBy === 'source') differences.push('wrong-acceptor');
	else if (delta.acceptedBy !== 'target') gaps.push('acceptance');
	if (delta.queue === 'queued') differences.push('still-queued');
	else if (delta.queue === 'lost') differences.push('queue-loss');
	else if (delta.queue !== 'delivered') gaps.push('queue');
	if (delta.writeOwner === 'source' || delta.writeOwner === 'both') differences.push('wrong-write-owner');
	else if (delta.writeOwner !== 'target') gaps.push('write-owner');
	if (method === 'dns-only') differences.push('dns-only');
	else if (method !== 'checkpoint-resume') gaps.push('method');
}

function checkResume(sample: MailFailureRecoverySample, gaps: Gap[], differences: Difference[]) {
	const { checkpoint, sourceIds, resume } = sample;
	const validCheckpoint = isPosition(checkpoint) && checkpoint <= sourceIds.length;
	const validResume = resume != null && isPosition(resume.from)
		&& Array.isArray(resume.writtenIds) && [...resume.writtenIds].every(validRef);
	if (!validCheckpoint) gaps.push('checkpoint');
	if (!validResume) gaps.push('resume');
	if (!validCheckpoint || !validResume) return null;
	if (resume.from !== checkpoint) differences.push('resume-offset');
	// Counting the committed prefix exposes a replay even if readback later hides it.
	const diff = compareIds(sourceIds, [...sourceIds.slice(0, checkpoint), ...resume.writtenIds]);
	if (differs(diff)) differences.push('resume-writes');
	return diff;
}

/** Matching describes this synthetic sample only. It cannot authorize cutover or retirement. */
export function assessMailFailureRecoveryDelta(sample: MailFailureRecoverySample): MailFailureRecoveryReport {
	const { before, after, evidence, sourceIds, delta, readback } = sample;
	const gaps: Gap[] = [];
	const differences: Difference[] = [];
	const fields: readonly (keyof MailRecoveryScope)[] = [
		'runId', 'sampleId', 'sourceFingerprint', 'sourceVersion', 'targetVersion', 'environment',
	];
	const scope = snapshotScope(before);
	const changedFields = fields.filter((key) => before && after
		&& validRef(before[key]) && validRef(after[key]) && before[key] !== after[key]);
	const stale = changedFields.length > 0;
	if (!scope || !snapshotScope(after)) gaps.push('scope');
	if (evidence !== 'current') gaps.push(evidence);
	const expected: string[] = Array.isArray(sourceIds) ? [...sourceIds, delta.id] : [];
	if (expected.length < 2 || !expected.every(validRef) || new SvelteSet(expected).size !== expected.length) {
		gaps.push('manifest');
	}

	let resumeDiff: MailIdDiff | null = null;
	let readbackDiff: MailIdDiff | null = null;
	const unreadable: string[] = [];
	const unknown: string[] = [];
	// Cross-run, historical and ambiguous identities cannot support a message diff.
	if (!stale && gaps.length === 0) {
		checkCutover(sample, gaps, differences);
		resumeDiff = checkResume(sample, gaps, differences);
		if (!readback || ![...readback].every((row) => row && validRef(row.id))) {
			gaps.push('readback');
		} else {
			readbackDiff = compareIds(expected, readback.map((row) => row.id));
			if (differs(readbackDiff)) differences.push('copies');
			for (const { id, readable } of readback) {
				if (readable === false) unreadable.push(id);
				else if (readable !== true) unknown.push(id);
			}
			if (unreadable.length) differences.push('unreadable');
			if (unknown.length) gaps.push('readability');
		}
	}
	const comparison = stale ? 'STALE' : differences.length ? 'different' : gaps.length ? 'incomplete' : 'matching';
	const dispositions = {
		STALE: 'return-to-root', different: 'reconcile-and-recheck',
		incomplete: 'collect-evidence', matching: 'await-lab',
	} as const;
	return Object.freeze<MailFailureRecoveryReport>({
		scope,
		changedFields: Object.freeze(changedFields),
		comparison,
		disposition: dispositions[comparison],
		liveExchangeLab: 'pending',
		authorizesSourceRetirement: false,
		provesFullRecovery: false,
		gaps: Object.freeze(gaps),
		differences: Object.freeze(differences),
		resumeDiff,
		readbackDiff,
		unreadableIds: sortedIds(unreadable),
		unknownReadIds: sortedIds(unknown),
	});
}
