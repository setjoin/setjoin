// E12 (#1149). Compare synthetic evidence only. No note bytes, grants or native client calls.
export const nativeNotesFidelity = Object.freeze([
	'ink', 'media', 'attachment', 'pageVersion', 'sectionProtection'
] as const);

type Kind = (typeof nativeNotesFidelity)[number];
type Source = 'privateOriginal' | 'sharedCopy' | 'mailReference';
type Sample = Readonly<{ source: Source; sampleId: string; sha256: string }>;
type Copy = Sample & Readonly<{ copyId: string; stepsSha256: string; build: string }>;
type NoteObject = Readonly<{ kind: Kind; objectId: string; sha256: string }>;

const contextFields = [
	'environmentId', 'notebookId', 'authorizationId', 'reviewerId', 'role', 'language', 'region', 'configurationId'
] as const;
type RunContext = Sample & Readonly<Record<(typeof contextFields)[number], string> & {
	stepsSha256: string;
	cloudApprovalId?: string;
	cloudEnvironmentId?: string;
}>;

// The approved manifest fixes the reference value and the only permitted deviation per object.
type ReferenceObject = NoteObject & Readonly<{
	approvedDifference?: Readonly<{ decisionId: string; observedSha256: string }>;
}>;

export interface NativeNotesRoundtripInput {
	readonly access: Readonly<Partial<Record<Source, boolean>>>;
	readonly original?: Sample & Readonly<{ objects: readonly ReferenceObject[] }>;
	readonly approval?: RunContext & Readonly<{ isolatedSynthetic: boolean }>;
	readonly run?: Readonly<{
		reference: Copy;
		candidate: Copy;
		savedSha256: string;
		// Capture the approved context and both copies when the observations are made.
		evidence?: RunContext & Readonly<{
			referenceCopyId: string;
			referenceBuild: string;
			candidateCopyId: string;
			candidateBuild: string;
			savedSha256: string;
			reviewId: string;
			reviewAccepted?: boolean;
			importEditSave?: boolean;
			reopen?: boolean;
			reedit?: boolean;
			nativeSync?: boolean;
			unknownObjectsPreserved?: boolean;
			permissionsPreserved?: boolean;
			objects: readonly NoteObject[];
		}>;
	}>;
}

type Blocker = 'source-denied' | 'missing-original' | 'missing-approval' | 'missing-run'
	| 'invalid-copies' | 'unbound-evidence' | 'missing-review' | 'missing-cloud-approval'
	| 'review-rejected' | 'unknown-objects' | 'permissions' | 'fidelity' | 'incomplete-roundtrip';
type Finding = Readonly<{
	kind: Kind;
	objectId: string | null;
	referenceSha256: string | null;
	observedSha256: string | null;
	result: 'unverified' | 'match' | 'difference' | 'approved-difference' | 'unexpected' | 'duplicate';
	decisionId: string | null;
}>;

function identifier(value: unknown): value is string {
	return typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(value);
}

function digest(value: unknown): value is string {
	return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

function sameSample(sample: Sample, record: Sample) {
	return sample.source === record.source && sample.sampleId === record.sampleId && sample.sha256 === record.sha256;
}

function compareObject(
	kind: Kind,
	objectId: string | null,
	expected: readonly ReferenceObject[],
	observed: readonly NoteObject[]
): Finding {
	const reference = expected[0];
	const actual = observed[0];
	const referenceSha256 = expected.length === 1 && digest(reference.sha256) ? reference.sha256 : null;
	const observedSha256 = observed.length === 1 && digest(actual.sha256) ? actual.sha256 : null;
	const decision = reference?.approvedDifference;
	let result: Finding['result'] = 'unverified';
	let decisionId: string | null = null;
	if (expected.length > 1 || observed.length > 1) {
		result = 'duplicate';
	} else if (!reference && actual) {
		result = 'unexpected';
	} else if (referenceSha256 && observedSha256) {
		if (referenceSha256 === observedSha256) {
			result = 'match';
		} else if (decision?.observedSha256 === observedSha256 && identifier(decision.decisionId)) {
			result = 'approved-difference';
			decisionId = decision.decisionId;
		} else {
			result = 'difference';
		}
	}
	return Object.freeze({ kind, objectId, referenceSha256, observedSha256, result, decisionId });
}

function groupObjects<T extends NoteObject>(items: readonly T[], kind: Kind) {
	const groups = new Map<string, T[]>();
	for (const item of items) {
		if (item.kind !== kind) continue;
		const group = groups.get(item.objectId);
		if (group) group.push(item);
		else groups.set(item.objectId, [item]);
	}
	return groups;
}

function checklist(expected: readonly ReferenceObject[], observed: readonly NoteObject[]) {
	const findings: Finding[] = [];
	for (const kind of nativeNotesFidelity) {
		const references = groupObjects(expected, kind);
		const observations = groupObjects(observed, kind);
		const ids = new Set([...references.keys(), ...observations.keys()]);
		if (!ids.size) findings.push(compareObject(kind, null, [], []));
		for (const id of ids) {
			findings.push(compareObject(kind, id, references.get(id) ?? [], observations.get(id) ?? []));
		}
	}
	return Object.freeze(findings);
}

function outcome(value: boolean | undefined) {
	return value === true ? 'recorded' : value === false ? 'failed' : 'unverified';
}

export function assessNativeNotesRoundtrip(input: NativeNotesRoundtripInput) {
	const blockers: Blocker[] = [];
	const { access, original, approval, run } = input;
	const source = original?.source;
	const authorized = (source === 'privateOriginal' || source === 'sharedCopy' || source === 'mailReference')
		&& access?.[source] === true;
	const sample = authorized && original && identifier(original.sampleId) && digest(original.sha256)
		? Object.freeze({ source: original.source, sampleId: original.sampleId, sha256: original.sha256 })
		: null;
	const approved = sample && approval?.isolatedSynthetic === true && sameSample(sample, approval) &&
		digest(approval.stepsSha256) && contextFields.every((key) => identifier(approval[key]));

	if (original && !authorized) blockers.push('source-denied');
	else if (!sample) blockers.push('missing-original');
	else if (!approval || !approved) blockers.push('missing-approval');
	else if (!run) blockers.push('missing-run');
	else if (!run.reference || !run.candidate || run.reference.copyId === run.candidate.copyId ||
		![run.reference, run.candidate].every((copy) =>
			identifier(copy.copyId) && identifier(copy.build) && sameSample(sample, copy) &&
			copy.stepsSha256 === approval.stepsSha256
		)) {
		blockers.push('invalid-copies');
	} else if (!run.evidence || !digest(run.savedSha256) || run.savedSha256 === sample.sha256 ||
		run.evidence.savedSha256 !== run.savedSha256 ||
		run.evidence.referenceCopyId !== run.reference.copyId || run.evidence.referenceBuild !== run.reference.build ||
		run.evidence.candidateCopyId !== run.candidate.copyId || run.evidence.candidateBuild !== run.candidate.build ||
		contextFields.some((key) => run.evidence?.[key] !== approval[key]) ||
		!sameSample(sample, run.evidence) || run.evidence.stepsSha256 !== approval.stepsSha256) {
		blockers.push('unbound-evidence');
	}

	const evidence = blockers.length === 0 ? run?.evidence : undefined;
	// Keep the result attributable without returning the caller's objects or free-form content.
	const binding = evidence && sample ? Object.freeze({
		...sample,
		stepsSha256: evidence.stepsSha256,
		savedSha256: evidence.savedSha256,
		referenceBuild: evidence.referenceBuild,
		candidateBuild: evidence.candidateBuild,
		authorizationId: evidence.authorizationId,
		reviewerId: evidence.reviewerId,
		reviewId: identifier(evidence.reviewId) ? evidence.reviewId : null
	}) : null;
	const cloudApproved = evidence && identifier(approval?.cloudApprovalId) && identifier(approval?.cloudEnvironmentId) &&
		evidence.cloudApprovalId === approval.cloudApprovalId && evidence.cloudEnvironmentId === approval.cloudEnvironmentId;
	const steps = Object.freeze({
		importEditSave: outcome(evidence?.importEditSave),
		reopen: outcome(evidence?.reopen),
		reedit: outcome(evidence?.reedit),
		nativeSync: outcome(cloudApproved ? evidence?.nativeSync : undefined)
	});
	const expected = sample && approved && Array.isArray(original?.objects) ? original.objects : [];
	const observed = Array.isArray(evidence?.objects) ? evidence.objects : [];
	const validObject = (item: NoteObject) => item != null && nativeNotesFidelity.includes(item.kind) && identifier(item.objectId);
	const references = expected.filter(validObject);
	const observations = observed.filter(validObject);
	const fidelity = checklist(references, observations);
	if (evidence) {
		if (!identifier(evidence.reviewId) || typeof evidence.reviewAccepted !== 'boolean') blockers.push('missing-review');
		else if (!evidence.reviewAccepted) blockers.push('review-rejected');
		if (!cloudApproved) blockers.push('missing-cloud-approval');
		if (Object.values(steps).some((step) => step !== 'recorded')) blockers.push('incomplete-roundtrip');
		if (evidence.unknownObjectsPreserved !== true || references.length !== expected.length
			|| observations.length !== observed.length) {
			blockers.push('unknown-objects');
		}
		if (evidence.permissionsPreserved !== true) blockers.push('permissions');
		if (fidelity.some((item) => item.result !== 'match' && item.result !== 'approved-difference')) {
			blockers.push('fidelity');
		}
	}

	return Object.freeze({
		scope: 'synthetic',
		status: 'unverified',
		overwriteAllowed: false,
		originalLookup: sample?.source === 'privateOriginal' ? sample : null,
		binding,
		steps,
		fidelity,
		blockers: Object.freeze(blockers)
	} as const);
}
