// U15 describes one synthetic recipient and build pair. It has no mail or service access.
const checks = Object.freeze([
	'sensitivity-label', 'external-recipient', 'forward', 'copy',
	'offline-before-expiry', 'offline-at-expiry', 'after-revocation'
] as const);
export type OmePurviewCheck = (typeof checks)[number];

const prerequisites = Object.freeze([
	'externalAdminApproved', 'syntheticOnly', 'isolatedEnvironment', 'outlookClassicAvailable',
	'outlookClassicTestLicense', 'purviewMessageEncryptionTestLicense', 'purviewLabelsTestLicense',
	'isolatedProtectionService', 'rightsManagementActive'
] as const);
type Prerequisite = (typeof prerequisites)[number];

const scopeFields = [
	'environmentId', 'approvalId', 'reviewerId', 'outlookClassicBuild', 'candidateBuild',
	'serviceVersion', 'configurationId', 'identityId', 'role', 'language', 'region', 'sampleId'
] as const;
type ScopeField = (typeof scopeFields)[number];

export interface SyntheticCopy {
	readonly copyId: string;
	readonly sha256: string;
	readonly stepsId: string;
}

// Codes only. Steps and decision IDs point to separately retained, redacted records.
type Result = 'allowed' | 'blocked' | 'expected-label' | 'wrong-label' | 'label-absent' | 'expired' | 'revoked';
export interface SyntheticComparison {
	readonly source: 'synthetic';
	readonly reference: Result;
	readonly candidate: Result;
	readonly review: 'matched' | 'intentional-difference' | 'rejected';
	readonly approvedDecisionId?: string;
}

export interface OmePurviewInput {
	readonly prerequisites?: Readonly<Partial<Record<Prerequisite, boolean>>>;
	readonly scope?: Readonly<Partial<Record<ScopeField, string>>>;
	readonly referenceCopy?: SyntheticCopy;
	readonly candidateCopy?: SyntheticCopy;
	readonly comparisons?: Readonly<Partial<Record<OmePurviewCheck, SyntheticComparison>>>;
	readonly nativeSmime?: 'local-success' | 'local-failure';
}

function identifier(value: unknown): string | null {
	return typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$/.test(value) ? value : null;
}

function copySnapshot(copy?: SyntheticCopy) {
	const copyId = identifier(copy?.copyId);
	const stepsId = identifier(copy?.stepsId);
	if (!copyId || !stepsId || typeof copy?.sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(copy.sha256)) {
		return null;
	}
	return Object.freeze({ copyId, stepsId, sha256: copy.sha256.toLowerCase() });
}

function reviewComparison(check: OmePurviewCheck, comparison?: SyntheticComparison) {
	if (comparison?.source !== 'synthetic') return null;
	const { reference, candidate, review } = comparison;
	const validResult = (value: Result) => {
		if (check === 'sensitivity-label') {
			return value === 'expected-label' || value === 'wrong-label' || value === 'label-absent';
		}
		if (check === 'after-revocation' && value === 'revoked') return true;
		if (check.startsWith('offline-') && value === 'expired') return true;
		return value === 'allowed' || value === 'blocked';
	};
	if (!validResult(reference) || !validResult(candidate)) return null;

	const different = reference !== candidate;
	const decisionId = different && review === 'intentional-difference'
		? identifier(comparison.approvedDecisionId) : null;
	let conclusion: 'matched' | 'documented-difference' | 'unresolved' | 'rejected' = 'unresolved';
	if (review === 'rejected') conclusion = 'rejected';
	else if (!different && review === 'matched') conclusion = 'matched';
	else if (decisionId) conclusion = 'documented-difference';
	return Object.freeze({ reference, candidate, different, conclusion, decisionId });
}

/** Missing prerequisites suppress comparisons. Even a complete fixture grants no execution rights. */
export function buildOmePurviewInterop(input: OmePurviewInput = {}) {
	const blockers: (Prerequisite | ScopeField | 'referenceCopy' | 'candidateCopy' |
		'shared-copy' | 'different-sample' | 'different-steps')[] = [];
	for (const key of prerequisites) {
		if (input.prerequisites?.[key] !== true) blockers.push(key);
	}
	const scope = Object.freeze(Object.fromEntries(scopeFields.map(key => {
		const value = identifier(input.scope?.[key]);
		if (!value) blockers.push(key);
		return [key, value] as const;
	})) as Record<ScopeField, string | null>);
	const reference = copySnapshot(input.referenceCopy);
	const candidate = copySnapshot(input.candidateCopy);
	if (!reference) blockers.push('referenceCopy');
	if (!candidate) blockers.push('candidateCopy');
	if (reference && candidate) {
		if (reference.copyId === candidate.copyId) blockers.push('shared-copy');
		if (reference.sha256 !== candidate.sha256) blockers.push('different-sample');
		if (reference.stepsId !== candidate.stepsId) blockers.push('different-steps');
	}

	const nativeSmime = input.nativeSmime === 'local-success' || input.nativeSmime === 'local-failure'
		? input.nativeSmime : 'unverified';
	const rows = checks.map(check => Object.freeze({
		check,
		synthetic: blockers.length ? null : reviewComparison(check, input.comparisons?.[check]),
		liveComparison: 'pending'
	} as const));

	return Object.freeze({
		scope, reference, candidate, prerequisites, blockers: Object.freeze(blockers),
		nativeSmime,
		microsoft: Object.freeze({
			status: 'unverified', enabled: false, canExecute: false, canDecrypt: false,
			pending: Object.freeze(['outlook-classic', 'licensed-protection-service', 'second-device'] as const),
			supported: Object.freeze([]), readOnly: Object.freeze([]),
			returnToSource: Object.freeze(rows)
		} as const)
	} as const);
}
