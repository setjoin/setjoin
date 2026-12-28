import { assessVbaModules } from '$lib/extensions/vbaAssessment';
import { assessScriptsConnectors, type AutomationSample } from '$lib/extensions/scriptsConnectorsAssessment';

// The review is bound to one synthetic, read-only package. No installation or execution path.
export const extension = Object.freeze({
	id: 'sample.outline',
	version: '1.0.0',
	permission: 'document.read',
	sha256: 'ba0afb93992eb9b112de392a3ae3685e2488c6aee8c5f470ba66e962d910778e'
});

export interface Approval {
	readonly target: typeof extension;
	readonly sha256: string;
	readonly expiresAt: number;
	readonly state: 'approved' | 'revoked';
}

export type Kind = 'extension' | 'macro' | 'script' | 'connector' | 'com' | 'vsto';

interface PinReview {
	readonly digestError: 'invalidDigest' | 'mismatch' | null;
	readonly expiryError: 'invalidExpiry' | null;
	readonly approval: Approval | null;
}

function validTime(ms: number): boolean {
	return Number.isSafeInteger(ms) && ms >= 0 && Number.isFinite(new Date(ms).getTime());
}

function validDigest(value: string): boolean {
	return typeof value === 'string' && /^[a-fA-F0-9]{64}$/.test(value);
}

// datetime-local has no offset. The form labels it UTC and accepts whole minutes only.
function utcMinute(value: string): number {
	if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(value)) return NaN;
	const iso = value + ':00.000Z';
	const ms = Date.parse(iso);
	// Date.parse can normalize impossible dates and 24:00 to the next day.
	return Number.isFinite(ms) && new Date(ms).toISOString() === iso ? ms : NaN;
}

export function reviewPin(digest: string, expiry: string, now: number): PinReview {
	const digestError = !validDigest(digest) ? 'invalidDigest'
		: digest.toLowerCase() !== extension.sha256 ? 'mismatch' : null;
	const expiresAt = utcMinute(expiry);
	const expiryError = !validTime(now) || !Number.isFinite(expiresAt) || expiresAt <= now
		? 'invalidExpiry' : null;
	const approval: Approval | null = digestError || expiryError ? null : Object.freeze({
		target: extension, sha256: extension.sha256, expiresAt, state: 'approved'
	});
	return { digestError, expiryError, approval };
}

// Only the admin decision is modeled. Even a valid pin grants no user consent or runtime access.
export function reviewStatus(kind: Kind, approval: Approval | null, now: number) {
	if (kind === 'com' || kind === 'vsto') return 'unsupported';
	if (kind !== 'extension' || !approval || approval.target !== extension ||
		approval.sha256 !== extension.sha256 || !validDigest(approval.sha256)) return 'denied';
	if (approval.state === 'revoked') return 'revoked';
	if (approval.state !== 'approved' || !validTime(now) || !validTime(approval.expiresAt)) return 'denied';
	return approval.expiresAt > now ? 'approved' : 'expired';
}

// A stale dialog cannot revoke a replacement, even one with identical fields.
export function revokeApproval(current: Approval | null, confirmed: Approval | null, now: number): Approval | null {
	if (!current || confirmed !== current || reviewStatus('extension', current, now) !== 'approved') return current;
	return Object.freeze({ ...current, state: 'revoked' });
}

export const macroAudit = assessVbaModules([
	{ name: 'ThisWorkbook', kind: 'vba', source: 'Private Sub Workbook_Open()\nRange("A1").Value = 1\nEnd Sub' },
	{ name: 'LegacySheet', kind: 'xlm4', source: 'A1 =HALT()' }
]);

const pending = {
	sampleApproval: 'pending', adminApproval: 'pending', userConsent: 'pending', egressApproval: 'pending',
	reproducibility: 'pinned-deterministic', reference: null, candidate: null
} as const satisfies Partial<AutomationSample>;

export const policies = [
	assessScriptsConnectors({
		...pending, id: 'script', kind: 'office-script', destination: 'workbook',
		egress: 'none', sandbox: 'workbook-only', secrets: 'none', service: 'unavailable'
	}),
	assessScriptsConnectors({
		...pending, id: 'connector', kind: 'cloud-connector', destination: 'connector-provider',
		egress: 'selected-inputs', sandbox: 'isolated-service', secrets: 'managed-reference', service: 'unknown'
	})
];
