// EX13-20 preview only. Hold evidence is effective for the individual version.
export const protections = ['legalHold', 'litigationHold', 'inPlaceHold', 'worm', 'dpv'] as const;
type Protection = (typeof protections)[number];
type Evidence = Partial<Record<Protection, unknown>> | null;

const folders = ['Deletions', 'Versions', 'Purges', 'DiscoveryHolds', 'SubstrateHolds'] as const;

export interface ItemVersion {
	readonly revision: number;
	readonly parent: number | null;
	readonly capturedAt: number; // Unix seconds
	readonly folder: (typeof folders)[number];
	readonly bytes: number;
	readonly protections: Evidence;
}

export function inspectHolds(evidence: Evidence) {
	const active: Protection[] = [];
	const unknown: Protection[] = [];
	for (const key of protections) {
		const flag = evidence && Object.hasOwn(evidence, key) ? evidence[key] : undefined;
		if (flag === true) active.push(key);
		else if (flag !== false) unknown.push(key);
	}
	return { active, unknown, blocked: active.length > 0 || unknown.length > 0 };
}

type VersionRow = Omit<ItemVersion, 'protections'> & { holds: ReturnType<typeof inspectHolds> };
type Inspection =
	| { rows: VersionRow[]; error?: never }
	| { rows?: never; error: 'emptyChain' | 'brokenChain' };

// One oldest-first lineage. A broken link must never look like a clear version.
export function inspectChain(versions: readonly ItemVersion[]): Inspection {
	if (!versions.length) return { error: 'emptyChain' };
	const rows: VersionRow[] = [];
	for (const version of versions) {
		if (!version) return { error: 'brokenChain' };
		const { revision, parent, capturedAt, folder, bytes } = version;
		const previous = rows.at(-1);
		if (!Number.isSafeInteger(revision) || revision <= (previous?.revision ?? 0) ||
			parent !== (previous?.revision ?? null) ||
			!Number.isSafeInteger(capturedAt) || capturedAt < (previous?.capturedAt ?? 0) ||
			capturedAt > 8_640_000_000_000 || !folders.includes(folder) ||
			!Number.isSafeInteger(bytes) || bytes < 0) {
			return { error: 'brokenChain' };
		}
		rows.push({ revision, parent, capturedAt, folder, bytes, holds: inspectHolds(version.protections) });
	}
	return { rows };
}

export const thresholds = ['IssueWarning', 'ProhibitSend', 'ProhibitSendReceive'] as const;
export type Threshold = (typeof thresholds)[number];
export type Limits = Readonly<Record<Threshold, string>>;

// Only null inherits. An empty edit must stay visible and invalid until corrected or reset.
export type Overrides = Readonly<Record<Threshold, string | null>>;
export interface QuotaDraft {
	readonly used: string;
	readonly overrides: Overrides;
}

export function resetOverrides(): Overrides {
	return { IssueWarning: null, ProhibitSend: null, ProhibitSendReceive: null };
}

export const maxMiB = Math.floor(Number.MAX_SAFE_INTEGER / (1024 * 1024));

function parseMiB(raw: string, minimum: number): number | null {
	if (typeof raw !== 'string' || !/^[0-9]+$/.test(raw)) return null;
	const value = Number(raw);
	return value >= minimum && value <= maxMiB ? value : null;
}

export function validateQuota(defaults: Limits, { used, overrides }: QuotaDraft) {
	function effective(key: Threshold) {
		const override = overrides[key];
		return parseMiB(override === null ? defaults[key] : override, 1);
	}
	const warning = effective('IssueWarning');
	const send = effective('ProhibitSend');
	const receive = effective('ProhibitSendReceive');
	const usage = parseMiB(used, 0);
	const values = { IssueWarning: warning, ProhibitSend: send, ProhibitSendReceive: receive };
	const invalid = thresholds.filter(key => values[key] === null);
	if (usage === null || warning === null || send === null || receive === null) {
		return { level: 'invalid', invalid, invalidUsage: usage === null } as const;
	}

	// Validate after inheritance. Ties are inclusive and the strictest tier wins.
	if (warning > send) invalid.push('IssueWarning', 'ProhibitSend');
	if (send > receive) {
		if (!invalid.includes('ProhibitSend')) invalid.push('ProhibitSend');
		invalid.push('ProhibitSendReceive');
	}
	if (invalid.length) return { level: 'unordered', invalid } as const;
	const level: Threshold | 'normal' = usage >= receive ? 'ProhibitSendReceive'
		: usage >= send ? 'ProhibitSend'
		: usage >= warning ? 'IssueWarning' : 'normal';
	return { level, invalid } as const;
}
