// ARCH-048 §5, #1527 and #1556. Keep identifiers aligned with exchange_ga_scorecard.rs.
export const PROBE = 'IosMailProbe';
export const CLIENTS = ['Outlook2024Ltsc', 'AndroidOutlook', 'IosOutlook', PROBE] as const;
export const JOURNEYS = [
	'AutodiscoverSignIn',
	'AttachmentsAndSearch',
	'SharedMailboxSendAndRevoke',
	'CalendarScheduleAndCancel',
	'OfflineRestartAndSync',
	'AdDisableCrossProtocolRevocation',
	'MigrationCutoverZeroLossZeroDup'
] as const;
export const PROTOCOLS = ['Autodiscover', 'Ews', 'Eas', 'MapiHttp', 'Nspi', 'Oab'] as const;

export type Client = (typeof CLIENTS)[number];
export type Journey = (typeof JOURNEYS)[number];
export type Status = 'verified' | 'pending' | 'failed';
export type Counts = Record<Status, number>;

/**
 * A sanitized snapshot for one pinned candidate and run. The upstream verifier
 * authenticates the artifact, checks freshness, scope and journey observations,
 * and binds it to this client and journey before setting referenceLabVerified.
 * Synthetic runs, separate SE qualification and customer sign-off cannot supply it.
 */
export interface ScorecardCell {
	client: Client;
	journey: Journey;
	outcome: 'pass' | 'fail' | 'unverified';
	evidence?: {
		referenceLabVerified: boolean;
		cleanRoom: boolean;
		execution: 'live_client' | 'synthetic';
		artifactSha256: string;
	};
	revokedProtocols?: readonly (typeof PROTOCOLS)[number][];
	migration?: {
		messagesLost: number;
		messagesDuplicated: number;
	};
}

type Reason = 'duplicate' | 'reused' | 'unverified' | 'revocation' | 'counts' | 'discrepancy';
interface Result {
	status: Status;
	reason?: Reason;
}

function artifact(cell: ScorecardCell): string | undefined {
	const proof = cell.evidence;
	if (
		cell.outcome !== 'pass' ||
		proof?.referenceLabVerified !== true ||
		proof.cleanRoom !== true ||
		proof.execution !== 'live_client'
	) {
		return;
	}

	const digest = proof.artifactSha256;
	if (typeof digest === 'string' && /^[a-f0-9]{64}$/.test(digest) && digest !== '0'.repeat(64)) {
		return digest;
	}
}

function evaluate(matches: readonly ScorecardCell[], uses: ReadonlyMap<string, number>): Result {
	if (matches.length > 1) return { status: 'failed', reason: 'duplicate' };
	const [cell] = matches;
	if (!cell || cell.outcome === 'unverified') return { status: 'pending' };
	if (cell.outcome === 'fail') return { status: 'failed' };

	const digest = artifact(cell);
	if (!digest) return { status: 'pending', reason: 'unverified' };
	if (uses.get(digest) !== 1) return { status: 'failed', reason: 'reused' };

	if (cell.journey === 'AdDisableCrossProtocolRevocation') {
		const revoked = cell.revokedProtocols;
		if (
			!Array.isArray(revoked) ||
			revoked.length !== PROTOCOLS.length ||
			!PROTOCOLS.every((protocol) => revoked.includes(protocol))
		) {
			return { status: 'pending', reason: 'revocation' };
		}
	}
	if (cell.journey === 'MigrationCutoverZeroLossZeroDup') {
		const counts = cell.migration;
		if (!counts || !validCount(counts.messagesLost) || !validCount(counts.messagesDuplicated)) {
			return { status: 'pending', reason: 'counts' };
		}
		if (counts.messagesLost !== 0 || counts.messagesDuplicated !== 0) {
			return { status: 'failed', reason: 'discrepancy' };
		}
	}
	return { status: 'verified' };
}

function validCount(value: number) {
	return Number.isSafeInteger(value) && value >= 0;
}

/** Report coverage only. Probe outcomes never count towards the 21 required passes. */
export function validateScorecard(cells: readonly ScorecardCell[] = []) {
	const required: Counts = { verified: 0, pending: 0, failed: 0 };
	const probe: Counts = { verified: 0, pending: 0, failed: 0 };
	const groups = new Map<string, ScorecardCell[]>();
	// A probe cannot reuse an Outlook artifact or invalidate the Outlook result.
	const requiredUses = new Map<string, number>();
	const allUses = new Map<string, number>();
	for (const cell of cells) {
		if (!cell || !CLIENTS.includes(cell.client) || !JOURNEYS.includes(cell.journey)) continue;
		const key = `${cell.client}/${cell.journey}`;
		const matches = groups.get(key) ?? [];
		matches.push(cell);
		groups.set(key, matches);

		const digest = artifact(cell);
		if (!digest) continue;
		allUses.set(digest, (allUses.get(digest) ?? 0) + 1);
		if (cell.client !== PROBE) {
			requiredUses.set(digest, (requiredUses.get(digest) ?? 0) + 1);
		}
	}

	const rows = JOURNEYS.map((journey) => ({
		journey,
		cells: CLIENTS.map((client) => {
			const matches = groups.get(`${client}/${journey}`) ?? [];
			const informational = client === PROBE;
			const result = evaluate(matches, informational ? allUses : requiredUses);
			const counts = informational ? probe : required;
			counts[result.status]++;
			return { client, ...result };
		})
	}));
	return { rows, required, probe };
}
