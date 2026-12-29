// ARCH-042. Review mailctl JSON summaries locally. Only the operator tools
// authenticate the source, validate the objects and enforce the upgrade gate.
const DAY = 24 * 60 * 60 * 1000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const UTC = /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|\+00:00)$/;

function uuid(value: unknown): value is string {
	return typeof value === 'string' && UUID.test(value) && value !== '00000000-0000-0000-0000-000000000000';
}

function timestamp(value: unknown): number | null {
	if (typeof value !== 'string' || !UTC.test(value)) return null;
	const ms = Date.parse(value);
	// Date.parse can roll invalid dates such as February 30 into the next month.
	return ms > 0 && new Date(ms).toISOString().slice(0, 10) === value.slice(0, 10) ? ms : null;
}

function receipt(text: string, fields: readonly string[]): Record<string, unknown> | null {
	try {
		const value: unknown = JSON.parse(text);
		if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
		const keys = Object.keys(value);
		if (!keys.every(key => fields.includes(key))) return null;
		const syntax = text.replace(/"(?:\\.|[^"\\])*"/g, '');
		if (syntax.split(':').length !== keys.length + 1) return null;
		return value as Record<string, unknown>;
	} catch {
		return null;
	}
}

export type RecoveryPoint =
	| { status: 'missing' | 'invalid' }
	| { status: 'created' | 'stale'; id: string; createdAt: number; expiresAt: number };

export function recoveryPoint(text: string, now: number): RecoveryPoint {
	if (!text.trim()) return { status: 'missing' };
	const row = receipt(text, ['status', 'recoverySetId', 'manifestDigest', 'createdAt', 'expiresAt', 'fresh']);
	const createdAt = timestamp(row?.createdAt);
	const expiresAt = timestamp(row?.expiresAt);
	if (
		row?.status !== 'verified' || !uuid(row.recoverySetId) ||
		typeof row.manifestDigest !== 'string' || !/^[0-9a-f]{64}$/.test(row.manifestDigest) ||
		(row.fresh !== undefined && typeof row.fresh !== 'boolean') ||
		!Number.isFinite(now) || createdAt === null || createdAt > now ||
		expiresAt === null || expiresAt <= createdAt || expiresAt - createdAt > DAY
	) return { status: 'invalid' };

	// A verify receipt's fresh flag describes the time of verification only.
	const stale = row.fresh === false || now >= expiresAt || now - createdAt >= DAY;
	return { status: stale ? 'stale' : 'created', id: row.recoverySetId, createdAt, expiresAt };
}

export type RestoreProof =
	| { status: 'unproven' | 'invalid' | 'unmatched' }
	| { status: 'proven' | 'outdated'; provedAt: number };

export function restoreProof(text: string, point: RecoveryPoint, now: number): RestoreProof {
	if (!text.trim()) return { status: 'unproven' };
	// Only the record-restore-proof acknowledgement, never a draft check list.
	const row = receipt(text, ['proofId', 'recoverySetId', 'targetId', 'provedAt']);
	const provedAt = timestamp(row?.provedAt);
	if (
		!row || !uuid(row.proofId) || !uuid(row.recoverySetId) ||
		typeof row.targetId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(row.targetId) ||
		!Number.isFinite(now) || provedAt === null || provedAt > now
	) return { status: 'invalid' };
	if (!('id' in point) || point.id !== row.recoverySetId) return { status: 'unmatched' };
	if (provedAt < point.createdAt) return { status: 'invalid' };
	return { status: now - provedAt > 90 * DAY ? 'outdated' : 'proven', provedAt };
}

interface SnapshotIdentity {
	provider: string;
	snapshotId: string;
}

// Only a provider adapter may supply the second argument. Operator input
// cannot establish machine verification, even for a known hypervisor.
export function platformSnapshot(
	attestation: SnapshotIdentity,
	verification?: SnapshotIdentity & { verified: boolean }
) {
	const provider = attestation.provider.trim();
	const snapshotId = attestation.snapshotId.trim();
	if (!provider && !snapshotId) return 'missing';
	if (!provider || !snapshotId) return 'incomplete';
	if (verification?.verified === true && verification.provider === provider &&
		verification.snapshotId === snapshotId) return 'providerVerified';
	return 'attestationOnly';
}
