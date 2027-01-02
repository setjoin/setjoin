// #1989 / ARCH-049. Presentation only. The host supplies one authenticated CompanyTx
// snapshot and must recheck access in the single database for every real operation.
// PRC Electronic Signature Law, arts. 5, 6 and 13: preserve identifiable, intact
// records. PdfSet Sign owns verification of the signed bytes and signer.
import { SvelteMap, SvelteSet } from 'svelte/reactivity';

type Company = { tenantId: string; companyId: string };
type Principal = Company & { identityId: string };

export type SealContext = Principal & { capability: 'revoked' | 'read' | 'preview' };
export type Tombstone = { access: 'revoked' };
type Visible = Company & { access: 'visible'; id: string };

type Seal = Visible & { name: string; custodian: string };
type Approval = Visible & {
	contractId: string;
	sealId: string;
	sourceSha256: string;
	decision: 'pending' | 'rejected' | 'approved';
	approvedAt: number | null;
};
type PdfSetReceipt = Visible & {
	approvalId: string;
	sourceSha256: string;
	signedSha256: string;
	signedBytes: number;
	signedAt: number;
	signer: string;
	verified: boolean;
};
type DriveVersion = Visible & { sha256: string; byteLength: number };
type Usage = Visible & { recordedAt: number; operator: string; signedSha256: string };

// Times are UTC epoch milliseconds. Null denotes a step still to come.
// Revocation always replaces a record or linked reference with a tombstone.
export type SealContract = Visible & {
	number: string;
	counterparty: string;
	purpose: string;
	sourceSha256: string;
	seal: Seal | Tombstone;
	approval: Approval | Tombstone;
	pdfSet: PdfSetReceipt | Tombstone | null;
	driveVersion: DriveVersion | Tombstone | null;
	usage: Usage | Tombstone | null;
};

export type SealSnapshot = Principal & {
	access: 'visible';
	entries: readonly (SealContract | Tombstone)[];
};

type Evidence = {
	pdfSet: PdfSetReceipt;
	driveVersion: DriveVersion;
	usage: Usage | null;
};

type LedgerRow = {
	id: string;
	number: string;
	counterparty: string;
	purpose: string;
	seal: Seal;
	approval: Approval;
} & (
	| { stage: 'pending' | 'rejected' | 'unsigned' | 'mismatch'; evidence: null }
	| { stage: 'ready' | 'recorded'; evidence: Evidence }
);

export type SealLedger = {
	canPreview: boolean;
	rows: readonly (LedgerRow | Tombstone)[];
};

const revoked: Tombstone = Object.freeze({ access: 'revoked' });

function present(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0 && value === value.trim();
}

function digest(value: string): boolean {
	return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

function timestamp(value: number | null): value is number {
	return value !== null && Number.isSafeInteger(value) && value > 0 && value <= 8.64e15;
}

function visible<T extends Visible>(scope: Company, item: T | Tombstone): item is T {
	return item?.access === 'visible' && item.tenantId === scope.tenantId &&
		item.companyId === scope.companyId && present(item.id);
}

function projectRow(scope: Company, entry: SealContract): LedgerRow | Tombstone {
	// Validate the same flat records the preview will use, leaving the host's snapshot mutable.
	const { id, number, counterparty, purpose, sourceSha256 } = entry;
	const seal = Object.freeze({ ...entry.seal });
	const approval = Object.freeze({ ...entry.approval });
	const pdfSet = entry.pdfSet === null ? null : Object.freeze({ ...entry.pdfSet });
	const driveVersion = entry.driveVersion === null ? null : Object.freeze({ ...entry.driveVersion });
	const usage = entry.usage === null ? null : Object.freeze({ ...entry.usage });
	if (
		!visible(scope, seal) || !visible(scope, approval) ||
		(pdfSet !== null && !visible(scope, pdfSet)) ||
		(driveVersion !== null && !visible(scope, driveVersion)) ||
		(usage !== null && !visible(scope, usage)) ||
		![number, counterparty, purpose, seal.name, seal.custodian].every(present) ||
		approval.contractId !== id || approval.sealId !== seal.id
	) return revoked;

	const row = { id, number, counterparty, purpose, seal, approval };
	const mismatch = { ...row, stage: 'mismatch', evidence: null } as const;
	if (!digest(sourceSha256) || approval.sourceSha256 !== sourceSha256) return mismatch;
	if (approval.decision === 'pending' || approval.decision === 'rejected') {
		if (approval.approvedAt !== null || pdfSet || driveVersion || usage) return mismatch;
		return { ...row, stage: approval.decision, evidence: null };
	}
	if (approval.decision !== 'approved' || !timestamp(approval.approvedAt)) return mismatch;
	if (!pdfSet && !driveVersion && !usage) return { ...row, stage: 'unsigned', evidence: null };

	// Compare the immutable archived version with the signed output, never the source PDF.
	if (
		!pdfSet || !driveVersion || pdfSet.verified !== true ||
		pdfSet.approvalId !== approval.id || pdfSet.sourceSha256 !== sourceSha256 ||
		!timestamp(pdfSet.signedAt) || pdfSet.signedAt < approval.approvedAt || !present(pdfSet.signer) ||
		!digest(pdfSet.signedSha256) || pdfSet.signedSha256 === sourceSha256 ||
		pdfSet.signedSha256 !== driveVersion.sha256 || !Number.isSafeInteger(pdfSet.signedBytes) ||
		pdfSet.signedBytes <= 0 || pdfSet.signedBytes !== driveVersion.byteLength ||
		(usage && (!timestamp(usage.recordedAt) || usage.recordedAt < pdfSet.signedAt ||
			!present(usage.operator) || usage.signedSha256 !== pdfSet.signedSha256))
	) return mismatch;

	const evidence = Object.freeze({ pdfSet, driveVersion, usage });
	return { ...row, stage: usage ? 'recorded' : 'ready', evidence };
}

export function projectLedger(
	enabled: boolean,
	context?: SealContext | null,
	snapshot?: SealSnapshot | Tombstone | null
): SealLedger | null {
	if (
		enabled !== true || !context || snapshot?.access !== 'visible' ||
		(context.capability !== 'read' && context.capability !== 'preview') ||
		![context.tenantId, context.companyId, context.identityId].every(present) ||
		snapshot.tenantId !== context.tenantId || snapshot.companyId !== context.companyId ||
		snapshot.identityId !== context.identityId || !Array.isArray(snapshot.entries)
	) return null;

	const rows: (LedgerRow | Tombstone)[] = [];
	const contracts = new SvelteMap<string, LedgerRow | Tombstone>();
	const approvals = new SvelteSet<string>();
	const receipts = new SvelteSet<string>();
	const versions = new SvelteMap<string, DriveVersion>();
	for (const entry of snapshot.entries) {
		if (!visible<SealContract>(context, entry)) {
			rows.push(revoked);
			continue;
		}
		const row = projectRow(context, entry);
		// A revoked link must not let another copy expose the same contract.
		const previous = contracts.get(entry.id);
		if (previous && ('stage' in previous || 'stage' in row)) return null;
		contracts.set(entry.id, row);
		if ('stage' in row) {
			// Each approval names one contract and each receipt names one approval.
			if (approvals.has(row.approval.id)) return null;
			approvals.add(row.approval.id);
			if (row.evidence) {
				const { pdfSet, driveVersion } = row.evidence;
				if (receipts.has(pdfSet.id)) return null;
				receipts.add(pdfSet.id);
				const version = versions.get(driveVersion.id);
				if (version && (version.sha256 !== driveVersion.sha256 ||
					version.byteLength !== driveVersion.byteLength)) return null;
				versions.set(driveVersion.id, driveVersion);
			}
		}
		rows.push(Object.freeze(row));
	}
	return Object.freeze({ canPreview: context.capability === 'preview', rows: Object.freeze(rows) });
}

export type SealPreview = Readonly<{
	contractId: string;
	sealId: string;
	approvalId: string;
	pdfSetReceiptId: string;
	driveVersionId: string;
	signedSha256: string;
	note: string;
}>;

export const noteLimit = 240;

export function validatePreview(
	ledger: SealLedger | null,
	contractId: string,
	note: string
): SealPreview | null {
	if (ledger?.canPreview !== true || typeof note !== 'string' || !note.trim() || note.length > noteLimit) {
		return null;
	}
	const row = ledger.rows.find((item) => 'stage' in item && item.id === contractId);
	if (!row || !('stage' in row) || row.stage !== 'ready') return null;
	return Object.freeze({
		contractId: row.id,
		sealId: row.seal.id,
		approvalId: row.approval.id,
		pdfSetReceiptId: row.evidence.pdfSet.id,
		driveVersionId: row.evidence.driveVersion.id,
		signedSha256: row.evidence.pdfSet.signedSha256,
		note: note.trim()
	});
}
