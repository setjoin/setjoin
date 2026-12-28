import type { SealContext, SealContract, SealSnapshot, Tombstone } from './sealLedger';

export const tombstone = { access: 'revoked' } as const satisfies Tombstone;

// Synthetic CompanyTx projections. IDs may repeat across companies.
export function fixture(companyId = 'company-a', identityId = 'reviewer-a') {
	const company = { tenantId: 'tenant-a', companyId, access: 'visible' } as const;
	const context: SealContext = { tenantId: company.tenantId, companyId, identityId, capability: 'preview' };
	const sourceSha256 = 'a'.repeat(64);
	const signedSha256 = 'b'.repeat(64);
	const signedAt = Date.UTC(2026, 5, 30, 23, 45);
	const entry = {
		...company,
		id: 'contract-a',
		number: 'CN-0042',
		counterparty: 'Example Trading',
		purpose: 'Supply agreement',
		sourceSha256,
		seal: { ...company, id: 'seal-a', name: 'Contract seal', custodian: 'Chen' },
		approval: {
			...company, id: 'approval-a', contractId: 'contract-a', sealId: 'seal-a',
			sourceSha256, decision: 'approved', approvedAt: signedAt - 60_000
		},
		pdfSet: {
			...company, id: 'receipt-a', approvalId: 'approval-a', signer: 'Lin',
			signedAt, signedBytes: 2048, sourceSha256, signedSha256, verified: true
		},
		driveVersion: { ...company, id: 'version-a', sha256: signedSha256, byteLength: 2048 },
		usage: null
	} satisfies SealContract;
	const usage = {
		...company, id: 'use-a', recordedAt: signedAt + 60_000, operator: 'Wu', signedSha256
	};
	const snapshot: SealSnapshot = { ...company, identityId, entries: [entry] };
	return { enabled: true, context, snapshot, entry, usage };
}
