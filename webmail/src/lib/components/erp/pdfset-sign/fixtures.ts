import type { CompanyTx, SignEnvelope } from './envelope';

const binding = {
	tenantId: 'tenant-a',
	companyId: 'company-b',
	envelopeId: 'envelope-c',
	pdfVersionId: 'version-d',
	accessRevision: 'revision-e'
};

export const company: CompanyTx = { ...binding, authorized: true };
export const proof = {
	encrypted: true,
	pdfVersionId: binding.pdfVersionId,
	restoredSha256: 'a'.repeat(64),
	restoredByteLength: 8192
};
export const first = { signerId: 'one', name: 'Ada', order: 1, signedAt: '2026-12-28T00:15:42Z' };
export const second = { signerId: 'two', name: 'Ren', order: 2, signedAt: null };
export const third = { signerId: 'three', name: 'Kim', order: 3, signedAt: null };
export const envelope: SignEnvelope = {
	...binding,
	revoked: false,
	documentName: 'Delivery agreement.pdf',
	pdf: {
		...binding,
		authorized: true,
		admission: 'ReadOnly',
		signed: true,
		sha256: 'a'.repeat(64),
		byteLength: 8192,
		outerEnvelope: proof
	},
	signers: [first, second, third]
};
