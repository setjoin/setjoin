import { SvelteDate, SvelteSet } from 'svelte/reactivity';

// #1976 · Presentation only. The host supplies fresh, immutable snapshots from
// the same CompanyTx. A new grant or session must have a new access revision.
interface Binding {
	readonly tenantId: string;
	readonly companyId: string;
	readonly envelopeId: string;
	readonly pdfVersionId: string;
	readonly accessRevision: string;
}

export interface CompanyTx extends Binding {
	readonly authorized: boolean;
}

interface Signer {
	readonly signerId: string;
	readonly name: string;
	readonly order: number;
	/** UTC, with optional milliseconds. Only null denotes a pending signature. */
	readonly signedAt: string | null;
}

/** PdfSet evidence scoped to the same envelope and live grant. */
interface PdfVersion extends Binding {
	readonly authorized: boolean;
	readonly admission: 'SafeEditable' | 'ReadOnly' | 'Rejected';
	readonly signed: boolean;
	readonly sha256: string;
	readonly byteLength: number;
	/** PdfSet's comparison target is the unwrapped PDF, never the ciphertext. */
	readonly outerEnvelope: {
		readonly encrypted: boolean;
		readonly pdfVersionId: string;
		readonly restoredSha256: string;
		readonly restoredByteLength: number;
	} | null;
}

export interface SignEnvelope extends Binding {
	readonly revoked: boolean;
	readonly documentName: string;
	readonly pdf: PdfVersion;
	readonly signers: readonly Signer[];
}

type Step = Pick<Signer, 'name' | 'order' | 'signedAt'>;

export type EnvelopePreview =
	| { readonly state: 'unavailable' | 'invalidOrder' | 'unverified' }
	| {
		readonly state: 'pending' | 'complete';
		readonly documentName: string;
		readonly steps: readonly Step[];
		readonly signedCount: number;
		readonly preserved: boolean;
	};

const binding = ['tenantId', 'companyId', 'envelopeId', 'pdfVersionId', 'accessRevision'] as const;

function present(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0 && value === value.trim();
}

// Require explicit evidence even if a caller passes a partial or inherited record.
function fields(value: object, ...keys: string[]): boolean {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
	return keys.every(key => {
		const field = Object.getOwnPropertyDescriptor(value, key);
		return field !== undefined && 'value' in field;
	});
}

function utcMillis(value: string): number {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value)) {
		return NaN;
	}
	const time = Date.parse(value);
	const canonical = value.includes('.') ? value : value.replace('Z', '.000Z');
	return Number.isFinite(time) && new SvelteDate(time).toISOString() === canonical ? time : NaN;
}

// Never sort or repair a broken chain. Only a contiguous prefix may have signed.
function signingOrder(signers: readonly Signer[]) {
	if (!Array.isArray(signers)) return null;
	const length = signers.length;
	if (!Number.isSafeInteger(length) || length < 1 ||
		Object.getOwnPropertyDescriptor(signers, 'length')?.value !== length) return null;
	const seen = new SvelteSet<string>();
	const steps: Step[] = [];
	let signedCount = 0;
	let previous = -Infinity;
	// An iterator can omit positions. Require an explicit data entry at every index.
	for (let index = 0; index < length; index++) {
		const entry = Object.getOwnPropertyDescriptor(signers, index);
		if (!entry || !Object.hasOwn(entry, 'value')) return null;
		const signer = signers[index];
		if (!fields(signer, 'signerId', 'name', 'order', 'signedAt')) return null;
		const { signerId, name, order, signedAt } = signer;
		if (!present(signerId) || seen.has(signerId) || !present(name) || order !== steps.length + 1) {
			return null;
		}
		seen.add(signerId);
		if (signedAt !== null) {
			const time = utcMillis(signedAt);
			if (signedCount !== steps.length || !Number.isFinite(time) || time < previous) return null;
			signedCount++;
			previous = time;
		}
		steps.push({ name, order, signedAt });
	}
	return { steps, signedCount };
}

function validVersion(pdf: PdfVersion, versionId: string, signedCount: number): boolean {
	if (!fields(pdf, 'signed', 'sha256', 'byteLength', 'outerEnvelope') ||
		typeof pdf.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(pdf.sha256) ||
		!Number.isSafeInteger(pdf.byteLength) || pdf.byteLength < 1 || pdf.byteLength > 64 * 1024 * 1024) {
		return false;
	}
	const proof = pdf.outerEnvelope;
	if (pdf.signed === false) {
		return signedCount === 0 && pdf.admission === 'SafeEditable' && proof === null;
	}
	return pdf.signed === true && pdf.admission === 'ReadOnly' && proof !== null &&
		fields(proof, 'encrypted', 'pdfVersionId', 'restoredSha256', 'restoredByteLength') &&
		proof.encrypted === true && proof.pdfVersionId === versionId &&
		proof.restoredSha256 === pdf.sha256 && proof.restoredByteLength === pdf.byteLength;
}

/** Check access before looking at signer data. Denials never carry display metadata. */
export function validateEnvelope(
	company: CompanyTx | null | undefined,
	envelope: SignEnvelope | null | undefined
): EnvelopePreview {
	if (!company || !envelope) return { state: 'unavailable' };
	try {
		return inspectEnvelope(company, envelope);
	} catch {
		// Even inspecting a revoked proxy can throw. Withdraw the entire preview.
		return { state: 'unavailable' };
	}
}

function inspectEnvelope(company: CompanyTx, envelope: SignEnvelope): EnvelopePreview {
	if (!fields(company, ...binding, 'authorized') || company.authorized !== true ||
		!fields(envelope, ...binding, 'revoked', 'pdf') || envelope.revoked !== false ||
		!fields(envelope.pdf, ...binding, 'authorized', 'admission') || envelope.pdf.authorized !== true ||
		!binding.every(key => present(company[key]) &&
			company[key] === envelope[key] && company[key] === envelope.pdf[key]) ||
		(envelope.pdf.admission !== 'SafeEditable' && envelope.pdf.admission !== 'ReadOnly')) {
		return { state: 'unavailable' };
	}
	if (!fields(envelope, 'documentName', 'signers') || !present(envelope.documentName)) {
		return { state: 'unavailable' };
	}
	const order = signingOrder(envelope.signers);
	if (!order) return { state: 'invalidOrder' };
	if (!validVersion(envelope.pdf, company.pdfVersionId, order.signedCount)) {
		return { state: 'unverified' };
	}
	return {
		state: order.signedCount === order.steps.length ? 'complete' : 'pending',
		documentName: envelope.documentName,
		preserved: envelope.pdf.signed,
		...order
	};
}
