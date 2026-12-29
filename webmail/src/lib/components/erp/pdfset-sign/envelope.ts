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
	return typeof value === 'string' && value === value.trim() &&
		/[^\s\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2800]/u.test(value);
}

function dataField<T extends object, K extends keyof T>(record: T, key: K): T[K] | undefined {
	const field = Object.getOwnPropertyDescriptor(record, key);
	if (!field || !Object.hasOwn(field, 'value')) return undefined;
	const value = record[key];
	if (Object.is(value, field.value)) return value;
	// Svelte can wrap a nested object on first read. Its descriptor must now agree.
	if (value !== null && typeof value === 'object' && field.value !== null && typeof field.value === 'object') {
		const wrapped = Object.getOwnPropertyDescriptor(record, key);
		if (wrapped && Object.hasOwn(wrapped, 'value') && wrapped.value === value) return value;
	}
	return undefined;
}

// Keep the checked values so a later proxy read cannot replace them.
function fields<T extends object, K extends keyof T & string>(value: T, ...keys: K[]): Pick<T, K> | null {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
	const names = Object.getOwnPropertyNames(value);
	const snapshot = {} as Pick<T, K>;
	for (const key of keys) {
		if (!names.includes(key)) return null;
		const field = dataField(value, key);
		if (field === undefined) return null;
		snapshot[key] = field;
	}
	return snapshot;
}

function utcMillis(value: string): number {
	if (typeof value !== 'string' || value.startsWith('0000-') ||
		!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value)) {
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
	const maxArrayLength = 2 ** 32 - 1;
	if (!Number.isSafeInteger(length) || length < 1 || length > maxArrayLength ||
		Object.getOwnPropertyDescriptor(signers, 'length')?.value !== length) return null;
	// The array's own positions must cover exactly the reported range.
	let positions = 0;
	for (const key of Object.getOwnPropertyNames(signers)) {
		const index = Number(key);
		if (Number.isInteger(index) && index >= 0 && index < maxArrayLength && String(index) === key) {
			if (index >= length) return null;
			positions++;
		}
	}
	if (positions !== length) return null;
	// Svelte can retain the descriptor of a removed index after the array shrinks.
	if (length < maxArrayLength && (length in signers || signers[length] !== undefined)) return null;
	const seen = new SvelteSet<string>();
	const steps: Step[] = [];
	let signedCount = 0;
	let previous = -Infinity;
	// An iterator can omit positions. Require an explicit data entry at every index.
	for (let index = 0; index < length; index++) {
		const entry: Signer | undefined = dataField(signers, index);
		const signer = entry && fields(entry, 'signerId', 'name', 'order', 'signedAt');
		if (!signer) return null;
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
	if (typeof pdf.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(pdf.sha256) ||
		!Number.isSafeInteger(pdf.byteLength) || pdf.byteLength < 1 || pdf.byteLength > 64 * 1024 * 1024) {
		return false;
	}
	if (pdf.signed === false) {
		return signedCount === 0 && pdf.admission === 'SafeEditable' && pdf.outerEnvelope === null;
	}
	if (pdf.signed !== true || pdf.admission !== 'ReadOnly' || pdf.outerEnvelope === null) return false;
	const proof = fields(pdf.outerEnvelope, 'encrypted', 'pdfVersionId', 'restoredSha256', 'restoredByteLength');
	return proof?.encrypted === true && proof.pdfVersionId === versionId &&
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
	const grant = fields(company, ...binding, 'authorized');
	if (grant?.authorized !== true) return { state: 'unavailable' };
	const header = fields(envelope, ...binding, 'revoked');
	if (header?.revoked !== false) return { state: 'unavailable' };
	const pdf = fields(envelope, 'pdf')?.pdf;
	const access = pdf && fields(pdf, ...binding, 'authorized', 'admission');
	if (!pdf || access?.authorized !== true ||
		!binding.every(key => present(grant[key]) && grant[key] === header[key] && grant[key] === access[key]) ||
		(access.admission !== 'SafeEditable' && access.admission !== 'ReadOnly')) {
		return { state: 'unavailable' };
	}
	const content = fields(envelope, 'documentName', 'signers');
	if (!content || !present(content.documentName)) {
		return { state: 'unavailable' };
	}
	const order = signingOrder(content.signers);
	if (!order) return { state: 'invalidOrder' };
	const version = fields(pdf, 'signed', 'sha256', 'byteLength', 'outerEnvelope');
	if (!version || !validVersion({ ...access, ...version }, grant.pdfVersionId, order.signedCount)) {
		return { state: 'unverified' };
	}
	return {
		state: order.signedCount === order.steps.length ? 'complete' : 'pending',
		documentName: content.documentName,
		preserved: version.signed,
		...order
	};
}
