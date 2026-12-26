// T28 Stage-0 synthetic observations only. The host owns the manifest and reclamation.
export const ERP_DUAL_GRANT_DOCUMENT_BRIDGE_POSTURE = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
} as const);

interface DocumentBinding {
	readonly referenceId: string;
	readonly recordId: string;
	readonly fieldId: string;
	readonly fileId: string;
	readonly versionId: string;
}

export interface DocumentReference extends DocumentBinding {
	readonly byteLength: number;
	readonly sourceChecksum: string;
	readonly targetDigest: string;
	readonly audience: readonly string[];
	readonly onHold: boolean;
	/** Inclusive calendar date, independent of an indefinite hold. */
	readonly retainThrough: string | null;
}

export interface DocumentManifest {
	readonly companyId: string;
	readonly revision: number;
	readonly receiptId: string;
	readonly references: readonly DocumentReference[];
}

export type DocumentRoute = 'direct' | 'download' | 'search' | 'thumbnail' | 'old-link';

export interface DocumentRequest extends DocumentBinding {
	readonly companyId: string;
	readonly actorId: string;
	readonly expectedRevision: number;
	readonly operation: DocumentRoute | 'retention' | 'unlink';
}

interface GrantReceipt {
	readonly receiptId: string;
	/** Common observation revision across the manifest and all three receipts. */
	readonly revision: number;
	readonly companyId: string;
	readonly actorId: string;
	readonly status: 'active' | 'revoked';
	readonly expiresOn: string;
}

interface ResourceGrant extends GrantReceipt {
	readonly permission: 'read' | 'manage';
}

export interface DocumentRights {
	readonly asOf: string;
	readonly membership: GrantReceipt & Readonly<{ role: 'reader' | 'custodian' }>;
	readonly document: ResourceGrant & Readonly<{ recordId: string; fieldId: string }>;
	readonly file: ResourceGrant & Readonly<{
		fileId: string;
		versionId: string;
		byteLength: number;
		targetDigest: string;
		displayName: string;
	}>;
}

export type DocumentDecision =
	| Readonly<{ kind: 'denied' }>
	| Readonly<{
			kind: 'visible';
			route: DocumentRoute;
			referenceId: string;
			fileId: string;
			versionId: string;
			displayName: string;
	  }>
	| Readonly<{
			kind: 'retention';
			referenceId: string;
			onHold: boolean;
			retainThrough: string | null;
			protected: boolean;
	  }>
	| Readonly<{
			kind: 'propose-unlink';
			companyId: string;
			referenceId: string;
			manifestReceiptId: string;
			expectedRevision: number;
			deleteBytes: false;
	  }>;

const denied = Object.freeze({ kind: 'denied' } as const);

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value);
}

function validDigest(value: string): boolean {
	return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function validName(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value.length <= 255 &&
		value.trim() === value && value !== '.' && value !== '..' && !/[\p{Cc}\p{Cf}/\\]/u.test(value);
}

function pinReference(row: DocumentReference): DocumentReference | null {
	if (!row) return null;
	const { referenceId, recordId, fieldId, fileId, versionId, byteLength, sourceChecksum,
		targetDigest, audience, onHold, retainThrough } = row;
	if (
		![referenceId, recordId, fieldId, fileId, versionId].every(validId) ||
		!Number.isSafeInteger(byteLength) || byteLength < 0 ||
		!validDigest(sourceChecksum) || !validDigest(targetDigest) ||
		typeof onHold !== 'boolean' || (retainThrough !== null && !validDay(retainThrough)) ||
		!Array.isArray(audience) || audience.length === 0
	) return null;

	const readers: readonly string[] = [...audience];
	if (!readers.every(validId) || new Set(readers).size !== readers.length) return null;
	return Object.freeze({
		referenceId, recordId, fieldId, fileId, versionId, byteLength, sourceChecksum,
		targetDigest, audience: Object.freeze(readers), onHold, retainThrough,
	});
}

/** Pin one synthetic host inventory. Multiple records may share a version or digest. */
export function snapshotDocumentManifest(input: DocumentManifest): DocumentManifest | null {
	if (!input || !validId(input.companyId) || !validId(input.receiptId) ||
		!Number.isSafeInteger(input.revision) || input.revision < 1 ||
		!Array.isArray(input.references)) return null;

	const references: DocumentReference[] = [];
	const ids = new Set<string>();
	const bindings = new Set<string>();
	const versions = new Map<string, DocumentReference>();
	const lengths = new Map<string, number>();
	for (const row of input.references) {
		const pin = pinReference(row);
		if (!pin || ids.has(pin.referenceId)) return null;
		const version = `${pin.fileId}:${pin.versionId}`;
		const binding = `${pin.recordId}:${pin.fieldId}:${version}`;
		const prior = versions.get(version);
		const length = lengths.get(pin.targetDigest);
		if (
			bindings.has(binding) ||
			(prior && (prior.targetDigest !== pin.targetDigest || prior.sourceChecksum !== pin.sourceChecksum)) ||
			(length !== undefined && length !== pin.byteLength)
		) return null;
		ids.add(pin.referenceId);
		bindings.add(binding);
		versions.set(version, pin);
		lengths.set(pin.targetDigest, pin.byteLength);
		references.push(pin);
	}
	return Object.freeze({
		companyId: input.companyId,
		revision: input.revision,
		receiptId: input.receiptId,
		references: Object.freeze(references),
	});
}

function current(grant: GrantReceipt, request: DocumentRequest, asOf: string): boolean {
	return !!grant && validId(grant.receiptId) && grant.revision === request.expectedRevision &&
		grant.companyId === request.companyId && grant.actorId === request.actorId &&
		grant.status === 'active' && validDay(grant.expiresOn) && asOf < grant.expiresOn;
}

function canRead(grant: ResourceGrant): boolean {
	return grant.permission === 'read' || grant.permission === 'manage';
}

/** All routes, including a previously issued link, consume fresh observations. */
export function evaluateDocumentBridge(
	input: DocumentManifest,
	request: DocumentRequest,
	rights: DocumentRights,
): DocumentDecision {
	const manifest = snapshotDocumentManifest(input);
	if (!manifest || !request || !rights || !validDay(rights.asOf) ||
		!validId(request.actorId) || request.companyId !== manifest.companyId ||
		request.expectedRevision !== manifest.revision) return denied;

	const pin = manifest.references.find(row => row.referenceId === request.referenceId);
	if (!pin || pin.recordId !== request.recordId || pin.fieldId !== request.fieldId ||
		pin.fileId !== request.fileId || pin.versionId !== request.versionId ||
		!pin.audience.includes(request.actorId)) return denied;

	const { membership, document, file, asOf } = rights;
	if (!current(membership, request, asOf) || !current(document, request, asOf) ||
		!current(file, request, asOf)) return denied;
	if (
		new Set([manifest.receiptId, membership.receiptId, document.receiptId, file.receiptId]).size !== 4 ||
		(membership.role !== 'reader' && membership.role !== 'custodian') ||
		!canRead(document) || !canRead(file) ||
		document.recordId !== pin.recordId || document.fieldId !== pin.fieldId ||
		file.fileId !== pin.fileId || file.versionId !== pin.versionId ||
		file.byteLength !== pin.byteLength || file.targetDigest !== pin.targetDigest ||
		!validName(file.displayName)
	) return denied;

	const { referenceId, fileId, versionId, onHold, retainThrough } = pin;
	const protectedNow = onHold || (retainThrough !== null && asOf <= retainThrough);
	switch (request.operation) {
		case 'direct':
		case 'download':
		case 'search':
		case 'thumbnail':
		case 'old-link':
			return Object.freeze({
				kind: 'visible', route: request.operation, referenceId, fileId, versionId,
				displayName: file.displayName,
			} as const);
		case 'retention':
			return Object.freeze({ kind: 'retention', referenceId, onHold, retainThrough, protected: protectedNow } as const);
		case 'unlink':
			if (protectedNow || membership.role !== 'custodian' ||
				document.permission !== 'manage' || file.permission !== 'manage') return denied;
			return Object.freeze({
				kind: 'propose-unlink', companyId: manifest.companyId, referenceId,
				manifestReceiptId: manifest.receiptId, expectedRevision: manifest.revision,
				deleteBytes: false,
			} as const);
		default:
			return denied;
	}
}
