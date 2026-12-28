import { redactionStatus } from '$lib/pdf/operations';
import type { RedactionEvidence, RedactionStatus } from '$lib/pdf/types';
import type { ViewportDocument } from '$lib/pdfset/wasmViewportBridge';

/** The host supplies the current, session-scoped PdfPageContext.version or clears it. */
export interface PdfAdmissionVersion extends Pick<ViewportDocument, 'admission' | 'signed'> {
	readonly authorized: boolean;
	readonly outerEnvelope?: {
		readonly encrypted: boolean;
		readonly signatureBytesPreserved: boolean;
	};
	readonly copySha256?: string;
	readonly redaction?: RedactionEvidence & {
		readonly visualOnly?: boolean;
		readonly audit?: { readonly copySha256: string };
	};
}

export interface PdfAdmissionState {
	readonly admission: PdfAdmissionVersion['admission'];
	readonly redaction: RedactionStatus;
	readonly envelope: 'preserved' | 'unverified' | null;
	readonly copyGatePassed: boolean;
}

// As in the viewport bridge, never accept inherited or computed evidence.
function dataFields<T extends object>(value: T, ...keys: (keyof T)[]): boolean {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
	const prototype = Object.getPrototypeOf(value);
	if (prototype !== Object.prototype && prototype !== null) return false;
	return keys.every(key => {
		if (!(key in value)) return true;
		const field = Object.getOwnPropertyDescriptor(value, key);
		return field !== undefined && 'value' in field;
	});
}

function checkCopy({ redaction, copySha256 }: PdfAdmissionVersion): RedactionStatus {
	if (!redaction) return 'none';
	if (!dataFields(redaction, 'method', 'visualOnly', 'audit') ||
		(redaction.visualOnly !== undefined && redaction.visualOnly !== false)) {
		return 'rejected_faux_overlay';
	}
	const { audit } = redaction;
	if (audit && !dataFields(audit, 'passed', 'fauxRedactionCount', 'recoverableTextCount', 'copySha256')) {
		return 'rejected_faux_overlay';
	}
	const status = redactionStatus(redaction);
	if (status !== 'verified_zero_text') return status;
	return typeof copySha256 === 'string' && /^[a-f0-9]{64}$/.test(copySha256) &&
		audit?.copySha256 === copySha256 ? status : 'pending_true_burn';
}

/** Presentation only. The server rechecks access and the exact output before saving. */
export function pdfAdmissionState(version?: PdfAdmissionVersion | null): PdfAdmissionState {
	if (!version ||
		!dataFields(version, 'authorized', 'admission', 'signed', 'outerEnvelope', 'redaction', 'copySha256') ||
		version.authorized !== true || typeof version.signed !== 'boolean' ||
		(version.admission !== 'SafeEditable' && version.admission !== 'ReadOnly') ||
		(!version.signed && version.outerEnvelope !== undefined)) {
		return { admission: 'Rejected', redaction: 'none', envelope: null, copyGatePassed: false };
	}

	const { signed, outerEnvelope } = version;
	const admission = signed ? 'ReadOnly' : version.admission;
	const preserved = outerEnvelope && dataFields(outerEnvelope, 'encrypted', 'signatureBytesPreserved') &&
		outerEnvelope.encrypted === true && outerEnvelope.signatureBytesPreserved === true;
	const redaction = checkCopy(version);
	return {
		admission,
		redaction,
		envelope: signed ? (preserved ? 'preserved' : 'unverified') : null,
		copyGatePassed: admission === 'SafeEditable' && redaction === 'verified_zero_text'
	};
}
