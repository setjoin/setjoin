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
function dataFields<T extends object, K extends keyof T>(value: T, ...keys: K[]): Pick<T, K> | null {
	try {
		if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
		const prototype = Object.getPrototypeOf(value);
		if (prototype !== Object.prototype && prototype !== null) return null;
		const snapshot = Object.create(null) as Pick<T, K>;
		for (const key of keys) {
			const present = key in value;
			const field = Object.getOwnPropertyDescriptor(value, key);
			if (!present && !field) continue;
			if (!present || !field || !('value' in field)) return null;
			snapshot[key] = field.value;
		}
		return snapshot;
	} catch {
		return null;
	}
}

function checkCopy({ redaction: evidence, copySha256 }: PdfAdmissionVersion): RedactionStatus {
	if (!evidence) return 'none';
	const redaction = dataFields(evidence, 'method', 'visualOnly', 'audit');
	if (!redaction ||
		(redaction.visualOnly !== undefined && redaction.visualOnly !== false)) {
		return 'rejected_faux_overlay';
	}
	const audit = redaction.audit && dataFields(redaction.audit, 'passed', 'fauxRedactionCount', 'recoverableTextCount', 'copySha256');
	if (audit === null) return 'rejected_faux_overlay';
	const status = redactionStatus({ ...redaction, audit });
	if (status !== 'verified_zero_text') return status;
	return typeof copySha256 === 'string' && /^[a-f0-9]{64}$/.test(copySha256) &&
		audit?.copySha256 === copySha256 ? status : 'pending_true_burn';
}

/** Presentation only. The server rechecks access and the exact output before saving. */
export function pdfAdmissionState(input?: PdfAdmissionVersion | null): PdfAdmissionState {
	const version = input && dataFields(input, 'authorized', 'admission', 'signed', 'outerEnvelope', 'redaction', 'copySha256');
	if (!version || version.authorized !== true || typeof version.signed !== 'boolean' ||
		(version.admission !== 'SafeEditable' && version.admission !== 'ReadOnly') ||
		(!version.signed && version.outerEnvelope !== undefined)) {
		return { admission: 'Rejected', redaction: 'none', envelope: null, copyGatePassed: false };
	}

	const { signed, outerEnvelope } = version;
	const admission = signed ? 'ReadOnly' : version.admission;
	const envelope = outerEnvelope && dataFields(outerEnvelope, 'encrypted', 'signatureBytesPreserved');
	const preserved = envelope?.encrypted === true && envelope.signatureBytesPreserved === true;
	const redaction = checkCopy(version);
	return {
		admission,
		redaction,
		envelope: signed ? (preserved ? 'preserved' : 'unverified') : null,
		copyGatePassed: admission === 'SafeEditable' && redaction === 'verified_zero_text'
	};
}
