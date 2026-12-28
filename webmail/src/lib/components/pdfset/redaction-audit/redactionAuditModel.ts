import { redactionStatus } from '$lib/pdf/operations';
import type { RedactionEvidence } from '$lib/pdf/types';

type CompletedAudit = NonNullable<RedactionEvidence['audit']> & {
	readonly status: 'completed';
	readonly method: RedactionEvidence['method'];
	readonly visualOnly?: boolean;
};

export type RedactionAudit = { readonly revision: string } & (
	| { readonly status: 'in_progress' | 'errored' }
	| CompletedAudit
);

export interface RedactionAuditInput {
	/** The host must change this identifier whenever the proposed copy changes. */
	readonly currentRevision: string;
	readonly audit?: RedactionAudit | null;
}

export type RedactionAuditDecision =
	| { canSave: true; status: 'verified'; revision: string }
	| {
		canSave: false;
		status: 'missing' | 'errored' | 'in_progress' | 'stale' | 'invalid' | 'faux' | 'rejected';
	};

// Like the PDF admission badge, only accept data fields from a plain receipt.
function hasFields<T extends object>(receipt: T, ...keys: (keyof T)[]): boolean {
	if (typeof receipt !== 'object' || Array.isArray(receipt)) return false;
	const prototype = Object.getPrototypeOf(receipt);
	if (prototype !== Object.prototype && prototype !== null) return false;
	return keys.every(key => {
		const field = Object.getOwnPropertyDescriptor(receipt, key);
		return field !== undefined && 'value' in field;
	});
}

/** UI gate only. The server must verify permission and the exact output bytes on save. */
export function redactionAuditModel({
	currentRevision, audit
}: RedactionAuditInput): RedactionAuditDecision {
	if (audit == null) return { canSave: false, status: 'missing' };
	if (!hasFields(audit, 'status', 'revision') || typeof currentRevision !== 'string'
		|| !currentRevision.trim()) {
		return { canSave: false, status: 'invalid' };
	}
	if (audit.revision !== currentRevision) return { canSave: false, status: 'stale' };
	if (audit.status === 'errored' || audit.status === 'in_progress') {
		return { canSave: false, status: audit.status };
	}
	if (audit.status !== 'completed'
		|| !hasFields(audit, 'method', 'passed', 'fauxRedactionCount', 'recoverableTextCount')
		|| ('visualOnly' in audit && !hasFields(audit, 'visualOnly'))) {
		return { canSave: false, status: 'invalid' };
	}

	const { fauxRedactionCount, recoverableTextCount } = audit;
	if (!Number.isSafeInteger(fauxRedactionCount) || fauxRedactionCount < 0
		|| !Number.isSafeInteger(recoverableTextCount) || recoverableTextCount < 0) {
		return { canSave: false, status: 'invalid' };
	}
	if (fauxRedactionCount > 0) return { canSave: false, status: 'faux' };
	if ((audit.visualOnly !== undefined && audit.visualOnly !== false)
		|| redactionStatus({ method: audit.method, audit }) !== 'verified_zero_text') {
		return { canSave: false, status: 'rejected' };
	}
	return { canSave: true, status: 'verified', revision: currentRevision };
}
