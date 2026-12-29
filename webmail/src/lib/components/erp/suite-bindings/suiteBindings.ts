import { untrack } from 'svelte';
import { SvelteDate, SvelteMap } from 'svelte/reactivity';

// ERP-02 (#1936). These are presentation inputs from the host, never grants issued by the UI.
export const suiteApps = ['MailSet', 'DriveSet', 'Calendar', 'PdfSet', 'Approvals', 'Chat'] as const;
export type SuiteApp = (typeof suiteApps)[number];

interface RecordScope {
	readonly tenantId: string;
	readonly companyId: string;
	readonly recordId: string;
}

interface GrantedRecord extends RecordScope {
	readonly access: 'granted';
	readonly canManage?: boolean;
}

export type ErpRecord = GrantedRecord | { readonly access: 'revoked' };

interface SuiteItem {
	readonly app: SuiteApp;
	readonly itemId: string;
}

export type SuiteReference = (RecordScope & SuiteItem & {
	readonly access: 'granted';
	/** The authorized display text, such as a subject or filename. */
	readonly label: string;
	readonly updatedAt: string;
	/** False indicates an available item the host offers for linking. */
	readonly linked: boolean;
}) | (Partial<SuiteItem> & { readonly access: 'revoked' });

export interface BindingChange extends SuiteItem {
	readonly recordId: string;
	readonly action: 'link' | 'unlink';
}

const tombstone = Object.freeze({ kind: 'tombstone' } as const);
export interface VisibleReference extends SuiteItem {
	readonly kind: 'visible';
	readonly label: string;
	readonly updatedAt: string;
	readonly linked: boolean;
}

type BindingView =
	| { kind: 'off' }
	| { kind: 'unavailable' }
	| {
			kind: 'ready';
			canManage: boolean;
			rows: readonly (VisibleReference | typeof tombstone)[];
	  };

function validId(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && !/[\s\p{Cc}\p{Cf}]/u.test(value);
}

function validUtc(value: unknown): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(value)) {
		return false;
	}
	// HTML time elements require a positive year, even though ISO permits year zero.
	if (value.startsWith('0000-')) return false;
	const date = new SvelteDate(value);
	// Date accepts rollover (for example, February 30 or hour 24).
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 19) === value.slice(0, 19);
}

/** Project the current snapshot synchronously. Never spread source objects into the view. */
export function validateSuiteBindings(
	enabled: boolean,
	record: ErpRecord | null,
	references: readonly SuiteReference[],
): BindingView {
	if (enabled !== true) return { kind: 'off' };
	if (
		record?.access !== 'granted' || !validId(record.tenantId) ||
		!validId(record.companyId) || !validId(record.recordId) || !Array.isArray(references)
	) return { kind: 'unavailable' };

	return { kind: 'ready', canManage: record.canManage === true, rows: projectRows(record, references) };
}

function projectRows(record: GrantedRecord, references: readonly SuiteReference[]) {
	// Resolve conflicts before reading display fields, even if the revoked copy comes last.
	const counts = new SvelteMap<string, number>();
	const keys = Array.from(references, ref => {
		if (!ref?.app || !suiteApps.includes(ref.app) || !validId(ref.itemId)) return null;
		const key = `${ref.app}:${ref.itemId}`;
		// Track the host fields above, but keep temporary counter updates out of the derivation.
		untrack(() => counts.set(key, (counts.get(key) ?? 0) + 1));
		return key;
	});

	return keys.map((key, index): VisibleReference | typeof tombstone => {
		if (key === null || counts.get(key) !== 1) return tombstone;
		const ref = references[index];
		if (
			ref.access !== 'granted' || ref.tenantId !== record.tenantId ||
			ref.companyId !== record.companyId || ref.recordId !== record.recordId ||
			typeof ref.linked !== 'boolean' || typeof ref.label !== 'string' ||
			!ref.label.trim() || !validUtc(ref.updatedAt)
		) return tombstone;

		return {
			kind: 'visible', app: ref.app, itemId: ref.itemId,
			label: ref.label, updatedAt: ref.updatedAt, linked: ref.linked,
		};
	});
}
