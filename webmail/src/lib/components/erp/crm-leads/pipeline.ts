import { SvelteDate } from 'svelte/reactivity';

// Local preview only. CompanyTx and Calendar permissions remain server-owned.
export interface CompanyScope {
	readonly tenantId: string;
	readonly companyId: string;
	readonly userId: number;
	readonly authGeneration: number;
	readonly capabilityGeneration: number;
}

export const stages = ['new', 'qualified', 'proposal', 'won', 'lost'] as const;
export type Stage = (typeof stages)[number];
type Kind = 'lead' | 'opportunity';

type Revoked = { readonly access: 'revoked' };

interface ActiveItem extends CompanyScope {
	readonly access: 'active';
	readonly title: string;
}

export type PipelineRecord = Revoked | (ActiveItem & {
	readonly id: string;
	readonly kind: Kind;
	readonly stage: Stage;
});

export type CalendarFollowUp = Revoked | (ActiveItem & {
	readonly recordId: string;
	readonly calendarId: string;
	readonly eventId: string;
	readonly startsAt: string;
});

export interface PipelineInput {
	readonly enabled?: boolean;
	/** Active company from the authenticated session, independent of the record. */
	readonly scope?: CompanyScope | null;
	readonly record?: PipelineRecord | null;
	readonly followUp?: CalendarFollowUp | null;
}

type Binding =
	| { state: 'none' | 'unavailable' }
	| { state: 'linked'; title: string; startsAt: string };

type Preview =
	| { state: 'disabled' }
	| { state: 'unavailable' }
	| { state: 'ready'; title: string; kind: Kind; stage: Stage; followUp: Binding };

function validId(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value.trim() === value;
}

function isStage(value: string): value is Stage {
	return stages.some(stage => stage === value);
}

function validScope(scope: CompanyScope): boolean {
	return validId(scope.tenantId) && validId(scope.companyId) &&
		Number.isSafeInteger(scope.userId) && scope.userId > 0 &&
		Number.isSafeInteger(scope.authGeneration) && scope.authGeneration >= 0 &&
		Number.isSafeInteger(scope.capabilityGeneration) && scope.capabilityGeneration >= 0;
}

function visible(scope: CompanyScope, item: ActiveItem): boolean {
	return item.tenantId === scope.tenantId && item.companyId === scope.companyId &&
		item.userId === scope.userId && item.authGeneration === scope.authGeneration &&
		item.capabilityGeneration === scope.capabilityGeneration &&
		typeof item.title === 'string' && item.title.trim().length > 0;
}

// Reject local timestamps and impossible dates that Date.parse would roll forward.
function validUtc(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value)) {
		return false;
	}
	// HTML <time> requires a positive year even though ECMAScript accepts year zero.
	if (value.startsWith('0000-')) return false;
	const ms = Date.parse(value);
	const canonical = value.includes('.') ? value : value.slice(0, -1) + '.000Z';
	return Number.isFinite(ms) && new SvelteDate(ms).toISOString() === canonical;
}

function previewBinding(
	scope: CompanyScope,
	recordId: string,
	event: CalendarFollowUp | null | undefined
): Binding {
	if (event == null) return { state: 'none' };
	if (event.access !== 'active' || !visible(scope, event) || event.recordId !== recordId ||
		!validId(event.calendarId) || !validId(event.eventId) || !validUtc(event.startsAt)) {
		return { state: 'unavailable' };
	}
	return { state: 'linked', title: event.title, startsAt: event.startsAt };
}

export function validatePipeline(input: PipelineInput): Preview {
	if (input.enabled !== true) return { state: 'disabled' };
	const { scope, record } = input;
	if (!scope || !validScope(scope) || record?.access !== 'active' ||
		!visible(scope, record) || !validId(record.id)) {
		return { state: 'unavailable' };
	}

	const { kind, stage, title } = record;
	const validKind = kind === 'lead'
		? stage === 'new' || stage === 'lost'
		: kind === 'opportunity' && stage !== 'new';
	if (!isStage(stage) || !validKind) {
		return { state: 'unavailable' };
	}

	return {
		state: 'ready', kind, stage, title,
		followUp: previewBinding(scope, record.id, input.followUp)
	};
}

const next = { new: 'qualified', qualified: 'proposal', proposal: 'won' } as const;

type Change =
	| { state: 'unavailable' | 'closed' | 'unchanged' }
	| { state: 'invalid'; expected: Stage }
	| { state: 'valid'; target: Stage };

/** Qualification converts a lead. Either kind can be lost, and both outcomes are final. */
export function validateStageChange(from: string, target: string): Change {
	if (!isStage(from)) return { state: 'unavailable' };
	if (from === 'won' || from === 'lost') return { state: 'closed' };
	if (target === from) return { state: 'unchanged' };
	const expected = next[from];
	if (target === 'lost' || target === expected) return { state: 'valid', target };
	return { state: 'invalid', expected };
}
