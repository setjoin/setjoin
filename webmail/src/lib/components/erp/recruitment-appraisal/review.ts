// ARCH-049 preview only. CompanyTx supplies already authorized, viewer-specific rows.
// These checks limit presentation. The server must recheck access and revision on use.
import { SvelteDate, SvelteSet } from 'svelte/reactivity';

type Role = 'recruiter' | 'interviewer' | 'manager' | 'employee';
type Capability = Role | 'changeStage' | 'giveFeedback';
export type Audience = 'private' | 'recruiters' | 'hiringTeam' | 'managers' | 'shared';
export type Tombstone = { access: 'revoked' };

interface Binding {
	tenantId: string;
	companyId: string;
	viewerId: string;
}

export type ReviewScope = Binding & {
	access: 'granted';
	capabilities: readonly Capability[];
};

const pipeline = {
	applied: ['screening', 'declined'],
	screening: ['interview', 'declined'],
	interview: ['offer', 'declined'],
	offer: ['hired', 'declined'],
	hired: [],
	declined: []
} as const;

const appraisal = {
	selfReview: ['managerReview'],
	managerReview: ['completed'],
	completed: []
} as const;

type CandidateStage = keyof typeof pipeline;
type AppraisalStage = keyof typeof appraisal;
export type Stage = CandidateStage | AppraisalStage;

const audiences: Record<Role, readonly Audience[]> = {
	recruiter: ['private', 'recruiters', 'hiringTeam'],
	interviewer: ['private', 'hiringTeam'],
	manager: ['private', 'managers', 'shared'],
	employee: ['private', 'shared']
};

export type Feedback = Tombstone | {
	access: 'granted';
	authorId: string;
	audience: Audience;
	text: string;
};

export type ReviewRecord = Binding & {
	access: 'granted';
	id: string;
	revision: number;
	name: string;
	dueDate: string;
	feedback: readonly Feedback[];
} & (
	| { kind: 'candidate'; role: 'recruiter' | 'interviewer'; position: string; stage: CandidateStage }
	| { kind: 'appraisal'; role: 'manager' | 'employee'; employeeId: string; cycle: string; stage: AppraisalStage }
);

export interface PreviewInput {
	enabled?: boolean;
	scope?: ReviewScope | Tombstone | null;
	records?: readonly (ReviewRecord | Tombstone)[];
}

interface Target {
	kind: ReviewRecord['kind'];
	id: string;
	revision: number;
}

export interface ReviewRow extends Target {
	key: string;
	name: string;
	detail: string;
	dueDate: string;
	stage: Stage;
	nextStages: readonly Stage[];
	feedback: { audience: Audience; text: string }[];
	feedbackRevoked: boolean;
	audiences: readonly Audience[];
}

export interface ReviewIntent extends Target {
	nextStage?: Stage;
	feedback?: { audience: Audience; text: string };
}

export const feedbackLimit = 2000;

function present(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

function validDate(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) return false;
	const time = Date.parse(value + 'T00:00:00Z');
	return Number.isFinite(time) && new SvelteDate(time).toISOString().slice(0, 10) === value;
}

export function scopeKey({ enabled, scope }: PreviewInput): string {
	if (enabled !== true || scope?.access !== 'granted' || !present(scope.tenantId) ||
		!present(scope.companyId) || !present(scope.viewerId) ||
		!Array.isArray(scope.capabilities) || !scope.capabilities.every(present)) return '';
	const grants = [...new SvelteSet(scope.capabilities)].sort();
	return JSON.stringify([scope.tenantId, scope.companyId, scope.viewerId, grants]);
}

function projectRow(scope: ReviewScope, binding: string, row: ReviewRecord): ReviewRow | null {
	if (!scope.capabilities.includes(row.role) || typeof row.stage !== 'string' ||
		!present(row.name) || !validDate(row.dueDate) ||
		!Number.isSafeInteger(row.revision) || row.revision < 0) return null;

	let detail: string;
	let next: readonly Stage[];
	let canAdvance: boolean;
	if (row.kind === 'candidate') {
		if ((row.role !== 'recruiter' && row.role !== 'interviewer') ||
			!Object.hasOwn(pipeline, row.stage)) return null;
		detail = row.position;
		next = pipeline[row.stage];
		canAdvance = row.role === 'recruiter';
	} else if (row.kind === 'appraisal') {
		if ((row.role !== 'manager' && row.role !== 'employee') ||
			!Object.hasOwn(appraisal, row.stage) || !present(row.employeeId) ||
			(row.role === 'employee') !== (row.employeeId === scope.viewerId)) return null;
		detail = row.cycle;
		next = appraisal[row.stage];
		canAdvance = row.role === 'employee' ? row.stage === 'selfReview' : row.stage === 'managerReview';
	} else {
		return null;
	}
	if (!present(detail) || !Array.isArray(row.feedback)) return null;

	const allowed = audiences[row.role];
	const feedback: ReviewRow['feedback'] = [];
	let feedbackRevoked = false;
	for (const note of row.feedback) {
		if (note?.access !== 'granted') {
			feedbackRevoked = true;
			continue;
		}
		if (!allowed.includes(note.audience)) continue;
		if (note.audience === 'private' && note.authorId !== scope.viewerId) continue;
		if (present(note.text)) feedback.push({ audience: note.audience, text: note.text });
	}

	return {
		key: JSON.stringify([binding, row.kind, row.id, row.revision, row.role, row.stage,
			row.kind === 'appraisal' ? row.employeeId : null, feedbackRevoked]),
		kind: row.kind, id: row.id, revision: row.revision,
		name: row.name, detail, dueDate: row.dueDate, stage: row.stage,
		nextStages: canAdvance && scope.capabilities.includes('changeStage') ? [...next] : [],
		feedback, feedbackRevoked,
		audiences: next.length && scope.capabilities.includes('giveFeedback') ? [...allowed] : []
	};
}

export function projectReviews({ enabled, scope, records = [] }: PreviewInput) {
	const rows: ReviewRow[] = [];
	if (enabled !== true) return { rows, revoked: false };
	const binding = scopeKey({ enabled, scope });
	if (!binding || scope?.access !== 'granted' || !Array.isArray(records)) return { rows, revoked: true };

	// A tombstone has no identifying fields. Collapse them without revealing counts or positions.
	let revoked = false;
	const targets = new SvelteSet<string>();
	for (const record of records) {
		if (record?.access !== 'granted') {
			revoked = true;
			continue;
		}
		if (record.tenantId !== scope.tenantId || record.companyId !== scope.companyId ||
			record.viewerId !== scope.viewerId || !present(record.id) ||
			(record.kind !== 'candidate' && record.kind !== 'appraisal')) continue;
		// A conflicting assignment must invalidate the target even if its role is now inaccessible.
		const target = JSON.stringify([record.kind, record.id]);
		if (targets.has(target)) return { rows: [], revoked: true };
		targets.add(target);
		const row = projectRow(scope, binding, record);
		if (row) rows.push(row);
	}
	return { rows, revoked };
}

export interface ReviewDraft {
	key: string;
	nextStage: string;
	audience: string;
	text: string;
}

export type ReviewError = 'unavailable' | 'invalidStage' | 'invalidAudience' | 'tooLong' | 'noChange';

type Validation =
	| { ok: false; error: ReviewError }
	| { ok: true; intent: ReviewIntent };

export function validateReview(input: PreviewInput, draft: ReviewDraft): Validation {
	const row = projectReviews(input).rows.find((item) => item.key === draft.key);
	if (!row) return { ok: false, error: 'unavailable' };

	// Construct an allowlisted proposal. Never forward the snapshot, identity or existing notes.
	const intent: ReviewIntent = { kind: row.kind, id: row.id, revision: row.revision };
	if (draft.nextStage !== '') {
		const stage = row.nextStages.find((value) => value === draft.nextStage);
		if (!stage) return { ok: false, error: 'invalidStage' };
		intent.nextStage = stage;
	}
	if (draft.text.length > feedbackLimit) return { ok: false, error: 'tooLong' };
	const text = draft.text.trim();
	if (text) {
		const audience = row.audiences.find((value) => value === draft.audience);
		if (!audience) return { ok: false, error: 'invalidAudience' };
		intent.feedback = { audience, text };
	}
	if (!intent.feedback && !intent.nextStage) return { ok: false, error: 'noChange' };
	return { ok: true, intent };
}
