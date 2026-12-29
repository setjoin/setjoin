/** W20 (#910). Synthetic Stage-0 review only. No operation here grants authority. */
import type {
	IdentityConflictDetail, IdentitySourcePlan, IdentityTransitionDetail, IdentityTransitionPreview,
	IdentityV2Event, IdentityV2Source
} from '../admin/client';
import { hasMissingEntry } from './evidenceBounds';
import { compareInstants, instant } from './evidenceTime';

export const identityStage0 = Object.freeze({
	masterEnabled: false, normalizedReadsEnabled: false, transitionsEnabled: false
});

type Section = 'people' | 'conflicts' | 'sources';

/** Count all loaded matches for the applied query, across pages. */
export function identityList(
	section: Section, filter: string, loaded: number, complete: boolean, canWrite: boolean
) {
	const applied = filter.trim();
	const status = Number.isSafeInteger(loaded) && loaded > 0 ? 'rows'
		: loaded !== 0 || complete !== true ? 'incomplete'
		: applied ? 'no-match' : 'empty';
	return Object.freeze({
		section, applied, status, canClear: !!applied,
		canAdd: section === 'sources' && canWrite === true,
		showSetup: section === 'sources' && canWrite === true && status === 'empty'
	});
}

// UPN and proposed addresses are controlled fixture evidence, not inferred wire fields.
type Principal = Readonly<{ upn: string; email: string }>;
export type DirectoryPerson = Principal & Readonly<{
	userId: string; displayName: string; sourceKey: string;
}>;
export type Directory = Readonly<{ complete: boolean; people: readonly DirectoryPerson[] }>;
type Decision = IdentityConflictDetail['allowedDecisions'][number];
export type Conflict = Principal & Readonly<Pick<IdentityConflictDetail,
	'id' | 'explanation' | 'evidenceDigest' | 'generation' | 'state'
>> & Readonly<{
	section: 'conflicts'; sourceKey: string; candidateId: string | null;
	allowedDecisions: readonly Decision[];
}>;
type Person = DirectoryPerson & Readonly<{
	section: 'people'; subjectFingerprint: string; purposes: readonly string[];
}>;
type Detail = Person | Conflict;

export interface IdentityReview {
	readonly section: Detail['section'];
	readonly id: string;
	readonly status: 'loading' | 'ready' | 'missing' | 'unavailable' | 'failed' | 'rechecking';
	readonly detail: Detail | null;
	readonly opinion: string;
	readonly failure: string | null;
}

/** Capture this frozen instance at dispatch. Back navigation also starts a fresh read. */
export function selectIdentity(section: Detail['section'], id: string): IdentityReview {
	return Object.freeze<IdentityReview>({ section, id, status: 'loading', detail: null, opinion: '', failure: null });
}

export function receiveIdentity(
	current: IdentityReview, request: IdentityReview, reply: Detail | 'missing' | 'unavailable'
): IdentityReview {
	if (current !== request || (current.status !== 'loading' && current.status !== 'rechecking')) {
		return current;
	}
	if (reply === 'missing') {
		return Object.freeze<IdentityReview>({ ...current, status: 'missing', detail: null });
	}
	if (reply === 'unavailable' || reply.section !== current.section || !current.id.trim() ||
		hasMissingEntry(reply.section === 'people' ? reply.purposes : reply.allowedDecisions) ||
		(reply.section === 'people' ? reply.userId : reply.id) !== current.id) {
		return Object.freeze<IdentityReview>({ ...current, status: 'unavailable' });
	}
	const detail = reply.section === 'people'
		? Object.freeze({ ...reply, purposes: Object.freeze([...reply.purposes]) })
		: Object.freeze({ ...reply, allowedDecisions: Object.freeze([...reply.allowedDecisions]) });
	const previous = current.detail;
	const sameEvidence = previous?.section === 'conflicts' && detail.section === 'conflicts' &&
		previous.sourceKey === detail.sourceKey && previous.evidenceDigest === detail.evidenceDigest &&
		previous.candidateId === detail.candidateId && previous.upn === detail.upn &&
		previous.email === detail.email;
	return Object.freeze<IdentityReview>({
		...current, status: 'ready', detail, failure: null, opinion: sameEvidence ? current.opinion : ''
	});
}

export function editOpinion(current: IdentityReview, opinion: string): IdentityReview {
	return current.status === 'ready' && current.detail?.section === 'conflicts'
		? Object.freeze({ ...current, opinion }) : current;
}

export function decisionFailed(
	current: IdentityReview, submitted: IdentityReview, failure: string
): IdentityReview {
	if (current !== submitted || current.status !== 'ready' || current.detail?.section !== 'conflicts') {
		return current;
	}
	return Object.freeze<IdentityReview>({ ...current, status: 'failed', failure });
}

export function retryIdentityRead(current: IdentityReview): IdentityReview {
	if (current.status !== 'unavailable' && current.status !== 'failed') return current;
	return Object.freeze<IdentityReview>({ ...current, status: current.detail ? 'rechecking' : 'loading' });
}

type MergeApproval = Readonly<{
	review: IdentityReview; personId: string; approved: boolean;
}>;

function normalized(value: string) {
	return value.trim().toLowerCase();
}

/** Never choose the first matching row. A link needs a reviewed, unique target. */
export function assessDisposition(
	review: IdentityReview, decision: Decision, canWrite: boolean, directory: Directory,
	approval?: MergeApproval
) {
	const conflict = review.detail;
	if (canWrite !== true) return 'read-only';
	if (review.section !== 'conflicts' || review.status !== 'ready' || conflict?.section !== 'conflicts' ||
		conflict.id !== review.id || conflict.state !== 'pending' || !conflict.generation.trim() ||
		!conflict.sourceKey.trim() || !conflict.evidenceDigest.trim() ||
		!conflict.allowedDecisions.includes(decision)) return 'unconfirmed';
	if (!review.opinion.trim()) return 'reason-required';
	if (decision === 'reject' || decision === 'defer') return 'reviewed';

	const upn = normalized(conflict.upn);
	const email = normalized(conflict.email);
	if (directory.complete !== true || !upn || !email || hasMissingEntry(directory.people)) return 'incomplete-directory';
	const target = decision === 'link' ? conflict.candidateId : null;
	const candidates = directory.people.filter(person => person.userId === target);
	if (decision === 'link' && (!target?.trim() || candidates.length !== 1)) return 'unknown-target';
	// A rename must not hide a collision on the candidate's existing identifiers.
	const [candidate] = candidates;
	const existingUpn = candidate ? normalized(candidate.upn) : upn;
	const existingEmail = candidate ? normalized(candidate.email) : email;
	for (const person of directory.people) {
		if (!person.userId.trim() || !person.upn.trim() || !person.email.trim()) return 'incomplete-directory';
		if (person.userId === target) continue;
		const identifiers = [normalized(person.upn), normalized(person.email)];
		if (identifiers.includes(upn) || identifiers.includes(existingUpn)) return 'duplicate-upn';
		if (identifiers.includes(email) || identifiers.includes(existingEmail)) return 'duplicate-email';
	}
	if (decision === 'link' && (approval?.approved !== true || approval.review !== review ||
		approval.personId !== target)) return 'merge-approval-required';
	return 'reviewed';
}

type Difference = Readonly<{ id: string; local: string | null; directory: string | null }>;

export function bulkReview(direction: 'directory' | 'local', differences: readonly Difference[]) {
	if (hasMissingEntry(differences)) return Object.freeze({ direction, affected: null, rows: Object.freeze([]) });
	const rows = differences.map(({ id, local, directory }) => Object.freeze({
		id, local, directory, proposed: direction === 'directory' ? directory : local
	}));
	return Object.freeze({ direction, affected: rows.length, rows: Object.freeze(rows) });
}

type AuditEvent = Readonly<Pick<IdentityV2Event, 'id' | 'action' | 'userId' | 'occurredAt'>> &
	Readonly<{ result?: string }>;

/** Local filters and export apply only to the loaded events of the applied server query. */
export function auditScope(
	events: readonly AuditEvent[], applied: string, draft: string, action: string, userId: string
) {
	const localAction = action.trim();
	const localPerson = userId.trim();
	const incomplete = hasMissingEntry(events) || events.some(event => !Number.isFinite(instant(event.occurredAt)));
	const rows = (incomplete ? [] : events).filter(event => (!localPerson || event.userId === localPerson) &&
		normalized(event.action).includes(normalized(localAction))
	).map(({ id, action, userId, occurredAt, result }) => Object.freeze({
		id, action, userId, occurredAt, ...(result?.trim() ? { result } : {})
	}));
	return Object.freeze({
		applied: applied.trim(), needsQuery: incomplete || applied.trim() !== draft.trim(), localAction, localPerson,
		loaded: incomplete ? null : events.length, rows: Object.freeze(rows), exportIds: Object.freeze(rows.map(row => row.id))
	});
}

function record(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nonblank(value: unknown): value is string {
	return typeof value === 'string' && value.trim().length > 0;
}

/** A fresh snapshot for every edit or plan attempt, including an edit back to identical text. */
export function sourceEditor(text: string) {
	const invalid = (issue: string) => Object.freeze({ text, issue, sourceKey: null });
	let document: unknown;
	try {
		document = JSON.parse(text);
	} catch {
		return invalid('invalid-json');
	}
	if (!record(document) || document.apiVersion !== 'setjoin.io/v1' ||
		document.kind !== 'IdentitySource') return invalid('apiVersion/kind');
	if (!record(document.metadata) || !nonblank(document.metadata.sourceKey)) {
		return invalid('metadata.sourceKey');
	}
	if (!nonblank(document.metadata.displayName)) return invalid('metadata.displayName');
	if (!record(document.spec) || !nonblank(document.spec.type)) return invalid('spec.type');
	return Object.freeze({ text, issue: null, sourceKey: document.metadata.sourceKey });
}

type Editor = ReturnType<typeof sourceEditor>;
type Plan = Readonly<Pick<IdentitySourcePlan, 'sourceKey' | 'create' | 'currentGeneration'>> &
	Readonly<{ request: Editor }>;

export function sourcePlanReview(editor: Editor, plan: Plan | null, reason: string, canWrite: boolean) {
	const generation = nonblank(plan?.currentGeneration) ? plan.currentGeneration : null;
	const current = plan !== null && editor.issue === null && plan.request === editor &&
		editor.sourceKey === plan.sourceKey && (plan.create === true || (plan.create === false && generation !== null));
	return Object.freeze({
		current, canSave: canWrite === true && current && nonblank(reason),
		generation: current ? generation : null
	});
}

type Source = Readonly<Pick<IdentityV2Source, 'sourceKey' | 'displayName' | 'generation' | 'state'>>;

export function retirementReview(source: Source, impact: string, recovery: string) {
	const { sourceKey, displayName, generation, state } = source;
	return Object.freeze({ sourceKey, displayName, generation, state, impact, recovery });
}

/** Cancellation discards the review. Pause and resume never count as retirement confirmation. */
export function retirementConfirmed(
	current: Source, review: ReturnType<typeof retirementReview> | null,
	confirmation: 'cancel' | 'pause' | 'resume' | 'retire', reason: string, canWrite: boolean
) {
	return canWrite === true && confirmation === 'retire' && review !== null &&
		[reason, review.sourceKey, review.generation, review.displayName, review.impact, review.recovery]
			.every(nonblank) &&
		['draft', 'validated', 'paused'].includes(current.state) && review.state === current.state &&
		review.sourceKey === current.sourceKey && review.generation === current.generation &&
		review.displayName === current.displayName;
}

/** Only select from visible people. Each change or new attempt replaces the request snapshot. */
export function transitionInput(
	visible: readonly DirectoryPerson[], userId: string, reason: string,
	target: Readonly<{ sourceKey: string; linkId: string }> | null = null
) {
	if (hasMissingEntry(visible)) return null;
	const matches = visible.filter(person => person.userId === userId);
	const person = matches.length === 1 ? matches[0] : undefined;
	const to = target?.sourceKey ?? 'local';
	if (!person || !nonblank(userId) || !nonblank(person.sourceKey) || !nonblank(reason) ||
		to === person.sourceKey || (target && (!nonblank(target.sourceKey) || !nonblank(target.linkId)))) return null;
	return Object.freeze({
		userId, displayName: person.displayName, reason, from: person.sourceKey,
		to, targetLinkId: target?.linkId ?? null
	});
}

type TransitionInput = ReturnType<typeof transitionInput>;
export type Preview = Readonly<Pick<IdentityTransitionPreview,
	'transitionId' | 'transitionGeneration' | 'previewDigest' | 'previewExpiresAt' | 'state'
>> & Readonly<{
	request: NonNullable<TransitionInput>; impact: string; targetLinkId: string | null;
}>;
type Recheck = Readonly<Pick<IdentityTransitionDetail,
	'transitionId' | 'transitionGeneration' | 'previewDigest' | 'personId' | 'state'
>>;
type Handoff = 'blocked' | 'pending' | Readonly<{
	preview: Preview; live: Recheck; completed: boolean; invalidated: boolean;
	consumed: boolean; replayed: boolean; expiresAt: string;
}>;

function isFutureUtc(value: string, now: number) {
	return typeof value === 'string' && value.endsWith('Z') && compareInstants(value, now) > 0;
}

/** A return from the browser alone cannot authorize a transition request. */
export function transitionReview(
	input: TransitionInput, preview: Preview | null, handoff: Handoff, canWrite: boolean, now: number
) {
	if (canWrite !== true) return 'read-only';
	if (!input || !preview || preview.request !== input || preview.state !== 'previewed' ||
		preview.targetLinkId !== input.targetLinkId || !Number.isSafeInteger(now) ||
		!isFutureUtc(preview.previewExpiresAt, now) ||
		![preview.transitionId, preview.transitionGeneration, preview.previewDigest, preview.impact]
			.every(nonblank)) return 'preview-required';
	if (handoff === 'blocked') return 'open-verification-manually';
	if (handoff === 'pending' || handoff.preview !== preview || handoff.completed !== true ||
		handoff.invalidated !== false || handoff.consumed !== false || handoff.replayed !== false ||
		!isFutureUtc(handoff.expiresAt, now)) return 'verification-required';
	const { live } = handoff;
	if (live.personId !== input.userId || live.transitionId !== preview.transitionId ||
		live.transitionGeneration !== preview.transitionGeneration ||
		live.previewDigest !== preview.previewDigest || live.state !== 'previewed') return 'recheck-failed';
	return 'reviewed';
}
