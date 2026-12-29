// G21 Stage 0. Synthetic observations only. No client decision grants live access.
import { SvelteDate, SvelteSet } from 'svelte/reactivity';

interface Channel {
	readonly tenantId: number;
	readonly channelId: number;
}

export interface Membership extends Channel {
	readonly userId: number;
	readonly joinedOn: string;
	readonly leftOn: string | null;
}

export interface MemberMessage extends Channel {
	readonly sentOn: string;
	/** Ordinary timeline state, even when a separate evidentiary copy exists. */
	readonly visibility: 'visible' | 'deleted' | 'expired';
}

function validId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function sameChannel(a: Channel, b: Channel): boolean {
	return validId(a.tenantId) && validId(a.channelId)
		&& a.tenantId === b.tenantId && a.channelId === b.channelId;
}

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
	const date = new SvelteDate(day);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

/** Both current access and coverage at send time are required. Intervals are [join, leave). */
export function canReadMemberHistory(
	message: MemberMessage, userId: number, history: readonly Membership[], asOf: string,
): boolean {
	if (!validId(userId) || message.visibility !== 'visible' || !validDay(asOf)
		|| !validDay(message.sentOn) || message.sentOn > asOf) return false;

	const covers = (day: string) => history.some((period) =>
		period.userId === userId && sameChannel(message, period)
		&& validDay(period.joinedOn) && period.joinedOn <= day
		&& (period.leftOn === null || (validDay(period.leftOn) && day < period.leftOn)));
	return covers(asOf) && covers(message.sentOn);
}

/** One resolved record. Coverage includes custodian and channel holds even after departure.
 * Revision identifies the whole observation, including policy, holds and preservation. */
interface Target extends Channel {
	readonly recordId: number;
	readonly revision: number;
}

export interface PolicySnapshot extends Target {
	readonly asOf: string;
	readonly retainUntil: string | null;
	readonly expireOn: string | null;
	readonly affectedUserIds: readonly number[];
	readonly preservation: 'verified' | 'pending' | 'failed';
	readonly holds: readonly {
		readonly caseId: number;
		readonly state: 'active' | 'released';
		readonly subjectIds: readonly number[];
	}[];
}

function validIds(ids: readonly number[]): boolean {
	if (!Array.isArray(ids)) return false;
	for (const id of ids) if (!validId(id)) return false;
	return true;
}

function validSnapshot(snapshot: PolicySnapshot): boolean {
	// Missing coverage cannot establish that a hold was released.
	if (!Array.isArray(snapshot.holds)) return false;
	for (const hold of snapshot.holds) {
		if (!hold || !validId(hold.caseId) || (hold.state !== 'active' && hold.state !== 'released')
			|| !validIds(hold.subjectIds)) return false;
	}
	return validId(snapshot.tenantId) && validId(snapshot.channelId)
		&& validId(snapshot.recordId) && validId(snapshot.revision)
		&& validDay(snapshot.asOf)
		&& (snapshot.retainUntil === null || validDay(snapshot.retainUntil))
		&& (snapshot.expireOn === null || validDay(snapshot.expireOn))
		&& validIds(snapshot.affectedUserIds);
}

/** Internal lifecycle preview. Never include these outcomes in a member projection. */
export function retentionDisposition(snapshot: PolicySnapshot) {
	if (!validSnapshot(snapshot) || snapshot.preservation !== 'verified') return 'stop';
	if (snapshot.holds.some((hold) => hold.state === 'active')) return 'hold';
	if (snapshot.retainUntil !== null && snapshot.asOf < snapshot.retainUntil) return 'retain';
	if (snapshot.expireOn !== null && snapshot.asOf >= snapshot.expireOn) return 'auto-expire';
	return 'keep';
}

/** One slot per expected source record. A missing receipt stops the entire batch. */
export function canMigrate(records: readonly (PolicySnapshot | null)[]): boolean {
	for (const record of records) {
		if (!record || retentionDisposition(record) === 'stop') return false;
	}
	return records.length > 0;
}

type ReportField = 'channelId' | 'affectedUserIds' | 'retainUntil' | 'expireOn' | 'caseId' | 'holdState';

export type PolicyRequest =
	| { readonly action: 'retain' | 'delete'; readonly caseId: null }
	| { readonly action: 'investigate' | 'release-hold' | 'export'; readonly caseId: number };

export interface PolicyActor extends Channel {
	readonly userId: number;
	readonly permissions: readonly (PolicyRequest['action'] | 'review')[];
	readonly caseIds: readonly number[];
	readonly reportFields: readonly ReportField[];
}

export interface PolicyReview extends Target {
	readonly requesterId: number;
	readonly request: PolicyRequest;
	readonly reviewer: PolicyActor;
	readonly decision: 'approved' | 'rejected' | 'pending';
}

function inScope(snapshot: PolicySnapshot, actor: PolicyActor): boolean {
	return validId(actor.userId) && sameChannel(snapshot, actor) && Array.isArray(actor.permissions);
}

function assignedCase(snapshot: PolicySnapshot, actor: PolicyActor, caseId: number) {
	if (!validId(caseId) || !Array.isArray(actor.caseIds) || !actor.caseIds.includes(caseId)) return undefined;
	const coverage = snapshot.holds.filter((hold) => hold.caseId === caseId);
	if (coverage.some((hold) => hold.subjectIds.includes(actor.userId))) return undefined;
	return coverage.find((hold) => hold.state === 'active');
}

/** A reviewer can inspect assigned metadata without gaining investigation or export rights. */
export function policyReport(snapshot: PolicySnapshot, actor: PolicyActor, caseId: number | null) {
	if (!inScope(snapshot, actor) || !validSnapshot(snapshot) || !Array.isArray(actor.reportFields)) return null;
	const fields = actor.reportFields;
	if (caseId === null) {
		if (!actor.permissions.includes('retain') && !actor.permissions.includes('delete')) return null;
		return Object.freeze({
			...(fields.includes('channelId') && { channelId: snapshot.channelId }),
			...(fields.includes('affectedUserIds') && {
				affectedUserIds: Object.freeze([...new SvelteSet(snapshot.affectedUserIds)]),
			}),
			...(fields.includes('retainUntil') && { retainUntil: snapshot.retainUntil }),
			...(fields.includes('expireOn') && { expireOn: snapshot.expireOn }),
		});
	}
	if (!actor.permissions.includes('investigate') && !actor.permissions.includes('review')) return null;
	const hold = assignedCase(snapshot, actor, caseId);
	if (!hold) return null;
	return Object.freeze({
		...(fields.includes('channelId') && { channelId: snapshot.channelId }),
		...(fields.includes('caseId') && { caseId: hold.caseId }),
		...(fields.includes('holdState') && { holdState: hold.state }),
	});
}

/** Privileged preflight only. Releasing one hold never implies permission to purge. */
export function previewPolicyAction(
	snapshot: PolicySnapshot, actor: PolicyActor, request: PolicyRequest, review?: PolicyReview,
) {
	const { action, caseId } = request;
	if (!inScope(snapshot, actor) || !actor.permissions.includes(action)
		|| !validSnapshot(snapshot)) return 'denied';
	if (action === 'retain' || action === 'delete') {
		if (caseId !== null) return 'denied';
	} else if (caseId === null || !assignedCase(snapshot, actor, caseId)) return 'denied';
	if (action === 'investigate') return 'allowed';
	if (action === 'delete') {
		const disposition = retentionDisposition(snapshot);
		if (disposition !== 'keep' && disposition !== 'auto-expire') return 'denied';
	}
	if (!review) return 'needs-review';
	const { reviewer } = review;
	if (!sameChannel(snapshot, review) || review.recordId !== snapshot.recordId
		|| review.revision !== snapshot.revision || review.requesterId !== actor.userId
		|| review.request.action !== action || review.request.caseId !== caseId
		|| !inScope(snapshot, reviewer) || reviewer.userId === actor.userId
		|| !reviewer.permissions.includes('review')
		|| (caseId !== null && !assignedCase(snapshot, reviewer, caseId))) return 'denied';
	if (review.decision === 'pending') return 'needs-review';
	return review.decision === 'approved' ? 'allowed' : 'denied';
}
