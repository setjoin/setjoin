import type { MeetingRecapCitation } from '$lib/collab/meetingRecapSearch';

export type RecapScope = Readonly<{
	organizationId: number;
	meetingId: number;
	memberId: number;
}>;

export type RecapAction = 'playback' | 'export';
export type RecapGrants = Readonly<Record<RecapAction | 'transcript' | 'summary', boolean>>;
type RecapExtract = Readonly<{ citation: MeetingRecapCitation; excerpt: string }>;

/**
 * One current, viewer-specific snapshot. The parent supplies effective grants
 * after role, consent, source ACL and processing checks. Export is transcript
 * export only. Use the earliest applicable expiry and replace on revocation.
 */
export type RecapSnapshot = RecapScope & Readonly<{
	session: 'active' | 'revoked' | 'deleted';
	legalHold: 'clear' | 'active' | 'unknown';
	retainUntilMs: number;
	grants: RecapGrants;
	summary?: RecapExtract | null;
	transcript?: RecapExtract | null;
}>;

function validId(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function barrier(
	scope: RecapScope, snapshot: RecapSnapshot, nowMs: number,
): 'unavailable' | 'hold' | 'expired' | null {
	if (!validId(scope.organizationId) || scope.organizationId !== snapshot.organizationId ||
		!validId(scope.meetingId) || scope.meetingId !== snapshot.meetingId ||
		!validId(scope.memberId) || scope.memberId !== snapshot.memberId ||
		snapshot.session !== 'active') return 'unavailable';

	if (snapshot.legalHold === 'active') return 'hold';
	if (snapshot.legalHold !== 'clear' || !Number.isSafeInteger(nowMs) || nowMs < 0 ||
		!Number.isSafeInteger(snapshot.retainUntilMs)) return 'unavailable';
	return nowMs >= snapshot.retainUntilMs ? 'expired' : null;
}

// Copy only the cited text and reference. Never forward arbitrary source metadata.
function extract(item: RecapExtract | null | undefined, kind: 'transcript' | 'summary'): RecapExtract | null {
	if (!item?.citation) return null;
	const { kind: source, sourceId, versionId } = item.citation;
	if (source !== 'transcript' && !(kind === 'summary' && source === 'recording')) return null;
	if (!validId(sourceId) || !validId(versionId)) return null;
	const text = item.excerpt;
	const excerpt = typeof text === 'string' ? text.trim() : '';
	return excerpt ? { citation: { kind: source, sourceId, versionId }, excerpt } : null;
}

/** Project from current facts on every update. Denied excerpts are never read. */
export function recapView(scope: RecapScope | null, snapshot: RecapSnapshot | null, nowMs: number) {
	if (!scope || !snapshot) return { state: 'unavailable' } as const;
	const blocked = barrier(scope, snapshot, nowMs);
	if (blocked) return { state: blocked } as const;

	const grants: RecapGrants = {
		playback: snapshot.grants?.playback === true,
		transcript: snapshot.grants?.transcript === true,
		summary: snapshot.grants?.summary === true,
		export: snapshot.grants?.export === true,
	};
	return {
		state: 'active',
		grants,
		summary: grants.summary ? extract(snapshot.summary, 'summary') : null,
		transcript: grants.transcript ? extract(snapshot.transcript, 'transcript') : null,
	} as const;
}
