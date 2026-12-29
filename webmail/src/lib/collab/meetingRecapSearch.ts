// G24 Stage 0. All inputs are synthetic snapshots. No persistent index or model calls.
import { SvelteMap, SvelteSet } from 'svelte/reactivity';

type Processor = Readonly<{
	location: 'on-premises' | 'external';
	processorId: string;
}>;

type OrganizationApproval = Processor & Readonly<{
	organizationId: number;
	authorizationId: string;
}>;

export type MeetingRecapContext = Readonly<{
	syntheticEnabled?: boolean;
	organizationId: number;
	meetingId: number;
	memberId: number;
	approvedMemberIds: readonly number[];
	nowMs: number;
	consent: Readonly<{ recording: boolean; transcript: boolean; ai: boolean }>;
	processing: Processor;
	organizationApproval: OrganizationApproval | null;
}>;

export type MeetingRecapCitation = Readonly<{
	kind: 'recording' | 'transcript';
	sourceId: number;
	versionId: number;
}>;

/** One current version per source, with a synthetic extract for the cited version. */
export type MeetingRecapSource = MeetingRecapCitation & Readonly<{
	organizationId: number;
	meetingId: number;
	readableBy: readonly number[];
	retainUntilMs: number;
	excerpt: string;
}>;

export type MeetingRecapIndex = Readonly<{
	organizationId: number;
	meetingId: number;
	memberId: number;
	sources: readonly MeetingRecapCitation[];
}>;

type RecapItem = Readonly<{ citation: MeetingRecapCitation; excerpt: string }>;

export type MeetingRecapResult = Readonly<{
	organizationId: number;
	meetingId: number;
	processing: Processor;
	authorizationId: string;
	generated: true;
	requiresHumanConfirmation: true;
	canSendMessage: false;
	canCreateCommitment: false;
	recap: readonly RecapItem[];
	hits: readonly RecapItem[];
}>;

function validId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function currentApproval(context: MeetingRecapContext): OrganizationApproval | null {
	const { organizationId, meetingId, memberId, processing, organizationApproval } = context;
	if (
		context.syntheticEnabled !== true || context.consent.ai !== true ||
		!validId(organizationId) || !validId(meetingId) || !validId(memberId) ||
		!Array.isArray(context.approvedMemberIds) || !context.approvedMemberIds.includes(memberId) ||
		!Number.isSafeInteger(context.nowMs) || context.nowMs < 0
	) return null;

	if (
		!organizationApproval || organizationApproval.organizationId !== organizationId ||
		!organizationApproval.authorizationId.trim() ||
		(processing.location !== 'on-premises' && processing.location !== 'external') ||
		processing.location !== organizationApproval.location ||
		!processing.processorId.trim() || processing.processorId !== organizationApproval.processorId
	) return null;
	return organizationApproval;
}

function sourceKey(source: MeetingRecapCitation): string {
	return `${source.kind}:${source.sourceId}`;
}

// Both stages check the same current facts before touching excerpts. Conflicting
// versions or ACLs for one source make its citation ambiguous, so omit it entirely.
function eligibleSources(context: MeetingRecapContext, sources: readonly MeetingRecapSource[]) {
	const seen = new SvelteSet<string>();
	const eligible = new SvelteMap<string, MeetingRecapSource>();
	for (const source of sources) {
		if (!source) {
			eligible.clear();
			return eligible;
		}
		if (source.organizationId !== context.organizationId || source.meetingId !== context.meetingId ||
			(source.kind !== 'recording' && source.kind !== 'transcript') ||
			!validId(source.sourceId)) continue;

		const key = sourceKey(source);
		if (seen.has(key)) {
			eligible.delete(key);
			continue;
		}
		seen.add(key);
		if (context.consent[source.kind] === true &&
			Array.isArray(source.readableBy) && source.readableBy.includes(context.memberId) &&
			validId(source.versionId) && Number.isSafeInteger(source.retainUntilMs) &&
			context.nowMs < source.retainUntilMs) {
			eligible.set(key, source);
		}
	}
	return eligible;
}

function cite({ kind, sourceId, versionId }: MeetingRecapSource): MeetingRecapCitation {
	return Object.freeze({ kind, sourceId, versionId });
}

/** Candidates contain references only. They confer no right to read a source. */
export function indexMeetingRecapSources(
	context: MeetingRecapContext,
	sources: readonly MeetingRecapSource[],
): MeetingRecapIndex | null {
	if (!currentApproval(context)) return null;
	return Object.freeze({
		organizationId: context.organizationId,
		meetingId: context.meetingId,
		memberId: context.memberId,
		sources: Object.freeze(Array.from(eligibleSources(context, sources).values(), cite)),
	});
}

/** Rebuild both views from the same fresh snapshot on every read, including revocation. */
export function readMeetingRecap(
	context: MeetingRecapContext,
	sources: readonly MeetingRecapSource[],
	index: MeetingRecapIndex | null,
	query: string,
): MeetingRecapResult | null {
	const { organizationId, meetingId, memberId } = context;
	const approval = currentApproval(context);
	if (!approval || !index || index.organizationId !== organizationId ||
		index.meetingId !== meetingId || index.memberId !== memberId) return null;

	const current = eligibleSources(context, sources);
	const recap: RecapItem[] = [];
	for (const candidate of index.sources) {
		if (!candidate) return null;
		const key = sourceKey(candidate);
		const source = current.get(key);
		if (!source || source.versionId !== candidate.versionId) continue;
		current.delete(key);
		const excerpt = source.excerpt.trim();
		if (excerpt) recap.push(Object.freeze({ citation: cite(source), excerpt }));
	}
	if (!recap.length) return null;

	const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
	const hits = terms.length === 0 ? [] : recap.filter(({ excerpt }) => {
		const text = excerpt.toLowerCase();
		return terms.every((term) => text.includes(term));
	});
	return Object.freeze({
		organizationId,
		meetingId,
		processing: Object.freeze({ location: approval.location, processorId: approval.processorId }),
		authorizationId: approval.authorizationId,
		generated: true,
		requiresHumanConfirmation: true,
		canSendMessage: false,
		canCreateCommitment: false,
		recap: Object.freeze(recap),
		hits: Object.freeze(hits),
	});
}
