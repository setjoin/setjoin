import type { ShareRecipient } from '../drive/shareAudience';

// H07 Stage 0. One synthetic file version and one proposed named link per review.
// File and principal IDs are already reconciled across systems by the fixture.
interface FileVersion {
	readonly fileId: string;
	readonly versionId: string;
}

interface MessageReference extends FileVersion {
	readonly channelId: string;
	readonly messageId: string;
	readonly oldUri: string;
}

interface UriMapping {
	readonly oldUri: string;
	readonly newUri: string;
	/** Retirement of the old URL is separate from revoking a reader's rights. */
	readonly disposition: 'revoked' | 'expired' | 'active' | 'unknown';
}

type Permission = 'view' | 'download' | 'edit' | 'edit-download';
type Access = 'denied' | 'revoked' | Permission;

interface Reader extends ShareRecipient {
	readonly access: Access;
}

export interface LinkEvidence extends FileVersion {
	readonly scope: 'named' | 'organization' | 'public';
	/** Exclusive Unix milliseconds. A missing deadline cannot support reissue. */
	readonly expiresAt: number | null;
	readonly revoked: boolean;
	/** Explicit observations including denials. Absence means unverified. */
	readonly readers: readonly Reader[];
}

interface Replacement extends LinkEvidence {
	readonly uri: string;
}

export interface CrossSystemReview {
	readonly syntheticReviewApproved?: boolean;
	readonly now: number;
	readonly references: readonly MessageReference[];
	readonly uriMap: readonly UriMapping[];
	readonly source: LinkEvidence;
	readonly target: Replacement | null;
	readonly client: Replacement | null;
	readonly approved: readonly ShareRecipient[];
}

type Problem =
	| 'review-off' | 'no-references' | 'broken-reference' | 'old-link-unknown' | 'old-link-active'
	| 'missing-readback' | 'wrong-version' | 'wrong-uri' | 'unsafe-scope' | 'revoked'
	| 'invalid-time' | 'expired' | 'expiry-extended' | 'expiry-mismatch'
	| 'empty-audience' | 'invalid-identity' | 'duplicate-identity' | 'unverified-reader'
	| 'unapproved-reader' | 'access-expanded' | 'approved-reader-denied' | 'client-mismatch';

function validId(id: string): boolean {
	return typeof id === 'string' && /^[A-Za-z0-9_-]+$/.test(id);
}

// Only opaque, non-routable fixture URLs. No token, query or fragment normalization.
function validUri(uri: string): boolean {
	return typeof uri === 'string' && /^https:\/\/[a-z0-9-]+\.invalid(?:\/[A-Za-z0-9_-]+)+$/.test(uri);
}

function sameVersion(expected: FileVersion, observed: FileVersion): boolean {
	return validId(expected.fileId) && validId(expected.versionId)
		&& expected.fileId === observed.fileId && expected.versionId === observed.versionId;
}

function resolveReferences(review: CrossSystemReview, problems: Set<Problem>) {
	const { references, uriMap, source, target } = review;
	const mappings = new Map<string, UriMapping | null>();
	for (const mapping of uriMap) {
		const { oldUri, disposition } = mapping;
		if (disposition === 'active') problems.add('old-link-active');
		else if (disposition !== 'revoked' && disposition !== 'expired') problems.add('old-link-unknown');
		// Never select a winner from conflicting evidence.
		mappings.set(oldUri, mappings.has(oldUri) ? null : mapping);
	}
	const present = references.filter(Boolean);
	if (!present.length) problems.add('no-references');
	if (present.length !== references.length) problems.add('broken-reference');

	function referenceProblem(ref: MessageReference, mapping: UriMapping | null | undefined) {
		if (!validId(ref.channelId) || !validId(ref.messageId) || !validUri(ref.oldUri)) {
			return 'invalid-reference';
		}
		if (mapping === undefined) return 'unmapped';
		if (mapping === null) return 'ambiguous';
		if (!target) return 'missing-target';
		if (!sameVersion(source, ref) || !sameVersion(source, target)) return 'wrong-version';
		if (!validUri(mapping.newUri) || mappings.has(mapping.newUri) || mapping.newUri !== target.uri) {
			return 'wrong-uri';
		}
		return null;
	}

	return present.map((ref) => {
		const { channelId, messageId, oldUri, fileId, versionId } = ref;
		const mapping = mappings.get(oldUri);
		const reason = referenceProblem(ref, mapping);
		if (reason) problems.add('broken-reference');
		if (!mapping) problems.add('old-link-unknown');
		return {
			channelId, messageId, fileId, versionId, oldUri: validUri(oldUri) ? oldUri : null, reason,
			disposition: mapping?.disposition ?? 'unknown',
		} as const;
	});
}

function checkLinks(review: CrossSystemReview, problems: Set<Problem>): void {
	const { source, target, client, now } = review;
	if (!Number.isSafeInteger(now) || now < 0) problems.add('invalid-time');
	for (const link of [source, target, client]) {
		if (!link) {
			problems.add('missing-readback');
			continue;
		}
		if (!sameVersion(source, link)) problems.add('wrong-version');
		if (link.scope !== 'named') problems.add('unsafe-scope');
		if (link.revoked !== false) problems.add('revoked');
		const expiry = link.expiresAt;
		if (expiry === null || !Number.isSafeInteger(expiry) || expiry < 0) problems.add('invalid-time');
		else if (expiry <= now) problems.add('expired');
		else if (source.expiresAt !== null && expiry > source.expiresAt) problems.add('expiry-extended');
	}
	if (target && client) {
		if (target.uri !== client.uri) problems.add('wrong-uri');
		if (target.expiresAt !== client.expiresAt) problems.add('expiry-mismatch');
	}
}

function canRead(access: Access | null): access is Permission {
	return access === 'view' || access === 'download' || access === 'edit' || access === 'edit-download';
}

// Download and edit are independent. Neither implies the other.
function within(source: Access | null, observed: Access | null): boolean {
	return !canRead(observed) || (canRead(source)
		&& (observed === 'view' || observed === source || source === 'edit-download'));
}

function compareReaders(review: CrossSystemReview, problems: Set<Problem>) {
	const people = new Map<string, ShareRecipient>();
	const duplicates = new Set<string>();
	function index<T extends ShareRecipient>(rows: readonly T[]) {
		const entries = new Map<string, T>();
		for (const row of rows) {
			const { kind, id } = row;
			if ((kind !== 'member' && kind !== 'external') || !validId(id)) problems.add('invalid-identity');
			const key = `${kind}:${id}`;
			if (entries.has(key)) {
				duplicates.add(key);
				continue;
			}
			entries.set(key, row);
			people.set(key, { kind, id });
		}
		return entries;
	}

	const approved = index(review.approved);
	const source = index(review.source.readers);
	const target = index(review.target?.readers ?? []);
	const client = index(review.client?.readers ?? []);
	if (!approved.size) problems.add('empty-audience');

	return Object.freeze(Array.from(people, ([key, { kind, id }]) => {
		const allowed = approved.has(key);
		const before = source.get(key)?.access ?? null;
		const after = target.get(key)?.access ?? null;
		const visible = client.get(key)?.access ?? null;
		const issues: Problem[] = [];
		if (duplicates.has(key)) issues.push('duplicate-identity');
		if ([before, after, visible].some((access) =>
			access !== 'denied' && access !== 'revoked' && !canRead(access)
		)) issues.push('unverified-reader');
		if (!allowed && (canRead(after) || canRead(visible))) issues.push('unapproved-reader');
		if (!within(before, after) || !within(before, visible)) issues.push('access-expanded');
		if (allowed && !canRead(after)) issues.push('approved-reader-denied');
		if (after !== visible) issues.push('client-mismatch');
		for (const issue of issues) problems.add(issue);
		return Object.freeze({
			kind, id, approved: allowed, source: before, target: after, client: visible,
			issues: Object.freeze(issues),
		});
	}));
}

/** Dry run only. A reference never creates a grant or contributes a recipient. */
export function reconcileCrossSystemRefs(review: CrossSystemReview) {
	const problems = new Set<Problem>();
	if (review.syntheticReviewApproved !== true) problems.add('review-off');
	const resolved = resolveReferences(review, problems);
	checkLinks(review, problems);
	const readers = compareReaders(review, problems);
	const { target } = review;
	const reissue = problems.size === 0 && target && target.expiresAt !== null
		? Object.freeze({
			uri: target.uri, fileId: target.fileId, versionId: target.versionId,
			scope: target.scope, expiresAt: target.expiresAt,
			recipients: Object.freeze(readers.flatMap(({ kind, id, approved, target: access }) =>
				approved && canRead(access) ? [Object.freeze({ kind, id, access })] : []
			)),
		}) : null;
	const references = Object.freeze(resolved.map((ref) =>
		Object.freeze({ ...ref, newUri: reissue?.uri ?? null })
	));
	return Object.freeze({ references, readers, problems: Object.freeze([...problems]), reissue });
}
