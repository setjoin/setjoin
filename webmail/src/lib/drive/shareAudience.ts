// Synthetic projection for one file or folder and one link lineage (#1001).
// The caller supplies current, resolved grants and time on each read. Only the
// service can authenticate a principal, advance the revision or enforce access.
export interface ShareRecipient {
	readonly kind: 'member' | 'external';
	readonly id: string;
}

export interface ShareIdentity extends ShareRecipient {
	readonly verified: boolean;
}

/** A revision belongs to this exact target. A replacement never reuses it. */
export interface ShareRef {
	readonly spaceId: string;
	readonly nodeId: string;
	readonly linkId: string;
	readonly revision: number;
}

interface Limits {
	/** Exclusive Unix milliseconds. Links always have a finite expiry. */
	readonly expiresAt: number | null;
	readonly canDownload: boolean;
	readonly canEdit: boolean;
}

export interface ShareTerms extends Limits {
	readonly recipients: readonly ShareRecipient[];
	readonly expiresAt: number;
}

export interface ShareGrant extends ShareRecipient, Limits {
	readonly source: 'direct' | 'inherited';
	readonly revoked: boolean;
}

export interface ShareSnapshot {
	readonly ref: ShareRef;
	/** Current owner rights and explicit delegation allowlist for this node. */
	readonly owner: Limits & {
		readonly id: string;
		readonly recipients: readonly ShareRecipient[];
	};
	readonly grants: readonly ShareGrant[];
	/** Null is a revocation tombstone. */
	readonly link: ShareTerms | null;
}

export interface AudienceEntry extends ShareRecipient, Limits {
	readonly source: 'owner' | 'direct' | 'inherited' | 'link';
}

type LinkStatus = 'active' | 'expired' | 'revoked' | 'restricted' | 'invalid' | 'stale';

export interface ShareAudience {
	readonly linkStatus: LinkStatus;
	readonly linkExpiresAt: number | null;
	/** One row per effective path so different deadlines and rights stay paired. */
	readonly entries: readonly AudienceEntry[];
}

export type ShareChange =
	| { readonly ok: true; readonly snapshot: ShareSnapshot }
	| { readonly ok: false; readonly reason: 'invalid' | 'stale' | 'revoked' | 'expired' | 'not-owner' | 'expansion' };

function validId(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value === value.trim() &&
		!/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value);
}

function validTime(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

function validRecipient(person: ShareRecipient): boolean {
	return (person?.kind === 'member' || person?.kind === 'external') && validId(person.id);
}

function recipientKey({ kind, id }: ShareRecipient): string {
	return `${kind}:${id}`;
}

function validRecipients(people: readonly ShareRecipient[]): boolean {
	if (!Array.isArray(people)) return false;
	const seen = new Set<string>();
	for (const person of people) {
		if (!validRecipient(person)) return false;
		const key = recipientKey(person);
		if (seen.has(key)) return false;
		seen.add(key);
	}
	return true;
}

function validLimits(limits: Limits): boolean {
	return typeof limits?.canDownload === 'boolean' && typeof limits.canEdit === 'boolean' &&
		(limits.expiresAt === null || validTime(limits.expiresAt));
}

function validTerms(terms: ShareTerms): boolean {
	return validLimits(terms) && validTime(terms.expiresAt) &&
		validRecipients(terms.recipients) && terms.recipients.length > 0;
}

function validRef(ref: ShareRef): boolean {
	return validId(ref?.spaceId) && validId(ref.nodeId) && validId(ref.linkId) &&
		Number.isSafeInteger(ref.revision) && ref.revision > 0;
}

function checkSnapshot(
	snapshot: ShareSnapshot, expected: ShareRef, now: number
): 'invalid' | 'stale' | null {
	if (!validTime(now) || !validRef(snapshot?.ref) || !validRef(expected)) return 'invalid';
	const { ref, owner, grants, link } = snapshot;
	if (ref.spaceId !== expected.spaceId || ref.nodeId !== expected.nodeId ||
		ref.linkId !== expected.linkId || ref.revision !== expected.revision) return 'stale';
	if (!validLimits(owner) || !validId(owner.id) || !validRecipients(owner.recipients) ||
		!Array.isArray(grants) || (link !== null && !validTerms(link))) return 'invalid';
	for (const grant of grants) {
		if (!validRecipient(grant) || !validLimits(grant) || typeof grant.revoked !== 'boolean' ||
			(grant.source !== 'direct' && grant.source !== 'inherited')) return 'invalid';
	}
	return null;
}

function expired(limits: Limits, now: number): boolean {
	return limits.expiresAt !== null && now >= limits.expiresAt;
}

function limitsOf({ expiresAt, canDownload, canEdit }: Limits): Limits {
	return { expiresAt, canDownload, canEdit };
}

function entry(source: AudienceEntry['source'], { kind, id }: ShareRecipient, limits: Limits): AudienceEntry {
	return Object.freeze({ source, kind, id, ...limitsOf(limits) });
}

/** Recompute from scratch. Never carry rows across revisions or reuse a prior result on failure. */
export function effectiveAudience(snapshot: ShareSnapshot, expected: ShareRef, now: number): ShareAudience {
	const entries: AudienceEntry[] = [];
	const result = (linkStatus: LinkStatus, linkExpiresAt: number | null = null): ShareAudience =>
		Object.freeze({ linkStatus, linkExpiresAt, entries: Object.freeze(entries) });
	const error = checkSnapshot(snapshot, expected, now);
	if (error) return result(error);

	const { owner, grants, link } = snapshot;
	if (!expired(owner, now)) entries.push(entry('owner', { kind: 'member', id: owner.id }, owner));
	for (const grant of grants) {
		if (!grant.revoked && !expired(grant, now)) entries.push(entry(grant.source, grant, grant));
	}
	if (link === null) return result('revoked');
	const expiresAt = Math.min(link.expiresAt, owner.expiresAt ?? link.expiresAt);
	if (now >= expiresAt) return result('expired', expiresAt);

	const limits = {
		expiresAt,
		canDownload: owner.canDownload && link.canDownload,
		canEdit: owner.canEdit && link.canEdit,
	};
	const eligible = new Set(owner.recipients.map(recipientKey));
	let status: LinkStatus = 'restricted';
	for (const person of link.recipients) {
		if (eligible.has(recipientKey(person))) {
			entries.push(entry('link', person, limits));
			status = 'active';
		}
	}
	return result(status, expiresAt);
}

/** Repeat for each open/download/edit. Independent ACL rights never validate a URL. */
export function verifyLinkAccess(
	current: ShareSnapshot,
	presented: ShareRef,
	identity: ShareIdentity | null,
	action: 'view' | 'download' | 'edit',
	now: number
): boolean {
	if (identity?.verified !== true || !validRecipient(identity)) return false;
	const row = effectiveAudience(current, presented, now).entries.find(
		(entry) => entry.source === 'link' && entry.kind === identity.kind && entry.id === identity.id
	);
	if (!row) return false;
	return action === 'view' || (action === 'download' && row.canDownload) ||
		(action === 'edit' && row.canEdit);
}

function within(request: ShareTerms, ceiling: ShareTerms | ShareSnapshot['owner']): boolean {
	const allowed = new Set(ceiling.recipients.map(recipientKey));
	return (ceiling.expiresAt === null || request.expiresAt <= ceiling.expiresAt) &&
		(!request.canDownload || ceiling.canDownload) && (!request.canEdit || ceiling.canEdit) &&
		request.recipients.every((person) => allowed.has(recipientKey(person)));
}

function copyRecipients(people: readonly ShareRecipient[]): readonly ShareRecipient[] {
	return Object.freeze(people.map(({ kind, id }) => Object.freeze({ kind, id })));
}

function replaceLink({ ref, owner, grants }: ShareSnapshot, link: ShareTerms | null): ShareChange {
	const { spaceId, nodeId, linkId, revision } = ref;
	const snapshot: ShareSnapshot = Object.freeze({
		ref: Object.freeze({ spaceId, nodeId, linkId, revision: revision + 1 }),
		owner: Object.freeze({
			id: owner.id, ...limitsOf(owner), recipients: copyRecipients(owner.recipients),
		}),
		grants: Object.freeze(grants.map(({ source, kind, id, revoked, ...limits }) =>
			Object.freeze({ source, kind, id, revoked, ...limitsOf(limits) })
		)),
		link: link === null ? null : Object.freeze({
			...limitsOf(link), expiresAt: link.expiresAt, recipients: copyRecipients(link.recipients),
		}),
	});
	return Object.freeze({ ok: true, snapshot });
}

function checkOwner(
	current: ShareSnapshot, expected: ShareRef, actor: ShareIdentity | null, now: number
): 'invalid' | 'stale' | 'not-owner' | null {
	const error = checkSnapshot(current, expected, now);
	if (error) return error;
	if (actor?.verified !== true || actor.kind !== 'member' || actor.id !== current.owner.id ||
		expired(current.owner, now)) return 'not-owner';
	if (current.ref.revision === Number.MAX_SAFE_INTEGER) return 'invalid';
	return null;
}

/** Refuse the whole request if either ceiling would be exceeded. */
export function reissueShareLink(
	current: ShareSnapshot, expected: ShareRef, actor: ShareIdentity | null, request: ShareTerms, now: number
): ShareChange {
	const reason = checkOwner(current, expected, actor, now);
	if (reason) return Object.freeze({ ok: false, reason });
	if (current.link === null) return Object.freeze({ ok: false, reason: 'revoked' });
	if (!validTerms(request)) return Object.freeze({ ok: false, reason: 'invalid' });
	if (expired(current.link, now) || expired(request, now)) {
		return Object.freeze({ ok: false, reason: 'expired' });
	}
	if (!within(request, current.link) || !within(request, current.owner)) {
		return Object.freeze({ ok: false, reason: 'expansion' });
	}
	return replaceLink(current, request);
}

export function revokeShareLink(
	current: ShareSnapshot, expected: ShareRef, actor: ShareIdentity | null, now: number
): ShareChange {
	const reason = checkOwner(current, expected, actor, now);
	if (reason) return Object.freeze({ ok: false, reason });
	if (current.link === null) return Object.freeze({ ok: false, reason: 'revoked' });
	return replaceLink(current, null);
}
