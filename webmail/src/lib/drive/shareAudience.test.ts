// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	effectiveAudience,
	reissueShareLink,
	revokeShareLink,
	verifyLinkAccess,
	type ShareChange,
	type ShareIdentity,
	type ShareRecipient,
	type ShareSnapshot,
	type ShareTerms,
} from './shareAudience';

const now = 100;
const ref = { spaceId: 'space-1', nodeId: 'node-1', linkId: 'link-1', revision: 7 };
const owner: ShareIdentity = { kind: 'member', id: 'owner', verified: true };
const direct: ShareRecipient = { kind: 'member', id: 'direct' };
const inherited: ShareRecipient = { kind: 'member', id: 'inherited' };
const external: ShareRecipient = { kind: 'external', id: 'guest' };
const guest = { ...external, verified: true };
const reader = { ...direct, verified: true };
const link: ShareTerms = {
	recipients: [direct, external], expiresAt: 200, canDownload: true, canEdit: false,
};
const snapshot: ShareSnapshot = {
	ref,
	owner: {
		id: owner.id, recipients: [direct, inherited, external],
		expiresAt: null, canDownload: true, canEdit: true,
	},
	grants: [
		{ ...direct, source: 'direct', revoked: false, expiresAt: 150, canDownload: false, canEdit: true },
		{ ...inherited, source: 'inherited', revoked: false, expiresAt: null, canDownload: false, canEdit: false },
	],
	link,
};

function changed(result: ShareChange): ShareSnapshot {
	if (!result.ok) throw new Error(result.reason);
	return result.snapshot;
}

describe('effective Drive audience', () => {
	it('keeps each path and its limits separate even when one principal has two grants', () => {
		const view = effectiveAudience(snapshot, ref, now);
		expect(view).toEqual({
			linkStatus: 'active',
			linkExpiresAt: 200,
			entries: [
				{ kind: 'member', id: 'owner', source: 'owner', expiresAt: null, canDownload: true, canEdit: true },
				{ ...direct, source: 'direct', expiresAt: 150, canDownload: false, canEdit: true },
				{ ...inherited, source: 'inherited', expiresAt: null, canDownload: false, canEdit: false },
				{ ...direct, source: 'link', expiresAt: 200, canDownload: true, canEdit: false },
				{ ...external, source: 'link', expiresAt: 200, canDownload: true, canEdit: false },
			],
		});
		expect(Object.isFrozen(view)).toBe(true);
		expect(Object.isFrozen(view.entries)).toBe(true);
		expect(view.entries.every(Object.isFrozen)).toBe(true);
		expect(verifyLinkAccess(snapshot, ref, reader, 'edit', now)).toBe(false);
		expect(verifyLinkAccess(snapshot, ref, reader, 'download', now)).toBe(true);
	});

	it('requires a verified, named recipient with the exact identity kind', () => {
		expect(verifyLinkAccess(snapshot, ref, guest, 'view', now)).toBe(true);
		const others: (ShareIdentity | null)[] = [
			null, owner, { ...inherited, verified: true }, { ...guest, verified: false },
			{ ...guest, kind: 'member' }, { ...reader, kind: 'external' }, { ...guest, id: 'Guest' },
		];
		for (const person of others) {
			expect(verifyLinkAccess(snapshot, ref, person, 'view', now)).toBe(false);
		}
	});

	it('drops revoked grants and expires each path at its exclusive deadline', () => {
		const grants = snapshot.grants.map((grant) => ({ ...grant, revoked: grant.source === 'inherited' }));
		const current = { ...snapshot, grants };
		expect(effectiveAudience(current, ref, 150).entries.map((row) => row.source))
			.toEqual(['owner', 'link', 'link']);
		expect(verifyLinkAccess(current, ref, guest, 'download', 199)).toBe(true);
		expect(verifyLinkAccess(current, ref, guest, 'view', 200)).toBe(false);
		const expired = effectiveAudience(current, ref, 200);
		expect(expired.linkStatus).toBe('expired');
		expect(expired.entries.map((row) => row.source)).toEqual(['owner']);
	});

	it('rechecks the current delegation scope, expiry and caps even for existing links', () => {
		const limited = { ...snapshot.owner, recipients: [external], expiresAt: 130, canDownload: false, canEdit: false };
		const current = { ...snapshot, owner: limited, link: { ...link, canEdit: true } };
		const view = effectiveAudience(current, ref, now);
		expect(view.entries.filter((row) => row.source === 'link')).toEqual([
			{ ...external, source: 'link', expiresAt: 130, canDownload: false, canEdit: false },
		]);
		expect(verifyLinkAccess(current, ref, reader, 'view', now)).toBe(false);
		expect(verifyLinkAccess(current, ref, guest, 'view', now)).toBe(true);
		expect(verifyLinkAccess(current, ref, guest, 'download', now)).toBe(false);
		expect(verifyLinkAccess(current, ref, guest, 'edit', now)).toBe(false);
		expect(verifyLinkAccess(current, ref, guest, 'view', 130)).toBe(false);
		const empty = { ...current, owner: { ...limited, recipients: [] } };
		expect(effectiveAudience(empty, ref, now).linkStatus).toBe('restricted');
	});

	it('clears all rows on a stale target, lineage or revision and rejects stale actions', () => {
		for (const mismatch of [{ spaceId: 's2' }, { nodeId: 'n2' }, { linkId: 'l2' }, { revision: 6 }]) {
			const stale = { ...ref, ...mismatch };
			expect(effectiveAudience(snapshot, stale, now)).toEqual({
				linkStatus: 'stale', entries: [], linkExpiresAt: null,
			});
			expect(verifyLinkAccess(snapshot, stale, guest, 'view', now)).toBe(false);
			expect(reissueShareLink(snapshot, stale, owner, link, now)).toEqual({ ok: false, reason: 'stale' });
			expect(revokeShareLink(snapshot, stale, owner, now)).toEqual({ ok: false, reason: 'stale' });
		}
	});
});

describe('Drive link reissue and revocation', () => {
	it('rotates even an unchanged link and never widens a later replacement back to the original', () => {
		const rotated = changed(reissueShareLink(snapshot, ref, owner, link, now));
		expect(rotated.ref).toEqual({ ...ref, revision: 8 });
		expect(verifyLinkAccess(rotated, ref, guest, 'download', now)).toBe(false);
		expect(verifyLinkAccess(rotated, rotated.ref, guest, 'download', now)).toBe(true);
		const recipients = [{ ...external }];
		const narrower = { ...link, recipients, expiresAt: 160, canDownload: false };
		const next = changed(reissueShareLink(rotated, rotated.ref, owner, narrower, now));
		recipients[0].id = 'changed';
		expect(next.link?.recipients).toEqual([external]);
		expect(Object.isFrozen(next.link?.recipients[0])).toBe(true);
		expect(Object.isFrozen(next.grants[0])).toBe(true);
		expect(Object.isFrozen(next.ref)).toBe(true);
		expect(snapshot.ref.revision).toBe(7);
		expect(verifyLinkAccess(next, rotated.ref, guest, 'view', now)).toBe(false);
		expect(verifyLinkAccess(next, next.ref, reader, 'view', now)).toBe(false);
		expect(verifyLinkAccess(next, next.ref, guest, 'view', now)).toBe(true);
		expect(verifyLinkAccess(next, next.ref, guest, 'download', now)).toBe(false);
		expect(verifyLinkAccess(next, next.ref, guest, 'view', 160)).toBe(false);
		expect(reissueShareLink(next, next.ref, owner, link, now)).toEqual({ ok: false, reason: 'expansion' });
	});

	it('refuses each expansion independently against the old link and the current owner', () => {
		const full = { ...link, canEdit: true };
		const restrictions = [
			{ recipients: [direct] }, { expiresAt: 180 }, { canDownload: false }, { canEdit: false },
		];
		for (const restriction of restrictions) {
			const old = { ...snapshot, link: { ...full, ...restriction } };
			const reduced = { ...snapshot, link: full, owner: { ...snapshot.owner, ...restriction } };
			for (const current of [old, reduced]) {
				expect(reissueShareLink(current, ref, owner, full, now)).toEqual({ ok: false, reason: 'expansion' });
			}
		}
	});

	it('requires the verified current owner and refuses expired links or requests', () => {
		const actors: (ShareIdentity | null)[] = [null, reader, { ...owner, verified: false }, { ...owner, kind: 'external' }];
		for (const actor of actors) {
			expect(reissueShareLink(snapshot, ref, actor, link, now)).toEqual({ ok: false, reason: 'not-owner' });
			expect(revokeShareLink(snapshot, ref, actor, now)).toEqual({ ok: false, reason: 'not-owner' });
		}
		const expired = { ...link, expiresAt: now };
		expect(reissueShareLink({ ...snapshot, link: expired }, ref, owner, link, now))
			.toEqual({ ok: false, reason: 'expired' });
		expect(reissueShareLink(snapshot, ref, owner, expired, now)).toEqual({ ok: false, reason: 'expired' });
	});

	it('invalidates pending reads, prevents repeat downloads and preserves unrelated ACL rights', () => {
		expect(verifyLinkAccess(snapshot, ref, guest, 'download', now)).toBe(true);
		const revoked = changed(revokeShareLink(snapshot, ref, owner, now));
		expect(revoked.link).toBeNull();
		expect(effectiveAudience(snapshot, revoked.ref, now).entries).toEqual([]);
		const view = effectiveAudience(revoked, revoked.ref, now);
		expect(view.linkStatus).toBe('revoked');
		expect(view.entries.map((row) => row.source)).toEqual(['owner', 'direct', 'inherited']);
		for (const presented of [ref, revoked.ref]) {
			expect(verifyLinkAccess(revoked, presented, guest, 'download', now)).toBe(false);
			expect(verifyLinkAccess(revoked, presented, guest, 'download', now + 1)).toBe(false);
			expect(verifyLinkAccess(revoked, presented, reader, 'view', now)).toBe(false);
		}
		expect(reissueShareLink(revoked, revoked.ref, owner, link, now)).toEqual({ ok: false, reason: 'revoked' });
	});

	it('fails closed on ambiguous recipients, malformed limits, unsafe clocks and revision overflow', () => {
		const invalid: ShareTerms[] = [
			{ ...link, recipients: [] }, { ...link, recipients: [direct, direct] },
			{ ...link, recipients: [{ ...external, id: 'a\u0000b' }] },
			{ ...link, recipients: [{ ...external, id: ' guest' }] },
			{ ...link, expiresAt: NaN }, { ...link, expiresAt: Infinity },
			{ ...link, canDownload: 'false' } as unknown as ShareTerms,
		];
		for (const terms of invalid) {
			expect(reissueShareLink(snapshot, ref, owner, terms, now)).toEqual({ ok: false, reason: 'invalid' });
			expect(effectiveAudience({ ...snapshot, link: terms }, ref, now)).toEqual({
				linkStatus: 'invalid', entries: [], linkExpiresAt: null,
			});
		}
		expect(verifyLinkAccess(snapshot, ref, guest, 'view', NaN)).toBe(false);
		const last = { ...ref, revision: Number.MAX_SAFE_INTEGER };
		expect(reissueShareLink({ ...snapshot, ref: last }, last, owner, link, now))
			.toEqual({ ok: false, reason: 'invalid' });
	});
});
