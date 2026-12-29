// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	reconcileCrossSystemRefs,
	type CrossSystemReview,
	type LinkEvidence,
} from './crossSystemRefReissue';

const now = Date.parse('2024-06-15T00:00:00Z');
const expiresAt = Date.parse('2024-06-16T00:00:00Z');
const file = { fileId: 'file-7', versionId: 'v3' };
const mapping = {
	oldUri: 'https://source.invalid/share/old',
	newUri: 'https://target.invalid/share/new',
	disposition: 'revoked',
} as const;
const message = { ...file, channelId: 'north', messageId: 'm1', oldUri: mapping.oldUri };
const member = { kind: 'member', id: 'reader' } as const;
const guest = { kind: 'external', id: 'reader' } as const;
const viewer = { ...member, access: 'view' } as const;
const denied = { ...guest, access: 'denied' } as const;
const source: LinkEvidence = {
	...file, scope: 'named', expiresAt, revoked: false, readers: [viewer, denied],
};
const target = { ...source, uri: mapping.newUri };
const fixture: CrossSystemReview = {
	syntheticReviewApproved: true, now, source, target,
	client: { ...target, readers: [denied, viewer] },
	approved: [member],
	references: [message, { ...message, channelId: 'south', messageId: 'm2' }],
	uriMap: [mapping],
};

type Report = ReturnType<typeof reconcileCrossSystemRefs>;

function blocked(changes: Partial<CrossSystemReview>, problem: Report['problems'][number]) {
	const result = reconcileCrossSystemRefs({ ...fixture, ...changes });
	expect(result.problems).toContain(problem);
	expect(result.reissue).toBeNull();
	expect(result.references).toHaveLength((changes.references ?? fixture.references).length);
	for (const ref of result.references) expect(ref.newUri).toBeNull();
	return result;
}

describe('H07 imported channel references', () => {
	it('keeps both message locations and previews one named recipient on the pinned version', () => {
		const report = reconcileCrossSystemRefs(fixture);
		expect(report.problems).toEqual([]);
		expect(report.references).toEqual(fixture.references.map((ref) => ({
			...ref, newUri: mapping.newUri, disposition: 'revoked', reason: null,
		})));
		expect(report.readers).toEqual([
			{ ...member, approved: true, source: 'view', target: 'view', client: 'view', issues: [] },
			{ ...guest, approved: false, source: 'denied', target: 'denied', client: 'denied', issues: [] },
		]);
		expect(report.reissue).toEqual({
			...file, uri: mapping.newUri, scope: 'named', expiresAt, recipients: [viewer],
		});
	});

	it('withholds the replacement when any reference slot is missing', () => {
		for (const references of [Array<typeof message>(1), [message]]) {
			references.length = 2;
			const result = reconcileCrossSystemRefs({ ...fixture, references });
			expect(result.problems).toContain('broken-reference');
			expect(result.reissue).toBeNull();
			for (const ref of result.references) expect(ref.newUri).toBeNull();
		}
	});

	it('rejects a non-string replacement even when all observations share it', () => {
		const uri = [mapping.newUri];
		const replacement = { ...target };
		const entry = { ...mapping };
		Reflect.set(replacement, 'uri', uri);
		Reflect.set(entry, 'newUri', uri);
		blocked({ target: replacement, client: replacement, uriMap: [entry] }, 'broken-reference');
	});

	it('allows an expired old link when the replacement is still valid', () => {
		const report = reconcileCrossSystemRefs({
			...fixture, uriMap: [{ ...mapping, disposition: 'expired' }],
		});
		expect(report.reissue?.uri).toBe(mapping.newUri);
		expect(report.references[0]).toMatchObject({ disposition: 'expired', newUri: mapping.newUri });
	});

	it('resolves aliases once and reports unknown retirement on the affected message', () => {
		const alias = { ...mapping, oldUri: 'https://source.invalid/share/alias' };
		const references = [message, { ...message, channelId: 'south', oldUri: alias.oldUri }];
		const report = reconcileCrossSystemRefs({ ...fixture, references, uriMap: [mapping, alias] });
		expect(report.reissue?.recipients).toEqual([viewer]);
		const unknown = blocked({
			references, uriMap: [mapping, { ...alias, disposition: 'unknown' }],
		}, 'old-link-unknown');
		expect(unknown.references.map((ref) => ref.disposition)).toEqual(['revoked', 'unknown']);
		blocked({ uriMap: [{ ...mapping, disposition: 'active' }] }, 'old-link-active');
	});

	it('does not guess a missing, ambiguous, stale or unsafe destination', () => {
		const check = (changes: Partial<CrossSystemReview>, reason: NonNullable<Report['references'][number]['reason']>) => {
			const result = blocked(changes, 'broken-reference');
			expect(result.references[0]).toMatchObject({ reason, newUri: null });
		};
		check({ uriMap: [] }, 'unmapped');
		check({ uriMap: [mapping, { ...mapping, newUri: 'https://target.invalid/other' }] }, 'ambiguous');
		check({ references: [{ ...message, versionId: 'v2' }] }, 'wrong-version');
		check({ target: { ...target, fileId: 'file-8' } }, 'wrong-version');
		check({ target: { ...target, versionId: 'latest' } }, 'wrong-version');
		check({ target: null }, 'missing-target');
		check({ references: [{ ...message, oldUri: 'javascript:invalid' }] }, 'invalid-reference');
		check({ uriMap: [{ ...mapping, newUri: mapping.oldUri }] }, 'wrong-uri');
		check({ uriMap: [{ ...mapping, newUri: 'https://target.invalid/other' }] }, 'wrong-uri');
		blocked({ references: [] }, 'no-references');
	});
});

describe('H07 controlled reissue preview', () => {
	it('requires approval, complete identity evidence and exact client readback', () => {
		blocked({ syntheticReviewApproved: false }, 'review-off');
		blocked({ approved: [] }, 'empty-audience');
		blocked({ approved: [member, { ...guest, id: ' ' }] }, 'invalid-identity');
		blocked({ source: { ...source, readers: [viewer, viewer, denied] } }, 'duplicate-identity');
		blocked({ client: null }, 'missing-readback');
		blocked({ client: { ...target, readers: [viewer] } }, 'unverified-reader');
		blocked({ client: { ...target, versionId: 'v4' } }, 'wrong-version');
		blocked({ client: { ...target, uri: mapping.oldUri } }, 'wrong-uri');
		blocked({ client: { ...target, expiresAt: expiresAt - 1 } }, 'expiry-mismatch');
	});

	it('flags only the duplicated identity and keeps its first observation', () => {
		const repeated = blocked({ approved: [member, member] }, 'duplicate-identity');
		expect(repeated.readers[0]?.issues).toEqual(['duplicate-identity']);
		const conflict = blocked({
			source: { ...source, readers: [{ ...member, access: 'denied' }, viewer, denied] },
		}, 'duplicate-identity');
		expect(conflict.readers[0]).toMatchObject({
			...member, source: 'denied', issues: ['duplicate-identity', 'access-expanded'],
		});
		expect(conflict.readers[1]).toMatchObject({ ...guest, issues: [] });
	});

	it('keeps only approved readers when a source audience is deliberately narrowed', () => {
		const external = { ...guest, access: 'view' } as const;
		const both = { ...target, readers: [external, viewer] };
		const narrowed = reconcileCrossSystemRefs({ ...fixture, source: both });
		expect(narrowed.reissue?.recipients).toEqual([viewer]);
		const approved = reconcileCrossSystemRefs({
			...fixture, source: both, target: both, client: both, approved: [member, guest],
		});
		expect(approved.reissue?.recipients).toEqual([viewer, external]);
	});

	it('detects extra readers on either side, including a client-only external identity', () => {
		const extra = { ...target, readers: [viewer, { ...guest, access: 'view' } as const] };
		const result = blocked({ client: extra }, 'unapproved-reader');
		expect(result.readers.find((row) => row.kind === 'external')?.issues)
			.toEqual(['unapproved-reader', 'access-expanded', 'client-mismatch']);
		blocked({ target: extra }, 'unapproved-reader');
		blocked({ source: extra, target: extra, client: extra }, 'unapproved-reader');
		blocked({ approved: [member, guest] }, 'approved-reader-denied');
		blocked({ approved: [member, guest], target: extra, client: extra }, 'access-expanded');
	});

	it('cannot restore revoked rights or substitute edit for download', () => {
		blocked({ source: { ...source, revoked: true } }, 'revoked');
		blocked({ target: { ...target, revoked: true } }, 'revoked');
		blocked({ source: { ...source, readers: [{ ...member, access: 'revoked' }, denied] } }, 'access-expanded');
		const download: LinkEvidence = { ...source, readers: [{ ...member, access: 'download' }, denied] };
		const edit = { ...target, readers: [{ ...member, access: 'edit' } as const, denied] };
		blocked({ source: download, target: edit, client: edit }, 'access-expanded');
		blocked({ client: edit }, 'access-expanded');
	});

	it('rejects wider scope, removed or extended expiry and the exact expiration instant', () => {
		blocked({ target: { ...target, scope: 'organization' } }, 'unsafe-scope');
		blocked({ client: { ...target, scope: 'public' } }, 'unsafe-scope');
		blocked({ target: { ...target, expiresAt: null } }, 'invalid-time');
		blocked({ now: Number.NaN }, 'invalid-time');
		blocked({ now: expiresAt }, 'expired');
		blocked({ target: { ...target, expiresAt: now } }, 'expired');
		const later = { ...target, expiresAt: expiresAt + 1 };
		blocked({ target: later, client: later }, 'expiry-extended');
	});

	it('allows a shorter, view-only replacement and freezes copies without freezing inputs', () => {
		const shorter = { ...target, expiresAt: expiresAt - 1 };
		const report = reconcileCrossSystemRefs({
			...fixture, target: shorter, client: shorter,
			source: { ...source, readers: [{ ...member, access: 'edit-download' }, denied] },
		});
		const { reissue } = report;
		if (!reissue) throw new Error(report.problems.join(', '));
		expect(reissue.expiresAt).toBe(shorter.expiresAt);
		expect(reissue.recipients).toEqual([viewer]);
		expect(reissue.recipients[0]).not.toBe(viewer);
		expect(Object.isFrozen(viewer)).toBe(false);
		for (const value of [
			report, report.problems, report.references, ...report.references, report.readers,
			...report.readers, ...report.readers.map((row) => row.issues),
			reissue, reissue.recipients, ...reissue.recipients,
		]) expect(Object.isFrozen(value)).toBe(true);
	});
});
