import { describe, expect, it, vi } from 'vitest';
import type { DriveNodeMeta, DriveQuickViewItem } from '$lib/drive/api';
import type { ShareSnapshot } from '$lib/drive/shareAudience';
import { copy } from './copy';
import {
	confirmedResend, filters, matchesReceipt, projectRows, quickReferences, resolveQuickView,
	type SharedNode, type SharedSnapshot
} from './shared';

const scope = { accountId: 'owner', authGeneration: 3, discoveryRevision: 5 };
const ref = { spaceId: '2', nodeId: '4', linkId: 'link', revision: 7 };
const member = { kind: 'member', id: 'Colleague' } as const;
const external = { kind: 'external', id: 'Partner' } as const;
const terms = { expiresAt: 500, canEdit: false, canDownload: true, recipients: [member, external] };
const current: ShareSnapshot = {
	ref, owner: { ...terms, id: scope.accountId, expiresAt: null },
	grants: [{
		kind: 'external', id: 'Independent', source: 'inherited', revoked: false,
		canEdit: true, canDownload: true, expiresAt: null
	}],
	link: terms
};
const sharing = { audience: 'named', expected: ref, current } as const;
const file: SharedNode = {
	accountId: scope.accountId, nodeId: 4, spaceId: 2, name: 'Draft', kind: 'file',
	headVersionId: 1, parentId: null, deletedAt: null, traverseOnly: false,
	capabilities: ['read_metadata', 'manage_acl'], favorite: true, lastOpenedAtMs: 50,
	sharedWithMe: true, sharedByMe: true, sharing
};
const snapshot: SharedSnapshot = { ...scope, nodes: [file], resend: vi.fn() };
const reviewed = projectRows(scope, snapshot, 'shared', 100)[0];

describe('permission-scoped Drive filters', () => {
	it('separates directions, sorts by live open time and keeps stars independent', () => {
		const source = { ...snapshot, nodes: [
			{ ...file, sharedByMe: false, lastOpenedAtMs: null },
			{ ...file, name: 'Notes', spaceId: 3, sharedWithMe: false, favorite: false },
			{ ...file, name: 'Report', nodeId: 6, sharedWithMe: false, lastOpenedAtMs: 99 }
		] };
		const names = (view: typeof filters[number]) => projectRows(scope, source, view, 100).map(row => row.name);
		expect(names('shared')).toEqual(['Draft']);
		expect(names('shares')).toEqual(['Notes', 'Report']);
		expect(names('recent')).toEqual(['Report', 'Notes']);
		expect(names('starred')).toEqual(['Draft', 'Report']);
	});

	it.each(filters)('rebuilds %s without foreign, ambiguous, deleted, traversal-only or denied names', view => {
		const nodes: SharedNode[] = [
			{ ...file, accountId: 'other' },
			{ ...file, nodeId: 5, deletedAt: 'deleted' },
			{ ...file, nodeId: 6, traverseOnly: true },
			{ ...file, nodeId: 7, capabilities: ['manage_acl'] },
			file, { ...file, capabilities: [] }
		];
		expect(projectRows(scope, { ...snapshot, nodes }, view, 100)).toEqual([]);
		for (const changed of [{ accountId: 'other' }, { authGeneration: 4 }, { discoveryRevision: 6 }]) {
			expect(projectRows({ ...scope, ...changed }, snapshot, view, 100)).toEqual([]);
		}
	});

	it('joins quick references to current metadata without using stale names or guessing link access', () => {
		const entry: DriveQuickViewItem = {
			kind: 'shared', nodeId: '4', spaceId: '2', nodeKind: 'file', name: 'Old', spaceName: 'Space'
		};
		const meta: DriveNodeMeta = {
			...file, capabilities: ['read_metadata'], branchCount: 0, sizeBytes: 0,
			contentSha256: null, contentType: null
		};
		expect(quickReferences('shared', [
			entry, { ...entry, kind: 'share' }, { ...entry, nodeId: '04' },
			{ ...entry, spaceId: '0' }, { ...entry, nodeId: '9007199254740993' }
		])).toEqual([entry]);
		const nodes = resolveQuickView(scope.accountId, 'shared', [entry], [
			meta, { ...meta, nodeId: 6 }, { ...meta, spaceId: 3 }, { ...meta, kind: 'folder' }
		]);
		expect(nodes).toHaveLength(1);
		const outgoing = { ...entry, kind: 'share' } as const;
		const managed: DriveNodeMeta = { ...meta, capabilities: ['read_metadata', 'manage_acl'] };
		expect(resolveQuickView(scope.accountId, 'shares', [outgoing], [meta])).toEqual([]);
		const malformed = { ...meta, capabilities: 'read_metadata,no_manage_acl' as unknown as DriveNodeMeta['capabilities'] };
		expect(resolveQuickView(scope.accountId, 'shares', [outgoing], [malformed])).toEqual([]);
		expect(resolveQuickView(scope.accountId, 'shares', [outgoing], [managed]))
			.toMatchObject([{ sharedWithMe: false, sharedByMe: true }]);
		for (const conflicting of [[managed, meta], [meta, managed]]) {
			expect(resolveQuickView(scope.accountId, 'shares', [outgoing], conflicting)).toEqual([]);
		}
		expect(projectRows(scope, { ...scope, nodes }, 'shared', 100)).toMatchObject([{ name: 'Draft', link: null }]);
		for (const view of ['shares', 'recent', 'starred'] as const) {
			expect(projectRows(scope, { ...scope, nodes }, view, 100)).toEqual([]);
		}
	});
});

describe('link audience and confirmation', () => {
	function changed(overrides: Partial<ShareSnapshot>): SharedSnapshot {
		return { ...snapshot, nodes: [{ ...file, sharing: { ...sharing, current: { ...current, ...overrides } } }] };
	}

	it('reviews only explicit recipients, with separate public and external risks', () => {
		expect(reviewed.link).toMatchObject({
			status: 'active', audience: 'named', external: true, recipients: [member, external],
			canEdit: false, canDownload: true, expiresAt: 500
		});
		const internal = changed({ link: { ...terms, recipients: [member] } });
		expect(projectRows(scope, internal, 'shared', 100)[0].link).toMatchObject({
			external: false, recipients: [member]
		});
		const nodes: SharedNode[] = [{ ...file, sharing: { ...sharing, audience: 'public' } }];
		expect(projectRows(scope, { ...snapshot, nodes }, 'shared', 100)[0].link).toMatchObject({
			audience: 'public', external: true
		});
		expect(confirmedResend(scope, { ...snapshot, nodes }, 'shared', reviewed, true, 100)).toBeNull();
	});

	it('requires explicit confirmation against the same login, filter, target and terms', () => {
		expect(confirmedResend(scope, snapshot, 'shared', reviewed, false, 100)).toBeNull();
		expect(confirmedResend(scope, snapshot, 'shared', reviewed, true, 499)).toEqual(ref);
		expect(confirmedResend(scope, snapshot, 'starred', reviewed, true, 100)).toBeNull();
		const next = { ...scope, authGeneration: 4 };
		expect(confirmedResend(next, { ...snapshot, ...next }, 'shared', reviewed, true, 100)).toBeNull();
		const updates: SharedSnapshot[] = [
			{ ...snapshot, resend: undefined },
			{ ...snapshot, nodes: [] },
			{ ...snapshot, nodes: [{ ...file, capabilities: ['read_metadata'] }] },
			{ ...snapshot, nodes: [{ ...file, name: 'Renamed' }] },
			changed({ owner: { ...current.owner, id: 'other' } }),
			changed({ link: { ...terms, canDownload: false } }),
			changed({ link: { ...terms, recipients: [member] } }),
			changed({ link: { ...terms, expiresAt: 400 } })
		];
		for (const update of updates) {
			expect(confirmedResend(scope, update, 'shared', reviewed, true, 100)).toBeNull();
		}
		expect(snapshot.resend).not.toHaveBeenCalled();
	});

	it('withdraws all recipients at expiry, revocation, stale revision or a reduced owner ceiling', () => {
		const cases = [
			[snapshot, 500, 'expired'],
			[changed({ owner: { ...current.owner, expiresAt: 100 } }), 100, 'expired'],
			[changed({ link: null }), 100, 'revoked'],
			[changed({ ref: { ...ref, revision: 8 } }), 100, 'unverified'],
			[changed({ ref: { ...ref, nodeId: '9' } }), 100, 'unverified'],
			[changed({ owner: { ...current.owner, recipients: [member] } }), 100, 'unverified'],
			[changed({ owner: { ...current.owner, canDownload: false } }), 100, 'unverified'],
			[changed({ link: { ...terms, expiresAt: NaN } }), 100, 'unverified'],
			[snapshot, NaN, 'unverified']
		] as const;
		for (const [source, now, status] of cases) {
			const row = projectRows(scope, source, 'shared', now)[0];
			expect(row.link?.status).toBe(status);
			expect(row.link).not.toHaveProperty('recipients');
			expect(confirmedResend(scope, source, 'shared', reviewed, true, now)).toBeNull();
		}
	});

	it('accepts only a rotation receipt for this exact link', () => {
		const next = { ...ref, revision: 8 };
		expect(matchesReceipt(ref, next)).toBe(true);
		for (const change of [{ revision: 7 }, { revision: 9 }, { linkId: 'other' }, { nodeId: '5' }, { spaceId: '3' }]) {
			expect(matchesReceipt(ref, { ...next, ...change })).toBe(false);
		}
	});
});

it('keeps all three local catalogs complete and uses formal address', () => {
	for (const dictionary of Object.values(copy)) {
		expect(Object.keys(dictionary).sort()).toEqual(Object.keys(copy.en).sort());
		expect(Object.values(dictionary).every(value => value.trim().length > 0)).toBe(true);
	}
	expect(copy.zh.consequence).toContain('您');
	expect(copy.de.consequence).toContain('Sie');
});
