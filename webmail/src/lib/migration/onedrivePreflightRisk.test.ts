import { describe, expect, it } from 'vitest';
import {
	assessOneDrivePreflightRisk,
	type OneDriveItem,
	type OneDrivePage,
	type OneDriveSelection,
} from './onedrivePreflightRisk';

const scope = { libraryId: 'library-a', snapshotId: 'snapshot-2024-06-15' };
const selection: OneDriveSelection = {
	...scope, approvedObjectIds: ['folder', 'file'], availableBytes: 13, maxVersions: 2,
};
const head = { versionId: 'v2', digest: 'digest-2', bytes: 8 };
const history = { versionId: 'v1', digest: 'digest-1', bytes: 5 };
const file: OneDriveItem = {
	libraryId: scope.libraryId, objectId: 'file', parentId: 'folder',
	name: 'Plan.xlsx', previousName: 'Draft.xlsx', kind: 'file', deleted: false,
	desktop: 'not-downloaded', versions: [head, history],
	protection: 'clear', retention: 'clear', permissions: [], links: [],
};
const folder: OneDriveItem = {
	...file, objectId: 'folder', parentId: null, name: 'Team', previousName: null,
	kind: 'folder', desktop: 'not-applicable', versions: [],
};
const first: OneDrivePage = { ...scope, cursor: null, nextCursor: 'second', items: [file] };
const second: OneDrivePage = { ...scope, cursor: 'second', nextCursor: null, items: [folder, file] };
const whole: OneDrivePage = { ...second, cursor: null };

function assess(
	items: readonly OneDriveItem[] = [folder, file],
	options: Partial<OneDriveSelection> = {},
) {
	const result = assessOneDrivePreflightRisk(
		{ ...selection, approvedObjectIds: items.map(item => item.objectId), ...options },
		[{ ...whole, items }],
	);
	if (result.status !== 'assessed') throw new Error(`Unexpected result: ${result.status}`);
	return result;
}

describe('OneDrive synthetic inventory', () => {
	it('replays out-of-order and overlapping pages once, preserving cloud-only history and rename', () => {
		const result = assessOneDrivePreflightRisk(selection, [second, first, { ...first }, second]);
		expect(result).toEqual(assess());
		if (result.status !== 'assessed') throw new Error(result.status);
		expect(result).toMatchObject({
			...scope, enabled: false, targetWrites: false, liveScan: 'pending', comparison: 'pending',
			blocked: false, maxObservedVersionDepth: 2,
			capacity: { currentBytes: 8, historyBytes: 5, requiredBytes: 13, shortfallBytes: 0 },
		});
		expect(result.rows).toMatchObject([
			{ objectId: 'folder', path: '/Team', versionDepth: 0 },
			{
				objectId: 'file', parentId: 'folder', path: '/Team/Plan.xlsx', previousName: 'Draft.xlsx',
				desktop: 'not-downloaded', versions: [head, history], versionDepth: 2, blockers: [],
			},
		]);
	});

	it('keeps distinct IDs across path reuse and omits deleted bytes from capacity', () => {
		const deleted = { ...file, objectId: 'old', deleted: true };
		const result = assess([folder, deleted, file]);
		expect(result.rows).toHaveLength(3);
		expect(result.rows[1]).toMatchObject({
			path: '/Team/Plan.xlsx', objectId: 'old', deleted: true, blockers: ['deleted'],
		});
		expect(result.capacity.requiredBytes).toBe(13);
		expect(result.blocked).toBe(true);
	});

	it('blocks capacity and version overruns independently without dropping history', () => {
		const tooLarge = assess(undefined, { availableBytes: 12 });
		expect(tooLarge.blocked).toBe(true);
		expect(tooLarge.capacity.shortfallBytes).toBe(1);
		const tooDeep = assess(undefined, { maxVersions: 1 });
		expect(tooDeep.blocked).toBe(true);
		expect(tooDeep.rows[1]).toMatchObject({ blockers: ['version-limit'], versions: [head, history] });
		expect(tooDeep.capacity.shortfallBytes).toBe(0);
	});

	it('distinguishes an absent version from a known empty file', () => {
		const absent = assess([folder, { ...file, versions: [] }]);
		expect(absent.capacity).toMatchObject({ requiredBytes: null, shortfallBytes: null });
		expect(absent.blocked).toBe(true);
		const empty = assess([folder, { ...file, versions: [{ ...head, bytes: 0 }] }], { availableBytes: 0 });
		expect(empty.capacity).toMatchObject({ requiredBytes: 0, shortfallBytes: 0 });
		expect(empty.blocked).toBe(false);
	});

	it('reports unknown protection, public or external links and retention separately', () => {
		const result = assess([
			{ ...folder, protection: 'unknown' },
			{ ...file, retention: 'conflict', links: [
				{ linkId: 'public', audience: 'anonymous', role: 'read', canDownload: false },
				{ linkId: 'partner', audience: 'external', role: 'edit', canDownload: true },
			] },
			{ ...file, objectId: 'copy', name: 'Copy', links: [
				{ linkId: 'staff', audience: 'internal', role: 'read', canDownload: true },
			] },
		], { availableBytes: 26 });
		expect(result.unknownProtection).toEqual(['folder']);
		expect(result.externalLinks).toEqual(['file']);
		expect(result.retentionConflicts).toEqual(['file']);
		expect(result.rows[1]?.blockers).toEqual(['retention-conflict', 'external-link']);
		expect(result.rows[2]?.blockers).toEqual([]);
		expect(result.blocked).toBe(true);
	});

	it('preserves effective rights per source without combining edit and download grants', () => {
		const permissions: OneDriveItem['permissions'] = [
			{ principalId: 'a', source: 'direct', external: false, role: 'edit', canDownload: false },
			{ principalId: 'a', source: 'inherited', external: false, role: 'read', canDownload: true },
			{ principalId: 'b', source: 'direct', external: true, role: 'read', canDownload: false },
		];
		const result = assess([folder, { ...file, permissions, desktop: 'download-prohibited' }]);
		expect(result.rows[1]).toMatchObject({
			permissions, desktop: 'download-prohibited', blockers: ['download-prohibited', 'external-principal'],
		});
		expect(result.capacity.requiredBytes).toBe(13);
		expect(result.blocked).toBe(true);
	});

	it('blocks unsupported items, incomplete metadata and unknown access', () => {
		const cases: readonly [Partial<OneDriveItem>, string][] = [
			[{ kind: 'unsupported' }, 'unsupported'],
			[{ versions: [] }, 'missing-content'],
			[{ versions: [{ ...head, digest: null }] }, 'missing-content'],
			[{ permissions: null }, 'unknown-access'],
			[{ links: null }, 'unknown-access'],
			[{ links: [{ linkId: 'x', audience: 'unknown', role: 'read', canDownload: false }] }, 'unknown-access'],
			[{ protection: 'protected' }, 'protected'],
			[{ retention: 'unknown' }, 'unknown-retention'],
		];
		for (const [change, reason] of cases) {
			const result = assess([folder, { ...file, ...change }]);
			expect(result.rows[1]?.blockers).toEqual([reason]);
			expect(result.blocked).toBe(true);
		}
	});

	it('freezes detached evidence without freezing the caller or copying link secrets', () => {
		const version = { ...head };
		const grant = { principalId: 'a', source: 'direct', external: false, role: 'read', canDownload: true } as const;
		const link = { linkId: 's', audience: 'internal', role: 'read', canDownload: false, url: 'omit-me' } as const;
		const result = assess([folder, { ...file, versions: [version], permissions: [grant], links: [link] }]);
		const row = result.rows[1];
		if (!row || !row.permissions || !row.links) throw new Error('Expected access evidence');
		version.bytes = 99;
		expect(row.versions[0]?.bytes).toBe(8);
		expect(row.links[0]).not.toHaveProperty('url');
		for (const value of [result, result.rows, result.capacity, result.externalLinks, row, row.blockers,
			row.versions, row.versions[0], row.permissions, row.permissions[0], row.links, row.links[0]]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		expect(Object.isFrozen(grant)).toBe(false);
		expect(Object.isFrozen(link)).toBe(false);
	});
});

describe('OneDrive manifest boundaries', () => {
	const grant = { principalId: 'a', source: 'direct', external: false, role: 'owner', canDownload: true } as const;
	const link = { linkId: 'staff', audience: 'internal', role: 'read', canDownload: false } as const;
	const malformed: readonly [keyof OneDriveItem, unknown][] = [
		['name', null],
		['previousName', 42],
		['kind', 'shortcut'],
		['deleted', 0],
		['desktop', 'pending'],
		['protection', 'unclassified'],
		['retention', 'expired'],
		['versions', [null]],
		['permissions', undefined],
		['permissions', [null]],
		['permissions', [{ ...grant, principalId: 7 }]],
		['permissions', [{ ...grant, source: 'implicit' }]],
		['permissions', [{ ...grant, external: 0 }]],
		['permissions', [{ ...grant, role: 'admin' }]],
		['permissions', [{ ...grant, canDownload: 'false' }]],
		['links', {}],
		['links', [null]],
		['links', [{ ...link, linkId: false }]],
		['links', [{ ...link, audience: 'public' }]],
		['links', [{ ...link, role: 'owner' }]],
		['links', [{ ...link, canDownload: 1 }]],
	];

	it.each(malformed)('rejects malformed %s evidence %j without publishing totals', (field, value) => {
		const item = { ...file, [field]: value };
		const result = assessOneDrivePreflightRisk(selection, [{ ...whole, items: [folder, item] }]);
		expect(result).toMatchObject({ status: 'rejected', reason: 'invalid-item', blocked: true });
		expect(result).not.toHaveProperty('rows');
		expect(result).not.toHaveProperty('capacity');
	});

	it('rejects repeated link IDs within one item even when the grants agree', () => {
		for (const duplicate of [link, { ...link, role: 'edit' } as const]) {
			const item = { ...file, links: [link, duplicate] };
			expect(assessOneDrivePreflightRisk(selection, [{ ...whole, items: [folder, item] }]))
				.toMatchObject({ status: 'rejected', reason: 'invalid-item', blocked: true });
		}
	});

	it('allows the same internal link ID on distinct items', () => {
		const result = assess([
			{ ...folder, links: [link] },
			{ ...file, desktop: 'downloaded', permissions: [grant], links: [link] },
		]);
		expect(result.blocked).toBe(false);
	});

	it('only returns a retry cursor for gaps and identifies omissions at the terminal page', () => {
		const gap = assessOneDrivePreflightRisk(selection, [first, first]);
		expect(gap).toMatchObject({ status: 'incomplete', retryCursor: 'second', liveScan: 'pending', blocked: true });
		expect(gap).not.toHaveProperty('capacity');
		expect(assessOneDrivePreflightRisk(selection, [second])).toMatchObject({
			status: 'incomplete', retryCursor: null,
		});
		const missing = assessOneDrivePreflightRisk(selection, [{ ...whole, items: [folder] }]);
		expect(missing).toMatchObject({ status: 'missing-objects', missing: ['file'] });
		expect(missing).not.toHaveProperty('rows');
	});

	it('rejects mixed snapshots, foreign libraries, objects and parent references without disclosure', () => {
		const pages: readonly OneDrivePage[] = [
			{ ...whole, snapshotId: 'stale' },
			{ ...whole, libraryId: 'other' },
			{ ...whole, items: [{ ...file, libraryId: 'other' }] },
			{ ...whole, items: [{ ...file, objectId: 'private' }] },
			{ ...whole, items: [{ ...file, parentId: 'private' }] },
		];
		for (const page of pages) {
			const result = assessOneDrivePreflightRisk(selection, [whole, page]);
			expect(result).toMatchObject({ status: 'rejected', reason: 'outside-scope', targetWrites: false });
			expect(result).not.toHaveProperty('rows');
			expect(JSON.stringify(result)).not.toContain('private');
		}
	});

	it('rejects forks, changed retries, disconnected pages and cursor loops', () => {
		const cases: readonly [readonly OneDrivePage[], string][] = [
			[[first, whole], 'conflicting-retry'],
			[[first, { ...first, items: [] }], 'conflicting-retry'],
			[[first, { ...second, items: [folder, { ...file, permissions: null }] }], 'conflicting-object'],
			[[whole, second], 'invalid-page'],
			[[first, { ...second, nextCursor: 'second' }], 'invalid-page'],
		];
		for (const [pages, reason] of cases) {
			expect(assessOneDrivePreflightRisk(selection, pages)).toMatchObject({ status: 'rejected', reason });
		}
	});

	it('rejects ambiguous hierarchy, traversal, duplicate versions and unsafe byte arithmetic', () => {
		const cases: readonly [readonly OneDriveItem[], string][] = [
			[[{ ...folder, parentId: 'folder' }, file], 'invalid-hierarchy'],
			[[{ ...folder, parentId: 'file' }, file], 'invalid-hierarchy'],
			[[folder, { ...file, name: '../escape' }], 'invalid-item'],
			[[folder, { ...file, versions: [head, head] }], 'invalid-item'],
			[[folder, { ...file, versions: [{ ...head, bytes: -1 }] }], 'invalid-item'],
			[[folder, { ...file, versions: [{ ...head, bytes: Number.MAX_SAFE_INTEGER }, history] }], 'unsafe-total'],
		];
		for (const [items, reason] of cases) {
			expect(assessOneDrivePreflightRisk(selection, [{ ...whole, items }]))
				.toMatchObject({ status: 'rejected', reason });
		}
	});

	it('rejects missing page and item slots without exposing totals', () => {
		const page = { ...whole, items: Array<OneDriveItem>(1) };
		for (const pages of [Array<OneDrivePage>(1), [page]]) {
			const result = assessOneDrivePreflightRisk(selection, pages);
			expect(result).toMatchObject({ status: 'rejected', blocked: true });
			expect(result).not.toHaveProperty('capacity');
			expect(result).not.toHaveProperty('rows');
		}
	});

	it('rejects empty or ambiguous approvals and invalid limits', () => {
		for (const invalid of [
			{ approvedObjectIds: [] }, { approvedObjectIds: ['file', 'file'] }, { approvedObjectIds: Array<string>(1) },
			{ availableBytes: Number.NaN }, { maxVersions: 1.5 },
		]) {
			expect(assessOneDrivePreflightRisk({ ...selection, ...invalid }, [whole]))
				.toMatchObject({ status: 'rejected', reason: 'invalid-selection' });
		}
	});
});
