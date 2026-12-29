// @vitest-environment node
// Synthetic unit/property-style tests for the offline-restart Drive mirror
// reconciliation engine (#1039 / F02). No filesystem, network or production
// state is touched: every observation is an explicitly constructed snapshot.
import { describe, expect, it } from 'vitest';
import type { NodeSnapshot, RootBinding } from './rootSelection.js';
import type { DriveChange } from './types.js';
import {
	LOCAL_READ_ERROR_CODES,
	canonicalizeReconcileIdentity,
	isLocalReadErrorCode,
	reconcileIdentityKey,
	reconcileOfflineRestart,
	type LocalScanEntry,
	type LocalScanIssue,
	type ReconcileIdentityInput,
	type ReconcileRequest,
	type RemoteChangeFeed,
	type RemoteListingObservation,
	type TrackedEntry,
} from './reconcile.js';

const ORIGIN = 'https://drive.example.test';
const ACCOUNT = '41';
const SPACE = '7';
const SYNC_ROOT = 'device-manager-a';
const FILE_CAPS = ['read_metadata', 'download'] as const;
const FOLDER_CAPS = ['traverse', 'list_children', 'read_metadata'] as const;

function shaOf(value: string | number): string {
	const text = String(value);
	let out = '';
	for (let block = 0; block < 8; block++) {
		let h = 2166136261 ^ (block + 1);
		for (let i = 0; i < text.length; i++) {
			h ^= text.charCodeAt(i);
			h = Math.imul(h, 16777619) >>> 0;
		}
		out += h.toString(16).padStart(8, '0');
	}
	return out;
}

function makeIdentity(overrides: Partial<ReconcileIdentityInput> = {}): ReconcileIdentityInput {
	return {
		accountId: ACCOUNT,
		spaceId: SPACE,
		syncRootId: SYNC_ROOT,
		sourceOrigin: ORIGIN,
		...overrides,
	};
}

function makeBinding(overrides: { origin?: string; accountId?: string; spaceId?: string } = {}): RootBinding {
	const spaceId = overrides.spaceId ?? SPACE;
	return {
		serverOrigin: overrides.origin ?? ORIGIN,
		accountId: overrides.accountId ?? ACCOUNT,
		spaceId,
		rootObject: { kind: 'space', id: spaceId },
	};
}

function fileNode(nodeId: number, name: string, overrides: Partial<NodeSnapshot> = {}): NodeSnapshot {
	return {
		nodeId,
		spaceId: SPACE,
		parentId: null,
		kind: 'file',
		name,
		deletedAt: null,
		headVersionId: nodeId * 10,
		contentSha256: shaOf(`node-${nodeId}`),
		sizeBytes: 100,
		capabilities: [...FILE_CAPS],
		traverseOnly: false,
		...overrides,
	};
}

function folderNode(nodeId: number, name: string, overrides: Partial<NodeSnapshot> = {}): NodeSnapshot {
	return {
		nodeId,
		spaceId: SPACE,
		parentId: null,
		kind: 'folder',
		name,
		deletedAt: null,
		headVersionId: null,
		contentSha256: null,
		sizeBytes: null,
		capabilities: [...FOLDER_CAPS],
		traverseOnly: false,
		...overrides,
	};
}

function tracked(node: NodeSnapshot, relPath: string = node.name, mtimeMs = 1000): TrackedEntry {
	return {
		relPath,
		nodeId: node.nodeId,
		kind: node.kind,
		headVersionId: node.headVersionId ?? null,
		contentSha256: node.contentSha256 ?? null,
		sizeBytes: node.sizeBytes ?? null,
		mtimeMs,
	};
}

function local(
	node: NodeSnapshot,
	relPath: string = node.name,
	overrides: Partial<LocalScanEntry> = {},
): LocalScanEntry {
	return {
		relPath,
		kind: node.kind,
		sizeBytes: node.sizeBytes ?? null,
		mtimeMs: 1000,
		contentSha256: node.contentSha256 ?? null,
		...overrides,
	};
}

const EMPTY_FEED: RemoteChangeFeed = { status: 'ok', changes: [], nextCursor: 'c2' };

function okFeed(changes: DriveChange[] = [], nextCursor = 'c2'): RemoteChangeFeed {
	return { status: 'ok', changes, nextCursor };
}

function listing(nodes: NodeSnapshot[], complete = true): RemoteListingObservation {
	return { nodes, complete };
}

interface RequestOverrides {
	identity?: ReconcileIdentityInput | null;
	localScan?: ReconcileRequest['localScan'];
	baseline?: ReconcileRequest['baseline'];
	remote?: ReconcileRequest['remote'];
	startup?: ReconcileRequest['startup'];
}

function makeRequest(overrides: RequestOverrides = {}): ReconcileRequest {
	return {
		identity: overrides.identity === undefined ? makeIdentity() : overrides.identity,
		localScan:
			overrides.localScan === undefined
				? { entries: [], issues: [], complete: true }
				: overrides.localScan,
		baseline: overrides.baseline === undefined ? { entries: [] } : overrides.baseline,
		remote:
			overrides.remote === undefined
				? { cursor: 'c1', changeFeed: EMPTY_FEED, listing: listing([]) }
				: overrides.remote,
		...(overrides.startup !== undefined ? { startup: overrides.startup } : {}),
	};
}

// One mapped file `a.txt` (node 1) with an unchanged local scan + remote
// listing, plus room for extra entries. Avoids the empty-root guard by
// construction when tests add a second entry.
function mappedBase(): {
	node: NodeSnapshot;
	localEntry: LocalScanEntry;
	trackedEntry: TrackedEntry;
} {
	const node = fileNode(1, 'a.txt');
	return { node, localEntry: local(node), trackedEntry: tracked(node) };
}

function diagnosticCodes(result: ReturnType<typeof reconcileOfflineRestart>): string[] {
	return result.diagnostics.map((diag) => diag.code);
}

function actionKinds(result: ReturnType<typeof reconcileOfflineRestart>): string[] {
	return result.actions.map((action) => action.kind);
}

// ── identity and scope isolation ───────────────────────────────────────────

describe('identity and scope isolation', () => {
	it('canonicalizes a complete identity and derives a deterministic scope key', () => {
		const validation = canonicalizeReconcileIdentity(makeIdentity());
		expect(validation.ok).toBe(true);
		if (!validation.ok) return;
		expect(validation.identity).toEqual({
			schema: 'setjoin.drive-reconcile/1',
			accountId: ACCOUNT,
			spaceId: SPACE,
			syncRootId: SYNC_ROOT,
			sourceOrigin: ORIGIN,
		});
		const key = reconcileIdentityKey(validation.identity);
		expect(reconcileIdentityKey(validation.identity)).toBe(key);

		const variants = [
			makeIdentity({ accountId: '42' }),
			makeIdentity({ spaceId: '8' }),
			makeIdentity({ syncRootId: 'device-manager-b' }),
			makeIdentity({ sourceOrigin: 'https://drive.other.test' }),
		];
		const keys = new Set([key]);
		for (const variant of variants) {
			const v = canonicalizeReconcileIdentity(variant);
			expect(v.ok).toBe(true);
			if (v.ok) keys.add(reconcileIdentityKey(v.identity));
		}
		expect(keys.size).toBe(5);
	});

	it('canonicalizes equivalent origin/string-number identity forms consistently', () => {
		const numeric = canonicalizeReconcileIdentity({
			accountId: 41,
			spaceId: 7,
			syncRootId: SYNC_ROOT,
			sourceOrigin: 'HTTPS://DRIVE.EXAMPLE.TEST:443',
		});
		const stringy = canonicalizeReconcileIdentity(makeIdentity());
		expect(numeric.ok).toBe(true);
		expect(stringy.ok).toBe(true);
		if (!numeric.ok || !stringy.ok) return;
		expect(numeric.identity).toEqual(stringy.identity);
	});

	it('rejects missing or malformed identity fields fail-closed', () => {
		const badIdentities: unknown[] = [
			null,
			undefined,
			{},
			{ ...makeIdentity(), accountId: undefined },
			{ ...makeIdentity(), spaceId: '' },
			{ ...makeIdentity(), syncRootId: ' padded ' },
			{ ...makeIdentity(), accountId: '041' },
			{ ...makeIdentity(), sourceOrigin: 'https://user:pass@drive.example.test' },
			{ ...makeIdentity(), sourceOrigin: 'https://drive.example.test/path' },
			{ ...makeIdentity(), sourceOrigin: 'ftp://drive.example.test' },
			{ ...makeIdentity(), syncRootId: 'has space' },
		];
		for (const bad of badIdentities) {
			const validation = canonicalizeReconcileIdentity(bad);
			expect(validation.ok).toBe(false);
			if (!validation.ok) expect(validation.code).toBe('invalid_identity');
		}
	});

	it('accepts a matching RootBinding and rejects every mismatch fail-closed', () => {
		const matching = canonicalizeReconcileIdentity({
			...makeIdentity(),
			rootBinding: makeBinding(),
		});
		expect(matching.ok).toBe(true);

		const mismatches: RootBinding[] = [
			makeBinding({ origin: 'https://drive.other.test' }),
			makeBinding({ accountId: '99' }),
			makeBinding({ spaceId: '8' }),
			{ ...makeBinding(), rootObject: { kind: 'space', id: '8' } },
		];
		for (const binding of mismatches) {
			const validation = canonicalizeReconcileIdentity({
				...makeIdentity(),
				rootBinding: binding,
			});
			expect(validation.ok).toBe(false);
			if (!validation.ok) expect(validation.code).toBe('identity_mismatch');
		}
	});

	it('halts the run before any action when identity is invalid', () => {
		const base = mappedBase();
		const result = reconcileOfflineRestart(
			makeRequest({
				identity: makeIdentity({ accountId: '' }),
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed([], 'c2'), listing: listing([base.node]) },
			}),
		);
		expect(result.ok).toBe(false);
		expect(result.halted).toBe(true);
		expect(result.identity).toBeNull();
		expect(result.scopeKey).toBeNull();
		expect(result.actions).toEqual([]);
		expect(result.mapping).toEqual([]);
		expect(result.cursor).toEqual({ previous: null, next: null, advanced: false, action: 'halted' });
		expect(diagnosticCodes(result)).toContain('invalid_identity');
	});

	it('halts on root binding mismatch with identity_mismatch', () => {
		const result = reconcileOfflineRestart(
			makeRequest({
				identity: makeIdentity({ rootBinding: makeBinding({ spaceId: '8' }) }),
			}),
		);
		expect(result.halted).toBe(true);
		expect(diagnosticCodes(result)).toContain('identity_mismatch');
		expect(result.actions).toEqual([]);
	});

	it('rejects a remote listing node from another space and suppresses absence deletes', () => {
		const base = mappedBase();
		const foreign = fileNode(1, 'a.txt', { spaceId: '8' });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([foreign]) },
			}),
		);
		expect(diagnosticCodes(result)).toContain('remote_scope_mismatch');
		expect(result.actions).toEqual([]);
		expect(result.blocked.some((entry) => entry.status === 'deferred' && entry.relPath === 'a.txt')).toBe(true);
		expect(result.mapping.map((entry) => entry.nodeId)).toEqual([1]);
	});

	it('never grants download permission and excludes a file without explicit download capability', () => {
		const base = mappedBase();
		const newFile = fileNode(2, 'b.txt', { capabilities: ['read_metadata'] });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, newFile]) },
			}),
		);
		expect(result.grantsDownloadPermission).toBe(false);
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(result.excluded.some((entry) => entry.reason === 'download_not_granted' && entry.nodeId === 2)).toBe(true);
		expect(diagnosticCodes(result)).toContain('download_not_granted');
	});
});

describe('Blind Stage-3 v6 P1 regressions', () => {
	function mappingPaths(mapping: readonly TrackedEntry[]): Record<number, string> {
		return Object.fromEntries(mapping.map((entry) => [entry.nodeId, entry.relPath]));
	}

	it('V6-1 preserves original-case inherited destination paths across the folder move pass', () => {
		const folder = folderNode(10, 'Docs');
		const child = fileNode(11, 'Report.txt', { parentId: 10 });
		const movedFolder = folderNode(10, 'Archive');
		const renamedChild = fileNode(11, 'Final.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');

		const run1 = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'Docs'), tracked(child, 'Docs/Report.txt'), tracked(keep)],
				},
				localScan: {
					entries: [
						local(folder, 'Docs'),
						local(child, 'Docs/Report.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, renamedChild, keep], true),
				},
			}),
		);
		expect(run1.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 10,
				fromRelPath: 'Docs',
				toRelPath: 'Archive',
				entryKind: 'folder',
			},
		]);
		expect(run1.conflicts).toEqual([]);
		expect(mappingPaths(run1.mapping)).toEqual({
			2: 'keep.txt',
			10: 'Archive',
			11: 'Archive/Report.txt',
		});

		const run2 = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: run1.mapping },
				localScan: {
					entries: [
						local(movedFolder, 'Archive'),
						local(child, 'Archive/Report.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, renamedChild, keep], true),
				},
			}),
		);
		expect(run2.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 11,
				fromRelPath: 'Archive/Report.txt',
				toRelPath: 'Archive/Final.txt',
				entryKind: 'file',
			},
		]);
		expect(run2.conflicts).toEqual([]);
		expect(mappingPaths(run2.mapping)).toEqual({
			2: 'keep.txt',
			10: 'Archive',
			11: 'Archive/Final.txt',
		});

		const run3 = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: run2.mapping },
				localScan: {
					entries: [
						local(movedFolder, 'Archive'),
						local(renamedChild, 'Archive/Final.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c2',
					changeFeed: okFeed([], 'c3'),
					listing: listing([movedFolder, renamedChild, keep], true),
				},
			}),
		);
		expect(run3.actions).toEqual([]);
		expect(run3.conflicts).toEqual([]);
		expect(run3.cursor.advanced).toBe(true);
	});

	it('V6-2 reserves inherited folder-move destinations before file plans', () => {
		for (const fileName of ['a.txt', 'z.txt']) {
			const movedFile = fileNode(1, fileName);
			const folder = folderNode(2, 'dir');
			const child = fileNode(3, 'child.txt', { parentId: 2 });
			const movedFolder = folderNode(2, 'dest');
			const renamedChild = fileNode(3, 'child2.txt', { parentId: 2 });
			const movedIntoDest = fileNode(1, 'child.txt', { parentId: 2 });
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: {
						entries: [
							tracked(movedFile, fileName),
							tracked(folder, 'dir'),
							tracked(child, 'dir/child.txt'),
						],
					},
					localScan: {
						entries: [
							local(movedFile, fileName),
							local(folder, 'dir'),
							local(child, 'dir/child.txt'),
						],
						issues: [],
						complete: true,
					},
					remote: {
						cursor: 'c1',
						changeFeed: okFeed([], 'c2'),
						listing: listing([movedFolder, renamedChild, movedIntoDest], true),
					},
				}),
			);
			expect(actionKinds(result)).toEqual(['apply_remote_move']);
			expect(result.actions).toEqual([
				{
					kind: 'apply_remote_move',
					nodeId: 2,
					fromRelPath: 'dir',
					toRelPath: 'dest',
					entryKind: 'folder',
				},
			]);
			expect(result.actions.some((action) => 'nodeId' in action && action.nodeId === 1)).toBe(false);
			const foldedPaths = result.mapping.map((entry) => entry.relPath.toLowerCase());
			expect(new Set(foldedPaths).size).toBe(result.mapping.length);
			expect(mappingPaths(result.mapping)).toEqual({
				1: fileName,
				2: 'dest',
				3: 'dest/child.txt',
			});
			expect(result.conflicts).toContainEqual(
				expect.objectContaining({
					kind: 'path_collision',
					relPath: 'dest/child.txt',
					nodeId: 1,
				}),
			);
			expect(result.cursor.advanced).toBe(false);
		}
	});

	it('V6-2 defers early files while a folder move is deferred and before protected deletes', () => {
		const folder = folderNode(10, 'dir');
		const file = fileNode(1, 'a.txt');
		const keep = fileNode(2, 'keep.txt');
		const movedFolder = folderNode(10, 'dest');
		const movedFile = fileNode(1, 'a.txt', { parentId: 10 });
		const deferredRun = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(folder, 'dir'), tracked(file, 'a.txt'), tracked(keep)] },
				localScan: {
					entries: [
						local(folder, 'dir'),
						local(file, 'a.txt'),
						local(keep),
						local(fileNode(50, 'new.txt', { parentId: 10 }), 'dir/untracked.txt'),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, movedFile, keep], true),
				},
			}),
		);
		expect(actionKinds(deferredRun)).not.toContain('apply_remote_move');
		expect(actionKinds(deferredRun)).not.toContain('upload_new');
		expect(mappingPaths(deferredRun.mapping)).toEqual({
			1: 'a.txt',
			2: 'keep.txt',
			10: 'dir',
		});
		expect(deferredRun.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'a.txt',
				nodeId: 1,
				code: 'folder_descendants_pending',
			}),
		);
		expect(deferredRun.cursor.advanced).toBe(false);

		const remoteDeletedFolder = folderNode(10, 'zzz');
		const moveSource = fileNode(1, 'a.txt');
		const keep2 = fileNode(2, 'keep.txt');
		const localMoved = local(moveSource, 'zzz/a.txt', {
			contentSha256: moveSource.contentSha256,
			sizeBytes: moveSource.sizeBytes,
		});
		const protectedRun = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(remoteDeletedFolder, 'zzz'),
						tracked(moveSource, 'a.txt'),
						tracked(keep2),
					],
				},
				localScan: {
					entries: [local(remoteDeletedFolder, 'zzz'), localMoved, local(keep2)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([moveSource, keep2], true),
				},
			}),
		);
		expect(actionKinds(protectedRun)).not.toContain('move_rename');
		expect(mappingPaths(protectedRun.mapping)).toEqual({
			1: 'a.txt',
			2: 'keep.txt',
			10: 'zzz',
		});
		expect(protectedRun.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'zzz/a.txt',
				code: 'folder_descendants_pending',
			}),
		);
		expect(protectedRun.cursor.advanced).toBe(false);
	});

	it('V6-3 ignores non-lifecycle feed ops when tracking latest node ops', () => {
		const node = fileNode(10, 'a.txt');
		const tombstoned = fileNode(10, 'a.txt', { deletedAt: '2026-01-01T00:00:00Z' });
		const restoreSkew = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(node, 'a.txt')] },
				localScan: { entries: [local(node, 'a.txt')], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(
						[
							{ nodeId: 10, op: 'restore', seq: 1 },
							{ nodeId: 10, op: 'member', seq: 2 },
						],
						'c2',
					),
					listing: listing([tombstoned], true),
				},
			}),
		);
		expect(actionKinds(restoreSkew)).not.toContain('apply_remote_delete');
		expect(diagnosticCodes(restoreSkew)).toContain('remote_snapshot_integrity');
		expect(restoreSkew.cursor).toEqual({
			previous: 'c1',
			next: 'c1',
			advanced: false,
			action: 'unchanged',
		});
		expect(mappingPaths(restoreSkew.mapping)).toEqual({ 10: 'a.txt' });

		const trashStale = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(node, 'a.txt')] },
				localScan: { entries: [local(node, 'a.txt')], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(
						[
							{ nodeId: 10, op: 'trash', seq: 1 },
							{ nodeId: 10, op: 'member', seq: 2 },
						],
						'c2',
					),
					listing: listing([node], true),
				},
			}),
		);
		expect(trashStale.actions).toEqual([
			{ kind: 'apply_remote_delete', nodeId: 10, relPath: 'a.txt' },
		]);
		expect(trashStale.cursor.advanced).toBe(false);
		expect(trashStale.cursor.next).toBe('c1');
		expect(trashStale.mapping).toEqual([]);
	});

	it('V6-4 never downloads or moves remote changes into a protected remotely deleted folder', () => {
		const folder = folderNode(10, 'dir');
		const oldChild = fileNode(11, 'old.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const movedSource = fileNode(30, 'b.txt');
		const recreatedFolder = folderNode(20, 'dir');
		const newChild = fileNode(21, 'new.txt', { parentId: 20 });
		const movedRemote = fileNode(30, 'moved.txt', { parentId: 20 });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(folder, 'dir'),
						tracked(oldChild, 'dir/old.txt'),
						tracked(keep, 'keep.txt'),
						tracked(movedSource, 'b.txt'),
					],
				},
				localScan: {
					entries: [
						local(folder, 'dir'),
						local(oldChild, 'dir/old.txt', { contentSha256: shaOf('local-edit') }),
						local(keep, 'keep.txt'),
						local(movedSource, 'b.txt'),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([recreatedFolder, newChild, keep, movedRemote], true),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(actionKinds(result)).not.toContain('apply_remote_move');
		expect(result.mapping.some((entry) => entry.nodeId === 21)).toBe(false);
		expect(mappingPaths(result.mapping)).toEqual({
			2: 'keep.txt',
			10: 'dir',
			11: 'dir/old.txt',
			30: 'b.txt',
		});
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir/new.txt',
				nodeId: 21,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir/moved.txt',
				nodeId: 30,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.conflicts).toContainEqual(
			expect.objectContaining({ kind: 'path_collision', relPath: 'dir', nodeId: 20 }),
		);
		expect(result.cursor.advanced).toBe(false);
	});

	it('V6-P2 normalizes SHA-256 hex casing across baseline, local and remote', () => {
		const node = fileNode(10, 'a.txt');
		const upper = node.contentSha256?.toUpperCase() ?? '';
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [{ ...tracked(node, 'a.txt'), contentSha256: upper }] },
				localScan: {
					entries: [local(node, 'a.txt', { contentSha256: node.contentSha256?.toLowerCase() })],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([fileNode(10, 'a.txt', { contentSha256: upper })], true),
				},
			}),
		);
		expect(result.actions).toEqual([]);
		expect(result.conflicts).toEqual([]);
		expect(result.mapping).toHaveLength(1);
		expect(result.mapping[0]?.contentSha256).toBe(node.contentSha256);
	});
});

// ── offline local rescan ───────────────────────────────────────────────────

describe('offline local rescan', () => {
	it('detects an untracked local addition as upload_new', () => {
		const base = mappedBase();
		const added = local(fileNode(50, 'new.txt'));
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry, added], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node]) },
			}),
		);
		expect(result.ok).toBe(true);
		expect(result.actions).toEqual([
			{
				kind: 'upload_new',
				relPath: 'new.txt',
				entryKind: 'file',
				contentSha256: added.contentSha256,
				sizeBytes: added.sizeBytes,
			},
		]);
		expect(result.mapping).toHaveLength(1);
	});

	it('detects local content modifications as upload_modified', () => {
		const base = mappedBase();
		const modified = local(base.node, 'a.txt', { contentSha256: shaOf('changed-content') });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [modified], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node]) },
			}),
		);
		expect(result.actions).toEqual([
			{
				kind: 'upload_modified',
				relPath: 'a.txt',
				nodeId: 1,
				contentSha256: shaOf('changed-content'),
				sizeBytes: 100,
			},
		]);
		expect(result.mapping[0]?.contentSha256).toBe(shaOf('changed-content'));
	});

	it('detects mtime-only and size-only modifications', () => {
		const base = mappedBase();
		const mtimeOnly = local(base.node, 'a.txt', { mtimeMs: 2000 });
		const mtimeResult = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [mtimeOnly], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node]) },
			}),
		);
		expect(actionKinds(mtimeResult)).toEqual(['upload_modified']);
		expect(mtimeResult.mapping[0]?.mtimeMs).toBe(2000);

		const sizeOnly = local(base.node, 'a.txt', { sizeBytes: 101 });
		const sizeResult = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [sizeOnly], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node]) },
			}),
		);
		expect(actionKinds(sizeResult)).toEqual(['upload_modified']);
		expect(sizeResult.mapping[0]?.sizeBytes).toBe(101);
	});

	it('detects a unique content-identical move/rename as move_rename', () => {
		const base = mappedBase();
		const renamed = local(base.node, 'renamed.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [renamed], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node]) },
			}),
		);
		expect(result.actions).toEqual([
			{ kind: 'move_rename', nodeId: 1, fromRelPath: 'a.txt', toRelPath: 'renamed.txt' },
		]);
		expect(result.conflicts).toEqual([]);
		// The proposed mapping follows the local rename.
		expect(result.mapping[0]?.relPath).toBe('renamed.txt');
	});

	it('does not guess an ambiguous move/rename and defers both sides without deletion', () => {
		const base = mappedBase();
		const second = fileNode(2, 'b.txt', {
			contentSha256: base.node.contentSha256,
			sizeBytes: base.node.sizeBytes,
		});
		const untrackedA = local(base.node, 'copy-a.txt');
		const untrackedB = local(base.node, 'copy-b.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(second)] },
				localScan: {
					entries: [untrackedA, untrackedB],
					issues: [],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, second]) },
			}),
		);
		expect(diagnosticCodes(result)).toContain('ambiguous_move');
		expect(actionKinds(result)).not.toContain('propagate_local_delete');
		expect(actionKinds(result)).not.toContain('upload_new');
		expect(result.blocked.filter((entry) => entry.code === 'ambiguous_move')).toHaveLength(2);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});

	it('confirms a missing local item as propagate_local_delete', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [base.trackedEntry, tracked(keep)],
				},
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, keep]) },
			}),
		);
		expect(result.actions).toEqual([
			{ kind: 'propagate_local_delete', nodeId: 1, relPath: 'a.txt' },
		]);
		expect(result.mapping.map((entry) => entry.nodeId)).toEqual([2]);
	});

	it('defers missing local items when the scan is incomplete', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [local(keep)], issues: [], complete: false },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, keep]) },
			}),
		);
		expect(result.actions).toEqual([]);
		expect(
			result.blocked.some(
				(entry) => entry.status === 'deferred' && entry.relPath === 'a.txt' && entry.code === 'scan_incomplete',
			),
		).toBe(true);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});

	it('defers a missing folder with moved descendants and still plans the descendant move', () => {
		const folder = folderNode(10, 'dir');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const trackedFolder = tracked(folder, 'dir');
		const trackedChild = tracked(child, 'dir/f.txt');
		const renamedFolder = local(folderNode(10, 'dir2'), 'dir2');
		const renamedChild = local(child, 'dir2/f.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [trackedFolder, trackedChild, tracked(keep)] },
				localScan: {
					entries: [renamedFolder, renamedChild, local(keep)],
					issues: [],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([folder, child, keep]) },
			}),
		);
		expect(actionKinds(result)).not.toContain('propagate_local_delete');
		expect(result.actions).toContainEqual({
			kind: 'move_rename',
			nodeId: 11,
			fromRelPath: 'dir/f.txt',
			toRelPath: 'dir2/f.txt',
		});
		expect(result.actions).toContainEqual({
			kind: 'upload_new',
			relPath: 'dir2',
			entryKind: 'folder',
			contentSha256: null,
			sizeBytes: null,
		});
		expect(result.blocked.some((entry) => entry.code === 'folder_descendants_pending')).toBe(true);
		expect(result.mapping.some((entry) => entry.nodeId === 10)).toBe(true);
	});

	it('propagates a fully deleted folder once and absorbs descendant delete actions', () => {
		const folder = folderNode(10, 'dir');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(child, 'dir/f.txt'), tracked(keep)],
				},
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([folder, child, keep]) },
			}),
		);
		expect(result.actions).toEqual([
			{ kind: 'propagate_local_delete', nodeId: 10, relPath: 'dir' },
		]);
		expect(result.mapping.map((entry) => entry.nodeId)).toEqual([2]);
	});

	it('ignores the root marker and foreign sync markers in the local scan', () => {
		const base = mappedBase();
		const marker = local(fileNode(99, '.setjoin-sync-root.json'), '.setjoin-sync-root.json');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry, marker], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node]) },
			}),
		);
		expect(result.actions).toEqual([]);
		expect(result.mapping).toHaveLength(1);
	});
});

describe('F02 cold restart (#966)', () => {
	const startup = { trigger: 'startup', watchEvents: [] } as const;

	it('uploads a file created while stopped once and adopts the server node after restart', () => {
		const created = fileNode(42, 'fresh.txt');
		const localScan = { entries: [local(created)], complete: true };
		const first = reconcileOfflineRestart(makeRequest({ startup, localScan }));
		expect(first.actions).toEqual([{
			kind: 'upload_new', relPath: created.name, entryKind: 'file',
			contentSha256: created.contentSha256, sizeBytes: created.sizeBytes,
		}]);
		expect(first.mapping).toEqual([]);

		// The upload landed before the new node ID was saved locally.
		const recovered = reconcileOfflineRestart(makeRequest({
			startup, localScan, baseline: { entries: first.mapping },
			remote: {
				cursor: first.cursor.next, listing: listing([created]),
				changeFeed: okFeed([{ nodeId: 42, op: 'create', seq: 1 }], 'c3'),
			},
		}));
		expect(recovered.actions).toEqual([{
			kind: 'rebuild_mapping', nodeId: 42, relPath: 'fresh.txt', entryKind: 'file',
		}]);
		expect(recovered.mapping).toEqual([tracked(created)]);
		expect(recovered.cursor.next).toBe('c3');

		const replay = reconcileOfflineRestart(makeRequest({
			startup, localScan, baseline: { entries: recovered.mapping },
			remote: { cursor: recovered.cursor.next, listing: listing([created]), changeFeed: okFeed([], 'c4') },
		}));
		expect(replay.actions).toEqual([]);
		expect(replay.mapping).toEqual(recovered.mapping);
		expect(replay.cursor.next).toBe('c4');
	});

	it('uploads a tracked edit once and keeps the same node and local mtime across the server echo', () => {
		const base = mappedBase();
		const edited = fileNode(1, 'a.txt', { headVersionId: 11, contentSha256: shaOf('offline edit') });
		const localScan = { entries: [local(edited, 'a.txt', { mtimeMs: 2000 })], complete: true };
		const first = reconcileOfflineRestart(makeRequest({
			startup, localScan, baseline: { entries: [base.trackedEntry] },
			remote: { cursor: 'c1', listing: listing([base.node]), changeFeed: okFeed() },
		}));
		expect(first.actions).toEqual([{
			kind: 'upload_modified', nodeId: 1, relPath: 'a.txt',
			contentSha256: edited.contentSha256, sizeBytes: edited.sizeBytes,
		}]);
		const echo = reconcileOfflineRestart(makeRequest({
			startup, localScan, baseline: { entries: first.mapping },
			remote: {
				cursor: first.cursor.next, listing: listing([edited]),
				changeFeed: okFeed([{ nodeId: 1, op: 'update', seq: 1 }], 'c3'),
			},
		}));
		expect(echo.actions).toEqual([]);
		expect(echo.mapping).toEqual([tracked(edited, 'a.txt', 2000)]);
		expect(echo.cursor.next).toBe('c3');

		const replay = reconcileOfflineRestart(makeRequest({
			startup, localScan, baseline: { entries: echo.mapping },
			remote: { cursor: echo.cursor.next, listing: listing([edited]), changeFeed: okFeed([], 'c4') },
		}));
		expect(replay.actions).toEqual([]);
		expect(replay.mapping).toEqual(echo.mapping);
		expect(replay.cursor.next).toBe('c4');
	});

	it('keeps the old head when matching bytes lack a download grant', () => {
		const base = mappedBase();
		const denied = fileNode(1, 'a.txt', { headVersionId: 11, capabilities: ['read_metadata'] });
		const result = reconcileOfflineRestart(makeRequest({
			startup, baseline: { entries: [base.trackedEntry] },
			localScan: { entries: [base.localEntry], complete: true },
			remote: { cursor: 'c1', listing: listing([denied]), changeFeed: okFeed() },
		}));
		expect(result.actions).toEqual([]);
		expect(result.mapping).toEqual([base.trackedEntry]);
		expect(result.blocked).toMatchObject([{ nodeId: 1, code: 'download_not_granted' }]);
		expect(result.cursor.next).toBe('c1');
	});

	it('defers a possible rename on a partial scan instead of creating a duplicate node', () => {
		const base = mappedBase();
		const entries = [local(base.node, 'renamed.txt')];
		const request = makeRequest({
			startup, baseline: { entries: [base.trackedEntry] },
			localScan: { entries, complete: false },
			remote: { cursor: 'c1', listing: listing([base.node]), changeFeed: okFeed() },
		});
		const partial = reconcileOfflineRestart(request);
		expect(partial.actions).toEqual([]);
		expect(partial.mapping).toEqual([base.trackedEntry]);
		expect(partial.blocked).toMatchObject([
			{ relPath: 'a.txt', code: 'scan_incomplete' },
			{ relPath: 'renamed.txt', code: 'scan_incomplete' },
		]);
		expect(partial.cursor.next).toBe('c1');
		const retry = reconcileOfflineRestart({ ...request, localScan: { entries, complete: true } });
		expect(retry.actions).toEqual([{
			kind: 'move_rename', nodeId: 1, fromRelPath: 'a.txt', toRelPath: 'renamed.txt',
		}]);
		expect(retry.mapping).toEqual([tracked(base.node, 'renamed.txt')]);
	});

	it('preserves a missing file until a complete remote snapshot confirms the unchanged node', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const entries = [base.trackedEntry, tracked(keep)];
		const restart = (complete: boolean, changes: DriveChange[] = []) => reconcileOfflineRestart(makeRequest({
			startup, baseline: { entries }, localScan: { entries: [local(keep)], complete: true },
			remote: { cursor: 'c1', listing: listing([base.node, keep], complete), changeFeed: okFeed(changes) },
		}));
		const partial = restart(false);
		expect(partial.actions).toEqual([]);
		expect(partial.mapping).toEqual(entries);
		expect(partial.blocked).toMatchObject([{ nodeId: 1, status: 'deferred', code: 'remote_partial_listing' }]);
		expect(partial.cursor.next).toBe('c1');

		const skewed = restart(true, [{ nodeId: 3, op: 'create', seq: 1 }]);
		expect(skewed.actions).toEqual([]);
		expect(skewed.mapping).toEqual(entries);
		expect(skewed.blocked).toMatchObject([{ nodeId: 1, status: 'deferred', code: 'remote_snapshot_integrity' }]);
		expect(skewed.cursor.next).toBe('c1');

		const confirmed = restart(true);
		expect(confirmed.actions).toEqual([{ kind: 'propagate_local_delete', nodeId: 1, relPath: 'a.txt' }]);
		expect(confirmed.mapping).toEqual([tracked(keep)]);
	});
});

// ── proactive startup rescan ───────────────────────────────────────────────

describe('proactive startup reconciliation', () => {
	it('runs an active rescan even when watch/FS events were dropped or empty', () => {
		const base = mappedBase();
		const untracked = local(fileNode(50, 'offline-add.txt'));
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [untracked], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node]) },
				startup: { trigger: 'startup', watchEvents: [], eventsDropped: true },
			}),
		);
		expect(result.proactive).toBe(true);
		expect(result.trigger).toBe('startup');
		expect(result.watchGapCovered).toBe(true);
		expect(result.actions).toContainEqual({
			kind: 'upload_new',
			relPath: 'offline-add.txt',
			entryKind: 'file',
			contentSha256: untracked.contentSha256,
			sizeBytes: untracked.sizeBytes,
		});
		expect(result.actions).toContainEqual({
			kind: 'propagate_local_delete',
			nodeId: 1,
			relPath: 'a.txt',
		});
	});

	it('supports resume/manual triggers and defaults missing/invalid triggers to startup', () => {
		const resume = reconcileOfflineRestart(
			makeRequest({ startup: { trigger: 'resume', eventsDropped: false } }),
		);
		expect(resume.trigger).toBe('resume');
		expect(resume.proactive).toBe(true);
		expect(resume.watchGapCovered).toBe(false);

		const manual = reconcileOfflineRestart(makeRequest({ startup: { trigger: 'manual' } }));
		expect(manual.trigger).toBe('manual');

		const invalid = reconcileOfflineRestart(
			makeRequest({ startup: { trigger: 'bogus' as unknown as 'startup' } }),
		);
		expect(invalid.trigger).toBe('startup');
		expect(invalid.proactive).toBe(true);
	});
});

// ── disk read errors never become deletions ────────────────────────────────

describe('disk read errors never propagate as deletions', () => {
	it.each(LOCAL_READ_ERROR_CODES)(
		'marks a tracked item blocked_unreadable for %s and preserves mapping',
		(code) => {
			const base = mappedBase();
			const keep = fileNode(2, 'keep.txt');
			const issues: LocalScanIssue[] = [{ relPath: 'a.txt', code }];
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: { entries: [base.trackedEntry, tracked(keep)] },
					localScan: { entries: [local(keep)], issues, complete: true },
					remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, keep]) },
				}),
			);
			expect(actionKinds(result)).not.toContain('propagate_local_delete');
			expect(actionKinds(result)).not.toContain('apply_remote_delete');
			expect(result.blocked).toContainEqual(
				expect.objectContaining({
					status: 'blocked_unreadable',
					relPath: 'a.txt',
					nodeId: 1,
					code,
				}),
			);
			expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
			expect(
				result.diagnostics.some((diag) => diag.code === 'blocked_unreadable' && diag.errno === code),
			).toBe(true);
		},
	);

	it('recognizes read error codes case-insensitively and rejects non-read codes', () => {
		expect(isLocalReadErrorCode('eacces')).toBe(true);
		expect(isLocalReadErrorCode('EPERM')).toBe(true);
		expect(isLocalReadErrorCode('EBUSY')).toBe(true);
		expect(isLocalReadErrorCode('EIO')).toBe(true);
		expect(isLocalReadErrorCode('LOCKED')).toBe(true);
		expect(isLocalReadErrorCode('UNREADABLE')).toBe(true);
		expect(isLocalReadErrorCode('ENOENT')).toBe(false);
	});

	it('an unreadable directory blocks all mapped descendants without deleting them', () => {
		const folder = folderNode(10, 'dir');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(child, 'dir/f.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(keep)],
					issues: [{ relPath: 'dir', code: 'EACCES', kind: 'folder', message: 'directory denied' }],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([folder, child, keep]) },
			}),
		);
		expect(result.actions).toEqual([]);
		expect(
			result.blocked.filter(
				(entry) => entry.status === 'blocked_unreadable' && (entry.nodeId === 10 || entry.nodeId === 11),
			),
		).toHaveLength(2);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10, 11]);
	});

	it('a locked untracked local item is blocked and never uploaded or deleted', () => {
		const keep = fileNode(2, 'keep.txt');
		const locked = local(fileNode(50, 'locked.txt'));
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(keep)] },
				localScan: {
					entries: [local(keep), locked],
					issues: [{ relPath: 'locked.txt', code: 'EBUSY', kind: 'file' }],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep]) },
			}),
		);
		expect(result.actions).toEqual([]);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({ status: 'blocked_unreadable', relPath: 'locked.txt', code: 'EBUSY' }),
		);
	});

	it('treats malformed local entry metadata as blocked, never as a deletion', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		// `a.txt` is observed with a malformed sha; it must become blocked.
		const malformed = { ...local(base.node), contentSha256: 'not-a-sha' };
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [malformed, local(keep)], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, keep]) },
			}),
		);
		expect(result.actions).toEqual([]);
		expect(
			result.blocked.some(
				(entry) => entry.status === 'blocked_unreadable' && entry.relPath === 'a.txt',
			),
		).toBe(true);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});

	it('fails closed when localScan.complete is not explicitly boolean', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [local(keep)], issues: [] },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, keep]) },
			}),
		);
		expect(result.actions).toEqual([]);
		expect(diagnosticCodes(result)).toContain('scan_integrity');
		expect(
			result.blocked.some(
				(entry) =>
					entry.status === 'deferred' && entry.relPath === 'a.txt' && entry.code === 'scan_incomplete',
			),
		).toBe(true);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});
});

// ── empty initial local scan guard ─────────────────────────────────────────

describe('empty initial local scan guard', () => {
	it('halts with empty_root_guard instead of mass-deleting remote files', () => {
		const base = mappedBase();
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed([], 'c2'), listing: listing([base.node]) },
			}),
		);
		expect(result.ok).toBe(false);
		expect(result.halted).toBe(true);
		expect(result.actions).toEqual([]);
		expect(result.conflicts).toEqual([]);
		expect(diagnosticCodes(result)).toContain('empty_root_guard');
		expect(result.mapping).toEqual([base.trackedEntry]);
		expect(result.cursor).toEqual({
			previous: 'c1',
			next: 'c1',
			advanced: false,
			action: 'halted',
		});
		expect(result.blocked.some((entry) => entry.status === 'deferred')).toBe(true);
	});

	it('guards an empty scan when only the remote side has live entries', () => {
		const remoteNode = fileNode(1, 'remote.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [] },
				localScan: { entries: [], issues: [], complete: true },
				remote: { cursor: null, changeFeed: okFeed(), listing: listing([remoteNode]) },
			}),
		);
		expect(result.halted).toBe(true);
		expect(result.actions).toEqual([]);
		expect(diagnosticCodes(result)).toContain('empty_root_guard');
	});

	it('guards an empty scan when the prior baseline was non-empty but now empty', () => {
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [], wasNonEmpty: true },
				localScan: { entries: [], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([]) },
			}),
		);
		expect(result.halted).toBe(true);
		expect(diagnosticCodes(result)).toContain('empty_root_guard');
	});

	it('allows a genuinely empty root when baseline and remote are also empty', () => {
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [] },
				localScan: { entries: [], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([]) },
			}),
		);
		expect(result.ok).toBe(true);
		expect(result.halted).toBe(false);
		expect(result.actions).toEqual([]);
		expect(diagnosticCodes(result)).not.toContain('empty_root_guard');
	});

	it('treats a scan containing only the root marker as empty for the guard', () => {
		const base = mappedBase();
		const marker = local(fileNode(99, '.setjoin-sync-root.json'), '.setjoin-sync-root.json');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [marker], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node]) },
			}),
		);
		expect(result.halted).toBe(true);
		expect(diagnosticCodes(result)).toContain('empty_root_guard');
		expect(result.actions).toEqual([]);
	});

	it('marks issue-covered baseline entries blocked_unreadable when the guard also fires', () => {
		const base = mappedBase();
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: {
					entries: [],
					issues: [{ relPath: 'a.txt', code: 'EPERM' }],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node]) },
			}),
		);
		expect(result.halted).toBe(true);
		expect(diagnosticCodes(result)).toContain('empty_root_guard');
		expect(
			result.blocked.some(
				(entry) =>
					entry.status === 'blocked_unreadable' &&
					entry.relPath === 'a.txt' &&
					entry.code === 'EPERM',
			),
		).toBe(true);
		expect(result.actions).toEqual([]);
		expect(result.mapping).toEqual([base.trackedEntry]);
	});
});

// ── remote cursor and mapping rebuild ──────────────────────────────────────

describe('remote change cursor and resync mapping rebuild', () => {
	it('advances a valid cursor and reports unchanged when the cursor repeats', () => {
		const advanced = reconcileOfflineRestart(
			makeRequest({
				remote: { cursor: null, changeFeed: okFeed([], 'next-1'), listing: listing([]) },
			}),
		);
		expect(advanced.cursor).toEqual({
			previous: null,
			next: 'next-1',
			advanced: true,
			action: 'advanced',
		});

		const unchanged = reconcileOfflineRestart(
			makeRequest({
				remote: { cursor: 'same', changeFeed: okFeed([], 'same'), listing: listing([]) },
			}),
		);
		expect(unchanged.cursor).toEqual({
			previous: 'same',
			next: 'same',
			advanced: false,
			action: 'unchanged',
		});
	});

	it('halts without advancing when nextCursor or persisted cursor is invalid', () => {
		const base = mappedBase();
		const invalidNextCursors: unknown[] = ['', ' trimmed ', 'bad\ncursor', 'x'.repeat(5000), undefined, 7];
		for (const bad of invalidNextCursors) {
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: { entries: [base.trackedEntry] },
					localScan: { entries: [base.localEntry], issues: [], complete: true },
					remote: {
						cursor: 'c1',
						changeFeed: { status: 'ok', changes: [], nextCursor: bad } as unknown as RemoteChangeFeed,
						listing: listing([base.node]),
					},
				}),
			);
			expect(result.halted).toBe(true);
			expect(result.actions).toEqual([]);
			expect(result.cursor).toEqual({
				previous: 'c1',
				next: 'c1',
				advanced: false,
				action: 'halted',
			});
			expect(diagnosticCodes(result)).toContain('invalid_cursor');
			expect(result.mapping).toEqual([base.trackedEntry]);
		}

		const badPrevious = reconcileOfflineRestart(
			makeRequest({
				remote: {
					cursor: ' bad ',
					changeFeed: okFeed(),
					listing: listing([]),
				},
			}),
		);
		expect(badPrevious.halted).toBe(true);
		expect(diagnosticCodes(badPrevious)).toContain('invalid_cursor');
	});

	it('halts on a missing or malformed change feed', () => {
		const malformedChanges: unknown[] = [
			null,
			{ status: 'mystery', changes: [], nextCursor: 'c2' },
			{ status: 'ok', changes: 'nope', nextCursor: 'c2' },
			{ status: 'ok', changes: [null], nextCursor: 'c2' },
			{ status: 'ok', changes: [{ nodeId: 0, op: 'update', seq: 1 }], nextCursor: 'c2' },
			{ status: 'ok', changes: [{ nodeId: 1, op: 'bogus', seq: 1 }], nextCursor: 'c2' },
			{ status: 'ok', changes: [{ nodeId: 1, op: 'update', seq: -1 }], nextCursor: 'c2' },
		];
		for (const feed of malformedChanges) {
			const result = reconcileOfflineRestart(
				makeRequest({
					remote: {
						cursor: 'c1',
						changeFeed: feed as unknown as RemoteChangeFeed,
						listing: listing([]),
					},
				}),
			);
			expect(result.halted).toBe(true);
			expect(result.actions).toEqual([]);
			expect(diagnosticCodes(result)).toContain('invalid_change_feed');
		}
		const missing = reconcileOfflineRestart(
			makeRequest({
				remote: { cursor: 'c1', changeFeed: null, listing: listing([]) },
			}),
		);
		expect(missing.halted).toBe(true);
		expect(diagnosticCodes(missing)).toContain('invalid_change_feed');
	});

	it.each(['cursor-expired', 'resync-required', 'cursor-unavailable'] as const)(
		'rebuilds local-to-remote mappings on %s without downloads or fabricated deletes',
		(status) => {
			const oldNode = fileNode(1, 'a.txt', { headVersionId: 10 });
			const reboundNode = fileNode(9, 'a.txt', {
				headVersionId: 77,
				contentSha256: oldNode.contentSha256,
				sizeBytes: oldNode.sizeBytes,
			});
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: { entries: [tracked(oldNode)] },
					localScan: { entries: [local(oldNode)], issues: [], complete: true },
					remote: {
						cursor: 'old-cursor',
						changeFeed: { status },
						listing: listing([reboundNode]),
					},
				}),
			);
			expect(result.ok).toBe(true);
			expect(result.resyncRequired).toBe(true);
			expect(result.cursor).toEqual({
				previous: 'old-cursor',
				next: null,
				advanced: false,
				action: 'rebuild',
			});
			expect(result.actions).toEqual([]);
			expect(result.conflicts).toEqual([]);
			expect(diagnosticCodes(result)).toContain('cursor_resync_rebuild');
			expect(diagnosticCodes(result)).toContain('mapping_rebuilt');
			expect(result.mapping).toHaveLength(1);
			expect(result.mapping[0]).toMatchObject({
				nodeId: 9,
				relPath: 'a.txt',
				headVersionId: 77,
			});
		},
	);

	it('preserves untracked local additions during a resync mapping rebuild', () => {
		const oldNode = fileNode(1, 'a.txt');
		const reboundNode = fileNode(9, 'a.txt', {
			contentSha256: oldNode.contentSha256,
			sizeBytes: oldNode.sizeBytes,
		});
		const added = local(fileNode(50, 'untracked.txt'));
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(oldNode)] },
				localScan: { entries: [local(oldNode), added], issues: [], complete: true },
				remote: {
					cursor: 'old-cursor',
					changeFeed: { status: 'resync-required' },
					listing: listing([reboundNode]),
				},
			}),
		);
		expect(result.actions).toEqual([
			{
				kind: 'upload_new',
				relPath: 'untracked.txt',
				entryKind: 'file',
				contentSha256: added.contentSha256,
				sizeBytes: added.sizeBytes,
			},
		]);
		expect(result.mapping.map((entry) => entry.nodeId)).toEqual([9]);
		expect(result.mapping[0]?.relPath).toBe('a.txt');
	});

	it.each([
		[fileNode(9, 'f', { capabilities: ['read_metadata'] }), 'download_not_granted'],
		[fileNode(9, 'f', { capabilities: undefined }), 'capabilities_unconfirmed'],
		[fileNode(9, 'f', { traverseOnly: true }), 'traverse_only'],
		[fileNode(9, 'f', { headVersionId: null }), 'content_unconfirmed'],
		[fileNode(9, 'f', { sizeBytes: null }), 'size_unconfirmed'],
		[folderNode(9, 'f', { capabilities: undefined }), 'capabilities_unconfirmed'],
		[folderNode(9, 'f', { traverseOnly: true }), 'traverse_only'],
	] as const)('refuses untracked adoption of %j with %s', (node, reason) => {
		const original = node.kind === 'file' ? fileNode(9, 'f') : folderNode(9, 'f');
		const result = reconcileOfflineRestart(makeRequest({
			localScan: { entries: [local(original)], issues: [], complete: true },
			remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([node]) },
		}));
		expect(result.actions).toEqual([]);
		expect(result.mapping).toEqual([]);
		expect(result.excluded).toMatchObject([{ nodeId: 9, reason }]);
		expect(result.blocked).toMatchObject([{ status: 'deferred', nodeId: 9, code: reason }]);
		expect(result.diagnostics).toContainEqual(expect.objectContaining({ nodeId: 9, relPath: 'f' }));
		expect(result.cursor).toMatchObject({ advanced: false, next: 'c1' });
	});

	it('adopts an untracked local item matched to a remote node during resync (rebuild_mapping)', () => {
		const remoteNode = fileNode(9, 'adopted.txt');
		const untracked = local(remoteNode, 'adopted.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [] },
				localScan: { entries: [untracked], issues: [], complete: true },
				remote: {
					cursor: 'old-cursor',
					changeFeed: { status: 'cursor-expired' },
					listing: listing([remoteNode]),
				},
			}),
		);
		expect(result.actions).toEqual([
			{ kind: 'rebuild_mapping', nodeId: 9, relPath: 'adopted.txt', entryKind: 'file' },
		]);
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(actionKinds(result)).not.toContain('upload_new');
		expect(result.mapping).toHaveLength(1);
		expect(result.mapping[0]).toMatchObject({
			nodeId: 9,
			relPath: 'adopted.txt',
			mtimeMs: 1000,
		});
		expect(diagnosticCodes(result)).toContain('mapping_rebuilt');
	});

	it('validates an optional resync nextCursor and rejects a malformed one', () => {
		const ok = reconcileOfflineRestart(
			makeRequest({
				remote: {
					cursor: 'old',
					changeFeed: { status: 'cursor-expired', nextCursor: 'fresh-cursor' },
					listing: listing([]),
				},
			}),
		);
		expect(ok.ok).toBe(true);
		expect(ok.cursor).toEqual({
			previous: 'old',
			next: 'fresh-cursor',
			advanced: false,
			action: 'rebuild',
		});

		const bad = reconcileOfflineRestart(
			makeRequest({
				remote: {
					cursor: 'old',
					changeFeed: { status: 'cursor-expired', nextCursor: ' bad ' },
					listing: listing([]),
				},
			}),
		);
		expect(bad.halted).toBe(true);
		expect(diagnosticCodes(bad)).toContain('invalid_cursor');
	});

	it('resync with a partial listing never deletes omitted baseline nodes', () => {
		const oldNode = fileNode(1, 'a.txt');
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(oldNode), tracked(keep)] },
				localScan: { entries: [local(oldNode), local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'old',
					changeFeed: { status: 'resync-required' },
					listing: listing([keep], false),
				},
			}),
		);
		expect(result.resyncRequired).toBe(true);
		expect(result.actions).toEqual([]);
		expect(result.blocked.some((entry) => entry.relPath === 'a.txt' && entry.status === 'deferred')).toBe(true);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});

	it('resync with a complete listing applies a confirmed remote delete locally', () => {
		const oldNode = fileNode(1, 'a.txt');
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(oldNode), tracked(keep)] },
				localScan: { entries: [local(oldNode), local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'old',
					changeFeed: { status: 'resync-required' },
					listing: listing([keep], true),
				},
			}),
		);
		expect(result.actions).toEqual([
			{ kind: 'apply_remote_delete', nodeId: 1, relPath: 'a.txt' },
		]);
		expect(result.mapping.map((entry) => entry.nodeId)).toEqual([2]);
	});

	it('suppresses absence deletions when the change feed reports a live node the listing omits', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [base.localEntry, local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 99, op: 'create', seq: 1 }], 'c2'),
					listing: listing([keep], true),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('apply_remote_delete');
		expect(diagnosticCodes(result)).toContain('remote_snapshot_integrity');
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});
});

// ── partial / integrity-failed remote listing ──────────────────────────────

describe('partial and integrity-failed remote listing', () => {
	it('never deletes or uploads for a baseline node omitted from a partial listing', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const localUnchanged = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [base.localEntry, local(keep)], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep], false) },
			}),
		);
		expect(localUnchanged.actions).toEqual([]);
		expect(localUnchanged.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
		expect(
			localUnchanged.blocked.some(
				(entry) =>
					entry.status === 'deferred' &&
					entry.relPath === 'a.txt' &&
					entry.code === 'remote_partial_listing',
			),
		).toBe(true);

		const localModified = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: {
					entries: [local(base.node, 'a.txt', { contentSha256: shaOf('edited') }), local(keep)],
					issues: [],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep], false) },
			}),
		);
		expect(localModified.actions).toEqual([]);
		expect(localModified.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);

		const localDeleted = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep], false) },
			}),
		);
		expect(localDeleted.actions).toEqual([]);
		expect(localDeleted.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});

	it('propagates an explicit deletedAt on a node present in a partial listing', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const deleted = fileNode(1, 'a.txt', { deletedAt: '2026-01-01T00:00:00Z' });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [base.localEntry, local(keep)], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([deleted, keep], false) },
			}),
		);
		expect(result.actions).toEqual([
			{ kind: 'apply_remote_delete', nodeId: 1, relPath: 'a.txt' },
		]);
		expect(result.mapping.map((entry) => entry.nodeId)).toEqual([2]);
	});

	it('integrity failures (duplicate nodeId, foreign node, missing parent) suppress absence deletes', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const cases: NodeSnapshot[][] = [
			[fileNode(2, 'keep.txt'), fileNode(2, 'keep-dup.txt')],
			[fileNode(2, 'keep.txt'), fileNode(3, 'foreign.txt', { spaceId: '8' })],
			[fileNode(2, 'keep.txt'), fileNode(3, 'orphan.txt', { parentId: 404 })],
		];
		for (const nodes of cases) {
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: { entries: [base.trackedEntry, tracked(keep)] },
					localScan: { entries: [base.localEntry, local(keep)], issues: [], complete: true },
					remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing(nodes, true) },
				}),
			);
			expect(actionKinds(result)).not.toContain('apply_remote_delete');
			expect(result.actions).toEqual([]);
			expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
			expect(diagnosticCodes(result)).toContain('remote_snapshot_integrity');
		}
	});

	it('halts fail-closed when the remote listing observation is malformed', () => {
		const base = mappedBase();
		const invalidListings: unknown[] = [null, {}, { nodes: 'nope', complete: true }];
		for (const invalid of invalidListings) {
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: { entries: [base.trackedEntry] },
					localScan: { entries: [base.localEntry], issues: [], complete: true },
					remote: {
						cursor: 'c1',
						changeFeed: okFeed(),
						listing: invalid as unknown as RemoteListingObservation,
					},
				}),
			);
			expect(result.halted).toBe(true);
			expect(result.actions).toEqual([]);
			expect(result.mapping).toEqual([base.trackedEntry]);
		}
	});
});

// ── explicit conflict classes ──────────────────────────────────────────────

describe('conflict classification without silent overwrite', () => {
	it('classifies local-modified + remote-modified', () => {
		const base = mappedBase();
		const remoteChanged = fileNode(1, 'a.txt', {
			headVersionId: 55,
			contentSha256: shaOf('remote-content'),
		});
		const localChanged = local(base.node, 'a.txt', { contentSha256: shaOf('local-content') });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [localChanged], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([remoteChanged]) },
			}),
		);
		expect(result.conflicts).toEqual([
			expect.objectContaining({
				kind: 'local_modified_remote_modified',
				relPath: 'a.txt',
				nodeId: 1,
			}),
		]);
		expect(result.actions).toEqual([]);
		expect(result.mapping).toEqual([base.trackedEntry]);
	});

	it('classifies local-deleted + remote-modified', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const remoteChanged = fileNode(1, 'a.txt', {
			headVersionId: 55,
			contentSha256: shaOf('remote-content'),
		});
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([remoteChanged, keep]) },
			}),
		);
		expect(result.conflicts).toEqual([
			expect.objectContaining({
				kind: 'local_deleted_remote_modified',
				relPath: 'a.txt',
				nodeId: 1,
			}),
		]);
		expect(actionKinds(result)).not.toContain('propagate_local_delete');
		expect(result.actions).toEqual([]);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});

	it('classifies local-modified + remote-deleted', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const localChanged = local(base.node, 'a.txt', { contentSha256: shaOf('local-content') });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [localChanged, local(keep)], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep]) },
			}),
		);
		expect(result.conflicts).toEqual([
			expect.objectContaining({
				kind: 'local_modified_remote_deleted',
				relPath: 'a.txt',
				nodeId: 1,
			}),
		]);
		expect(result.actions).toEqual([]);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});

	it('classifies a local move plus remote modification as local_modified_remote_modified', () => {
		const base = mappedBase();
		const remoteChanged = fileNode(1, 'a.txt', {
			headVersionId: 55,
			contentSha256: shaOf('remote-content'),
		});
		const renamed = local(base.node, 'moved.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [renamed], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([remoteChanged]) },
			}),
		);
		expect(result.conflicts).toEqual([
			expect.objectContaining({
				kind: 'local_modified_remote_modified',
				relPath: 'moved.txt',
				nodeId: 1,
			}),
		]);
		expect(result.actions).toEqual([]);
	});

	it('classifies local-added vs remote-added at the same path without overwrite', () => {
		const base = mappedBase();
		const remoteAdded = fileNode(50, 'new.txt', { contentSha256: shaOf('remote-new') });
		const localAdded = local(fileNode(51, 'new.txt', { contentSha256: shaOf('local-new') }));
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry, localAdded], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, remoteAdded]) },
			}),
		);
		expect(result.conflicts).toEqual([
			expect.objectContaining({
				kind: 'local_added_remote_added',
				relPath: 'new.txt',
				nodeId: 50,
			}),
		]);
		expect(result.actions).toEqual([]);
		expect(result.mapping.map((entry) => entry.nodeId)).toEqual([1]);
	});

	it('classifies a remote path collision with an existing local path without overwrite', () => {
		const base = mappedBase();
		const localAdded = local(fileNode(51, 'new.txt'));
		const remoteAdded = fileNode(50, 'new.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry, localAdded], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, remoteAdded]) },
			}),
		);
		expect(
			result.conflicts.some(
				(conflict) =>
					(conflict.kind === 'local_added_remote_added' ||
						conflict.kind === 'local_added_remote_existing' ||
						conflict.kind === 'path_collision') &&
					conflict.relPath === 'new.txt',
			),
		).toBe(true);
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(actionKinds(result)).not.toContain('upload_new');
	});

	it('defers a remote move whose destination is occupied by an untracked local item', () => {
		const base = mappedBase();
		const remoteMoved = fileNode(1, 'new.txt');
		const localUntracked = local(fileNode(51, 'new.txt'));
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry, localUntracked], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([remoteMoved]) },
			}),
		);
		expect(result.conflicts).toContainEqual(
			expect.objectContaining({
				kind: 'path_collision',
				relPath: 'new.txt',
				nodeId: 1,
			}),
		);
		expect(actionKinds(result)).not.toContain('apply_remote_move');
		expect(actionKinds(result)).not.toContain('download_remote_modified');
		expect(result.mapping).toEqual([base.trackedEntry]);
	});
});

// ── remote additions, modifications, deletions and permissions ─────────────

describe('remote changes and capability fencing', () => {
	it('downloads a remote new downloadable file and records its mapping', () => {
		const base = mappedBase();
		const newFile = fileNode(2, 'remote.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, newFile]) },
			}),
		);
		expect(result.actions).toEqual([
			{
				kind: 'download_remote_new',
				nodeId: 2,
				relPath: 'remote.txt',
				entryKind: 'file',
				headVersionId: 20,
				contentSha256: newFile.contentSha256,
				sizeBytes: 100,
			},
		]);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
		expect(result.mapping.find((entry) => entry.nodeId === 2)?.relPath).toBe('remote.txt');
	});

	it('downloads a remote new folder that grants read_metadata', () => {
		const base = mappedBase();
		const newFolder = folderNode(3, 'docs');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node, newFolder]) },
			}),
		);
		expect(result.actions).toEqual([
			{
				kind: 'download_remote_new',
				nodeId: 3,
				relPath: 'docs',
				entryKind: 'folder',
				headVersionId: null,
				contentSha256: null,
				sizeBytes: null,
			},
		]);
	});

	it('downloads a remote modification of an unchanged local file', () => {
		const base = mappedBase();
		const remoteChanged = fileNode(1, 'a.txt', {
			headVersionId: 44,
			contentSha256: shaOf('remote-v2'),
			sizeBytes: 222,
		});
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([remoteChanged]) },
			}),
		);
		expect(result.actions).toEqual([
			{
				kind: 'download_remote_modified',
				nodeId: 1,
				relPath: 'a.txt',
				previousRelPath: 'a.txt',
				headVersionId: 44,
				contentSha256: shaOf('remote-v2'),
				sizeBytes: 222,
			},
		]);
		expect(result.mapping[0]).toMatchObject({
			nodeId: 1,
			relPath: 'a.txt',
			headVersionId: 44,
			contentSha256: shaOf('remote-v2'),
			sizeBytes: 222,
			mtimeMs: null,
		});
	});

	it('applies a remote move/rename of an unchanged local file', () => {
		const base = mappedBase();
		const moved = fileNode(1, 'moved.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([moved]) },
			}),
		);
		expect(result.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 1,
				fromRelPath: 'a.txt',
				toRelPath: 'moved.txt',
				entryKind: 'file',
			},
		]);
		expect(result.mapping[0]?.relPath).toBe('moved.txt');
	});

	it('applies a remote delete of an unchanged local file', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [base.localEntry, local(keep)], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep]) },
			}),
		);
		expect(result.actions).toEqual([
			{ kind: 'apply_remote_delete', nodeId: 1, relPath: 'a.txt' },
		]);
		expect(result.mapping.map((entry) => entry.nodeId)).toEqual([2]);
	});

	it('excludes traverse-only, capability-less and contentless remote nodes', () => {
		const base = mappedBase();
		const traverseOnly = fileNode(2, 'traverse.txt', { traverseOnly: true });
		const noCaps = fileNode(3, 'nocaps.txt', { capabilities: null });
		const noContent = fileNode(4, 'nocontent.txt', { contentSha256: null, headVersionId: null });
		const noSize = fileNode(5, 'nosize.txt', { sizeBytes: null });
		const folderNoCaps = folderNode(6, 'folder-nocaps', { capabilities: [] });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([
						base.node,
						traverseOnly,
						noCaps,
						noContent,
						noSize,
						folderNoCaps,
					]),
				},
			}),
		);
		expect(result.actions).toEqual([]);
		expect(result.excluded).toContainEqual(
			expect.objectContaining({ nodeId: 2, reason: 'traverse_only' }),
		);
		expect(result.excluded).toContainEqual(
			expect.objectContaining({ nodeId: 3, reason: 'capabilities_unconfirmed' }),
		);
		expect(result.excluded).toContainEqual(
			expect.objectContaining({ nodeId: 4, reason: 'content_unconfirmed' }),
		);
		expect(result.excluded).toContainEqual(
			expect.objectContaining({ nodeId: 5, reason: 'size_unconfirmed' }),
		);
		expect(result.excluded).toContainEqual(
			expect.objectContaining({ nodeId: 6, reason: 'capabilities_unconfirmed' }),
		);
		expect(result.blocked.map((entry) => entry.nodeId).sort()).toEqual([3, 4, 5, 6]);
		expect(result.cursor).toMatchObject({ advanced: false, next: 'c1' });
		expect(result.mapping.map((entry) => entry.nodeId)).toEqual([1]);
	});

	it('defers a remote modification when the node lacks download capability', () => {
		const base = mappedBase();
		const remoteChanged = fileNode(1, 'a.txt', {
			headVersionId: 55,
			contentSha256: shaOf('remote-v2'),
			capabilities: ['read_metadata'],
		});
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([remoteChanged]) },
			}),
		);
		expect(result.actions).toEqual([]);
		expect(result.excluded.some((entry) => entry.reason === 'download_not_granted' && entry.nodeId === 1)).toBe(true);
		expect(result.blocked.some((entry) => entry.status === 'deferred' && entry.nodeId === 1)).toBe(true);
		expect(result.mapping).toEqual([base.trackedEntry]);
		expect(result.grantsDownloadPermission).toBe(false);
	});

	it('excludes remote reserved control names and unsafe Windows names', () => {
		const base = mappedBase();
		const marker = fileNode(2, '.setjoin-sync-root.json');
		const foreign = fileNode(3, '.stfolder');
		const unsafe = fileNode(4, 'CON.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([base.node, marker, foreign, unsafe]),
				},
			}),
		);
		expect(result.actions).toEqual([]);
		expect(result.excluded).toContainEqual(
			expect.objectContaining({ nodeId: 2, reason: 'reserved_local_name' }),
		);
		expect(result.excluded).toContainEqual(
			expect.objectContaining({ nodeId: 3, reason: 'reserved_local_name' }),
		);
		expect(result.excluded).toContainEqual(
			expect.objectContaining({ nodeId: 4, reason: 'unsafe_local_name' }),
		);
		expect(diagnosticCodes(result)).toContain('reserved_local_name');
		expect(diagnosticCodes(result)).toContain('unsafe_local_name');
	});

	it('treats a delete change op as remote deletion even if the listing still shows the node', () => {
		const base = mappedBase();
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 1, op: 'trash', seq: 5 }], 'c2'),
					listing: listing([base.node]),
				},
			}),
		);
		expect(result.actions).toEqual([
			{ kind: 'apply_remote_delete', nodeId: 1, relPath: 'a.txt' },
		]);
		expect(result.mapping).toEqual([]);
	});

	it('tracks a remote update change op on an unchanged local file as remote modified', () => {
		const base = mappedBase();
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 1, op: 'update', seq: 5 }], 'c2'),
					listing: listing([base.node]),
				},
			}),
		);
		expect(actionKinds(result)).toEqual(['download_remote_modified']);
	});
});

// ── fail-closed folder + destination guards (wave-2 P1 regressions) ────────

describe('folder delete propagation and remote deletion safety', () => {
	it('never propagates a local folder delete on a partial remote listing', () => {
		const folder = folderNode(10, 'dir');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(child, 'dir/f.txt'), tracked(keep)],
				},
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([folder, child, keep], false),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('propagate_local_delete');
		expect(
			result.blocked.some(
				(entry) =>
					entry.status === 'deferred' &&
					entry.relPath === 'dir' &&
					entry.nodeId === 10 &&
					entry.code === 'remote_partial_listing',
			),
		).toBe(true);
		expect(diagnosticCodes(result)).toContain('remote_partial_listing');
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10, 11]);
	});

	it('blocks a complete-listing folder delete when a remote-new descendant exists, preserving both sides', () => {
		const folder = folderNode(10, 'dir');
		const oldChild = fileNode(11, 'f.txt', { parentId: 10 });
		const newChild = fileNode(12, 'new.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(oldChild, 'dir/f.txt'), tracked(keep)],
				},
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([folder, oldChild, newChild, keep], true),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('propagate_local_delete');
		expect(result.conflicts).toContainEqual(
			expect.objectContaining({
				kind: 'local_deleted_remote_modified',
				relPath: 'dir',
				nodeId: 10,
				remotePath: 'dir/new.txt',
			}),
		);
		expect(result.actions).toContainEqual(
			expect.objectContaining({
				kind: 'download_remote_new',
				nodeId: 12,
				relPath: 'dir/new.txt',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([
			2, 10, 11, 12,
		]);
	});

	it('blocks a folder delete when a live remote child has a reserved sync-control name', () => {
		const folder = folderNode(10, 'dir');
		const oldChild = fileNode(11, 'f.txt', { parentId: 10 });
		const reservedChild = fileNode(13, '.setjoin-sync-root.json', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(oldChild, 'dir/f.txt'), tracked(keep)],
				},
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([folder, oldChild, reservedChild, keep], true),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('propagate_local_delete');
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(result.conflicts).toContainEqual(
			expect.objectContaining({
				kind: 'local_deleted_remote_modified',
				relPath: 'dir',
				nodeId: 10,
				remotePath: 'dir/.setjoin-sync-root.json',
			}),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir',
				nodeId: 10,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.excluded).toContainEqual(
			expect.objectContaining({
				nodeId: 13,
				relPath: 'dir/.setjoin-sync-root.json',
				reason: 'reserved_local_name',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([
			2, 10, 11,
		]);
	});

	it('blocks a folder delete when a live remote child lacks download capability', () => {
		const folder = folderNode(10, 'dir');
		const oldChild = fileNode(11, 'f.txt', { parentId: 10 });
		const noDownloadChild = fileNode(14, 'no-download.txt', {
			parentId: 10,
			capabilities: ['read_metadata'],
		});
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(oldChild, 'dir/f.txt'), tracked(keep)],
				},
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([folder, oldChild, noDownloadChild, keep], true),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('propagate_local_delete');
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(result.conflicts).toContainEqual(
			expect.objectContaining({
				kind: 'local_deleted_remote_modified',
				relPath: 'dir',
				nodeId: 10,
				remotePath: 'dir/no-download.txt',
			}),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir',
				nodeId: 10,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.excluded).toContainEqual(
			expect.objectContaining({
				nodeId: 14,
				relPath: 'dir/no-download.txt',
				reason: 'download_not_granted',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([
			2, 10, 11,
		]);
	});

	it('defers a folder delete fail-closed when a live remote child has an unresolvable parent chain', () => {
		const folder = folderNode(10, 'dir');
		const oldChild = fileNode(11, 'f.txt', { parentId: 10 });
		const orphanChild = fileNode(15, 'orphan.txt', { parentId: 999 });
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(oldChild, 'dir/f.txt'), tracked(keep)],
				},
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([folder, oldChild, orphanChild, keep], true),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('propagate_local_delete');
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir',
				nodeId: 10,
				code: 'folder_descendants_pending',
			}),
		);
		expect(
			result.diagnostics.some(
				(diag) =>
					diag.code === 'remote_snapshot_integrity' &&
					diag.nodeId === 15 &&
					diag.detail.includes('missing parent'),
			),
		).toBe(true);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([
			2, 10, 11,
		]);
	});

	it('never removes a remotely deleted folder containing a locally modified child', () => {
		const folder = folderNode(10, 'dir');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const editedChild = local(child, 'dir/f.txt', { contentSha256: shaOf('local-edit') });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(child, 'dir/f.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'dir'), editedChild, local(keep)],
					issues: [],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep], true) },
			}),
		);
		expect(
			result.actions.some(
				(action) => action.kind === 'apply_remote_delete' && action.nodeId === 10,
			),
		).toBe(false);
		expect(result.conflicts).toContainEqual(
			expect.objectContaining({
				kind: 'local_modified_remote_deleted',
				relPath: 'dir/f.txt',
				nodeId: 11,
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10, 11]);
	});

	it('never removes a remotely deleted folder containing an untracked local addition', () => {
		const folder = folderNode(10, 'dir');
		const keep = fileNode(2, 'keep.txt');
		const addedChild = local(fileNode(50, 'new.txt', { parentId: 10 }), 'dir/new.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(folder, 'dir'), tracked(keep)] },
				localScan: {
					entries: [local(folder, 'dir'), addedChild, local(keep)],
					issues: [],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep], true) },
			}),
		);
		expect(
			result.actions.some(
				(action) => action.kind === 'apply_remote_delete' && action.nodeId === 10,
			),
		).toBe(false);
		expect(actionKinds(result)).not.toContain('upload_new');
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir/new.txt',
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);
	});

	it('never removes a remotely deleted folder containing an unreadable or locked child', () => {
		const folder = folderNode(10, 'dir');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(child, 'dir/f.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'dir'), local(keep)],
					issues: [{ relPath: 'dir/f.txt', code: 'EACCES', kind: 'file' }],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep], true) },
			}),
		);
		expect(
			result.actions.some(
				(action) => action.kind === 'apply_remote_delete' && action.nodeId === 10,
			),
		).toBe(false);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'blocked_unreadable',
				relPath: 'dir',
				nodeId: 10,
				code: 'EACCES',
			}),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'blocked_unreadable',
				relPath: 'dir/f.txt',
				nodeId: 11,
				code: 'EACCES',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10, 11]);
	});

	it('never removes a remotely deleted folder when the local scan is incomplete/untrusted', () => {
		const folder = folderNode(10, 'dir');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(child, 'dir/f.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'dir'), local(child, 'dir/f.txt'), local(keep)],
					issues: [],
					complete: false,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep], true) },
			}),
		);
		expect(actionKinds(result)).not.toContain('apply_remote_delete');
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir',
				nodeId: 10,
				code: 'scan_incomplete',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10, 11]);
	});
});

// ── Wave 11F Neon P1 regressions (#1039) ───────────────────────────────────

describe('Wave 11F P1 regressions', () => {
	it('rebuilds mapping to the live recreated node when a deleted node shares its path', () => {
		const deleted = fileNode(1, 'a.txt', { deletedAt: '2026-01-01T00:00:00Z' });
		const recreated = fileNode(2, 'a.txt', {
			headVersionId: 999,
			contentSha256: shaOf('node-1'),
			sizeBytes: 100,
		});
		const keep = fileNode(3, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(fileNode(1, 'a.txt')), tracked(keep)] },
				localScan: {
					entries: [local(fileNode(1, 'a.txt')), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([deleted, recreated, keep]),
				},
			}),
		);
		expect(diagnosticCodes(result)).not.toContain('remote_snapshot_integrity');
		expect(result.actions).toEqual([]);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 3]);
	});

	it('keeps a live node usable when multiple trashed nodes share its path', () => {
		const keep = fileNode(3, 'keep.txt');
		const tombstoneA = fileNode(1, 'a.txt', { deletedAt: '2026-01-01T00:00:00Z' });
		const tombstoneB = fileNode(2, 'a.txt', { deletedAt: '2026-01-02T00:00:00Z' });
		const live = fileNode(4, 'a.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(keep)] },
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([tombstoneA, tombstoneB, keep, live]),
				},
			}),
		);
		expect(diagnosticCodes(result)).not.toContain('remote_snapshot_integrity');
		expect(result.actions).toContainEqual(
			expect.objectContaining({
				kind: 'download_remote_new',
				nodeId: 4,
				relPath: 'a.txt',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([3, 4]);
	});

	it('blocks propagate_local_delete for a folder with an unreadable untracked child beneath it', () => {
		const folder = folderNode(10, 'dir');
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(folder, 'dir'), tracked(keep)] },
				localScan: {
					entries: [local(keep)],
					issues: [{ relPath: 'dir/locked.txt', code: 'EACCES', kind: 'file' }],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([folder, keep]) },
			}),
		);
		expect(actionKinds(result)).not.toContain('propagate_local_delete');
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir',
				nodeId: 10,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);
	});

	it('blocks propagate_local_delete for a missing folder with a present untracked local child', () => {
		const folder = folderNode(10, 'dir');
		const keep = fileNode(2, 'keep.txt');
		const orphan = local(fileNode(50, 'orphan.txt', { parentId: 10 }), 'dir/orphan.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(folder, 'dir'), tracked(keep)] },
				localScan: { entries: [local(keep), orphan], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([folder, keep]) },
			}),
		);
		expect(actionKinds(result)).not.toContain('propagate_local_delete');
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir',
				nodeId: 10,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);
	});

	it('propagates a changeFeed folder trash to descendants and never downloads under that ancestor', () => {
		const folder = folderNode(10, 'dir');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const remoteNewChild = fileNode(12, 'new.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(child, 'dir/f.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'dir'), local(child, 'dir/f.txt'), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 10, op: 'trash', seq: 5 }], 'c2'),
					listing: listing([folder, child, remoteNewChild, keep]),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(result.actions).toContainEqual({
			kind: 'apply_remote_delete',
			nodeId: 10,
			relPath: 'dir',
		});
		expect(result.actions).toContainEqual({
			kind: 'apply_remote_delete',
			nodeId: 11,
			relPath: 'dir/f.txt',
		});
		expect(result.mapping.map((entry) => entry.nodeId)).toEqual([2]);
	});

	it('preserves descendants when a changeFeed-trashed folder has an untracked local child', () => {
		const folder = folderNode(10, 'dir');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const remoteNewChild = fileNode(12, 'new.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const untracked = local(fileNode(50, 'extra.txt', { parentId: 10 }), 'dir/extra.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'dir'), tracked(child, 'dir/f.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'dir'), local(child, 'dir/f.txt'), untracked, local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 10, op: 'trash', seq: 5 }], 'c2'),
					listing: listing([folder, child, remoteNewChild, keep]),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(actionKinds(result)).not.toContain('apply_remote_delete');
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir',
				nodeId: 10,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10, 11]);
	});

	it('blocks remote folder delete unless every mapped descendant remote disposition is deleted', () => {
		const oldFolder = folderNode(10, 'dir', { deletedAt: '2026-01-01T00:00:00Z' });
		const newFolder = folderNode(20, 'dir');
		const child = fileNode(11, 'f.txt', { parentId: 20 });
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(folderNode(10, 'dir'), 'dir'),
						tracked(fileNode(11, 'f.txt'), 'dir/f.txt'),
						tracked(folderNode(20, 'oldir'), 'oldir'),
						tracked(keep),
					],
				},
				localScan: {
					entries: [
						local(folderNode(10, 'dir'), 'dir'),
						local(fileNode(11, 'f.txt'), 'dir/f.txt'),
						local(folderNode(20, 'oldir'), 'oldir'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([oldFolder, newFolder, child, keep]),
				},
			}),
		);
		expect(
			result.actions.some(
				(action) => action.kind === 'apply_remote_delete' && action.nodeId === 10,
			),
		).toBe(false);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir',
				nodeId: 10,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([
			2, 10, 11, 20,
		]);
	});
});

describe('remote-to-local destination guards', () => {
	it('blocks download_remote_new for an unreadable destination and its unreadable ancestor', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const blockedFile = fileNode(3, 'secret.txt');
		const blockedFolder = folderNode(4, 'locked');
		const blockedChild = fileNode(5, 'inside.txt', { parentId: 4 });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: {
					entries: [base.localEntry, local(keep)],
					issues: [
						{ relPath: 'secret.txt', code: 'EACCES', kind: 'file' },
						{ relPath: 'locked', code: 'EBUSY', kind: 'folder' },
					],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing(
						[base.node, keep, blockedFile, blockedFolder, blockedChild],
						true,
					),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'blocked_unreadable',
				relPath: 'secret.txt',
				nodeId: 3,
				code: 'EACCES',
			}),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'blocked_unreadable',
				relPath: 'locked/inside.txt',
				nodeId: 5,
				code: 'EBUSY',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});

	it('blocks download_remote_new, download_remote_modified and apply_remote_move when the local scan is incomplete', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const remoteChanged = fileNode(1, 'a.txt', {
			headVersionId: 77,
			contentSha256: shaOf('remote-edit'),
			sizeBytes: 333,
		});
		const remoteNew = fileNode(60, 'remote-new.txt');
		const modifiedResult = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: {
					entries: [base.localEntry, local(keep)],
					issues: [],
					complete: false,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([remoteChanged, keep], true),
				},
			}),
		);
		expect(actionKinds(modifiedResult)).not.toContain('download_remote_modified');
		expect(modifiedResult.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'a.txt',
				nodeId: 1,
				code: 'scan_incomplete',
			}),
		);
		expect(modifiedResult.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);

		const newResult = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: {
					entries: [base.localEntry, local(keep)],
					issues: [],
					complete: false,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([base.node, keep, remoteNew], true),
				},
			}),
		);
		expect(actionKinds(newResult)).not.toContain('download_remote_new');
		expect(newResult.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'remote-new.txt',
				nodeId: 60,
				code: 'scan_incomplete',
			}),
		);
		expect(newResult.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);

		const remoteMoved = fileNode(1, 'moved.txt');
		const moveResult = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: {
					entries: [base.localEntry, local(keep)],
					issues: [],
					complete: false,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([remoteMoved, keep], true),
				},
			}),
		);
		expect(actionKinds(moveResult)).not.toContain('apply_remote_move');
		expect(moveResult.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'moved.txt',
				nodeId: 1,
				code: 'scan_incomplete',
			}),
		);
		expect(moveResult.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});

	it('blocks apply_remote_move when the destination is unreadable/locked locally', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const remoteMoved = fileNode(1, 'moved.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: {
					entries: [base.localEntry, local(keep)],
					issues: [{ relPath: 'moved.txt', code: 'LOCKED', kind: 'file' }],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([remoteMoved, keep], true),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('apply_remote_move');
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'blocked_unreadable',
				relPath: 'moved.txt',
				nodeId: 1,
				code: 'LOCKED',
			}),
		);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
	});
});

// ── determinism, total pure behaviour and property-style invariants ────────

describe('determinism and total pure behaviour', () => {
	it('returns identical decisions for repeated calls and does not mutate a frozen request', () => {
		const base = mappedBase();
		const added = local(fileNode(50, 'new.txt'));
		const request = makeRequest({
			baseline: { entries: [base.trackedEntry] },
			localScan: { entries: [added], issues: [], complete: true },
			remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node]) },
			startup: { trigger: 'startup', watchEvents: [], eventsDropped: true },
		});
		const freeze = <T,>(value: T): T => {
			if (typeof value === 'object' && value !== null) {
				Object.freeze(value);
				for (const child of Object.values(value as Record<string, unknown>)) freeze(child);
			}
			return value;
		};
		freeze(request);
		const first = reconcileOfflineRestart(request);
		const second = reconcileOfflineRestart(request);
		expect(second).toEqual(first);
		expect(first.actions.map((action) => action.kind)).toEqual([
			'upload_new',
			'propagate_local_delete',
		]);
	});

	it('halts on null/non-object requests and malformed observations without throwing', () => {
		const invalidRequests: unknown[] = [
			null,
			undefined,
			'string',
			42,
			[],
			{ ...makeRequest(), localScan: {} },
			{ ...makeRequest(), localScan: null },
			{ ...makeRequest(), baseline: { entries: 'nope' } },
			{ ...makeRequest(), baseline: { entries: [{ relPath: 'a', nodeId: 0, kind: 'file' }] } },
			{ ...makeRequest(), remote: null },
		];
		for (const invalid of invalidRequests) {
			const result = reconcileOfflineRestart(invalid as ReconcileRequest);
			expect(result.halted).toBe(true);
			expect(result.ok).toBe(false);
			expect(result.actions).toEqual([]);
		}
	});

	it('rejects a corrupt baseline entry using a reserved control name', () => {
		const markerNode = fileNode(1, '.setjoin-sync-root.json');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(markerNode)] },
				localScan: { entries: [local(fileNode(2, 'keep.txt'))], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([markerNode]) },
			}),
		);
		expect(result.halted).toBe(true);
		expect(diagnosticCodes(result)).toContain('mapping_integrity');
		expect(result.actions).toEqual([]);
	});

	it('sorts actions/mapping/conflicts deterministically regardless of input order', () => {
		const nodeA = fileNode(1, 'a.txt');
		const nodeB = fileNode(2, 'b.txt');
		const localA = local(nodeA, 'a.txt', { contentSha256: shaOf('local-a') });
		const localB = local(nodeB, 'b.txt', { contentSha256: shaOf('local-b') });
		const forward = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(nodeA), tracked(nodeB)] },
				localScan: { entries: [localA, localB], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([nodeA, nodeB]) },
			}),
		);
		const reversed = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(nodeB), tracked(nodeA)] },
				localScan: { entries: [localB, localA], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([nodeB, nodeA]) },
			}),
		);
		expect(reversed).toEqual(forward);
		expect(forward.actions.map((action) => (action.kind === 'upload_modified' ? action.relPath : ''))).toEqual([
			'a.txt',
			'b.txt',
		]);
	});
});

describe('property-style fail-closed invariants', () => {
	it('holds invariants across deterministic generated restart observations', () => {
		let seed = 0x1039;
		const nextRand = (): number => {
			seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
			return seed / 0x100000000;
		};
		const pick = <T,>(values: readonly T[]): T => values[Math.floor(nextRand() * values.length)] as T;
		const errorCodes = ['EACCES', 'EPERM', 'EBUSY', 'EIO', 'LOCKED', 'UNREADABLE'] as const;
		const folderIds = new Set([10]);

		for (let iteration = 0; iteration < 120; iteration++) {
			const candidates: Array<{ node: NodeSnapshot; relPath: string }> = [
				{ node: fileNode(1, 'a.txt'), relPath: 'a.txt' },
				{ node: fileNode(2, 'b.txt'), relPath: 'b.txt' },
				{ node: fileNode(3, 'c.txt'), relPath: 'c.txt' },
				{ node: folderNode(10, 'dir'), relPath: 'dir' },
				{ node: fileNode(11, 'f.txt', { parentId: 10 }), relPath: 'dir/f.txt' },
			];
			const baselineEntries: TrackedEntry[] = [];
			const localEntries: LocalScanEntry[] = [];
			const issues: LocalScanIssue[] = [];
			const tokens: number[] = [];

			for (const candidate of candidates) {
				const { node, relPath } = candidate;
				const roll = nextRand();
				if (roll < 0.72) baselineEntries.push(tracked(node, relPath));
				const localRoll = nextRand();
				if (localRoll < 0.25) {
					continue; // missing locally
				}
				if (localRoll < 0.4) {
					localEntries.push(
						local(node, relPath, {
							contentSha256:
								node.kind === 'file' ? shaOf(`local-${iteration}-${node.nodeId}`) : null,
						}),
					);
				} else {
					localEntries.push(local(node, relPath));
				}
				if (nextRand() < 0.12) {
					issues.push({ relPath, code: pick(errorCodes), kind: node.kind });
				}
				if (node.kind === 'file' && nextRand() < 0.15) {
					tokens.push(node.nodeId);
				}
			}
			if (nextRand() < 0.35) {
				localEntries.push(local(fileNode(50, 'untracked.txt'), 'untracked.txt'));
			}
			if (nextRand() < 0.25) {
				localEntries.push(
					local(fileNode(51, 'local-new.txt', { parentId: 10 }), 'dir/local-new.txt'),
				);
			}
			if (nextRand() < 0.1) {
				issues.push({ relPath: '', code: pick(errorCodes) });
			}

			const listingNodes: NodeSnapshot[] = [];
			let folderListed = false;
			for (const candidate of candidates) {
				const { node } = candidate;
				if (node.nodeId === 11 && !folderListed) continue;
				if (nextRand() >= 0.68) continue;
				const remoteChanged = nextRand() < 0.25;
				if (node.nodeId === 10) folderListed = true;
				if (node.kind === 'file' && remoteChanged) {
					listingNodes.push(
						fileNode(node.nodeId, node.name, {
							parentId: node.parentId,
							headVersionId: node.nodeId * 100,
							contentSha256: shaOf(`remote-${iteration}-${node.nodeId}`),
							sizeBytes: 200,
						}),
					);
				} else {
					listingNodes.push(node);
				}
			}
			if (nextRand() < 0.3) {
				if (!listingNodes.some((node) => node.nodeId === 10)) {
					listingNodes.push(folderNode(10, 'dir'));
				}
				listingNodes.push(
					fileNode(12, nextRand() < 0.25 ? '.setjoin-sync-root.json' : 'new.txt', {
						parentId: 10,
					}),
				);
			}
			if (nextRand() < 0.25) {
				listingNodes.push(fileNode(60, 'remote-added.txt', { capabilities: ['read_metadata'] }));
			}
			if (nextRand() < 0.25) {
				listingNodes.push(fileNode(61, 'remote-download.txt'));
			}
			const localComplete = nextRand() < 0.72;
			const remoteComplete = nextRand() < 0.7;
			const listingNodesById = new Map(listingNodes.map((node) => [node.nodeId, node]));
			const feedStatus = nextRand() < 0.25 ? pick(['cursor-expired', 'resync-required', 'cursor-unavailable'] as const) : 'ok';
			const changeFeed: RemoteChangeFeed =
				feedStatus === 'ok'
					? okFeed(
							tokens.map((nodeId, index) => ({
								nodeId,
								op: pick(['update', 'rename', 'move'] as const),
								seq: index + 1,
							})),
							'next',
						)
					: { status: feedStatus };

			const request = makeRequest({
				baseline: { entries: baselineEntries },
				localScan: { entries: localEntries, issues, complete: localComplete },
				remote: {
					cursor: 'prev',
					changeFeed,
					listing: listing(listingNodes, remoteComplete),
				},
				startup: { trigger: 'startup', eventsDropped: nextRand() < 0.5 },
			});
			const result = reconcileOfflineRestart(request);
			const repeat = reconcileOfflineRestart(request);
			expect(repeat).toEqual(result);
			expect(result.grantsDownloadPermission).toBe(false);
			expect(result.proactive).toBe(true);
			if (result.halted) expect(result.actions).toEqual([]);

			// Unique mapping keys/ids.
			expect(new Set(result.mapping.map((entry) => entry.nodeId)).size).toBe(result.mapping.length);
			expect(new Set(result.mapping.map((entry) => entry.relPath.toLowerCase())).size).toBe(result.mapping.length);

			// Empty local scan with baseline/remote data always guards.
			const hasRemoteLive = listingNodes.some((node) => node.deletedAt === null);
			if (localEntries.length === 0 && (baselineEntries.length > 0 || hasRemoteLive)) {
				expect(result.halted).toBe(true);
				expect(diagnosticCodes(result)).toContain('empty_root_guard');
				expect(result.actions).toEqual([]);
			}

			// Read errors: no deletion action for covered baseline entries and mapping preserved.
			const foldedIssuePaths = issues.map((issue) => issue.relPath.toLowerCase());
			const covers = (relPath: string): boolean => {
				const key = relPath.toLowerCase();
				return foldedIssuePaths.some((issuePath) => issuePath === '' || key === issuePath || key.startsWith(`${issuePath}/`));
			};
			for (const entry of baselineEntries) {
				if (covers(entry.relPath)) {
					const deletion = result.actions.some(
						(action) =>
							(action.kind === 'propagate_local_delete' || action.kind === 'apply_remote_delete') &&
							action.nodeId === entry.nodeId,
					);
					expect(deletion).toBe(false);
					if (!result.halted) {
						expect(
							result.blocked.some(
								(blocked) =>
									blocked.nodeId === entry.nodeId &&
									blocked.relPath === entry.relPath &&
									blocked.status === 'blocked_unreadable',
							),
						).toBe(true);
						expect(result.mapping.some((mapped) => mapped.nodeId === entry.nodeId)).toBe(true);
					}
				}
			}

			// P1 #1: folder propagate_local_delete only on a complete/trusted
			// listing with no untracked/live remote descendant under the folder.
			// Resolve descendants by walking parentId up the tree (cycle guard);
			// an unresolvable path fails closed and counts as a descendant.
			const listingPaths = new Map<number, string | null>();
			const resolveListingPath = (nodeId: number, seen: Set<number>): string | null => {
				if (listingPaths.has(nodeId)) return listingPaths.get(nodeId) ?? null;
				const node = listingNodesById.get(nodeId);
				if (node === undefined) return null;
				if (node.parentId === null) {
					listingPaths.set(nodeId, node.name);
					return node.name;
				}
				if (seen.has(nodeId)) return null;
				seen.add(nodeId);
				const parent = listingNodesById.get(node.parentId);
				if (parent === undefined || parent.kind !== 'folder') {
					listingPaths.set(nodeId, null);
					return null;
				}
				const parentPath = resolveListingPath(parent.nodeId, seen);
				if (parentPath === null) {
					listingPaths.set(nodeId, null);
					return null;
				}
				const path = `${parentPath}/${node.name}`;
				listingPaths.set(nodeId, path);
				return path;
			};
			for (const action of result.actions) {
				if (action.kind !== 'propagate_local_delete' || !folderIds.has(action.nodeId)) continue;
				expect(remoteComplete).toBe(true);
				const prefix = `${action.relPath.toLowerCase()}/`;
				const unexpectedRemoteDescendant = listingNodes.find((node) => {
					if (node.deletedAt !== null) return false;
					const resolved = resolveListingPath(node.nodeId, new Set<number>());
					if (resolved === null) {
						// Fail closed: an unresolvable live node may be under the folder.
						return node.nodeId !== action.nodeId;
					}
					const path = resolved.toLowerCase();
					if (!path.startsWith(prefix)) return false;
					const baselineEntry = baselineEntries.find((entry) => entry.nodeId === node.nodeId);
					return (
						baselineEntry === undefined ||
						!baselineEntry.relPath.toLowerCase().startsWith(prefix)
					);
				});
				expect(unexpectedRemoteDescendant).toBeUndefined();
			}

			// P1 #2: folder apply_remote_delete is never emitted while any local
			// descendant is modified, untracked/new, unreadable, deferred, or
			// the local scan is incomplete/untrusted.
			for (const action of result.actions) {
				if (action.kind !== 'apply_remote_delete' || !folderIds.has(action.nodeId)) continue;
				expect(localComplete).toBe(true);
				const folderPath = action.relPath.toLowerCase();
				const prefix = `${folderPath}/`;
				const issueOnFolderOrDescendant = issues.some((issue) => {
					const issuePath = issue.relPath.toLowerCase();
					if (issuePath === '') return true;
					return (
						issuePath === folderPath ||
						issuePath.startsWith(prefix) ||
						folderPath.startsWith(`${issuePath}/`)
					);
				});
				expect(issueOnFolderOrDescendant).toBe(false);
				const baselineKeys = new Set(baselineEntries.map((entry) => entry.relPath.toLowerCase()));
				const untrackedLocalDescendant = localEntries.find((entry) => {
					const path = entry.relPath.toLowerCase();
					return path.startsWith(prefix) && !baselineKeys.has(path);
				});
				expect(untrackedLocalDescendant).toBeUndefined();
				for (const entry of baselineEntries) {
					const relPath = entry.relPath.toLowerCase();
					if (!relPath.startsWith(prefix)) continue;
					const observed = localEntries.find(
						(localEntry) => localEntry.relPath.toLowerCase() === relPath,
					);
					if (observed === undefined) continue;
					const locallyModified =
						observed.kind !== entry.kind ||
						observed.contentSha256 !== entry.contentSha256 ||
						observed.sizeBytes !== entry.sizeBytes ||
						observed.mtimeMs !== entry.mtimeMs;
					expect(locallyModified).toBe(false);
				}
			}

			// P1 #3: remote-to-local writes/moves never target a path covered by
			// a local scan issue and never run on an untrusted/incomplete scan.
			for (const action of result.actions) {
				if (
					action.kind !== 'download_remote_new' &&
					action.kind !== 'download_remote_modified' &&
					action.kind !== 'apply_remote_move'
				) {
					continue;
				}
				const destRelPath = action.kind === 'apply_remote_move' ? action.toRelPath : action.relPath;
				expect(localComplete).toBe(true);
				expect(covers(destRelPath)).toBe(false);
			}

			// Partial listing: omitted baseline nodes never produce deletions and stay mapped.
			if (!remoteComplete) {
				for (const entry of baselineEntries) {
					if (listingNodesById.has(entry.nodeId)) continue;
					const deletion = result.actions.some(
						(action) =>
							(action.kind === 'propagate_local_delete' || action.kind === 'apply_remote_delete') &&
							action.nodeId === entry.nodeId,
					);
					expect(deletion).toBe(false);
					if (!result.halted) {
						expect(result.mapping.some((mapped) => mapped.nodeId === entry.nodeId)).toBe(true);
					}
				}
			}

			// Remote permission fencing: a node without explicit download capability is never downloaded.
			for (const node of listingNodes) {
				const caps = node.capabilities;
				if (node.kind === 'file' && !(Array.isArray(caps) && caps.includes('download'))) {
					const download = result.actions.some(
						(action) =>
							(action.kind === 'download_remote_new' || action.kind === 'download_remote_modified') &&
							action.nodeId === node.nodeId,
					);
					expect(download).toBe(false);
				}
			}

			// Conflicts never silently overwrite: no action targets a conflicted node.
			for (const conflict of result.conflicts) {
				if (conflict.nodeId === undefined) continue;
				expect(result.actions.some((action) => 'nodeId' in action && action.nodeId === conflict.nodeId)).toBe(false);
			}
		}
	});
});

describe('Stage-3 gemini-4-neon-xhigh P1 regressions', () => {
	it('P1-1 rebinds only unchanged local state and preserves baseline mapping across conflicting restarts', () => {
		const oldNode = fileNode(10, 'a.txt', { headVersionId: 100 });
		const replacement = fileNode(99, 'a.txt', {
			headVersionId: 990,
			contentSha256: oldNode.contentSha256,
			sizeBytes: oldNode.sizeBytes,
		});
		const keep = fileNode(2, 'keep.txt');

		// Locally modified entry: replacement remote node with a create change
		// must not rebind or overwrite the preserved baseline mapping.
		const modified = local(oldNode, 'a.txt', { contentSha256: shaOf('local-edit') });
		const first = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(oldNode), tracked(keep)] },
				localScan: { entries: [modified, local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 99, op: 'create', seq: 1 }], 'c2'),
					listing: listing([replacement, keep]),
				},
			}),
		);
		expect(first.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);
		expect(first.mapping.find((entry) => entry.nodeId === 10)).toMatchObject({
			relPath: 'a.txt',
			headVersionId: 100,
			contentSha256: oldNode.contentSha256,
		});
		expect(actionKinds(first)).not.toContain('propagate_local_delete');
		expect(first.actions.some((action) => 'nodeId' in action && action.nodeId === 99)).toBe(false);

		// Run 2 with the persisted Run-1 mapping stays stable and never emits an
		// upload/delete against the replacement node 99.
		const second = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: first.mapping },
				localScan: { entries: [modified, local(keep)], issues: [], complete: true },
				remote: {
					cursor: first.cursor.next ?? 'c1',
					changeFeed: okFeed([], 'c3'),
					listing: listing([replacement, keep]),
				},
			}),
		);
		expect(second.halted).toBe(false);
		expect(second.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);
		expect(second.actions.some((action) => 'nodeId' in action && action.nodeId === 99)).toBe(false);
		expect(second.actions.some((action) => action.kind === 'propagate_local_delete')).toBe(false);
		expect(second.conflicts).toContainEqual(
			expect.objectContaining({
				kind: 'local_modified_remote_deleted',
				nodeId: 10,
			}),
		);

		// Locally deleted entry: old node 10 is confirmed deleted remotely and
		// replacement node 99 at the same path is downloaded as remote-new, never
		// rebound and deleted.
		const deletedFirst = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(oldNode), tracked(keep)] },
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 99, op: 'create', seq: 1 }], 'c2'),
					listing: listing([replacement, keep]),
				},
			}),
		);
		expect(actionKinds(deletedFirst)).toContain('download_remote_new');
		expect(actionKinds(deletedFirst)).not.toContain('propagate_local_delete');
		expect(deletedFirst.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 99]);

		// An unchanged local entry whose rebound replacement cannot be downloaded
		// preserves the original baseline mapping without duplicating node ids.
		const noDownloadReplacement = fileNode(99, 'a.txt', {
			headVersionId: 990,
			contentSha256: oldNode.contentSha256,
			sizeBytes: oldNode.sizeBytes,
			capabilities: ['read_metadata'],
		});
		const preserved = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(oldNode), tracked(keep)] },
				localScan: { entries: [local(oldNode), local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 99, op: 'create', seq: 1 }], 'c2'),
					listing: listing([noDownloadReplacement, keep]),
				},
			}),
		);
		expect(preserved.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);
		expect(preserved.mapping.find((entry) => entry.nodeId === 10)).toMatchObject({
			relPath: 'a.txt',
			headVersionId: 100,
			contentSha256: oldNode.contentSha256,
		});
	});

	it('P1-2 never inserts duplicate folded mapping keys for remote additions or remote moves', () => {
		const oldNode = fileNode(10, 'a.txt');
		const movedOld = fileNode(10, 'a-renamed.txt');
		const keep = fileNode(2, 'keep.txt');
		const replacement = fileNode(20, 'a.txt');
		const remoteAddition = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(oldNode), tracked(keep)] },
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([movedOld, replacement, keep]),
				},
			}),
		);
		expect(actionKinds(remoteAddition)).not.toContain('download_remote_new');
		expect(remoteAddition.conflicts).toContainEqual(
			expect.objectContaining({ kind: 'path_collision', relPath: 'a.txt', nodeId: 20 }),
		);
		expect(remoteAddition.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);
		const additionSecondRun = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: remoteAddition.mapping },
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: {
					cursor: remoteAddition.cursor.next ?? 'c1',
					changeFeed: okFeed([], 'c3'),
					listing: listing([movedOld, replacement, keep]),
				},
			}),
		);
		expect(additionSecondRun.halted).toBe(false);
		expect(diagnosticCodes(additionSecondRun)).not.toContain('mapping_integrity');
		expect(new Set(additionSecondRun.mapping.map((entry) => entry.relPath.toLowerCase())).size).toBe(
			additionSecondRun.mapping.length,
		);

		const moving = fileNode(20, 'old.txt');
		const movedRemote20 = fileNode(20, 'a.txt');
		const remoteMove = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(oldNode), tracked(moving), tracked(keep)] },
				localScan: {
					entries: [local(moving, 'old.txt'), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([movedOld, movedRemote20, keep]),
				},
			}),
		);
		expect(actionKinds(remoteMove)).not.toContain('apply_remote_move');
		expect(remoteMove.conflicts).toContainEqual(
			expect.objectContaining({ kind: 'path_collision', relPath: 'a.txt', nodeId: 20 }),
		);
		expect(new Set(remoteMove.mapping.map((entry) => entry.relPath.toLowerCase())).size).toBe(
			remoteMove.mapping.length,
		);
		const moveSecondRun = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: remoteMove.mapping },
				localScan: {
					entries: [local(moving, 'old.txt'), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: remoteMove.cursor.next ?? 'c1',
					changeFeed: okFeed([], 'c3'),
					listing: listing([movedOld, movedRemote20, keep]),
				},
			}),
		);
		expect(moveSecondRun.halted).toBe(false);
		expect(diagnosticCodes(moveSecondRun)).not.toContain('mapping_integrity');
	});

	it('P1-3 holds the cursor on partial/incomplete observations or unresolved remote changes', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const partial = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [base.localEntry, local(keep)], issues: [], complete: true },
				remote: { cursor: 'c1', changeFeed: okFeed([], 'c2'), listing: listing([keep], false) },
			}),
		);
		expect(partial.cursor).toEqual({
			previous: 'c1',
			next: 'c1',
			advanced: false,
			action: 'unchanged',
		});

		const remoteChanged = fileNode(1, 'a.txt', {
			headVersionId: 55,
			contentSha256: shaOf('remote-change'),
		});
		const untrustedScan = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [base.localEntry, local(keep)], issues: [], complete: false },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([remoteChanged, keep], true),
				},
			}),
		);
		expect(untrustedScan.cursor).toEqual({
			previous: 'c1',
			next: 'c1',
			advanced: false,
			action: 'unchanged',
		});

		const skewed = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [base.localEntry, local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 77, op: 'create', seq: 1 }], 'c2'),
					listing: listing([base.node, keep], true),
				},
			}),
		);
		expect(skewed.cursor).toEqual({
			previous: 'c1',
			next: 'c1',
			advanced: false,
			action: 'unchanged',
		});
	});

	it('P1-4 blocks colliding/partial upload_new and move_rename onto occupied remote paths', () => {
		const base = mappedBase();
		const collisionA = fileNode(50, 'Report.txt');
		const collisionB = fileNode(51, 'report.txt');
		const localAdded = local(fileNode(60, 'report.txt'));
		const collidingUpload = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: { entries: [base.localEntry, localAdded], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([base.node, collisionA, collisionB]),
				},
			}),
		);
		expect(actionKinds(collidingUpload)).not.toContain('upload_new');
		expect(collidingUpload.conflicts).toContainEqual(
			expect.objectContaining({ kind: 'path_collision', relPath: 'report.txt' }),
		);

		const occupant = fileNode(71, 'renamed.txt');
		const occupiedMove = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: {
					entries: [local(base.node, 'renamed.txt')],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([base.node, occupant]),
				},
			}),
		);
		expect(actionKinds(occupiedMove)).not.toContain('move_rename');
		expect(occupiedMove.conflicts).toContainEqual(
			expect.objectContaining({
				kind: 'path_collision',
				relPath: 'renamed.txt',
				nodeId: 1,
			}),
		);
		expect(occupiedMove.mapping).toEqual([base.trackedEntry]);

		const partialUpload = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry] },
				localScan: {
					entries: [base.localEntry, local(fileNode(61, 'added.txt'))],
					issues: [],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([base.node], false) },
			}),
		);
		expect(actionKinds(partialUpload)).not.toContain('upload_new');
		expect(partialUpload.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'added.txt',
				code: 'remote_partial_listing',
			}),
		);
	});

	it('P1-5 does not treat folder mtime changes as content modifications', () => {
		const folder = folderNode(10, 'dir');
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(folder, 'dir'), tracked(keep)] },
				localScan: {
					entries: [local(folder, 'dir', { mtimeMs: 9999 }), local(keep)],
					issues: [],
					complete: true,
				},
				remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([folder, keep]) },
			}),
		);
		expect(actionKinds(result)).toEqual([]);
		expect(result.conflicts).toEqual([]);
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);
	});

	it('P1-6 blocks remote folder moves with locked/untracked descendants and orders moves before downloads', () => {
		const folder = folderNode(10, 'docs');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const movedFolder = folderNode(10, 'archive');
		const movedChild = fileNode(11, 'f.txt', { parentId: 10 });
		const locked = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'docs'), tracked(child, 'docs/f.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'docs'), local(child, 'docs/f.txt'), local(keep)],
					issues: [{ relPath: 'docs/locked.txt', code: 'EACCES', kind: 'file' }],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([movedFolder, movedChild, keep]),
				},
			}),
		);
		expect(actionKinds(locked)).not.toContain('apply_remote_move');
		expect(locked.blocked).toContainEqual(
			expect.objectContaining({
				status: 'blocked_unreadable',
				nodeId: 10,
				code: 'EACCES',
			}),
		);

		const untracked = local(fileNode(50, 'new.txt', { parentId: 10 }), 'docs/new.txt');
		const untrackedResult = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(folder, 'docs'), tracked(keep)] },
				localScan: {
					entries: [local(folder, 'docs'), untracked, local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([movedFolder, keep]),
				},
			}),
		);
		expect(actionKinds(untrackedResult)).not.toContain('apply_remote_move');
		expect(actionKinds(untrackedResult)).not.toContain('upload_new');
		expect(untrackedResult.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				nodeId: 10,
				code: 'folder_descendants_pending',
			}),
		);

		const newChild = fileNode(12, 'new.txt', { parentId: 10 });
		const allowed = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'docs'), tracked(child, 'docs/f.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'docs'), local(child, 'docs/f.txt'), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([movedFolder, movedChild, newChild, keep]),
				},
			}),
		);
		expect(actionKinds(allowed)).toEqual(['apply_remote_move', 'download_remote_new']);
		expect(allowed.actions[0]).toMatchObject({
			kind: 'apply_remote_move',
			nodeId: 10,
			fromRelPath: 'docs',
			toRelPath: 'archive',
			entryKind: 'folder',
		});
		expect(allowed.actions[1]).toMatchObject({
			kind: 'download_remote_new',
			nodeId: 12,
			relPath: 'archive/new.txt',
		});
	});
});

describe('Blind Stage-3 v5 P1 regressions', () => {
	function mappingPaths(mapping: readonly TrackedEntry[]): Record<number, string> {
		return Object.fromEntries(mapping.map((entry) => [entry.nodeId, entry.relPath]));
	}

	it('B1 treats live change ops on tombstoned listing nodes/ancestors as feed/listing skew', () => {
		const ops = ['restore', 'create', 'update', 'move', 'rename'] as const;
		for (const op of ops) {
			const base = mappedBase();
			const keep = fileNode(2, 'keep.txt');
			const tombstoned = fileNode(1, 'a.txt', { deletedAt: '2026-01-01T00:00:00Z' });
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: { entries: [base.trackedEntry, tracked(keep)] },
					localScan: { entries: [base.localEntry, local(keep)], issues: [], complete: true },
					remote: {
						cursor: 'c1',
						changeFeed: okFeed([{ nodeId: 1, op, seq: 1 }], 'c2'),
						listing: listing([tombstoned, keep], true),
					},
				}),
			);
			expect(result.halted).toBe(false);
			expect(actionKinds(result)).not.toContain('apply_remote_delete');
			expect(result.cursor).toEqual({
				previous: 'c1',
				next: 'c1',
				advanced: false,
				action: 'unchanged',
			});
			expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
			expect(diagnosticCodes(result)).toContain('remote_snapshot_integrity');
		}

		const folder = folderNode(10, 'docs');
		const child = fileNode(11, 'f.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const staleFolder = folderNode(10, 'docs', { deletedAt: '2026-01-01T00:00:00Z' });
		const restoredFolder = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'docs'), tracked(child, 'docs/f.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'docs'), local(child, 'docs/f.txt'), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 10, op: 'restore', seq: 1 }], 'c2'),
					listing: listing([staleFolder, child, keep], true),
				},
			}),
		);
		expect(actionKinds(restoredFolder)).not.toContain('apply_remote_delete');
		expect(restoredFolder.cursor).toEqual({
			previous: 'c1',
			next: 'c1',
			advanced: false,
			action: 'unchanged',
		});
		expect(restoredFolder.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([
			2, 10, 11,
		]);
		expect(diagnosticCodes(restoredFolder)).toContain('remote_snapshot_integrity');

		const restoredChild = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'docs'), tracked(child, 'docs/f.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'docs'), local(child, 'docs/f.txt'), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 11, op: 'restore', seq: 1 }], 'c2'),
					listing: listing([staleFolder, child, keep], true),
				},
			}),
		);
		expect(actionKinds(restoredChild)).not.toContain('apply_remote_delete');
		expect(restoredChild.cursor.advanced).toBe(false);
		expect(restoredChild.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([
			2, 10, 11,
		]);
	});

	it('B2 reserves both source and destination subtrees of a deferred remote folder move', () => {
		const folder = folderNode(10, 'docs');
		const child = fileNode(11, 'a.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const movedFolder = folderNode(10, 'archive');
		const movedChild = fileNode(11, 'a.txt', { parentId: 10 });
		const newChild = fileNode(12, 'b.txt', { parentId: 10 });
		const modifiedChild = local(child, 'docs/a.txt', { contentSha256: shaOf('local-edit') });
		const modifiedRun = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'docs'), tracked(child, 'docs/a.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'docs'), modifiedChild, local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, movedChild, newChild, keep], true),
				},
			}),
		);
		expect(actionKinds(modifiedRun)).not.toContain('download_remote_new');
		expect(actionKinds(modifiedRun)).not.toContain('apply_remote_move');
		expect(mappingPaths(modifiedRun.mapping)).toEqual({
			2: 'keep.txt',
			10: 'docs',
			11: 'docs/a.txt',
		});
		expect(modifiedRun.cursor).toEqual({
			previous: 'c1',
			next: 'c1',
			advanced: false,
			action: 'unchanged',
		});
		expect(modifiedRun.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'archive/b.txt',
				code: 'folder_descendants_pending',
			}),
		);

		const lockedRun = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'docs'), tracked(child, 'docs/a.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'docs'), local(keep)],
					issues: [{ relPath: 'docs/a.txt', code: 'EBUSY', kind: 'file' }],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, movedChild, newChild, keep], true),
				},
			}),
		);
		expect(actionKinds(lockedRun)).not.toContain('download_remote_new');
		expect(mappingPaths(lockedRun.mapping)).toEqual({
			2: 'keep.txt',
			10: 'docs',
			11: 'docs/a.txt',
		});
		expect(lockedRun.cursor.advanced).toBe(false);
	});

	it('B2 defers apply_remote_move, upload_new and move_rename targeting a deferred move destination', () => {
		const folder = folderNode(10, 'docs');
		const movedFolder = folderNode(10, 'archive');
		const other = folderNode(20, 'other');
		const mappedOut = fileNode(21, 'y.txt');
		const movedOut = fileNode(21, 'y.txt', { parentId: 10 });
		const mappedFile = fileNode(22, 'x.txt', { parentId: 20 });
		const localArchive = folderNode(30, 'archive');
		const localMovedFile = local(fileNode(22, 'x.txt'), 'archive/x.txt');
		const keep = fileNode(2, 'keep.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(folder, 'docs'),
						tracked(other, 'other'),
						tracked(mappedOut, 'other/y.txt'),
						tracked(mappedFile, 'other/x.txt'),
						tracked(keep),
					],
				},
				localScan: {
					entries: [
						local(folder, 'docs'),
						local(fileNode(50, 'new.txt', { parentId: 10 }), 'docs/new.txt'),
						local(other, 'other'),
						local(mappedOut, 'other/y.txt'),
						local(localArchive, 'archive'),
						localMovedFile,
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, other, movedOut, mappedFile, keep], true),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('apply_remote_move');
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(actionKinds(result)).not.toContain('move_rename');
		expect(actionKinds(result)).not.toContain('upload_new');
		expect(result.cursor.advanced).toBe(false);
		expect(mappingPaths(result.mapping)).toEqual({
			2: 'keep.txt',
			10: 'docs',
			20: 'other',
			21: 'other/y.txt',
			22: 'other/x.txt',
		});
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'archive/x.txt',
				code: 'folder_descendants_pending',
			}),
		);
	});

	it('B3a breaks deadlock for remote folder move plus child file rename inside destination', () => {
		const folder = folderNode(10, 'docs');
		const child = fileNode(11, 'a.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const movedFolder = folderNode(10, 'archive');
		const renamedChild = fileNode(11, 'b.txt', { parentId: 10 });
		const run1 = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(folder, 'docs'), tracked(child, 'docs/a.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(folder, 'docs'), local(child, 'docs/a.txt'), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, renamedChild, keep]),
				},
			}),
		);
		expect(run1.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 10,
				fromRelPath: 'docs',
				toRelPath: 'archive',
				entryKind: 'folder',
			},
		]);
		expect(mappingPaths(run1.mapping)).toEqual({
			2: 'keep.txt',
			10: 'archive',
			11: 'archive/a.txt',
		});
		expect(run1.cursor.advanced).toBe(false);

		const run2 = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: run1.mapping },
				localScan: {
					entries: [local(folder, 'archive'), local(child, 'archive/a.txt'), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, renamedChild, keep]),
				},
			}),
		);
		expect(run2.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 11,
				fromRelPath: 'archive/a.txt',
				toRelPath: 'archive/b.txt',
				entryKind: 'file',
			},
		]);
		expect(mappingPaths(run2.mapping)).toEqual({
			2: 'keep.txt',
			10: 'archive',
			11: 'archive/b.txt',
		});

		const run3 = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: run2.mapping },
				localScan: {
					entries: [
						local(folder, 'archive'),
						local(renamedChild, 'archive/b.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c2',
					changeFeed: okFeed([], 'c3'),
					listing: listing([movedFolder, renamedChild, keep]),
				},
			}),
		);
		expect(run3.actions).toEqual([]);
		expect(run3.conflicts).toEqual([]);
		expect(mappingPaths(run3.mapping)).toEqual({
			2: 'keep.txt',
			10: 'archive',
			11: 'archive/b.txt',
		});
		expect(run3.cursor.advanced).toBe(true);
	});

	it('B3b breaks deadlock for remote folder move plus subfolder rename inside destination', () => {
		const folder = folderNode(10, 'docs');
		const sub = folderNode(12, 'sub', { parentId: 10 });
		const grandchild = fileNode(13, 'x.txt', { parentId: 12 });
		const keep = fileNode(2, 'keep.txt');
		const movedFolder = folderNode(10, 'archive');
		const renamedSub = folderNode(12, 'sub2', { parentId: 10 });
		const movedGrandchild = fileNode(13, 'x.txt', { parentId: 12 });
		const run1 = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(folder, 'docs'),
						tracked(sub, 'docs/sub'),
						tracked(grandchild, 'docs/sub/x.txt'),
						tracked(keep),
					],
				},
				localScan: {
					entries: [
						local(folder, 'docs'),
						local(sub, 'docs/sub'),
						local(grandchild, 'docs/sub/x.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, renamedSub, movedGrandchild, keep]),
				},
			}),
		);
		expect(run1.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 10,
				fromRelPath: 'docs',
				toRelPath: 'archive',
				entryKind: 'folder',
			},
		]);
		expect(mappingPaths(run1.mapping)).toEqual({
			2: 'keep.txt',
			10: 'archive',
			12: 'archive/sub',
			13: 'archive/sub/x.txt',
		});

		const run2 = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: run1.mapping },
				localScan: {
					entries: [
						local(folder, 'archive'),
						local(sub, 'archive/sub'),
						local(grandchild, 'archive/sub/x.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, renamedSub, movedGrandchild, keep]),
				},
			}),
		);
		expect(run2.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 12,
				fromRelPath: 'archive/sub',
				toRelPath: 'archive/sub2',
				entryKind: 'folder',
			},
		]);
		expect(mappingPaths(run2.mapping)).toEqual({
			2: 'keep.txt',
			10: 'archive',
			12: 'archive/sub2',
			13: 'archive/sub2/x.txt',
		});

		const run3 = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: run2.mapping },
				localScan: {
					entries: [
						local(folder, 'archive'),
						local(renamedSub, 'archive/sub2'),
						local(movedGrandchild, 'archive/sub2/x.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c2',
					changeFeed: okFeed([], 'c3'),
					listing: listing([movedFolder, renamedSub, movedGrandchild, keep]),
				},
			}),
		);
		expect(run3.actions).toEqual([]);
		expect(run3.conflicts).toEqual([]);
		expect(mappingPaths(run3.mapping)).toEqual({
			2: 'keep.txt',
			10: 'archive',
			12: 'archive/sub2',
			13: 'archive/sub2/x.txt',
		});
		expect(run3.cursor.advanced).toBe(true);
	});

	it('B3c breaks deadlock for remote folder move plus child moved out of the moved folder', () => {
		const folder = folderNode(10, 'docs');
		const child = fileNode(11, 'a.txt', { parentId: 10 });
		const other = folderNode(20, 'other');
		const keep = fileNode(2, 'keep.txt');
		const movedFolder = folderNode(10, 'archive');
		const childMovedOut = fileNode(11, 'a.txt', { parentId: 20 });
		const run1 = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(folder, 'docs'),
						tracked(child, 'docs/a.txt'),
						tracked(other, 'other'),
						tracked(keep),
					],
				},
				localScan: {
					entries: [
						local(folder, 'docs'),
						local(child, 'docs/a.txt'),
						local(other, 'other'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, other, childMovedOut, keep]),
				},
			}),
		);
		expect(run1.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 11,
				fromRelPath: 'docs/a.txt',
				toRelPath: 'other/a.txt',
				entryKind: 'file',
			},
		]);
		expect(mappingPaths(run1.mapping)).toEqual({
			2: 'keep.txt',
			10: 'docs',
			11: 'other/a.txt',
			20: 'other',
		});
		expect(run1.cursor.advanced).toBe(false);

		const run2 = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: run1.mapping },
				localScan: {
					entries: [
						local(folder, 'docs'),
						local(other, 'other'),
						local(child, 'other/a.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedFolder, other, childMovedOut, keep]),
				},
			}),
		);
		expect(run2.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 10,
				fromRelPath: 'docs',
				toRelPath: 'archive',
				entryKind: 'folder',
			},
		]);
		expect(mappingPaths(run2.mapping)).toEqual({
			2: 'keep.txt',
			10: 'archive',
			11: 'other/a.txt',
			20: 'other',
		});

		const run3 = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: run2.mapping },
				localScan: {
					entries: [
						local(folder, 'archive'),
						local(other, 'other'),
						local(child, 'other/a.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c2',
					changeFeed: okFeed([], 'c3'),
					listing: listing([movedFolder, other, childMovedOut, keep]),
				},
			}),
		);
		expect(run3.actions).toEqual([]);
		expect(run3.conflicts).toEqual([]);
		expect(mappingPaths(run3.mapping)).toEqual({
			2: 'keep.txt',
			10: 'archive',
			11: 'other/a.txt',
			20: 'other',
		});
		expect(run3.cursor.advanced).toBe(true);
	});

	it('B4 blocks path prefix collisions for downloads, uploads, remote moves and local renames', () => {
		const keep = fileNode(2, 'keep.txt');
		const remoteFolder = folderNode(30, 'foo');
		const remoteChild = fileNode(31, 'bar.txt', { parentId: 30 });
		const localFooFile = local(fileNode(40, 'foo'), 'foo');
		const localFileDownload = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(keep)] },
				localScan: { entries: [localFooFile, local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([remoteFolder, remoteChild, keep]),
				},
			}),
		);
		expect(actionKinds(localFileDownload)).not.toContain('download_remote_new');
		expect(localFileDownload.conflicts).toContainEqual(
			expect.objectContaining({ kind: 'path_collision' }),
		);
		expect(localFileDownload.mapping.some((entry) => entry.nodeId === 31)).toBe(false);
		expect(localFileDownload.cursor.advanced).toBe(false);

		const mappedFolder = folderNode(30, 'foo');
		const replacedFolder = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(mappedFolder, 'foo'), tracked(keep)] },
				localScan: { entries: [localFooFile, local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([mappedFolder, remoteChild, keep]),
				},
			}),
		);
		expect(actionKinds(replacedFolder)).not.toContain('download_remote_new');
		expect(actionKinds(replacedFolder)).not.toContain('apply_remote_delete');
		expect(replacedFolder.conflicts).toContainEqual(
			expect.objectContaining({ kind: 'path_collision' }),
		);
		expect(replacedFolder.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([
			2, 30,
		]);
		expect(replacedFolder.cursor.advanced).toBe(false);

		const remoteFooFile = fileNode(30, 'foo');
		const localFolder = folderNode(40, 'foo');
		const localChild = local(fileNode(41, 'bar.txt', { parentId: 40 }), 'foo/bar.txt');
		const uploadUnderRemoteFile = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(keep)] },
				localScan: {
					entries: [local(localFolder, 'foo'), localChild, local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([remoteFooFile, keep]),
				},
			}),
		);
		expect(actionKinds(uploadUnderRemoteFile)).not.toContain('upload_new');
		expect(uploadUnderRemoteFile.conflicts).toContainEqual(
			expect.objectContaining({ kind: 'path_collision', relPath: 'foo/bar.txt' }),
		);
		expect(uploadUnderRemoteFile.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'foo/bar.txt',
				code: 'path_collision',
			}),
		);
		expect(uploadUnderRemoteFile.cursor.advanced).toBe(false);

		const movedRemote = fileNode(50, 'old.txt');
		const remoteMoveFile = fileNode(50, 'bar.txt', { parentId: 60 });
		const remoteMoveFileFolder = folderNode(60, 'target');
		const localTargetFile = local(fileNode(61, 'target'), 'target');
		const remoteMoveUnderLocalFile = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(movedRemote, 'old.txt'), tracked(keep)] },
				localScan: {
					entries: [local(movedRemote, 'old.txt'), localTargetFile, local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([remoteMoveFileFolder, remoteMoveFile, keep]),
				},
			}),
		);
		expect(actionKinds(remoteMoveUnderLocalFile)).not.toContain('apply_remote_move');
		expect(remoteMoveUnderLocalFile.conflicts).toContainEqual(
			expect.objectContaining({ kind: 'path_collision' }),
		);
		expect(mappingPaths(remoteMoveUnderLocalFile.mapping)[50]).toBe('old.txt');
		expect(remoteMoveUnderLocalFile.cursor.advanced).toBe(false);

		const renamedNode = fileNode(50, 'a.txt');
		const localMovedTarget = local(
			fileNode(51, 'bar.txt'),
			'foo/bar.txt',
			{ contentSha256: renamedNode.contentSha256, sizeBytes: renamedNode.sizeBytes },
		);
		const localMoveUnderRemoteFile = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(renamedNode, 'a.txt'), tracked(keep)] },
				localScan: {
					entries: [
						local(fileNode(52, 'foo'), 'foo'),
						localMovedTarget,
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([renamedNode, remoteFooFile, keep]),
				},
			}),
		);
		expect(actionKinds(localMoveUnderRemoteFile)).not.toContain('move_rename');
		expect(localMoveUnderRemoteFile.conflicts).toContainEqual(
			expect.objectContaining({ kind: 'path_collision', relPath: 'foo/bar.txt' }),
		);
		expect(mappingPaths(localMoveUnderRemoteFile.mapping)[50]).toBe('a.txt');
		expect(localMoveUnderRemoteFile.cursor.advanced).toBe(false);
	});

	it('P2 defers move_rename and upload_new into a protected remotely deleted folder', () => {
		const folder = folderNode(10, 'docs');
		const zFile = fileNode(20, 'z.txt');
		const keep = fileNode(2, 'keep.txt');
		const localMoved = local(
			fileNode(21, 'z.txt'),
			'docs/z.txt',
			{ contentSha256: zFile.contentSha256, sizeBytes: zFile.sizeBytes },
		);
		const localUntracked = local(fileNode(50, 'new.txt', { parentId: 10 }), 'docs/new.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(folder, 'docs'), tracked(zFile, 'z.txt'), tracked(keep)] },
				localScan: {
					entries: [local(folder, 'docs'), localMoved, localUntracked, local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed(),
					listing: listing([zFile, keep]),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('move_rename');
		expect(actionKinds(result)).not.toContain('upload_new');
		expect(result.cursor.advanced).toBe(false);
		expect(mappingPaths(result.mapping)).toEqual({
			2: 'keep.txt',
			10: 'docs',
			20: 'z.txt',
		});
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'docs/z.txt',
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'docs/new.txt',
				code: 'folder_descendants_pending',
			}),
		);
	});
});

describe('Blind Stage-3 v7 P1 regressions', () => {
	function mappingPaths(mapping: readonly TrackedEntry[]): Record<number, string> {
		return Object.fromEntries(mapping.map((entry) => [entry.nodeId, entry.relPath]));
	}

	it('V7-1 treats a live feed op on an unusable tombstoned node as skew', () => {
		const base = mappedBase();
		const keep = fileNode(2, 'keep.txt');
		const orphanTombstone = fileNode(1, 'a.txt', {
			parentId: 999,
			deletedAt: '2026-01-01T00:00:00Z',
		});
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [base.trackedEntry, tracked(keep)] },
				localScan: { entries: [base.localEntry, local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 1, op: 'restore', seq: 1 }], 'c2'),
					listing: listing([orphanTombstone, keep], false),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('apply_remote_delete');
		expect(result.actions).toEqual([]);
		expect(result.cursor).toEqual({
			previous: 'c1',
			next: 'c1',
			advanced: false,
			action: 'unchanged',
		});
		expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([1, 2]);
		expect(
			result.diagnostics.some(
				(diag) =>
					diag.code === 'remote_snapshot_integrity' &&
					diag.nodeId === 1 &&
					diag.detail.includes('stale tombstones are not treated as deletions'),
			),
		).toBe(true);
	});

	it('V7-2 tracks the escaping folder in a chain rename without pinning descendants to stale paths', () => {
		const folderA = folderNode(10, 'A');
		const folderB = folderNode(20, 'B');
		const child = fileNode(21, 'child.txt', { parentId: 20 });
		const keep = fileNode(2, 'keep.txt');
		const movedA = folderNode(10, 'B');
		const movedB = folderNode(20, 'C');
		const movedChild = fileNode(21, 'child.txt', { parentId: 20 });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(folderA, 'A'),
						tracked(folderB, 'B'),
						tracked(child, 'B/child.txt'),
						tracked(keep),
					],
				},
				localScan: {
					entries: [
						local(folderA, 'A'),
						local(folderB, 'B'),
						local(child, 'B/child.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedA, movedB, movedChild, keep], true),
				},
			}),
		);
		expect(mappingPaths(result.mapping)).toMatchObject({
			2: 'keep.txt',
			20: 'C',
			21: 'C/child.txt',
		});
		expect(result.mapping.some((entry) => entry.relPath === 'B/child.txt')).toBe(false);
		expect(result.actions).toContainEqual(
			expect.objectContaining({
				kind: 'apply_remote_move',
				nodeId: 20,
				fromRelPath: 'B',
				toRelPath: 'C',
				entryKind: 'folder',
			}),
		);
	});

	it('V7-3 reserves an inherited deferred folder path so shallower entries cannot collide onto it', () => {
		const folderA = folderNode(10, 'A');
		const sub = folderNode(12, 'Sub', { parentId: 10 });
		const folderC = folderNode(20, 'C');
		const keep = fileNode(2, 'keep.txt');
		const movedA = folderNode(10, 'B');
		const renamedSub = folderNode(12, 'Renamed', { parentId: 10 });
		const movedC = folderNode(20, 'Sub', { parentId: 10 });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(folderA, 'A'),
						tracked(sub, 'A/Sub'),
						tracked(folderC, 'C'),
						tracked(keep),
					],
				},
				localScan: {
					entries: [
						local(folderA, 'A'),
						local(sub, 'A/Sub'),
						local(folderC, 'C'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedA, renamedSub, movedC, keep], true),
				},
			}),
		);
		expect(diagnosticCodes(result)).not.toContain('mapping_integrity');
		expect(result.actions).toContainEqual(
			expect.objectContaining({
				kind: 'apply_remote_move',
				nodeId: 10,
				fromRelPath: 'A',
				toRelPath: 'B',
				entryKind: 'folder',
			}),
		);
		const foldedPaths = result.mapping.map((entry) => entry.relPath.toLowerCase());
		expect(new Set(foldedPaths).size).toBe(result.mapping.length);
		expect(mappingPaths(result.mapping)).toMatchObject({
			2: 'keep.txt',
			10: 'B',
			12: 'B/Sub',
			20: 'C',
		});
	});

	it('V7-4 defers a folder move when a riding descendant fails capability or content confirmation', () => {
		const folder = folderNode(10, 'FolderA');
		const child = fileNode(11, 'file.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const movedFolder = folderNode(10, 'FolderB');
		const cases = [
			fileNode(11, 'file.txt', { parentId: 10, capabilities: ['read_metadata'] }),
			fileNode(11, 'file.txt', { parentId: 10, contentSha256: null }),
		];
		for (const movedChild of cases) {
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: {
						entries: [
							tracked(folder, 'FolderA'),
							tracked(child, 'FolderA/file.txt'),
							tracked(keep),
						],
					},
					localScan: {
						entries: [
							local(folder, 'FolderA'),
							local(child, 'FolderA/file.txt'),
							local(keep),
						],
						issues: [],
						complete: true,
					},
					remote: {
						cursor: 'c1',
						changeFeed: okFeed([], 'c2'),
						listing: listing([movedFolder, movedChild, keep], true),
					},
				}),
			);
			expect(actionKinds(result)).not.toContain('apply_remote_move');
			expect(mappingPaths(result.mapping)).toEqual({
				2: 'keep.txt',
				10: 'FolderA',
				11: 'FolderA/file.txt',
			});
			expect(result.blocked).toContainEqual(
				expect.objectContaining({
					status: 'deferred',
					nodeId: 10,
					code: 'folder_descendants_pending',
				}),
			);
		}
	});

	it('V7-5 protects a locally case-renamed remotely deleted folder from uploads and remote-only downloads', () => {
		const folder = folderNode(10, 'Dir');
		const keep = fileNode(2, 'keep.txt');
		const staleFolder = folderNode(10, 'Dir', { deletedAt: '2026-01-01T00:00:00Z' });
		const liveRecreatedFolder = folderNode(20, 'dir');
		const remoteNewChild = fileNode(21, 'new.txt', { parentId: 20 });
		const localUntracked = local(fileNode(50, 'local.txt', { parentId: 10 }), 'dir/local.txt');
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(folder, 'Dir'), tracked(keep)] },
				localScan: {
					entries: [local(folder, 'dir'), localUntracked, local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([staleFolder, liveRecreatedFolder, remoteNewChild, keep], true),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('upload_new');
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(result.conflicts).toContainEqual(
			expect.objectContaining({
				kind: 'local_modified_remote_deleted',
				nodeId: 10,
			}),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir/local.txt',
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'dir/new.txt',
				code: 'folder_descendants_pending',
			}),
		);
		expect(mappingPaths(result.mapping)).toMatchObject({
			2: 'keep.txt',
			10: 'Dir',
		});
	});
});

describe('Blind Stage-3 v8 P1 regressions', () => {
	function mappingPaths(mapping: readonly TrackedEntry[]): Record<number, string> {
		return Object.fromEntries(mapping.map((entry) => [entry.nodeId, entry.relPath]));
	}

	it('V8-1 never adopts a replacement remote node that fails capability or content confirmation', () => {
		const keep = fileNode(2, 'keep.txt');
		const fileCases: Array<Partial<NodeSnapshot>> = [
			{ capabilities: ['read_metadata'] },
			{ capabilities: undefined },
			{ traverseOnly: true },
			{ contentSha256: null },
			{ sizeBytes: null },
		];
		for (const overrides of fileCases) {
			const oldFile = fileNode(10, 'a.txt', { deletedAt: '2026-01-01T00:00:00Z' });
			const replacement = fileNode(99, 'a.txt', {
				headVersionId: 990,
				contentSha256: oldFile.contentSha256,
				sizeBytes: oldFile.sizeBytes,
				...overrides,
			});
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: { entries: [tracked(oldFile), tracked(keep)] },
					localScan: {
						entries: [local(oldFile, 'a.txt'), local(keep)],
						issues: [],
						complete: true,
					},
					remote: {
						cursor: 'c1',
						changeFeed: okFeed([], 'c2'),
						listing: listing([oldFile, replacement, keep], true),
					},
				}),
			);
			expect(result.mapping.some((entry) => entry.nodeId === 99)).toBe(false);
			expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);
			expect(actionKinds(result)).not.toContain('download_remote_new');
			expect(actionKinds(result)).not.toContain('apply_remote_delete');
			expect(diagnosticCodes(result)).not.toContain('mapping_rebuilt');
			expect(result.excluded).toContainEqual(expect.objectContaining({ nodeId: 99 }));
		}
		const folderCases: Array<Partial<NodeSnapshot>> = [
			{ capabilities: ['traverse', 'list_children'] },
			{ capabilities: undefined },
			{ traverseOnly: true },
		];
		for (const overrides of folderCases) {
			const oldFolder = folderNode(10, 'Docs', { deletedAt: '2026-01-01T00:00:00Z' });
			const replacement = folderNode(99, 'Docs', overrides);
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: { entries: [tracked(oldFolder, 'Docs'), tracked(keep)] },
					localScan: {
						entries: [local(oldFolder, 'Docs'), local(keep)],
						issues: [],
						complete: true,
					},
					remote: {
						cursor: 'c1',
						changeFeed: okFeed([], 'c2'),
						listing: listing([oldFolder, replacement, keep], true),
					},
				}),
			);
			expect(result.mapping.some((entry) => entry.nodeId === 99)).toBe(false);
			expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);
			expect(actionKinds(result)).not.toContain('download_remote_new');
			expect(actionKinds(result)).not.toContain('apply_remote_delete');
			expect(diagnosticCodes(result)).not.toContain('mapping_rebuilt');
			expect(result.excluded).toContainEqual(expect.objectContaining({ nodeId: 99 }));
		}
	});

	it('V8-2 treats feed/listing delete skew and lagging live feed ops as untrusted across all mutations', () => {
		const folder = folderNode(10, 'trashme');
		const skewFile = fileNode(20, 'skew.txt');
		const keep = fileNode(2, 'keep.txt');
		const skewResult = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(folder, 'trashme'), tracked(keep)] },
				localScan: { entries: [local(keep)], issues: [], complete: true },
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 20, op: 'trash', seq: 5 }], 'c2'),
					listing: listing([folder, skewFile, keep], true),
				},
			}),
		);
		expect(actionKinds(skewResult)).not.toContain('propagate_local_delete');
		expect(skewResult.actions).toEqual([]);
		expect(skewResult.cursor).toEqual({
			previous: 'c1',
			next: 'c1',
			advanced: false,
			action: 'unchanged',
		});
		expect(skewResult.blocked).toContainEqual(
			expect.objectContaining({ status: 'deferred', relPath: 'trashme', nodeId: 10 }),
		);
		expect(skewResult.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([2, 10]);

		for (const op of ['restore', 'create'] as const) {
			const dir = folderNode(10, 'dir');
			const child = fileNode(11, 'f.txt', { parentId: 10 });
			const staleChild = fileNode(11, 'f.txt', {
				parentId: 10,
				deletedAt: '2026-01-01T00:00:00Z',
			});
			const liveKeep = fileNode(2, 'keep.txt');
			const result = reconcileOfflineRestart(
				makeRequest({
					baseline: {
						entries: [tracked(dir, 'dir'), tracked(child, 'dir/f.txt'), tracked(liveKeep)],
					},
					localScan: { entries: [local(liveKeep)], issues: [], complete: true },
					remote: {
						cursor: 'c1',
						changeFeed: okFeed([{ nodeId: 11, op, seq: 1 }], 'c2'),
						listing: listing([dir, staleChild, liveKeep], true),
					},
				}),
			);
			expect(actionKinds(result)).not.toContain('propagate_local_delete');
			expect(result.actions).toEqual([]);
			expect(result.cursor).toEqual({
				previous: 'c1',
				next: 'c1',
				advanced: false,
				action: 'unchanged',
			});
			expect(result.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([
				2, 10, 11,
			]);
		}

		const gone = fileNode(30, 'gone.txt');
		const liveKeep = fileNode(2, 'keep.txt');
		const skewAgain = fileNode(20, 'skew.txt');
		const absenceResult = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: [tracked(gone, 'gone.txt'), tracked(liveKeep)] },
				localScan: {
					entries: [local(gone, 'gone.txt'), local(liveKeep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([{ nodeId: 20, op: 'trash', seq: 5 }], 'c2'),
					listing: listing([skewAgain, liveKeep], true),
				},
			}),
		);
		expect(actionKinds(absenceResult)).not.toContain('apply_remote_delete');
		expect(absenceResult.cursor.advanced).toBe(false);
		expect(absenceResult.mapping.map((entry) => entry.nodeId).sort((a, b) => a - b)).toEqual([
			2, 30,
		]);
	});

	it('V8-3 protects an empty locally case-renamed remotely deleted folder', () => {
		const folder = folderNode(10, 'Docs');
		const other = folderNode(20, 'other');
		const x = fileNode(21, 'x.txt', { parentId: 20 });
		const keep = fileNode(2, 'keep.txt');
		const staleFolder = folderNode(10, 'Docs', { deletedAt: '2026-01-01T00:00:00Z' });
		const recreatedFolder = folderNode(30, 'Docs');
		const movedX = fileNode(21, 'x.txt', { parentId: 30 });
		const newChild = fileNode(31, 'new.txt', { parentId: 30 });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(folder, 'Docs'),
						tracked(other, 'other'),
						tracked(x, 'other/x.txt'),
						tracked(keep),
					],
				},
				localScan: {
					entries: [
						local(folder, 'docs'),
						local(other, 'other'),
						local(x, 'other/x.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing(
						[staleFolder, recreatedFolder, other, movedX, newChild, keep],
						true,
					),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('apply_remote_move');
		expect(actionKinds(result)).not.toContain('download_remote_new');
		expect(result.conflicts).toContainEqual(
			expect.objectContaining({ kind: 'local_modified_remote_deleted', nodeId: 10 }),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'Docs/x.txt',
				nodeId: 21,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'Docs/new.txt',
				nodeId: 31,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.cursor.advanced).toBe(false);
		expect(mappingPaths(result.mapping)).toEqual({
			2: 'keep.txt',
			10: 'Docs',
			20: 'other',
			21: 'other/x.txt',
		});
	});

	it('V8-4a defers a folder move out of a protected deleted folder and its destination file move', () => {
		const del = folderNode(10, 'del');
		const src = folderNode(11, 'src', { parentId: 10 });
		const a = fileNode(12, 'a.txt');
		const keep = fileNode(2, 'keep.txt');
		const staleDel = folderNode(10, 'del', { deletedAt: '2026-01-01T00:00:00Z' });
		const safe = folderNode(30, 'safe');
		const movedSrc = folderNode(11, 'src', { parentId: 30 });
		const movedA = fileNode(12, 'extra.txt', { parentId: 11 });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(del, 'del'),
						tracked(src, 'del/src'),
						tracked(a, 'a.txt'),
						tracked(safe, 'safe'),
						tracked(keep),
					],
				},
				localScan: {
					entries: [
						local(del, 'del'),
						local(src, 'del/src'),
						local(a, 'a.txt'),
						local(safe, 'safe'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([staleDel, safe, movedSrc, movedA, keep], true),
				},
			}),
		);
		expect(actionKinds(result)).not.toContain('apply_remote_move');
		expect(result.actions).toEqual([]);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'a.txt',
				nodeId: 12,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'safe/src',
				nodeId: 11,
				code: 'folder_descendants_pending',
			}),
		);
		expect(result.cursor.advanced).toBe(false);
		expect(mappingPaths(result.mapping)).toEqual({
			2: 'keep.txt',
			10: 'del',
			11: 'del/src',
			12: 'a.txt',
			30: 'safe',
		});
	});

	it('defers children at a conflicted folder destination while the same id is mapped elsewhere', () => {
		const keep = fileNode(2, 'keep.txt');
		const a = folderNode(10, 'a');
		const b = folderNode(10, 'b');
		const child = fileNode(99, 'new.txt', { parentId: 10 });
		const result = reconcileOfflineRestart(makeRequest({
			baseline: { entries: [tracked(keep), tracked(a)] },
			localScan: { entries: [local(keep)], issues: [], complete: true },
			remote: { cursor: 'c1', changeFeed: okFeed(), listing: listing([keep, b, child]) },
		}));
		expect(result.actions).toEqual([]);
		expect(mappingPaths(result.mapping)).toEqual({ 2: 'keep.txt', 10: 'a' });
		expect(result.blocked).toContainEqual(expect.objectContaining({
			nodeId: 99, relPath: 'b/new.txt', status: 'deferred', code: 'folder_descendants_pending',
		}));
	});

	it.each(['inherited rename', 'local deletion'])('defers remote children under a colliding replacement after %s', (scenario) => {
		const inherited = scenario === 'inherited rename';
		const keep = fileNode(2, 'keep.txt');
		const a = folderNode(10, 'a');
		const sub = folderNode(11, 'sub', { parentId: 10 });
		const b = folderNode(10, 'b');
		const renamed = folderNode(11, 'sub2', { parentId: 10 });
		const replacement = inherited ? folderNode(98, 'sub', { parentId: 10 }) : folderNode(98, 'a');
		const child = fileNode(99, inherited ? 'intruder.txt' : 'file.txt', { parentId: 98 });
		const path = inherited ? 'b/sub/intruder.txt' : 'a/file.txt';
		const remote = {
			cursor: 'c1',
			changeFeed: okFeed(),
			listing: listing([child, replacement, ...(inherited ? [renamed] : []), b, keep]),
		};
		const first = reconcileOfflineRestart(makeRequest({
			baseline: { entries: [tracked(keep), tracked(a), ...(inherited ? [tracked(sub, 'a/sub')] : [])] },
			localScan: {
				entries: [local(keep), ...(inherited ? [local(a), local(sub, 'a/sub')] : [])],
				issues: [],
				complete: true,
			},
			remote,
		}));
		expect(first.conflicts).toContainEqual(expect.objectContaining({ nodeId: 98, kind: 'path_collision' }));
		expect(first.blocked).toContainEqual(expect.objectContaining({
			status: 'deferred', nodeId: 99, relPath: path, code: 'folder_descendants_pending',
		}));
		expect(actionKinds(first)).toEqual(inherited ? ['apply_remote_move'] : []);
		expect(mappingPaths(first.mapping)).toEqual(inherited
			? { 2: 'keep.txt', 10: 'b', 11: 'b/sub' }
			: { 2: 'keep.txt', 10: 'a' });
		expect(first.cursor.advanced).toBe(false);

		// Apply the parent move, or resolve the local deletion by restoring a.
		const second = reconcileOfflineRestart(makeRequest({
			baseline: { entries: first.mapping },
			localScan: {
				entries: [local(keep), ...(inherited ? [local(b), local(sub, 'b/sub')] : [local(a)])],
				issues: [],
				complete: true,
			},
			remote,
		}));
		expect(second.actions).toContainEqual(expect.objectContaining({
			kind: 'apply_remote_move', nodeId: inherited ? 11 : 10,
			fromRelPath: inherited ? 'b/sub' : 'a', toRelPath: inherited ? 'b/sub2' : 'b',
		}));

		// Once the occupying folder has moved away, the new subtree can land.
		const third = reconcileOfflineRestart(makeRequest({
			baseline: { entries: second.mapping },
			localScan: {
				entries: [local(keep), local(b), ...(inherited ? [local(renamed, 'b/sub2')] : [])],
				issues: [],
				complete: true,
			},
			remote,
		}));
		expect(third.actions).toContainEqual(expect.objectContaining({
			kind: 'download_remote_new', nodeId: 99, relPath: path,
		}));
		expect(third.cursor.advanced).toBe(true);
	});

	it('V8-4b reserves an escaping folder-move descendant and defers an intruder into its destination', () => {
		const a = folderNode(10, 'a');
		const sub = folderNode(11, 'sub', { parentId: 10 });
		const deep = folderNode(12, 'deep', { parentId: 11 });
		const c = folderNode(13, 'c');
		const keep = fileNode(2, 'keep.txt');
		const movedA = folderNode(10, 'b');
		const movedSub = folderNode(11, 'out');
		const movedDeep = folderNode(12, 'deep2', { parentId: 11 });
		const movedC = folderNode(13, 'deep', { parentId: 11 });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(a, 'a'),
						tracked(sub, 'a/sub'),
						tracked(deep, 'a/sub/deep'),
						tracked(c, 'c'),
						tracked(keep),
					],
				},
				localScan: {
					entries: [
						local(a, 'a'),
						local(sub, 'a/sub'),
						local(deep, 'a/sub/deep'),
						local(c, 'c'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedA, movedSub, movedDeep, movedC, keep], true),
				},
			}),
		);
		expect(result.halted).toBe(false);
		expect(diagnosticCodes(result)).not.toContain('mapping_integrity');
		expect(actionKinds(result)).toEqual(['apply_remote_move']);
		expect(result.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 11,
				fromRelPath: 'a/sub',
				toRelPath: 'out',
				entryKind: 'folder',
			},
		]);
		expect(result.cursor.advanced).toBe(false);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				nodeId: 13,
			}),
		);
		expect(mappingPaths(result.mapping)).toEqual({
			2: 'keep.txt',
			10: 'a',
			11: 'out',
			12: 'out/deep',
			13: 'c',
		});
	});

	it('V8-4c defers a non-descendant move targeting a planned folder destination', () => {
		const z = folderNode(10, 'z');
		const a = fileNode(12, 'a.txt');
		const keep = fileNode(2, 'keep.txt');
		const movedZ = folderNode(10, 'b');
		const movedA = fileNode(12, 'a.txt', { parentId: 10 });
		const result = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [tracked(z, 'z'), tracked(a, 'a.txt'), tracked(keep)],
				},
				localScan: {
					entries: [local(z, 'z'), local(a, 'a.txt'), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([movedZ, movedA, keep], true),
				},
			}),
		);
		expect(result.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 10,
				fromRelPath: 'z',
				toRelPath: 'b',
				entryKind: 'folder',
			},
		]);
		expect(result.cursor.advanced).toBe(false);
		expect(result.blocked).toContainEqual(
			expect.objectContaining({
				status: 'deferred',
				relPath: 'b/a.txt',
				nodeId: 12,
				code: 'folder_descendants_pending',
			}),
		);
		expect(mappingPaths(result.mapping)).toEqual({
			2: 'keep.txt',
			10: 'b',
			12: 'a.txt',
		});
	});

	it('V8-5 evacuates a child out of a protected deleted folder and deletes the folder on the next pass', () => {
		const del = folderNode(10, 'del');
		const saved = fileNode(11, 'saved.txt', { parentId: 10 });
		const keep = fileNode(2, 'keep.txt');
		const staleDel = folderNode(10, 'del', { deletedAt: '2026-01-01T00:00:00Z' });
		const movedSaved = fileNode(11, 'saved.txt');
		const first = reconcileOfflineRestart(
			makeRequest({
				baseline: {
					entries: [
						tracked(del, 'del'),
						tracked(saved, 'del/saved.txt'),
						tracked(keep),
					],
				},
				localScan: {
					entries: [
						local(del, 'del'),
						local(saved, 'del/saved.txt'),
						local(keep),
					],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([staleDel, movedSaved, keep], true),
				},
			}),
		);
		expect(first.actions).toEqual([
			{
				kind: 'apply_remote_move',
				nodeId: 11,
				fromRelPath: 'del/saved.txt',
				toRelPath: 'saved.txt',
				entryKind: 'file',
			},
		]);
		expect(first.cursor.advanced).toBe(false);
		expect(mappingPaths(first.mapping)).toEqual({
			2: 'keep.txt',
			10: 'del',
			11: 'saved.txt',
		});

		const second = reconcileOfflineRestart(
			makeRequest({
				baseline: { entries: first.mapping },
				localScan: {
					entries: [local(del, 'del'), local(saved, 'saved.txt'), local(keep)],
					issues: [],
					complete: true,
				},
				remote: {
					cursor: first.cursor.next ?? 'c1',
					changeFeed: okFeed([], 'c2'),
					listing: listing([staleDel, movedSaved, keep], true),
				},
			}),
		);
		expect(second.actions).toEqual([
			{ kind: 'apply_remote_delete', nodeId: 10, relPath: 'del' },
		]);
		expect(second.cursor.advanced).toBe(true);
		expect(mappingPaths(second.mapping)).toEqual({
			2: 'keep.txt',
			11: 'saved.txt',
		});
	});
});
