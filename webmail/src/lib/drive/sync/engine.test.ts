// @vitest-environment node
import { describe, it, expect } from 'vitest';
import { boundedConflictSiblingName, MAX_NODE_NAME_CHARS } from './names.js';
import { memDb } from './schema.test.js';
import { applySchema, SqlMirrorIndex } from './schema.js';
import { SyncEngine, type ChangesResult, type DriveHttpLike, type EngineDeps } from './engine.js';
import { DriveApiError, DriveHttp, type PutVersionBody, type PutVersionResult, type VersionMeta } from './protocol.js';
import type {
	AccessInvalidationPage,
	BranchMeta,
	ChunkRef,
	DownloadPlan,
	Manifest,
	MirrorContentStore,
	NodeMeta,
	VisibilityPage,
} from './types.js';

const ANCHOR = '__anchor__';

class FakeHttp implements DriveHttpLike {
	changesBySince = new Map<string, ChangesResult>();
	nodesMetaMap = new Map<number, NodeMeta>();
	treeByParent = new Map<number | null, NodeMeta[]>();
	putVersionResult: PutVersionResult = { versionId: 1, conflict: false, branchId: null, headVersionId: 1, wormPending: false };
	putVersionCalls: { nodeId: number; body: PutVersionBody }[] = [];
	presentChunks = new Set<string>();
	createNodeCalls: { spaceId: number; parentId: number | null; name: string }[] = [];
	nextCreatedId = 100;
	versionsByNode = new Map<number, VersionMeta[]>();
	renameNodeCalls: { nodeId: number; newName: string }[] = [];
	moveNodeCalls: { nodeId: number; newParentId: number | null }[] = [];
	trashNodeCalls: number[] = [];
	trashThrows: DriveApiError | null = null;
	createNodeHandler?: (spaceId: number, parentId: number | null, kind: 'file' | 'folder', name: string) => Promise<number>;
	putVersionThrows: DriveApiError | null = null;
	branchesByNode = new Map<number, BranchMeta[]>();
	fileBranchesCalls: number[] = [];
	accessPage: AccessInvalidationPage = {
		cursor: null,epoch: '0',invalidations: [],hasMore: false,fullReconcile: false,
	};
	accessCalls: Array<{ spaceId: number; cursor: string | null }> = [];
	visibilityCalls: Array<{ spaceId: number; after: string; expectedEpoch: string | null }> = [];
	accessHandler?: (spaceId: number, cursor: string | null) => Promise<AccessInvalidationPage>;
	visibilityHandler?: (spaceId: number, after: string, expectedEpoch: string | null) => Promise<VisibilityPage>;

	async changes(_spaceId: number, since: string | null): Promise<ChangesResult> {
		const got = this.changesBySince.get(since ?? ANCHOR);
		if (!got) throw new Error(`FakeHttp.changes: no scripted response for since=${since ?? ANCHOR}`);
		return got;
	}
	async accessInvalidations(spaceId: number, cursor: string | null): Promise<AccessInvalidationPage> {
		this.accessCalls.push({ spaceId, cursor });
		return this.accessHandler ? this.accessHandler(spaceId, cursor) : this.accessPage;
	}
	async visibilitySnapshot(spaceId: number, after: string, expectedEpoch: string | null): Promise<VisibilityPage> {
		this.visibilityCalls.push({ spaceId, after, expectedEpoch });
		if (this.visibilityHandler) return this.visibilityHandler(spaceId, after, expectedEpoch);
		const all: NodeMeta[]=[];
		const queue: (number|null)[]=[null];
		while (queue.length) {
			const parent=queue.shift() as number|null;
			for (const n of this.treeByParent.get(parent) ?? []) {
				const meta=this.nodesMetaMap.get(n.nodeId) ?? n;
				all.push({...meta,capabilities:meta.capabilities ?? ['read_metadata']});
				if (n.kind==='folder') queue.push(n.nodeId);
			}
		}
		const rows=all.filter((n)=>n.nodeId>Number(after)).sort((a,b)=>a.nodeId-b.nodeId).slice(0,500);
		return {
			epoch: expectedEpoch ?? this.accessPage.epoch ?? '0',rootCapabilities:['create_child'],nodes:rows,
			nextAfter:String(rows.at(-1)?.nodeId ?? Number(after)),hasMore:false,
		};
	}
	async nodesMeta(ids: number[]): Promise<NodeMeta[]> {
		return ids.map((id) => this.nodesMetaMap.get(id)).filter((m): m is NodeMeta => !!m);
	}
	async treeChildren(_spaceId: number, parentId: number | null): Promise<NodeMeta[]> {
		return this.treeByParent.get(parentId) ?? [];
	}
	async headChunk(_spaceId: number, sha256: string): Promise<boolean> {
		return this.presentChunks.has(sha256);
	}
	async putVersion(nodeId: number, body: PutVersionBody): Promise<PutVersionResult> {
		this.putVersionCalls.push({ nodeId, body });
		if (this.putVersionThrows) throw this.putVersionThrows;
		return this.putVersionResult;
	}
	async listVersions(nodeId: number): Promise<VersionMeta[]> {
		return this.versionsByNode.get(nodeId) ?? [];
	}
	async createNode(spaceId: number, parentId: number | null, kind: 'file' | 'folder', name: string): Promise<number> {
		this.createNodeCalls.push({ spaceId, parentId, name });
		if (this.createNodeHandler) return this.createNodeHandler(spaceId, parentId, kind, name);
		return this.nextCreatedId++;
	}
	async renameNode(nodeId: number, newName: string): Promise<void> {
		this.renameNodeCalls.push({ nodeId, newName });
	}
	async moveNode(nodeId: number, newParentId: number | null): Promise<void> {
		this.moveNodeCalls.push({ nodeId, newParentId });
	}
	async trashNode(nodeId: number): Promise<void> {
		this.trashNodeCalls.push(nodeId);
		if (this.trashThrows) throw this.trashThrows;
	}
	async restoreNode(_nodeId: number): Promise<void> {}
	async fileBranches(nodeId: number): Promise<BranchMeta[]> {
		this.fileBranchesCalls.push(nodeId);
		return this.branchesByNode.get(nodeId) ?? [];
	}
}

class MemContentStore implements MirrorContentStore {
	manifests = new Map<number, Manifest>();
	manifestReads: number[] = [];
	putLocalCalls: { nodeId: number; plan: Manifest | DownloadPlan }[] = [];
	putLocalThrowsOnce = false;
	removedNodes: number[] = [];
	movedCalls: { nodeId: number; oldRel: string; newRel: string }[] = [];
	renamedToSibling: { nodeId: number; siblingName: string }[] = [];
	materializedVersions: { versionId: number; relPath: string; sha: string; size: number }[] = [];
	pushedChunks: { nodeId: number; chunks: ChunkRef[] }[] = [];
	existingPathsCI = new Set<string>();
	// P4 Task 17: branch siblings are addressed by relPath, not nodeId.
	manifestsByPath = new Map<string, Manifest>();
	// med-shard3-020 r2: paths whose hash READ fails (unreadable/locked file —
	// distinct from "vanished", which maps to null like the real store does).
	readAtPathThrows = new Set<string>();
	pushedChunksAtPath: { relPath: string; chunks: ChunkRef[] }[] = [];
	removedPaths: string[] = [];
	revokeOutcome: 'purged' | 'quarantined' | 'busy' | 'absent' = 'purged';
	revokeCalls: Array<{ nodeId: number; forceQuarantine: boolean }> = [];

	async putLocal(nodeId: number, plan: Manifest | DownloadPlan): Promise<void> {
		if (this.putLocalThrowsOnce) {
			this.putLocalThrowsOnce = false;
			throw new Error('simulated crash mid-apply');
		}
		this.putLocalCalls.push({ nodeId, plan });
		this.manifests.set(nodeId, 'chunks' in plan
			? plan
			: { contentSha256: plan.contentSha256, size: plan.size, chunks: [] });
	}
	async readLocalManifest(nodeId: number): Promise<Manifest | null> {
		this.manifestReads.push(nodeId);
		return this.manifests.get(nodeId) ?? null;
	}
	async *localChanges(): AsyncIterable<never> {}
	async hasChunk(): Promise<boolean> {
		return false;
	}
	async fetchChunk(): Promise<void> {}
	async pushChunk(): Promise<void> {}
	async remove(nodeId: number): Promise<void> {
		this.removedNodes.push(nodeId);
	}
	async revoke(nodeId: number, forceQuarantine: boolean): Promise<'purged' | 'quarantined' | 'busy' | 'absent'> {
		this.revokeCalls.push({ nodeId, forceQuarantine });
		if (this.revokeOutcome !== 'busy') {
			this.removedNodes.push(nodeId);
			this.manifests.delete(nodeId);
		}
		return this.revokeOutcome;
	}
	moveLocalThrows: Error | null = null;
	deferLocalChange?: (change: { kind: 'upsert' | 'delete'; relPath: string }) => void;
	localFiles = new Set<string>();
	hasLocalFileOverride: boolean | null = null;
	moveLocalExclusiveHandler?: (oldRelPath: string, newRelPath: string) => Promise<'moved' | 'source-missing' | 'dest-exists' | { kind: 'dest-exists'; preservedRelPath: string } | { kind: 'quarantined'; relPath: string }>;
	async hasLocalFile(relPath: string): Promise<boolean> {
		if (this.hasLocalFileOverride !== null) return this.hasLocalFileOverride;
		return this.localFiles.size === 0 ? true : this.localFiles.has(relPath);
	}
	async moveLocalExclusive(oldRelPath: string, newRelPath: string): Promise<'moved' | 'source-missing' | 'dest-exists' | { kind: 'dest-exists'; preservedRelPath: string } | { kind: 'quarantined'; relPath: string }> {
		this.movedCalls.push({ nodeId: 0, oldRel: oldRelPath, newRel: newRelPath });
		if (this.moveLocalThrows) throw this.moveLocalThrows;
		if (this.moveLocalExclusiveHandler) return this.moveLocalExclusiveHandler(oldRelPath, newRelPath);
		return 'moved';
	}
	moveLocalOutcome: 'moved' | 'blocked' | 'source-missing' = 'moved';
	async moveLocal(nodeId: number, oldRelPath: string, newRelPath: string): Promise<'moved' | 'blocked' | 'source-missing'> {
		this.movedCalls.push({ nodeId, oldRel: oldRelPath, newRel: newRelPath });
		if (this.moveLocalThrows) throw this.moveLocalThrows;
		return this.moveLocalOutcome;
	}
	async renameToSibling(nodeId: number, siblingName: string): Promise<void> {
		this.renamedToSibling.push({ nodeId, siblingName });
	}
	existsCI(relPath: string): boolean {
		return this.existingPathsCI.has(relPath.toLowerCase());
	}
	async pushMissingChunks(nodeId: number, chunks: ChunkRef[]): Promise<void> {
		this.pushedChunks.push({ nodeId, chunks });
	}
	async readManifestAtPath(relPath: string): Promise<Manifest | null> {
		if (this.readAtPathThrows.has(relPath)) throw new Error('EIO: disk hash read failed');
		return this.manifestsByPath.get(relPath) ?? null;
	}
	async pushMissingChunksAtPath(relPath: string, chunks: ChunkRef[]): Promise<void> {
		this.pushedChunksAtPath.push({ relPath, chunks });
	}
	async removeAtPath(relPath: string): Promise<void> {
		this.removedPaths.push(relPath);
	}
	async revokePath(relPath: string): Promise<'purged'> { this.removedPaths.push(relPath); return 'purged'; }
	async materializeVersion(versionId: number, relPath: string, sha256: string, size: number): Promise<void> {
		this.materializedVersions.push({ versionId, relPath, sha: sha256, size });
	}
}

async function makeHarness(
	overrides: Partial<Pick<EngineDeps, 'deviceLabel' | 'todayYmd' | 'isExcluded' | 'includesHead'>> = {},
	storeOverride?: MemContentStore,
) {
	const db = memDb();
	await applySchema(db);
	const index = new SqlMirrorIndex(db);
	await index.setRootCapabilities(1,['create_child']);
	const http = new FakeHttp();
	const store = storeOverride ?? new MemContentStore();
	let clock = 1_000_000;
	const engine = new SyncEngine({
		http,
		index,
		store,
		spaceId: 1,
		deviceLabel: overrides.deviceLabel ?? 'bobs-laptop',
		includesHead: overrides.includesHead,
		isExcluded: overrides.isExcluded ?? (() => false),
		todayYmd: overrides.todayYmd ?? (() => '2026-07-09'),
		now: () => clock,
	});
	return { engine, http, store, index, db, advanceClock: (ms: number) => (clock += ms) };
}

async function sha256(text: string) {
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
	return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function meta(overrides: Partial<NodeMeta> = {}): NodeMeta {
	return {
		nodeId: 1,
		spaceId: 1,
		parentId: null,
		kind: 'file',
		name: 'a.txt',
		deletedAt: null,
		headVersionId: 5,
		contentSha256: 'sha-head',
		sizeBytes: 10,
		contentType: null,
		...overrides,
	};
}

describe('SyncEngine — local upsert -> chunk dedup -> putVersion', () => {
	it('bootstraps the ACL snapshot before accepting the first watcher event', async () => {
		const { engine, http, index } = await makeHarness();
		http.accessPage = { cursor: 'acl-1', epoch: '1', invalidations: [], hasMore: false, fullReconcile: false };
		http.changesBySince.set(ANCHOR, { resync: false, newState: '0', changed: [], hasMore: false });

		await engine.onLocalChange({ kind: 'upsert', relPath: 'first.txt' });

		expect(http.accessCalls).toEqual([{ spaceId: 1, cursor: null }]);
		expect(http.createNodeCalls).toEqual([{ spaceId: 1, parentId: null, name: 'first.txt' }]);
		expect((await index.getSyncState(1)).aclEpoch).toBe('1');
	});

	it('a brand-new local file: onLocalChange creates the node, then drainOutbound uploads with baseVersionId null', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0'); // pretend already-anchored, so syncOnce only drains outbound this test
		await engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(http.createNodeCalls).toEqual([{ spaceId: 1, parentId: null, name: 'a.txt' }]);
		const nodeId = http.nextCreatedId - 1;

		store.manifests.set(nodeId, { contentSha256: 'sha1', size: 5, chunks: [{ sha256: 'c1', size: 5 }] });
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });

		const result = await engine.syncOnce();
		expect(result.uploaded).toBe(1);
		expect(http.putVersionCalls).toHaveLength(1);
		expect(http.putVersionCalls[0].body.baseVersionId).toBeNull();
		expect(store.pushedChunks).toEqual([{ nodeId, chunks: [{ sha256: 'c1', size: 5 }] }]); // chunk was missing -> pushed
		const mirror = await index.getMirror(nodeId);
		expect(mirror?.baseVersionId).toBe(http.putVersionResult.versionId);
		expect(mirror?.diskSha256).toBe('sha1');
	});

	it.each([
		{ code: 'BZ260', type: 'https://setjoin.com/problems/drive/name-unavailable' },
		{ code: 'BZ147', type: 'https://setjoin.com/problems/drive/duplicate-name' },
	])('onLocalChange reconciles a 409 $code name collision into a conflict sibling without throwing', async ({ code, type }) => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') throw new DriveApiError(409, type, code);
			return http.nextCreatedId++;
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });

		expect(http.createNodeCalls.map((c) => c.name)).toEqual([
			'a.txt',
			'a (conflict bobs-laptop 2026-07-09).txt',
		]);
		expect(store.movedCalls).toEqual([
			{ nodeId: 0, oldRel: 'a.txt', newRel: 'a (conflict bobs-laptop 2026-07-09).txt' },
		]);
		expect(await index.getMirror(100)).toMatchObject({
			nodeId: 100,
			relPath: 'a (conflict bobs-laptop 2026-07-09).txt',
		});
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toHaveLength(1);
		expect((await index.issues(1)).map((i) => i.code)).toEqual(['name-collision']);
	});

	it('onLocalChange dedupes conflict sibling names when the first conflict name also collides with BZ260', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt' || name === 'a (conflict bobs-laptop 2026-07-09).txt') {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			return http.nextCreatedId++;
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });

		expect(http.createNodeCalls.map((c) => c.name)).toEqual([
			'a.txt',
			'a (conflict bobs-laptop 2026-07-09).txt',
			'a (conflict bobs-laptop 2026-07-09) -2.txt',
		]);
		expect(store.movedCalls).toEqual([
			{ nodeId: 0, oldRel: 'a.txt', newRel: 'a (conflict bobs-laptop 2026-07-09).txt' },
			{ nodeId: 0, oldRel: 'a (conflict bobs-laptop 2026-07-09).txt', newRel: 'a (conflict bobs-laptop 2026-07-09) -2.txt' },
		]);
	});

	it('onLocalChange stops cleanly and records name-collision after 20 consecutive BZ260 conflict-name collisions', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.createNodeHandler = async () => {
			throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });

		expect(http.createNodeCalls).toHaveLength(21);
		expect(store.movedCalls).toHaveLength(20);
		expect(store.movedCalls[0]).toEqual({ nodeId: 0, oldRel: 'a.txt', newRel: 'a (conflict bobs-laptop 2026-07-09).txt' });
		expect(store.movedCalls.at(-1)?.newRel).toBe('a (conflict bobs-laptop 2026-07-09) -20.txt');
		expect(store.removedPaths).toEqual(['a (conflict bobs-laptop 2026-07-09) -20.txt']);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
		expect((await index.issues(1)).map((i) => i.code)).toEqual(['name-collision']);
	});

	it('onLocalChange defers and records locked-file without creating a server node or wedging on EBUSY', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		const deferred: Array<{ kind: string; relPath: string }> = [];
		store.deferLocalChange = (c) => { deferred.push(c); };
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			return http.nextCreatedId++;
		};
		const err = new Error('EBUSY: resource busy') as Error & { code?: string };
		err.code = 'EBUSY';
		store.moveLocalThrows = err;

		await engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(http.createNodeCalls).toHaveLength(1);
		expect(http.trashNodeCalls).toEqual([]);
		expect(deferred).toEqual([{ kind: 'upsert', relPath: 'a.txt' }]);
		expect((await index.issues(1)).map((i) => i.code)).toEqual(['locked-file']);
	});

	it('onLocalChange handles EMLINK and thrown rollback relocation without deferring a concurrent save', async () => {
		const h1 = await makeHarness();
		await h1.index.setCursor(1, '0');
		const d1: Array<{ kind: 'upsert' | 'delete'; relPath: string }> = [];
		h1.store.deferLocalChange = (c) => d1.push(c);
		h1.http.createNodeHandler = async () => {
			throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
		};
		h1.store.moveLocalExclusiveHandler = async () => {
			const err = new Error('EMLINK') as Error & { code?: string; rollback?: { kind: string; relPath: string } };
			err.code = 'EMLINK';
			err.rollback = { kind: 'restored-sibling', relPath: 'a -2.txt' };
			throw err;
		};
		await h1.engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(d1).toEqual([{ kind: 'upsert', relPath: 'a -2.txt' }]);
		expect((await h1.index.issues(1)).map((i) => i.code)).toEqual(['transfer-failed']);

		const h2 = await makeHarness();
		await h2.index.setCursor(1, '0');
		const d2: Array<{ kind: 'upsert' | 'delete'; relPath: string }> = [];
		h2.store.deferLocalChange = (c) => d2.push(c);
		h2.http.createNodeHandler = async () => {
			throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
		};
		h2.store.moveLocalExclusiveHandler = async () => {
			const err = new Error('ENOTSUP') as Error & { code?: string; rollback?: { kind: string; relPath: string } };
			err.code = 'ENOTSUP';
			err.rollback = { kind: 'quarantined', relPath: '.setjoin-quarantine/1-a.txt' };
			throw err;
		};
		await h2.engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(d2).toEqual([]);

		// Second recovery move quarantines -> skips deferredRel AND preserves quarantine path in issue detail.
		const h3 = await makeHarness();
		await h3.index.setCursor(1, '0');
		const d3: Array<{ kind: 'upsert' | 'delete'; relPath: string }> = [];
		h3.store.deferLocalChange = (c) => d3.push(c);
		h3.http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt' || name === 'a (conflict bobs-laptop 2026-07-09).txt') {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			return h3.http.nextCreatedId++;
		};
		h3.store.moveLocalExclusiveHandler = async (oldRel, newRel) => {
			if (oldRel === 'a.txt') return 'moved';
			if (oldRel === 'a (conflict bobs-laptop 2026-07-09).txt' && newRel === 'a (conflict bobs-laptop 2026-07-09) -2.txt') {
				const err = new Error('EBUSY') as Error & { code?: string };
				err.code = 'EBUSY';
				throw err;
			}
			return { kind: 'quarantined', relPath: '.setjoin-quarantine/2-a.txt' };
		};
		await h3.engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(d3).toEqual([]);
		expect((await h3.index.issues(1))[0].detail).toContain('.setjoin-quarantine/2-a.txt');
	});

	it('onLocalChange POST-error rollback skips false issue on source-missing and preserves full quarantine path', async () => {
		const h1 = await makeHarness();
		await h1.index.setCursor(1, '0');
		h1.http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			throw new DriveApiError(500, 'https://setjoin.com/problems/server', 'ERR');
		};
		h1.store.moveLocalExclusiveHandler = async (oldRel, _newRel) =>
			oldRel === 'a.txt' ? 'moved' : 'source-missing';
		await expect(h1.engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' })).rejects.toThrow('drive api error 500');
		expect(await h1.index.issues(1)).toEqual([]);

		const h2 = await makeHarness();
		await h2.index.setCursor(1, '0');
		h2.http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			throw new DriveApiError(500, 'https://setjoin.com/problems/server', 'ERR');
		};
		h2.store.moveLocalExclusiveHandler = async (oldRel, _newRel) => {
			if (oldRel === 'a.txt') return 'moved';
			const err = new Error('ENOTSUP') as Error & { code?: string; rollback?: { kind: string; relPath: string } };
			err.code = 'ENOTSUP';
			err.rollback = { kind: 'quarantined', relPath: '.setjoin-quarantine/9-a.txt' };
			throw err;
		};
		await expect(h2.engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' })).rejects.toThrow('drive api error 500');
		expect((await h2.index.issues(1))[0].detail).toContain('.setjoin-quarantine/9-a.txt');
	});

	it('applyFile and applyFolder keep dc_mirror at old relPath when store.moveLocal returns blocked', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertNode(meta({ nodeId: 10, name: 'old-folder', kind: 'folder', contentSha256: null, sizeBytes: null, headVersionId: null }));
		await index.upsertMirror({ nodeId: 10, spaceId: 1, relPath: 'old-folder', diskSha256: null, diskSize: null, diskMtimeMs: null, baseVersionId: null, materializedOfVersion: null });
		await index.upsertNode(meta({ nodeId: 11, name: 'old.txt', contentSha256: 'sha1', sizeBytes: 4, headVersionId: 1 }));
		await index.upsertMirror({ nodeId: 11, spaceId: 1, relPath: 'old.txt', diskSha256: 'sha1', diskSize: 4, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null });
		store.manifests.set(11, { contentSha256: 'sha1', size: 4, chunks: [] });
		store.moveLocalOutcome = 'blocked';
		await index.setCursor(1, '5');
		http.changesBySince.set('5', {
			resync: false,
			newState: '6',
			changed: [
				{ nodeId: 10, op: 'update', seq: 6 },
				{ nodeId: 11, op: 'update', seq: 6 },
			],
			hasMore: false,
		});
		http.nodesMetaMap.set(10, meta({ nodeId: 10, name: 'blocked-folder', kind: 'folder', contentSha256: null, sizeBytes: null, headVersionId: null }));
		http.nodesMetaMap.set(11, meta({ nodeId: 11, name: 'blocked.txt', contentSha256: 'sha1', sizeBytes: 4, headVersionId: 1 }));

		const res = await engine.syncOnce();
		expect(res.issues).toBe(2);
		expect((await index.getMirror(10))?.relPath).toBe('old-folder');
		expect((await index.getMirror(11))?.relPath).toBe('old.txt');
		expect(store.putLocalCalls).toEqual([]);
	});

	it('onLocalChange handles missing-destination-parent ENOENT via rollback without wedging replay', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		const deferred: Array<{ kind: 'upsert' | 'delete'; relPath: string }> = [];
		store.deferLocalChange = (c) => deferred.push(c);
		http.createNodeHandler = async () => {
			throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
		};
		store.moveLocalExclusiveHandler = async () => {
			const err = new Error('ENOENT dest parent') as Error & { code?: string; rollback?: { kind: string; relPath: string } };
			err.code = 'ENOENT';
			err.rollback = { kind: 'restored-sibling', relPath: 'a -2.txt' };
			throw err;
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(deferred).toEqual([{ kind: 'upsert', relPath: 'a -2.txt' }]);
		expect((await index.issues(1)).map((i) => i.code)).toEqual(['transfer-failed']);
	});

	it('applyFile and applyFolder clear stale dc_mirror and re-download when moveLocal reports source-missing', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertNode(meta({ nodeId: 20, name: 'old-dir', kind: 'folder', contentSha256: null, sizeBytes: null, headVersionId: null }));
		await index.upsertMirror({ nodeId: 20, spaceId: 1, relPath: 'old-dir', diskSha256: null, diskSize: null, diskMtimeMs: null, baseVersionId: null, materializedOfVersion: null });
		await index.upsertNode(meta({ nodeId: 21, name: 'old.txt', contentSha256: 'sha21', sizeBytes: 4, headVersionId: 1 }));
		await index.upsertMirror({ nodeId: 21, spaceId: 1, relPath: 'old.txt', diskSha256: 'sha21', diskSize: 4, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null });
		store.moveLocalOutcome = 'source-missing';
		await index.setCursor(1, '7');
		http.changesBySince.set('7', {
			resync: false,
			newState: '8',
			changed: [
				{ nodeId: 20, op: 'update', seq: 8 },
				{ nodeId: 21, op: 'update', seq: 8 },
			],
			hasMore: false,
		});
		http.nodesMetaMap.set(20, meta({ nodeId: 20, name: 'new-dir', kind: 'folder', contentSha256: null, sizeBytes: null, headVersionId: null }));
		http.nodesMetaMap.set(21, meta({ nodeId: 21, name: 'new.txt', contentSha256: 'sha21', sizeBytes: 4, headVersionId: 1 }));

		const res = await engine.syncOnce();
		expect(res.downloaded).toBe(1);
		expect(await index.getMirror(20)).toBeNull();
		expect(await index.getMirror(21)).toMatchObject({ relPath: 'new.txt', diskSha256: 'sha21' });
		expect(store.putLocalCalls).toHaveLength(1);
	});

	it('onLocalChange restores the original local path if conflict createNode fails with a transient 500', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			throw new DriveApiError(500, 'about:blank');
		};

		await expect(engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' })).rejects.toThrow('drive api error 500');
		expect(store.movedCalls).toEqual([
			{ nodeId: 0, oldRel: 'a.txt', newRel: 'a (conflict bobs-laptop 2026-07-09).txt' },
			{ nodeId: 0, oldRel: 'a (conflict bobs-laptop 2026-07-09).txt', newRel: 'a.txt' },
		]);
		expect(await index.issues(1)).toEqual([]);
	});

	it('onLocalChange records a name-collision issue when transient-error restore sees dest-exists', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			throw new DriveApiError(500, 'about:blank');
		};
		store.moveLocalExclusiveHandler = async (_oldRel, newRel) => (newRel === 'a.txt' ? 'dest-exists' : 'moved');

		await expect(engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' })).rejects.toThrow('drive api error 500');
		const issues = await index.issues(1);
		expect(issues.map((i) => i.code)).toEqual(['name-collision']);
		expect(issues[0].detail).toContain('a (conflict bobs-laptop 2026-07-09).txt');
	});

	it('legacy store fallback trashes the conflict node and rethrows if moveLocal fails after creation', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		(store as Partial<MirrorContentStore>).moveLocalExclusive = undefined;
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			return http.nextCreatedId++;
		};
		store.moveLocalThrows = new Error('disk move failed');

		await expect(engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' })).rejects.toThrow('disk move failed');
		expect(http.trashNodeCalls).toEqual([100]);
		expect(await index.getMirror(100)).toBeNull();
	});

	it('onLocalChange still throws on transient 500 or AbortError so callers keep the observation', async () => {
		const { engine, http, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.createNodeHandler = async () => {
			throw new DriveApiError(500, 'about:blank');
		};
		await expect(engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' })).rejects.toThrow('drive api error 500');

		const abortErr = new Error('aborted');
		abortErr.name = 'AbortError';
		http.createNodeHandler = async () => {
			throw abortErr;
		};
		await expect(engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' })).rejects.toThrow('aborted');
	});

	it('onLocalChange retries from preservedRelPath when moveLocalExclusive relocates captured bytes during a race', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			return http.nextCreatedId++;
		};
		store.moveLocalExclusiveHandler = async (oldRel, newRel) => {
			if (oldRel === 'a.txt' && newRel === 'a (conflict bobs-laptop 2026-07-09).txt') {
				return { kind: 'dest-exists', preservedRelPath: 'a -2.txt' };
			}
			return 'moved';
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(store.movedCalls).toEqual([
			{ nodeId: 0, oldRel: 'a.txt', newRel: 'a (conflict bobs-laptop 2026-07-09).txt' },
			{ nodeId: 0, oldRel: 'a -2.txt', newRel: 'a (conflict bobs-laptop 2026-07-09) -2.txt' },
		]);
		expect(await index.getMirror(100)).toMatchObject({ relPath: 'a (conflict bobs-laptop 2026-07-09) -2.txt' });
	});

	it('onLocalChange busy rollback defers preservedRelPath when restoring collided file hits recreated original path', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		const deferred: Array<{ kind: 'upsert' | 'delete'; relPath: string }> = [];
		store.deferLocalChange = (c) => deferred.push(c);
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt' || name === 'a (conflict bobs-laptop 2026-07-09).txt') {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			return http.nextCreatedId++;
		};
		store.moveLocalExclusiveHandler = async (oldRel, newRel) => {
			if (oldRel === 'a.txt') return 'moved';
			if (oldRel === 'a (conflict bobs-laptop 2026-07-09).txt' && newRel === 'a (conflict bobs-laptop 2026-07-09) -2.txt') {
				const err = new Error('EBUSY') as Error & { code?: string };
				err.code = 'EBUSY';
				throw err;
			}
			if (oldRel === 'a (conflict bobs-laptop 2026-07-09).txt' && newRel === 'a.txt') {
				return { kind: 'dest-exists', preservedRelPath: 'a (conflict bobs-laptop 2026-07-09) -2.txt' };
			}
			return 'moved';
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(deferred).toEqual([
			{ kind: 'upsert', relPath: 'a (conflict bobs-laptop 2026-07-09) -2.txt' },
		]);
		expect((await index.issues(1)).map((i) => i.code)).toEqual(['locked-file']);
	});

	it('onLocalChange rolls back and retries with -2 when moveLocalExclusive reports dest-exists', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			return http.nextCreatedId++;
		};
		store.moveLocalExclusiveHandler = async (_oldRel, newRel) =>
			newRel === 'a (conflict bobs-laptop 2026-07-09).txt' ? 'dest-exists' : 'moved';

		await engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });

		expect(http.trashNodeCalls).toEqual([]);
		expect(http.createNodeCalls.map((c) => c.name)).toEqual([
			'a.txt',
			'a (conflict bobs-laptop 2026-07-09) -2.txt',
		]);
		expect(await index.getMirror(100)).toMatchObject({ relPath: 'a (conflict bobs-laptop 2026-07-09) -2.txt' });
	});

	it('onLocalChange avoids creating an orphan node or false issue when source is missing before or during move', async () => {
		const h1 = await makeHarness();
		await h1.index.setCursor(1, '0');
		h1.http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			return h1.http.nextCreatedId++;
		};
		h1.store.hasLocalFileOverride = false;
		await h1.engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(h1.http.createNodeCalls).toHaveLength(1);
		expect(await h1.index.issues(1)).toEqual([]);

		const h2 = await makeHarness();
		await h2.index.setCursor(1, '0');
		h2.http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			return h2.http.nextCreatedId++;
		};
		h2.store.moveLocalExclusiveHandler = async () => 'source-missing';
		await h2.engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(h2.http.createNodeCalls).toHaveLength(1);
		expect(h2.http.trashNodeCalls).toEqual([]);
		expect(await h2.index.issues(1)).toEqual([]);
	});

	it('legacy store fallback surfaces a cleanup issue when rollback trashNode fails (e.g. 403)', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		(store as Partial<MirrorContentStore>).moveLocalExclusive = undefined;
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'a.txt') throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			return http.nextCreatedId++;
		};
		store.moveLocalThrows = new Error('disk move failed');
		http.trashThrows = new DriveApiError(403, 'https://setjoin.com/problems/drive/forbidden');

		await expect(engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' })).rejects.toThrow('disk move failed');
		const issues = await index.issues(1);
		expect(issues).toHaveLength(1);
		expect(issues[0].code).toBe('transfer-failed');
		expect(issues[0].detail).toContain('100');
	});

	it('onLocalChange keeps <=255 UTF-8 bytes even when >=100 local siblings trigger 3-digit dedupe suffixes', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		const baseName = `${'报'.repeat(80)}.txt`;
		// Pre-populate existsCI so dedupeName jumps past -100.
		store.existingPathsCI.add('报'.repeat(70));
		const origExists = store.existsCI.bind(store);
		let seen = 0;
		store.existsCI = (p) => (seen++ < 105 ? true : origExists(p));
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === baseName) throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			return http.nextCreatedId++;
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: baseName });
		expect(http.createNodeCalls).toHaveLength(2);
		const created = http.createNodeCalls[1].name;
		expect(Array.from(created).length).toBeLessThanOrEqual(255);
		expect(Buffer.byteLength(created, 'utf8')).toBeLessThanOrEqual(255);
	});

	it('onLocalChange bounds conflict sibling names to <=255 chars on max-length filenames', async () => {
		const { engine, http, index } = await makeHarness();
		await index.setCursor(1, '0');
		const longName = `${'x'.repeat(251)}.txt`;
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === longName) throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			return http.nextCreatedId++;
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: longName });
		expect(http.createNodeCalls).toHaveLength(2);
		expect(Array.from(http.createNodeCalls[1].name).length).toBeLessThanOrEqual(255);
	});

	it('an existing file uploads with baseVersionId = the index base, and skips a chunk the server already has', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		await index.upsertMirror({
			nodeId: 7,
			spaceId: 1,
			relPath: 'b.txt',
			diskSha256: 'old',
			diskSize: 4,
			diskMtimeMs: 1,
			baseVersionId: 42,
			materializedOfVersion: null,
		});
		await index.enqueue(1, 'upsert', { nodeId: 7 });
		store.manifests.set(7, { contentSha256: 'new', size: 5, chunks: [{ sha256: 'c-have', size: 5 }] });
		http.presentChunks.add('c-have');

		await engine.syncOnce();
		expect(http.putVersionCalls[0].body.baseVersionId).toBe(42);
		expect(store.pushedChunks).toEqual([]); // already present server-side — no push
	});
});

describe('SyncEngine — ACL visibility and revocation', () => {
	async function seedRevokedFile(includesHead?: EngineDeps['includesHead']) {
		const harness = await makeHarness({ includesHead });
		const { index, store } = harness;
		await index.setSyncState(1, { version: 2, contentState: '5', accessCursor: 'acl-old', aclEpoch: '1' });
		await index.upsertNode(meta({ nodeId: 7, name: 'private.txt', capabilities: ['read_metadata', 'download'] }));
		await index.upsertMirror({
			nodeId: 7,
			spaceId: 1,
			relPath: 'private.txt',
			diskSha256: 'old',
			diskSize: 3,
			diskMtimeMs: 1,
			baseVersionId: 5,
			materializedOfVersion: null,
		});
		store.manifests.set(7, { contentSha256: 'local-edit', size: 4, chunks: [{ sha256: 'chunk', size: 4 }] });
		await index.enqueue(1, 'upsert', { nodeId: 7 });
		return harness;
	}

	it('quarantines a brand-new local create when the visible root has no create_child capability', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setSyncState(1, { version: 2, contentState: '0', accessCursor: 'acl-1', aclEpoch: '1' });
		await index.setRootCapabilities(1, []);

		await engine.onLocalChange({ kind: 'upsert', relPath: 'denied.txt' });

		expect(http.createNodeCalls).toEqual([]);
		expect(store.removedPaths).toEqual(['denied.txt']);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
		expect((await index.issues(1)).map((issue) => issue.code)).toContain('traverse-only');
	});

	it('quarantines an existing local edit without modify_content and restores the authoritative bytes', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setSyncState(1, { version: 2, contentState: '4', accessCursor: 'acl-1', aclEpoch: '1' });
		const remote = meta({
			nodeId: 7, name: 'readonly.txt', contentSha256: 'server-sha', sizeBytes: 10,
			headVersionId: 5, capabilities: ['traverse', 'read_metadata', 'download'],
		});
		await index.upsertNode(remote);
		await index.upsertMirror({
			nodeId: 7, spaceId: 1, relPath: 'readonly.txt', diskSha256: 'server-sha',
			diskSize: 10, diskMtimeMs: 1, baseVersionId: 5, materializedOfVersion: null,
		});
		store.manifests.set(7, { contentSha256: 'local-edit', size: 11, chunks: [] });
		http.nodesMetaMap.set(7, remote);
		http.versionsByNode.set(7, []);

		await engine.onLocalChange({ kind: 'upsert', relPath: 'readonly.txt' });

		expect(store.revokeCalls).toEqual([{ nodeId: 7, forceQuarantine: true }]);
		expect(store.putLocalCalls.at(-1)).toMatchObject({ nodeId: 7, plan: { contentSha256: 'server-sha' } });
		expect(http.putVersionCalls).toEqual([]);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
		expect((await index.issues(1)).map((issue) => issue.code)).toContain('permission-denied');
	});

	it.each([1, 2])('preserves mirrors and cursors on HTTP 206 at visibility request %i', async (partial) => {
		const { engine, http, index, store } = await seedRevokedFile();
		const before = await index.getSyncState(1);
		http.accessPage = { cursor: 'new', epoch: '2', invalidations: [], hasMore: false, fullReconcile: true };
		http.changesBySince.set(ANCHOR, { resync: false, newState: '6', changed: [], hasMore: false });
		let calls = 0;
		const transport = new DriveHttp(async () => Response.json({
			epoch: '2', rootCapabilities: [], nodes: [], nextAfter: '0', hasMore: false,
		}, { status: ++calls === partial ? 206 : 200 }), '/api/drive');
		http.visibilityHandler = transport.visibilitySnapshot.bind(transport);
		await expect(engine.reconcileVisibility()).rejects.toMatchObject({ status: 206 });
		expect(store.revokeCalls).toEqual([]);
		expect(await index.getMirror(7)).toBeTruthy();
		expect(await index.getSyncState(1)).toEqual(before);
	});

	it('rejects an unfinished final visibility probe before applying removals', async () => {
		const { engine, http, index, store } = await seedRevokedFile();
		const before = await index.getSyncState(1);
		http.changesBySince.set(ANCHOR, { resync: false, newState: '6', changed: [], hasMore: false });
		http.visibilityHandler = async () => ({
			epoch: '0', rootCapabilities: [], nodes: [], nextAfter: '0', hasMore: http.visibilityCalls.length > 1,
		});
		await expect(engine.reconcileVisibility()).rejects.toThrow('Visibility changed');
		expect(store.revokeCalls).toEqual([]);
		expect(await index.getSyncState(1)).toEqual(before);
	});

	it.each([
		meta({ spaceId: 2, capabilities: ['download'] }),
		meta({ nodeId: 0, capabilities: ['download'] }),
		meta({ capabilities: undefined }),
	])('rejects an invalid visibility row before purging the previous snapshot %#', async (invalid) => {
		const { engine, http, index, store } = await seedRevokedFile();
		const before = await index.getSyncState(1);
		http.changesBySince.set(ANCHOR, { resync: false, newState: '6', changed: [], hasMore: false });
		http.visibilityHandler = async (_space, after) => ({
			epoch: '0', rootCapabilities: [], nodes: after === '0' ? [invalid] : [], nextAfter: '1', hasMore: false,
		});
		await expect(engine.reconcileVisibility()).rejects.toThrow('Incomplete visibility snapshot');
		expect(await index.getSyncState(1)).toEqual(before);
		expect(await index.nodeIds(1)).toEqual([7]);
		expect(await index.nodeIds(2)).toEqual([]);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toHaveLength(1);
		expect(store.revokeCalls).toEqual([]);
		expect(store.putLocalCalls).toEqual([]);
	});

	it('revokes a queued local create before its first feed echo without touching another space', async () => {
		const { engine, http, index, store, db } = await makeHarness();
		await index.setCursor(1, '0');
		await engine.onLocalChange({ kind: 'upsert', relPath: 'fresh.txt' });
		const nodeId = http.nextCreatedId - 1;
		expect(await index.getNode(nodeId)).toBeNull();
		await index.enqueue(2, 'upsert', { nodeId });
		const other = await index.due(Number.MAX_SAFE_INTEGER, 10, 2);
		http.accessPage = { cursor: 'new', epoch: '1', invalidations: [], hasMore: false, fullReconcile: true };
		http.changesBySince.set(ANCHOR, { resync: false, newState: '6', changed: [], hasMore: false });
		http.changesBySince.set('6', { resync: false, newState: '6', changed: [], hasMore: false });

		expect(await engine.syncOnce()).toMatchObject({ uploaded: 0, issues: 1 });
		expect(store.revokeCalls).toEqual([{ nodeId, forceQuarantine: true }]);
		expect(store.manifestReads).toEqual([]);
		expect(await index.getMirror(nodeId)).toBeNull();
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 2)).toEqual(other);
		expect(await db.query('SELECT space_id, node_id, reason FROM dc_quarantine')).toEqual([
			{ space_id: 1, node_id: nodeId, reason: 'access-revoked' },
		]);
	});

	it('does not dispatch a delete already quarantined with a denied edit in the same batch', async () => {
		const { engine, http, index, db } = await seedRevokedFile();
		await index.upsertNode(meta({ nodeId: 7, capabilities: ['delete'] }));
		await index.enqueue(1, 'delete', { nodeId: 7 });
		http.accessPage = { cursor: 'acl-old', epoch: '1', invalidations: [], hasMore: false, fullReconcile: false };
		http.changesBySince.set('5', { resync: false, newState: '5', changed: [], hasMore: false });

		expect(await engine.syncOnce()).toMatchObject({ uploaded: 0, issues: 1 });
		expect(http.trashNodeCalls).toEqual([]);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
		expect(await db.query('SELECT kind FROM dc_quarantine WHERE space_id = 1 ORDER BY id')).toEqual([
			{ kind: 'upsert' }, { kind: 'delete' },
		]);
	});

	it('purges a visible metadata-only file before advancing the ACL cursor', async () => {
		const { engine, http, index, store } = await seedRevokedFile(() => false);
		http.accessPage = { cursor: 'new', epoch: '2', invalidations: [], hasMore: false, fullReconcile: true };
		http.treeByParent.set(null, [meta({ nodeId: 7, name: 'private.txt', capabilities: ['read_metadata'] })]);
		http.changesBySince.set(ANCHOR, { resync: false, newState: '6', changed: [], hasMore: false });
		await engine.reconcileVisibility();
		expect(store.revokeCalls).toEqual([{ nodeId: 7, forceQuarantine: true }]);
		expect(store.manifests.has(7)).toBe(false);
		expect(await index.getMirror(7)).toBeNull();
		expect(await index.getNode(7)).toBeTruthy();
		expect((await index.getSyncState(1)).accessCursor).toBe('new');
	});

	it('commits revocations even when an earlier visible head cannot fit', async () => {
		const { engine, http, index, store } = await seedRevokedFile(() => { throw new Error('Insufficient space'); });
		http.treeByParent.set(null, [meta({ capabilities: ['download'] })]);
		http.changesBySince.set(ANCHOR, { resync: false, newState: '6', changed: [], hasMore: false });
		await expect(engine.reconcileVisibility()).rejects.toThrow('Insufficient space');
		expect(store.manifests.has(7)).toBe(false);
		expect(await index.getMirror(7)).toBeNull();
		expect((await index.getSyncState(1)).contentState).toBe('5');
	});

	it('quarantines pending outbound work and advances all cursors only after revoke persists', async () => {
		const { engine, http, store, index } = await seedRevokedFile();
		store.revokeOutcome = 'quarantined';
		http.accessPage = {
			cursor: 'acl-new', epoch: '2', hasMore: false, fullReconcile: false,
			invalidations: [{ anchorNodeId: '7', epoch: '2', reason: 'revoke', fullReconcile: false }],
		};
		http.visibilityHandler = async () => ({ epoch: '2', rootCapabilities: [], nodes: [], nextAfter: '0', hasMore: false });
		http.changesBySince.set(ANCHOR, { resync: false, newState: '6', changed: [], hasMore: false });
		http.changesBySince.set('6', { resync: false, newState: '6', changed: [], hasMore: false });

		const result = await engine.syncOnce();

		expect(result).toMatchObject({ uploaded: 0, issues: 1 });
		expect(http.putVersionCalls).toEqual([]);
		expect(store.revokeCalls).toEqual([{ nodeId: 7, forceQuarantine: true }]);
		expect(await index.getNode(7)).toBeNull();
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
		expect(await index.getSyncState(1)).toEqual({
			version: 2, contentState: '6', accessCursor: 'acl-new', aclEpoch: '2',
		});
	});

	it('does not advance the access cursor when a revoked local file is busy', async () => {
		const { engine, http, store, index, db } = await seedRevokedFile();
		store.revokeOutcome = 'busy';
		http.accessPage = {
			cursor: 'acl-new', epoch: '2', hasMore: false, fullReconcile: false,
			invalidations: [{ anchorNodeId: '7', epoch: '2', reason: 'revoke', fullReconcile: false }],
		};
		http.visibilityHandler = async () => ({ epoch: '2', rootCapabilities: [], nodes: [], nextAfter: '0', hasMore: false });
		http.changesBySince.set(ANCHOR, { resync: false, newState: '6', changed: [], hasMore: false });

		await expect(engine.syncOnce()).rejects.toThrow('busy revoked file');
		expect(await index.getSyncState(1)).toEqual({
			version: 2, contentState: '5', accessCursor: 'acl-old', aclEpoch: '1',
		});
		expect(await index.getNode(7)).not.toBeNull();
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toHaveLength(1);

		store.revokeOutcome = 'quarantined';
		expect(await engine.drainPendingRevocations()).toEqual({ resolved: 1, remaining: 0 });
		expect(await index.listPendingRevocations(1)).toEqual([]);
		expect(await index.getNode(7)).toBeNull();
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
		expect(await db.query('SELECT node_id, rel_path, reason FROM dc_quarantine WHERE space_id = 1')).toEqual([
			{ node_id: 7, rel_path: 'private.txt', reason: 'access-revoked' },
		]);
		expect(await engine.drainPendingRevocations()).toEqual({ resolved: 0, remaining: 0 });
	});

	it('purges the whole local space when both content and visibility return 404 after terminal revocation', async () => {
		const { engine, http, store, index } = await seedRevokedFile();
		store.revokeOutcome = 'purged';
		http.accessPage = {
			cursor: null, epoch: null, invalidations: [], hasMore: false,
			fullReconcile: true, reason: 'accessRevoked',
		};
		let changeCalls = 0;
		http.changes = async () => {
			if (changeCalls++ === 0) throw new DriveApiError(404, 'about:blank', 'BZ139');
			return { resync: false, newState: '5', changed: [], hasMore: false };
		};
		http.visibilityHandler = async () => {
			throw new DriveApiError(404, 'about:blank', 'BZ139');
		};

		await engine.syncOnce();

		expect(store.revokeCalls).toEqual([{ nodeId: 7, forceQuarantine: true }]);
		expect(await index.getNode(7)).toBeNull();
		expect(await index.getSyncState(1)).toEqual({
			version: 2, contentState: '5', accessCursor: null, aclEpoch: null,
		});
	});

	it('discards an epoch-conflicted snapshot and retries from a fresh access cursor', async () => {
		const { engine, http, index } = await makeHarness();
		await index.setSyncState(1, { version: 2, contentState: '8', accessCursor: 'acl-0', aclEpoch: '0' });
		let accessCall = 0;
		http.accessHandler = async () => accessCall++ === 0
			? { cursor: 'acl-1', epoch: '1', invalidations: [{ anchorNodeId: null, epoch: '1', reason: 'grant', fullReconcile: true }], hasMore: false, fullReconcile: false }
			: { cursor: 'acl-2', epoch: '2', invalidations: [], hasMore: false, fullReconcile: false };
		let conflict = true;
		http.visibilityHandler = async () => {
			if (conflict) {
				conflict = false;
				throw new DriveApiError(409, 'https://setjoin.com/errors/drive-acl-conflict', 'BZ254');
			}
			return { epoch: '2', rootCapabilities: [], nodes: [], nextAfter: '0', hasMore: false };
		};
		http.changesBySince.set(ANCHOR, { resync: false, newState: '9', changed: [], hasMore: false });
		http.changesBySince.set('9', { resync: false, newState: '9', changed: [], hasMore: false });

		await engine.syncOnce();

		expect(http.accessCalls).toEqual([
			{ spaceId: 1, cursor: 'acl-0' },
			{ spaceId: 1, cursor: 'acl-1' },
		]);
		expect((await index.getSyncState(1))).toEqual({
			version: 2, contentState: '9', accessCursor: 'acl-2', aclEpoch: '2',
		});
	});

	it('applies an id-paged snapshot in parent dependency order after a move', async () => {
		const { engine, http, index } = await makeHarness();
		http.accessPage = { cursor: 'acl-1', epoch: '1', invalidations: [], hasMore: false, fullReconcile: false };
		http.visibilityHandler = async (_space, after) => after === '0'
			? {
				epoch: '1', rootCapabilities: [], nextAfter: '2', hasMore: false,
				nodes: [
					meta({ nodeId: 1, parentId: 2, name: 'child.txt', capabilities: ['read_metadata'], contentSha256: 'child-sha' }),
					meta({ nodeId: 2, kind: 'folder', parentId: null, name: 'new-parent', headVersionId: null, contentSha256: null, sizeBytes: null, capabilities: ['read_metadata'] }),
				],
			}
			: { epoch: '1', rootCapabilities: [], nodes: [], nextAfter: after, hasMore: false };
		http.changesBySince.set(ANCHOR, { resync: false, newState: '3', changed: [], hasMore: false });
		http.changesBySince.set('3', { resync: false, newState: '3', changed: [], hasMore: false });

		await engine.syncOnce();

		expect((await index.getMirror(1))?.relPath).toBe('new-parent/child.txt');
	});
});

describe('SyncEngine — remote update applies via putLocal', () => {
	it('rejects a mixed-space delta before applying even the first valid head', async () => {
		const { engine, http, index, store } = await makeHarness();
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false, newState: '12', hasMore: false,
			changed: [{ nodeId: 1, op: 'update', seq: 11 }, { nodeId: 2, op: 'update', seq: 12 }],
		});
		http.nodesMetaMap.set(1, meta());
		http.nodesMetaMap.set(2, meta({ nodeId: 2, spaceId: 2 }));
		await expect(engine.syncOnce()).rejects.toThrow('unexpected node metadata');
		expect(await index.getCursor(1)).toBe('10');
		expect(await index.nodeIds(1)).toEqual([]);
		expect(await index.nodeIds(2)).toEqual([]);
		expect(store.putLocalCalls).toEqual([]);
	});

	it('keeps a foreign mirror when its id is absent from a delta metadata lookup', async () => {
		const { engine, http, index, store } = await makeHarness();
		await index.setCursor(1, '10');
		await index.upsertMirror({
			nodeId: 2, spaceId: 2, relPath: 'other.txt', diskSha256: 'base', diskSize: 4,
			diskMtimeMs: null, baseVersionId: 1, materializedOfVersion: null,
		});
		http.changesBySince.set('10', {
			resync: false, newState: '11', hasMore: false, changed: [{ nodeId: 2, op: 'destroy', seq: 11 }],
		});
		await expect(engine.syncOnce()).rejects.toThrow('unexpected mirror space');
		expect(await index.getCursor(1)).toBe('10');
		expect(await index.getMirror(2)).toMatchObject({ spaceId: 2 });
		expect(store.removedNodes).toEqual([]);
	});

	it('downloads new content and updates the mirror row', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ contentSha256: 'newsha', sizeBytes: 10, headVersionId: 5 }));
		http.versionsByNode.set(1, []); // no conflicts to check on the download branch either

		const res = await engine.syncOnce();
		expect(res.downloaded).toBe(1);
		expect(store.putLocalCalls).toEqual([
			{ nodeId: 1, plan: { contentSha256: 'newsha', size: 10, headVersionId: 5 } },
		]);
		expect(await index.getCursor(1)).toBe('11');
		const mirror = await index.getMirror(1);
		expect(mirror?.diskSha256).toBe('newsha');
		expect(mirror?.baseVersionId).toBe(5);
	});

	// Regression (found via the P2 Task 13 convergence suite): a file this
	// device already synced once, then never touched again, must still
	// receive a LATER remote update. The original code compared the mirror's
	// last-synced sha directly against the remote's NEW sha (the same
	// comparison the echo-suppression branch above already makes) and
	// treated any difference as "locally dirty" — which silently dropped
	// every subsequent remote update to an already-synced, untouched file.
	it('an already-synced file with a NEWER remote head still downloads when the local disk is untouched', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'a.txt',
			diskSha256: 'oldsha',
			diskSize: 8,
			diskMtimeMs: 1,
			baseVersionId: 4,
			materializedOfVersion: null,
		});
		// The store's fresh re-hash of the disk file still matches what we
		// last synced — i.e. genuinely untouched locally.
		store.manifests.set(1, { contentSha256: 'oldsha', size: 8, chunks: [{ sha256: 'oldsha', size: 8 }] });
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ contentSha256: 'newsha', sizeBytes: 10, headVersionId: 9 }));
		http.versionsByNode.set(1, []);

		const res = await engine.syncOnce();
		expect(res.downloaded).toBe(1);
		expect(store.putLocalCalls).toEqual([{ nodeId: 1, plan: { contentSha256: 'newsha', size: 10, headVersionId: 9 } }]);
		expect((await index.getMirror(1))?.diskSha256).toBe('newsha');
	});

	it('a GENUINELY dirty local file (fresh re-hash differs from last-synced sha) is never clobbered by a remote update', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'a.txt',
			diskSha256: 'oldsha',
			diskSize: 8,
			diskMtimeMs: 1,
			baseVersionId: 4,
			materializedOfVersion: null,
		});
		// The store's fresh re-hash reveals an ACTUAL local edit since last sync.
		store.manifests.set(1, { contentSha256: 'locally-edited-sha', size: 9, chunks: [{ sha256: 'x', size: 9 }] });
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ contentSha256: 'newsha', sizeBytes: 10, headVersionId: 9 }));
		http.versionsByNode.set(1, []);

		const res = await engine.syncOnce();
		expect(res.downloaded).toBe(0);
		expect(store.putLocalCalls).toEqual([]);
		expect((await index.getMirror(1))?.diskSha256).toBe('oldsha'); // untouched by the engine
	});
});

describe('SyncEngine — echo suppression', () => {
	it('an update whose head sha matches our own last-synced sha is not re-downloaded', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'a.txt',
			diskSha256: 'samesha',
			diskSize: 10,
			diskMtimeMs: 1,
			baseVersionId: 4,
			materializedOfVersion: null,
		});
		store.manifests.set(1, { contentSha256: 'samesha', size: 10, chunks: [] });
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ contentSha256: 'samesha', headVersionId: 9 }));
		http.versionsByNode.set(1, []);

		await engine.syncOnce();
		expect(store.putLocalCalls).toEqual([]);
		expect((await index.getMirror(1))?.baseVersionId).toBe(9);
	});

	it('C2: an unchanged-head update materializes a not-yet-known conflict sibling via listVersions', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'plan.md',
			diskSha256: 'samesha',
			diskSize: 10,
			diskMtimeMs: 1,
			baseVersionId: 9,
			materializedOfVersion: null,
		});
		store.manifests.set(1, { contentSha256: 'samesha', size: 10, chunks: [] });
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ nodeId: 1, name: 'plan.md', contentSha256: 'samesha', headVersionId: 9 }));
		http.versionsByNode.set(1, [
			{ id: 9, conflictOf: null, sha256: 'samesha', size: 10, deviceLabel: 'bobs-laptop', createdAt: '2026-07-09T00:00:00Z' },
			{ id: 8, conflictOf: 9, sha256: 'oldsha', size: 8, deviceLabel: 'anns-desktop', createdAt: '2026-07-08T00:00:00Z' },
		]);

		await engine.syncOnce();
		expect(store.materializedVersions).toEqual([
			{ versionId: 8, relPath: 'plan (conflict anns-desktop 2026-07-08).md', sha: 'oldsha', size: 8 },
		]);
		expect(await index.isVersionMaterialized(8)).toBe(true);

		// Running again must NOT re-materialize the same version.
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		await engine.syncOnce();
		expect(store.materializedVersions).toHaveLength(1);
	});
});

describe('SyncEngine — conflict on upload materializes a G4 sibling', () => {
	it('renames our dirty bytes to the sibling and re-downloads the real head', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'plan.md',
			diskSha256: 'localedit',
			diskSize: 5,
			diskMtimeMs: 1,
			baseVersionId: 3,
			materializedOfVersion: null,
		});
		await index.enqueue(1, 'upsert', { nodeId: 1 });
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		store.manifests.set(1, { contentSha256: 'localedit', size: 5, chunks: [{ sha256: 'c1', size: 5 }] });
		http.presentChunks.add('c1');
		http.putVersionResult = { versionId: 50, conflict: true, branchId: null, headVersionId: 60, wormPending: false };
		http.nodesMetaMap.set(1, meta({ nodeId: 1, contentSha256: 'headsha', sizeBytes: 8, headVersionId: 60 }));

		await engine.syncOnce();
		expect(store.renamedToSibling).toEqual([{ nodeId: 1, siblingName: 'plan (conflict bobs-laptop 2026-07-09).md' }]);
		expect(await index.isVersionMaterialized(50)).toBe(true);
		expect(store.putLocalCalls).toEqual([{ nodeId: 1, plan: { contentSha256: 'headsha', size: 8, headVersionId: 60 } }]);
		const mirror = await index.getMirror(1);
		expect(mirror?.diskSha256).toBe('headsha');
		expect(mirror?.baseVersionId).toBe(60);
	});
});

describe('SyncEngine — remote trash/destroy vs. a local dirty edit', () => {
	it('removes a clean node', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'gone.txt',
			diskSha256: 'sha',
			diskSize: 1,
			diskMtimeMs: 1,
			baseVersionId: 1,
			materializedOfVersion: null,
		});
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'trash', seq: 11 }],
			hasMore: false,
		});
		// nodesMeta silent-absent (trashed+later destroyed) OR deletedAt set — use deletedAt here.
		http.nodesMetaMap.set(1, meta({ nodeId: 1, deletedAt: '2026-07-09T00:00:00Z' }));

		const res = await engine.syncOnce();
		expect(res.issues).toBe(0);
		expect(store.removedNodes).toEqual([1]);
		expect(await index.getMirror(1)).toBeNull();
	});

	it('§4.4 edit wins: a node with a pending local upsert is NOT removed, and an issue is recorded', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'edited.txt',
			diskSha256: 'sha',
			diskSize: 1,
			diskMtimeMs: 1,
			baseVersionId: 1,
			materializedOfVersion: null,
		});
		await index.enqueue(1, 'upsert', { nodeId: 1 }); // this device has a queued, not-yet-uploaded edit
		// The upload attempt itself fails transiently (5xx) in this same pass —
		// bumped (backed off), not acked, so it is still pending when the
		// download leg's hasPendingUpsert check runs right after.
		store.manifests.set(1, { contentSha256: 'sha', size: 1, chunks: [{ sha256: 'c1', size: 1 }] });
		http.presentChunks.add('c1');
		http.putVersionThrows = new DriveApiError(503, 'about:blank');
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'trash', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ nodeId: 1, deletedAt: '2026-07-09T00:00:00Z' }));

		const res = await engine.syncOnce();
		expect(res.issues).toBe(1);
		expect(store.removedNodes).toEqual([]);
		expect(await index.getMirror(1)).not.toBeNull();
		expect((await index.issues(1))[0]).toMatchObject({ code: 'unsynced-local-edit' });
	});
});

describe('SyncEngine — remote rename/move applies via moveLocal', () => {
	it('moves the local file when the server-reported relPath differs from the mirror row', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertNode({
			nodeId: 2,
			spaceId: 1,
			parentId: null,
			kind: 'folder',
			name: 'archive',
			deletedAt: null,
			headVersionId: null,
			contentSha256: null,
			sizeBytes: null,
			contentType: null,
		});
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'old-name.txt',
			diskSha256: 'sha',
			diskSize: 1,
			diskMtimeMs: 1,
			baseVersionId: 1,
			materializedOfVersion: null,
		});
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'rename', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ nodeId: 1, parentId: 2, name: 'new-name.txt', contentSha256: 'sha', sizeBytes: 1 }));
		http.versionsByNode.set(1, []);

		await engine.syncOnce();
		expect(store.movedCalls).toEqual([{ nodeId: 1, oldRel: 'old-name.txt', newRel: 'archive/new-name.txt' }]);
	});
});

describe('SyncEngine — stale cursor triggers a windowed full resync', () => {
	it('anchors, BFS-walks the tree, resolves shas via nodesMeta, and converges', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '5');
		http.changesBySince.set('5', { resync: true });
		http.changesBySince.set(ANCHOR, { resync: false, newState: '99', changed: [], hasMore: false });
		http.treeByParent.set(null, [meta({ nodeId: 10, kind: 'folder', name: 'docs', contentSha256: null, sizeBytes: null, headVersionId: null })]);
		http.treeByParent.set(10, [meta({ nodeId: 11, name: 'a.txt', parentId: 10 })]);
		http.nodesMetaMap.set(10, meta({ nodeId: 10, kind: 'folder', name: 'docs', contentSha256: null, sizeBytes: null, headVersionId: null }));
		http.nodesMetaMap.set(11, meta({ nodeId: 11, name: 'a.txt', parentId: 10 }));
		http.versionsByNode.set(11, []);

		const res = await engine.syncOnce();
		expect(res.downloaded).toBe(1); // the file; the folder has no content to download
		expect(store.putLocalCalls).toHaveLength(1);
		expect(await index.getCursor(1)).toBe('99');
	});
});

describe('SyncEngine — crash-safe resume', () => {
	it('preserves a local create without a baseline across 503 backoff and a full reconcile', async () => {
		const { engine, http, index, store, advanceClock } = await makeHarness();
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		await engine.onLocalChange({ kind: 'upsert', relPath: 'fresh.txt' });
		const nodeId = http.nextCreatedId - 1;
		const local = { contentSha256: 'local', size: 5, chunks: [] };
		store.manifests.set(nodeId, local);
		const [queued] = await index.due(Number.MAX_SAFE_INTEGER, 10, 1);
		const put = http.putVersion.bind(http);
		http.putVersion = async (id, body) => {
			advanceClock(3_000);
			return put(id, body);
		};
		http.putVersionThrows = new DriveApiError(503, 'about:blank', undefined, '7');
		await engine.syncOnce();
		const deferred = { ...queued, attempts: 1, nextAttemptMs: 1_010_000 };
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([deferred]);

		http.putVersion = put;
		http.putVersionThrows = null;
		http.treeByParent.set(null, [meta({ nodeId, name: 'fresh.txt', capabilities: ['download', 'modify_content'] })]);
		http.changesBySince.set(ANCHOR, { resync: false, newState: '2', changed: [], hasMore: false });
		http.changesBySince.set('2', { resync: false, newState: '2', changed: [], hasMore: false });
		expect(await engine.reconcileVisibility()).toEqual({ downloaded: 0, issues: 0 });
		expect(store.putLocalCalls).toEqual([]);
		expect(store.manifests.get(nodeId)).toEqual(local);
		expect(await index.getMirror(nodeId)).toMatchObject({ diskSha256: null, baseVersionId: null });
		advanceClock(6_999);
		expect(await engine.syncOnce()).toMatchObject({ uploaded: 0 });
		expect(http.putVersionCalls).toHaveLength(1);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([deferred]);
		advanceClock(1);
		expect(await engine.syncOnce()).toMatchObject({ uploaded: 1 });
		expect(http.putVersionCalls).toHaveLength(2);
		expect(http.putVersionCalls[1]).toEqual(http.putVersionCalls[0]);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
	});

	it('restores one removed head and keeps its edit through Retry-After', async () => {
		class MirrorStore extends MemContentStore {
			override async remove(nodeId: number) {
				await super.remove(nodeId);
				this.manifests.delete(nodeId);
			}
		}
		const spaceId = 1;
		const nodeId = 1;
		const relPath = 'memo.txt';
		const { engine, http, store, index, advanceClock } = await makeHarness({
			includesHead: (node, path) => node.spaceId === spaceId && node.nodeId === nodeId && path === relPath,
		}, new MirrorStore());
		const pending = () => index.due(Number.MAX_SAFE_INTEGER, 10, spaceId);
		const original = await sha256('memo');
		const edit = await sha256('edit');
		const live = meta({
			spaceId, nodeId, name: relPath, headVersionId: 5, contentSha256: original, sizeBytes: 4,
			capabilities: ['read_metadata', 'download', 'modify_content'],
		});
		const baseline = {
			spaceId, nodeId, relPath, diskSha256: original, diskSize: 4, diskMtimeMs: null,
			baseVersionId: 5, materializedOfVersion: null,
		};
		await index.setCursor(spaceId, '10');
		await index.upsertNode(live);
		await index.upsertMirror(baseline);
		store.manifests.set(nodeId, { contentSha256: original, size: 4, chunks: [{ sha256: original, size: 4 }] });

		http.changesBySince.set('10', {
			resync: false, newState: '11', changed: [{ nodeId, op: 'trash', seq: 11 }], hasMore: false,
		});
		http.nodesMetaMap.set(nodeId, { ...live, deletedAt: '2026-07-09T00:00:00Z' });
		expect(await engine.syncOnce()).toMatchObject({ uploaded: 0, downloaded: 0, issues: 0 });
		expect(store.removedNodes).toEqual([nodeId]);
		expect(store.manifests.size).toBe(0);
		expect(await index.getMirror(nodeId)).toBeNull();
		expect(await index.getCursor(spaceId)).toBe('11');

		http.changesBySince.set('11', {
			resync: false, newState: '12', changed: [{ nodeId, op: 'restore', seq: 12 }], hasMore: false,
		});
		http.nodesMetaMap.set(nodeId, live);
		store.putLocalThrowsOnce = true;
		await expect(engine.syncOnce()).rejects.toThrow('simulated crash mid-apply');
		expect(await index.getCursor(spaceId)).toBe('11');
		expect(await index.getMirror(nodeId)).toBeNull();
		expect(store.manifests.size).toBe(0);
		expect(await pending()).toEqual([]);

		expect(await engine.syncOnce()).toMatchObject({ uploaded: 0, downloaded: 1, issues: 0 });
		expect(await index.getCursor(spaceId)).toBe('12');
		expect(await index.getMirror(nodeId)).toEqual(baseline);
		expect(store.manifests.get(nodeId)).toMatchObject({ contentSha256: original, size: 4 });
		http.changesBySince.set('12', { resync: false, newState: '12', changed: [], hasMore: false });
		expect(await engine.syncOnce()).toMatchObject({ uploaded: 0, downloaded: 0, issues: 0 });
		expect(store.putLocalCalls).toEqual([{ nodeId, plan: { headVersionId: 5, contentSha256: original, size: 4 } }]);
		expect(await index.nodeIds(spaceId)).toEqual([nodeId]);
		expect(http.putVersionCalls).toEqual([]);
		expect(await pending()).toEqual([]);

		const manifest = { contentSha256: edit, size: 4, chunks: [{ sha256: edit, size: 4 }] };
		store.manifests.set(nodeId, structuredClone(manifest));
		http.presentChunks.add(edit);
		await engine.onLocalChange({ kind: 'upsert', relPath });
		const queued = await pending();
		expect(queued).toEqual([{
			id: expect.any(Number), spaceId, kind: 'upsert', payload: { nodeId }, attempts: 0, nextAttemptMs: 0,
		}]);

		const attempts: Array<{ url: string; method?: string; body: unknown }> = [];
		let commits = 0;
		const transport = new DriveHttp(async (url, init) => {
			attempts.push({ url, method: init?.method, body: JSON.parse(String(init?.body)) });
			if (attempts.length === 1) {
				return new Response(null, { status: 429, headers: { 'Retry-After': '7' } });
			}
			commits++;
			return Response.json({
				versionId: 6, headVersionId: 6, conflict: false, branchId: null, wormPending: false,
			}, { status: 201 });
		}, '');
		http.putVersion = transport.putVersion.bind(transport);
		const request = {
			url: '/files/1/versions', method: 'POST',
			body: { baseVersionId: 5, contentSha256: edit, size: 4, manifest: manifest.chunks, deviceLabel: 'bobs-laptop' },
		};
		async function runDeferredPass() {
			expect(await engine.syncOnce()).toMatchObject({ uploaded: 0, downloaded: 0, issues: 0 });
			expect(attempts).toEqual([request]);
			expect(commits).toBe(0);
			expect(await pending()).toEqual([{ ...queued[0], attempts: 1, nextAttemptMs: 1_007_000 }]);
			expect(await index.getMirror(nodeId)).toEqual(baseline);
			expect(store.manifests.get(nodeId)).toEqual(manifest);
			expect(await index.getCursor(spaceId)).toBe('12');
		}
		await runDeferredPass();
		advanceClock(6_999);
		await runDeferredPass();
		advanceClock(1);
		expect(await engine.syncOnce()).toMatchObject({ uploaded: 1, downloaded: 0, issues: 0 });
		expect(await pending()).toEqual([]);
		expect(await index.getMirror(nodeId)).toEqual({ ...baseline, baseVersionId: 6, diskSha256: edit });

		expect(await engine.syncOnce()).toMatchObject({ uploaded: 0, downloaded: 0, issues: 0 });
		expect(attempts).toEqual([request, request]);
		expect(commits).toBe(1);
		expect(await pending()).toEqual([]);
		expect(await index.getCursor(spaceId)).toBe('12');
		expect(await index.nodeIds(spaceId)).toEqual([nodeId]);
		expect(http.createNodeCalls).toEqual([]);
		expect(store.putLocalCalls).toHaveLength(1);
		expect(store.renamedToSibling).toEqual([]);
		expect(store.materializedVersions).toEqual([]);
		expect(store.pushedChunks).toEqual([]);
	});

	it('a throw mid-apply leaves the cursor unmoved; re-running the same batch converges exactly once', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '5');
		http.changesBySince.set('5', {
			resync: false,
			newState: '6',
			changed: [{ nodeId: 1, op: 'update', seq: 6 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ nodeId: 1, contentSha256: 'sha1', headVersionId: 5 }));
		http.versionsByNode.set(1, []);

		store.putLocalThrowsOnce = true;
		await expect(engine.syncOnce()).rejects.toThrow('simulated crash mid-apply');
		expect(await index.getCursor(1)).toBe('5'); // unmoved — the batch never fully applied

		const res = await engine.syncOnce(); // same cursor -> same scripted batch, now succeeds
		expect(res.downloaded).toBe(1);
		expect(store.putLocalCalls).toHaveLength(1); // not double-applied
		expect(await index.getCursor(1)).toBe('6');
	});
});

describe('SyncEngine — upload rejections', () => {
	it('stops at an expired session and preserves the batch for renewal', async () => {
		const { engine, http, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		for (const nodeId of [1, 2]) {
			await index.upsertNode(meta({ nodeId, capabilities: ['delete'] }));
			await index.enqueue(1, 'delete', { nodeId });
		}
		const queued = await index.due(Number.MAX_SAFE_INTEGER, 10, 1);
		http.trashThrows = new DriveApiError(401, 'about:blank');
		await expect(engine.syncOnce()).rejects.toBe(http.trashThrows);
		expect(http.trashNodeCalls).toEqual([1]);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual(queued);
		http.trashThrows = null;
		await engine.syncOnce();
		expect(http.trashNodeCalls).toEqual([1, 1, 2]);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
	});

	it('keeps invalid queue targets out of the transport and backs them off without acknowledgement', async () => {
		const { engine, http, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		for (const payload of [null, {}, { nodeId: '7' }, { nodeId: 0 }]) {
			await index.enqueue(1, 'delete', payload);
		}
		const queued = await index.due(1_000_000, 10, 1);
		expect(await engine.syncOnce()).toMatchObject({ uploaded: 0, issues: 4 });
		expect(http.trashNodeCalls).toEqual([]);
		expect(await index.due(1_002_000, 10, 1)).toEqual(
			queued.map((row) => ({ ...row, attempts: 1, nextAttemptMs: 1_002_000 })),
		);
	});

	it('isolates pending and rejected operations with the same node id across spaces', async () => {
		const { engine, http, index, store } = await makeHarness();
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		await index.upsertNode(meta({ capabilities: ['modify_content'] }));
		await index.upsertMirror({
			nodeId: 1, spaceId: 1, relPath: 'a.txt', diskSha256: 'base', diskSize: 4,
			diskMtimeMs: null, baseVersionId: 1, materializedOfVersion: null,
		});
		await index.enqueue(2, 'upsert', { nodeId: 1 });
		await engine.onLocalChange({ kind: 'upsert', relPath: 'a.txt' });
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toHaveLength(1);
		await index.upsertNode(meta({ nodeId: 2, spaceId: 2, capabilities: ['delete'] }));
		await index.enqueue(1, 'delete', { nodeId: 2 });
		await index.enqueue(2, 'delete', { nodeId: 2 });
		const other = await index.due(Number.MAX_SAFE_INTEGER, 10, 2);
		store.manifests.set(1, { contentSha256: 'edit', size: 4, chunks: [] });
		http.putVersionThrows = new DriveApiError(403, 'about:blank');

		expect(await engine.syncOnce()).toMatchObject({ uploaded: 0, issues: 2 });
		expect(http.trashNodeCalls).toEqual([]);
		expect(store.revokeCalls).toEqual([{ nodeId: 1, forceQuarantine: true }]);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 2)).toEqual(other);
	});

	it('keeps the same row across repeated throttles and unconfirmed version responses', async () => {
		const { engine, http, store, index, advanceClock } = await makeHarness();
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		await engine.onLocalChange({ kind: 'upsert', relPath: 'memo.txt' });
		const nodeId = http.nextCreatedId - 1;
		const digest = await sha256('edit');
		store.manifests.set(nodeId, { contentSha256: digest, size: 4, chunks: [{ sha256: digest, size: 4 }] });
		http.presentChunks.add(digest);
		const pending = () => index.due(Number.MAX_SAFE_INTEGER, 10, 1);
		const [queued] = await pending();
		const baseline = await index.getMirror(nodeId);
		const responses = [
			new Response(null, { status: 429, headers: { 'Retry-After': 'Thu, 01 Jan 1970 00:16:47 GMT' } }),
			new Response(null, { status: 429, headers: { 'Retry-After': 'invalid' } }),
			new Response(null, { status: 429 }),
			Response.json({ versionId: 6, conflict: false }, { status: 202 }),
			Response.json({}, { status: 201 }),
		];
		let calls = 0;
		const transport = new DriveHttp(async () => responses[calls++], '');
		http.putVersion = transport.putVersion.bind(transport);

		// The date sets the first deadline. Subsequent failures use the journal's backoff.
		for (const [i, delay] of [7_000, 4_000, 8_000, 16_000, 32_000].entries()) {
			expect(await engine.syncOnce()).toMatchObject({ uploaded: 0, issues: 0 });
			expect(calls).toBe(i + 1);
			const nextAttemptMs = advanceClock(delay);
			expect(await pending()).toEqual([{ ...queued, attempts: i + 1, nextAttemptMs }]);
			expect(await index.getMirror(nodeId)).toEqual(baseline);
		}
	});

	it('a 4xx (BZ148 quota) records an issue and dequeues — never retry-loops', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'big.bin',
			diskSha256: 'old',
			diskSize: 1,
			diskMtimeMs: 1,
			baseVersionId: 1,
			materializedOfVersion: null,
		});
		await index.enqueue(1, 'upsert', { nodeId: 1 });
		store.manifests.set(1, { contentSha256: 'new', size: 999, chunks: [{ sha256: 'c1', size: 999 }] });
		http.presentChunks.add('c1');
		http.putVersionThrows = new DriveApiError(413, 'https://setjoin.com/problems/drive/quota-exceeded', 'BZ148');

		const res = await engine.syncOnce();
		expect(res.issues).toBe(1);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toHaveLength(0); // dequeued, not retried
		expect((await index.issues(1))[0]).toMatchObject({ code: 'quota', relPath: 'big.bin' });
	});

	it('a 423 (BZ149 hard-locked) records a locked-file issue and dequeues — never retry-loops (P4 Task 16)', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'locked.docx',
			diskSha256: 'old',
			diskSize: 1,
			diskMtimeMs: 1,
			baseVersionId: 1,
			materializedOfVersion: null,
		});
		await index.enqueue(1, 'upsert', { nodeId: 1 });
		store.manifests.set(1, { contentSha256: 'new', size: 3, chunks: [{ sha256: 'c1', size: 3 }] });
		http.presentChunks.add('c1');
		http.putVersionThrows = new DriveApiError(423, 'https://setjoin.com/problems/drive/locked', 'BZ149');

		const res = await engine.syncOnce();
		expect(res.issues).toBe(1);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toHaveLength(0); // dequeued (ack), not retried
		expect((await index.issues(1))[0]).toMatchObject({ code: 'locked-file', relPath: 'locked.docx' });
	});

	it('a 5xx backs off instead of dequeuing', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'x.txt',
			diskSha256: 'old',
			diskSize: 1,
			diskMtimeMs: 1,
			baseVersionId: 1,
			materializedOfVersion: null,
		});
		await index.enqueue(1, 'upsert', { nodeId: 1 });
		store.manifests.set(1, { contentSha256: 'new', size: 1, chunks: [{ sha256: 'c1', size: 1 }] });
		http.presentChunks.add('c1');
		http.putVersionThrows = new DriveApiError(503, 'about:blank');

		const res = await engine.syncOnce();
		expect(http.putVersionCalls).toHaveLength(1);
		expect(res.issues).toBe(0); // not an issue yet — it's a transient failure
		expect(await index.due(1_000_000, 10, 1)).toHaveLength(0); // in backoff, not immediately due
		expect(await index.hasPendingUpsert(1)).toBe(true);
	});

	it('keeps a failed upload until its own space confirms the retry', async () => {
		const db = memDb();
		await applySchema(db);
		const index = new SqlMirrorIndex(db);
		let now = 1_000_000;

		// Desktop roots share the index, but each reads its own local files.
		async function makeRoot(spaceId: number) {
			await index.setCursor(spaceId, '0');
			const http = new FakeHttp();
			http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
			const store = new MemContentStore();
			const engine = new SyncEngine({
				spaceId, index, http, store, deviceLabel: 'desktop',
				isExcluded: () => false, todayYmd: () => '2026-07-09', now: () => now,
			});
			return { engine, http, store };
		}
		const owner = await makeRoot(1);
		const sibling = await makeRoot(2);

		const nodeId = 71;
		const relPath = 'draft.txt';
		const base = await sha256('base');
		const edit = await sha256('edit');
		const baseline = {
			nodeId, spaceId: 1, relPath, diskSha256: base, diskSize: 4, diskMtimeMs: 1,
			baseVersionId: 5, materializedOfVersion: null,
		};
		await index.upsertNode(meta({
			nodeId, name: relPath, contentSha256: base, sizeBytes: 4, headVersionId: 5,
			capabilities: ['modify_content'],
		}));
		await index.upsertMirror(baseline);
		owner.store.manifests.set(nodeId, { contentSha256: edit, size: 4, chunks: [{ sha256: edit, size: 4 }] });
		owner.http.presentChunks.add(edit);

		async function snapshot(spaceId: number) {
			return {
				state: await index.getSyncState(spaceId),
				issues: await index.issues(spaceId),
				quarantine: await db.query('SELECT id FROM dc_quarantine WHERE space_id = ?', [spaceId]),
			};
		}
		const before = [await snapshot(1), await snapshot(2)];
		await owner.engine.onLocalChange({ kind: 'upsert', relPath });

		// Inspect deferred rows too. An empty due batch alone could mean a lost upload.
		const pending = () => index.due(Number.MAX_SAFE_INTEGER, 2, 1);
		const queued = await pending();
		expect(queued).toEqual([{
			id: expect.any(Number), spaceId: 1, kind: 'upsert', payload: { nodeId }, attempts: 0, nextAttemptMs: 0,
		}]);
		const retry = { ...queued[0], attempts: 1, nextAttemptMs: 1_002_000 };
		const request = {
			nodeId,
			body: {
				baseVersionId: 5, contentSha256: edit, size: 4, deviceLabel: 'desktop',
				manifest: [{ sha256: edit, size: 4 }],
			},
		};

		async function expectIsolatedQueue(expected: typeof queued) {
			expect({
				ownerQueue: await pending(),
				siblingQueue: await index.due(Number.MAX_SAFE_INTEGER, 2, 2),
				siblingReads: sibling.store.manifestReads,
				siblingUploads: sibling.http.putVersionCalls,
			}).toEqual({ ownerQueue: expected, siblingQueue: [], siblingReads: [], siblingUploads: [] });
			expect([await snapshot(1), await snapshot(2)]).toEqual(before);
			expect(await index.branchMirrorsForNode(nodeId)).toEqual([]);
			expect(owner.store.manifests.get(nodeId)).toEqual({
				contentSha256: edit, size: 4, chunks: [{ sha256: edit, size: 4 }],
			});
			expect(sibling.store.manifests.size).toBe(0);
			for (const { http, store } of [owner, sibling]) {
				expect(http).toMatchObject({ createNodeCalls: [], trashNodeCalls: [], renameNodeCalls: [], moveNodeCalls: [] });
				expect(store).toMatchObject({
					putLocalCalls: [], removedNodes: [], removedPaths: [], movedCalls: [], revokeCalls: [],
					renamedToSibling: [], materializedVersions: [], pushedChunks: [], pushedChunksAtPath: [],
				});
			}
		}
		async function expectDeferred() {
			expect(owner.http.putVersionCalls).toEqual([request]);
			expect(await index.getMirror(nodeId)).toEqual(baseline);
			await expectIsolatedQueue([retry]);
		}
		async function expectConfirmed() {
			expect(owner.http.putVersionCalls).toEqual([request, request]);
			expect(await index.getMirror(nodeId)).toEqual({ ...baseline, baseVersionId: 6, diskSha256: edit });
			await expectIsolatedQueue([]);
		}

		owner.http.putVersionThrows = new DriveApiError(503, 'about:blank');
		expect(await owner.engine.syncOnce()).toMatchObject({ uploaded: 0, issues: 0 });
		await expectDeferred();

		now = 1_001_999;
		expect(await owner.engine.syncOnce()).toMatchObject({ uploaded: 0, issues: 0 });
		await expectDeferred();

		// The sibling polls first at the deadline. Its empty store cannot acknowledge this edit.
		now = 1_002_000;
		expect(await sibling.engine.syncOnce()).toMatchObject({ uploaded: 0, issues: 0 });
		await expectDeferred();

		owner.http.putVersionThrows = null;
		owner.http.putVersionResult = { versionId: 6, headVersionId: 6, conflict: false, branchId: null, wormPending: false };
		expect(await owner.engine.syncOnce()).toMatchObject({ uploaded: 1, issues: 0 });
		await expectConfirmed();

		expect(await owner.engine.syncOnce()).toMatchObject({ uploaded: 0, issues: 0 });
		expect(await sibling.engine.syncOnce()).toMatchObject({ uploaded: 0, issues: 0 });
		await expectConfirmed();
	});
});

describe('SyncEngine — selective sync', () => {
	it('excludes a local change from ever being enqueued', async () => {
		const { engine, index } = await makeHarness({ isExcluded: (p) => p.startsWith('big/') });
		await engine.onLocalChange({ kind: 'upsert', relPath: 'big/movie.mp4' });
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toHaveLength(0);
	});

	it('excludes a remote feed op from content download but keeps the metadata mirror whole', async () => {
		const { engine, http, store, index } = await makeHarness({ isExcluded: (p) => p === 'big/movie.mp4' });
		await index.upsertNode({
			nodeId: 5,
			spaceId: 1,
			parentId: null,
			kind: 'folder',
			name: 'big',
			deletedAt: null,
			headVersionId: null,
			contentSha256: null,
			sizeBytes: null,
			contentType: null,
		});
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'create', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ nodeId: 1, parentId: 5, name: 'movie.mp4' }));

		await engine.syncOnce();
		expect(store.putLocalCalls).toEqual([]);
		expect(await index.getNode(1)).not.toBeNull(); // metadata mirror stays whole
	});
});

describe('SyncEngine — P4 Task 17: branch-sibling materialization', () => {
	it('a branchCount>0 feed update materializes each open branch head as a sibling, registered in dc_branch_mirror', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(
			1,
			meta({ nodeId: 1, name: 'Report.xlsx', contentSha256: 'main-sha', sizeBytes: 9, headVersionId: 20, branchCount: 1 })
		);
		http.versionsByNode.set(1, [
			{ id: 20, conflictOf: null, sha256: 'main-sha', size: 9, deviceLabel: null, createdAt: '2026-07-09T00:00:00Z' },
			{ id: 33, conflictOf: null, sha256: 'branch-sha', size: 12, deviceLabel: 'bobs-laptop', createdAt: '2026-07-10T00:00:00Z' },
		]);
		http.branchesByNode.set(1, [{ id: 5, name: 'budget-redo', status: 'open', headVersionId: 33, forkedFromVersionId: 20 }]);

		await engine.syncOnce();

		expect(http.fileBranchesCalls).toContain(1);
		expect(store.materializedVersions).toContainEqual({
			versionId: 33,
			relPath: 'Report (branch budget-redo).xlsx',
			sha: 'branch-sha',
			size: 12,
		});
		const branchRow = await index.getBranchMirror(1, 5);
		expect(branchRow).toMatchObject({
			nodeId: 1,
			branchId: 5,
			relPath: 'Report (branch budget-redo).xlsx',
			diskSha256: 'branch-sha',
			diskSize: 12,
			baseVersionId: 33,
		});
	});

	it('skips the fileBranches network call when branchCount is 0 and nothing is locally materialized', async () => {
		const { engine, http, index } = await makeHarness();
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ nodeId: 1, name: 'plain.txt', contentSha256: 'sha', sizeBytes: 3, headVersionId: 1 }));

		await engine.syncOnce();
		expect(http.fileBranchesCalls).toEqual([]);
		expect(await index.branchMirrorsForNode(1)).toEqual([]);
	});

	it('editing a materialized sibling uploads with putVersion(..., branchId) and never touches main', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'Report.xlsx',
			diskSha256: 'main-sha',
			diskSize: 9,
			diskMtimeMs: 1,
			baseVersionId: 20,
			materializedOfVersion: null,
		});
		await index.upsertBranchMirror({
			nodeId: 1,
			branchId: 5,
			relPath: 'Report (branch budget-redo).xlsx',
			diskSha256: 'branch-sha',
			diskSize: 12,
			diskMtimeMs: 2,
			baseVersionId: 33,
		});
		store.manifestsByPath.set('Report (branch budget-redo).xlsx', {
			contentSha256: 'edited-sha',
			size: 20,
			chunks: [{ sha256: 'c1', size: 20 }],
		});
		http.presentChunks.add('c1');
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });

		await engine.onLocalChange({ kind: 'upsert', relPath: 'Report (branch budget-redo).xlsx' });
		await engine.syncOnce();

		expect(http.putVersionCalls).toHaveLength(1);
		expect(http.putVersionCalls[0]).toMatchObject({
			nodeId: 1,
			body: { contentSha256: 'edited-sha', baseVersionId: 33, branchId: 5 },
		});
		// Main's own mirror row is untouched -- the save never landed on main.
		expect((await index.getMirror(1))?.diskSha256).toBe('main-sha');
		const branchRow = await index.getBranchMirror(1, 5);
		expect(branchRow?.diskSha256).toBe('edited-sha');
	});

	it('a branch turned merged/discarded removes the sibling file and the dc_branch_mirror row', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'Report.xlsx',
			diskSha256: 'main-sha',
			diskSize: 9,
			diskMtimeMs: 1,
			baseVersionId: 20,
			materializedOfVersion: null,
		});
		await index.upsertBranchMirror({
			nodeId: 1,
			branchId: 5,
			relPath: 'Report (branch budget-redo).xlsx',
			diskSha256: 'branch-sha',
			diskSize: 12,
			diskMtimeMs: 2,
			baseVersionId: 33,
		});
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ nodeId: 1, name: 'Report.xlsx', contentSha256: 'main-sha', sizeBytes: 9, headVersionId: 20 }));
		http.branchesByNode.set(1, []); // merged/discarded -- the server's live list omits it

		await engine.syncOnce();

		expect(store.removedPaths).toEqual(['Report (branch budget-redo).xlsx']);
		expect(await index.getBranchMirror(1, 5)).toBeNull();
		expect(await index.branchMirrorsForNode(1)).toEqual([]);
	});

	it('conflict-on-upload adopts the server auto-branch, so a LATER edit of the conflict sibling extends that branch', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'plan.md',
			diskSha256: 'localedit',
			diskSize: 5,
			diskMtimeMs: 1,
			baseVersionId: 3,
			materializedOfVersion: null,
		});
		await index.enqueue(1, 'upsert', { nodeId: 1 });
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		store.manifests.set(1, { contentSha256: 'localedit', size: 5, chunks: [{ sha256: 'c1', size: 5 }] });
		http.presentChunks.add('c1');
		http.putVersionResult = { versionId: 50, conflict: true, branchId: 7, headVersionId: 60, wormPending: false };
		http.nodesMetaMap.set(1, meta({ nodeId: 1, contentSha256: 'headsha', sizeBytes: 8, headVersionId: 60 }));

		await engine.syncOnce();

		const siblingPath = 'plan (conflict bobs-laptop 2026-07-09).md';
		expect(store.renamedToSibling).toEqual([{ nodeId: 1, siblingName: 'plan (conflict bobs-laptop 2026-07-09).md' }]);
		const branchRow = await index.getBranchMirror(1, 7);
		expect(branchRow).toMatchObject({ nodeId: 1, branchId: 7, relPath: siblingPath, diskSha256: 'localedit', baseVersionId: 50 });

		// A later edit of that same sibling path must upload to branch 7 -- not
		// spawn an unrelated new server node (P2's materializedOfVersion-only
		// dead end this upgrades).
		store.manifestsByPath.set(siblingPath, { contentSha256: 'edited-again', size: 6, chunks: [{ sha256: 'c2', size: 6 }] });
		http.presentChunks.add('c2');
		http.putVersionResult = { versionId: 51, conflict: false, branchId: 7, headVersionId: null, wormPending: false };
		await index.setCursor(1, '11');
		http.changesBySince.set('11', { resync: false, newState: '11', changed: [], hasMore: false });

		await engine.onLocalChange({ kind: 'upsert', relPath: siblingPath });
		await engine.syncOnce();

		expect(http.createNodeCalls).toEqual([]); // never treated as a brand-new file
		const branchCall = http.putVersionCalls.find((c) => c.body.branchId === 7 && c.body.contentSha256 === 'edited-again');
		expect(branchCall).toMatchObject({ nodeId: 1, body: { branchId: 7 } });
	});

	it('C2 discovery (materializeKnownConflicts) also adopts a listVersions row\'s branchId — the non-conflicting device gets a routable sibling too', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'plan.md',
			diskSha256: 'samesha',
			diskSize: 10,
			diskMtimeMs: 1,
			baseVersionId: 9,
			materializedOfVersion: null,
		});
		store.manifests.set(1, { contentSha256: 'samesha', size: 10, chunks: [] });
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ nodeId: 1, name: 'plan.md', contentSha256: 'samesha', headVersionId: 9, branchCount: 1 }));
		http.versionsByNode.set(1, [
			{ id: 9, conflictOf: null, sha256: 'samesha', size: 10, deviceLabel: 'bobs-laptop', createdAt: '2026-07-09T00:00:00Z' },
			{
				id: 8,
				conflictOf: 9,
				sha256: 'oldsha',
				size: 8,
				deviceLabel: 'anns-desktop',
				createdAt: '2026-07-08T00:00:00Z',
				branchId: 12,
			},
		]);
		// The auto-branch is genuinely still open server-side (fileBranches and
		// listVersions must agree -- same DB in the real product); its head is
		// already version 8, matching what materializeKnownConflicts registers
		// below, so reconcileBranches' "already at this head" guard must skip
		// re-materializing it under a second name, not remove the row as closed.
		http.branchesByNode.set(1, [{ id: 12, name: 'anns-desktop 2026-07-08', status: 'open', headVersionId: 8, forkedFromVersionId: 9 }]);

		await engine.syncOnce();

		expect(store.materializedVersions).toEqual([
			{ versionId: 8, relPath: 'plan (conflict anns-desktop 2026-07-08).md', sha: 'oldsha', size: 8 },
		]);
		const branchRow = await index.getBranchMirror(1, 12);
		expect(branchRow).toMatchObject({
			nodeId: 1,
			branchId: 12,
			relPath: 'plan (conflict anns-desktop 2026-07-08).md',
			diskSha256: 'oldsha',
			baseVersionId: 8,
		});
	});
});

// med-shard3-020: remote-controlled metadata (a co-tenant's putVersion
// deviceLabel, a co-tenant's branch name) must never be able to (a) steer a
// local filename outside a single safe path segment, (b) wedge whole-space
// sync or the revocation purge because one poisoned sibling's store op
// throws, or (c) silently rm a sibling whose disk content no longer matches
// the last-synced sha (undrained local edits).
	describe('SyncEngine — poisoned remote labels and guarded sibling deletion (med-shard3-020)', () => {
		type Harness = Awaited<ReturnType<typeof makeHarness>>;

		function poisonedConflictRow(nodeId: number, headVersionId: number, extra: Partial<VersionMeta> = {}): VersionMeta {
			return {
				id: 8,
				conflictOf: headVersionId,
				sha256: 'oldsha',
				size: 8,
				deviceLabel: '../../pwn',
				createdAt: '2026-07-08T00:00:00Z',
				...extra,
			};
		}

		async function seedEchoConflict(harness: Harness, poisoned: VersionMeta) {
			const { http, store, index } = harness;
			await index.upsertMirror({
				nodeId: 1,
				spaceId: 1,
				relPath: 'plan.md',
				diskSha256: 'samesha',
				diskSize: 10,
				diskMtimeMs: 1,
				baseVersionId: 9,
				materializedOfVersion: null,
			});
			store.manifests.set(1, { contentSha256: 'samesha', size: 10, chunks: [] });
			await index.setCursor(1, '10');
			http.changesBySince.set('10', {
				resync: false,
				newState: '11',
				changed: [{ nodeId: 1, op: 'update', seq: 11 }],
				hasMore: false,
			});
			http.nodesMetaMap.set(1, meta({ nodeId: 1, name: 'plan.md', contentSha256: 'samesha', headVersionId: 9 }));
			http.versionsByNode.set(1, [
				{ id: 9, conflictOf: null, sha256: 'samesha', size: 10, deviceLabel: 'bobs-laptop', createdAt: '2026-07-09T00:00:00Z' },
				poisoned,
			]);
		}

	it('a co-tenant-poisoned deviceLabel is sanitized to a single safe path segment before materialization', async () => {
		const harness = await makeHarness();
		const { engine, store, index } = harness;
		await seedEchoConflict(harness, poisonedConflictRow(1, 9));

		await engine.syncOnce();

		// '../../pwn' can no longer survive into the filename: every path
		// separator became '_', so the derived sibling stays ONE segment and
		// FolderMirror's absPath jail could never trip on it.
		expect(store.materializedVersions).toEqual([
			{ versionId: 8, relPath: 'plan (conflict .._.._pwn 2026-07-08).md', sha: 'oldsha', size: 8 },
		]);
		expect(store.materializedVersions[0].relPath).not.toContain('/');
		expect(store.materializedVersions[0].relPath).not.toContain('\\');
		expect(await index.isVersionMaterialized(8)).toBe(true);
		expect(await index.getCursor(1)).toBe('11'); // the pass was never wedged
	});

	it('one poisoned sibling cannot wedge whole-space sync: the rest of the batch applies, the cursor advances, and a quarantine marker is recorded', async () => {
		class JailRejectingStore extends MemContentStore {
			override async materializeVersion(versionId: number, relPath: string, sha256: string, size: number): Promise<void> {
				if (sha256 === 'evil-sha') throw new Error('invalid Drive mirror path (simulated jail rejection)');
				await super.materializeVersion(versionId, relPath, sha256, size);
			}
		}
		const harness = await makeHarness({}, new JailRejectingStore());
		const { engine, http, store, index } = harness;
		await seedEchoConflict(harness, poisonedConflictRow(1, 9, { sha256: 'evil-sha', size: 6 }));
		// A second, healthy node shares the same feed batch.
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [
				{ nodeId: 1, op: 'update', seq: 11 },
				{ nodeId: 2, op: 'update', seq: 12 },
			],
			hasMore: false,
		});
		http.nodesMetaMap.set(2, meta({ nodeId: 2, name: 'healthy.txt', contentSha256: 'newsha', headVersionId: 5 }));
		http.versionsByNode.set(2, []);

		await engine.syncOnce(); // resolves — no wedge

		// The healthy node in the SAME batch still downloaded.
		expect(store.putLocalCalls).toEqual([{ nodeId: 2, plan: { contentSha256: 'newsha', size: 10, headVersionId: 5 } }]);
		expect(store.materializedVersions).toEqual([]); // the poisoned sibling was skipped, not applied
		const issues = await index.issues(1);
		expect(issues.map((i) => i.code)).toContain('transfer-failed');
		expect(issues.find((i) => i.code === 'transfer-failed')).toMatchObject({
			relPath: 'plan (conflict .._.._pwn 2026-07-08).md',
		});
		expect(await index.isVersionMaterialized(8)).toBe(false); // not fake-marked as done
		expect(await index.getCursor(1)).toBe('11'); // the batch still committed
	});

	it('end-to-end: a poisoned-label conflict sibling materializes sanitized and the revocation purge still completes', async () => {
		const harness = await makeHarness();
		const { engine, http, store, index } = harness;
		// Phase 1: echo pass discovers the co-tenant's conflicting version
		// (poisoned label) and adopts its auto-branch.
		await index.upsertMirror({
			nodeId: 7,
			spaceId: 1,
			relPath: 'private.txt',
			diskSha256: 'samesha',
			diskSize: 10,
			diskMtimeMs: 1,
			baseVersionId: 9,
			materializedOfVersion: null,
		});
		store.manifests.set(7, { contentSha256: 'samesha', size: 10, chunks: [] });
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 7, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(7, meta({ nodeId: 7, name: 'private.txt', contentSha256: 'samesha', headVersionId: 9, branchCount: 1 }));
		http.versionsByNode.set(7, [
			{ id: 9, conflictOf: null, sha256: 'samesha', size: 10, deviceLabel: 'bobs-laptop', createdAt: '2026-07-09T00:00:00Z' },
			poisonedConflictRow(7, 9, { sha256: 'pwn-sha', size: 6, branchId: 12 }),
		]);
		http.branchesByNode.set(7, [{ id: 12, name: '../../pwn', status: 'open', headVersionId: 8, forkedFromVersionId: 9 }]);

		await engine.syncOnce();

		const safeSibling = 'private (conflict .._.._pwn 2026-07-08).txt';
		expect(store.materializedVersions).toEqual([{ versionId: 8, relPath: safeSibling, sha: 'pwn-sha', size: 6 }]);
		expect(await index.getBranchMirror(7, 12)).toMatchObject({ relPath: safeSibling, baseVersionId: 8 });

		// Phase 2: access is revoked. The purge transaction must complete with
		// the poisoned node present — no sibling may abort it.
		store.revokeOutcome = 'purged';
		http.accessPage = {
			cursor: null, epoch: null, invalidations: [], hasMore: false,
			fullReconcile: true, reason: 'accessRevoked',
		};
		let changeCalls = 0;
		http.changes = async () => {
			if (changeCalls++ === 0) throw new DriveApiError(404, 'about:blank', 'BZ139');
			return { resync: false, newState: '11', changed: [], hasMore: false };
		};
		http.visibilityHandler = async () => {
			throw new DriveApiError(404, 'about:blank', 'BZ139');
		};

		await engine.syncOnce();

		expect(store.removedPaths).toContain(safeSibling);
		expect(await index.getNode(7)).toBeNull();
		expect(await index.getBranchMirror(7, 12)).toBeNull();
		expect(await index.getSyncState(1)).toEqual({
			version: 2, contentState: '11', accessCursor: null, aclEpoch: null,
		});
	});

	async function seedMergedBranchSibling(harness: {
		engine: SyncEngine; http: FakeHttp; store: MemContentStore; index: SqlMirrorIndex;
	}, branchRow: { diskSha256: string | null }, manifestAtSibling?: Manifest) {
		const { http, store, index } = harness;
		await index.upsertMirror({
			nodeId: 1,
			spaceId: 1,
			relPath: 'Report.xlsx',
			diskSha256: 'main-sha',
			diskSize: 9,
			diskMtimeMs: 1,
			baseVersionId: 20,
			materializedOfVersion: null,
		});
		await index.upsertBranchMirror({
			nodeId: 1,
			branchId: 5,
			relPath: 'Report (branch budget-redo).xlsx',
			diskSha256: branchRow.diskSha256,
			diskSize: 12,
			diskMtimeMs: 2,
			baseVersionId: 33,
		});
		store.manifests.set(1, { contentSha256: 'main-sha', size: 9, chunks: [] });
		if (manifestAtSibling) {
			store.manifestsByPath.set('Report (branch budget-redo).xlsx', manifestAtSibling);
		}
		await index.setCursor(1, '10');
		http.changesBySince.set('10', {
			resync: false,
			newState: '11',
			changed: [{ nodeId: 1, op: 'update', seq: 11 }],
			hasMore: false,
		});
		http.nodesMetaMap.set(1, meta({ nodeId: 1, name: 'Report.xlsx', contentSha256: 'main-sha', sizeBytes: 9, headVersionId: 20 }));
		http.versionsByNode.set(1, []);
		http.branchesByNode.set(1, []); // merged/discarded -- the server's live list omits it
	}

	it('a merged/discarded branch refuses to delete a sibling with undrained local edits — it is kept and marked', async () => {
		const harness = await makeHarness();
		await seedMergedBranchSibling(
			harness,
			{ diskSha256: 'branch-sha' },
			{ contentSha256: 'undrained-edit', size: 99, chunks: [] },
		);

		await harness.engine.syncOnce();

		expect(harness.store.removedPaths).toEqual([]); // never rm'd
		const issues = await harness.index.issues(1);
		expect(issues.map((i) => i.code)).toContain('unsynced-local-edit');
		expect(issues.find((i) => i.code === 'unsynced-local-edit')).toMatchObject({
			relPath: 'Report (branch budget-redo).xlsx',
		});
		expect(await harness.index.getBranchMirror(1, 5)).toMatchObject({
			relPath: 'Report (branch budget-redo).xlsx',
		}); // row kept — the edit stays routable/visible
	});

	it('a closed-branch sibling with no recorded sha is kept (fail closed) — cleanliness must be provable before deletion', async () => {
		const harness = await makeHarness();
		await seedMergedBranchSibling(
			harness,
			{ diskSha256: null },
			{ contentSha256: 'whatever-is-on-disk', size: 12, chunks: [] },
		);

		await harness.engine.syncOnce();

		expect(harness.store.removedPaths).toEqual([]);
		expect((await harness.index.issues(1)).map((i) => i.code)).toContain('unsynced-local-edit');
		expect(await harness.index.getBranchMirror(1, 5)).not.toBeNull();
	});

	// med-shard3-020 r2 — a disk-hash read FAILURE is a third state, never
	// folded into "vanished": an unreadable sibling can still be unlinkable, so
	// treating a thrown hash read as manifest=null would delete content without
	// proving cleanliness. The sibling is kept with a dc_issues marker instead.
	it('a closed-branch sibling whose disk hash cannot be read is kept and marked — a read error is not a vanished file', async () => {
		const harness = await makeHarness();
		await seedMergedBranchSibling(harness, { diskSha256: 'branch-sha' });
		harness.store.readAtPathThrows.add('Report (branch budget-redo).xlsx');

		await harness.engine.syncOnce();

		expect(harness.store.removedPaths).toEqual([]); // never rm'd
		const issues = await harness.index.issues(1);
		expect(issues.map((i) => i.code)).toContain('transfer-failed');
		expect(issues.find((i) => i.code === 'transfer-failed')).toMatchObject({
			relPath: 'Report (branch budget-redo).xlsx',
		});
		expect(await harness.index.getBranchMirror(1, 5)).not.toBeNull(); // row kept — the sibling stays routable
	});

	it('a closed-branch sibling whose disk content still matches the recorded sha is still removed', async () => {
		const harness = await makeHarness();
		await seedMergedBranchSibling(
			harness,
			{ diskSha256: 'branch-sha' },
			{ contentSha256: 'branch-sha', size: 12, chunks: [] },
		);

		await harness.engine.syncOnce();

		expect(harness.store.removedPaths).toEqual(['Report (branch budget-redo).xlsx']);
		expect(await harness.index.getBranchMirror(1, 5)).toBeNull();
	});
});

describe('SyncEngine — bounded issue ledger (unbounded-retry-ledger hardening)', () => {
	it('drainOutbound maps 409 BZ260 on putVersion to name-collision without retry looping', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
		await index.upsertMirror({
			nodeId: 1, spaceId: 1, relPath: 'dup.txt', diskSha256: 'old',
			diskSize: 1, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null,
		});
		await index.enqueue(1, 'upsert', { nodeId: 1 });
		store.manifests.set(1, { contentSha256: 'new', size: 3, chunks: [{ sha256: 'c1', size: 3 }] });
		http.presentChunks.add('c1');
		http.putVersionThrows = new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');

		const res = await engine.syncOnce();
		expect(res.issues).toBe(1);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toEqual([]);
		expect((await index.issues(1)).map((i) => i.code)).toEqual(['name-collision']);
	});

	it('an identical (code, relPath) failure on a later pass reports the failure but does not grow dc_issues', async () => {
		const { engine, http, store, index } = await makeHarness();
		const seedFailure = async () => {
			await index.setCursor(1, '0');
			http.changesBySince.set('0', { resync: false, newState: '0', changed: [], hasMore: false });
			await index.upsertMirror({
				nodeId: 1,
				spaceId: 1,
				relPath: 'locked.docx',
				diskSha256: 'old',
				diskSize: 1,
				diskMtimeMs: 1,
				baseVersionId: 1,
				materializedOfVersion: null,
			});
			await index.enqueue(1, 'upsert', { nodeId: 1 });
			store.manifests.set(1, { contentSha256: 'new', size: 3, chunks: [{ sha256: 'c1', size: 3 }] });
			http.presentChunks.add('c1');
		};

		http.putVersionThrows = new DriveApiError(423, 'https://setjoin.com/problems/drive/locked', 'BZ149');
		await seedFailure();
		const first = await engine.syncOnce();
		expect(first.issues).toBe(1);
		expect(await index.issues(1)).toHaveLength(1);

		// A second pass hitting the SAME failure still surfaces the issue...
		await seedFailure();
		const second = await engine.syncOnce();
		expect(second.issues).toBe(1);
		// ...but the ledger holds one open entry, not one per pass.
		expect(await index.issues(1)).toHaveLength(1);
	});

	it('onLocalChange scopes hasPendingUpsert by main vs branch so a queued branch upload does not suppress a main edit', async () => {
		const { engine, index } = await makeHarness();
		await index.setCursor(1, '0');
		await index.upsertNode(meta({ nodeId: 30, name: 'doc.md', contentSha256: 's', sizeBytes: 1, headVersionId: 1, capabilities: ['view', 'modify_content'] }));
		await index.upsertMirror({ nodeId: 30, spaceId: 1, relPath: 'doc.md', diskSha256: 's', diskSize: 1, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null });
		await index.upsertBranchMirror({ nodeId: 30, branchId: 7, relPath: 'doc (branch b).md', diskSha256: 'bs', diskSize: 1, diskMtimeMs: 1, baseVersionId: 2 });

		await engine.onLocalChange({ kind: 'upsert', relPath: 'doc (branch b).md' });
		expect(await index.hasPendingUpsert(30, 7)).toBe(true);
		expect(await index.hasPendingUpsert(30, null)).toBe(false);

		await engine.onLocalChange({ kind: 'upsert', relPath: 'doc.md' });
		expect(await index.hasPendingUpsert(30, null)).toBe(true);
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toHaveLength(2);

		await engine.onLocalChange({ kind: 'upsert', relPath: 'doc.md' });
		expect(await index.due(Number.MAX_SAFE_INTEGER, 10, 1)).toHaveLength(2);
	});

	it('onLocalChange defers EACCES from hasLocalFile probe after BZ260 without wedging later changes', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		const deferred: Array<{ kind: 'upsert' | 'delete'; relPath: string }> = [];
		store.deferLocalChange = (c) => deferred.push(c);
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === 'locked-probe.txt') {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			return http.nextCreatedId++;
		};
		store.hasLocalFile = async (rel) => {
			if (rel === 'locked-probe.txt') {
				const err = new Error('EACCES') as Error & { code?: string };
				err.code = 'EACCES';
				throw err;
			}
			return true;
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: 'locked-probe.txt' });
		await engine.onLocalChange({ kind: 'upsert', relPath: 'next.txt' });
		expect(deferred).toEqual([{ kind: 'upsert', relPath: 'locked-probe.txt' }]);
		expect((await index.issues(1)).map((i) => i.code)).toEqual(['locked-file']);
		expect(await index.getMirror(100)).toMatchObject({ relPath: 'next.txt' });
	});

	it('handles BZ260 after a crashed conflict-copy POST by bumping -2 cleanly without nesting conflict suffixes', async () => {
		const { engine, http, store, index } = await makeHarness();
		await index.setCursor(1, '0');
		const serverNames = new Set<string>(['report.txt']);
		const manifest = { contentSha256: 'orig-sha', size: 12, chunks: [{ sha256: 'orig-sha', size: 12 }] };
		store.localFiles.add('report.txt');
		store.manifestsByPath.set('report.txt', manifest);
		let crashOnFirstConflictPost = true;
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (serverNames.has(name)) {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			serverNames.add(name);
			const assignedId = http.nextCreatedId++;
			if (crashOnFirstConflictPost && name.includes('(conflict ')) {
				crashOnFirstConflictPost = false;
				// Server committed empty node at conflict name, but Electron died before handling response.
				throw new Error('SIMULATED_PROCESS_EXIT');
			}
			return assignedId;
		};
		store.moveLocalExclusiveHandler = async (oldRel, newRel) => {
			store.localFiles.delete(oldRel);
			store.localFiles.add(newRel);
			const m = store.manifestsByPath.get(oldRel);
			if (m) {
				store.manifestsByPath.delete(oldRel);
				store.manifestsByPath.set(newRel, m);
			}
			return 'moved';
		};

		const abortedPass = engine.onLocalChange({ kind: 'upsert', relPath: 'report.txt' });
		await expect(abortedPass).rejects.toThrow('SIMULATED_PROCESS_EXIT');
		// During Pass 1 rollback didn't run before crash in real life; simulate the on-disk state where
		// the moved conflict copy remains at conflictName while server holds empty node #100 at conflictName.
		const firstConflictRel = 'report (conflict bobs-laptop 2026-07-09).txt';
		store.localFiles.clear();
		store.localFiles.add(firstConflictRel);
		store.manifestsByPath.clear();
		store.manifestsByPath.set(firstConflictRel, manifest);
		const expectedRel = 'report (conflict bobs-laptop 2026-07-09) -2.txt';
		store.manifests.set(101, manifest);
		store.manifests.set(102, manifest);

		await engine.onLocalChange({ kind: 'upsert', relPath: firstConflictRel });

		expect(expectedRel.match(/\(conflict /g)?.length).toBe(1);
		expect(http.createNodeCalls.map((c) => c.name)).toEqual([
			'report.txt',
			firstConflictRel,
			firstConflictRel,
			expectedRel,
		]);
		expect(await index.getMirror(101)).toMatchObject({ relPath: expectedRel });
		expect(await index.hasPendingUpsert(101, null)).toBe(true);
		http.changesBySince.set('0', { resync: false, newState: '1', changed: [], hasMore: false });
		await engine.syncOnce();
		expect(http.putVersionCalls.map((c) => ({ nodeId: c.nodeId, sha256: c.body.contentSha256 }))).toEqual([{
			nodeId: 101,
			sha256: 'orig-sha',
		}]);
		expect(await index.hasPendingUpsert(101, null)).toBe(false);
	});

	it('handles BZ260 after a crashed conflict-copy POST on an extensionless file with dotted deviceLabel', async () => {
		const { engine, http, store, index } = await makeHarness({ deviceLabel: 'dev.host' });
		await index.setCursor(1, '0');
		const firstConflictRel = 'report (conflict dev.host 2026-07-09)';
		const expectedRel = 'report (conflict dev.host 2026-07-09) -2';
		const manifest = { contentSha256: 'extless-sha', size: 7, chunks: [{ sha256: 'extless-sha', size: 7 }] };
		store.localFiles.add(firstConflictRel);
		store.manifestsByPath.set(firstConflictRel, manifest);
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === firstConflictRel) {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			return http.nextCreatedId++;
		};
		store.moveLocalExclusiveHandler = async (oldRel, newRel) => {
			store.localFiles.delete(oldRel);
			store.localFiles.add(newRel);
			store.manifests.set(100, manifest);
			return 'moved';
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: firstConflictRel });

		expect(expectedRel.match(/\(conflict /g)?.length).toBe(1);
		expect(http.createNodeCalls.map((c) => c.name)).toEqual([firstConflictRel, expectedRel]);
		expect(await index.getMirror(100)).toMatchObject({ relPath: expectedRel });
		http.changesBySince.set('0', { resync: false, newState: '1', changed: [], hasMore: false });
		await engine.syncOnce();
		expect(http.putVersionCalls.map((c) => ({ nodeId: c.nodeId, sha256: c.body.contentSha256 }))).toEqual([{
			nodeId: 100,
			sha256: 'extless-sha',
		}]);
	});

	it('handles BZ260 after a crashed conflict-copy POST on report.v(1 with dotted deviceLabel', async () => {
		const { engine, http, store, index } = await makeHarness({ deviceLabel: 'dev.host' });
		await index.setCursor(1, '0');
		const firstConflictRel = 'report.v(1 (conflict dev.host 2026-07-09)';
		const expectedRel = 'report.v(1 (conflict dev.host 2026-07-09) -2';
		const manifest = { contentSha256: 'paren-sha', size: 9, chunks: [{ sha256: 'paren-sha', size: 9 }] };
		store.localFiles.add(firstConflictRel);
		store.manifestsByPath.set(firstConflictRel, manifest);
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === firstConflictRel) {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			return http.nextCreatedId++;
		};
		store.moveLocalExclusiveHandler = async (oldRel, newRel) => {
			store.localFiles.delete(oldRel);
			store.localFiles.add(newRel);
			store.manifests.set(100, manifest);
			return 'moved';
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: firstConflictRel });

		expect(expectedRel.match(/\(conflict /g)?.length).toBe(1);
		expect(http.createNodeCalls.map((c) => c.name)).toEqual([firstConflictRel, expectedRel]);
		expect(await index.getMirror(100)).toMatchObject({ relPath: expectedRel });
	});

	it('handles BZ260 after a crashed conflict-copy POST when base truncation drops a trailing parenthesis', async () => {
		const longLabel = 'l'.repeat(300);
		const { engine, http, store, index } = await makeHarness({ deviceLabel: longLabel });
		await index.setCursor(1, '0');
		const rawName = `a.${'x'.repeat(30)}(`;
		const firstConflictRel = boundedConflictSiblingName(rawName, longLabel, '2026-07-09', MAX_NODE_NAME_CHARS, 8);
		const expectedRel = `${firstConflictRel} -2`;
		const manifest = { contentSha256: 'trunc-sha', size: 7, chunks: [{ sha256: 'trunc-sha', size: 7 }] };
		store.localFiles.add(firstConflictRel);
		store.manifestsByPath.set(firstConflictRel, manifest);
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === firstConflictRel) {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			return http.nextCreatedId++;
		};
		store.moveLocalExclusiveHandler = async (oldRel, newRel) => {
			store.localFiles.delete(oldRel);
			store.localFiles.add(newRel);
			store.manifests.set(100, manifest);
			return 'moved';
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: firstConflictRel });

		expect(expectedRel.match(/\(conflict /g)?.length).toBe(1);
		expect(Buffer.byteLength(expectedRel, 'utf8')).toBeLessThanOrEqual(MAX_NODE_NAME_CHARS);
		expect(http.createNodeCalls.map((c) => c.name)).toEqual([firstConflictRel, expectedRel]);
		expect(await index.getMirror(100)).toMatchObject({ relPath: expectedRel });
	});

	it('handles BZ260 after a crashed conflict-copy POST when Greek uppercase sigma truncates at label boundary', async () => {
		const sigmaLabel = `${'a'.repeat(190)}\u03A3${'a'.repeat(150)}`;
		const { engine, http, store, index } = await makeHarness({ deviceLabel: sigmaLabel });
		await index.setCursor(1, '0');
		const rawName = 'a'.repeat(40);
		const firstConflictRel = boundedConflictSiblingName(rawName, sigmaLabel, '2026-07-09', MAX_NODE_NAME_CHARS, 8);
		const expectedRel = `${firstConflictRel} -2`;
		const manifest = { contentSha256: 'sigma-sha', size: 7, chunks: [{ sha256: 'sigma-sha', size: 7 }] };
		store.localFiles.add(firstConflictRel);
		store.manifestsByPath.set(firstConflictRel, manifest);
		http.createNodeHandler = async (_s, _p, _k, name) => {
			if (name === firstConflictRel) {
				throw new DriveApiError(409, 'https://setjoin.com/problems/drive/name-unavailable', 'BZ260');
			}
			return http.nextCreatedId++;
		};
		store.moveLocalExclusiveHandler = async (oldRel, newRel) => {
			store.localFiles.delete(oldRel);
			store.localFiles.add(newRel);
			store.manifests.set(100, manifest);
			return 'moved';
		};

		await engine.onLocalChange({ kind: 'upsert', relPath: firstConflictRel });

		expect(expectedRel.match(/\(conflict /g)?.length).toBe(1);
		expect(Buffer.byteLength(expectedRel, 'utf8')).toBeLessThanOrEqual(MAX_NODE_NAME_CHARS);
		expect(http.createNodeCalls.map((c) => c.name)).toEqual([firstConflictRel, expectedRel]);
		expect(await index.getMirror(100)).toMatchObject({ relPath: expectedRel });
	});
});
