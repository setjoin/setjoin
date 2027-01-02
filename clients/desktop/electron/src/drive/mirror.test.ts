import { createHash } from 'node:crypto';
import { link, lstat, mkdir, mkdtemp, open, readFile, readdir, rename, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CHUNK_SIZE, SHA256_EMPTY, type LocalChange, type MirrorContentStore, type NodeMeta } from '../../../../../webmail/src/lib/drive/sync/types.js';
import { SyncEngine } from '../../../../../webmail/src/lib/drive/sync/engine.js';
import { DriveHttp } from '../../../../../webmail/src/lib/drive/sync/protocol.js';
import { applySchema, SqlMirrorIndex } from '../../../../../webmail/src/lib/drive/sync/schema.js';
import { memDb } from '../../../../../webmail/src/lib/drive/sync/schema.test.js';
import { hashFile } from './hash.js';
import { FolderMirror, type MirrorHttp } from './mirror.js';
import { FakeDriveServer } from './testing/fakeDriveServer.js';

const SPACE = 1;

// Rule 10 (compile-time conformance): FolderMirror satisfies MirrorContentStore
// as-is — this line fails `tsc` (not vitest) if the shapes ever drift.
function _typeConformance(m: FolderMirror): MirrorContentStore {
	return m;
}
void _typeConformance;

function fakeHttp(overrides: Partial<MirrorHttp> = {}): MirrorHttp {
	return {
		headChunk: async () => false,
		pushChunk: async () => {},
		contentRange: async () => new Uint8Array(),
		...overrides,
	};
}

async function lockedFile(): Promise<never> {
	throw Object.assign(new Error('file is open'), { code: 'EBUSY' });
}

async function seedNode(index: SqlMirrorIndex, meta: Partial<NodeMeta> & { nodeId: number }): Promise<void> {
	await index.upsertNode({
		spaceId: SPACE,
		parentId: null,
		kind: 'file',
		name: 'x',
		deletedAt: null,
		headVersionId: null,
		contentSha256: null,
		sizeBytes: null,
		contentType: null,
		...meta,
	});
}

async function seedMirrorFile(index: SqlMirrorIndex, root: string, nodeId: number, name: string, content: string): Promise<void> {
	await seedNode(index, { nodeId, name });
	const file = path.join(root, name);
	await writeFile(file, content);
	const manifest = await hashFile(file);
	await index.upsertMirror({
		nodeId, spaceId: SPACE, relPath: name, diskSha256: manifest.contentSha256,
		diskSize: manifest.size, diskMtimeMs: null, baseVersionId: 5, materializedOfVersion: null,
	});
}

// Both tests need a pair of real watcher observations inside a deliberately
// short window. Keep native callback latency outside that window by letting
// the two real index reads finish together. A missing event still fails.
function synchronizeMoveLookups(index: SqlMirrorIndex, source: string, destination: string) {
	const missing = new Set([source, destination]);
	let release!: () => void;
	const ready = new Promise<void>((resolve) => {
		release = resolve;
	});
	const find = index.findByPathCI;
	index.findByPathCI = async (spaceId, relPath) => {
		const row = await find.call(index, spaceId, relPath);
		if (spaceId === SPACE && (relPath === source || relPath === destination)) {
			missing.delete(relPath);
			if (missing.size === 0) release();
			await ready;
		}
		return row;
	};
	return {
		missingPaths: () => [...missing],
		dispose() {
			index.findByPathCI = find;
			release();
		},
	};
}

describe('FolderMirror', () => {
	let dir: string;
	let index: SqlMirrorIndex;

	beforeEach(async () => {
		dir = await mkdtemp(path.join(tmpdir(), 'drive-mirror-'));
		const db = memDb();
		await applySchema(db);
		index = new SqlMirrorIndex(db);
	});
	afterEach(async () => {
		await rm(dir, { recursive: true, force: true });
	});

	it('denies unapproved heads before collision handling and never uploads the root marker', async () => {
		const name = 'existing.txt';
		await seedNode(index, { nodeId: 1, name });
		await writeFile(path.join(dir, name), 'original');
		await writeFile(path.join(dir, '.setjoin-sync-root.json'), 'private');
		const mirror = new FolderMirror({
			root: dir, spaceId: SPACE, http: fakeHttp(), index,
			selection: {
				root: dir, refresh: async () => {}, includes: () => false,
				check: async () => { throw new Error('denied'); },
			},
		});
		await expect(mirror.putLocal(1, { headVersionId: 7, size: 0, contentSha256: SHA256_EMPTY })).rejects.toThrow('denied');
		await expect(mirror.materializeVersion(8, 'branch', SHA256_EMPTY, 0)).rejects.toThrow();
		expect((await readdir(dir)).sort()).toEqual(['.setjoin-sync-root.json', name]);
		expect(await readFile(path.join(dir, name), 'utf8')).toBe('original');
		const lookup = vi.spyOn(index, 'findByPathCI');
		await mirror.scanLocal();
		expect(lookup.mock.calls).toEqual([[SPACE, name]]);
	});

	it('putLocal is crash-safe: a throw mid-download leaves no visible file; re-run completes', async () => {
		await seedNode(index, { nodeId: 1, name: 'a.txt' });
		const content = Buffer.alloc(CHUNK_SIZE + 100, 5);
		const whole = await (async () => {
			const tmp = path.join(dir, '__oracle.bin');
			await writeFile(tmp, content);
			const m = await hashFile(tmp);
			await rm(tmp);
			return m;
		})();

		let calls = 0;
		const http = fakeHttp({
			contentRange: async (_v, start, endIncl) => {
				calls++;
				if (calls === 2) throw new Error('simulated crash');
				return content.subarray(start, endIncl + 1);
			},
		});
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http, index });

		await expect(
			mirror.putLocal(1, { contentSha256: whole.contentSha256, size: whole.size, headVersionId: 42 })
		).rejects.toThrow();
		await expect(readFile(path.join(dir, 'a.txt'))).rejects.toThrow(); // never visible half-written

		// re-run: contentRange no longer throws (calls already passed the trap) -- resumes from the temp file's size
		await mirror.putLocal(1, { contentSha256: whole.contentSha256, size: whole.size, headVersionId: 42 });
		const written = await readFile(path.join(dir, 'a.txt'));
		expect(written.equals(content)).toBe(true);
		expect(calls).toBe(3);
	});

	it('publishes a zero-byte head without requesting a range', async () => {
		await seedNode(index, { nodeId: 1, name: 'empty.txt' });
		const contentRange = vi.fn(async () => new Uint8Array());
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, index, http: fakeHttp({ contentRange }) });
		await mirror.putLocal(1, { headVersionId: 7, size: 0, contentSha256: SHA256_EMPTY });
		expect(contentRange).not.toHaveBeenCalled();
		expect((await stat(path.join(dir, 'empty.txt'))).size).toBe(0);
		expect(await readdir(dir)).toEqual(['empty.txt']);
	});

	it.each([-1, 0.5, Number.MAX_SAFE_INTEGER + 1])('rejects invalid size %s before collision handling', async (size) => {
		await seedNode(index, { nodeId: 1, name: 'existing.txt' });
		await writeFile(path.join(dir, 'existing.txt'), 'original');
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, index, http: fakeHttp() });
		await expect(mirror.putLocal(1, { headVersionId: 7, size, contentSha256: SHA256_EMPTY }))
			.rejects.toThrow('download plan');
		expect(await readdir(dir)).toEqual(['existing.txt']);
		expect(await readFile(path.join(dir, 'existing.txt'), 'utf8')).toBe('original');
	});

	it.each(['', 'ab', 'abcd', 'bad'])('rejects an invalid adapter payload %j without retrying or publishing', async (payload) => {
		await seedMirrorFile(index, dir, 1, 'local.txt', 'base');
		const contentRange = vi.fn<MirrorHttp['contentRange']>(async () => { throw new Error('unexpected retry'); })
			.mockImplementationOnce(async () => Buffer.from(payload));
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, index, http: fakeHttp({ contentRange }) });
		const plan = { headVersionId: 7, size: 3, contentSha256: createHash('sha256').update('abc').digest('hex') };
		await expect(mirror.putLocal(1, plan)).rejects.toThrow(payload === 'bad' ? 'sha mismatch' : 'range length');
		expect(contentRange).toHaveBeenCalledExactlyOnceWith(7, 0, 2, 3, undefined);
		expect(await readFile(path.join(dir, 'local.txt'), 'utf8')).toBe('base');
		const tmp = path.join(dir, '.setjoin-tmp-dl-7');
		if (payload === 'bad') await expect(stat(tmp)).rejects.toMatchObject({ code: 'ENOENT' });
		else expect((await stat(tmp)).size).toBe(0);
	});

	it('discards bytes arriving after cancellation and resumes the checked prefix on restart', async () => {
		await seedMirrorFile(index, dir, 1, 'local.txt', 'base');
		const tmp = path.join(dir, '.setjoin-tmp-dl-7');
		await writeFile(tmp, 'a');
		const controller = new AbortController();
		const contentRange = vi.fn<MirrorHttp['contentRange']>(async () => Buffer.from('bc'))
			.mockImplementationOnce(async () => {
				controller.abort();
				return Buffer.from('bc');
			});
		const deps = { root: dir, spaceId: SPACE, index, http: fakeHttp({ contentRange }) };
		const plan = { headVersionId: 7, size: 3, contentSha256: createHash('sha256').update('abc').digest('hex') };
		const first = new FolderMirror({ ...deps, downloadSignal: controller.signal });
		await expect(first.putLocal(1, plan)).rejects.toMatchObject({ name: 'AbortError' });
		expect(await readFile(tmp, 'utf8')).toBe('a');
		expect(await readFile(path.join(dir, 'local.txt'), 'utf8')).toBe('base');
		await new FolderMirror(deps).putLocal(1, plan);
		expect(contentRange.mock.calls).toEqual([[7, 1, 2, 3, controller.signal], [7, 1, 2, 3, undefined]]);
		expect(await readFile(path.join(dir, 'local.txt'), 'utf8')).toBe('abc');
	});

	it.each([0, 1])('rolls a short disk write (%i bytes) back to the previous resume offset', async (accepted) => {
		await seedMirrorFile(index, dir, 1, 'local.txt', 'base');
		const tmp = path.join(dir, '.setjoin-tmp-dl-7');
		await writeFile(tmp, 'a');
		const http = fakeHttp({ contentRange: async () => Buffer.from('bc') });
		const mirror = new FolderMirror({
			root: dir, spaceId: SPACE, index, http,
			writeRangeFn: (file, bytes, offset) => file.write(bytes, 0, accepted, offset),
		});
		const plan = { headVersionId: 7, size: 3, contentSha256: createHash('sha256').update('abc').digest('hex') };
		await expect(mirror.putLocal(1, plan)).rejects.toThrow('range write');
		expect(await readFile(tmp, 'utf8')).toBe('a');
		expect(await readFile(path.join(dir, 'local.txt'), 'utf8')).toBe('base');
	});

	it.each([false, true])('resumes a failed second range on the next pass (concurrent edit: %s)', async (edit) => {
		const server = new FakeDriveServer();
		server.addSpace(SPACE, 'Team Space');
		const dest = path.join(dir, 'memo.txt');
		const requests: string[] = [];
		const http = new DriveHttp(async (input, init) => {
			const response = await server.fetch(input, init);
			if (!input.endsWith('/content')) return response;
			requests.push(new Headers(init?.headers).get('Range') ?? '');
			if (requests.length === 2) {
				await response.body?.cancel();
				return new Response(new Uint8Array(), { status: 206, headers: response.headers });
			}
			if (requests.length === 3 && edit) await writeFile(dest, 'local edit');
			return response;
		}, '');
		const nodeId = await http.createNode(SPACE, null, 'file', 'memo.txt');
		const publish = async (data: Buffer, baseVersionId: number | null) => {
			const manifest = [];
			for (let offset = 0; offset < data.length; offset += CHUNK_SIZE) {
				const chunk = data.subarray(offset, offset + CHUNK_SIZE);
				const sha256 = createHash('sha256').update(chunk).digest('hex');
				await http.pushChunk(SPACE, sha256, chunk);
				manifest.push({ sha256, size: chunk.length });
			}
			return http.putVersion(nodeId, {
				size: data.length, contentSha256: createHash('sha256').update(data).digest('hex'), manifest, baseVersionId,
			});
		};
		const sync = () => new SyncEngine({
			http, store: new FolderMirror({ root: dir, spaceId: SPACE, http, index }),
			index, spaceId: SPACE, deviceLabel: 'desktop', isExcluded: () => false,
			todayYmd: () => '2026-01-01', now: Date.now,
		}).syncOnce();
		const first = await publish(Buffer.from('previous'), null);
		await sync();
		const before = await index.getMirror(nodeId);
		expect(before?.baseVersionId).toBe(first.versionId);
		const cursor = await index.getCursor(SPACE);
		expect(cursor).toBe('2');
		requests.length = 0;
		const remote = Buffer.alloc(CHUNK_SIZE + 3, 5);
		const next = await publish(remote, first.versionId);
		const lastRange = `bytes=${CHUNK_SIZE}-${CHUNK_SIZE + 2}`;
		await expect(sync()).rejects.toThrow('range length');
		expect(requests).toEqual([`bytes=0-${CHUNK_SIZE - 1}`, lastRange]);
		expect((await stat(path.join(dir, `.setjoin-tmp-dl-${next.versionId}`))).size).toBe(CHUNK_SIZE);
		expect(await index.getMirror(nodeId)).toEqual(before);
		expect(await index.getCursor(SPACE)).toBe(cursor);
		expect(await readFile(dest, 'utf8')).toBe('previous');

		if (edit) {
			await expect(sync()).rejects.toThrow('changed during download');
			expect(await readFile(dest, 'utf8')).toBe('local edit');
			expect(await index.getMirror(nodeId)).toEqual(before);
			expect(await index.getCursor(SPACE)).toBe(cursor);
		} else {
			await sync();
			expect((await readFile(dest)).equals(remote)).toBe(true);
			expect((await index.getMirror(nodeId))?.baseVersionId).toBe(next.versionId);
			expect(await index.getCursor(SPACE)).toBe('3');
		}
		expect(requests).toEqual([`bytes=0-${CHUNK_SIZE - 1}`, lastRange, lastRange]);
		expect(await readdir(dir)).toEqual(['memo.txt']);
	});

	it('retries a locked exclusive link and rejects with a locked-file issue after exhausting attempts', async () => {
		await seedNode(index, { nodeId: 1, name: 'small.txt' });
		const data = Buffer.from('hello');
		const m = await (async () => {
			const tmp = path.join(dir, '__oracle2.bin');
			await writeFile(tmp, data);
			const manifest = await hashFile(tmp);
			await rm(tmp);
			return manifest;
		})();
		const http = fakeHttp({ contentRange: async () => data });

		let linkCalls = 0;
		const flakyLink = async (a: string, b: string) => {
			linkCalls++;
			if (linkCalls < 3) return lockedFile();
			await link(a, b);
		};
		const mirror = new FolderMirror({
			root: dir,
			spaceId: SPACE,
			http,
			index,
			linkFn: flakyLink,
			renameRetryMs: 1,
		});
		await mirror.putLocal(1, { contentSha256: m.contentSha256, size: m.size, headVersionId: 7 });
		expect(linkCalls).toBe(3);
		const written = await readFile(path.join(dir, 'small.txt'));
		expect(written.equals(data)).toBe(true);

		// now force exhaustion
		await seedNode(index, { nodeId: 2, name: 'other.txt' });
		const alwaysFails = vi.fn(lockedFile);
		const mirror2 = new FolderMirror({
			root: dir,
			spaceId: SPACE,
			http,
			index,
			linkFn: alwaysFails,
			renameMaxAttempts: 2,
			renameRetryMs: 1,
		});
		await expect(
			mirror2.putLocal(2, { contentSha256: m.contentSha256, size: m.size, headVersionId: 8 })
		).rejects.toMatchObject({ code: 'EBUSY' });
		expect(alwaysFails).toHaveBeenCalledTimes(2);
		expect(await index.issues(SPACE)).toMatchObject([{ code: 'locked-file', relPath: 'other.txt' }]);
		expect(await index.getMirror(2)).toBeNull();
		expect(await readdir(dir)).toEqual(['small.txt']);
	});

	it.each(['locked', 'edited'])('keeps local bytes, mirror version and cursor when the destination is %s during download', async (scenario) => {
		await seedMirrorFile(index, dir, 2, 'other.txt', 'previous');
		const dest = path.join(dir, 'other.txt');
		const timestamp = new Date('2026-01-01T00:00:00Z');
		await utimes(dest, timestamp, timestamp);
		const before = await index.getMirror(2);
		expect(before?.baseVersionId).toBe(5);
		await index.setCursor(SPACE, '10');

		const http = new DriveHttp(async () => {
			throw new Error('unexpected request');
		}, '');
		vi.spyOn(http, 'accessInvalidations').mockResolvedValue({
			cursor: null, epoch: '0', invalidations: [], hasMore: false, fullReconcile: false,
		});
		vi.spyOn(http, 'changes').mockResolvedValue({
			resync: false, newState: '11', changed: [{ nodeId: 2, op: 'update', seq: 11 }], hasMore: false,
		});
		const remote = Buffer.from('remote');
		vi.spyOn(http, 'contentRange').mockImplementation(async () => {
			if (scenario === 'edited') {
				// Same inode, size and mtime. Only the digest distinguishes this save.
				await writeFile(dest, 'my edits');
				await utimes(dest, timestamp, timestamp);
			}
			return remote;
		});
		vi.spyOn(http, 'nodesMeta').mockResolvedValue([{
			nodeId: 2, spaceId: SPACE, parentId: null, kind: 'file', name: 'other.txt', deletedAt: null,
			headVersionId: 8, contentSha256: createHash('sha256').update(remote).digest('hex'), sizeBytes: remote.length, contentType: null,
		}]);
		const store = new FolderMirror({
			root: dir, spaceId: SPACE, http, index, renameMaxAttempts: 2, renameRetryMs: 1,
			renameFn: scenario === 'locked' ? lockedFile : rename,
		});
		const engine = new SyncEngine({
			http, store, index, spaceId: SPACE, deviceLabel: 'desktop',
			isExcluded: () => false, todayYmd: () => '2026-01-01', now: Date.now,
		});

		if (scenario === 'locked') {
			await expect(engine.syncOnce()).rejects.toMatchObject({ code: 'EBUSY' });
			expect(await index.issues(SPACE)).toMatchObject([{ code: 'locked-file', relPath: 'other.txt' }]);
		} else {
			await expect(engine.syncOnce()).rejects.toThrow('changed during download');
			expect(await index.issues(SPACE)).toMatchObject([{ code: 'unsynced-local-edit', relPath: 'other.txt' }]);
		}
		expect(await index.getMirror(2)).toEqual(before);
		expect(await index.getCursor(SPACE)).toBe('10');
		expect(await readFile(dest, 'utf8')).toBe(scenario === 'locked' ? 'previous' : 'my edits');
		expect(await readdir(dir)).toEqual(['other.txt']);
	});

	it.each([
		['before link', null],
		['after link', null],
		['after link with a competing save', 'competing save'],
		['with restored mtime', 'edited'],
		['after rollback hash', 'late edit'],
		['on rollback EIO', 'remote'],
	] as const)('preserves an open-handle edit %s', async (scenario, saved) => {
		await seedMirrorFile(index, dir, 1, 'local.txt', 'base');
		const dest = path.join(dir, 'local.txt');
		const original = await stat(dest);
		const before = await index.getMirror(1);
		// Resume a complete download with an exactly reproducible timestamp.
		const tmp = path.join(dir, '.setjoin-tmp-dl-8');
		const timestamp = new Date('2026-01-01T00:00:00Z');
		await writeFile(tmp, 'remote');
		await utimes(tmp, timestamp, timestamp);
		const plan = { headVersionId: 8, contentSha256: createHash('sha256').update('remote').digest('hex'), size: 6 };
		const editor = await open(dest, 'r+');
		let published = false;
		let rollbackCapture: string | undefined;
		let checked = false;
		const competingSave = saved !== null;
		const mirror = new FolderMirror({
			root: dir, spaceId: SPACE, http: fakeHttp(), index,
			lstatFn: async (file) => {
				if (file === rollbackCapture && !checked) {
					checked = true;
					if (scenario === 'after rollback hash') await writeFile(file, 'late edit');
					if (scenario === 'on rollback EIO') throw Object.assign(new Error('stat failed'), { code: 'EIO' });
				}
				if (scenario === 'before link' && !published && path.basename(file).startsWith('.setjoin-tmp-mv-')) {
					await editor.writeFile('open-handle edit');
				}
				return lstat(file);
			},
			linkFn: async (source, target) => {
				await link(source, target);
				if (path.basename(source).startsWith('.setjoin-tmp-cp-')) {
					published = true;
					if (scenario !== 'before link') await editor.writeFile('open-handle edit');
				}
			},
			renameFn: async (source, target) => {
				if (published && scenario === 'after link with a competing save') {
					// Swap the destination after publication was verified, just
					// before rollback takes it aside for the final identity check.
					const save = path.join(dir, 'save.tmp');
					await writeFile(save, 'competing save');
					await rename(save, source);
				}
				if (published && scenario === 'with restored mtime') {
					await writeFile(source, 'edited');
					await utimes(source, timestamp, timestamp);
				}
				await rename(source, target);
				if (published) rollbackCapture = target;
			},
		});
		try {
			await expect(mirror.putLocal(1, plan)).rejects.toThrow('changed during download');
		} finally {
			await editor.close();
		}
		if (scenario === 'after rollback hash' || scenario === 'on rollback EIO') expect(checked).toBe(true);
		expect(published).toBe(scenario !== 'before link');
		expect(await index.getMirror(1)).toEqual(before);
		expect(await index.listMoveJournals(SPACE, dir)).toEqual([]);
		expect(await index.issues(SPACE)).toContainEqual(expect.objectContaining({ code: 'unsynced-local-edit', relPath: 'local.txt' }));
		const editedPath = competingSave ? path.join(dir, 'local -2.txt') : dest;
		expect(await stat(editedPath)).toMatchObject({ dev: original.dev, ino: original.ino });
		expect(await readFile(editedPath, 'utf8')).toBe('open-handle edit');
		if (competingSave) expect(await readFile(dest, 'utf8')).toBe(saved);
		expect((await readdir(dir)).sort()).toEqual(competingSave ? ['local -2.txt', 'local.txt'] : ['local.txt']);
	});

	it('publishes a clean replacement after a busy capture without leaving a sibling or journal', async () => {
		await seedMirrorFile(index, dir, 1, 'local.txt', 'base');
		const capture = vi.fn(rename).mockImplementationOnce(lockedFile);
		const mirror = new FolderMirror({
			root: dir, spaceId: SPACE, http: fakeHttp(), index, renameFn: capture, renameRetryMs: 1,
		});
		await mirror.putLocal(1, { headVersionId: 8, contentSha256: SHA256_EMPTY, size: 0 });
		expect(capture).toHaveBeenCalledTimes(2);
		expect(await readFile(path.join(dir, 'local.txt'), 'utf8')).toBe('');
		expect(await readdir(dir)).toEqual(['local.txt']);
		expect(await index.issues(SPACE)).toEqual([]);
	});

	it('refuses a branch sibling replaced by a different inode during the download', async () => {
		await seedMirrorFile(index, dir, 1, 'main.txt', 'base');
		const relPath = 'branch.txt';
		const dest = path.join(dir, relPath);
		const timestamp = new Date('2026-01-01T00:00:00Z');
		await writeFile(dest, 'base');
		await utimes(dest, timestamp, timestamp);
		const base = await hashFile(dest);
		await index.upsertBranchMirror({
			nodeId: 1, branchId: 2, relPath, diskSha256: base.contentSha256,
			diskSize: base.size, diskMtimeMs: null, baseVersionId: 5,
		});
		const remote = Buffer.from('new branch');
		const http = fakeHttp({
			contentRange: async () => {
				const saved = path.join(dir, 'save.tmp');
				await writeFile(saved, 'base');
				await utimes(saved, timestamp, timestamp);
				await rename(saved, dest);
				return remote;
			},
		});
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http, index });
		await expect(mirror.materializeVersion(6, relPath, createHash('sha256').update(remote).digest('hex'), remote.length))
			.rejects.toThrow('changed during download');
		expect(await readFile(dest, 'utf8')).toBe('base');
		expect((await readdir(dir)).sort()).toEqual(['branch.txt', 'main.txt']);
	});

	it.each([false, true])('keeps a save at the exclusive publication boundary (tracked: %s)', async (tracked) => {
		if (tracked) await seedMirrorFile(index, dir, 1, 'local.txt', 'base');
		else await seedNode(index, { nodeId: 1, name: 'local.txt' });
		let saved = false;
		const mirror = new FolderMirror({
			root: dir, spaceId: SPACE, http: fakeHttp(), index,
			linkFn: async (source, dest) => {
				if (!saved) {
					saved = true;
					await writeFile(dest, 'late edit', { flag: 'wx' });
				}
				await link(source, dest);
			},
		});
		await expect(mirror.putLocal(1, { headVersionId: 8, contentSha256: SHA256_EMPTY, size: 0 }))
			.rejects.toThrow('changed during download');
		expect(await readFile(path.join(dir, 'local.txt'), 'utf8')).toBe('late edit');
		if (tracked) expect(await readFile(path.join(dir, 'local -2.txt'), 'utf8')).toBe('base');
		expect((await readdir(dir)).sort()).toEqual(tracked ? ['local -2.txt', 'local.txt'] : ['local.txt']);
	});

	it('scanLocal skips a re-hash when (size, mtime) match the index; re-hashes on mismatch and only queues an upsert on real content change', async () => {
		await seedNode(index, { nodeId: 1, name: 'note.txt' });
		const p = path.join(dir, 'note.txt');
		await writeFile(p, 'v1');
		const manifest = await hashFile(p);
		const st = await (await import('node:fs/promises')).stat(p);
		await index.upsertMirror({
			nodeId: 1,
			spaceId: SPACE,
			relPath: 'note.txt',
			diskSha256: manifest.contentSha256,
			diskSize: manifest.size,
			diskMtimeMs: st.mtimeMs,
			baseVersionId: 1,
			materializedOfVersion: null,
		});

		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
		await mirror.scanLocal();
		expect(mirror.drainLocalChanges()).toHaveLength(0); // untouched -- skipped, no re-hash needed

		// touch mtime, keep the same content (mtime-preserving-edit-free case)
		await new Promise((r) => setTimeout(r, 5));
		const future = new Date(st.mtime.getTime() + 10_000);
		await (await import('node:fs/promises')).utimes(p, future, future);
		await mirror.scanLocal();
		expect(mirror.drainLocalChanges()).toHaveLength(0); // re-hashed, sha equal -> no change emitted

		const refreshed = await index.getMirror(1);
		expect(refreshed?.diskMtimeMs).toBe(future.getTime());

		// real content change
		await writeFile(p, 'v2-different-content');
		await new Promise((r) => setTimeout(r, 5));
		await mirror.scanLocal();
		const changes = mirror.drainLocalChanges();
		expect(changes).toEqual([{ kind: 'upsert', relPath: 'note.txt' }]);
	});

	it('verify() always re-hashes regardless of stat (the mtime-preserving-edit escape hatch)', async () => {
		await seedNode(index, { nodeId: 1, name: 'v.txt' });
		const p = path.join(dir, 'v.txt');
		await writeFile(p, 'original');
		const manifest = await hashFile(p);
		const st = await (await import('node:fs/promises')).stat(p);
		await index.upsertMirror({
			nodeId: 1,
			spaceId: SPACE,
			relPath: 'v.txt',
			diskSha256: manifest.contentSha256,
			diskSize: st.size, // same size as the edit below, same mtime -- scanLocal would skip this
			diskMtimeMs: st.mtimeMs,
			baseVersionId: 1,
			materializedOfVersion: null,
		});
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });

		// overwrite with same-length content but different bytes, then force the
		// mtime back to the original value (simulating an editor that preserves it)
		await writeFile(p, 'changed!'); // same length (8 bytes) as 'original' -- scanLocal's gate would miss this
		await (await import('node:fs/promises')).utimes(p, st.mtime, st.mtime);

		await mirror.verify();
		expect(mirror.drainLocalChanges()).toEqual([{ kind: 'upsert', relPath: 'v.txt' }]);
	});

	describe('watcher hash retries', () => {
		const change: LocalChange = { kind: 'upsert', relPath: 'new.txt' };

		beforeEach(async () => {
			await writeFile(path.join(dir, change.relPath), 'new file');
		});

		async function observe(mirror: FolderMirror, event = change): Promise<void> {
			await (mirror as unknown as { receiveWatchEvent(c: LocalChange): Promise<void> }).receiveWatchEvent(event);
		}

		it('retries a failed new file once per pass and delivers it once without another event', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			const hash = vi.spyOn(mirror, 'readManifestAtPath')
				.mockRejectedValueOnce(Object.assign(new Error('busy'), { code: 'EBUSY' }))
				.mockRejectedValueOnce(Object.assign(new Error('open failed'), { code: 'ENOENT' }));
			const intake = vi.fn(async (_change: LocalChange) => {});
			await observe(mirror);
			expect(hash).toHaveBeenCalledTimes(1);
			expect(await mirror.consumeLocalChanges(intake)).toEqual([]);
			expect(hash).toHaveBeenCalledTimes(2);
			expect(await mirror.consumeLocalChanges(intake)).toEqual([change]);
			expect(await mirror.consumeLocalChanges(intake)).toEqual([]);
			expect(hash).toHaveBeenCalledTimes(3);
			expect(intake).toHaveBeenCalledExactlyOnceWith(change);
			expect(await mirror.stop(true)).toEqual([]);
		});

		it('checkpoints a still-unreadable path for restart without adopting unrelated files', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			vi.spyOn(mirror, 'readManifestAtPath').mockRejectedValue(new Error('read failed'));
			await observe(mirror);
			await writeFile(path.join(dir, 'unobserved.txt'), 'other');
			const paths = await mirror.stop(true);
			expect(paths).toEqual([change.relPath]);
			const scope = { serverOrigin: 'https://drive.example', userId: 1, spaceId: SPACE, root: dir };
			await index.saveStoppedWatchPaths(scope, paths);
			const restarted = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			const intake = vi.fn(async (_change: LocalChange) => {});
			await restarted.replayStoppedChanges(scope, intake);
			expect(intake).toHaveBeenCalledExactlyOnceWith(change);
			expect(await index.stoppedWatchPaths(scope)).toEqual([]);
		});

		it('recovers a new Office file when its first watcher lookup reports delete', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			const relPath = 'report.docx';
			await writeFile(path.join(dir, relPath), 'first save');
			await observe(mirror, { kind: 'delete', relPath });
			const intake = vi.fn(async (_change: LocalChange) => {});
			await mirror.consumeLocalChanges(intake);
			await mirror.consumeLocalChanges(intake);
			expect(intake).toHaveBeenCalledExactlyOnceWith({ kind: 'upsert', relPath });
		});

		it('rechecks a delete reported while an unreadable create is pending', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			vi.spyOn(mirror, 'readManifestAtPath').mockRejectedValueOnce(new Error('read failed'));
			await observe(mirror);
			await observe(mirror, { ...change, kind: 'delete' });
			expect(await mirror.consumeLocalChanges(async () => {})).toEqual([change]);
			expect(await mirror.stop(true)).toEqual([]);
		});

		it('retires a failed observation once the file has verifiably vanished', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			const hash = vi.spyOn(mirror, 'readManifestAtPath').mockRejectedValueOnce(new Error('read failed'));
			await observe(mirror);
			await rm(path.join(dir, change.relPath));
			expect(await mirror.consumeLocalChanges(async () => {})).toEqual([]);
			expect(hash).toHaveBeenCalledTimes(2);
			expect(await mirror.stop(true)).toEqual([]);
		});
	});

	it('move/rename detection: delete+create with matching content pairs into one outbound move/rename, not delete+create', async () => {
		await seedNode(index, { nodeId: 1, name: 'x.bin', parentId: null });
		await mkdir(path.join(dir, 'a'));
		await mkdir(path.join(dir, 'b'));
		const data = Buffer.from('paired-content');
		await writeFile(path.join(dir, 'a', 'x.bin'), data);
		const manifest = await hashFile(path.join(dir, 'a', 'x.bin'));
		await index.upsertMirror({
			nodeId: 1,
			spaceId: SPACE,
			relPath: 'a/x.bin',
			diskSha256: manifest.contentSha256,
			diskSize: manifest.size,
			diskMtimeMs: Date.now(),
			baseVersionId: 5,
			materializedOfVersion: null,
		});
		// register the destination folder 'b' as a KNOWN node so resolveParentId succeeds
		await index.upsertNode({
			nodeId: 100,
			spaceId: SPACE,
			parentId: null,
			kind: 'folder',
			name: 'b',
			deletedAt: null,
			headVersionId: null,
			contentSha256: null,
			sizeBytes: null,
			contentType: null,
		});

		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, movePairMs: 500 });
		await mirror.start();
		const pair = synchronizeMoveLookups(index, 'a/x.bin', 'b/x.bin');
		try {
			await rm(path.join(dir, 'a', 'x.bin'));
			await writeFile(path.join(dir, 'b', 'x.bin'), data); // same content, different dir -- a move
			await expect.poll(async () => ({
				missingPaths: pair.missingPaths(),
				operations: (await index.due(Date.now() + 1, 100)).map((row) => row.kind),
			}), { timeout: 4500 }).toEqual({ missingPaths: [], operations: ['move'] });
		} finally {
			pair.dispose();
			await mirror.stop();
		}

		expect(pair.missingPaths()).toEqual([]);
		const due = await index.due(Date.now() + 1, 100);
		expect(due.map((row) => row.kind)).toEqual(['move']);
		expect(due[0].payload).toMatchObject({ nodeId: 1, newParentId: 100 });
		expect(await index.findByPathCI(SPACE, 'a/x.bin')).toBeNull();
		expect(await index.getMirror(1)).toMatchObject({
			relPath: 'b/x.bin', diskSha256: manifest.contentSha256, baseVersionId: 5,
		});
		expect(mirror.drainLocalChanges()).toEqual([]);
	});

	it('move/rename detection waits for in-flight watch hashing before settling a window', async () => {
		await seedNode(index, { nodeId: 1, name: 'x.bin', parentId: null });
		await mkdir(path.join(dir, 'a'));
		await mkdir(path.join(dir, 'b'));
		const data = Buffer.from('paired-slow-hash');
		await writeFile(path.join(dir, 'a', 'x.bin'), data);
		const manifest = await hashFile(path.join(dir, 'a', 'x.bin'));
		await index.upsertMirror({
			nodeId: 1,
			spaceId: SPACE,
			relPath: 'a/x.bin',
			diskSha256: manifest.contentSha256,
			diskSize: manifest.size,
			diskMtimeMs: Date.now(),
			baseVersionId: 5,
			materializedOfVersion: null,
		});
		await index.upsertNode({
			nodeId: 100,
			spaceId: SPACE,
			parentId: null,
			kind: 'folder',
			name: 'b',
			deletedAt: null,
			headVersionId: null,
			contentSha256: null,
			sizeBytes: null,
			contentType: null,
		});

		let releaseLookup!: () => void;
		const lookupGate = new Promise<void>((r) => {
			releaseLookup = r;
		});
		const origFindByContent = index.findByContent.bind(index);
		let blockedOnce = false;
		index.findByContent = async (spaceId, sha256, size) => {
			if (!blockedOnce) {
				blockedOnce = true;
				await lookupGate;
			}
			return origFindByContent(spaceId, sha256, size);
		};

		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, movePairMs: 120 });
		await mirror.start();
		const pair = synchronizeMoveLookups(index, 'a/x.bin', 'b/x.bin');
		try {
			await rm(path.join(dir, 'a', 'x.bin'));
			await writeFile(path.join(dir, 'b', 'x.bin'), data);
			// Bound the entire observation so a lost callback still reaches teardown.
			const deadline = performance.now() + 4500;
			await expect.poll(() => ({
				missingPaths: pair.missingPaths(),
				blockedOnce,
			}), { timeout: 3000 }).toEqual({ missingPaths: [], blockedOnce: true });
			// Wait past movePairMs (120ms) while destination lookup is still held: window must not settle prematurely.
			await new Promise((r) => setTimeout(r, 180));
			expect(await index.due(Date.now() + 1, 100)).toEqual([]);
			expect(mirror.drainLocalChanges()).toEqual([]);
			releaseLookup();
			await expect.poll(async () => (await index.due(Date.now() + 1, 100)).map((row) => row.kind),
				{ timeout: Math.max(1, deadline - performance.now()) }).toContain('move');
		} finally {
			releaseLookup();
			pair.dispose();
			await mirror.stop();
		}

		const due = await index.due(Date.now() + 1, 100);
		expect(due.map((r) => r.kind)).toEqual(['move']);
		expect(due[0].payload as { nodeId: number; newParentId: number }).toMatchObject({ nodeId: 1, newParentId: 100 });
		expect(mirror.drainLocalChanges()).toHaveLength(0);
	});

	it('stop() waits cleanly when an in-flight watch lookup is still blocked', async () => {
		await seedNode(index, { nodeId: 1, name: 'x.bin', parentId: null });
		await mkdir(path.join(dir, 'a'));
		await mkdir(path.join(dir, 'b'));
		const data = Buffer.from('stop-while-blocked');
		await writeFile(path.join(dir, 'a', 'x.bin'), data);
		const manifest = await hashFile(path.join(dir, 'a', 'x.bin'));
		await index.upsertMirror({
			nodeId: 1,
			spaceId: SPACE,
			relPath: 'a/x.bin',
			diskSha256: manifest.contentSha256,
			diskSize: manifest.size,
			diskMtimeMs: Date.now(),
			baseVersionId: 5,
			materializedOfVersion: null,
		});

		let markLookupStarted!: () => void;
		const lookupStarted = new Promise<void>((r) => {
			markLookupStarted = r;
		});
		let releaseLookup!: () => void;
		const lookupGate = new Promise<void>((r) => {
			releaseLookup = r;
		});
		const origFindByContent = index.findByContent.bind(index);
		let blockedOnce = false;
		index.findByContent = async (spaceId, sha256, size) => {
			if (!blockedOnce) {
				blockedOnce = true;
				markLookupStarted();
				await lookupGate;
			}
			return origFindByContent(spaceId, sha256, size);
		};

		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, movePairMs: 120 });
		await mirror.start();
		await rm(path.join(dir, 'a', 'x.bin'));
		await writeFile(path.join(dir, 'b', 'x.bin'), data);
		await lookupStarted;

		let stopResolved = false;
		const stopPromise = mirror.stop().then((paths) => {
			stopResolved = true;
			return paths;
		});
		await new Promise((r) => setTimeout(r, 40));
		expect(stopResolved).toBe(false);

		releaseLookup();
		await stopPromise;
		expect(stopResolved).toBe(true);
	});

	it('preserves the node for an atomic rename whose destination sorts before the source', async () => {
		await seedMirrorFile(index, dir, 1, 'z.bin', 'same bytes');
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, movePairMs: 400 });
		await mirror.start();
		try {
			await rename(path.join(dir, 'z.bin'), path.join(dir, 'a.bin'));
			await expect.poll(async () => ({
				outbound: (await index.due(Date.now() + 1, 100)).map(row => [row.kind, row.payload]),
				mirrorPath: (await index.getMirror(1))?.relPath,
			}), { timeout: 4500 }).toEqual({
				outbound: [['rename', { nodeId: 1, newName: 'a.bin' }]],
				mirrorPath: 'a.bin',
			});
			expect(mirror.drainLocalChanges()).toEqual([]);
		} finally {
			await mirror.stop();
		}
	});

	it.each(['copy-first', 'move-first'])('keeps duplicate destinations independent (%s)', async order => {
		await seedMirrorFile(index, dir, 1, 'source', 'same bytes');
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, movePairMs: 500 });
		await mirror.start();
		try {
			const copy = () => writeFile(path.join(dir, 'copy'), 'same bytes');
			if (order === 'copy-first') await copy();
			await rename(path.join(dir, 'source'), path.join(dir, 'moved'));
			if (order === 'move-first') await copy();
			const changes: LocalChange[] = [];
			await expect.poll(() => {
				changes.push(...mirror.drainLocalChanges());
				return changes.map(c => [c.kind, c.relPath]).sort();
			}, { timeout: 3500 }).toEqual([['delete', 'source'], ['upsert', 'copy'], ['upsert', 'moved']]);
			expect(await index.due(Date.now() + 1, 100)).toEqual([]);
			expect((await index.getMirror(1))?.relPath).toBe('source');
		} finally {
			await mirror.stop();
		}
	});

	it('keeps the original node separate when one of two matching destinations is edited inside the pairing window', async () => {
		await seedMirrorFile(index, dir, 1, 'source', 'same');
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, movePairMs: 1700 });
		await mirror.start();
		try {
			await writeFile(path.join(dir, 'copy'), 'same');
			await rename(path.join(dir, 'source'), path.join(dir, 'moved'));
			await writeFile(path.join(dir, 'marker'), 'unrelated');
			const changes: LocalChange[] = [];
			await expect.poll(() => {
				changes.push(...mirror.drainLocalChanges());
				return changes.some(c => c.relPath === 'marker');
			}, { timeout: 4500 }).toBe(true);
			await writeFile(path.join(dir, 'moved'), 'edited');
			await expect.poll(() => {
				changes.push(...mirror.drainLocalChanges());
				return changes.filter(c => c.relPath !== 'marker').map(c => [c.kind, c.relPath]).sort();
			}, { timeout: 4500 }).toEqual([['delete', 'source'], ['upsert', 'copy'], ['upsert', 'moved']]);
			expect(await index.due(Date.now() + 1, 100)).toEqual([]);
			expect((await index.getMirror(1))?.relPath).toBe('source');
		} finally {
			await mirror.stop();
		}
	}, 10_000);

	it('leaves a matching-content copy as one upsert when its source remains', async () => {
		await seedMirrorFile(index, dir, 1, 'source', 'retained');
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, movePairMs: 150 });
		await mirror.start();
		try {
			await writeFile(path.join(dir, 'copy'), 'retained');
			await expect.poll(() => mirror.drainLocalChanges(), { timeout: 4500 })
				.toEqual([{ kind: 'upsert', relPath: 'copy' }]);
			expect(await index.due(Date.now() + 1, 100)).toEqual([]);
			expect((await index.getMirror(1))?.relPath).toBe('source');
		} finally {
			await mirror.stop();
		}
	});

	it('preserves both identities when a tracked edit matches the content of a deleted file', async () => {
		await seedMirrorFile(index, dir, 1, 'removed', 'same');
		await seedMirrorFile(index, dir, 2, 'edited', 'previous');
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, movePairMs: 200 });
		await mirror.start();
		try {
			await rm(path.join(dir, 'removed'));
			await writeFile(path.join(dir, 'edited'), 'same');
			const changes: LocalChange[] = [];
			await expect.poll(() => {
				changes.push(...mirror.drainLocalChanges());
				return changes;
			}, { timeout: 3000 }).toEqual(expect.arrayContaining([
				{ kind: 'delete', relPath: 'removed' }, { kind: 'upsert', relPath: 'edited' },
			]));
			expect(await index.due(Date.now() + 1, 100)).toEqual([]);
			expect((await index.getMirror(1))?.relPath).toBe('removed');
			expect((await index.getMirror(2))?.relPath).toBe('edited');
		} finally {
			await mirror.stop();
		}
	});

	it('pairing window expiry -> a genuine delete (no matching create arrives)', async () => {
		await seedNode(index, { nodeId: 1, name: 'gone.bin' });
		const data = Buffer.from('will-be-deleted');
		await writeFile(path.join(dir, 'gone.bin'), data);
		const manifest = await hashFile(path.join(dir, 'gone.bin'));
		await index.upsertMirror({
			nodeId: 1,
			spaceId: SPACE,
			relPath: 'gone.bin',
			diskSha256: manifest.contentSha256,
			diskSize: manifest.size,
			diskMtimeMs: Date.now(),
			baseVersionId: 3,
			materializedOfVersion: null,
		});
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, movePairMs: 100 });
		await mirror.start();
		try {
			await rm(path.join(dir, 'gone.bin'));
			await new Promise((r) => setTimeout(r, 1200)); // settle + pairing window fully expires
		} finally {
			await mirror.stop();
		}
		const changes = mirror.drainLocalChanges();
		expect(changes).toEqual([{ kind: 'delete', relPath: 'gone.bin' }]);
	});

	it('putLocal adopts silently when identical content already sits at the destination', async () => {
		await seedNode(index, { nodeId: 1, name: 'dup.txt' });
		const data = Buffer.from('same-everywhere');
		await writeFile(path.join(dir, 'dup.txt'), data);
		const manifest = await hashFile(path.join(dir, 'dup.txt'));
		const http = fakeHttp({ contentRange: async () => data });
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http, index });

		await mirror.putLocal(1, { contentSha256: manifest.contentSha256, size: manifest.size, headVersionId: 9 });
		const issues = await index.issues(SPACE);
		expect(issues).toHaveLength(0);
		const written = await readFile(path.join(dir, 'dup.txt'));
		expect(written.equals(data)).toBe(true);
	});

	it('putLocal moves a conflicting pre-existing file aside (G4 dedupe) and records a name-collision issue', async () => {
		await seedNode(index, { nodeId: 1, name: 'dup2.txt' });
		await writeFile(path.join(dir, 'dup2.txt'), 'local-only-content');
		const remoteData = Buffer.from('remote-content-differs');
		const http = fakeHttp({ contentRange: async () => remoteData });
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http, index });

		const remoteManifest = await (async () => {
			const tmp = path.join(dir, '__oracle3.bin');
			await writeFile(tmp, remoteData);
			const m = await hashFile(tmp);
			await rm(tmp);
			return m;
		})();
		await mirror.putLocal(1, { contentSha256: remoteManifest.contentSha256, size: remoteManifest.size, headVersionId: 11 });

		const atOriginal = await readFile(path.join(dir, 'dup2.txt'));
		expect(atOriginal.equals(remoteData)).toBe(true);
		const sibling = await readFile(path.join(dir, 'dup2 -2.txt'));
		expect(sibling.toString()).toBe('local-only-content');
		const issues = await index.issues(SPACE);
		expect(issues.some((i) => i.code === 'name-collision')).toBe(true);
	});

	it('FS-invalid names are quarantined on win32, never mangled or written', async () => {
		await seedNode(index, { nodeId: 1, name: 'a:b?.txt' });
		const http = fakeHttp({ contentRange: async () => Buffer.from('x') });
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http, index, platform: 'win32' });
		await expect(mirror.putLocal(1, { contentSha256: SHA256_EMPTY, size: 0, headVersionId: 1 })).resolves.toBeUndefined();
		expect(await readdir(dir)).toEqual([]);
		expect(await index.issues(SPACE)).toMatchObject([{ code: 'invalid-name', relPath: 'a:b?.txt' }]);
	});

	it('exclusion/remote-delete safety: remove() keeps a dirty file and records unsynced-local-edit instead of deleting', async () => {
		await seedNode(index, { nodeId: 1, name: 'keep.txt' });
		await writeFile(path.join(dir, 'keep.txt'), 'synced-content');
		const manifest = await hashFile(path.join(dir, 'keep.txt'));
		await index.upsertMirror({
			nodeId: 1,
			spaceId: SPACE,
			relPath: 'keep.txt',
			diskSha256: manifest.contentSha256,
			diskSize: manifest.size,
			diskMtimeMs: Date.now(),
			baseVersionId: 2,
			materializedOfVersion: null,
		});
		// dirty it locally without going through the sync path
		await writeFile(path.join(dir, 'keep.txt'), 'edited-since-last-sync');
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
		await mirror.remove(1);
		const stillThere = await readFile(path.join(dir, 'keep.txt'));
		expect(stillThere.toString()).toBe('edited-since-last-sync');
		const issues = await index.issues(SPACE);
		expect(issues.some((i) => i.code === 'unsynced-local-edit')).toBe(true);
	});

	it('remove() deletes a clean (unedited) file with no issue', async () => {
		await seedNode(index, { nodeId: 1, name: 'clean.txt' });
		await writeFile(path.join(dir, 'clean.txt'), 'synced');
		const manifest = await hashFile(path.join(dir, 'clean.txt'));
		await index.upsertMirror({
			nodeId: 1,
			spaceId: SPACE,
			relPath: 'clean.txt',
			diskSha256: manifest.contentSha256,
			diskSize: manifest.size,
			diskMtimeMs: Date.now(),
			baseVersionId: 2,
			materializedOfVersion: null,
		});
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
		await mirror.remove(1);
		await expect(readFile(path.join(dir, 'clean.txt'))).rejects.toThrow();
	});

	it('ACL revoke purges clean bytes but moves dirty/pending bytes into the watcher-ignored quarantine', async () => {
		for (const [nodeId, relPath, content] of [[1, 'clean-revoke.txt', 'clean'], [2, 'dirty-revoke.txt', 'before']] as const) {
			await seedNode(index, { nodeId, name: relPath });
			await writeFile(path.join(dir, relPath), content);
			const m = await hashFile(path.join(dir, relPath));
			await index.upsertMirror({
				nodeId, spaceId: SPACE, relPath, diskSha256: m.contentSha256, diskSize: m.size,
				diskMtimeMs: Date.now(), baseVersionId: 2, materializedOfVersion: null,
			});
		}
		await writeFile(path.join(dir, 'dirty-revoke.txt'), 'unsynced local edit');
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, now: () => 99 });

		await expect(mirror.revoke(1, false)).resolves.toBe('purged');
		await expect(readFile(path.join(dir, 'clean-revoke.txt'))).rejects.toThrow();
		await expect(mirror.revoke(2, true)).resolves.toBe('quarantined');
		await expect(readFile(path.join(dir, 'dirty-revoke.txt'))).rejects.toThrow();
		const quarantined = await readdir(path.join(dir, '.setjoin-quarantine'));
		expect(quarantined).toHaveLength(1);
		expect((await readFile(path.join(dir, '.setjoin-quarantine', quarantined[0]))).toString()).toBe('unsynced local edit');
	});

	it('ACL revoke reports a deterministic busy outcome and leaves the cursor-retryable file in place', async () => {
		await seedNode(index, { nodeId: 1, name: 'busy.txt' });
		await writeFile(path.join(dir, 'busy.txt'), 'synced');
		const m = await hashFile(path.join(dir, 'busy.txt'));
		await index.upsertMirror({
			nodeId: 1, spaceId: SPACE, relPath: 'busy.txt', diskSha256: m.contentSha256,
			diskSize: m.size, diskMtimeMs: Date.now(), baseVersionId: 2, materializedOfVersion: null,
		});
		const busy = Object.assign(new Error('file is open'), { code: 'EBUSY' });
		const mirror = new FolderMirror({
			root: dir, spaceId: SPACE, http: fakeHttp(), index,
			removeFn: async () => { throw busy; },
		});

		await expect(mirror.revoke(1, false)).resolves.toBe('busy');
		expect((await readFile(path.join(dir, 'busy.txt'))).toString()).toBe('synced');
		expect((await index.issues(SPACE)).some((issue) => issue.code === 'revocation-busy')).toBe(true);
	});

	it('rejects slash and Windows-backslash traversal at every revoke path sink', async () => {
		const sentinel = path.join(path.dirname(dir), `${path.basename(dir)}-sentinel.txt`);
		await writeFile(sentinel, 'must survive');
		try {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, platform: 'win32' });
			await expect(mirror.revokePath(`../${path.basename(sentinel)}`, false)).rejects.toThrow('unsafe Drive mirror path');
			await expect(mirror.revokePath(`..\\${path.basename(sentinel)}`, false)).rejects.toThrow('unsafe Drive mirror path');

			await seedNode(index, { nodeId: 77, name: `..\\${path.basename(sentinel)}` });
			await index.upsertMirror({
				nodeId: 77, spaceId: SPACE, relPath: `..\\${path.basename(sentinel)}`,
				diskSha256: '0'.repeat(64), diskSize: 12, diskMtimeMs: Date.now(),
				baseVersionId: 1, materializedOfVersion: null,
			});
			await expect(mirror.revoke(77, false)).rejects.toThrow('unsafe Drive mirror path');
			expect((await readFile(sentinel)).toString()).toBe('must survive');
		} finally {
			await rm(sentinel, { force: true });
		}
	});

	it.each([undefined, null, '', 'ACL', 'legacy', 'shadow', true])(
		'rejects chunk probes and both upload paths before any I/O with ACL mode %j', async (mode) => {
			const http = fakeHttp({ headChunk: vi.fn(), pushChunk: vi.fn() });
			const lookup = vi.spyOn(index, 'getMirror');
			const mirror = new FolderMirror({
				root: dir, spaceId: SPACE, http, index, aclMode: mode as 'acl' | undefined,
			});
			const chunks = [{ sha256: 'a'.repeat(64), size: 1 }];
			await expect(mirror.hasChunk(chunks[0].sha256)).rejects.toThrow('upload ACL mode');
			await expect(mirror.pushMissingChunks(1, chunks)).rejects.toThrow('upload ACL mode');
			await expect(mirror.pushMissingChunksAtPath('absent.txt', chunks)).rejects.toThrow('upload ACL mode');
			expect(lookup).not.toHaveBeenCalled();
			expect(http.headChunk).not.toHaveBeenCalled();
			expect(http.pushChunk).not.toHaveBeenCalled();
		},
	);

	it('P4 Task 17: readManifestAtPath/pushMissingChunksAtPath/removeAtPath are the relPath-keyed branch-sibling verbs', async () => {
		const siblingRel = 'Report (branch budget-redo).xlsx';
		await writeFile(path.join(dir, siblingRel), 'branch content');
		const pushed: { sha256: string; bytes: Uint8Array }[] = [];
		const mirror = new FolderMirror({
			root: dir,
			spaceId: SPACE,
			aclMode: 'acl',
			http: fakeHttp({ pushChunk: async (_space, sha256, bytes) => void pushed.push({ sha256, bytes }) }),
			index,
		});

		// readManifestAtPath hashes whatever is on disk at the exact relPath --
		// no nodeId/dc_mirror resolution (a branch sibling has no node_id of
		// its own).
		const manifest = await mirror.readManifestAtPath(siblingRel);
		expect(manifest?.contentSha256).toBeTruthy();
		expect(await mirror.readManifestAtPath('nope.xlsx')).toBeNull();

		await mirror.pushMissingChunksAtPath(siblingRel, manifest!.chunks);
		expect(pushed).toHaveLength(manifest!.chunks.length);

		await mirror.removeAtPath(siblingRel);
		await expect(readFile(path.join(dir, siblingRel))).rejects.toThrow();
		// Unconditional -- removing an already-gone path never throws.
		await expect(mirror.removeAtPath(siblingRel)).resolves.toBeUndefined();
	});

	it('spec ContentStore conformance: FolderMirror satisfies MirrorContentStore at compile time', async () => {
		const mirror = new FolderMirror({ root: dir, spaceId: SPACE, aclMode: 'acl', http: fakeHttp(), index });
		await expect(mirror.fetchChunk({ sha256: 'x', size: 1 }, 'http://x', 'tok')).rejects.toThrow();
		await expect(mirror.pushChunk({ sha256: 'x', size: 1 }, 'http://x', 'tok')).rejects.toThrow();
		expect(await mirror.hasChunk('deadbeef')).toBe(false);
	});

	// ── symlink confinement (ER5 occ_c0c3c6448af08564b1002cd7) ─────────────
	// A parent-directory symlink planted INSIDE the mirror root must not steer
	// mirror writes outside the root. absPath's lexical checks cannot see it;
	// the realpath confinement must refuse before any byte is written.

	describe('parent-directory symlink confinement', () => {
		let outside: string;
		let data: Buffer;
		let manifest: Awaited<ReturnType<typeof hashFile>>;

		beforeEach(async () => {
			outside = await mkdtemp(path.join(tmpdir(), 'drive-mirror-out-'));
			data = Buffer.from('exfiltration target');
			const oracle = path.join(outside, '__oracle.bin');
			await writeFile(oracle, data);
			manifest = await hashFile(oracle);
			await rm(oracle);
		});
		afterEach(async () => {
			await rm(outside, { recursive: true, force: true });
		});

		async function plantEscapeLink(name = 'link'): Promise<void> {
			await symlink(outside, path.join(dir, name), 'dir');
		}

		it('refuses a download whose parent is a symlink out of the root and writes nothing outside', async () => {
			await plantEscapeLink();
			const http = fakeHttp({ contentRange: async (_v, start, endIncl) => data.subarray(start, endIncl + 1) });
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http, index });

			await expect(
				mirror.materializeVersion(9, 'link/evil.txt', manifest.contentSha256, manifest.size)
			).rejects.toThrow(/escapes the root through a parent symlink/);

			// Nothing landed outside the root — neither the payload nor the
			// download temp file, and the escape directory was never created.
			await expect(readFile(path.join(outside, 'evil.txt'))).rejects.toThrow();
			expect(readdirSync(outside)).toEqual([]);
			expect(existsSync(path.join(dir, 'link', 'evil.txt'))).toBe(false);
		});

		it('refuses a deep NEW path under a symlinked parent before creating any directory outside', async () => {
			await plantEscapeLink();
			const http = fakeHttp({ contentRange: async (_v, start, endIncl) => data.subarray(start, endIncl + 1) });
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http, index });

			await expect(
				mirror.materializeVersion(9, 'link/newdir/f.bin', manifest.contentSha256, manifest.size)
			).rejects.toThrow(/escapes the root through a parent symlink/);
			expect(existsSync(path.join(outside, 'newdir'))).toBe(false);
		});

		it('refuses a symlinked MIDDLE component escaping the root', async () => {
			await mkdir(path.join(dir, 'keep'));
			await symlink(outside, path.join(dir, 'keep', 'out'), 'dir');
			const http = fakeHttp({ contentRange: async (_v, start, endIncl) => data.subarray(start, endIncl + 1) });
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http, index });

			await expect(
				mirror.materializeVersion(9, 'keep/out/x.txt', manifest.contentSha256, manifest.size)
			).rejects.toThrow(/escapes the root through a parent symlink/);
			await expect(readFile(path.join(outside, 'x.txt'))).rejects.toThrow();
		});

		it('a symlink pointing INSIDE the root still materializes into its real target', async () => {
			// Confinement refuses ESCAPES, not symlinked layouts per se: an
			// in-root alias directory is a legal local arrangement (and macOS
			// /tmp → /private/tmp ancestor layouts must keep working — the
			// existing suites already run through one).
			await mkdir(path.join(dir, 'sub'));
			await symlink(path.join(dir, 'sub'), path.join(dir, 'alias'), 'dir');
			const http = fakeHttp({ contentRange: async (_v, start, endIncl) => data.subarray(start, endIncl + 1) });
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http, index });

			await mirror.materializeVersion(9, 'alias/ok.txt', manifest.contentSha256, manifest.size);
			const written = await readFile(path.join(dir, 'sub', 'ok.txt'));
			expect(written.equals(data)).toBe(true);
		});

		it('removing a symlinked entry unlinks the link, never the target file', async () => {
			// The final path component is deliberately NOT symlink-resolved:
			// revocation must remove the in-root link, not follow it to the
			// outside file it points at.
			const target = path.join(outside, 'precious.txt');
			await writeFile(target, data);
			await symlink(target, path.join(dir, 'entry'));
			const m = await hashFile(target);
			const st = await stat(target);
			await index.upsertMirror({
				nodeId: 7,
				spaceId: SPACE,
				relPath: 'entry',
				diskSha256: m.contentSha256,
				diskSize: m.size,
				diskMtimeMs: st.mtimeMs,
				baseVersionId: null,
				materializedOfVersion: null,
			});
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });

			await expect(mirror.revoke(7, false)).resolves.toBe('purged');
			expect(existsSync(path.join(dir, 'entry'))).toBe(false);
			// The target survives byte-for-byte.
			expect((await readFile(target)).equals(data)).toBe(true);
		});
	});

	describe('collision-safe moves and stale delete suppression', () => {
		it('moveLocalExclusive returns dest-exists without overwriting existing destination (including case variants)', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await writeFile(path.join(dir, 'src.txt'), 'new bytes');
			await writeFile(path.join(dir, 'Dest.txt'), 'existing bytes');

			expect(await mirror.moveLocalExclusive('src.txt', 'dest.txt')).toBe('dest-exists');
			expect(await readFile(path.join(dir, 'src.txt'), 'utf8')).toBe('new bytes');
			expect(await readFile(path.join(dir, 'Dest.txt'), 'utf8')).toBe('existing bytes');

			expect(await mirror.moveLocalExclusive('missing.txt', 'free.txt')).toBe('source-missing');
			expect(await mirror.moveLocalExclusive('src.txt', 'free.txt')).toBe('moved');
			expect(existsSync(path.join(dir, 'src.txt'))).toBe(false);
			expect(await readFile(path.join(dir, 'free.txt'), 'utf8')).toBe('new bytes');
		});

		it('moveLocal preserves an occupying local file at the destination instead of overwriting it', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await writeFile(path.join(dir, 'remote-old.txt'), 'remote bytes');
			await writeFile(path.join(dir, 'target.txt'), 'local bytes');

			await mirror.moveLocal(9, 'remote-old.txt', 'target.txt');

			expect(await readFile(path.join(dir, 'target.txt'), 'utf8')).toBe('remote bytes');
			expect(await readFile(path.join(dir, 'target -2.txt'), 'utf8')).toBe('local bytes');
			expect((await index.issues(SPACE)).map((i) => i.code)).toContain('name-collision');
		});

		it('consumeLocalChanges drops a stale queued delete when the path exists on disk again', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			(mirror as unknown as { push: (c: LocalChange) => void }).push({ kind: 'delete', relPath: 'repopulated.txt' });
			await writeFile(path.join(dir, 'repopulated.txt'), 'remote file arrived');

			const seen: LocalChange[] = [];
			const accepted = await mirror.consumeLocalChanges(async (c) => { seen.push(c); });

			expect(seen).toEqual([]);
			expect(accepted).toEqual([]);
		});

		it('moveLocal still renames folders and aborts without overwrite when destination is an existing folder', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await mkdir(path.join(dir, 'folder-a'));
			await writeFile(path.join(dir, 'folder-a', 'note.txt'), 'inside');
			await mirror.moveLocal(10, 'folder-a', 'folder-b');
			expect(existsSync(path.join(dir, 'folder-a'))).toBe(false);
			expect(await readFile(path.join(dir, 'folder-b', 'note.txt'), 'utf8')).toBe('inside');

			await writeFile(path.join(dir, 'incoming.txt'), 'incoming');
			expect(await mirror.moveLocal(11, 'incoming.txt', 'folder-b')).toBe('blocked');
			expect(await readFile(path.join(dir, 'incoming.txt'), 'utf8')).toBe('incoming');
			expect(await readFile(path.join(dir, 'folder-b', 'note.txt'), 'utf8')).toBe('inside');
		});

		it('moveLocalExclusive fails cleanly on EBUSY rename without leaving stray hardlinks or temps', async () => {
			const ebusyRename = async () => {
				const err = new Error('EBUSY') as NodeJS.ErrnoException;
				err.code = 'EBUSY';
				throw err;
			};
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, renameFn: ebusyRename });
			await writeFile(path.join(dir, 'locked.xlsx'), 'open in excel');

			await expect(mirror.moveLocalExclusive('locked.xlsx', 'locked (conflict d 2026-07-09).xlsx')).rejects.toThrow('EBUSY');
			expect(readdirSync(dir)).toEqual(['locked.xlsx']);
			expect(await readFile(path.join(dir, 'locked.xlsx'), 'utf8')).toBe('open in excel');
		});

		it('moveLocal preserves a case-variant occupant on case-sensitive filesystems without stalling', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await writeFile(path.join(dir, 'old.txt'), 'incoming bytes');
			await writeFile(path.join(dir, 'Target.txt'), 'existing mixed-case bytes');

			await mirror.moveLocal(12, 'old.txt', 'target.txt');

			expect(await readFile(path.join(dir, 'target.txt'), 'utf8')).toBe('incoming bytes');
			expect(await readFile(path.join(dir, 'Target -2.txt'), 'utf8')).toBe('existing mixed-case bytes');
			expect((await index.issues(SPACE)).map((i) => i.code)).toContain('name-collision');
		});

		it('moveLocalExclusive restores cleanly without ENAMETOOLONG when 255-byte source is recreated mid-move', async () => {
			const longName = `${'a'.repeat(251)}.txt`;
			const destName = 'occupied.txt';
			await writeFile(path.join(dir, longName), 'captured bytes');
			let injectedRace = false;
			const racingRename = async (oldAbs: string, newAbs: string) => {
				await rename(oldAbs, newAbs);
				if (!injectedRace) {
					injectedRace = true;
					await writeFile(path.join(dir, longName), 'new editor save');
					await writeFile(path.join(dir, destName), 'competing dest');
				}
			};
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, renameFn: racingRename });
			// Allow existsCI pre-check to pass before racingRename populates destName:
			const origExists = mirror.existsCI.bind(mirror);
			mirror.existsCI = (rel) => (rel === destName && !injectedRace ? false : origExists(rel));

			const result = await mirror.moveLocalExclusive(longName, destName);
			expect(await readFile(path.join(dir, longName), 'utf8')).toBe('new editor save');
			expect(await readFile(path.join(dir, destName), 'utf8')).toBe('competing dest');
			const entries = readdirSync(dir).filter((e) => !e.startsWith('.setjoin-tmp-'));
			expect(entries).toHaveLength(3);
			const restoredSibling = entries.find((e) => e !== longName && e !== destName)!;
			expect(result).toEqual({ kind: 'dest-exists', preservedRelPath: restoredSibling });
			expect(Buffer.byteLength(restoredSibling, 'utf8')).toBeLessThanOrEqual(255);
			expect(await readFile(path.join(dir, restoredSibling), 'utf8')).toBe('captured bytes');
		});

		it('revokePath and moveLocal stay within 255 UTF-8 bytes when quarantining or preserving a max-length file', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			const maxName = `${'a'.repeat(251)}.txt`;
			await writeFile(path.join(dir, 'incoming.txt'), 'remote bytes');
			await writeFile(path.join(dir, maxName), 'occupant bytes');

			await mirror.moveLocal(14, 'incoming.txt', maxName);
			expect(await readFile(path.join(dir, maxName), 'utf8')).toBe('remote bytes');
			const preserved = readdirSync(dir).find((e) => e !== maxName && !e.startsWith('.setjoin-'));
			expect(preserved).toBeDefined();
			expect(Buffer.byteLength(preserved!, 'utf8')).toBeLessThanOrEqual(255);
			expect(await readFile(path.join(dir, preserved!), 'utf8')).toBe('occupant bytes');

			expect(await mirror.revokePath(maxName, true)).toBe('quarantined');
			const qFiles = readdirSync(path.join(dir, '.setjoin-quarantine'));
			expect(qFiles).toHaveLength(1);
			expect(Buffer.byteLength(qFiles[0], 'utf8')).toBeLessThanOrEqual(255);
			expect(await readFile(path.join(dir, '.setjoin-quarantine', qFiles[0]), 'utf8')).toBe('remote bytes');
		});

		it('suppresses the self-move watcher delete echo even before a remote file materializes at the old path', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await writeFile(path.join(dir, 'vacant.txt'), 'local');
			expect(await mirror.moveLocalExclusive('vacant.txt', 'vacant (conflict d 2026-07-09).txt')).toBe('moved');

			// Simulate watcher firing a delete echo while vacant.txt is still unmaterialized on disk.
			await (mirror as unknown as { handleWatchEvent: (c: LocalChange) => Promise<void> })
				.handleWatchEvent({ kind: 'delete', relPath: 'vacant.txt' });
			expect(mirror.drainLocalChanges()).toEqual([]);

			// A real subsequent deletion after the echo window is not suppressed.
			await (mirror as unknown as { handleWatchEvent: (c: LocalChange) => Promise<void> })
				.handleWatchEvent({ kind: 'delete', relPath: 'vacant.txt' });
			expect(mirror.drainLocalChanges()).toEqual([{ kind: 'delete', relPath: 'vacant.txt' }]);
		});

		it('placeExclusive rejects ENOTSUP without overwriting a concurrent save and preserves bytes in quarantine', async () => {
			await writeFile(path.join(dir, 'src.txt'), 'original bytes');
			let injectedConcurrent = false;
			const mirror = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async () => {
					if (!injectedConcurrent) {
						injectedConcurrent = true;
						await writeFile(path.join(dir, 'src.txt'), 'concurrent edit');
					}
					const err = new Error('operation not supported') as NodeJS.ErrnoException;
					err.code = 'ENOTSUP';
					throw err;
				},
			});

			await expect(mirror.moveLocalExclusive('src.txt', 'dest.txt')).rejects.toThrow('operation not supported');
			const entries = readdirSync(dir);
			expect(entries).not.toContain('dest.txt');
			expect(entries.some((e) => e.startsWith('.setjoin-tmp-'))).toBe(false);
			expect(await readFile(path.join(dir, 'src.txt'), 'utf8')).toBe('concurrent edit');
			const qFiles = readdirSync(path.join(dir, '.setjoin-quarantine'));
			expect(qFiles).toHaveLength(1);
			expect(await readFile(path.join(dir, '.setjoin-quarantine', qFiles[0]), 'utf8')).toBe('original bytes');
			expect((await index.issues(SPACE)).map((i) => i.code)).toContain('transfer-failed');
		});

		it('placeExclusive stages a fresh inode on EMLINK and cleans up EXDEV staging temp on ENOSPC without partial dest', async () => {
			await writeFile(path.join(dir, 'emlink.txt'), 'emlink bytes');
			let firstLink = true;
			const emlinkMirror = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					if (firstLink) {
						firstLink = false;
						const err = new Error('EMLINK') as NodeJS.ErrnoException;
						err.code = 'EMLINK';
						throw err;
					}
					await link(a, b);
				},
			});
			expect(await emlinkMirror.moveLocalExclusive('emlink.txt', 'emlink-moved.txt')).toBe('moved');
			expect(await readFile(path.join(dir, 'emlink-moved.txt'), 'utf8')).toBe('emlink bytes');

			await writeFile(path.join(dir, 'cross.txt'), 'cross-dev bytes');
			let call = 0;
			const exdevMirror = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					if (path.basename(b) === 'dest.txt') {
						call++;
						const err = new Error(call === 1 ? 'EXDEV' : 'ENOSPC') as NodeJS.ErrnoException;
						err.code = call === 1 ? 'EXDEV' : 'ENOSPC';
						throw err;
					}
					await link(a, b);
				},
			});

			await expect(exdevMirror.moveLocalExclusive('cross.txt', 'dest.txt')).rejects.toThrow('ENOSPC');
			expect(readdirSync(dir).sort()).toEqual(['cross.txt', 'emlink-moved.txt']);
			expect(await readFile(path.join(dir, 'cross.txt'), 'utf8')).toBe('cross-dev bytes');
		});

		it('moveLocal preserves files in quarantine on hardlink-refusing filesystems instead of racy rename over concurrent saves', async () => {
			await writeFile(path.join(dir, 'old.txt'), 'remote renamed bytes');
			const mirror = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async () => {
					const err = new Error('ENOTSUP') as NodeJS.ErrnoException;
					err.code = 'ENOTSUP';
					throw err;
				},
			});

			expect(await mirror.moveLocal(15, 'old.txt', 'dest.txt')).toBe('blocked');
			expect(readdirSync(dir).filter((e) => !e.startsWith('.setjoin-'))).toEqual([]);
			const q1 = readdirSync(path.join(dir, '.setjoin-quarantine'));
			expect(q1).toHaveLength(1);
			expect(await readFile(path.join(dir, '.setjoin-quarantine', q1[0]), 'utf8')).toBe('remote renamed bytes');
			const issues = await index.issues(SPACE);
			expect(issues.map((i) => i.code)).toEqual(['transfer-failed']);
			expect(issues[0].detail).toContain(q1[0]);
		});

		it('self-move delete marker is cleared on external upsert so a later genuine delete is observed', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await writeFile(path.join(dir, 'recreated.txt'), 'v1');
			expect(await mirror.moveLocalExclusive('recreated.txt', 'recreated (conflict d 2026-07-09).txt')).toBe('moved');

			// External recreation at the same path coalesces the self-move echo.
			await writeFile(path.join(dir, 'recreated.txt'), 'v2');
			await (mirror as unknown as { handleWatchEvent: (c: LocalChange) => Promise<void> })
				.handleWatchEvent({ kind: 'upsert', relPath: 'recreated.txt' });
			expect(mirror.drainLocalChanges()).toEqual([{ kind: 'upsert', relPath: 'recreated.txt' }]);

			// A subsequent delete of v2 must NOT be swallowed by the stale self-move marker.
			await rm(path.join(dir, 'recreated.txt'));
			await (mirror as unknown as { handleWatchEvent: (c: LocalChange) => Promise<void> })
				.handleWatchEvent({ kind: 'delete', relPath: 'recreated.txt' });
			expect(mirror.drainLocalChanges()).toEqual([{ kind: 'delete', relPath: 'recreated.txt' }]);
		});

		it('placeExclusive distinguishes missing destination parent ENOENT from vanished source', async () => {
			await writeFile(path.join(dir, 'src.txt'), 'local bytes');
			let injected = false;
			const mirror = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					if (path.basename(b) === 'missing-parent-dest.txt') {
						if (!injected) {
							injected = true;
							await writeFile(path.join(dir, 'src.txt'), 'new save');
						}
						const err = new Error('ENOENT dest parent') as NodeJS.ErrnoException;
						err.code = 'ENOENT';
						throw err;
					}
					await link(a, b);
				},
			});

			let caught: unknown;
			try {
				await mirror.moveLocalExclusive('src.txt', 'missing-parent-dest.txt');
			} catch (e) {
				caught = e;
			}
			expect((caught as { code?: string; rollback?: { kind: string; relPath: string } }).code).toBe('ENOENT');
			expect((caught as { rollback?: { kind: string; relPath: string } }).rollback).toEqual({
				kind: 'restored-sibling',
				relPath: 'src -2.txt',
			});
			expect(await readFile(path.join(dir, 'src -2.txt'), 'utf8')).toBe('local bytes');
		});

		it('recoverInterruptedMoves restores crashed move captures on replayStoppedChanges without losing concurrent saves', async () => {
			const m1 = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			const id1 = '11111111-1111-4111-8111-111111111111';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id1}`), 'crashed bytes');
			await writeFile(path.join(dir, `.setjoin-tmp-meta-${id1}.json`), JSON.stringify({ oldRelPath: 'crashed.txt', newRelPath: 'crashed (conflict d 2026-07-09).txt' }));

			const id2 = '22222222-2222-4222-8222-222222222222';
			await writeFile(path.join(dir, 'recreated.txt'), 'concurrent bytes');
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id2}`), 'captured bytes');
			await writeFile(path.join(dir, `.setjoin-tmp-meta-${id2}.json`), JSON.stringify({ oldRelPath: 'recreated.txt', newRelPath: 'recreated (conflict d 2026-07-09).txt' }));

			const id3 = '33333333-3333-4333-8333-333333333333';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id3}`), 'already linked bytes');
			await link(path.join(dir, `.setjoin-tmp-mv-${id3}`), path.join(dir, 'linked.txt'));
			await writeFile(path.join(dir, `.setjoin-tmp-meta-${id3}.json`), JSON.stringify({ oldRelPath: 'orig.txt', newRelPath: 'linked.txt' }));

			const intaken: LocalChange[] = [];
			await m1.replayStoppedChanges({ serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir }, async (c) => { intaken.push(c); });

			expect(intaken).toEqual(
				expect.arrayContaining([
					{ kind: 'upsert', relPath: 'crashed.txt' },
					{ kind: 'upsert', relPath: 'recreated -2.txt' },
					{ kind: 'upsert', relPath: 'linked.txt' },
				]),
			);
			expect(await readFile(path.join(dir, 'crashed.txt'), 'utf8')).toBe('crashed bytes');
			expect(await readFile(path.join(dir, 'recreated.txt'), 'utf8')).toBe('concurrent bytes');
			expect(await readFile(path.join(dir, 'recreated -2.txt'), 'utf8')).toBe('captured bytes');
			expect(await readFile(path.join(dir, 'linked.txt'), 'utf8')).toBe('already linked bytes');
			expect(readdirSync(dir).some((e) => e.startsWith('.setjoin-tmp-'))).toBe(false);
		});

		it('recoverInterruptedMoves is idempotent when a previous rollback already linked oldAbs or sibling before unlink', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			const id1 = '44444444-4444-4444-8444-444444444444';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id1}`), 'rollback orig');
			await link(path.join(dir, `.setjoin-tmp-mv-${id1}`), path.join(dir, 'already-back.txt'));
			await writeFile(path.join(dir, `.setjoin-tmp-meta-${id1}.json`), JSON.stringify({ oldRelPath: 'already-back.txt', newRelPath: 'already-back (conflict d 2026-07-09).txt' }));

			const id2 = '55555555-5555-4555-8555-555555555555';
			await writeFile(path.join(dir, 'sib-orig.txt'), 'concurrent edit');
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id2}`), 'rollback sib');
			await link(path.join(dir, `.setjoin-tmp-mv-${id2}`), path.join(dir, 'sib-orig -2.txt'));
			await writeFile(path.join(dir, `.setjoin-tmp-meta-${id2}.json`), JSON.stringify({ oldRelPath: 'sib-orig.txt', newRelPath: 'sib-orig (conflict d 2026-07-09).txt' }));

			const intaken: LocalChange[] = [];
			await mirror.replayStoppedChanges({ serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir }, async (c) => { intaken.push(c); });

			expect(intaken).toEqual(
				expect.arrayContaining([
					{ kind: 'upsert', relPath: 'already-back.txt' },
					{ kind: 'upsert', relPath: 'sib-orig -2.txt' },
				]),
			);
			expect(readdirSync(dir).sort()).toEqual(['already-back.txt', 'sib-orig -2.txt', 'sib-orig.txt']);
		});

		it('recoverInterruptedMoves honors recorded attemptedRelPaths (even -21 with orig freed) and ignores unpinned stale staged inodes', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			// 1) Rollback placed at -21 while orig & -2..-20 were later freed before restart:
			const id1 = '66666666-6666-4666-8666-666666666666';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id1}`), 'linked at -21');
			await link(path.join(dir, `.setjoin-tmp-mv-${id1}`), path.join(dir, 'free-orig -21.txt'));
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${id1}.json`),
				JSON.stringify({
					oldRelPath: 'free-orig.txt',
					newRelPath: 'free-orig (conflict d 2026-07-09).txt',
					attemptedRelPaths: ['free-orig (conflict d 2026-07-09).txt', 'free-orig.txt', 'free-orig -21.txt'],
					stagedTargets: [],
				}),
			);

			// 2) EMLINK/EXDEV pinned staging file matches staged-dest.txt deterministically:
			const id2 = '77777777-7777-4777-8777-777777777777';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id2}`), 'emlink bytes');
			await writeFile(path.join(dir, `.setjoin-tmp-cp-${id2}`), 'emlink bytes');
			await link(path.join(dir, `.setjoin-tmp-cp-${id2}`), path.join(dir, 'staged-dest.txt'));
			const stagedSt = await stat(path.join(dir, 'staged-dest.txt'));
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${id2}.json`),
				JSON.stringify({
					oldRelPath: 'emlink-orig.txt',
					newRelPath: 'staged-dest.txt',
					attemptedRelPaths: ['staged-dest.txt', 'emlink-orig.txt'],
					stagedTargets: [{ destRelPath: 'staged-dest.txt', destTmpRel: `.setjoin-tmp-cp-${id2}`, dev: stagedSt.dev, ino: stagedSt.ino }],
				}),
			);

			// 3) Stale unpinned inode (staging temp already gone) must NOT trick recovery into discarding mv:
			const id3 = '88888888-8888-4888-8888-888888888888';
			await writeFile(path.join(dir, 'unrelated-reused.txt'), 'new user file');
			const reusedSt = await stat(path.join(dir, 'unrelated-reused.txt'));
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id3}`), 'real captured bytes');
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${id3}.json`),
				JSON.stringify({
					oldRelPath: 'captured-orig.txt',
					newRelPath: 'unrelated-reused.txt',
					attemptedRelPaths: ['unrelated-reused.txt', 'captured-orig.txt'],
					stagedTargets: [{ destRelPath: 'unrelated-reused.txt', destTmpRel: '.setjoin-tmp-cp-already-gone', dev: reusedSt.dev, ino: reusedSt.ino }],
				}),
			);

			const intaken: LocalChange[] = [];
			await mirror.replayStoppedChanges({ serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir }, async (c) => { intaken.push(c); });

			expect(intaken).toEqual(
				expect.arrayContaining([
					{ kind: 'upsert', relPath: 'free-orig -21.txt' },
					{ kind: 'upsert', relPath: 'staged-dest.txt' },
					{ kind: 'upsert', relPath: 'captured-orig.txt' },
				]),
			);
			expect(await readFile(path.join(dir, 'captured-orig.txt'), 'utf8')).toBe('real captured bytes');
			expect(await readFile(path.join(dir, 'unrelated-reused.txt'), 'utf8')).toBe('new user file');
			expect(readdirSync(dir).sort()).toEqual(['captured-orig.txt', 'free-orig -21.txt', 'staged-dest.txt', 'unrelated-reused.txt']);
		});

		it('moveLocal returns source-missing when source is absent and rethrows folder ENOENT if source still exists', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			expect(await mirror.moveLocal(17, 'gone.txt', 'dest.txt')).toBe('source-missing');
			expect(readdirSync(dir)).toEqual([]);

			await mkdir(path.join(dir, 'still-here'));
			const throwingMirror = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				renameFn: async () => {
					const err = new Error('ENOENT dest parent vanished') as NodeJS.ErrnoException;
					err.code = 'ENOENT';
					throw err;
				},
			});
			await expect(throwingMirror.moveLocal(18, 'still-here', 'missing-parent/dest-dir')).rejects.toThrow('ENOENT dest parent vanished');
			expect(existsSync(path.join(dir, 'still-here'))).toBe(true);
		});

		it('recoverInterruptedMoves handles cross-dir EXDEV pins, legacy -2 with freed orig, and ignores forged destTmpRel', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			// 1) Cross-directory EXDEV pin: root capture placed into sub/moved.txt with sub/.setjoin-tmp-cp-*:
			await mkdir(path.join(dir, 'sub'));
			const id1 = '99999999-9999-4999-8999-999999999999';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id1}`), 'cross-dir bytes');
			await writeFile(path.join(dir, 'sub', `.setjoin-tmp-cp-${id1}`), 'cross-dir bytes');
			await link(path.join(dir, 'sub', `.setjoin-tmp-cp-${id1}`), path.join(dir, 'sub', 'moved.txt'));
			const subSt = await stat(path.join(dir, 'sub', 'moved.txt'));
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${id1}.json`),
				JSON.stringify({
					oldRelPath: 'cross-orig.txt',
					newRelPath: 'sub/moved.txt',
					attemptedRelPaths: ['sub/moved.txt', 'cross-orig.txt'],
					stagedTargets: [{ destRelPath: 'sub/moved.txt', destTmpRel: `sub/.setjoin-tmp-cp-${id1}`, dev: subSt.dev, ino: subSt.ino }],
				}),
			);

			// 2) Legacy metadata without attemptedRelPaths where legacy -2 exists AND original slot became free:
			const id2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id2}`), 'legacy bytes');
			await link(path.join(dir, `.setjoin-tmp-mv-${id2}`), path.join(dir, 'legacy -2.txt'));
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${id2}.json`),
				JSON.stringify({ oldRelPath: 'legacy.txt', newRelPath: 'legacy (conflict d 2026-07-09).txt' }),
			);

			// 3) Forged/invalid destTmpRel pointing to a user file must NEVER be unlinked by cleanup:
			await writeFile(path.join(dir, 'important.txt'), 'do not touch');
			const impSt = await stat(path.join(dir, 'important.txt'));
			const id3 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id3}`), 'other bytes');
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${id3}.json`),
				JSON.stringify({
					oldRelPath: 'forged-src.txt',
					newRelPath: 'forged-src (conflict d 2026-07-09).txt',
					attemptedRelPaths: ['forged-src.txt'],
					stagedTargets: [{ destRelPath: 'forged-src.txt', destTmpRel: 'important.txt', dev: impSt.dev, ino: impSt.ino }],
				}),
			);

			const intaken: LocalChange[] = [];
			await mirror.replayStoppedChanges({ serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir }, async (c) => { intaken.push(c); });

			expect(intaken).toEqual(
				expect.arrayContaining([
					{ kind: 'upsert', relPath: 'sub/moved.txt' },
					{ kind: 'upsert', relPath: 'legacy -2.txt' },
					{ kind: 'upsert', relPath: 'forged-src.txt' },
				]),
			);
			expect(existsSync(path.join(dir, 'cross-orig.txt'))).toBe(false);
			expect(existsSync(path.join(dir, 'legacy.txt'))).toBe(false);
			expect(await readFile(path.join(dir, 'important.txt'), 'utf8')).toBe('do not touch');
			expect(readdirSync(path.join(dir, 'sub'))).toEqual(['moved.txt']);

			// 4) Legacy metadata without attemptedRelPaths checks -21 too when orig & -2..-20 are freed:
			const id4 = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id4}`), 'legacy 21 bytes');
			await link(path.join(dir, `.setjoin-tmp-mv-${id4}`), path.join(dir, 'legacy21 -21.txt'));
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${id4}.json`),
				JSON.stringify({ oldRelPath: 'legacy21.txt', newRelPath: 'legacy21 (conflict d 2026-07-09).txt' }),
			);
			const intaken2: LocalChange[] = [];
			await mirror.replayStoppedChanges({ serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir }, async (c) => { intaken2.push(c); });
			expect(intaken2).toContainEqual({ kind: 'upsert', relPath: 'legacy21 -21.txt' });
			expect(existsSync(path.join(dir, 'legacy21.txt'))).toBe(false);
		});

		it('recoverInterruptedMoves reconciles dc_mirror without emitting a local create on post-link inbound move crash', async () => {
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await index.upsertNode({
				nodeId: 42,
				spaceId: SPACE,
				parentId: null,
				kind: 'file',
				name: 'inbound-new.txt',
				deletedAt: null,
				headVersionId: 1,
				contentSha256: 'abc',
				sizeBytes: 5,
				contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 42,
				spaceId: SPACE,
				relPath: 'inbound-old.txt',
				diskSha256: 'abc',
				diskSize: 5,
				diskMtimeMs: 1,
				baseVersionId: 1,
				materializedOfVersion: null,
			});
			const id5 = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${id5}`), 'hello');
			await link(path.join(dir, `.setjoin-tmp-mv-${id5}`), path.join(dir, 'inbound-new.txt'));
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${id5}.json`),
				JSON.stringify({
					oldRelPath: 'inbound-old.txt',
					newRelPath: 'inbound-new.txt',
					attemptedRelPaths: ['inbound-new.txt', 'inbound-old.txt'],
					stagedTargets: [],
					inboundNodeId: 42,
				}),
			);

			const intaken: LocalChange[] = [];
			await mirror.replayStoppedChanges({ serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir }, async (c) => { intaken.push(c); });
			expect(intaken).toEqual([]);
			expect((await index.getMirror(42))?.relPath).toBe('inbound-new.txt');
			expect(readdirSync(dir)).toEqual(['inbound-new.txt']);

			// Crash between committedRelPath write + unlink(metaAbs) advances dc_mirror; pre-capture orphan does NOT:
			await index.upsertNode({
				nodeId: 43,
				spaceId: SPACE,
				parentId: null,
				kind: 'file',
				name: 'inbound2-new.txt',
				deletedAt: null,
				headVersionId: 1,
				contentSha256: 'def',
				sizeBytes: 5,
				contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 43,
				spaceId: SPACE,
				relPath: 'inbound2-old.txt',
				diskSha256: 'def',
				diskSize: 5,
				diskMtimeMs: 1,
				baseVersionId: 1,
				materializedOfVersion: null,
			});
			await writeFile(path.join(dir, 'inbound2-new.txt'), 'world');
			const id6 = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${id6}.json`),
				JSON.stringify({
					oldRelPath: 'inbound2-old.txt',
					newRelPath: 'inbound2-new.txt',
					attemptedRelPaths: ['inbound2-new.txt'],
					stagedTargets: [],
					inboundNodeId: 43,
					committedRelPath: 'inbound2-new.txt',
				}),
			);

			await index.upsertNode({
				nodeId: 45,
				spaceId: SPACE,
				parentId: null,
				kind: 'file',
				name: 'precap-dest.txt',
				deletedAt: null,
				headVersionId: 1,
				contentSha256: 'ghi',
				sizeBytes: 5,
				contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 45,
				spaceId: SPACE,
				relPath: 'precap-old.txt',
				diskSha256: 'ghi',
				diskSize: 5,
				diskMtimeMs: 1,
				baseVersionId: 1,
				materializedOfVersion: null,
			});
			await writeFile(path.join(dir, 'precap-dest.txt'), 'unrelated concurrent file');
			const id7 = 'ffffffff-ffff-4fff-8fff-ffffffffffff';
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${id7}.json`),
				JSON.stringify({
					oldRelPath: 'precap-old.txt',
					newRelPath: 'precap-dest.txt',
					attemptedRelPaths: ['precap-dest.txt', 'precap-old.txt'],
					stagedTargets: [],
					inboundNodeId: 45,
				}),
			);

			const intaken2: LocalChange[] = [];
			await mirror.replayStoppedChanges({ serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir }, async (c) => { intaken2.push(c); });
			expect(intaken2).toEqual([]);
			expect((await index.getMirror(43))?.relPath).toBe('inbound2-new.txt');
			expect((await index.getMirror(45))?.relPath).toBe('precap-old.txt');
		});

		it('moveLocal preserves inboundNodeId and dc_mirror across sibling rollback and forward retry', async () => {
			await index.upsertNode({
				nodeId: 44,
				spaceId: SPACE,
				parentId: null,
				kind: 'file',
				name: 'retry-dest.txt',
				deletedAt: null,
				headVersionId: 1,
				contentSha256: 'sha44',
				sizeBytes: 10,
				contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 44,
				spaceId: SPACE,
				relPath: 'retry-src.txt',
				diskSha256: 'sha44',
				diskSize: 10,
				diskMtimeMs: 1,
				baseVersionId: 1,
				materializedOfVersion: null,
			});
			await writeFile(path.join(dir, 'retry-src.txt'), 'inbound 44');
			let destLinkAttempts = 0;
			let retryJournalChecked = false;
			let rollbackUpdatedMirror = false;
			const mirror = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					if (path.basename(b) === 'retry-dest.txt') {
						destLinkAttempts++;
						if (destLinkAttempts === 1) {
							await writeFile(path.join(dir, 'retry-dest.txt'), 'raced occupant');
							await writeFile(path.join(dir, 'retry-src.txt'), 'concurrent edit');
						} else if (destLinkAttempts === 2) {
							rollbackUpdatedMirror = (await index.getMirror(44))?.relPath === 'retry-src -2.txt';
							const metaFiles = readdirSync(dir).filter((e) => e.startsWith('.setjoin-tmp-meta-'));
							for (const mf of metaFiles) {
								const parsed = JSON.parse(await readFile(path.join(dir, mf), 'utf8')) as {
									oldRelPath?: string;
									newRelPath?: string;
									inboundNodeId?: number;
								};
								if (
									parsed.oldRelPath === 'retry-src -2.txt' &&
									parsed.newRelPath === 'retry-dest.txt' &&
									parsed.inboundNodeId === 44
								) {
									retryJournalChecked = true;
								}
							}
						}
					}
					await link(a, b);
				},
			});
			expect(await mirror.moveLocal(44, 'retry-src.txt', 'retry-dest.txt')).toBe('moved');
			expect(destLinkAttempts).toBe(2);
			expect(rollbackUpdatedMirror).toBe(true);
			expect(retryJournalChecked).toBe(true);
			expect((await index.getMirror(44))?.relPath).toBe('retry-dest.txt');
			expect(await readFile(path.join(dir, 'retry-dest.txt'), 'utf8')).toBe('inbound 44');
			expect(await readFile(path.join(dir, 'retry-dest -2.txt'), 'utf8')).toBe('raced occupant');
		});

		it('recoverInterruptedMoves keeps sibling placement unquarantined on index commit error and never rewinds A->B over C', async () => {
			// 1) Stale orphan A->B must NOT rewind dc_mirror that has already moved B->C:
			const mirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await index.upsertNode({
				nodeId: 46,
				spaceId: SPACE,
				parentId: null,
				kind: 'file',
				name: 'C.txt',
				deletedAt: null,
				headVersionId: 2,
				contentSha256: 'sha46',
				sizeBytes: 5,
				contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 46,
				spaceId: SPACE,
				relPath: 'C.txt',
				diskSha256: 'sha46',
				diskSize: 5,
				diskMtimeMs: 1,
				baseVersionId: 2,
				materializedOfVersion: null,
			});
			await writeFile(path.join(dir, 'B.txt'), 'reused B');
			await writeFile(path.join(dir, 'C.txt'), 'node 46 at C');
			const idStale = '91919191-9191-4919-8919-919191919191';
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idStale}.json`),
				JSON.stringify({
					oldRelPath: 'A.txt',
					newRelPath: 'B.txt',
					attemptedRelPaths: ['B.txt'],
					stagedTargets: [],
					inboundNodeId: 46,
					committedRelPath: 'B.txt',
				}),
			);
			await mirror.replayStoppedChanges({ serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir }, async () => {});
			expect((await index.getMirror(46))?.relPath).toBe('C.txt');

			// 2) Fallback sibling commit failure keeps journal & capture instead of quarantining:
			await index.upsertNode({
				nodeId: 47,
				spaceId: SPACE,
				parentId: null,
				kind: 'file',
				name: 'sib-commit-dest.txt',
				deletedAt: null,
				headVersionId: 1,
				contentSha256: 'sha47',
				sizeBytes: 5,
				contentType: 'text/plain',
			});
			const idCommitFail = '92929292-9292-4929-8929-929292929292';
			const capAbs = path.join(dir, `.setjoin-tmp-mv-${idCommitFail}`);
			await writeFile(capAbs, 'captured sib');
			const capManifest = await hashFile(capAbs);
			await index.upsertMirror({
				nodeId: 47,
				spaceId: SPACE,
				relPath: 'sib-commit-orig.txt',
				diskSha256: capManifest.contentSha256,
				diskSize: capManifest.size,
				diskMtimeMs: 1,
				baseVersionId: 1,
				materializedOfVersion: null,
			});
			await writeFile(path.join(dir, 'sib-commit-orig.txt'), 'concurrent save');
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idCommitFail}.json`),
				JSON.stringify({
					oldRelPath: 'sib-commit-orig.txt',
					newRelPath: 'sib-commit-dest.txt',
					attemptedRelPaths: ['sib-commit-dest.txt', 'sib-commit-orig.txt'],
					stagedTargets: [],
					inboundNodeId: 47,
				}),
			);
			await writeFile(path.join(dir, 'other-after-retry.txt'), 'still delivered');
			const origUpsert = index.upsertMirror.bind(index);
			let commitFailures = 0;
			index.upsertMirror = async (row) => {
				if (row.nodeId === 47 && commitFailures < 3) {
					commitFailures += 1;
					throw new Error('sqlite busy');
				}
				return origUpsert(row);
			};
			// Pass 1: fallback sibling placement succeeds; first index commit fails -> keeps journal/capture.
			await mirror.replayStoppedChanges({ serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir }, async () => {});
			expect(await readFile(path.join(dir, 'sib-commit-orig -2.txt'), 'utf8')).toBe('captured sib');
			expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idCommitFail}.json`))).toBe(true);
			expect(existsSync(path.join(dir, '.setjoin-quarantine'))).toBe(false);
			// Pass 2: alreadyPlacedRel branch hits index commit failures across replayStoppedChanges and scanLocal ->
			// must not abort replay, and must keep the unresolved inbound sibling shielded from replay, queue intake, and scanLocal.
			const pass2Scope = { serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir };
			await index.saveStoppedWatchPaths(pass2Scope, ['sib-commit-orig -2.txt', 'other-after-retry.txt']);
			const deliveredPass2: string[] = [];
			await mirror.replayStoppedChanges(
				pass2Scope,
				async (c) => { deliveredPass2.push(c.relPath); },
			);
			expect(commitFailures).toBe(2);
			expect(deliveredPass2).toContain('other-after-retry.txt');
			expect(deliveredPass2).not.toContain('sib-commit-orig -2.txt');
			await expect(mirror.readLocalManifest(47)).rejects.toThrow(/recovery pending/i);
			(mirror as unknown as { push: (c: LocalChange) => void }).push({ kind: 'upsert', relPath: 'sib-commit-orig -2.txt' });
			const pass2QueueAccepted: LocalChange[] = [];
			await mirror.consumeLocalChanges(async (c) => { pass2QueueAccepted.push(c); });
			expect(pass2QueueAccepted.map((c) => c.relPath)).not.toContain('sib-commit-orig -2.txt');
			await mirror.scanLocal();
			const pass2ScanAccepted: LocalChange[] = [];
			await mirror.consumeLocalChanges(async (c) => { pass2ScanAccepted.push(c); });
			expect(pass2ScanAccepted.map((c) => c.relPath)).not.toContain('sib-commit-orig -2.txt');
			expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idCommitFail}.json`))).toBe(true);
			expect(existsSync(path.join(dir, '.setjoin-quarantine'))).toBe(false);
			// Pass 3: index recovers -> commits dc_mirror, removes temp files, cleans stoppedWatchPaths, and emits no spurious upsert.
			const deliveredPass3: string[] = [];
			await mirror.replayStoppedChanges(pass2Scope, async (c) => { deliveredPass3.push(c.relPath); });
			index.upsertMirror = origUpsert;
			expect((await index.getMirror(47))?.relPath).toBe('sib-commit-orig -2.txt');
			expect((await mirror.readLocalManifest(47))?.contentSha256).toBe(capManifest.contentSha256);
			expect(deliveredPass3).not.toContain('sib-commit-orig -2.txt');
			expect(await index.stoppedWatchPaths(pass2Scope)).not.toContain('sib-commit-orig -2.txt');
			await mirror.consumeLocalChanges(async (c) => { deliveredPass3.push(c.relPath); });
			expect(deliveredPass3).not.toContain('sib-commit-orig -2.txt');
			expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idCommitFail}.json`))).toBe(false);
			expect(existsSync(path.join(dir, `.setjoin-tmp-mv-${idCommitFail}`))).toBe(false);
		});

		it('moveLocal blocks cleanly on a concurrent non-empty directory and preserves a concurrent file without data loss', async () => {
			// 1) Concurrent non-empty directory created between preserveOccupant and rename -> 'blocked'.
			await mkdir(path.join(dir, 'dir-src'));
			await writeFile(path.join(dir, 'dir-src', 'file.txt'), 'keep');
			const mirrorSync = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, platform: 'linux' });
			const probe = mirrorSync as unknown as { findEntryCI: (rel: string) => string | null };
			const origFindEntryCI = probe.findEntryCI.bind(mirrorSync);
			let createdConcurrentDir = false;
			probe.findEntryCI = (rel) => {
				const r = origFindEntryCI(rel);
				if (rel === 'dir-dst-race' && !createdConcurrentDir) {
					createdConcurrentDir = true;
					mkdirSync(path.join(dir, 'dir-dst-race'));
					writeFileSync(path.join(dir, 'dir-dst-race', 'keep.txt'), 'local occupant');
				}
				return r;
			};
			expect(await mirrorSync.moveLocal(48, 'dir-src', 'dir-dst-race')).toBe('blocked');
			expect(await readFile(path.join(dir, 'dir-src', 'file.txt'), 'utf8')).toBe('keep');
			expect(await readFile(path.join(dir, 'dir-dst-race', 'keep.txt'), 'utf8')).toBe('local occupant');

			// 2) Concurrent file created between preserveOccupant and rename -> preserved as sibling, dir moves.
			let createdConcurrentFile = false;
			probe.findEntryCI = (rel) => {
				const r = origFindEntryCI(rel);
				if (rel === 'dir-dst-file' && !createdConcurrentFile) {
					createdConcurrentFile = true;
					writeFileSync(path.join(dir, 'dir-dst-file'), 'concurrent file');
				}
				return r;
			};
			expect(await mirrorSync.moveLocal(49, 'dir-src', 'dir-dst-file')).toBe('moved');
			expect(await readFile(path.join(dir, 'dir-dst-file', 'file.txt'), 'utf8')).toBe('keep');
			expect(await readFile(path.join(dir, 'dir-dst-file -2'), 'utf8')).toBe('concurrent file');
		});

		it('recoverInterruptedMoves keeps unresolved inbound destination shielded across transient lstat EACCES on tmpAbs', async () => {
			const idLstat = '93939393-9393-4939-8939-939393939393';
			await mkdir(path.join(dir, 'sub'));
			await mkdir(path.join(dir, 'dest'));
			await writeFile(path.join(dir, 'dest', 'moved.txt'), 'inbound 49');
			const destManifest = await hashFile(path.join(dir, 'dest', 'moved.txt'));
			await index.upsertNode({
				nodeId: 49,
				spaceId: SPACE,
				parentId: null,
				kind: 'file',
				name: 'moved.txt',
				deletedAt: null,
				headVersionId: 1,
				contentSha256: destManifest.contentSha256,
				sizeBytes: destManifest.size,
				contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 49,
				spaceId: SPACE,
				relPath: 'sub/orig.txt',
				diskSha256: destManifest.contentSha256,
				diskSize: destManifest.size,
				diskMtimeMs: 1,
				baseVersionId: 1,
				materializedOfVersion: null,
			});
			await link(path.join(dir, 'dest', 'moved.txt'), path.join(dir, 'sub', `.setjoin-tmp-mv-${idLstat}`));
			await writeFile(
				path.join(dir, 'sub', `.setjoin-tmp-meta-${idLstat}.json`),
				JSON.stringify({
					oldRelPath: 'sub/orig.txt',
					newRelPath: 'dest/moved.txt',
					committedRelPath: 'dest/moved.txt',
					attemptedRelPaths: ['dest/moved.txt', 'sub/orig.txt'],
					stagedTargets: [],
					inboundNodeId: 49,
				}),
			);
			let blockTmpStat = true;
			const lstatMirror = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				lstatFn: async (p) => {
					if (blockTmpStat && path.basename(p) === `.setjoin-tmp-mv-${idLstat}`) {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					const fsMod = await import('node:fs/promises');
					return fsMod.lstat(p);
				},
			});
			const scope = { serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir };
			await index.saveStoppedWatchPaths(scope, ['dest/moved.txt']);
			const intakeSeen: string[] = [];
			await lstatMirror.replayStoppedChanges(scope, async (c) => { intakeSeen.push(c.relPath); });
			await lstatMirror.scanLocal();
			await lstatMirror.consumeLocalChanges(async (c) => { intakeSeen.push(c.relPath); });
			expect(intakeSeen).toEqual([]);
			expect((await index.getMirror(49))?.relPath).toBe('sub/orig.txt');
			expect(await index.stoppedWatchPaths(scope)).toContain('dest/moved.txt');

			// Clear transient EACCES -> next recovery commits dc_mirror, removes temp files, and retires stoppedWatchPaths.
			blockTmpStat = false;
			await lstatMirror.replayStoppedChanges(scope, async (c) => { intakeSeen.push(c.relPath); });
			await lstatMirror.consumeLocalChanges(async (c) => { intakeSeen.push(c.relPath); });
			expect(intakeSeen).toEqual([]);
			expect((await index.getMirror(49))?.relPath).toBe('dest/moved.txt');
			expect(await index.stoppedWatchPaths(scope)).toEqual([]);
			expect(existsSync(path.join(dir, 'sub', `.setjoin-tmp-meta-${idLstat}.json`))).toBe(false);
			expect(existsSync(path.join(dir, 'sub', `.setjoin-tmp-mv-${idLstat}`))).toBe(false);
		});

		it('recoverInterruptedMoves preserves journals, pins, and shield across transient readFile/lstat EACCES and startup commits', async () => {
			// 1) Transient readFile EACCES on capture journal must NOT unlink meta, quarantine tmp, or sweep staging cp:
			const idReadFail = '95959595-9595-4959-8959-959595959595';
			const idCp = '96969696-9696-4969-8969-969696969696';
			await mkdir(path.join(dir, 'rf-sub'));
			await mkdir(path.join(dir, 'rf-dst'));
			await writeFile(path.join(dir, 'rf-dst', 'moved.txt'), 'inbound 50');
			const m50 = await hashFile(path.join(dir, 'rf-dst', 'moved.txt'));
			await link(path.join(dir, 'rf-dst', 'moved.txt'), path.join(dir, 'rf-sub', `.setjoin-tmp-mv-${idReadFail}`));
			await writeFile(path.join(dir, 'rf-dst', `.setjoin-tmp-cp-${idCp}`), 'staging pin');
			await index.upsertNode({
				nodeId: 50, spaceId: SPACE, parentId: null, kind: 'file', name: 'moved.txt', deletedAt: null,
				headVersionId: 1, contentSha256: m50.contentSha256, sizeBytes: m50.size, contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 50, spaceId: SPACE, relPath: 'rf-sub/orig.txt', diskSha256: m50.contentSha256,
				diskSize: m50.size, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null,
			});
			await writeFile(
				path.join(dir, 'rf-sub', `.setjoin-tmp-meta-${idReadFail}.json`),
				JSON.stringify({ oldRelPath: 'rf-sub/orig.txt', newRelPath: 'rf-dst/moved.txt', stagedTargets: [], inboundNodeId: 50 }),
			);
			let blockMetaRead = true;
			const readMirror = new FolderMirror({
				root: dir, spaceId: SPACE, http: fakeHttp(), index,
				readFileFn: async (p, enc) => {
					if (blockMetaRead && path.basename(p) === `.setjoin-tmp-meta-${idReadFail}.json`) {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					return readFile(p, enc);
				},
			});
			const scope = { serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir };
			// Also plant a recoverable non-inbound capture in the same mirror: while journal #1 returns EACCES,
			// recovery must publish the barrier BEFORE dispatching #2 and buffer #2 instead of calling engine intake.
			const idSecondCap = '9a9a9a9a-9a9a-49a9-89a9-9a9a9a9a9a9a';
			await writeFile(path.join(dir, `.setjoin-tmp-mv-${idSecondCap}`), 'second capture');
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idSecondCap}.json`),
				JSON.stringify({ oldRelPath: 'second-cap.txt', newRelPath: 'second-cap (conflict).txt', stagedTargets: [] }),
			);
			await index.saveStoppedWatchPaths(scope, ['rf-dst/moved.txt']);
			const readIntake: string[] = [];
			await readMirror.replayStoppedChanges(scope, async (c) => { readIntake.push(c.relPath); });
			await readMirror.scanLocal();
			await readMirror.consumeLocalChanges(async (c) => { readIntake.push(c.relPath); });
			expect(readIntake).toEqual([]);
			expect(readMirror.hasUnresolvedInboundMoves()).toBe(true);
			expect(await index.stoppedWatchPaths(scope)).toContain('rf-dst/moved.txt');
			expect(await readFile(path.join(dir, 'second-cap.txt'), 'utf8')).toBe('second capture');
			expect(existsSync(path.join(dir, 'rf-sub', `.setjoin-tmp-meta-${idReadFail}.json`))).toBe(true);
			expect(existsSync(path.join(dir, 'rf-sub', `.setjoin-tmp-mv-${idReadFail}`))).toBe(true);
			expect(existsSync(path.join(dir, 'rf-dst', `.setjoin-tmp-cp-${idCp}`))).toBe(true);
			expect(existsSync(path.join(dir, '.setjoin-quarantine'))).toBe(false);
			blockMetaRead = false;
			await readMirror.replayStoppedChanges(scope, async (c) => { readIntake.push(c.relPath); });
			await readMirror.consumeLocalChanges(async (c) => { readIntake.push(c.relPath); });
			expect(readIntake).toEqual(['second-cap.txt']);
			expect(readMirror.hasUnresolvedInboundMoves()).toBe(false);
			expect(await index.stoppedWatchPaths(scope)).toEqual([]);
			expect((await index.getMirror(50))?.relPath).toBe('rf-dst/moved.txt');
			expect(existsSync(path.join(dir, 'rf-sub', `.setjoin-tmp-meta-${idReadFail}.json`))).toBe(false);
			expect(existsSync(path.join(dir, 'rf-dst', `.setjoin-tmp-cp-${idCp}`))).toBe(false);

			// 1b) Transient EIO probing EXDEV cpAbs in matchesCapturedOrStaged must NOT restore duplicate at oldRelPath:
			const idExdev = '99999999-9999-4999-8999-999999999999';
			const cpExdevRel = `rf-dst/.setjoin-tmp-cp-${idExdev}`;
			await writeFile(path.join(dir, cpExdevRel), 'exdev pin');
			await link(path.join(dir, cpExdevRel), path.join(dir, 'rf-dst', 'exdev-moved.txt'));
			const cpSt = await stat(path.join(dir, cpExdevRel));
			const mvStPath = path.join(dir, 'rf-sub', `.setjoin-tmp-mv-${idExdev}`);
			await writeFile(mvStPath, 'exdev pin');
			const mExdev = await hashFile(path.join(dir, 'rf-dst', 'exdev-moved.txt'));
			await index.upsertNode({
				nodeId: 53, spaceId: SPACE, parentId: null, kind: 'file', name: 'exdev-moved.txt', deletedAt: null,
				headVersionId: 1, contentSha256: mExdev.contentSha256, sizeBytes: mExdev.size, contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 53, spaceId: SPACE, relPath: 'rf-sub/exdev-orig.txt', diskSha256: mExdev.contentSha256,
				diskSize: mExdev.size, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null,
			});
			await writeFile(
				path.join(dir, 'rf-sub', `.setjoin-tmp-meta-${idExdev}.json`),
				JSON.stringify({
					oldRelPath: 'rf-sub/exdev-orig.txt',
					newRelPath: 'rf-dst/exdev-moved.txt',
					stagedTargets: [{ destRelPath: 'rf-dst/exdev-moved.txt', destTmpRel: cpExdevRel, dev: cpSt.dev, ino: cpSt.ino }],
					inboundNodeId: 53,
				}),
			);
			let blockCpStat = true;
			const exdevMirror = new FolderMirror({
				root: dir, spaceId: SPACE, http: fakeHttp(), index,
				lstatFn: async (p) => {
					if (blockCpStat && path.basename(p) === `.setjoin-tmp-cp-${idExdev}`) {
						const err = new Error('EIO') as NodeJS.ErrnoException;
						err.code = 'EIO';
						throw err;
					}
					const fsMod = await import('node:fs/promises');
					return fsMod.lstat(p);
				},
			});
			await index.saveStoppedWatchPaths(scope, ['rf-dst/exdev-moved.txt']);
			const exdevIntake: string[] = [];
			await exdevMirror.replayStoppedChanges(scope, async (c) => { exdevIntake.push(c.relPath); });
			expect(exdevIntake).toEqual([]);
			expect(existsSync(path.join(dir, 'rf-sub', 'exdev-orig.txt'))).toBe(false);
			expect(existsSync(path.join(dir, 'rf-sub', `.setjoin-tmp-meta-${idExdev}.json`))).toBe(true);
			expect(existsSync(path.join(dir, cpExdevRel))).toBe(true);
			blockCpStat = false;
			await exdevMirror.replayStoppedChanges(scope, async (c) => { exdevIntake.push(c.relPath); });
			expect(exdevIntake).toEqual([]);
			expect((await index.getMirror(53))?.relPath).toBe('rf-dst/exdev-moved.txt');
			expect(existsSync(path.join(dir, 'rf-sub', `.setjoin-tmp-meta-${idExdev}.json`))).toBe(false);
			expect(existsSync(path.join(dir, cpExdevRel))).toBe(false);

			// 1c) Non-inbound capture (conflict-copy shape) with transient lstat EACCES on tmpAbs must also hold barrier:
			const idNonInbound = '9b9b9b9b-9b9b-49b9-89b9-9b9b9b9b9b9b';
			const nonInboundCpRel = `rf-dst/.setjoin-tmp-cp-${idNonInbound}`;
			await writeFile(path.join(dir, nonInboundCpRel), 'non-inbound copy');
			await writeFile(path.join(dir, 'rf-dst', 'conflict-copy.txt'), 'conflict body');
			await link(path.join(dir, 'rf-dst', 'conflict-copy.txt'), path.join(dir, 'rf-sub', `.setjoin-tmp-mv-${idNonInbound}`));
			await writeFile(
				path.join(dir, 'rf-sub', `.setjoin-tmp-meta-${idNonInbound}.json`),
				JSON.stringify({ oldRelPath: 'rf-sub/conflict-orig.txt', newRelPath: 'rf-dst/conflict-copy.txt', stagedTargets: [] }),
			);
			let blockNonInboundStat = true;
			const nonInboundMirror = new FolderMirror({
				root: dir, spaceId: SPACE, http: fakeHttp(), index,
				lstatFn: async (p) => {
					if (blockNonInboundStat && path.basename(p) === `.setjoin-tmp-mv-${idNonInbound}`) {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					const fsMod = await import('node:fs/promises');
					return fsMod.lstat(p);
				},
			});
			await index.saveStoppedWatchPaths(scope, ['rf-dst/conflict-copy.txt']);
			const nonInboundIntake: string[] = [];
			await nonInboundMirror.replayStoppedChanges(scope, async (c) => { nonInboundIntake.push(c.relPath); });
			await nonInboundMirror.scanLocal();
			await nonInboundMirror.consumeLocalChanges(async (c) => { nonInboundIntake.push(c.relPath); });
			expect(nonInboundIntake).toEqual([]);
			expect(nonInboundMirror.hasUnresolvedInboundMoves()).toBe(true);
			expect(existsSync(path.join(dir, nonInboundCpRel))).toBe(true);
			expect(await index.stoppedWatchPaths(scope)).toContain('rf-dst/conflict-copy.txt');
			blockNonInboundStat = false;
			await nonInboundMirror.replayStoppedChanges(scope, async (c) => { nonInboundIntake.push(c.relPath); });
			expect(nonInboundMirror.hasUnresolvedInboundMoves()).toBe(false);
			expect(nonInboundIntake).toEqual(['rf-dst/conflict-copy.txt']);
			expect(existsSync(path.join(dir, 'rf-sub', `.setjoin-tmp-meta-${idNonInbound}.json`))).toBe(false);
			expect(existsSync(path.join(dir, nonInboundCpRel))).toBe(false);

			// 2) Orphan journal with transient lstat EACCES on committedAbs stays on disk until stat recovers:
			const idOrphan = '97979797-9797-4979-8979-979797979797';
			await writeFile(path.join(dir, 'orphan-committed.txt'), 'inbound 51');
			const m51 = await hashFile(path.join(dir, 'orphan-committed.txt'));
			await index.upsertNode({
				nodeId: 51, spaceId: SPACE, parentId: null, kind: 'file', name: 'orphan-committed.txt', deletedAt: null,
				headVersionId: 1, contentSha256: m51.contentSha256, sizeBytes: m51.size, contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 51, spaceId: SPACE, relPath: 'orphan-orig.txt', diskSha256: m51.contentSha256,
				diskSize: m51.size, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null,
			});
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idOrphan}.json`),
				JSON.stringify({ oldRelPath: 'orphan-orig.txt', newRelPath: 'orphan-committed.txt', committedRelPath: 'orphan-committed.txt', stagedTargets: [], inboundNodeId: 51 }),
			);
			let blockOrphanStat = true;
			const orphanMirror = new FolderMirror({
				root: dir, spaceId: SPACE, http: fakeHttp(), index,
				lstatFn: async (p) => {
					if (blockOrphanStat && path.basename(p) === 'orphan-committed.txt') {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					const fsMod = await import('node:fs/promises');
					return fsMod.lstat(p);
				},
			});
			await index.saveStoppedWatchPaths(scope, ['orphan-committed.txt']);
			const orphanIntake: string[] = [];
			await orphanMirror.replayStoppedChanges(scope, async (c) => { orphanIntake.push(c.relPath); });
			expect(orphanIntake).toEqual([]);
			expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idOrphan}.json`))).toBe(true);
			expect((await index.getMirror(51))?.relPath).toBe('orphan-orig.txt');
			blockOrphanStat = false;
			await orphanMirror.replayStoppedChanges(scope, async (c) => { orphanIntake.push(c.relPath); });
			expect(orphanIntake).toEqual([]);
			expect((await index.getMirror(51))?.relPath).toBe('orphan-committed.txt');
			expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idOrphan}.json`))).toBe(false);
			expect(await index.stoppedWatchPaths(scope)).toEqual([]);

			// 3) Inbound move committed during start() must still skip stopped-watch intake & forget row on replayStoppedChanges:
			const idStart = '98989898-9898-4989-8989-989898989898';
			await writeFile(path.join(dir, 'start-committed.txt'), 'inbound 52');
			const m52 = await hashFile(path.join(dir, 'start-committed.txt'));
			await link(path.join(dir, 'start-committed.txt'), path.join(dir, `.setjoin-tmp-mv-${idStart}`));
			await index.upsertNode({
				nodeId: 52, spaceId: SPACE, parentId: null, kind: 'file', name: 'start-committed.txt', deletedAt: null,
				headVersionId: 1, contentSha256: m52.contentSha256, sizeBytes: m52.size, contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 52, spaceId: SPACE, relPath: 'start-orig.txt', diskSha256: m52.contentSha256,
				diskSize: m52.size, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null,
			});
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idStart}.json`),
				JSON.stringify({ oldRelPath: 'start-orig.txt', newRelPath: 'start-committed.txt', stagedTargets: [], inboundNodeId: 52 }),
			);
			await index.saveStoppedWatchPaths(scope, ['start-committed.txt']);
			const startMirror = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await startMirror.start();
			try {
				expect((await index.getMirror(52))?.relPath).toBe('start-committed.txt');
				expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idStart}.json`))).toBe(false);
				const afterStartIntake: string[] = [];
				await startMirror.replayStoppedChanges(scope, async (c) => { afterStartIntake.push(c.relPath); });
				expect(afterStartIntake).toEqual([]);
				expect(await index.stoppedWatchPaths(scope)).toEqual([]);
			} finally {
				await startMirror.stop();
			}
		});

		it('moveLocal avoids plain rename on distinct POSIX hardlinks and blocks cleanly on case-variant POSIX hardlinks', async () => {
			const renameCalls: Array<[string, string]> = [];
			const mHard = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				platform: 'linux',
				renameFn: async (a, b) => {
					renameCalls.push([a, b]);
					return rename(a, b);
				},
			});
			await writeFile(path.join(dir, 'hl-src.txt'), 'shared hardlink body');
			await link(path.join(dir, 'hl-src.txt'), path.join(dir, 'hl-dst.txt'));
			expect(await mHard.moveLocal(60, 'hl-src.txt', 'hl-dst.txt')).toBe('moved');
			expect(existsSync(path.join(dir, 'hl-src.txt'))).toBe(false);
			expect(await readFile(path.join(dir, 'hl-dst.txt'), 'utf8')).toBe('shared hardlink body');
			expect(await readFile(path.join(dir, 'hl-dst -2.txt'), 'utf8')).toBe('shared hardlink body');

			renameCalls.length = 0;
			await writeFile(path.join(dir, 'CaseHL.txt'), 'case hardlink body');
			await link(path.join(dir, 'CaseHL.txt'), path.join(dir, 'casehl.txt'));
			expect(await mHard.moveLocal(61, 'CaseHL.txt', 'casehl.txt')).toBe('blocked');
			expect(renameCalls).toEqual([]);
			expect((await readdir(dir)).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);
			expect(await readFile(path.join(dir, 'CaseHL.txt'), 'utf8')).toBe('case hardlink body');
			expect(await readFile(path.join(dir, 'casehl.txt'), 'utf8')).toBe('case hardlink body');

			// Post-capture, pre-placement crash recovery when a case-variant POSIX hardlink shares (dev, ino):
			// tmpSt.nlink <= capturedNlink proves target casing was not linked by this move, so CaseHL2.txt restores.
			const idCaseCrash = '9c9c9c9c-9c9c-49c9-89c9-9c9c9c9c9c9c';
			await writeFile(path.join(dir, 'casehl2.txt'), 'case crash body');
			const m62 = await hashFile(path.join(dir, 'casehl2.txt'));
			await link(path.join(dir, 'casehl2.txt'), path.join(dir, `.setjoin-tmp-mv-${idCaseCrash}`));
			await index.upsertNode({
				nodeId: 62, spaceId: SPACE, parentId: null, kind: 'file', name: 'casehl2.txt', deletedAt: null,
				headVersionId: 1, contentSha256: m62.contentSha256, sizeBytes: m62.size, contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 62, spaceId: SPACE, relPath: 'CaseHL2.txt', diskSha256: m62.contentSha256,
				diskSize: m62.size, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null,
			});
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idCaseCrash}.json`),
				JSON.stringify({ oldRelPath: 'CaseHL2.txt', newRelPath: 'casehl2.txt', stagedTargets: [], inboundNodeId: 62, capturedNlink: 2 }),
			);
			const scope = { serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir };
			await index.saveStoppedWatchPaths(scope, ['casehl2.txt']);
			const mCrash = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, platform: 'linux' });
			const crashIntake: string[] = [];
			await mCrash.replayStoppedChanges(scope, async (c) => { crashIntake.push(c.relPath); });
			expect(await readFile(path.join(dir, 'CaseHL2.txt'), 'utf8')).toBe('case crash body');
			expect(await readFile(path.join(dir, 'casehl2.txt'), 'utf8')).toBe('case crash body');
			expect((await index.getMirror(62))?.relPath).toBe('CaseHL2.txt');
			expect(crashIntake).toEqual(['casehl2.txt']);
			expect((await readdir(dir)).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);

			// Second-crash post-rollback restart: CaseHL2.txt, casehl2.txt, and tmpAbs all share (dev, ino) with nlink === 3
			// (> capturedNlink: 2). Test BOTH (a) rollingBack: true and (b) rollingBack omitted.
			for (const withRollingBack of [true, false]) {
				const idSecondCrash = withRollingBack
					? '9d9d9d9d-9d9d-49d9-89d9-9d9d9d9d9d9d'
					: '9e9e9e9e-9e9e-49e9-89e9-9e9e9e9e9e9e';
				await index.upsertMirror({
					nodeId: 62, spaceId: SPACE, relPath: 'CaseHL2.txt', diskSha256: m62.contentSha256,
					diskSize: m62.size, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null,
				});
				await link(path.join(dir, 'CaseHL2.txt'), path.join(dir, `.setjoin-tmp-mv-${idSecondCrash}`));
				await writeFile(
					path.join(dir, `.setjoin-tmp-meta-${idSecondCrash}.json`),
					JSON.stringify({
						oldRelPath: 'CaseHL2.txt',
						newRelPath: 'casehl2.txt',
						stagedTargets: [],
						inboundNodeId: 62,
						capturedNlink: 2,
						...(withRollingBack ? { rollingBack: true } : {}),
					}),
				);
				await index.saveStoppedWatchPaths(scope, ['casehl2.txt']);
				const mSecondCrash = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index, platform: 'linux' });
				const secondIntake: string[] = [];
				await mSecondCrash.replayStoppedChanges(scope, async (c) => { secondIntake.push(c.relPath); });
				expect((await index.getMirror(62))?.relPath).toBe('CaseHL2.txt');
				expect(await readFile(path.join(dir, 'CaseHL2.txt'), 'utf8')).toBe('case crash body');
				expect(await readFile(path.join(dir, 'casehl2.txt'), 'utf8')).toBe('case crash body');
				expect(secondIntake).toEqual(['casehl2.txt']);
				expect((await readdir(dir)).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);
			}
		});

		it('recoverInterruptedMoves scopes persistent descendant readdir EACCES to that subtree while mirror root EACCES sets barrier', async () => {
			const fsMod = await import('node:fs/promises');
			await mkdir(path.join(dir, 'restricted'), { recursive: true });
			await writeFile(path.join(dir, 'restricted', 'inside.txt'), 'inside restricted');
			await writeFile(path.join(dir, 'outside.txt'), 'outside ok');
			const strayCp = `.setjoin-tmp-cp-9f9f9f9f-9f9f-49f9-89f9-9f9f9f9f9f9f`;
			await writeFile(path.join(dir, strayCp), 'stray staging');
			const mInside = await hashFile(path.join(dir, 'restricted', 'inside.txt'));
			await index.upsertNode({
				nodeId: 70, spaceId: SPACE, parentId: null, kind: 'file', name: 'inside.txt', deletedAt: null,
				headVersionId: 1, contentSha256: mInside.contentSha256, sizeBytes: mInside.size, contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 70, spaceId: SPACE, relPath: 'restricted/inside.txt', diskSha256: mInside.contentSha256,
				diskSize: mInside.size, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null,
			});

			const scope = { serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir };
			await index.saveStoppedWatchPaths(scope, ['restricted/inside.txt', 'outside.txt']);

			const mDesc = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				readdirFn: async (d) => {
					if (path.basename(d) === 'restricted') {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					return fsMod.readdir(d, { withFileTypes: true });
				},
			});
			const intakeDesc: string[] = [];
			await mDesc.replayStoppedChanges(scope, async (c) => { intakeDesc.push(c.relPath); });
			expect(mDesc.hasUnresolvedInboundMoves()).toBe(false);
			expect(intakeDesc).toEqual(['outside.txt']);
			expect(existsSync(path.join(dir, strayCp))).toBe(true);
			expect(await index.stoppedWatchPaths(scope)).toEqual(['restricted/inside.txt']);
			await expect(mDesc.readLocalManifest(70)).rejects.toThrow('recovery pending');

			const mRoot = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				readdirFn: async (d) => {
					if (d === dir) {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					return fsMod.readdir(d, { withFileTypes: true });
				},
			});
			const intakeRoot: string[] = [];
			await mRoot.replayStoppedChanges(scope, async (c) => { intakeRoot.push(c.relPath); });
			expect(mRoot.hasUnresolvedInboundMoves()).toBe(true);
			expect(intakeRoot).toEqual([]);
		});

		it('root-level journal preserves cross-dir capture shield across descendant EACCES and live sub-dir move cleans root meta', async () => {
			const fsMod = await import('node:fs/promises');
			await mkdir(path.join(dir, 'sub'), { recursive: true });
			await writeFile(path.join(dir, 'sub', 'src.txt'), 'live sub');
			let seenRootJournal = false;
			let seenCaptureRelPath: string | null = null;
			const mLive = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					if (!seenRootJournal && path.basename(b) === 'dst.txt') {
						const rootMetas = (await fsMod.readdir(dir)).filter((n) => n.startsWith('.setjoin-tmp-meta-'));
						seenRootJournal = rootMetas.length === 1;
						if (rootMetas.length === 1) {
							const parsed = JSON.parse(await fsMod.readFile(path.join(dir, rootMetas[0]), 'utf8')) as { captureRelPath?: string };
							seenCaptureRelPath = parsed.captureRelPath ?? null;
						}
						expect((await fsMod.readdir(path.join(dir, 'sub'))).filter((n) => n.startsWith('.setjoin-tmp-meta-'))).toEqual([]);
					}
					return fsMod.link(a, b);
				},
			});
			expect(await mLive.moveLocalExclusive('sub/src.txt', 'dst.txt')).toBe('moved');
			expect(seenRootJournal).toBe(true);
			expect(seenCaptureRelPath).toMatch(/^sub\/\.setjoin-tmp-mv-/);
			expect((await readdir(dir)).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);
			expect((await readdir(path.join(dir, 'sub'))).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);

			// Cross-directory crash: journal lives at root with captureRelPath in restricted/, destination outside.txt exists.
			const idCross = '9e010101-0101-4101-8101-010101010101';
			await mkdir(path.join(dir, 'restricted'), { recursive: true });
			await writeFile(path.join(dir, 'outside.txt'), 'cross dir body');
			const m71 = await hashFile(path.join(dir, 'outside.txt'));
			const capRel = `restricted/.setjoin-tmp-mv-${idCross}`;
			await link(path.join(dir, 'outside.txt'), path.join(dir, capRel));
			await index.upsertNode({
				nodeId: 71, spaceId: SPACE, parentId: null, kind: 'file', name: 'outside.txt', deletedAt: null,
				headVersionId: 1, contentSha256: m71.contentSha256, sizeBytes: m71.size, contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 71, spaceId: SPACE, relPath: 'restricted/old.txt', diskSha256: m71.contentSha256,
				diskSize: m71.size, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null,
			});
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idCross}.json`),
				JSON.stringify({
					oldRelPath: 'restricted/old.txt',
					newRelPath: 'outside.txt',
					stagedTargets: [],
					inboundNodeId: 71,
					captureRelPath: capRel,
				}),
			);
			const scope = { serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir };
			await index.saveStoppedWatchPaths(scope, ['outside.txt']);

			let blockRestricted = true;
			const mCross = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				readdirFn: async (d) => {
					if (blockRestricted && path.basename(d) === 'restricted') {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					return fsMod.readdir(d, { withFileTypes: true });
				},
				lstatFn: async (p) => {
					if (blockRestricted && p.includes(`.setjoin-tmp-mv-${idCross}`)) {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					return fsMod.lstat(p);
				},
			});
			const intake1: string[] = [];
			await mCross.replayStoppedChanges(scope, async (c) => { intake1.push(c.relPath); });
			expect(intake1).toEqual([]);
			expect(mCross.hasUnresolvedInboundMoves()).toBe(true);
			expect(mCross.hasPendingStoppedWatchReplay()).toBe(true);
			expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idCross}.json`))).toBe(true);
			expect((await index.getMirror(71))?.relPath).toBe('restricted/old.txt');
			expect(await index.stoppedWatchPaths(scope)).toEqual(['outside.txt']);

			blockRestricted = false;
			const intake2: string[] = [];
			await mCross.replayStoppedChanges(scope, async (c) => { intake2.push(c.relPath); });
			expect(intake2).toEqual([]);
			expect(mCross.hasUnresolvedInboundMoves()).toBe(false);
			expect(mCross.hasPendingStoppedWatchReplay()).toBe(false);
			expect((await index.getMirror(71))?.relPath).toBe('outside.txt');
			expect(await index.stoppedWatchPaths(scope)).toEqual([]);
			expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idCross}.json`))).toBe(false);
			expect(existsSync(path.join(dir, capRel))).toBe(false);
		});

		it('quarantines cleanly across EXDEV mounts when hardlinks fail ENOTSUP, and falls back to source-dir journal when mirror root denies writes', async () => {
			const fsMod = await import('node:fs/promises');
			// 1) Cross-mount EXDEV quarantine + ENOTSUP hardlink refusal (live moveLocal + startup recovery):
			await mkdir(path.join(dir, 'mount'), { recursive: true });
			await writeFile(path.join(dir, 'mount', 'a.txt'), 'nested mount live');
			const mExdev = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async () => {
					const err = new Error('ENOTSUP') as NodeJS.ErrnoException;
					err.code = 'ENOTSUP';
					throw err;
				},
				renameFn: async (a, b) => {
					if (path.dirname(a) !== path.dirname(b)) {
						const err = new Error('EXDEV') as NodeJS.ErrnoException;
						err.code = 'EXDEV';
						throw err;
					}
					return fsMod.rename(a, b);
				},
			});
			expect(await mExdev.moveLocal(80, 'mount/a.txt', 'mount/b.txt')).toBe('blocked');
			expect(mExdev.hasUnresolvedInboundMoves()).toBe(false);
			expect(existsSync(path.join(dir, 'mount', 'a.txt'))).toBe(false);
			expect((await readdir(dir)).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);
			expect((await readdir(path.join(dir, 'mount'))).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);
			const qFiles1 = await readdir(path.join(dir, '.setjoin-quarantine'));
			expect(qFiles1.some((n) => n.endsWith('-a.txt'))).toBe(true);
			const q1Name = qFiles1.find((n) => n.endsWith('-a.txt')) as string;
			expect(await readFile(path.join(dir, '.setjoin-quarantine', q1Name), 'utf8')).toBe('nested mount live');

			const idExdevQ = '9f020202-0202-4202-8202-020202020202';
			const capExdevRel = `mount/.setjoin-tmp-mv-${idExdevQ}`;
			await writeFile(path.join(dir, capExdevRel), 'nested mount crash');
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idExdevQ}.json`),
				JSON.stringify({
					oldRelPath: 'mount/crashed.txt',
					newRelPath: 'mount/dest.txt',
					stagedTargets: [],
					inboundNodeId: 81,
					captureRelPath: capExdevRel,
				}),
			);
			const scope = { serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir };
			await mExdev.replayStoppedChanges(scope, async () => {});
			expect(mExdev.hasUnresolvedInboundMoves()).toBe(false);
			expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idExdevQ}.json`))).toBe(false);
			expect(existsSync(path.join(dir, capExdevRel))).toBe(false);
			const qFiles2 = await readdir(path.join(dir, '.setjoin-quarantine'));
			const q2Name = qFiles2.find((n) => n.endsWith('-crashed.txt')) as string;
			expect(q2Name).toBeDefined();
			expect(await readFile(path.join(dir, '.setjoin-quarantine', q2Name), 'utf8')).toBe('nested mount crash');

			// 2) Read-only mirror root falls back to source-dir journal so moves inside writable sub/ succeed:
			await mkdir(path.join(dir, 'sub'), { recursive: true });
			await writeFile(path.join(dir, 'sub', 'doc.txt'), 'writable sub body');
			const mRoRoot = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				writeFileFn: async (targetPath, data, opts) => {
					if (path.dirname(targetPath) === dir) {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					return fsMod.writeFile(targetPath, data, opts);
				},
			});
			expect(await mRoRoot.moveLocalExclusive('sub/doc.txt', 'sub/doc (conflict d 2026-07-09).txt')).toBe('moved');
			expect(existsSync(path.join(dir, 'sub', 'doc.txt'))).toBe(false);
			expect(await readFile(path.join(dir, 'sub', 'doc (conflict d 2026-07-09).txt'), 'utf8')).toBe('writable sub body');
			expect((await readdir(path.join(dir, 'sub'))).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);
		});

		it('revokePath captures before EXDEV copy so concurrent saves survive, cold-restart SQLite journal shields cross-dir moves, and quarantine recovery deduplicates', async () => {
			const fsMod = await import('node:fs/promises');
			// 1) revokePath with EXDEV + concurrent replacement of mount/secret.txt during copy:
			await mkdir(path.join(dir, 'mount'), { recursive: true });
			await writeFile(path.join(dir, 'mount', 'secret.txt'), 'old revoked bytes');
			const mRevoke = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					if (path.dirname(a) !== path.dirname(b)) {
						const err = new Error('EXDEV') as NodeJS.ErrnoException;
						err.code = 'EXDEV';
						throw err;
					}
					await fsMod.link(a, b);
					if (path.basename(a).startsWith('.setjoin-tmp-q-')) {
						// Simulate an atomic editor save at the user path right before private temp unlink.
						await fsMod.writeFile(path.join(dir, 'mount', 'secret.txt'), 'new user save');
					}
				},
				renameFn: async (a, b) => {
					if (path.dirname(a) !== path.dirname(b)) {
						const err = new Error('EXDEV') as NodeJS.ErrnoException;
						err.code = 'EXDEV';
						throw err;
					}
					return fsMod.rename(a, b);
				},
			});
			expect(await mRevoke.revokePath('mount/secret.txt', true)).toBe('quarantined');
			expect(await readFile(path.join(dir, 'mount', 'secret.txt'), 'utf8')).toBe('new user save');
			const qRevoke = await readdir(path.join(dir, '.setjoin-quarantine'));
			const qSecret = qRevoke.find((n) => n.endsWith('-secret.txt')) as string;
			expect(qSecret).toBeDefined();
			expect(await readFile(path.join(dir, '.setjoin-quarantine', qSecret), 'utf8')).toBe('old revoked bytes');
			expect((await readdir(path.join(dir, 'mount'))).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);
			expect((await readdir(path.join(dir, '.setjoin-quarantine'))).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);

			// 2) Read-only mirror root writes journal to restricted/ AND SQLite dc_meta; cold restart with unreadable restricted/ still shields outside.txt:
			await mkdir(path.join(dir, 'restricted'), { recursive: true });
			await writeFile(path.join(dir, 'restricted', 'old.txt'), 'cross dir ro-root');
			const m82 = await hashFile(path.join(dir, 'restricted', 'old.txt'));
			await index.upsertNode({
				nodeId: 82, spaceId: SPACE, parentId: null, kind: 'file', name: 'outside82.txt', deletedAt: null,
				headVersionId: 1, contentSha256: m82.contentSha256, sizeBytes: m82.size, contentType: 'text/plain',
			});
			await index.upsertMirror({
				nodeId: 82, spaceId: SPACE, relPath: 'restricted/old.txt', diskSha256: m82.contentSha256,
				diskSize: m82.size, diskMtimeMs: 1, baseVersionId: 1, materializedOfVersion: null,
			});
			const origUpsertMirror = index.upsertMirror.bind(index);
			let failUpsert = true;
			index.upsertMirror = async (row) => {
				if (failUpsert && row.nodeId === 82) {
					throw new Error('simulated crash before dc_mirror commit');
				}
				return origUpsertMirror(row);
			};
			const mRo = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				writeFileFn: async (targetPath, data, opts) => {
					if (path.dirname(targetPath) === dir) {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					return fsMod.writeFile(targetPath, data, opts);
				},
			});
			await expect(mRo.moveLocal(82, 'restricted/old.txt', 'outside82.txt')).rejects.toThrow('simulated crash');
			failUpsert = false;
			index.upsertMirror = origUpsertMirror;
			expect((await index.listMoveJournals(SPACE, dir)).length).toBe(1);
			expect((await readdir(dir)).filter((n) => n.startsWith('.setjoin-tmp-meta-'))).toEqual([]);
			expect((await readdir(path.join(dir, 'restricted'))).some((n) => n.startsWith('.setjoin-tmp-meta-'))).toBe(true);

			const scope = { serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir };
			await index.saveStoppedWatchPaths(scope, ['outside82.txt']);
			let blockRestricted = true;
			const mCold = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				readdirFn: async (d) => {
					if (blockRestricted && path.basename(d) === 'restricted') {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					return fsMod.readdir(d, { withFileTypes: true });
				},
				lstatFn: async (p) => {
					if (blockRestricted && p.includes(`${path.sep}restricted${path.sep}`)) {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					return fsMod.lstat(p);
				},
			});
			const coldIntake1: string[] = [];
			await mCold.replayStoppedChanges(scope, async (c) => { coldIntake1.push(c.relPath); });
			expect(coldIntake1).toEqual([]);
			expect(mCold.hasUnresolvedInboundMoves()).toBe(true);
			expect((await index.getMirror(82))?.relPath).toBe('restricted/old.txt');

			blockRestricted = false;
			const coldIntake2: string[] = [];
			await mCold.replayStoppedChanges(scope, async (c) => { coldIntake2.push(c.relPath); });
			expect(coldIntake2).toEqual([]);
			expect(mCold.hasUnresolvedInboundMoves()).toBe(false);
			expect((await index.getMirror(82))?.relPath).toBe('outside82.txt');
			expect(await index.listMoveJournals(SPACE, dir)).toEqual([]);
			expect((await readdir(path.join(dir, 'restricted'))).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);

			// 3) Crash after EXDEV quarantine copy + stray .setjoin-tmp-q-* sweeps cleanly without creating a second quarantine copy:
			const idQDedup = '9f030303-0303-4303-8303-030303030303';
			const strayQ = '.setjoin-tmp-q-99999999';
			await writeFile(path.join(dir, '.setjoin-quarantine', strayQ), 'partial q');
			await writeFile(path.join(dir, '.setjoin-quarantine', '12345-crashed.txt'), 'already quarantined');
			await writeFile(path.join(dir, 'mount', `.setjoin-tmp-mv-${idQDedup}`), 'already quarantined');
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idQDedup}.json`),
				JSON.stringify({
					oldRelPath: 'mount/crashed.txt',
					newRelPath: 'mount/dest.txt',
					stagedTargets: [],
					inboundNodeId: 83,
					captureRelPath: `mount/.setjoin-tmp-mv-${idQDedup}`,
					quarantineRelPath: '.setjoin-quarantine/12345-crashed.txt',
				}),
			);
			const mQRecover = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await mQRecover.replayStoppedChanges(scope, async () => {});
			expect(mQRecover.hasUnresolvedInboundMoves()).toBe(false);
			expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idQDedup}.json`))).toBe(false);
			expect(existsSync(path.join(dir, 'mount', `.setjoin-tmp-mv-${idQDedup}`))).toBe(false);
			expect(existsSync(path.join(dir, '.setjoin-quarantine', strayQ))).toBe(false);
			expect((await readdir(path.join(dir, '.setjoin-quarantine'))).filter((n) => n.endsWith('-crashed.txt'))).toEqual(['12345-crashed.txt']);
		});

		it('quarantine rejects impostor occupants by content hash, fails closed when SQLite fallback fails, and deduplicates interrupted EXDEV revokes', async () => {
			const fsMod = await import('node:fs/promises');
			const scope = { serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir };
			await mkdir(path.join(dir, 'mount'), { recursive: true });
			await mkdir(path.join(dir, '.setjoin-quarantine'), { recursive: true });

			// 1) Impostor file at quarantineRelPath must NOT be treated as matching the capture:
			const idImpostor = '9f040404-0404-4404-8404-040404040404';
			await writeFile(path.join(dir, '.setjoin-quarantine', '12345-impostor.txt'), 'unrelated file content');
			await writeFile(path.join(dir, 'mount', `.setjoin-tmp-mv-${idImpostor}`), 'precious captured bytes');
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idImpostor}.json`),
				JSON.stringify({
					oldRelPath: 'mount/impostor.txt',
					newRelPath: 'mount/dest.txt',
					stagedTargets: [],
					inboundNodeId: 84,
					captureRelPath: `mount/.setjoin-tmp-mv-${idImpostor}`,
					quarantineRelPath: '.setjoin-quarantine/12345-impostor.txt',
				}),
			);
			const mImpostor = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async () => {
					const err = new Error('ENOTSUP') as NodeJS.ErrnoException;
					err.code = 'ENOTSUP';
					throw err;
				},
				renameFn: async (a, b) => {
					if (path.dirname(a) !== path.dirname(b)) {
						const err = new Error('EXDEV') as NodeJS.ErrnoException;
						err.code = 'EXDEV';
						throw err;
					}
					return fsMod.rename(a, b);
				},
			});
			await mImpostor.replayStoppedChanges(scope, async () => {});
			expect(mImpostor.hasUnresolvedInboundMoves()).toBe(false);
			expect(await readFile(path.join(dir, '.setjoin-quarantine', '12345-impostor.txt'), 'utf8')).toBe('unrelated file content');
			const qImpostor = await readdir(path.join(dir, '.setjoin-quarantine'));
			const preservedImp = qImpostor.find((n) => n !== '12345-impostor.txt' && n.endsWith('-impostor.txt')) as string;
			expect(preservedImp).toBeDefined();
			expect(await readFile(path.join(dir, '.setjoin-quarantine', preservedImp), 'utf8')).toBe('precious captured bytes');
			expect(existsSync(path.join(dir, `.setjoin-tmp-meta-${idImpostor}.json`))).toBe(false);
			expect(existsSync(path.join(dir, 'mount', `.setjoin-tmp-mv-${idImpostor}`))).toBe(false);

			// 2) Read-only mirror root + failing SQLite saveMoveJournal rejects BEFORE capturing source file:
			await mkdir(path.join(dir, 'sub'), { recursive: true });
			await writeFile(path.join(dir, 'sub', 'no-db.txt'), 'stays put');
			const origSaveMoveJournal = index.saveMoveJournal.bind(index);
			index.saveMoveJournal = async () => {
				throw new Error('sqlite busy');
			};
			const mNoDb = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				writeFileFn: async (targetPath, data, opts) => {
					if (path.dirname(targetPath) === dir) {
						const err = new Error('EACCES') as NodeJS.ErrnoException;
						err.code = 'EACCES';
						throw err;
					}
					return fsMod.writeFile(targetPath, data, opts);
				},
			});
			await expect(mNoDb.moveLocalExclusive('sub/no-db.txt', 'sub/no-db-moved.txt')).rejects.toThrow('sqlite busy');
			index.saveMoveJournal = origSaveMoveJournal;
			expect(await readFile(path.join(dir, 'sub', 'no-db.txt'), 'utf8')).toBe('stays put');
			expect((await readdir(path.join(dir, 'sub'))).filter((n) => n.startsWith('.setjoin-tmp-'))).toEqual([]);

			// 3) Interrupted EXDEV revoke capture deduplicates via kind='revoke' SQLite journal:
			const idRevDedup = '9f050505-0505-4505-8505-050505050505';
			await writeFile(path.join(dir, '.setjoin-quarantine', '77777-secret.txt'), 'revoked payload');
			await writeFile(path.join(dir, 'mount', `.setjoin-tmp-revoke-${idRevDedup}`), 'revoked payload');
			await index.saveMoveJournal(
				SPACE,
				dir,
				idRevDedup,
				JSON.stringify({
					kind: 'revoke',
					captureRelPath: `mount/.setjoin-tmp-revoke-${idRevDedup}`,
					quarantineRelPath: '.setjoin-quarantine/77777-secret.txt',
				}),
			);
			const mRevRecover = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await mRevRecover.replayStoppedChanges(scope, async () => {});
			expect(existsSync(path.join(dir, 'mount', `.setjoin-tmp-revoke-${idRevDedup}`))).toBe(false);
			expect(await index.listMoveJournals(SPACE, dir)).toEqual([]);
			expect((await readdir(path.join(dir, '.setjoin-quarantine'))).filter((n) => n.endsWith('-secret.txt'))).toEqual(['77777-secret.txt']);
		});

		it('quarantine avoids concurrent EEXIST overwrites on same-mount link and ENOTSUP direct-wx, updates journals on retry, fails closed on DB error, and preserves EXDEV modes', async () => {
			const fsMod = await import('node:fs/promises');
			const scope = { serverOrigin: 'https://drive.local', userId: 1, spaceId: SPACE, root: dir };
			await mkdir(path.join(dir, 'mount'), { recursive: true });
			await mkdir(path.join(dir, '.setjoin-quarantine'), { recursive: true });

			// 1) Same-mount concurrent occupant arriving right before linkFn gets EEXIST and is NEVER overwritten:
			await writeFile(path.join(dir, 'race-link.txt'), 'revoked same-mount');
			let injectedSameMount = false;
			let racedDestAbs = '';
			const mSameRace = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					if (!injectedSameMount && path.basename(path.dirname(b)) === '.setjoin-quarantine') {
						injectedSameMount = true;
						racedDestAbs = b;
						await fsMod.writeFile(b, 'innocent concurrent occupant');
					}
					return fsMod.link(a, b);
				},
			});
			expect(await mSameRace.revokePath('race-link.txt', true)).toBe('quarantined');
			expect(injectedSameMount).toBe(true);
			expect(await readFile(racedDestAbs, 'utf8')).toBe('innocent concurrent occupant');
			const qSame = (await readdir(path.join(dir, '.setjoin-quarantine'))).filter((n) => n.endsWith('-race-link.txt'));
			expect(qSame).toHaveLength(2);
			const qSameOther = qSame.find((n) => path.join(dir, '.setjoin-quarantine', n) !== racedDestAbs) as string;
			expect(await readFile(path.join(dir, '.setjoin-quarantine', qSameOther), 'utf8')).toBe('revoked same-mount');

			// 2) ENOTSUP direct-wx fallback rejects concurrent occupant at picked destination without overwriting:
			await writeFile(path.join(dir, 'race-wx.txt'), 'revoked wx bytes');
			const mWxRace = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async () => {
					const err = new Error('ENOTSUP') as NodeJS.ErrnoException;
					err.code = 'ENOTSUP';
					throw err;
				},
			});
			const pickOrig = (mWxRace as unknown as { pickQuarantineRelPath: (r: string, u?: boolean) => Promise<string> }).pickQuarantineRelPath.bind(mWxRace);
			let injectedWx = false;
			let wxOccupantAbs = '';
			(mWxRace as unknown as { pickQuarantineRelPath: (r: string, u?: boolean) => Promise<string> }).pickQuarantineRelPath = async (r, u) => {
				const picked = await pickOrig(r, u);
				if (!injectedWx && r === 'race-wx.txt') {
					injectedWx = true;
					wxOccupantAbs = path.join(dir, picked);
					await writeFile(wxOccupantAbs, 'concurrent wx occupant');
				}
				return picked;
			};
			expect(await mWxRace.revokePath('race-wx.txt', true)).toBe('quarantined');
			expect(injectedWx).toBe(true);
			expect(await readFile(wxOccupantAbs, 'utf8')).toBe('concurrent wx occupant');
			const qWx = (await readdir(path.join(dir, '.setjoin-quarantine'))).filter((n) => n.endsWith('-race-wx.txt'));
			expect(qWx).toHaveLength(2);
			const qWxOther = qWx.find((n) => path.join(dir, '.setjoin-quarantine', n) !== wxOccupantAbs) as string;
			expect(await readFile(path.join(dir, '.setjoin-quarantine', qWxOther), 'utf8')).toBe('revoked wx bytes');

			// 3) revokePath fails closed (never publishes quarantine copy) when SQLite saveMoveJournal throws:
			await writeFile(path.join(dir, 'mount', 'db-fail.txt'), 'must not publish without journal');
			const qBeforeDbFail = new Set(await readdir(path.join(dir, '.setjoin-quarantine')));
			const savedRevoke = index.saveMoveJournal.bind(index);
			index.saveMoveJournal = async () => {
				throw new Error('sqlite read-only');
			};
			const mRevDbFail = new FolderMirror({ root: dir, spaceId: SPACE, http: fakeHttp(), index });
			await expect(mRevDbFail.revokePath('mount/db-fail.txt', true)).rejects.toThrow('sqlite read-only');
			index.saveMoveJournal = savedRevoke;
			expect(existsSync(path.join(dir, 'mount', 'db-fail.txt'))).toBe(false);
			expect((await readdir(path.join(dir, '.setjoin-quarantine'))).filter((n) => !qBeforeDbFail.has(n))).toEqual([]);
			const capRevFiles = (await readdir(path.join(dir, 'mount'))).filter((n) => n.startsWith('.setjoin-tmp-revoke-'));
			expect(capRevFiles).toHaveLength(1);
			expect(await readFile(path.join(dir, 'mount', capRevFiles[0]), 'utf8')).toBe('must not publish without journal');

			// Recovery picks up that un-journaled revoke capture, writes the revoke journal, and quarantines it cleanly:
			await mRevDbFail.replayStoppedChanges(scope, async () => {});
			expect((await readdir(path.join(dir, 'mount'))).filter((n) => n.startsWith('.setjoin-tmp-revoke-'))).toEqual([]);
			expect(
				(await readdir(path.join(dir, '.setjoin-quarantine'))).some((n) => n.includes('.setjoin-tmp-revoke-')),
			).toBe(true);

			// 4) strayRevokes updates SQLite revoke journal BEFORE publishing when prior recordedQRel has an impostor, so a crash before unlink deduplicates:
			const idStrayUpd = '9f060606-0606-4606-8606-060606060606';
			const strayCapRel = `mount/.setjoin-tmp-revoke-${idStrayUpd}`;
			const impostorQRel = '.setjoin-quarantine/88888-impostor-rev.txt';
			await writeFile(path.join(dir, impostorQRel), 'different occupant');
			await writeFile(path.join(dir, strayCapRel), 'stray revoke payload');
			await index.saveMoveJournal(
				SPACE,
				dir,
				idStrayUpd,
				JSON.stringify({ kind: 'revoke', captureRelPath: strayCapRel, quarantineRelPath: impostorQRel }),
			);
			let seenUpdatedQRel = '';
			const mStraySpy = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					if (path.basename(a) === `.setjoin-tmp-revoke-${idStrayUpd}`) {
						const rows = await index.listMoveJournals(SPACE, dir);
						const row = rows.find((r) => r.moveId === idStrayUpd);
						seenUpdatedQRel = row ? (JSON.parse(row.json).quarantineRelPath as string) : '';
					}
					return fsMod.link(a, b);
				},
			});
			await mStraySpy.replayStoppedChanges(scope, async () => {});
			expect(seenUpdatedQRel.startsWith('.setjoin-quarantine/')).toBe(true);
			expect(seenUpdatedQRel).not.toBe(impostorQRel);
			expect(await readFile(path.join(dir, seenUpdatedQRel), 'utf8')).toBe('stray revoke payload');
			expect(await readFile(path.join(dir, impostorQRel), 'utf8')).toBe('different occupant');
			expect(existsSync(path.join(dir, strayCapRel))).toBe(false);

			// 5) Move journal updates quarantineRelPath BEFORE publishing when quarantineTmp hits EEXIST retry:
			await mkdir(path.join(dir, 'submode'), { recursive: true });
			await writeFile(path.join(dir, 'submode', 'doc.txt'), 'move quarantine retry bytes');
			let injectedMoveQ = false;
			let moveRetryOccupant = '';
			let journaledBeforeLink = '';
			let capturedMoveId = '';
			const mMoveQRetry = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					const baseA = path.basename(a);
					if (baseA.startsWith('.setjoin-tmp-mv-') && path.basename(path.dirname(b)) === '.setjoin-quarantine') {
						capturedMoveId = baseA.slice('.setjoin-tmp-mv-'.length);
						if (!injectedMoveQ) {
							injectedMoveQ = true;
							moveRetryOccupant = b;
							await fsMod.writeFile(b, 'occupant during move quarantine');
						} else {
							const metaRaw = await readFile(path.join(dir, `.setjoin-tmp-meta-${capturedMoveId}.json`), 'utf8');
							journaledBeforeLink = JSON.parse(metaRaw).quarantineRelPath as string;
						}
					}
					return fsMod.link(a, b);
				},
			});
			// Force restore rollback failure so moveLocal(91, ...) quarantines tmpAbs:
			const origPlace = (mMoveQRetry as unknown as { placeExclusive: (...args: unknown[]) => Promise<unknown> }).placeExclusive.bind(mMoveQRetry);
			(mMoveQRetry as unknown as { placeExclusive: (...args: unknown[]) => Promise<unknown> }).placeExclusive = async () => {
				throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' });
			};
			const moveQRes = await mMoveQRetry.moveLocal(91, 'submode/doc.txt', 'submode/new.txt');
			(mMoveQRetry as unknown as { placeExclusive: (...args: unknown[]) => Promise<unknown> }).placeExclusive = origPlace;
			expect(moveQRes).toBe('blocked');
			expect(injectedMoveQ).toBe(true);
			expect(journaledBeforeLink.startsWith('.setjoin-quarantine/')).toBe(true);
			expect(path.join(dir, journaledBeforeLink)).not.toBe(moveRetryOccupant);
			expect(await readFile(moveRetryOccupant, 'utf8')).toBe('occupant during move quarantine');
			expect(await readFile(path.join(dir, journaledBeforeLink), 'utf8')).toBe('move quarantine retry bytes');

			// 5b) Pass 2 recovery also updates move journal quarantineRelPath BEFORE publishing on EEXIST retry:
			const idP2Retry = '9f070707-0707-4707-8707-070707070707';
			await writeFile(path.join(dir, 'submode', `.setjoin-tmp-mv-${idP2Retry}`), 'pass2 retry bytes');
			const p2OrigQ = '.setjoin-quarantine/99999-p2-race.txt';
			await writeFile(
				path.join(dir, `.setjoin-tmp-meta-${idP2Retry}.json`),
				JSON.stringify({
					oldRelPath: 'submode/p2.txt',
					newRelPath: 'submode/p2-new.txt',
					attemptedRelPaths: ['submode/p2-new.txt'],
					stagedTargets: [],
					inboundNodeId: 92,
					rollingBack: true,
					captureRelPath: `submode/.setjoin-tmp-mv-${idP2Retry}`,
					quarantineRelPath: p2OrigQ,
				}),
			);
			let injectedP2Race = false;
			let p2UpdatedJournalQ = '';
			const mP2Retry = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					if (path.basename(a) === `.setjoin-tmp-mv-${idP2Retry}` && path.basename(path.dirname(b)) === '.setjoin-quarantine') {
						if (!injectedP2Race) {
							injectedP2Race = true;
							await fsMod.writeFile(b, 'pass2 concurrent occupant');
						} else {
							const metaRaw = await readFile(path.join(dir, `.setjoin-tmp-meta-${idP2Retry}.json`), 'utf8');
							p2UpdatedJournalQ = JSON.parse(metaRaw).quarantineRelPath as string;
						}
					}
					return fsMod.link(a, b);
				},
			});
			const origPlaceP2 = (mP2Retry as unknown as { placeExclusive: (...args: unknown[]) => Promise<unknown> }).placeExclusive.bind(mP2Retry);
			(mP2Retry as unknown as { placeExclusive: (...args: unknown[]) => Promise<unknown> }).placeExclusive = async () => {
				throw Object.assign(new Error('ENOTSUP'), { code: 'ENOTSUP' });
			};
			await mP2Retry.replayStoppedChanges(scope, async () => {});
			(mP2Retry as unknown as { placeExclusive: (...args: unknown[]) => Promise<unknown> }).placeExclusive = origPlaceP2;
			expect(injectedP2Race).toBe(true);
			expect(p2UpdatedJournalQ.startsWith('.setjoin-quarantine/')).toBe(true);
			expect(p2UpdatedJournalQ).not.toBe(p2OrigQ);
			expect(await readFile(path.join(dir, p2OrigQ), 'utf8')).toBe('pass2 concurrent occupant');
			expect(await readFile(path.join(dir, p2UpdatedJournalQ), 'utf8')).toBe('pass2 retry bytes');

			// 6) placeExclusive EXDEV staging copy preserves restricted 0600 file permissions:
			await mkdir(path.join(dir, 'srcp'), { recursive: true });
			await mkdir(path.join(dir, 'dstp'), { recursive: true });
			await writeFile(path.join(dir, 'srcp', 'priv.key'), 'secret key bytes', { mode: 0o600 });
			await fsMod.chmod(path.join(dir, 'srcp', 'priv.key'), 0o600);
			const mPerm = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async (a, b) => {
					if (path.dirname(a) !== path.dirname(b)) {
						const err = new Error('EXDEV') as NodeJS.ErrnoException;
						err.code = 'EXDEV';
						throw err;
					}
					return fsMod.link(a, b);
				},
				renameFn: async (a, b) => {
					if (path.dirname(a) !== path.dirname(b)) {
						const err = new Error('EXDEV') as NodeJS.ErrnoException;
						err.code = 'EXDEV';
						throw err;
					}
					return fsMod.rename(a, b);
				},
			});
			expect(await mPerm.moveLocalExclusive('srcp/priv.key', 'dstp/priv.key')).toBe('moved');
			const dstSt = await fsMod.stat(path.join(dir, 'dstp', 'priv.key'));
			expect(dstSt.mode & 0o777).toBe(0o600);
		});

		it.each(['retry', 'copy-error'] as const)('Phase C direct-wx preserves a concurrent replacement made after exclusive open (%s)', async (outcome) => {
			const { unlink } = await import('node:fs/promises');
			const { vi } = await import('vitest');
			const logicalRel = 'report.bin';
			const sourceAbs = path.join(dir, logicalRel);
			const captured = Buffer.alloc(2 * 64 * 1024 + 37);
			for (let i = 0; i < captured.length; i++) captured[i] = i % 251;
			await writeFile(sourceAbs, captured);

			const replacement = Buffer.from('independent replacement');
			const replacementAbs = path.join(dir, 'replacement.bin');
			await writeFile(replacementAbs, replacement);

			// Disk-backed revoke journal so its contents survive a rejected call.
			const journalAbs = path.join(dir, 'revoke-journal.json');
			const saveSpy = vi.spyOn(index, 'saveMoveJournal').mockImplementation(async (_space, _root, _id, payload) => {
				await writeFile(journalAbs, payload);
			});
			const delSpy = vi.spyOn(index, 'deleteMoveJournal').mockImplementation(async () => {
				await unlink(journalAbs);
			});
			const readJournal = async (): Promise<{ captureRelPath: string; quarantineRelPath: string }> =>
				JSON.parse(await readFile(journalAbs, 'utf8'));

			const mirror = new FolderMirror({
				root: dir,
				spaceId: SPACE,
				http: fakeHttp(),
				index,
				linkFn: async () => {
					throw Object.assign(new Error('hardlinks unsupported'), { code: 'ENOTSUP' });
				},
			});
			const copyTarget = mirror as unknown as {
				copyFdChunks: (srcFh: unknown, dstFh: unknown) => Promise<void>;
				moveIntoQuarantine: (s: string, l: string, u?: boolean) => Promise<string>;
			};
			const copy = copyTarget.copyFdChunks.bind(mirror);
			const attempts: string[] = [];
			let captureAbs = '';
			const copyError = new Error('injected copy failure');
			const copySpy = vi.spyOn(copyTarget, 'copyFdChunks').mockImplementation(async (srcFh, dstFh) => {
				const journal = await readJournal();
				const destAbs = path.join(dir, journal.quarantineRelPath);
				attempts.push(journal.quarantineRelPath);
				if (attempts.length === 1) {
					captureAbs = path.join(dir, journal.captureRelPath);
					expect(await readFile(captureAbs)).toEqual(captured);
					const typedDst = dstFh as { stat: () => Promise<{ dev: number; ino: number }>; write: (b: Buffer) => Promise<unknown> };
					const opened = await typedDst.stat();
					expect(await stat(destAbs)).toMatchObject({ dev: opened.dev, ino: opened.ino });
					await rename(replacementAbs, destAbs);
					if (outcome === 'copy-error') {
						await typedDst.write(captured.subarray(0, 17));
						throw copyError;
					}
				}
				await copy(srcFh, dstFh);
			});

			try {
				const publication = copyTarget.moveIntoQuarantine(sourceAbs, logicalRel, false);
				if (outcome === 'retry') {
					const publishedRel = await publication;
					expect(attempts).toHaveLength(2);
					expect(publishedRel).toBe(attempts[1]);
					expect(publishedRel).not.toBe(attempts[0]);
					expect(await readFile(path.join(dir, publishedRel))).toEqual(captured);
					await expect(stat(captureAbs)).rejects.toMatchObject({ code: 'ENOENT' });
					await expect(stat(journalAbs)).rejects.toMatchObject({ code: 'ENOENT' });
				} else {
					await expect(publication).rejects.toBe(copyError);
					expect(attempts).toHaveLength(1);
					const journal = await readJournal();
					expect(journal.quarantineRelPath).toBe(attempts[0]);
					expect(path.join(dir, journal.captureRelPath)).toBe(captureAbs);
					expect(await readFile(captureAbs)).toEqual(captured);
				}
				expect(await readFile(path.join(dir, attempts[0]))).toEqual(replacement);
			} finally {
				copySpy.mockRestore();
				delSpy.mockRestore();
				saveSpy.mockRestore();
			}
		});
	});
});
