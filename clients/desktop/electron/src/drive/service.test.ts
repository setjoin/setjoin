import { mkdir, mkdtemp, readdir, readFile, realpath, rm, rename, stat, symlink, writeFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { FetchLike } from '../../../../../webmail/src/lib/drive/sync/types.js';
import { SqlMirrorIndex } from '../../../../../webmail/src/lib/drive/sync/schema.js';
import { ROOT_MARKER_FILE_NAME } from '../../../../../webmail/src/lib/drive/sync/rootSelection.js';
import type { NativeBinding } from '../native.js';
import { MirrorService, TRAY_STRINGS, makeDriveMirrorHandlers, normalizeLocale } from './service.js';
import { createLocalOfficeLauncher } from '../office/local.js';
import { buildBridge } from '../bridge.js';
import { WindowsRoots } from './windowsRoot.js';
import { FolderMirror } from './mirror.js';
import { FakeDriveServer } from './testing/fakeDriveServer.js';

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

/** The fake server accepts this JWT-shaped bearer with a stable account ID. */
function fakeJwt(uid: number): string {
	const payload = Buffer.from(JSON.stringify({ uid })).toString('base64url');
	return `h.${payload}.s`;
}

function rootOf(service: MirrorService, spaceId = 1): string {
	const root = service.activeRoot(spaceId);
	if (!root) throw new Error(`Missing mirror for space ${spaceId}`);
	return root;
}

function fakeFetch(spaces: Array<{
	id: number;
	name: string;
	classification?: string;
	role?: string;
	changeSeq?: number;
	aclMode?: 'acl' | 'legacy' | 'shadow';
}>): FetchLike {
	return async (input, init) => {
		const url = new URL(input);
		if (url.pathname.endsWith('/spaces') && init?.method === undefined) {
			return jsonResponse(
				spaces.map((s) => ({ classification: 'regular', role: 'manager', changeSeq: 0, aclMode: 'acl', aclEpoch: 0, ...s }))
			);
		}
		if (url.pathname.endsWith('/access-invalidations')) {
			return jsonResponse({ cursor: null, epoch: '0', invalidations: [], hasMore: false, fullReconcile: false });
		}
		if (url.pathname.endsWith('/visibility-snapshot')) {
			return jsonResponse({ epoch: '0', rootCapabilities: ['create_child'], nodes: [], nextAfter: '0', hasMore: false });
		}
		if (/\/spaces\/\d+\/tree$/.test(url.pathname)) return jsonResponse([]);
		if (url.pathname.endsWith('/native-token') && init?.method === 'POST') {
			return jsonResponse({ token: 'renewed-token', expiresAt: new Date(Date.now() + 3_600_000).toISOString() });
		}
		return jsonResponse([]);
	};
}

function fakeNative(dbOpenThrows = false): NativeBinding {
	// ponytail: a real in-memory table isn't worth building here — the
	// SqlMirrorIndex/schema.ts contract already has its own node:sqlite oracle
	// test (schema.test.ts); this fake only needs to not throw so
	// MirrorService's plumbing (config -> reconcile -> sync pass) can be
	// exercised end to end against an always-empty index.
	return {
		vaultOpen: () => true,
		vaultIsUnlocked: () => true,
		vaultListTotp: () => [],
		vaultGenerateTotp: () => '000000',
		secureStoreGet: () => null,
		secureStoreSet: () => {},
		secureStoreRemove: () => {},
		dbOpen: vi.fn(() => {
			if (dbOpenThrows) throw new Error('vault locked');
		}),
		dbIsOpen: () => true,
		dbExec: vi.fn(() => 0),
		dbExecSchemaInit: () => 0,
		dbTransactionBatch: () => 0,
		attachmentCacheOffset: () => 0,
		attachmentCacheAppend: () => 0,
		dbMigrateStore: () => '{"version":3}',
		dbQuery: vi.fn(() => '[]'),
		dbWipe: vi.fn(),
		driveImportFile: vi.fn(async () => '{"contentSha256":"","size":0,"chunks":[]}'),
		driveFetchChunk: vi.fn(async () => {}),
		drivePushChunk: vi.fn(async () => 200),
		driveHasChunk: () => false,
		driveDeleteChunks: () => 0,
		driveSetConfinement: () => {},
		driveServeStart: vi.fn(async () => '{"port":0}'),
		driveServeGrant: () => '/t/fake',
		driveServeRevoke: () => {},
		driveServeStop: () => {},
		mamStoreDeviceId: () => {},
		mamStorePolicy: () => {},
		mamGetPolicy: () => null,
		mamMarkWiped: () => {},
		mamIsWiped: () => false,
		mamClearWiped: () => {},
	};
}

/** A real node:sqlite-backed fake (P4 Task 16 tests need actual dc_mirror
 *  rows to resolve nodeId<->relPath for chmod/soft-checkout — the always-empty
 *  `fakeNative()` above can't express that). `db` is exposed so a test can
 *  seed rows directly through the SAME connection MirrorService's
 *  `nativeDbLike` wrapper reads via native.dbExec/dbQuery. A temporary
 *  filename lets restart tests close and reopen an actual SQLite file. */
function sqliteBackedNative(filename = ':memory:'): NativeBinding & { db: DatabaseSync } {
	const db = new DatabaseSync(filename);
	const base = fakeNative();
	return {
		...base,
		db,
		dbOpen: vi.fn(() => {}),
		dbExec: (_appKey, sql, paramsJson) => {
			const r = db.prepare(sql).run(...(JSON.parse(paramsJson) as never[]));
			return Number(r.changes);
		},
		dbQuery: (_appKey, sql, paramsJson) =>
			JSON.stringify(db.prepare(sql).all(...(JSON.parse(paramsJson) as never[]))),
	};
}

function testMirrorIndex(native: NativeBinding): SqlMirrorIndex {
	return new SqlMirrorIndex({
		exec: async (sql, params = []) => native.dbExec('drive', sql, JSON.stringify(params)),
		query: async (sql, params = []) => JSON.parse(native.dbQuery('drive', sql, JSON.stringify(params))),
	});
}

interface LockRowFixture {
	nodeId: number;
	name: string;
	holderId: number;
	holderName: string | null;
	mode: 'soft' | 'hard';
	branchId: number | null;
	acquiredAt: string;
	expiresAt: string;
	deviceLabel: string | null;
}

/** Extends the base `fakeFetch` with the P4 lock routes: a mutable `locks`
 *  array the test can reassign between passes, and a capture of every
 *  `PUT /files/{id}/lock` body (the auto-soft-checkout assertions). */
function fakeFetchWithLocks(
	spaces: Array<{ id: number; name: string }>,
	state: { locks: LockRowFixture[] },
	lockPutCalls: Array<{ nodeId: number; body: unknown }>
): FetchLike {
	const base = fakeFetch(spaces);
	return async (input, init) => {
		const url = new URL(input);
		const lockMatch = url.pathname.match(/\/files\/(\d+)\/lock$/);
		if (lockMatch && init?.method === 'PUT') {
			const nodeId = Number(lockMatch[1]);
			lockPutCalls.push({ nodeId, body: JSON.parse(init.body as string) });
			return jsonResponse({ status: 'acquired', expiresAt: new Date(Date.now() + 3_600_000).toISOString(), mode: 'soft' });
		}
		if (/\/spaces\/\d+\/locks$/.test(url.pathname)) {
			return jsonResponse({ locks: state.locks });
		}
		// A second (non-anchor) pass calls /changes -- the base fakeFetch's
		// catch-all (`[]`) isn't a valid ChangesPageWire; every test in this
		// file drives at least one such pass via resync().
		if (url.pathname.endsWith('/changes')) {
			return jsonResponse({ newState: '0', changed: [], hasMore: false });
		}
		return base(input, init);
	};
}

async function flush(times = 3): Promise<void> {
	for (let i = 0; i < times; i++) await new Promise((r) => setTimeout(r, 0));
}

function deferred<T>() {
	let resolve!: (value: T) => void;
	let reject!: (error: unknown) => void;
	const promise = new Promise<T>((accept, refuse) => {
		resolve = accept;
		reject = refuse;
	});
	return { promise, resolve, reject };
}

describe('MirrorService', () => {
	let mirrorBase: string;
	let userDataDir: string;

	beforeEach(async () => {
		mirrorBase = await mkdtemp(path.join(tmpdir(), 'drive-svc-root-'));
		userDataDir = await mkdtemp(path.join(tmpdir(), 'drive-svc-data-'));
	});
	afterEach(async () => {
		await rm(mirrorBase, { recursive: true, force: true });
		await rm(userDataDir, { recursive: true, force: true });
	});

	it('requires an authenticated regular space and never falls back to its display name on refusal', async () => {
		const choose = vi.fn(async () => undefined);
		const windowsRoots = new WindowsRoots(userDataDir, {
			choose, review: async () => true, failed: async () => {},
		});
		const native = sqliteBackedNative();
		const svc = new MirrorService({
			native, userDataDir, mirrorBase, windowsRoots,
			fetchFn: fakeFetch([{ id: 1, name: 'Same' }, { id: 2, name: 'Same', classification: 'secure' }]),
			deviceLabel: 'test-device', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
		});
		const origin = 'https://drive.example.test';
		const expires = new Date(Date.now() + 3600000).toISOString();
		try {
			await svc.addWindowsRoot(origin, fakeJwt(11), expires, 2);
			await svc.addWindowsRoot(origin, fakeJwt(11), expires, 3);
			expect(choose).not.toHaveBeenCalled();
			await svc.addWindowsRoot(origin, fakeJwt(11), expires, 1);
			expect(choose).toHaveBeenCalledTimes(1);
			expect(svc.activeRoots()).toEqual([]);
			expect(await readdir(mirrorBase)).toEqual([]);
			await expect(svc.configure({ serverOrigin: 'https://other.example.test', spaces: [] })).rejects.toThrow('origin');
			await expect(svc.refreshToken(fakeJwt(12), expires)).rejects.toThrow('account');
		} finally {
			await svc.stop();
			native.db.close();
		}
	});

	it('rejects an expired Windows menu selection without retiring the current bearer or adding a space', async () => {
		const origin = 'https://drive.example.test';
		const onTokenChange = vi.fn();
		const windowsRoots = new WindowsRoots(userDataDir, {
			choose: async () => undefined, review: async () => true, failed: async () => {},
		});
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, windowsRoots, onTokenChange,
			serverOrigin: origin, fetchFn: fakeFetch([]), deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		try {
			await svc.setPaused(true);
			const token = fakeJwt(11);
			await svc.refreshToken(token, new Date(Date.now() + 3_600_000).toISOString());
			await expect(svc.addWindowsRoot(origin, token, new Date(0).toISOString(), 2)).rejects.toThrow('Invalid Drive bearer');
			expect(onTokenChange).toHaveBeenCalledExactlyOnceWith(origin, token);
			expect((await svc.status()).perSpace).toEqual([]);
		} finally {
			await svc.stop();
		}
	});

	it('refuses a legacy first write before another account can inherit its folder names', async () => {
		const serverOrigin = 'https://drive.example.test';
		const other = { token: fakeJwt(12), expiresAt: '2099-01-01T00:00:00Z' };
		const native = fakeNative();
		const svc = new MirrorService({
			native, userDataDir, mirrorBase, fetchFn: fakeFetch([{ id: 1, name: 'Shared' }]),
			deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		const handlers = makeDriveMirrorHandlers(svc);
		const mirror = buildBridge(async (channel, ...args) => handlers[channel](...args)).driveMirror;
		try {
			await mirror.setPaused(true);
			const legacy = { spaceId: 1, excludes: ['First account only'], acceptUnmanagedAclRisk: false };
			const accepted = await mirror.configure({ serverOrigin, spaces: [legacy] }).then(() => true, () => false);
			const next = await mirror.status(other);
			expect(JSON.stringify(next)).not.toContain('First account only');
			expect(next).toMatchObject({ selectionRevision: 0, selectionCount: 0, perSpace: [] });
			expect(accepted).toBe(false);
			expect(native.dbOpen).not.toHaveBeenCalled();
			await mirror.configure({ serverOrigin, expectedRevision: 0, spaces: [{ ...legacy, excludes: ['Mine'] }] });
			expect(await mirror.status(other)).toMatchObject({ perSpace: [{ excludes: ['Mine'] }] });
		} finally {
			await svc.stop();
		}
	});

	it('requires a revision to replace or clear named folders after blank legacy setup', async () => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, fetchFn: fakeFetch([{ id: 1, name: 'Shared' }]),
			deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		const handlers = makeDriveMirrorHandlers(svc);
		const mirror = buildBridge(async (channel, ...args) => handlers[channel](...args)).driveMirror;
		try {
			await mirror.setPaused(true);
			const blank = { spaceId: 1, excludes: [], acceptUnmanagedAclRisk: false };
			const named = { ...blank, excludes: ['Saved'] };
			await mirror.configure({ serverOrigin, spaces: [blank] });
			expect(await mirror.status(auth)).toMatchObject({ selectionRevision: 1, perSpace: [{ excludes: [] }] });
			await expect(mirror.configure({ serverOrigin, spaces: [named] })).rejects.toThrow();
			await mirror.configure({ serverOrigin, expectedRevision: 1, spaces: [named] });
			await expect(mirror.configure({ serverOrigin, spaces: [blank] })).rejects.toThrow();
			await expect(mirror.configure({ serverOrigin, spaces: [] })).rejects.toThrow();
			expect(await mirror.status(auth)).toMatchObject({ selectionRevision: 2, perSpace: [{ excludes: ['Saved'] }] });
			await mirror.configure({ serverOrigin, expectedRevision: 2, spaces: [blank] });
			expect(await mirror.status(auth)).toMatchObject({ selectionRevision: 3, perSpace: [{ excludes: [] }] });
		} finally {
			await svc.stop();
		}
	});

	it('accepts successive edits after ordinary token handoffs and reordered membership', async () => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const members = [{ id: 1, name: 'Team' }, { id: 2, name: 'Archive' }];
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, fetchFn: fakeFetch(members),
			deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		const handlers = makeDriveMirrorHandlers(svc);
		const mirror = buildBridge(async (channel, ...args) => handlers[channel](...args)).driveMirror;
		try {
			await mirror.setPaused(true);
			expect(await mirror.status(auth)).toMatchObject({ selectionRevision: 0, perSpace: [] });
			const team = { spaceId: 1, excludes: [], acceptUnmanagedAclRisk: false };
			await mirror.configure({ serverOrigin, expectedRevision: 0, spaces: [team] });
			await mirror.refreshToken(auth.token, auth.expiresAt);
			expect(await mirror.status()).not.toHaveProperty('selectionRevision');
			await expect(mirror.configure({ serverOrigin, expectedRevision: 0, spaces: [] })).rejects.toThrow();

			const named = { ...team, excludes: ['Design'] };
			await mirror.configure({ serverOrigin, expectedRevision: 1, spaces: [named] });
			members.reverse();
			await mirror.refreshToken(auth.token, auth.expiresAt);
			expect(JSON.stringify(await mirror.status())).not.toContain('Design');
			await expect(mirror.configure({
				serverOrigin, expectedRevision: 2, spaces: [{ ...team, spaceId: 3 }],
			})).rejects.toThrow();
			const archive = { spaceId: 2, excludes: ['Invoices'], acceptUnmanagedAclRisk: false };
			await mirror.configure({ serverOrigin, expectedRevision: 2, spaces: [named, archive] });
			await mirror.refreshToken(auth.token, auth.expiresAt);
			await mirror.status();
			await expect(mirror.configure({ serverOrigin, expectedRevision: 1, spaces: [team] })).rejects.toThrow();
			expect(await mirror.status(auth)).toMatchObject({
				selectionRevision: 3, selectionCount: 2,
				perSpace: [{ spaceId: 1, excludes: ['Design'] }, { spaceId: 2, excludes: ['Invoices'] }],
			});
		} finally {
			await svc.stop();
		}
	});

	describe('selection interleavings', () => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const team = { id: 1, name: 'Team' };
		const archive = { id: 2, name: 'Archive' };
		const selected = { spaceId: 1, excludes: ['Design'], acceptUnmanagedAclRisk: true };
		const fetchFn = vi.fn(fakeFetchWithLocks([team, archive], { locks: [] }, []));
		let native: ReturnType<typeof sqliteBackedNative>;
		let svc: MirrorService;
		let mirror: ReturnType<typeof buildBridge>['driveMirror'];

		beforeEach(async () => {
			fetchFn.mockReset();
			native = sqliteBackedNative();
			svc = new MirrorService({
				native, userDataDir, mirrorBase, fetchFn, deviceLabel: 'd', locale: 'en', openPath: () => {},
			});
			const handlers = makeDriveMirrorHandlers(svc);
			mirror = buildBridge(async (channel, ...args) => handlers[channel](...args)).driveMirror;
			await mirror.setPaused(true);
			await mirror.status(auth);
			await mirror.configure({ serverOrigin, expectedRevision: 0, spaces: [selected] });
			expect(await mirror.status(auth)).toMatchObject({
				selectionRevision: 1, perSpace: [{ excludes: ['Design'], unmanagedAclRiskAccepted: true }],
			});
			expect(svc.activeRoot(1)).toBeDefined();
		});

		afterEach(async () => {
			await svc.stop();
			native.db.close();
		});

		it.each([
			['token', 'save'], ['settings', 'save'], ['token', 'handoff'], ['settings', 'handoff'],
		])('keeps a save consistent with a simultaneous %s handoff (%s first)', async (kind, first) => {
			const edited = { spaceId: 1, excludes: ['Drafts'], acceptUnmanagedAclRisk: false };
			const config = { serverOrigin, expectedRevision: 1, spaces: [edited] };
			const save = () => mirror.configure(config).then(() => true, () => false);
			const handoff = () => kind === 'token' ? mirror.refreshToken(auth.token, auth.expiresAt) : mirror.status(auth);
			const saved = first === 'save'
				? (await Promise.all([save(), handoff()]))[0]
				: (await Promise.all([handoff(), save()]))[1];
			if (saved) {
				expect(svc.activeRoot(1)).toBeUndefined();
				expect(await mirror.status(auth)).toMatchObject({
					selectionRevision: 2, perSpace: [{ excludes: ['Drafts'], unmanagedAclRiskAccepted: false }],
				});
			} else {
				expect(await mirror.status(auth)).toMatchObject({
					selectionRevision: 1, perSpace: [{ excludes: ['Design'], unmanagedAclRiskAccepted: true }],
				});
				await mirror.configure(config);
			}
			await mirror.configure({ serverOrigin, expectedRevision: 2, spaces: [{ ...edited, excludes: [] }] });
			expect(await mirror.status(auth)).toMatchObject({
				selectionRevision: 3, perSpace: [{ excludes: [], unmanagedAclRiskAccepted: false }],
			});
			expect(svc.activeRoot(1)).toBeUndefined();
		});

		it('never restores a sibling approval while a save overlaps a retiring root', async () => {
			const sibling = { spaceId: 2, excludes: ['Invoices'], acceptUnmanagedAclRisk: true };
			await mirror.configure({ serverOrigin, expectedRevision: 1, spaces: [selected, sibling] });
			fetchFn.mockImplementation(fakeFetch([archive]));
			const { selectionRevision } = await svc.status(auth);
			if (selectionRevision === undefined) throw new Error('Missing selection revision');
			const root = rootOf(svc, 2);
			const issue = { code: 'quota' as const, relPath: 'Archive/file.txt', detail: 'Quota reached', atMs: 8 };
			await testMirrorIndex(native).addIssue({ spaceId: 2, ...issue });
			expect(await mirror.status()).toMatchObject({ issues: [issue] });

			const retiring = deferred<void>();
			const resume = deferred<void>();
			const probing = deferred<void>();
			const approval = deferred<Response>();
			const stop = FolderMirror.prototype.stop;
			const spy = vi.spyOn(FolderMirror.prototype, 'stop').mockImplementationOnce(async function (this: FolderMirror, finish) {
				retiring.resolve();
				await resume.promise;
				return stop.call(this, finish);
			});
			const remote = fakeFetch([{ ...team, aclMode: 'legacy' }, archive]);
			fetchFn.mockClear().mockImplementation(remote);
			const change = { serverOrigin, expectedRevision: selectionRevision, spaces: [
				{ ...sibling, acceptUnmanagedAclRisk: false },
			] };
			try {
				const handoff = mirror.refreshToken(auth.token, auth.expiresAt);
				await retiring.promise;
				expect(await mirror.status()).toMatchObject({ issues: [] });
				const saved = mirror.configure(change).then(() => true, () => false);
				resume.resolve();
				await handoff;
				expect(await saved).toBe(false);
				expect(fetchFn).toHaveBeenCalledTimes(1);
				expect(svc.activeRoot(2)).toBe(root);

				fetchFn.mockImplementationOnce(() => {
					probing.resolve();
					return approval.promise;
				});
				const retry = mirror.configure(change);
				await probing.promise;
				expect(svc.activeRoot(2)).toBe(root);
				const status = await svc.status();
				expect(status.perSpace.find(row => row.spaceId === 2)?.aclMode).toBeUndefined();
				fetchFn.mockClear();
				await svc.resync(2);
				expect(fetchFn).not.toHaveBeenCalled();
				approval.resolve(await remote(serverOrigin + '/api/drive/spaces'));
				await retry;
				expect(svc.activeRoot(2)).toBeUndefined();
				expect(await mirror.status(auth)).toMatchObject({
					selectionRevision: selectionRevision + 1,
					perSpace: expect.arrayContaining([expect.objectContaining({
						spaceId: 2, excludes: ['Invoices'], unmanagedAclRiskAccepted: false,
					})]),
				});
			} finally {
				resume.resolve();
				approval.resolve(jsonResponse({}, 403));
				spy.mockRestore();
			}
		});

		it('withholds issue paths when the last of two queued membership reads fails', async () => {
			const issue = { code: 'quota' as const, relPath: 'Team/stale.txt', detail: 'Quota reached', atMs: 1 };
			await testMirrorIndex(native).addIssue({ spaceId: 1, ...issue });
			expect(await mirror.status()).toMatchObject({ issues: [issue] });
			fetchFn.mockClear()
				.mockImplementationOnce(fakeFetch([team, archive]))
				.mockResolvedValueOnce(jsonResponse({}, 403));
			const handoff = () => mirror.refreshToken(auth.token, auth.expiresAt);
			await Promise.all([handoff(), handoff()]);
			expect(fetchFn).toHaveBeenCalledTimes(2);
			expect(await mirror.status()).toMatchObject({ perSpace: [{ issues: 0 }], issues: [] });
			await handoff();
			expect(await mirror.status()).toMatchObject({ issues: [issue] });
		});

		it('holds legacy writes until the last handoff finishes even when a second bearer fails', async () => {
			await mirror.configure({ serverOrigin, expectedRevision: 1, spaces: [{ ...selected, excludes: [] }] });
			const root = rootOf(svc);
			const entered = deferred<void>();
			const release = deferred<Response>();
			fetchFn.mockClear().mockImplementationOnce(() => {
				entered.resolve();
				return release.promise;
			});
			try {
				const first = mirror.refreshToken(auth.token, auth.expiresAt);
				await entered.promise;
				await expect(mirror.refreshToken(auth.token, new Date(0).toISOString())).rejects.toThrow('bearer');
				const legacy = { serverOrigin, spaces: [] };
				const saved = mirror.configure(legacy).then(() => true, () => false);
				release.resolve(await fakeFetch([team, archive])(serverOrigin + '/api/drive/spaces'));
				await first;
				expect(await saved).toBe(false);
				expect(fetchFn).toHaveBeenCalledTimes(1);
				expect(svc.activeRoot(1)).toBe(root);
				expect(await mirror.status(auth)).toMatchObject({ selectionRevision: 2, selectionCount: 1 });
				await mirror.configure(legacy);
				expect(svc.activeRoot(1)).toBeUndefined();
				expect(await mirror.status(auth)).toMatchObject({ selectionRevision: 3, selectionCount: 0 });
			} finally {
				release.resolve(jsonResponse({}, 403));
			}
		});

		it.each(['duplicate', 'malformed', 'unknown mode', 'denied'])(
			'keeps a rejected deselection suspended when membership is %s', async kind => {
				const row = { ...team, classification: 'regular', aclMode: 'acl', role: 'editor', aclEpoch: 0, changeSeq: 0 };
				const sibling = { ...row, ...archive };
				const invalid = kind === 'duplicate' ? [row, sibling, sibling]
					: [row, kind === 'malformed' ? archive : { ...sibling, aclMode: 'unknown' }];
				fetchFn.mockResolvedValueOnce(kind === 'denied' ? jsonResponse({}, 403) : jsonResponse(invalid));
				await expect(mirror.configure({ serverOrigin, expectedRevision: 1, spaces: [] })).rejects.toThrow();

				for (const retry of [
					null, jsonResponse([row, row]), jsonResponse([row, archive]),
					jsonResponse(invalid), jsonResponse([row], 206),
				]) {
					if (retry) {
						fetchFn.mockResolvedValueOnce(retry);
						await mirror.refreshToken(auth.token, auth.expiresAt);
					}
					const poll = await svc.status();
					expect(poll.perSpace).toMatchObject([{ spaceId: 1, state: 'auth-expired' }]);
					expect(poll.perSpace[0].aclMode).toBeUndefined();
					expect(JSON.stringify(poll)).not.toContain('Design');
					fetchFn.mockClear();
					await mirror.resync(1);
					expect(fetchFn).not.toHaveBeenCalled();
				}

				await mirror.refreshToken(auth.token, auth.expiresAt);
				fetchFn.mockClear();
				await mirror.resync(1);
				expect(fetchFn.mock.calls.some(([url]) => new URL(url).pathname.endsWith('/access-invalidations'))).toBe(true);
				expect(await mirror.status(auth)).toMatchObject({
					perSpace: [{ state: 'idle', aclMode: 'acl', excludes: ['Design'], unmanagedAclRiskAccepted: true }],
				});
			},
		);

		it('suspends a retained root when the membership for its filter edit is ambiguous', async () => {
			const row = { ...team, classification: 'regular', aclMode: 'acl', role: 'editor', aclEpoch: 0, changeSeq: 0 };
			fetchFn.mockResolvedValueOnce(jsonResponse([row, row]));
			await expect(mirror.configure({
				serverOrigin, expectedRevision: 1, spaces: [{ ...selected, excludes: ['Drafts'] }],
			})).rejects.toThrow();
			const status = await svc.status();
			expect(status.perSpace[0].state).toBe('auth-expired');
			expect(status.perSpace[0].aclMode).toBeUndefined();
			fetchFn.mockClear();
			await mirror.resync(1);
			expect(fetchFn).not.toHaveBeenCalled();
			await mirror.refreshToken(auth.token, auth.expiresAt);
			expect(await mirror.status(auth)).toMatchObject({
				perSpace: [{ aclMode: 'acl', excludes: ['Design'], unmanagedAclRiskAccepted: true }],
			});
		});

		it.each([false, true])('hides issues detached during a settings read (overlapping save=%s)', async overlap => {
			const spaces = [selected, { spaceId: 2, excludes: [], acceptUnmanagedAclRisk: true }];
			await mirror.configure({ serverOrigin, expectedRevision: 1, spaces });
			const index = testMirrorIndex(native);
			const hidden = { code: 'locked-file' as const, relPath: 'Denied/file.txt', detail: 'Denied detail', atMs: 1 };
			const visible = { code: 'quota' as const, relPath: 'Allowed/file.txt', detail: 'Allowed detail', atMs: 2 };
			await index.addIssue({ spaceId: 1, ...hidden });
			await index.addIssue({ spaceId: 2, ...visible });
			const status = svc.status.bind(svc);
			const read = vi.spyOn(svc, 'status');
			read.mockImplementation(async credentials => {
				const snapshot = await status(credentials);
				if (!credentials) {
					read.mockRestore();
					expect(snapshot.issues).toMatchObject([hidden, visible]);
					fetchFn.mockImplementation(fakeFetch([archive]));
					expect(await mirror.notifyScopeRevoked({ scopeKind: 'space', scopeId: '1' })).toBe(true);
					await svc.flushSyncCoordinator();
				}
				return snapshot;
			});
			const saving = overlap ? mirror.configure({ serverOrigin, expectedRevision: 2, spaces }) : Promise.resolve();
			const [result] = await Promise.all([mirror.status(auth), saving]);
			expect(svc.activeRoot(1)).toBeUndefined();
			expect(JSON.stringify(result)).not.toContain('Denied');
			if (overlap) {
				expect(result).not.toHaveProperty('selectionRevision');
				expect(result).toMatchObject({
					perSpace: [
						{ spaceId: 1, name: 'space-1', issues: 0 },
						{ spaceId: 2, name: 'space-2', issues: 0 },
					],
					issues: [],
				});
			} else {
				expect(result).toMatchObject({
					perSpace: expect.arrayContaining([
						expect.objectContaining({ spaceId: 1, selectionUnavailable: true, issues: 0 }),
						expect.objectContaining({ spaceId: 2, excludes: [], issues: 1 }),
					]),
					issues: [visible],
				});
			}
			expect(await mirror.status()).toMatchObject({ issues: [visible] });
		});
	});

	it('filters issue paths by current membership on the selection and the following poll', async () => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const team = { id: 1, name: 'Team' };
		const archive = { id: 2, name: 'Archive' };
		const fetchFn = vi.fn(fakeFetch([team, archive]));
		const native = sqliteBackedNative(path.join(userDataDir, 'issues.sqlite'));
		const svc = new MirrorService({
			native, userDataDir, mirrorBase, fetchFn, deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		const handlers = makeDriveMirrorHandlers(svc);
		const mirror = buildBridge(async (channel, ...args) => handlers[channel](...args)).driveMirror;
		try {
			await mirror.setPaused(true);
			await mirror.configure({
				serverOrigin, spaces: [1, 2].map(spaceId => ({ spaceId, excludes: [], acceptUnmanagedAclRisk: true })),
			});
			await mirror.refreshToken(auth.token, auth.expiresAt);
			expect(svc.activeRoots()).toHaveLength(2);
			const index = testMirrorIndex(native);
			const hidden = { code: 'locked-file' as const, relPath: 'Denied/memo.txt', detail: 'Denied detail', atMs: 1 };
			const visible = { code: 'quota' as const, relPath: 'Allowed/invoice.txt', detail: 'Allowed detail', atMs: 2 };
			await index.addIssue({ spaceId: 1, ...hidden });
			await index.addIssue({ spaceId: 2, ...visible });
			expect(await mirror.status()).toMatchObject({ issues: [hidden, visible] });

			fetchFn.mockClear().mockImplementation(fakeFetch([archive]));
			const limited = await mirror.status(auth);
			const poll = await mirror.status();
			expect(limited).toMatchObject({ perSpace: [
				{ spaceId: 1, selectionUnavailable: true, issues: 0 }, { spaceId: 2, excludes: [], issues: 1 },
			] });
			for (const status of [limited, poll]) {
				expect(status).toMatchObject({ issues: [visible] });
				expect(JSON.stringify(status)).not.toContain('Denied');
			}
			expect(fetchFn.mock.calls.map(([input]) => new URL(input).pathname)).toEqual(['/api/drive/spaces']);
			fetchFn.mockResolvedValueOnce(jsonResponse({}, 403));
			expect(await mirror.status(auth)).toMatchObject({ issues: [] });
			expect(await mirror.status()).toMatchObject({ issues: [] });
			fetchFn.mockImplementation(fakeFetch([team, archive]));
			expect(await mirror.status(auth)).toMatchObject({ issues: [hidden, visible] });
			fetchFn.mockImplementation(fakeFetch([
				{ ...team, aclMode: 'legacy' }, archive, { id: 3, name: 'Personal', aclMode: 'shadow' },
			]));
			expect(await mirror.status(auth)).toMatchObject({
				selectionCount: 2, issues: [visible],
				perSpace: expect.arrayContaining([
					expect.objectContaining({ spaceId: 1, selectionUnavailable: true, issues: 0 }),
					expect.objectContaining({ spaceId: 2, excludes: [], issues: 1 }),
				]),
			});
			expect(await mirror.status()).toMatchObject({ issues: [visible] });
			await expect(mirror.status({ ...auth, token: fakeJwt(12) })).rejects.toThrow('account');
			expect(await mirror.status()).toMatchObject({ issues: [] });
		} finally {
			await svc.stop();
			native.db.close();
		}
	});

	it('binds the first selection read before origin setup without binding startup polling', async () => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const other = { ...auth, token: fakeJwt(12) };
		const onTokenChange = vi.fn();
		const fetchFn = vi.fn(fakeFetch([{ id: 1, name: 'Shared' }]));
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, onTokenChange, fetchFn,
			deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		const handlers = makeDriveMirrorHandlers(svc);
		const mirror = buildBridge(async (channel, ...args) => handlers[channel](...args)).driveMirror;
		try {
			await svc.setPaused(true);
			await mirror.refreshToken(other.token, other.expiresAt);
			expect(await mirror.status(auth)).toMatchObject({ selectionRevision: 0, selectionCount: 0 });
			expect(onTokenChange).not.toHaveBeenCalled();
			await mirror.configure({
				serverOrigin, expectedRevision: 0,
				spaces: [{ spaceId: 1, excludes: ['Owner only'], acceptUnmanagedAclRisk: false }],
			});
			expect(fetchFn).not.toHaveBeenCalled();
			await expect(mirror.status(other)).rejects.toThrow('account');
			expect(await mirror.status()).not.toHaveProperty('selectionRevision');
			expect(await mirror.status(auth)).toMatchObject({
				selectionRevision: 1, perSpace: [{ excludes: ['Owner only'], unmanagedAclRiskAccepted: false }],
			});
		} finally {
			await svc.stop();
		}
	});

	it('refuses invalid first selection reads without reserving the owner or issuing a revision', async () => {
		const expiresAt = '2099-01-01T00:00:00Z';
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, fetchFn: fakeFetch([]),
			deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		try {
			await expect(svc.status({ token: fakeJwt(12), expiresAt: new Date(0).toISOString() })).rejects.toThrow('bearer');
			await expect(svc.status({ token: fakeJwt(0), expiresAt })).rejects.toThrow('account');
			await expect(svc.status({ token: 'opaque', expiresAt })).rejects.toThrow('account');
			await expect(svc.configure({ serverOrigin: 'https://drive.example.test', expectedRevision: 0, spaces: [] }))
				.rejects.toThrow();
			expect(await svc.status({ token: fakeJwt(11), expiresAt })).toMatchObject({ selectionRevision: 0 });
		} finally {
			await svc.stop();
		}
	});

	it.each(['secure', 'gxp', 'absent', 'detached', 'legacy', 'shadow'])('protects a %s selection while another space is edited', async kind => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const team = { id: 1, name: 'Team' };
		const archive = { id: 2, name: 'Archive' };
		const fetchFn = vi.fn(fakeFetch([team, archive]));
		const native = sqliteBackedNative();
		const svc = new MirrorService({
			native, userDataDir, mirrorBase, fetchFn,
			deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		try {
			await svc.setPaused(true);
			const privateSpace = { spaceId: 1, excludes: ['Private/drafts'], acceptUnmanagedAclRisk: kind === 'detached' };
			const other = { spaceId: 2, excludes: ['Invoices'], acceptUnmanagedAclRisk: false };
			const { selectionRevision } = await svc.status(auth);
			await svc.configure({ serverOrigin, expectedRevision: selectionRevision, spaces: [privateSpace, other] });
			const initial = await svc.status(auth);
			expect(initial.perSpace.find(row => row.spaceId === 1)?.excludes).toEqual(['Private/drafts']);
			if (kind === 'absent' || kind === 'detached') {
				fetchFn.mockImplementation(fakeFetch([archive]));
			} else if (kind === 'legacy' || kind === 'shadow') {
				fetchFn.mockImplementation(fakeFetch([{ ...team, aclMode: kind }, archive]));
			} else {
				fetchFn.mockImplementation(fakeFetch([{ ...team, classification: kind }, archive]));
			}
			if (kind === 'detached') {
				expect(svc.activeRoot(1)).toBeDefined();
				expect(await svc.notifyScopeRevoked({ scopeKind: 'space', scopeId: '1' })).toBe(true);
				await svc.flushSyncCoordinator();
				expect(svc.activeRoot(1)).toBeUndefined();
			} else {
				await svc.refreshToken(auth.token, auth.expiresAt);
			}
			await expect(svc.configure({
				serverOrigin, expectedRevision: initial.selectionRevision, spaces: [other],
			})).rejects.toThrow();
			const limited = await svc.status(auth);
			expect(limited.selectionRevision).toBeDefined();
			expect(limited.selectionCount).toBe(2);
			expect(limited.perSpace.find(row => row.spaceId === 1)).toMatchObject({
				state: 'policy-blocked', selectionUnavailable: true, unmanagedAclRiskAccepted: false,
			});
			expect(JSON.stringify(limited)).not.toContain('Private/drafts');
			expect(limited.perSpace.find(row => row.spaceId === 2)?.excludes).toEqual(['Invoices']);
			await expect(svc.configure({ serverOrigin, expectedRevision: initial.selectionRevision, spaces: [] })).rejects.toThrow();
			await expect(svc.configure({
				serverOrigin, expectedRevision: limited.selectionRevision,
				spaces: [{ ...privateSpace, excludes: [], acceptUnmanagedAclRisk: true }],
			})).rejects.toThrow();
			await svc.configure({ serverOrigin, expectedRevision: limited.selectionRevision, spaces: [{ ...other, excludes: [] }] });
			fetchFn.mockImplementation(fakeFetch([team, archive]));
			const restored = await svc.status(auth);
			expect(restored.perSpace.find(row => row.spaceId === 1)).toMatchObject({
				excludes: ['Private/drafts'], unmanagedAclRiskAccepted: false,
			});
			expect(restored.perSpace.find(row => row.spaceId === 2)?.excludes).toEqual([]);
		} finally {
			await svc.stop();
			native.db.close();
		}
	});

	it.each(['changed', 'unavailable'])('keeps the active sibling when membership is %s during replacement', async kind => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const team = { id: 1, name: 'Team' };
		const archive = { id: 2, name: 'Archive' };
		const next = { id: 3, name: 'Next' };
		const fetchFn = vi.fn(fakeFetchWithLocks([team, archive, next], { locks: [] }, []));
		const native = sqliteBackedNative();
		const svc = new MirrorService({
			native, userDataDir, mirrorBase, fetchFn, deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		try {
			await svc.setPaused(true);
			const { selectionRevision } = await svc.status(auth);
			await svc.configure({ serverOrigin, expectedRevision: selectionRevision, spaces: [
				{ spaceId: 1, excludes: ['Private'], acceptUnmanagedAclRisk: false },
				{ spaceId: 2, excludes: ['Invoices'], acceptUnmanagedAclRisk: true },
			] });
			const initial = await svc.status(auth);
			const root = rootOf(svc, 2);
			fetchFn.mockClear();
			if (kind === 'changed') fetchFn.mockImplementation(fakeFetch([archive, next]));
			else fetchFn.mockResolvedValueOnce(jsonResponse({}, 403));
			await expect(svc.configure({
				serverOrigin, expectedRevision: initial.selectionRevision,
				spaces: [{ spaceId: 3, excludes: [], acceptUnmanagedAclRisk: true }],
			})).rejects.toThrow();
			expect(svc.activeRoots()).toEqual([root]);
			expect(svc.activeRoot(3)).toBeUndefined();
			expect(fetchFn.mock.calls.map(([url]) => new URL(url).pathname)).toEqual(['/api/drive/spaces']);
			if (kind === 'unavailable') {
				const waiting = (await svc.status()).perSpace.find(row => row.spaceId === 2);
				expect(waiting?.state).toBe('auth-expired');
				expect(waiting?.aclMode).toBeUndefined();
				await svc.resync(2);
				expect(fetchFn).toHaveBeenCalledTimes(1);
				await svc.refreshToken(auth.token, auth.expiresAt);
				await svc.resync(2);
				const checks = fetchFn.mock.calls.map(([url]) => new URL(url))
					.filter(url => url.pathname === '/api/drive/access-invalidations');
				expect(checks.map(url => url.searchParams.get('space'))).toEqual(['2']);
				expect((await svc.status()).perSpace.find(row => row.spaceId === 2)).toMatchObject({
					state: 'idle', aclMode: 'acl',
				});
			}
			const current = await svc.status(auth);
			expect(current.selectionCount).toBe(2);
			expect(current.perSpace.find(row => row.spaceId === 2)).toMatchObject({
				excludes: ['Invoices'], unmanagedAclRiskAccepted: true,
			});
			if (kind === 'changed') expect(JSON.stringify(current)).not.toContain('Private');
			fetchFn.mockImplementation(fakeFetch([team, archive, next]));
			const restored = await svc.status(auth);
			expect(restored.perSpace.find(row => row.spaceId === 1)?.excludes).toEqual(['Private']);
		} finally {
			await svc.stop();
			native.db.close();
		}
	});

	it('refuses stale removal after an incomplete or corrupt membership handoff', async () => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const team = { id: 1, name: 'Team', classification: 'regular', role: 'editor', changeSeq: 0, aclEpoch: 0 };
		const fetchFn = vi.fn(fakeFetch([team]));
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, fetchFn, deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		try {
			await svc.setPaused(true);
			const { selectionRevision } = await svc.status(auth);
			const selected = { spaceId: 1, excludes: ['Design'], acceptUnmanagedAclRisk: false };
			await svc.configure({ serverOrigin, expectedRevision: selectionRevision, spaces: [selected] });
			const row = { ...team, aclMode: 'acl' };
			for (const response of [
				jsonResponse([row], 206), jsonResponse({}, 403), jsonResponse([row, row]),
				jsonResponse([row, { ...team, id: 2, aclMode: 'unknown' }]), jsonResponse([row, { id: 2 }]),
			]) {
				const current = await svc.status(auth);
				expect(current.perSpace[0].excludes).toEqual(['Design']);
				fetchFn.mockResolvedValueOnce(response);
				await svc.refreshToken(auth.token, auth.expiresAt);
				await expect(svc.configure({
					serverOrigin, expectedRevision: current.selectionRevision, spaces: [],
				})).rejects.toThrow();
			}
			expect((await svc.status(auth)).perSpace[0].excludes).toEqual(['Design']);
		} finally {
			await svc.stop();
		}
	});

	it('revalidates paused settings after expiry without starting a sync pass', async () => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const respond = fakeFetch([{ id: 1, name: 'Team' }]);
		const passes = vi.fn();
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, deviceLabel: 'd', locale: 'en', openPath: () => {},
			fetchFn: async (input, init) => {
				if (new URL(input).pathname.endsWith('/access-invalidations')) {
					passes();
					return jsonResponse({}, 401);
				}
				return respond(input, init);
			},
		});
		try {
			await svc.setPaused(true);
			const { selectionRevision } = await svc.status(auth);
			await svc.configure({ serverOrigin, expectedRevision: selectionRevision, spaces: [{ spaceId: 1, excludes: ['Design'], acceptUnmanagedAclRisk: true }] });
			await svc.refreshToken(auth.token, auth.expiresAt);
			await svc.resync(1);
			expect((await svc.status()).perSpace[0].state).toBe('auth-expired');
			expect(await svc.status(auth)).toMatchObject({
				paused: true, selectionRevision: 1, selectionCount: 1,
				perSpace: [{ state: 'auth-expired', excludes: ['Design'] }],
			});
			expect(passes).toHaveBeenCalledOnce();
		} finally {
			await svc.stop();
		}
	});

	it.each(['absent', 'absent-on-retry', 'late-pass'])(
		'keeps a rejected edit fenced until membership is known (%s)', async kind => {
			const serverOrigin = 'https://drive.example.test';
			const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
			const member = { id: 2, name: 'Archive' };
			const respond = fakeFetchWithLocks([member], { locks: [] }, []);
			const fetchFn = vi.fn(respond);
			const native = sqliteBackedNative();
			const svc = new MirrorService({
				native, userDataDir, mirrorBase, fetchFn, deviceLabel: 'd', locale: 'en', openPath: () => {},
			});
			const entered = deferred<void>();
			const finish = deferred<Response>();
			try {
				await svc.setPaused(true);
				const read = await svc.status(auth);
				await svc.configure({ serverOrigin, expectedRevision: read.selectionRevision, spaces: [
					{ spaceId: 2, excludes: ['Invoices'], acceptUnmanagedAclRisk: true },
				] });
				const { selectionRevision } = await svc.status(auth);
				let running: Promise<void> | undefined;
				if (kind === 'late-pass') {
					fetchFn.mockImplementation(async (url, init) => {
						if (new URL(url).pathname.endsWith('/locks')) {
							entered.resolve();
							return finish.promise;
						}
						return respond(url, init);
					});
					running = svc.resync(2);
					await entered.promise;
				}

				if (kind === 'absent') fetchFn.mockImplementation(fakeFetch([]));
				else fetchFn.mockResolvedValueOnce(jsonResponse({}, 403));
				await expect(svc.configure({ serverOrigin, expectedRevision: selectionRevision, spaces: [] })).rejects.toThrow();
				if (kind === 'absent-on-retry') {
					expect((await svc.status()).perSpace[0].state).toBe('auth-expired');
					fetchFn.mockImplementation(fakeFetch([]));
					await svc.refreshToken(auth.token, auth.expiresAt);
				}
				if (running) {
					finish.resolve(jsonResponse({ locks: [] }));
					await running;
				}

				fetchFn.mockClear();
				const expected = kind === 'late-pass' ? 'auth-expired' : 'policy-blocked';
				for (let poll = 0; poll < 2; poll++) {
					const status = await svc.status();
					expect(status.perSpace).toMatchObject([{ spaceId: 2, state: expected }]);
					expect(JSON.stringify(status)).not.toContain('Invoices');
					await svc.resync(2);
				}
				expect(fetchFn).not.toHaveBeenCalled();
				fetchFn.mockImplementation(respond);
				await svc.refreshToken(auth.token, auth.expiresAt);
				await svc.resync(2);
				expect((await svc.status()).perSpace[0]).toMatchObject({ state: 'idle', aclMode: 'acl' });
				expect((await svc.status(auth)).perSpace[0].excludes).toEqual(['Invoices']);
			} finally {
				finish.resolve(jsonResponse({ locks: [] }));
				await svc.stop();
				native.db.close();
			}
		},
	);

	it('returns only confirmed folder exclusions on authenticated status and rejects stale replacements', async () => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const native = fakeNative();
		const fetchFn = vi.fn(fakeFetch([{ id: 1, name: 'Team' }, { id: 2, name: 'Archive' }]));
		const svc = new MirrorService({
			native, userDataDir, mirrorBase, fetchFn, deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		try {
			await svc.setPaused(true);
			const original = ['Design', 'Hidden/drafts'];
			const team = { spaceId: 1, excludes: [...original], acceptUnmanagedAclRisk: true };
			const archive = { spaceId: 2, excludes: [], acceptUnmanagedAclRisk: true };
			const { selectionRevision } = await svc.status(auth);
			await svc.configure({ serverOrigin, expectedRevision: selectionRevision, spaces: [team, archive] });
			team.excludes.length = 0;
			await svc.refreshToken(auth.token, auth.expiresAt);
			const first = await svc.status(auth);
			expect(first.perSpace[0]).toMatchObject({ spaceId: 1, excludes: original, unmanagedAclRiskAccepted: true });
			expect(first.perSpace[1]).toMatchObject({ spaceId: 2, excludes: [] });
			expect(first.selectionRevision).toBe(1);
			first.perSpace[0].excludes?.pop();
			expect((await svc.status()).perSpace[0]).not.toHaveProperty('excludes');
			const status = await makeDriveMirrorHandlers(svc).drive_mirror_refresh_token(auth.token, auth.expiresAt, true);
			expect(status).toMatchObject({ selectionRevision: 1, perSpace: [{ excludes: original }, { excludes: [] }] });
			await expect(svc.configure({ serverOrigin, spaces: [team], expectedRevision: 0 })).rejects.toThrow();
			expect((await svc.status(auth)).perSpace[0].excludes).toEqual(original);
			await svc.configure({ serverOrigin, spaces: [team], expectedRevision: 1 });
			expect(await svc.status(auth)).toMatchObject({ selectionRevision: 2, perSpace: [{ excludes: [] }] });
		} finally {
			await svc.stop();
		}
	});

	it('withholds exclusion names on invalid membership, expiry, vault lock and account change', async () => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const native = fakeNative();
		const fetchFn = vi.fn(fakeFetch([{ id: 1, name: 'Team' }]));
		const svc = new MirrorService({
			native, userDataDir, mirrorBase, fetchFn, deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		try {
			await svc.setPaused(true);
			const { selectionRevision } = await svc.status(auth);
			await svc.configure({ serverOrigin, expectedRevision: selectionRevision, spaces: [{ spaceId: 1, excludes: ['Private'], acceptUnmanagedAclRisk: true }] });
			expect((await svc.status(auth)).perSpace[0].excludes).toEqual(['Private']);
			for (const response of [jsonResponse([], 403), jsonResponse([]), jsonResponse([{ id: 1 }])]) {
				fetchFn.mockResolvedValueOnce(response);
				expect((await svc.status(auth)).perSpace[0]).not.toHaveProperty('excludes');
			}
			vi.spyOn(native, 'vaultIsUnlocked').mockReturnValueOnce(false);
			expect((await svc.status(auth)).perSpace[0]).not.toHaveProperty('excludes');
			vi.mocked(native.dbOpen).mockImplementationOnce(() => { throw new Error('vault locked'); });
			expect((await svc.status(auth)).perSpace[0]).not.toHaveProperty('excludes');
			await expect(svc.status({ ...auth, expiresAt: new Date(0).toISOString() })).rejects.toThrow('bearer');
			await expect(svc.status({ ...auth, token: fakeJwt(12) })).rejects.toThrow('account');
			expect((await svc.status()).perSpace[0]).not.toHaveProperty('excludes');
		} finally {
			await svc.stop();
		}
	});

	it('retains confirmed exclusions after failed root selection and inactive Windows re-selection', async () => {
		const serverOrigin = 'https://drive.example.test';
		const auth = { token: fakeJwt(11), expiresAt: '2099-01-01T00:00:00Z' };
		const roots = new WindowsRoots(userDataDir, {
			choose: async () => undefined, review: async () => true, failed: async () => {},
		});
		const observed: string[][] = [];
		const select = vi.spyOn(roots, 'select').mockImplementation(async input => {
			observed.push([...input.excludes()]);
			return null;
		});
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, windowsRoots: roots,
			fetchFn: fakeFetch([{ id: 1, name: 'Team' }]), deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		try {
			await svc.setPaused(true);
			const { selectionRevision } = await svc.status(auth);
			await svc.configure({ serverOrigin, expectedRevision: selectionRevision, spaces: [{ spaceId: 1, excludes: ['Hidden'], acceptUnmanagedAclRisk: true }] });
			await svc.refreshToken(auth.token, auth.expiresAt);
			select.mockRejectedValueOnce(new Error('Root unavailable'));
			await expect(svc.addWindowsRoot(serverOrigin, auth.token, auth.expiresAt, 1)).rejects.toThrow('Root unavailable');
			await svc.addWindowsRoot(serverOrigin, auth.token, auth.expiresAt, 1);
			expect(observed).toEqual([['Hidden'], ['Hidden']]);
			const confirmed = await svc.status(auth);
			expect(confirmed.selectionRevision).toBe(2);
			expect(confirmed.perSpace[0]).toMatchObject({
				state: 'policy-blocked', unmanagedAclRiskAccepted: false,
			});
		} finally {
			await svc.stop();
		}
	});

	it('status() never throws when unconfigured and reports empty (list fields never null)', async () => {
		const svc = new MirrorService({
			native: fakeNative(),
			userDataDir,
			fetchFn: fakeFetch([]),
			mirrorBase,
			deviceLabel: 'test-device',
			locale: 'en',
			openPath: () => {},
		});
		const s = await svc.status();
		expect(s).toEqual({ running: false, paused: false, perSpace: [], issues: [] });
	});

	it('configure() before any token reports the requested space as auth-expired, not silently missing', async () => {
		const svc = new MirrorService({
			native: fakeNative(),
			userDataDir,
			fetchFn: fakeFetch([{ id: 1, name: 'Team Space' }]),
			mirrorBase,
			deviceLabel: 'd',
			locale: 'en',
			openPath: () => {},
			pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [] }] });
		const s = await svc.status();
		expect(s.perSpace).toEqual([
			{ spaceId: 1, name: 'space-1', state: 'auth-expired', lastSyncMs: null, pendingUploads: 0, issues: 0 },
		]);
	});

	it('refreshToken() resolves the space name from the server and syncs to idle', async () => {
		const svc = new MirrorService({
			native: fakeNative(),
			userDataDir,
			fetchFn: fakeFetch([{ id: 1, name: 'Team Space' }]),
			mirrorBase,
			deviceLabel: 'd',
			locale: 'en',
			openPath: () => {},
			pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svc.refreshToken('tok-1', new Date(Date.now() + 3_600_000).toISOString());
		await flush();

		const s = await svc.status();
		expect(s.perSpace).toHaveLength(1);
		expect(s.perSpace[0].name).toBe('Team Space');
		expect(s.perSpace[0].state).toBe('idle');
		expect(s.running).toBe(true);
	});

	describe('Drive session renewal', () => {
		const origin = 'https://drive.example.test';
		const initial = fakeJwt(11);
		const fresh = `${initial}-fresh`;
		const renewed = `${initial}-renewed`;
		const expires = () => new Date(Date.now() + 3_600_000).toISOString();
		const soon = () => new Date(Date.now() + 60_000).toISOString();
		const cfg = { serverOrigin: origin, spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] };
		let svc: MirrorService;

		afterEach(async () => { await svc.stop(); });

		async function start(renew: FetchLike, delayPass?: FetchLike) {
			const base = fakeFetchWithLocks([{ id: 1, name: 'Team' }], { locks: [] }, []);
			const onTokenChange = vi.fn();
			const requests: string[] = [];
			const renewal = vi.fn(renew);
			svc = new MirrorService({
				native: fakeNative(), userDataDir, mirrorBase, deviceLabel: 'test', locale: 'en',
				openPath: () => {}, pollMs: 10_000_000, onTokenChange,
				fetchFn: (input, init) => {
					const url = new URL(input);
					if (url.pathname.endsWith('/native-token')) return renewal(input, init);
					requests.push(new Headers(init?.headers).get('Authorization') ?? '');
					if (delayPass && url.pathname.endsWith('/access-invalidations')) return delayPass(input, init);
					return base(input, init);
				},
			});
			// Only explicit resync drives renewal, independent of timers and watcher latency.
			await svc.setPaused(true);
			await svc.configure(cfg);
			const handlers = makeDriveMirrorHandlers(svc);
			const refresh = (token: string, expiry = expires()) => handlers.drive_mirror_refresh_token(token, expiry);
			await refresh(initial, delayPass ? expires() : soon());
			expect(requests).toEqual([`Bearer ${initial}`]);
			requests.length = 0;
			return { renewal, onTokenChange, requests, refresh };
		}

		it.each(['success', '401', 'network error', 'same bytes', 'account change'])(
			'ignores a superseded renewal at fetch completion (%s)', async (outcome) => {
				const request = deferred<Response>();
				const entered = deferred<void>();
				const { renewal, onTokenChange, requests, refresh } = await start(async () => {
					entered.resolve();
					return request.promise;
				});
				const pass = svc.resync(1);
				await entered.promise;
				const next = outcome === 'same bytes' ? initial : fresh;
				if (outcome === 'account change') {
					await expect(refresh(fakeJwt(12))).rejects.toThrow('account');
				} else {
					await refresh(next);
				}
				const cancel = vi.fn();
				if (outcome === 'network error') request.reject(new Error('offline'));
				else request.resolve(new Response(new ReadableStream<Uint8Array>({
					start(controller) {
						controller.enqueue(new TextEncoder().encode(JSON.stringify({ token: renewed, expiresAt: expires() })));
					},
					cancel,
				}), { status: outcome === '401' ? 401 : 200 }));
				await pass;
				if (outcome !== 'network error') expect(cancel).toHaveBeenCalledOnce();
				expect(renewal).toHaveBeenCalledExactlyOnceWith(`${origin}/api/drive/native-token`, {
					method: 'POST', headers: { Authorization: `Bearer ${initial}` }, redirect: 'error',
					signal: expect.any(AbortSignal),
				});
				expect(onTokenChange.mock.calls).toEqual([[origin, initial], [origin, outcome === 'account change' ? null : next]]);
				if (outcome === 'account change') {
					expect(requests).toEqual([]);
					expect((await svc.status()).perSpace[0].state).toBe('auth-expired');
				} else {
					expect(requests.length).toBeGreaterThan(1);
					expect(new Set(requests)).toEqual(new Set([`Bearer ${next}`]));
					expect((await svc.status()).perSpace[0].state).toBe('idle');
				}
			},
		);

		it.each(['valid', 'foreign account', 'parse failure', 'stop'])(
			'rechecks ownership after the renewal body settles (%s)', async (outcome) => {
				const body = deferred<unknown>();
				const entered = deferred<void>();
				const response = jsonResponse({});
				vi.spyOn(response, 'json').mockImplementation(async () => {
					entered.resolve();
					return body.promise;
				});
				const { onTokenChange, refresh, renewal } = await start(async () => response);
				const pass = svc.resync(1);
				await entered.promise;
				const stopping = outcome === 'stop' ? svc.stop() : undefined;
				if (stopping) expect(renewal.mock.calls[0][1]?.signal?.aborted).toBe(true);
				else await refresh(fresh);
				if (outcome === 'parse failure') body.reject(new SyntaxError('truncated'));
				else body.resolve({ token: outcome === 'foreign account' ? fakeJwt(12) : renewed, expiresAt: expires() });
				await Promise.all([pass, stopping]);
				expect(onTokenChange.mock.calls).toEqual([[origin, initial], [origin, stopping ? null : fresh]]);
				if (stopping) await expect(refresh(fresh)).rejects.toMatchObject({ name: 'AbortError' });
			},
		);

		it.each(['valid', '401', '206', 'foreign account', 'foreign origin', 'expired', 'missing expiry'])(
			'publishes only an admitted renewal and retires invalid credentials (%s)', async (outcome) => {
				const response = jsonResponse({
					token: outcome === 'foreign account' ? fakeJwt(12) : renewed,
					expiresAt: outcome === 'expired' ? new Date(0).toISOString() : outcome === 'missing expiry' ? null : expires(),
				}, outcome === '401' ? 401 : outcome === '206' ? 206 : 200);
				if (outcome === 'foreign origin') Object.defineProperty(response, 'url', { value: 'https://other.example.test/api/drive/native-token' });
				const { renewal, onTokenChange, requests } = await start(async () => response);
				await svc.resync(1);
				await svc.resync(1);
				expect(renewal).toHaveBeenCalledOnce();
				expect(onTokenChange.mock.calls).toEqual([[origin, initial], [origin, outcome === 'valid' ? renewed : null]]);
				expect(new Set(requests)).toEqual(new Set(outcome === 'valid' ? [`Bearer ${renewed}`] : []));
				expect((await svc.status()).perSpace[0].state).toBe(outcome === 'valid' ? 'idle' : 'auth-expired');
			},
		);

		it('a late 401 on a sync request cannot invalidate a new handoff', async () => {
			const entered = deferred<void>();
			const request = deferred<Response>();
			const { onTokenChange, refresh } = await start(async () => jsonResponse({}, 401), async () => {
				entered.resolve();
				return request.promise;
			});
			const pass = svc.resync(1);
			await entered.promise;
			await refresh(fresh);
			request.resolve(jsonResponse({}, 401));
			await pass;
			expect(onTokenChange.mock.calls).toEqual([[origin, initial], [origin, fresh]]);
			expect((await svc.status()).perSpace[0].state).not.toBe('auth-expired');
		});
	});

	it.each([
		{ reason: 'missing', rows: [{}] },
		{ reason: 'null', rows: [{ aclMode: null }] },
		{ reason: 'unknown', rows: [{ aclMode: 'ACL' }] },
		{ reason: 'non-string', rows: [{ aclMode: ['acl'] }] },
		{ reason: 'ambiguous', rows: [{ aclMode: 'shadow' }, { aclMode: 'acl' }] },
	])('blocks uploads despite risk acceptance when the ACL mode is $reason', async ({ rows }) => {
		const fetchFn = vi.fn(async () => jsonResponse([
			{ id: 2, name: 'Other', aclMode: 'acl' },
			...rows.map(row => ({ id: 1, name: 'Team', classification: 'regular', ...row })),
		]));
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, fetchFn,
			deviceLabel: 'test-device', locale: 'en', openPath: () => {},
		});
		try {
			await svc.configure({
				serverOrigin: 'https://drive.example.test',
				spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }],
			});
			await svc.refreshToken(fakeJwt(1), '2099-01-01T00:00:00Z');
			await svc.resync();
			expect(svc.activeRoots()).toEqual([]);
			expect(await readdir(mirrorBase)).toEqual([]);
			const [space] = (await svc.status()).perSpace;
			expect(space.state).toBe('policy-blocked');
			expect(space.aclMode).toBeUndefined();
			expect(fetchFn).toHaveBeenCalledOnce();
		} finally {
			await svc.stop();
		}
	});

	it.each(['secure', 'gxp', 'unknown', undefined])('refuses a plaintext root for classification %s', async classification => {
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase,
			fetchFn: fakeFetch([{ id: 1, name: 'Team', classification }]),
			deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		try {
			await svc.configure({
				serverOrigin: 'https://drive.example.test',
				spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }],
			});
			await svc.refreshToken(fakeJwt(1), '2099-01-01T00:00:00Z');
			expect((await svc.status()).perSpace).toMatchObject([{ spaceId: 1, state: 'policy-blocked' }]);
			expect(svc.activeRoots()).toEqual([]);
			expect(await readdir(mirrorBase)).toEqual([]);
		} finally {
			await svc.stop();
		}
	});

	it.each(['refresh', 'membership', 'visibility'])(
		'ignores a late Windows %s denial after a handoff with identical bearer bytes', async (probe) => {
			const entered = deferred<void>();
			const response = deferred<Response>();
			const base = fakeFetch([{ id: 1, name: 'Team' }]);
			const windowsRoots = new WindowsRoots(userDataDir, {
				choose: async () => mirrorBase, review: async () => true, failed: async () => {},
			});
			vi.spyOn(windowsRoots, 'select').mockImplementation(async ({ http }) => ({
				root: mirrorBase, includes: () => true, check: async () => {},
				async refresh() { await http.visibilitySnapshot(1, '0', null); },
			}));
			const denied = () => probe === 'visibility' ? jsonResponse({}, 403) : jsonResponse([]);
			let nextReply: Promise<Response> | undefined;
			const svc = new MirrorService({
				native: fakeNative(), userDataDir, mirrorBase, windowsRoots, revokeMinIntervalMs: 0,
				deviceLabel: 'test-device', locale: 'en', openPath: () => {},
				fetchFn: async (input, init) => {
					const endpoint = new URL(input).pathname;
					if (nextReply && endpoint.endsWith(probe === 'visibility' ? '/visibility-snapshot' : '/spaces')) {
						const reply = nextReply;
						nextReply = undefined;
						entered.resolve();
						return reply;
					}
					if (endpoint.endsWith('/visibility-snapshot')) return jsonResponse({}, 404);
					return base(input, init);
				},
			});
			const refresh = () => svc.refreshToken(fakeJwt(1), '2099-01-01T00:00:00Z');
			const checkAccess = () => probe === 'refresh' ? refresh() :
				svc.notifyScopeRevoked({ scopeKind: 'space', scopeId: '1' });
			try {
				await svc.setPaused(true);
				await svc.configure({
					serverOrigin: 'https://drive.example.test',
					spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }],
				});
				await refresh();
				expect(svc.activeRoot(1)).toBe(mirrorBase);
				nextReply = response.promise;
				const pending = checkAccess();
				await entered.promise;
				await refresh();
				response.resolve(denied());
				await pending;
				await svc.flushSyncCoordinator();
				expect(svc.activeRoot(1)).toBe(mirrorBase);
				expect((await svc.status()).perSpace[0].state).toBe('idle');
				nextReply = Promise.resolve(denied());
				await checkAccess();
				await svc.flushSyncCoordinator();
				expect(svc.activeRoot(1)).toBeUndefined();
			} finally {
				await svc.stop();
			}
		},
	);

	it.each(['default', 'Windows'])('forwards the upload ACL mode and blocks stale requests on %s roots', async (kind) => {
		const space = { id: 1, name: 'Team', role: 'manager', classification: 'regular', changeSeq: 0, aclEpoch: 0 };
		const fetchFn = vi.fn(async () => jsonResponse([{ ...space, aclMode: 'acl' }]));
		const windowsRoots = kind === 'Windows' ? new WindowsRoots(userDataDir, {
			choose: async () => mirrorBase, review: async () => true, failed: async () => {},
		}) : undefined;
		if (windowsRoots) vi.spyOn(windowsRoots, 'select').mockResolvedValue({
			root: mirrorBase, refresh: async () => {}, includes: () => true, check: async () => {},
		});
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, fetchFn, windowsRoots,
			deviceLabel: 'test-device', locale: 'en', openPath: () => {},
		});
		const refresh = () => svc.refreshToken(fakeJwt(1), '2099-01-01T00:00:00Z');
		try {
			await svc.setPaused(true);
			await svc.configure({
				serverOrigin: 'https://drive.example.test',
				spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }],
			});
			await refresh();
			const active = svc['spaces'].get(1);
			if (!active) throw new Error('Expected an admitted mirror');
			expect(active.mirror.aclMode).toBe('acl');
			expect((await svc.status()).perSpace[0].aclMode).toBe('acl');
			fetchFn.mockResolvedValueOnce(jsonResponse([space]));
			await refresh();
			expect(svc.activeRoots()).toEqual([]);
			expect((await svc.status()).perSpace[0].state).toBe('policy-blocked');
			const sha = createHash('sha256').update('').digest('hex');
			await expect(active.http.headChunk(1, sha)).rejects.toThrow('upload ACL mode');
			await expect(active.http.putVersion(1, {
				contentSha256: sha, size: 0, manifest: [], baseVersionId: null,
			})).rejects.toThrow('upload ACL mode');
			expect(fetchFn).toHaveBeenCalledTimes(2);
		} finally {
			await svc.stop();
		}
	});

	it('keeps an ACL-mode FolderMirror policy-blocked until residual-copy risk is explicitly accepted', async () => {
		const svc = new MirrorService({
			native: fakeNative(),
			userDataDir,
			fetchFn: fakeFetch([{ id: 1, name: 'Restricted', aclMode: 'acl' }]),
			mirrorBase,
			deviceLabel: 'd',
			locale: 'en',
			openPath: () => {},
			pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [] }] });
		await svc.refreshToken('tok-1', new Date(Date.now() + 3_600_000).toISOString());
		await flush();

		expect((await svc.status()).perSpace).toEqual([expect.objectContaining({
			spaceId: 1,
			state: 'policy-blocked',
			aclMode: 'acl',
			unmanagedAclRiskAccepted: false,
		})]);
		expect(await readdir(mirrorBase)).toEqual([]);

		await svc.configure({
			serverOrigin: 'http://gw',
			spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }],
		});
		await flush();
		expect((await svc.status()).perSpace).toEqual([expect.objectContaining({
			spaceId: 1,
			state: 'idle',
			unmanagedAclRiskAccepted: true,
		})]);
		expect((await stat(rootOf(svc))).isDirectory()).toBe(true);
	});

	it('rejects conflicting approvals for one space before changing the selection', async () => {
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, fetchFn: fakeFetch([]),
			deviceLabel: 'd', locale: 'en', openPath: () => {},
		});
		const serverOrigin = 'https://drive.example.test';
		try {
			await svc.configure({ serverOrigin, spaces: [{ spaceId: 2, excludes: [] }] });
			await expect(svc.configure({ serverOrigin, spaces: [
				{ spaceId: 1, excludes: ['private'], acceptUnmanagedAclRisk: false },
				{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true },
			] })).rejects.toThrow('Duplicate Drive space');
			expect((await svc.status()).perSpace.map(space => space.spaceId)).toEqual([2]);
		} finally {
			await svc.stop();
		}
	});

	it('vault-locked: native.dbOpen throwing degrades every space to vault-locked, never throws itself', async () => {
		const onStateChange = vi.fn();
		const svc = new MirrorService({
			onStateChange,
			native: fakeNative(true),
			userDataDir,
			fetchFn: fakeFetch([{ id: 1, name: 'X' }]),
			mirrorBase,
			deviceLabel: 'd',
			locale: 'en',
			openPath: () => {},
		});
		await expect(svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [] }] })).resolves.toBeUndefined();
		const s = await svc.status();
		expect(s.perSpace).toEqual([
			{ spaceId: 1, name: 'space-1', state: 'vault-locked', lastSyncMs: null, pendingUploads: 0, issues: 0 },
		]);
		expect(onStateChange).toHaveBeenLastCalledWith(s);
	});

	it.each(['deselect', 'withdraw approval'])('clears a wakeup error from the tray on %s', async (action) => {
		const serverOrigin = 'https://drive.example.test';
		const onStateChange = vi.fn();
		const respond = fakeFetch([{ id: 1, name: 'Team' }]);
		const svc = new MirrorService({
			native: fakeNative(), userDataDir, mirrorBase, onStateChange,
			deviceLabel: 'test-device', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
			fetchFn: async (input, init) => {
				if (new URL(input).pathname.endsWith('/access-invalidations')) throw new Error('offline');
				return respond(input, init);
			},
		});
		try {
			await svc.configure({ serverOrigin, spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
			await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
			svc.setWakeupConnected(true, 1);
			expect(svc.notifyWakeup({ scopeKind: 'space', scopeId: '1', seq: 42 })).toBe(true);
			await svc.flushSyncCoordinator();
			await flush(1);
			const failed = await svc.status();
			expect(failed.perSpace).toMatchObject([{ spaceId: 1, state: 'error' }]);
			expect(onStateChange).toHaveBeenLastCalledWith(failed);

			if (action === 'withdraw approval') {
				await svc.configure({ serverOrigin, spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: false }] });
				const blocked = await svc.status();
				expect(svc.activeRoots()).toEqual([]);
				expect(blocked.perSpace).toMatchObject([
					{ spaceId: 1, state: 'policy-blocked', lastSyncMs: null, unmanagedAclRiskAccepted: false },
				]);
				expect(onStateChange).toHaveBeenLastCalledWith(blocked);
			}

			await svc.configure({ serverOrigin, spaces: [] });
			const empty = await svc.status();
			expect(empty.perSpace).toEqual([]);
			expect(onStateChange).toHaveBeenLastCalledWith(empty);
		} finally {
			await svc.stop();
		}
	});

	it('keeps genuine login expiry visible alongside a detached selection', async () => {
		const native = sqliteBackedNative();
		const respond = fakeFetch([{ id: 1, name: 'One' }, { id: 2, name: 'Two' }]);
		const onStateChange = vi.fn();
		const svc = new MirrorService({
			native, userDataDir, mirrorBase, onStateChange,
			deviceLabel: 'test-device', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
			fetchFn: async (input, init) => {
				const url = new URL(input);
				if (url.pathname.endsWith('/access-invalidations')) {
					return jsonResponse({}, url.searchParams.get('space') === '1' ? 403 : 401);
				}
				return respond(input, init);
			},
		});
		try {
			await svc.configure({
				serverOrigin: 'https://drive.example.test',
				spaces: [1, 2].map((spaceId) => ({ spaceId, excludes: [], acceptUnmanagedAclRisk: true })),
			});
			await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
			expect(await svc.notifyScopeRevoked({ scopeKind: 'space', scopeId: '1' })).toBe(true);
			await svc.flushSyncCoordinator();
			expect(svc.activeRoot(1)).toBeUndefined();
			expect((await svc.status()).perSpace.some((s) => s.state === 'auth-expired')).toBe(false);
			await svc.resync(2);
			await flush(1);
			const status = await svc.status();
			expect(status.perSpace).toMatchObject([
				{ spaceId: 2, state: 'auth-expired' },
				{ spaceId: 1, state: 'policy-blocked' },
			]);
			expect(onStateChange).toHaveBeenLastCalledWith(status);
		} finally {
			await svc.stop();
			native.db.close();
		}
	});

	it('publishes a paused retry after restart even behind a full sibling queue', async ({ onTestFinished }) => {
		// The first dc_outbound bump defers delivery by 2^1 seconds (schema.test.ts).
		// Freeze wall time only so watcher shutdown and notification flushing use real timers.
		const now = Date.UTC(2026, 11, 1);
		const retryAt = now + 2_000;
		vi.useFakeTimers({ toFake: ['Date'] });
		onTestFinished(() => { vi.useRealTimers(); });
		vi.setSystemTime(now);
		const expectDeferred = async (index: SqlMirrorIndex) => {
			expect(Date.now()).toBe(now);
			expect(await index.due(Date.now(), 1, 2)).toEqual([]);
			expect(await index.due(retryAt - 1, 1, 2)).toEqual([]);
			expect(await index.due(retryAt, 1, 2)).toMatchObject([
				{ spaceId: 2, payload: { nodeId: 10_001 }, attempts: 1, nextAttemptMs: retryAt },
			]);
		};
		const filename = path.join(userDataDir, 'tray.sqlite');
		const expectedCounts = [
			{ spaceId: 1, pendingUploads: 10_000 },
			{ spaceId: 2, pendingUploads: 1 },
		];
		const cfg = {
			serverOrigin: 'https://drive.example.test',
			spaces: [1, 2].map((spaceId) => ({ spaceId, excludes: [], acceptUnmanagedAclRisk: true })),
		};
		const deps = {
			userDataDir, mirrorBase, deviceLabel: 'test-device', locale: 'en', openPath: () => {},
			fetchFn: fakeFetch([{ id: 1, name: 'One' }, { id: 2, name: 'Two' }]),
		};
		const expires = new Date(Date.now() + 3_600_000).toISOString();
		const initial = sqliteBackedNative(filename);
		const first = new MirrorService({ ...deps, native: initial });
		try {
			await first.setPaused(true);
			await first.configure(cfg);
			await first.refreshToken(fakeJwt(1), expires);
			expect(first.activeRoots()).toHaveLength(2);
			const index = testMirrorIndex(initial);
			await index.transaction(async () => {
				for (let nodeId = 1; nodeId <= 10_000; nodeId++) {
					await index.enqueue(1, 'upsert', { nodeId });
				}
				await index.enqueue(2, 'upsert', { nodeId: 10_001 });
				const [retry] = await index.due(0, 1, 2);
				await index.bump(retry.id, now, 2);
			});
			expect((await first.status()).perSpace).toMatchObject(expectedCounts);
			await expectDeferred(index);
		} finally {
			await first.stop();
			initial.db.close();
		}

		const native = sqliteBackedNative(filename);
		const onStateChange = vi.fn();
		const resumed = new MirrorService({ ...deps, native, onStateChange });
		try {
			await resumed.setPaused(true);
			await resumed.configure(cfg);
			await resumed.refreshToken(fakeJwt(1), expires);
			await flush(1);
			const status = await resumed.status();
			expect(status.paused).toBe(true);
			expect(status.perSpace).toMatchObject(expectedCounts);
			expect(onStateChange).toHaveBeenLastCalledWith(status);
			await expectDeferred(testMirrorIndex(native));
		} finally {
			await resumed.stop();
			native.db.close();
		}
	});

	it('setPaused(true) reports running:false without tearing down spaces', async () => {
		const svc = new MirrorService({
			native: fakeNative(),
			userDataDir,
			fetchFn: fakeFetch([{ id: 1, name: 'Team Space' }]),
			mirrorBase,
			deviceLabel: 'd',
			locale: 'en',
			openPath: () => {},
			pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svc.refreshToken('tok-1', new Date(Date.now() + 3_600_000).toISOString());
		await flush();
		await svc.setPaused(true);
		const s = await svc.status();
		expect(s.paused).toBe(true);
		expect(s.running).toBe(false);
		expect(s.perSpace).toHaveLength(1); // still configured, just not polling
	});

	it('resync() on an unknown space throws', async () => {
		const svc = new MirrorService({
			native: fakeNative(),
			userDataDir,
			fetchFn: fakeFetch([]),
			mirrorBase,
			deviceLabel: 'd',
			locale: 'en',
			openPath: () => {},
		});
		await expect(svc.resync(999)).rejects.toThrow(/unknown space/);
	});

	it('openRoot() delegates to the injected openPath with the space root', async () => {
		const openPath = vi.fn();
		const svc = new MirrorService({
			native: fakeNative(),
			userDataDir,
			fetchFn: fakeFetch([{ id: 1, name: 'Team Space' }]),
			mirrorBase,
			deviceLabel: 'd',
			locale: 'en',
			openPath,
			pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svc.refreshToken('tok-1', new Date(Date.now() + 3_600_000).toISOString());
		await flush();
		await expect(svc.openRoot(2)).rejects.toThrow('Drive root unavailable');
		expect(openPath).not.toHaveBeenCalled();
		await svc.openRoot(1);
		expect(openPath).toHaveBeenCalledExactlyOnceWith(rootOf(svc));
	});

	it('removing a space from configure() stops it but leaves its files on disk', async () => {
		const svc = new MirrorService({
			native: fakeNative(),
			userDataDir,
			fetchFn: fakeFetch([{ id: 1, name: 'Team Space' }]),
			mirrorBase,
			deviceLabel: 'd',
			locale: 'en',
			openPath: () => {},
			pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svc.refreshToken('tok-1', new Date(Date.now() + 3_600_000).toISOString());
		await flush();
		expect((await svc.status()).perSpace).toHaveLength(1);

		const root = rootOf(svc);
		await svc.configure({ serverOrigin: 'http://gw', spaces: [] });
		expect((await svc.status()).perSpace).toHaveLength(0);
		const { existsSync } = await import('node:fs');
		expect(existsSync(root)).toBe(true); // un-mirroring never deletes
	});
});

describe('MirrorService — P4 hard-lock read-only bit (Task 16, LR-6)', () => {
	let mirrorBase: string;
	let userDataDir: string;

	beforeEach(async () => {
		mirrorBase = await mkdtemp(path.join(tmpdir(), 'drive-svc-lockroot-'));
		userDataDir = await mkdtemp(path.join(tmpdir(), 'drive-svc-lockdata-'));
	});
	afterEach(async () => {
		await rm(mirrorBase, { recursive: true, force: true });
		await rm(userDataDir, { recursive: true, force: true });
	});

	async function bootSpace(native: NativeBinding & { db: DatabaseSync }, fetchFn: FetchLike, uid = 1, serverOrigin = 'http://gw') {
		const svc = new MirrorService({
			native,
			userDataDir,
			fetchFn,
			mirrorBase,
			deviceLabel: 'bobs-laptop',
			locale: 'en',
			openPath: () => {},
			pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin, spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svc.refreshToken(fakeJwt(uid), new Date(Date.now() + 3_600_000).toISOString());
		await flush();
		return svc;
	}

	it('does not adopt an unattributed index or its display-name folder', async () => {
		const native = sqliteBackedNative();
		const svc = new MirrorService({
			native, userDataDir, mirrorBase, deviceLabel: 'd', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
			fetchFn: fakeFetch([{ id: 1, name: 'Legacy' }]),
		});
		try {
			await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
			await mkdir(path.join(mirrorBase, 'Legacy'));
			native.db.prepare("INSERT INTO dc_mirror(node_id,space_id,rel_path) VALUES(7,1,'old.txt')").run();
			await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
			expect(svc.activeRoots()).toEqual([]);
			expect((await svc.status()).perSpace[0].state).toBe('policy-blocked');
			expect(await readdir(mirrorBase)).toEqual(['Legacy']);
			expect(native.db.prepare('SELECT rel_path FROM dc_mirror').all()).toEqual([{ rel_path: 'old.txt' }]);
		} finally {
			await svc.stop();
			native.db.close();
		}
	});

	it('isolates colliding display names and uploads a local creation only to its own space', async () => {
		const native = sqliteBackedNative();
		const server = new FakeDriveServer();
		const names = ['A/B', 'A:B', 'A/B', '.', '..'];
		const spaces = names.map((name, i) => {
			server.addSpace(i + 1, name);
			return { spaceId: i + 1, excludes: [], acceptUnmanagedAclRisk: true };
		});
		const created: number[] = [];
		const svc = new MirrorService({
			native, userDataDir, mirrorBase, deviceLabel: 'd', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
			fetchFn: wrapFakeDriveForService(server, async (body, _init, forward) => {
				created.push(body.spaceId);
				return forward();
			}),
		});
		const serverOrigin = 'http://gw';
		const expires = new Date(Date.now() + 3_600_000).toISOString();
		try {
			await mkdir(path.join(mirrorBase, 'A_B'));
			await svc.configure({ serverOrigin, spaces });
			await Promise.all([svc.refreshToken(fakeJwt(1), expires), svc.refreshToken(fakeJwt(1), expires)]);
			const roots = spaces.map(({ spaceId }) => rootOf(svc, spaceId));
			const base = await realpath(mirrorBase);
			expect(new Set(roots).size).toBe(spaces.length);
			expect(roots).not.toContain(path.join(base, 'A_B'));
			for (const root of roots) {
				expect(await realpath(root)).toBe(root);
				expect(path.dirname(root)).toBe(base);
			}
			await svc.resync();
			await writeFile(path.join(roots[0], 'private.txt'), 'only space 1');
			await expect.poll(async () => {
				await svc.resync();
				return created;
			}, { timeout: 4500 }).toEqual([1]);
			await svc.resync();
			expect(created).toEqual([1]);
			await expect(svc.configure({ serverOrigin: 'http://other', spaces })).rejects.toThrow('origin');
			await expect(svc.refreshToken(fakeJwt(2), expires)).rejects.toThrow('account');
		} finally {
			await svc.stop();
			native.db.close();
		}
	});

	it.each(['same', 'nested', 'foreign marker'])('refuses a %s root before starting another watcher', async (scenario) => {
		const native = sqliteBackedNative();
		const svc = await bootSpace(native, fakeFetch([{ id: 1, name: 'One' }, { id: 2, name: 'Two' }]));
		const spaces = [1, 2].map((spaceId) => ({ spaceId, excludes: [], acceptUnmanagedAclRisk: true }));
		const serverOrigin = 'http://gw';
		const start = vi.spyOn(FolderMirror.prototype, 'start');
		try {
			await svc.configure({ serverOrigin, spaces });
			const first = rootOf(svc);
			const second = rootOf(svc, 2);
			await svc.configure({ serverOrigin, spaces: [spaces[0]] });
			if (scenario === 'foreign marker') {
				await writeFile(path.join(second, ROOT_MARKER_FILE_NAME), await readFile(path.join(first, ROOT_MARKER_FILE_NAME)));
			} else {
				// Preserve the second space's valid marker in the nested target.
				const saved = scenario === 'nested' ? path.join(first, 'nested') : second + '-saved';
				await rename(second, saved);
				await symlink(scenario === 'same' ? first : saved, second, 'dir');
			}
			start.mockClear();
			await svc.configure({ serverOrigin, spaces });
			expect(start).not.toHaveBeenCalled();
			expect(svc.activeRoots()).toEqual([first]);
			expect((await svc.status()).perSpace).toContainEqual(expect.objectContaining({ spaceId: 2, state: 'policy-blocked' }));
		} finally {
			start.mockRestore();
			await svc.stop();
			native.db.close();
		}
	});

	it.each([false, true])('recovers an observed copy after restart and discards it on confirmed revocation (%s)', async confirmedRevocation => {
		const native = sqliteBackedNative();
		const created: string[] = [];
		let spaceName = 'Team Space';
		let admitted = true;
		const fetch: FetchLike = async (input, init) => {
			if (new URL(input).pathname.endsWith('/nodes') && init?.method === 'POST') {
				created.push(JSON.parse(init.body as string).name as string);
				return jsonResponse({ id: 200 + created.length });
			}
			return fakeFetchWithLocks(admitted ? [{ id: 1, name: spaceName }] : [], { locks: [] }, [])(input, init);
		};
		const initial = await bootSpace(native, fetch);
		const root = rootOf(initial);
		await initial.stop();
		await writeFile(path.join(root, 'untouched.txt'), 'equal content');
		await writeFile(path.join(root, 'source.txt'), 'equal content');
		const first = await bootSpace(native, fetch);
		await first.flushSyncCoordinator();
		await first.setPaused(true);
		try {
			const digest = createHash('sha256').update('equal content').digest('hex');
			native.db.prepare('INSERT INTO dc_mirror(node_id,space_id,rel_path,disk_sha256,disk_size) VALUES(7,1,?,?,13)')
				.run('source.txt', digest);
			await writeFile(path.join(root, 'copy.txt'), 'equal content');
			await mkdir(path.join(root, '.setjoin-quarantine'));
			await writeFile(path.join(root, '.setjoin-quarantine', 'private.txt'), 'equal content');
			await symlink(path.join(root, 'source.txt'), path.join(root, 'observed-link'));
			await expect.poll(() => native.db.prepare("SELECT 1 AS seen FROM dc_issues WHERE rel_path='observed-link'").get(),
				{ timeout: 4500 }).toEqual({ seen: 1 });
		} finally {
			await first.stop();
		}
		// A rename must never redirect replay to an unrelated display-name folder.
		spaceName = 'Renamed Space';
		await mkdir(path.join(mirrorBase, spaceName));
		await writeFile(path.join(mirrorBase, spaceName, 'copy.txt'), 'other root');
		await rename(root, root + '-saved');
		await mkdir(root);
		await writeFile(path.join(root, 'copy.txt'), 'unbound replacement');
		const relocated = await bootSpace(native, fetch);
		try {
			expect(relocated.activeRoots()).toEqual([]);
			expect(created).toEqual([]);
		} finally {
			await relocated.stop();
		}
		await rename(root, root + '-unbound');
		await rename(root + '-saved', root);
		for (const [uid, origin] of [[2, 'http://gw'], [1, 'http://other']] as const) {
			const foreign = await bootSpace(native, fetch, uid, origin);
			try {
				expect(foreign.activeRoots()).toEqual([]);
				expect(created).toEqual([]);
			} finally {
				await foreign.stop();
			}
		}
		admitted = false;
		const denied = await bootSpace(native, fetch);
		try {
			await denied.flushSyncCoordinator();
			await denied.resync(1);
			const [space] = (await denied.status()).perSpace;
			expect(space.state).toBe('policy-blocked');
			expect(space.aclMode).toBeUndefined();
			if (confirmedRevocation) {
				expect(await denied.notifyScopeRevoked({ scopeKind: 'space', scopeId: '1' })).toBe(true);
			}
			expect(created).toEqual([]);
		} finally {
			await denied.stop();
		}
		admitted = true;
		const resumed = await bootSpace(native, fetch);
		try {
			expect(rootOf(resumed)).toBe(root);
			await resumed.resync(1);
			expect(created).toEqual(confirmedRevocation ? [] : ['copy.txt']);
			const copy = native.db.prepare("SELECT node_id FROM dc_mirror WHERE rel_path='copy.txt'").get();
			expect(copy).toEqual(confirmedRevocation ? undefined : { node_id: 201 });
		} finally {
			await resumed.stop();
			native.db.close();
		}
	});

	it('keeps the remote node ID for an observed atomic rename across quit inside the pairing window', async () => {
		const native = sqliteBackedNative();
		const requests: string[] = [];
		const base = fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], { locks: [] }, []);
		const fetch: FetchLike = (input, init) => {
			const url = new URL(input);
			if (url.pathname.endsWith('/nodes') && init?.method === 'POST') requests.push('create');
			return base(input, init);
		};
		const initial = await bootSpace(native, fetch);
		await initial.resync(1);
		const root = rootOf(initial);
		await initial.stop();
		await writeFile(path.join(root, 'before'), 'content');
		const first = await bootSpace(native, fetch);
		await first.setPaused(true);
		try {
			const digest = createHash('sha256').update('content').digest('hex');
			native.db.prepare("INSERT INTO dc_mirror(node_id,space_id,rel_path,disk_sha256,disk_size) VALUES(7,1,'before',?,7)").run(digest);
			await rename(path.join(root, 'before'), path.join(root, 'after'));
			await symlink(path.join(root, 'after'), path.join(root, 'observed-link'));
			await expect.poll(() => native.db.prepare("SELECT 1 AS seen FROM dc_issues WHERE rel_path='observed-link'").get(),
				{ timeout: 4500 }).toEqual({ seen: 1 });
		} finally {
			await first.stop();
		}
		const resumed = await bootSpace(native, fetch);
		try {
			await resumed.resync(1);
			expect(native.db.prepare('SELECT node_id,rel_path FROM dc_mirror').all()).toEqual([{ node_id: 7, rel_path: 'after' }]);
			expect(requests).toEqual([]);
		} finally {
			await resumed.stop();
			native.db.close();
		}
	});

	it('aborts an in-flight create on quit and retries the observed path on restart', async () => {
		const native = sqliteBackedNative();
		const base = fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], { locks: [] }, []);
		let requestEntered!: () => void;
		const entered = new Promise<void>(resolve => { requestEntered = resolve; });
		let rejectFetch!: (error: unknown) => void;
		const stalled = new Promise<Response>((_, reject) => { rejectFetch = reject; });
		let signal: AbortSignal | null | undefined;
		const first = await bootSpace(native, async (input, init) => {
			if (new URL(input).pathname.endsWith('/nodes') && init?.method === 'POST') {
				signal = init.signal;
				signal?.addEventListener('abort', () => rejectFetch(signal?.reason), { once: true });
				requestEntered();
				return stalled;
			}
			return base(input, init);
		});
		const root = rootOf(first);
		await writeFile(path.join(root, 'retry.txt'), 'pending');
		await symlink(path.join(root, 'retry.txt'), path.join(root, 'observed-link'));
		await expect.poll(() => native.db.prepare("SELECT 1 AS seen FROM dc_issues WHERE rel_path='observed-link'").get(),
			{ timeout: 4500 }).toEqual({ seen: 1 });
		const sync = first.resync(1);
		await entered;
		const stopping = first.stop();
		try {
			expect(signal?.aborted).toBe(true);
			await stopping;
		} finally {
			rejectFetch(new Error('test cleanup'));
			await Promise.all([sync, stopping]);
		}
		const names: string[] = [];
		const resumed = await bootSpace(native, (input, init) => {
			if (new URL(input).pathname.endsWith('/nodes') && init?.method === 'POST') {
				names.push(JSON.parse(init.body as string).name as string);
				return Promise.resolve(jsonResponse({ id: 201 }));
			}
			return base(input, init);
		});
		try {
			await resumed.resync(1);
			expect(names).toEqual(['retry.txt']);
		} finally {
			await resumed.stop();
			native.db.close();
		}
	});

	function wrapFakeDriveForService(
		server: FakeDriveServer,
		onPostNode?: (
			body: { spaceId: number; parentId: number | null; kind: string; name: string },
			init: RequestInit | undefined,
			forward: () => Promise<Response>,
		) => Promise<Response>,
	): FetchLike {
		return async (input, init) => {
			const url = new URL(input);
			if (/\/spaces\/\d+\/locks$/.test(url.pathname)) {
				return jsonResponse({ locks: [] });
			}
			const stripped = url.pathname.replace(/^\/api\/drive/, '') + url.search;
			const forward = async () => {
				const res = await server.fetch(stripped, init);
				if (res.status === 409 && stripped === '/nodes' && (init?.method ?? 'GET').toUpperCase() === 'POST') {
					return jsonResponse(
						{
							type: 'https://setjoin.com/problems/drive/name-unavailable',
							title: 'Conflict',
							status: 409,
							detail: 'conflict',
							code: 'BZ260',
						},
						409,
					);
				}
				return res;
			};
			if (stripped === '/nodes' && (init?.method ?? 'GET').toUpperCase() === 'POST' && onPostNode) {
				const body = JSON.parse(String(init?.body ?? '{}')) as {
					spaceId: number;
					parentId: number | null;
					kind: string;
					name: string;
				};
				return onPostNode(body, init, forward);
			}
			return forward();
		};
	}

	it('reports one pending change for a delete-only retry across restart', async ({ onTestFinished }) => {
		const now = Date.UTC(2026, 11, 1);
		vi.useFakeTimers({ toFake: ['Date'] });
		onTestFinished(() => { vi.useRealTimers(); });
		const filename = path.join(userDataDir, 'pending-delete.sqlite');
		const server = new FakeDriveServer();
		server.addSpace(1, 'Team');
		const created = await server.fetch('/nodes', {
			method: 'POST', body: JSON.stringify({ spaceId: 1, parentId: null, kind: 'file', name: 'old.txt' }),
		});
		const { id: nodeId } = await created.json() as { id: number };
		const forward = wrapFakeDriveForService(server);
		const attempts: number[] = [];
		const fetchFn: FetchLike = async (input, init) => {
			if (init?.method === 'POST' && new URL(input).pathname === `/api/drive/nodes/${nodeId}/trash`) {
				attempts.push(Date.now());
				if (attempts.length === 1) return jsonResponse({}, 503);
			}
			return forward(input, init);
		};
		for (const elapsed of [0, 1_999]) {
			vi.setSystemTime(now + elapsed);
			const native = sqliteBackedNative(filename);
			const index = testMirrorIndex(native);
			const onStateChange = vi.fn();
			const svc = new MirrorService({
				native, userDataDir, mirrorBase, fetchFn, onStateChange,
				deviceLabel: 'test-device', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
			});
			try {
				await svc.configure({
					serverOrigin: 'https://drive.example.test',
					spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }],
				});
				await svc.refreshToken(fakeJwt(1), new Date(now + 3_600_000).toISOString());
				if (elapsed === 0) await index.enqueue(1, 'delete', { nodeId });
				await svc.resync(1);
				await flush(1);
				expect(attempts).toEqual([now]);
				expect(await index.due(Date.now(), 2, 1)).toEqual([]);
				expect(await index.due(Number.MAX_SAFE_INTEGER, 2, 1)).toMatchObject([
					{ kind: 'delete', payload: { nodeId }, attempts: 1, nextAttemptMs: now + 2_000 },
				]);
				const status = await svc.status();
				expect(status.perSpace).toMatchObject([
					{ spaceId: 1, state: 'idle', lastSyncMs: now + elapsed, pendingUploads: 1, issues: 0 },
				]);
				expect(onStateChange).toHaveBeenLastCalledWith(status);
				if (elapsed > 0) {
					vi.setSystemTime(now + 2_000);
					await svc.resync(1);
					await flush(1);
					expect(attempts).toEqual([now, now + 2_000]);
					const settled = await svc.status();
					expect(settled.perSpace).toMatchObject([{ state: 'idle', pendingUploads: 0, issues: 0 }]);
					expect(onStateChange).toHaveBeenLastCalledWith(settled);
				}
			} finally {
				await svc.stop();
				native.db.close();
			}
		}
	});

	// F07 (#1150): a stopped watcher cannot attest which file was renamed.
	// Use a real stopped service and reopen SQLite as well as the folder.
	describe('Windows offline rename review', () => {
		const serverOrigin = 'https://drive.example.test';
		let native: ReturnType<typeof sqliteBackedNative>;
		let server: FakeDriveServer;
		let service: MirrorService;
		let original: string;
		let alternative: string;
		let nodeId: number;
		let database: string;
		let revoked: boolean;
		let beforeCheck: (() => void) | undefined;
		let downloads: string[];
		let writes: string[];

		async function publish(text: string, baseVersionId: number | null) {
			const bytes = new TextEncoder().encode(text);
			const sha = createHash('sha256').update(bytes).digest('hex');
			await server.fetch(`/chunks/${sha}?space=1`, { method: 'PUT', body: bytes });
			const response = await server.fetch(`/files/${nodeId}/versions`, {
				method: 'POST', body: JSON.stringify({
					contentSha256: sha, size: bytes.length, baseVersionId,
					manifest: [{ sha256: sha, size: bytes.length }], deviceLabel: 'other-device',
				}),
			});
			expect(await response.json()).toMatchObject({ conflict: false });
		}

		async function open(excludes: string[] = []) {
			const windowsRoots = new WindowsRoots(userDataDir, {
				choose: async () => mirrorBase, review: async () => true, failed: async () => {},
			});
			vi.spyOn(windowsRoots, 'select').mockImplementation(async ({ http }) => ({
				root: mirrorBase,
				async refresh() { await http.visibilitySnapshot(1, '0', null); },
				includes: () => !revoked,
				downloadRevoked: () => revoked,
				async check() {
					beforeCheck?.();
					if (revoked) throw new Error('Download revoked');
				},
			}));
			const forward = wrapFakeDriveForService(server);
			service = new MirrorService({
				native, userDataDir, mirrorBase, windowsRoots, serverOrigin,
				fetchFn: async (input, init) => {
					const endpoint = new URL(input).pathname;
					if (endpoint.endsWith('/content')) downloads.push(endpoint);
					if ((init?.method ?? 'GET') !== 'GET') writes.push(`${init?.method} ${endpoint}`);
					return forward(input, init);
				},
				deviceLabel: 'test-device', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
			});
			const auth = { token: fakeJwt(1), expiresAt: new Date(Date.now() + 3_600_000).toISOString() };
			const expectedRevision = excludes.length ? (await service.status(auth)).selectionRevision : undefined;
			await service.configure({ serverOrigin, expectedRevision, spaces: [{ spaceId: 1, excludes, acceptUnmanagedAclRisk: true }] });
			await service.refreshToken(auth.token, auth.expiresAt);
			await service.flushSyncCoordinator();
			expect(rootOf(service)).toBe(mirrorBase);
		}

		async function stopAndReopenDatabase() {
			await service.stop();
			native.db.close();
			native = sqliteBackedNative(database);
		}

		beforeEach(async () => {
			database = path.join(userDataDir, 'rename.sqlite');
			native = sqliteBackedNative(database);
			server = new FakeDriveServer();
			server.addSpace(1, 'Team');
			const created = await server.fetch('/nodes', {
				method: 'POST', body: JSON.stringify({ spaceId: 1, parentId: null, kind: 'file', name: 'before.txt' }),
			});
			nodeId = (await created.json() as { id: number }).id;
			await publish('memo', null);
			original = path.join(mirrorBase, 'before.txt');
			alternative = path.join(mirrorBase, 'after.txt');
			revoked = false;
			beforeCheck = undefined;
			downloads = [];
			writes = [];
			await open();
			expect(await readFile(original, 'utf8')).toBe('memo');
			await stopAndReopenDatabase();
			downloads.length = 0;
		});

		afterEach(async () => {
			await service.stop();
			native.db.close();
		});

		function expectNoWrites() {
			expect(writes).toEqual([]);
			expect(native.db.prepare('SELECT kind FROM dc_outbound WHERE space_id = 1').all()).toEqual([]);
		}

		it.each(['rename', 'multiple alternatives', 'replacement with the same bytes'])(
			'reports one unresolved %s across two restarts without assigning an identity', async scenario => {
				const initialCursor = native.db.prepare("SELECT v FROM dc_meta WHERE k = 'sync-v2:1'").get();
				expect(initialCursor).toBeDefined();
				const initial = await stat(original);
				if (scenario === 'replacement with the same bytes') {
					await writeFile(alternative, 'memo');
					await rm(original);
				} else {
					await rename(original, alternative);
					expect(await stat(alternative)).toMatchObject({ dev: initial.dev, ino: initial.ino });
				}
				const second = path.join(mirrorBase, 'another.txt');
				if (scenario === 'multiple alternatives') await writeFile(second, 'memo');
				let firstIssue: unknown;
				for (const restart of [1, 2]) {
					if (restart === 2) await stopAndReopenDatabase();
					await open();
					await service.resync(1);
					const status = await service.status();
					expect(status.perSpace[0]).toMatchObject({ state: 'error', pendingUploads: 0, issues: 1 });
					expect(status.issues).toEqual([expect.objectContaining({
						code: 'unsynced-local-edit', relPath: 'before.txt', detail: expect.stringContaining('Possible offline rename'),
					})]);
					if (restart === 1) firstIssue = status.issues;
					else expect(status.issues).toEqual(firstIssue);
					expect(native.db.prepare("SELECT v FROM dc_meta WHERE k = 'sync-v2:1'").get()).toEqual(initialCursor);
					expect(native.db.prepare('SELECT node_id, rel_path FROM dc_mirror WHERE space_id = 1').all())
						.toEqual([{ node_id: nodeId, rel_path: 'before.txt' }]);
					await expect(stat(original)).rejects.toMatchObject({ code: 'ENOENT' });
					expect(await readFile(alternative, 'utf8')).toBe('memo');
					if (scenario === 'multiple alternatives') expect(await readFile(second, 'utf8')).toBe('memo');
					expect(downloads).toEqual([]);
					expectNoWrites();
				}
			},
		);

		it.each(['source restored', 'different bytes', 'excluded subtree', 'control directory', 'new remote version'])(
			'does not infer a move for %s', async scenario => {
				if (scenario === 'excluded subtree' || scenario === 'control directory') {
					const directory = path.join(mirrorBase, scenario === 'excluded subtree' ? 'Private' : '.setjoin-quarantine');
					await mkdir(directory);
					alternative = path.join(directory, 'after.txt');
				}
				await rename(original, alternative);
				if (scenario === 'source restored') await writeFile(original, 'memo');
				if (scenario === 'different bytes') await writeFile(alternative, 'edit');
				if (scenario === 'new remote version') await publish('next', 1);
				await open(['private']);
				expect((await service.status()).issues).toEqual([]);
				expect(await readFile(original, 'utf8')).toBe(scenario === 'new remote version' ? 'next' : 'memo');
				expect(await readFile(alternative, 'utf8')).toBe(scenario === 'different bytes' ? 'edit' : 'memo');
				expect(downloads).toHaveLength(scenario === 'source restored' ? 0 : 1);
				expectNoWrites();
			},
		);

		it('commits loss of download rights before considering local alternatives', async () => {
			await rename(original, alternative);
			revoked = true;
			await open();
			expect(native.db.prepare('SELECT node_id FROM dc_mirror WHERE space_id = 1').all()).toEqual([]);
			expect((await service.status()).issues).toEqual([]);
			await expect(stat(original)).rejects.toMatchObject({ code: 'ENOENT' });
			expect(await readFile(alternative, 'utf8')).toBe('memo');
			expect(downloads).toEqual([]);
			expectNoWrites();
		});

		it('does not search outside the admitted tree through a directory link', async () => {
			const outside = path.join(userDataDir, 'outside');
			await mkdir(outside);
			const target = path.join(outside, 'after.txt');
			await rename(original, target);
			await symlink(outside, path.join(mirrorBase, 'linked'), 'junction');
			await open();
			expect(await readFile(original, 'utf8')).toBe('memo');
			expect(await readFile(target, 'utf8')).toBe('memo');
			expect((await service.status()).issues.some(row => row.code === 'unsynced-local-edit')).toBe(false);
			expect(downloads).toHaveLength(1);
			expectNoWrites();
		});

		it('allows manual resync after the original path is restored without another restart', async () => {
			await rename(original, alternative);
			await open();
			expect((await service.status()).perSpace[0].state).toBe('error');
			await writeFile(original, 'memo');
			await service.resync(1);
			expect((await service.status()).perSpace[0].state).toBe('idle');
			expect(await readFile(original, 'utf8')).toBe('memo');
			expect(await readFile(alternative, 'utf8')).toBe('memo');
			expect(downloads).toEqual([]);
			expectNoWrites();
		});

		it('rechecks the grant before recording a possible rename', async () => {
			await rename(original, alternative);
			let checks = 0;
			beforeCheck = () => {
				checks += 1;
				if (checks === 2) revoked = true;
			};
			await open();
			expect(revoked).toBe(true);
			expect((await service.status()).issues).toEqual([]);
			await service.resync(1);
			expect(native.db.prepare('SELECT node_id FROM dc_mirror WHERE space_id = 1').all()).toEqual([]);
			expect(await readFile(alternative, 'utf8')).toBe('memo');
			expect(downloads).toEqual([]);
			expectNoWrites();
		});

		it('retains earlier unsettled observations without replaying a delete or uploading an alternative', async () => {
			await rename(original, alternative);
			const prefix = `watch:${encodeURIComponent(serverOrigin)}:1:1:${encodeURIComponent(mirrorBase)}:`;
			const save = native.db.prepare('INSERT OR REPLACE INTO dc_meta (k, v) VALUES (?, ?)');
			for (const rel of ['before.txt', 'after.txt']) save.run(prefix + rel, rel);
			await open();
			await service.resync(1);
			expect((await service.status()).issues).toHaveLength(1);
			expect(native.db.prepare('SELECT v FROM dc_meta WHERE instr(k, ?) = 1 ORDER BY v').all(prefix))
				.toEqual([{ v: 'after.txt' }, { v: 'before.txt' }]);
			expect(await readFile(alternative, 'utf8')).toBe('memo');
			expect(downloads).toEqual([]);
			expectNoWrites();
		});

		it('rolls back an interrupted issue write and retries before any redownload', async () => {
			await rename(original, alternative);
			const execute = native.dbExec;
			let interrupted = false;
			native.dbExec = (app, sql, params) => {
				const result = execute(app, sql, params);
				if (sql.includes('INSERT INTO dc_issues')) {
					interrupted = true;
					throw new Error('Interrupted SQLite write');
				}
				return result;
			};
			await open();
			expect(interrupted).toBe(true);
			expect((await service.status()).issues).toEqual([]);
			await expect(stat(original)).rejects.toMatchObject({ code: 'ENOENT' });
			await stopAndReopenDatabase();
			await open();
			expect((await service.status()).issues).toHaveLength(1);
			await expect(stat(original)).rejects.toMatchObject({ code: 'ENOENT' });
			expect(await readFile(alternative, 'utf8')).toBe('memo');
			expect(downloads).toEqual([]);
			expectNoWrites();
		});
	});

	it.each([
		'membership loss', 'poll loss', 'poll recovery', 'snapshot loss', 'restart loss', 'unverified root',
		'invalid list', 'invalid role', 'invalid classification', 'folder re-inclusion', 'reselection',
	])('reconciles Windows roots on %s without a content change', async (scenario) => {
		const native = sqliteBackedNative();
		const server = new FakeDriveServer();
		server.addSpace(1, 'Team');
		const create = async (name: string, kind: string, parentId: number | null) => {
			const response = await server.fetch('/nodes', {
				method: 'POST', body: JSON.stringify({ spaceId: 1, name, kind, parentId }),
			});
			return ((await response.json()) as { id: number }).id;
		};
		const folder = await create('docs', 'folder', null);
		const file = await create('memo.txt', 'file', folder);
		const bytes = new TextEncoder().encode('memo');
		const sha = createHash('sha256').update(bytes).digest('hex');
		await server.fetch(`/chunks/${sha}?space=1`, { method: 'PUT', body: bytes });
		await server.fetch(`/files/${file}/versions`, {
			method: 'POST', body: JSON.stringify({
				contentSha256: sha, size: bytes.length, baseVersionId: null,
				manifest: [{ sha256: sha, size: bytes.length }], deviceLabel: 'other-device',
			}),
		});
		const windowsRoots = new WindowsRoots(userDataDir, {
			choose: async () => mirrorBase, review: async () => true, failed: async () => {},
		});
		vi.spyOn(windowsRoots, 'select').mockImplementation(async ({ http }) => ({
			root: mirrorBase,
			async refresh() {
				await http.visibilitySnapshot(1, '0', null);
			},
			includes: () => true, check: async () => {},
		}));
		let admitted = true;
		const verified = vi.spyOn(windowsRoots, 'revokedRoots').mockImplementation(async (_, __, missing) =>
			missing(1) && scenario !== 'unverified root' ? [{ spaceId: 1, root: mirrorBase }] : []);
		const forward = wrapFakeDriveForService(server);
		const pollLoss = scenario === 'poll loss' || scenario === 'poll recovery';
		const onStateChange = vi.fn();
		const start = () => new MirrorService({
			native, userDataDir, mirrorBase, windowsRoots, onStateChange,
			serverOrigin: 'https://drive.example.test',
			fetchFn: async (input, init) => {
				const endpoint = new URL(input).pathname;
				if (!admitted && endpoint.endsWith('/spaces')) {
					if (scenario.startsWith('invalid')) {
						const [space] = await (await forward(input, init)).json() as [{ id: number }];
						if (scenario === 'invalid role') return jsonResponse([{ ...space, id: 2, role: 'unknown' }]);
						if (scenario === 'invalid classification') return jsonResponse([{ ...space, id: 2, classification: 'unknown' }]);
						return jsonResponse([{ ...space, id: '1' }]);
					}
					return jsonResponse([]);
				}
				if (!admitted && endpoint.endsWith(pollLoss ? '/access-invalidations' : '/visibility-snapshot')) {
					return jsonResponse({}, 404);
				}
				return forward(input, init);
			},
			deviceLabel: 'test-device', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
		});
		let svc = start();
		const auth = { token: fakeJwt(1), expiresAt: new Date(Date.now() + 3600000).toISOString() };
		const revision = async () => scenario === 'folder re-inclusion' || scenario === 'reselection'
			? (await svc.status(auth)).selectionRevision : undefined;
		const deselect = async () => svc.configure({
			serverOrigin: 'https://drive.example.test', expectedRevision: await revision(), spaces: [],
		});
		const configure = async (excludes: string[]) => {
			await svc.configure({ serverOrigin: 'https://drive.example.test', expectedRevision: await revision(),
				spaces: [{ spaceId: 1, excludes, acceptUnmanagedAclRisk: true }] });
			await svc.refreshToken(auth.token, auth.expiresAt);
			await svc.flushSyncCoordinator();
		};
		const target = path.join(mirrorBase, 'docs', 'memo.txt');
		try {
			if (scenario === 'folder re-inclusion' || scenario === 'reselection') {
				await configure(['docs']);
				await expect(stat(target)).rejects.toMatchObject({ code: 'ENOENT' });
				if (scenario === 'reselection') await deselect();
				await configure([]);
				expect(await readFile(target, 'utf8')).toBe('memo');
			} else {
				await configure([]);
				expect(await readFile(target, 'utf8')).toBe('memo');
				admitted = false;
				if (scenario === 'restart loss') {
					await svc.stop();
					svc = start();
					await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3600000).toISOString());
				} else if (pollLoss || scenario === 'snapshot loss' || scenario.startsWith('invalid')) {
					await svc['pollOnce']();
					if (scenario.startsWith('invalid')) {
						await configure([]);
						expect(svc.activeRoots()).toEqual([mirrorBase]);
						const active = await svc.status();
						expect(active.perSpace[0].state).not.toBe('policy-blocked');
						expect(onStateChange).toHaveBeenLastCalledWith(active);
						expect(await readFile(target, 'utf8')).toBe('memo');
						expect(native.db.prepare('SELECT 1 FROM dc_mirror WHERE node_id = ?').get(file)).toBeDefined();
						return;
					}
				} else {
					verified.mockClear();
					await configure([]);
				}
				expect(svc.activeRoots()).toEqual([]);
				if (scenario === 'unverified root') {
					expect(verified.mock.calls.some(([, , missing]) => missing(1))).toBe(true);
					expect(await readFile(target, 'utf8')).toBe('memo');
					expect(native.db.prepare('SELECT 1 FROM dc_mirror WHERE node_id = ?').get(file)).toBeDefined();
					return;
				}
				await expect(stat(target)).rejects.toMatchObject({ code: 'ENOENT' });
				expect(native.db.prepare('SELECT 1 FROM dc_mirror WHERE node_id = ?').get(file)).toBeUndefined();
				if (pollLoss || scenario === 'snapshot loss') {
					const detached = await svc.status();
					expect(detached).toEqual({
						running: true, paused: false, issues: [],
						perSpace: [{
							spaceId: 1, name: 'space-1', state: 'policy-blocked', lastSyncMs: null,
							pendingUploads: 0, issues: 0, aclMode: 'acl', unmanagedAclRiskAccepted: false,
						}],
					});
					expect(onStateChange).toHaveBeenLastCalledWith(detached);
					if (scenario === 'poll recovery') {
						admitted = true;
						await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3600000).toISOString());
						await svc.flushSyncCoordinator();
						await flush(1);
						expect(svc.activeRoots()).toEqual([mirrorBase]);
						const restored = await svc.status();
						expect(restored.perSpace).toMatchObject([{ spaceId: 1, state: 'idle' }]);
						expect(onStateChange).toHaveBeenLastCalledWith(restored);
					} else {
						if (scenario === 'poll loss') {
							vi.mocked(native.dbOpen).mockImplementationOnce(() => { throw new Error('vault locked'); });
							await deselect();
							expect((await svc.status()).perSpace).toEqual([]);
						} else {
							await svc.stop();
							svc = start();
						}
						await svc.configure({ serverOrigin: 'https://drive.example.test',
							spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
						const pending = await svc.status();
						expect(pending.perSpace).toMatchObject([{ spaceId: 1, state: 'auth-expired' }]);
						expect(onStateChange).toHaveBeenLastCalledWith(pending);
					}
				}
			}
		} finally {
			await svc.stop();
			native.db.close();
		}
	});

	it('reconciles a lost-response create returning BZ260 without overwriting the server node or wedging later files', async () => {
		const native = sqliteBackedNative();
		const server = new FakeDriveServer();
		server.addSpace(1, 'Team Space');
		let postEntered!: () => void;
		const entered = new Promise<void>((resolve) => {
			postEntered = resolve;
		});
		let rejectAborted!: (error: unknown) => void;
		const stalled = new Promise<Response>((_, reject) => {
			rejectAborted = reject;
		});
		let committedStatus = 0;

		const firstFetch = wrapFakeDriveForService(server, async (body, init, forward) => {
			if (body.name === 'retry.txt') {
				// Server commits the empty node, but the response never reaches the client before quit.
				committedStatus = (await forward()).status;
				init?.signal?.addEventListener('abort', () => rejectAborted(init.signal?.reason), { once: true });
				postEntered();
				return stalled;
			}
			return forward();
		});

		const first = await bootSpace(native, firstFetch);
		const root = rootOf(first);
		await writeFile(path.join(root, 'retry.txt'), 'pending local bytes');
		await symlink(path.join(root, 'retry.txt'), path.join(root, 'observed-link-1'));
		await expect.poll(
			() => native.db.prepare("SELECT 1 AS seen FROM dc_issues WHERE rel_path='observed-link-1'").get(),
			{ timeout: 4500 },
		).toEqual({ seen: 1 });

		const sync = first.resync(1);
		await entered;
		await first.stop();
		rejectAborted(new Error('test cleanup'));
		await sync;
		expect(committedStatus).toBe(200);

		const createdOnRestart: string[] = [];
		const resumedFetch = wrapFakeDriveForService(server, async (body, _init, forward) => {
			createdOnRestart.push(body.name);
			return forward();
		});
		const resumed = await bootSpace(native, resumedFetch);
		try {
			await resumed.resync(1);
			const statusAfterRestart = await resumed.status();
			expect(statusAfterRestart.perSpace.find((s) => s.spaceId === 1)?.state).toBe('idle');

			// Write another file in the same space and verify sync continues cleanly.
			await writeFile(path.join(root, 'other.txt'), 'other local bytes');
			await symlink(path.join(root, 'other.txt'), path.join(root, 'observed-link-2'));
			await expect.poll(
				() => native.db.prepare("SELECT 1 AS seen FROM dc_issues WHERE rel_path='observed-link-2'").get(),
				{ timeout: 4500 },
			).toEqual({ seen: 1 });
			await resumed.resync(1);

			const conflictRow = native.db
				.prepare("SELECT node_id, rel_path FROM dc_mirror WHERE rel_path LIKE 'retry (conflict bobs-laptop %).txt'")
				.get() as { node_id: number; rel_path: string } | undefined;
			expect(conflictRow).toBeDefined();
			expect(conflictRow?.rel_path).toMatch(/^retry \(conflict bobs-laptop \d{4}-\d{2}-\d{2}\)\.txt$/);
			expect(conflictRow?.node_id).not.toBe(1);
			expect(await readFile(path.join(root, conflictRow!.rel_path), 'utf8')).toBe('pending local bytes');

			// Original empty server node 1 must NOT be overwritten; conflict copy and other.txt both uploaded.
			const node1Meta = await (await server.fetch('/nodes?ids=1')).json() as Array<{ headVersionId: number | null; name: string }>;
			expect(node1Meta[0]).toMatchObject({ name: 'retry.txt', headVersionId: null });

			const otherRow = native.db
				.prepare("SELECT node_id, disk_sha256 FROM dc_mirror WHERE rel_path = 'other.txt'")
				.get() as { node_id: number; disk_sha256: string } | undefined;
			expect(otherRow).toBeDefined();
			expect(otherRow?.disk_sha256).toBe(createHash('sha256').update('other local bytes').digest('hex'));

			expect(
				native.db.prepare("SELECT code FROM dc_issues WHERE rel_path = 'retry.txt'").all(),
			).toEqual([{ code: 'name-collision' }]);

			const postsBeforeRepeat = createdOnRestart.length;
			await resumed.resync(1);
			expect(createdOnRestart).toHaveLength(postsBeforeRepeat);
		} finally {
			await resumed.stop();
			native.db.close();
		}
	});

	it('reconciles a concurrent remote create returning BZ260 without overwriting the remote file or wedging later files', async () => {
		const native = sqliteBackedNative();
		const server = new FakeDriveServer();
		server.addSpace(1, 'Team Space');
		let postEntered!: () => void;
		const entered = new Promise<void>((resolve) => {
			postEntered = resolve;
		});
		let rejectAborted!: (error: unknown) => void;
		const stalled = new Promise<Response>((_, reject) => {
			rejectAborted = reject;
		});

		const firstFetch = wrapFakeDriveForService(server, async (body, init, forward) => {
			if (body.name === 'shared.txt') {
				init?.signal?.addEventListener('abort', () => rejectAborted(init.signal?.reason), { once: true });
				postEntered();
				return stalled;
			}
			return forward();
		});

		const first = await bootSpace(native, firstFetch);
		const root = rootOf(first);
		await writeFile(path.join(root, 'shared.txt'), 'local writer bytes');
		await symlink(path.join(root, 'shared.txt'), path.join(root, 'observed-link-1'));
		await expect.poll(
			() => native.db.prepare("SELECT 1 AS seen FROM dc_issues WHERE rel_path='observed-link-1'").get(),
			{ timeout: 4500 },
		).toEqual({ seen: 1 });

		const sync = first.resync(1);
		await entered;
		await first.stop();
		rejectAborted(new Error('test cleanup'));
		await sync;

		// Another writer concurrently creates shared.txt with content on the server.
		const remoteBytes = new TextEncoder().encode('remote writer bytes');
		const remoteSha = createHash('sha256').update(remoteBytes).digest('hex');
		const createdRes = await server.fetch('/nodes', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ spaceId: 1, parentId: null, kind: 'file', name: 'shared.txt' }),
		});
		const { id: remoteNodeId } = (await createdRes.json()) as { id: number };
		expect(remoteNodeId).toBe(1);
		await server.fetch(`/chunks/${remoteSha}?space=1`, { method: 'PUT', body: remoteBytes });
		await server.fetch(`/files/${remoteNodeId}/versions`, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				contentSha256: remoteSha,
				size: remoteBytes.length,
				baseVersionId: null,
				manifest: [{ sha256: remoteSha, size: remoteBytes.length }],
				deviceLabel: 'other-device',
			}),
		});

		const createdOnRestart: string[] = [];
		const resumedFetch = wrapFakeDriveForService(server, async (body, _init, forward) => {
			createdOnRestart.push(body.name);
			return forward();
		});
		const resumed = await bootSpace(native, resumedFetch);
		try {
			await resumed.resync(1);
			expect((await resumed.status()).perSpace.find((s) => s.spaceId === 1)?.state).toBe('idle');

			// Remote file is mirrored locally at shared.txt without overwriting remote node 1.
			expect(await readFile(path.join(root, 'shared.txt'), 'utf8')).toBe('remote writer bytes');
			expect(
				native.db.prepare("SELECT node_id, disk_sha256 FROM dc_mirror WHERE rel_path = 'shared.txt'").get(),
			).toEqual({ node_id: remoteNodeId, disk_sha256: remoteSha });
			const remoteVersions = await (await server.fetch(`/files/${remoteNodeId}/versions`)).json() as Array<{ sha256: string }>;
			expect(remoteVersions.map((v) => v.sha256)).toEqual([remoteSha]);

			// Local content is preserved as a conflict sibling and uploaded to its own node.
			const conflictRow = native.db
				.prepare("SELECT node_id, rel_path, disk_sha256 FROM dc_mirror WHERE rel_path LIKE 'shared (conflict bobs-laptop %).txt'")
				.get() as { node_id: number; rel_path: string; disk_sha256: string } | undefined;
			expect(conflictRow).toBeDefined();
			expect(conflictRow?.node_id).not.toBe(remoteNodeId);
			expect(conflictRow?.disk_sha256).toBe(createHash('sha256').update('local writer bytes').digest('hex'));
			expect(await readFile(path.join(root, conflictRow!.rel_path), 'utf8')).toBe('local writer bytes');

			// Sibling file syncs cleanly afterward, and a repeat resync creates nothing further.
			await writeFile(path.join(root, 'sibling.txt'), 'sibling bytes');
			await symlink(path.join(root, 'sibling.txt'), path.join(root, 'observed-link-2'));
			await expect.poll(
				() => native.db.prepare("SELECT 1 AS seen FROM dc_issues WHERE rel_path='observed-link-2'").get(),
				{ timeout: 4500 },
			).toEqual({ seen: 1 });
			await resumed.resync(1);
			expect(
				native.db.prepare("SELECT disk_sha256 FROM dc_mirror WHERE rel_path = 'sibling.txt'").get(),
			).toEqual({ disk_sha256: createHash('sha256').update('sibling bytes').digest('hex') });

			const postsBeforeRepeat = createdOnRestart.length;
			await resumed.resync(1);
			expect(createdOnRestart).toHaveLength(postsBeforeRepeat);
		} finally {
			await resumed.stop();
			native.db.close();
		}
	});

	it('slow conflict-copy upload past watcher settle window never trashes the concurrent remote node or re-uploads', async () => {
		const native = sqliteBackedNative();
		const server = new FakeDriveServer();
		server.addSpace(1, 'Team Space');
		let postEntered!: () => void;
		const entered = new Promise<void>((resolve) => { postEntered = resolve; });
		let rejectAborted!: (error: unknown) => void;
		const stalled = new Promise<Response>((_, reject) => { rejectAborted = reject; });

		const firstFetch = wrapFakeDriveForService(server, async (body, init, forward) => {
			if (body.name === 'slow.txt') {
				init?.signal?.addEventListener('abort', () => rejectAborted(init.signal?.reason), { once: true });
				postEntered();
				return stalled;
			}
			return forward();
		});

		const first = await bootSpace(native, firstFetch);
		const root = rootOf(first);
		await writeFile(path.join(root, 'slow.txt'), 'local slow bytes');
		await symlink(path.join(root, 'slow.txt'), path.join(root, 'observed-link-1'));
		await expect.poll(
			() => native.db.prepare("SELECT 1 AS seen FROM dc_issues WHERE rel_path='observed-link-1'").get(),
			{ timeout: 4500 },
		).toEqual({ seen: 1 });

		const sync = first.resync(1);
		await entered;
		await first.stop();
		rejectAborted(new Error('test cleanup'));
		await sync;

		const remoteBytes = new TextEncoder().encode('remote concurrent bytes');
		const remoteSha = createHash('sha256').update(remoteBytes).digest('hex');
		const createdRes = await server.fetch('/nodes', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ spaceId: 1, parentId: null, kind: 'file', name: 'slow.txt' }),
		});
		const { id: remoteNodeId } = (await createdRes.json()) as { id: number };
		await server.fetch(`/chunks/${remoteSha}?space=1`, { method: 'PUT', body: remoteBytes });
		await server.fetch(`/files/${remoteNodeId}/versions`, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				contentSha256: remoteSha,
				size: remoteBytes.length,
				baseVersionId: null,
				manifest: [{ sha256: remoteSha, size: remoteBytes.length }],
				deviceLabel: 'other-device',
			}),
		});

		let conflictPutVersionCalls = 0;
		let trashCalls = 0;
		const baseResumedFetch = wrapFakeDriveForService(server);
		const resumedFetch: FetchLike = async (input, init) => {
			const url = new URL(input);
			if (url.pathname.endsWith('/trash')) trashCalls++;
			if (url.pathname.includes('/chunks/') && (init?.method ?? 'GET').toUpperCase() === 'PUT') {
				// Hold upload past the 750ms watcher settle window so the self-move delete event settles mid-pass.
				await new Promise((r) => setTimeout(r, 1000));
			}
			if (url.pathname.endsWith('/versions') && (init?.method ?? 'GET').toUpperCase() === 'POST') {
				conflictPutVersionCalls++;
			}
			return baseResumedFetch(input, init);
		};

		const resumed = await bootSpace(native, resumedFetch);
		try {
			await resumed.resync(1);
			// Allow watcher settle + any echo timers to flush, then run another sync pass.
			await new Promise((r) => setTimeout(r, 950));
			await resumed.resync(1);

			const node1 = (await (await server.fetch(`/nodes?ids=${remoteNodeId}`)).json()) as Array<{ deletedAt: string | null }>;
			expect(node1[0].deletedAt).toBeNull();
			expect(trashCalls).toBe(0);
			expect(native.db.prepare("SELECT * FROM dc_outbound WHERE kind = 'delete'").all()).toEqual([]);
			expect(await readFile(path.join(root, 'slow.txt'), 'utf8')).toBe('remote concurrent bytes');
			expect(conflictPutVersionCalls).toBe(1);
		} finally {
			await resumed.stop();
			native.db.close();
		}
	}, 15_000);

	it('a locked local file hitting BZ260 records locked-file without wedging other files in the same space', async () => {
		const native = sqliteBackedNative();
		const server = new FakeDriveServer();
		server.addSpace(1, 'Team Space');

		// Pre-create locked.xlsx on the server so local create hits BZ260.
		await server.fetch('/nodes', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ spaceId: 1, parentId: null, kind: 'file', name: 'locked.xlsx' }),
		});

		// Simulate an OS-locked local file (e.g. held open in Excel) during conflict move.
		const origMove = FolderMirror.prototype.moveLocalExclusive;
		const spy = vi.spyOn(FolderMirror.prototype, 'moveLocalExclusive').mockImplementation(async function (this: InstanceType<typeof FolderMirror>, oldRel, newRel) {
			if (oldRel === 'locked.xlsx') {
				const err = new Error('EBUSY') as NodeJS.ErrnoException;
				err.code = 'EBUSY';
				throw err;
			}
			return origMove.call(this, oldRel, newRel);
		});

		const svc = await bootSpace(native, wrapFakeDriveForService(server));
		const root = rootOf(svc);
		try {
			await writeFile(path.join(root, 'locked.xlsx'), 'open in excel');
			await writeFile(path.join(root, 'other.txt'), 'unlocked sibling');
			await symlink(path.join(root, 'other.txt'), path.join(root, 'observed-link'));
			await expect.poll(
				() => native.db.prepare("SELECT 1 AS seen FROM dc_issues WHERE rel_path='observed-link'").get(),
				{ timeout: 4500 },
			).toEqual({ seen: 1 });

			await svc.resync(1);
			expect((await svc.status()).perSpace.find((s) => s.spaceId === 1)?.state).toBe('idle');
			expect(native.db.prepare("SELECT code FROM dc_issues WHERE rel_path = 'locked.xlsx'").all()).toEqual([{ code: 'locked-file' }]);
			expect(
				native.db.prepare("SELECT disk_sha256 FROM dc_mirror WHERE rel_path = 'other.txt'").get(),
			).toEqual({ disk_sha256: createHash('sha256').update('unlocked sibling').digest('hex') });
		} finally {
			spy.mockRestore();
			await svc.stop();
			native.db.close();
		}
	});

	it('a hard lock held by ANOTHER user chmods the synced path 0o444; clearing the lock restores 0o644', async () => {
		const native = sqliteBackedNative();
		const state = { locks: [] as LockRowFixture[] };
		const svc = await bootSpace(native, fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], state, []));
		await svc.resync(1);

		const filePath = path.join(rootOf(svc), 'readme.txt');
		await writeFile(filePath, 'hello');
		native.db
			.prepare(
				`INSERT INTO dc_mirror (node_id, space_id, rel_path, disk_sha256, disk_size, disk_mtime_ms, base_version_id, materialized_of_version)
				 VALUES (7, 1, 'readme.txt', 'sha', 5, 0, 1, NULL)`
			)
			.run();

		state.locks = [
			{
				nodeId: 7,
				name: 'readme.txt',
				holderId: 999, // not self -- self is uid 1 per fakeJwt(1)
				holderName: 'Bob',
				mode: 'hard',
				branchId: null,
				acquiredAt: new Date().toISOString(),
				expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
				deviceLabel: 'bobs-laptop',
			},
		];
		await svc.resync(1);
		expect((await stat(filePath)).mode & 0o777).toBe(0o444);

		state.locks = [];
		await svc.resync(1);
		expect((await stat(filePath)).mode & 0o777).toBe(0o644);
	});

	it('a soft lock never chmods; a hard lock held by SELF is not treated as foreign', async () => {
		const native = sqliteBackedNative();
		const state = { locks: [] as LockRowFixture[] };
		const svc = await bootSpace(native, fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], state, []));
		await svc.resync(1);

		const filePath = path.join(rootOf(svc), 'plan.txt');
		await writeFile(filePath, 'hi', { mode: 0o600 });
		const initialMode = (await stat(filePath)).mode & 0o777;
		expect(initialMode & 0o200).toBe(0o200);
		native.db
			.prepare(
				`INSERT INTO dc_mirror (node_id, space_id, rel_path, disk_sha256, disk_size, disk_mtime_ms, base_version_id, materialized_of_version)
				 VALUES (11, 1, 'plan.txt', 'sha', 2, 0, 1, NULL)`
			)
			.run();

		state.locks = [
			{
				nodeId: 11,
				name: 'plan.txt',
				holderId: 999,
				holderName: 'Bob',
				mode: 'soft',
				branchId: null,
				acquiredAt: new Date().toISOString(),
				expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
				deviceLabel: null,
			},
		];
		await svc.resync(1);
		expect((await stat(filePath)).mode & 0o777).toBe(initialMode);

		state.locks = [
			{
				nodeId: 11,
				name: 'plan.txt',
				holderId: 1, // self
				holderName: 'Me',
				mode: 'hard',
				branchId: null,
				acquiredAt: new Date().toISOString(),
				expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
				deviceLabel: 'this-device',
			},
		];
		await svc.resync(1);
		expect((await stat(filePath)).mode & 0o777).toBe(initialMode);
	});

	it('a poisoned mirror row (relPath escaping the root) is never chmodded outside the mirror (D-CLIENTS-DESKTOP-008)', async () => {
		const native = sqliteBackedNative();
		const state = { locks: [] as LockRowFixture[] };
		const svc = await bootSpace(native, fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], state, []));
		await svc.resync(1);

		// Sentinel OUTSIDE the mirror root that a ../-escaping relPath would reach.
		const sentinel = path.join(path.dirname(rootOf(svc)), 'sentinel.txt');
		const relPath = path.relative(rootOf(svc), sentinel);
		await writeFile(sentinel, 'must survive');
		const sentinelModeBefore = (await stat(sentinel)).mode & 0o777;
		try {
			native.db
				.prepare(
					`INSERT INTO dc_mirror (node_id, space_id, rel_path, disk_sha256, disk_size, disk_mtime_ms, base_version_id, materialized_of_version)
					 VALUES (23, 1, ?, 'sha', 12, 0, 1, NULL)`
				)
				.run(relPath);

			state.locks = [
				{
					nodeId: 23,
					name: 'sentinel',
					holderId: 999, // foreign hard lock -> would chmod if uncontained
					holderName: 'Bob',
					mode: 'hard',
					branchId: null,
					acquiredAt: new Date().toISOString(),
					expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
					deviceLabel: 'bobs-laptop',
				},
			];
			await svc.resync(1);

			// The escape is skipped fail-closed: sentinel untouched and never
			// made read-only; the poisoned row also never enters readOnlyApplied
			// (stop() would otherwise try to "restore" a path outside the root).
			expect((await stat(sentinel)).mode & 0o777).toBe(sentinelModeBefore);
			expect((await readFile(sentinel)).toString()).toBe('must survive');
		} finally {
			await rm(sentinel, { force: true });
		}
	});

	it('stop() restores every read-only bit it applied — a dead mirror must not strand read-only files', async () => {
		const native = sqliteBackedNative();
		const state = { locks: [] as LockRowFixture[] };
		const svc = await bootSpace(native, fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], state, []));
		await svc.resync(1);

		const filePath = path.join(rootOf(svc), 'readme.txt');
		await writeFile(filePath, 'hello');
		native.db
			.prepare(
				`INSERT INTO dc_mirror (node_id, space_id, rel_path, disk_sha256, disk_size, disk_mtime_ms, base_version_id, materialized_of_version)
				 VALUES (7, 1, 'readme.txt', 'sha', 5, 0, 1, NULL)`
			)
			.run();
		state.locks = [
			{
				nodeId: 7,
				name: 'readme.txt',
				holderId: 999,
				holderName: 'Bob',
				mode: 'hard',
				branchId: null,
				acquiredAt: new Date().toISOString(),
				expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
				deviceLabel: 'bobs-laptop',
			},
		];
		await svc.resync(1);
		expect((await stat(filePath)).mode & 0o777).toBe(0o444);

		await svc.stop();
		expect((await stat(filePath)).mode & 0o777).toBe(0o644);
	});
});

describe('MirrorService — P4 office auto-soft-checkout (Task 16)', () => {
	let mirrorBase: string;
	let userDataDir: string;

	beforeEach(async () => {
		mirrorBase = await mkdtemp(path.join(tmpdir(), 'drive-svc-checkoutroot-'));
		userDataDir = await mkdtemp(path.join(tmpdir(), 'drive-svc-checkoutdata-'));
	});
	afterEach(async () => {
		await rm(mirrorBase, { recursive: true, force: true });
		await rm(userDataDir, { recursive: true, force: true });
	});

	it('fires ONE best-effort soft lock PUT per office-ext edit, deduped per node for 10 min, refires past the window', async () => {
		const native = sqliteBackedNative();
		const state = { locks: [] as LockRowFixture[] };
		const lockPutCalls: Array<{ nodeId: number; body: unknown }> = [];
		const svc = new MirrorService({
			native,
			userDataDir,
			fetchFn: fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], state, lockPutCalls),
			mirrorBase,
			deviceLabel: 'bobs-laptop',
			locale: 'en',
			openPath: () => {},
			pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
		await svc.resync(1);

		const filePath = path.join(rootOf(svc), 'report.xlsx');
		native.db
			.prepare(
				`INSERT INTO dc_mirror (node_id, space_id, rel_path, disk_sha256, disk_size, disk_mtime_ms, base_version_id, materialized_of_version)
				 VALUES (22, 1, 'report.xlsx', 'initial-sha', 0, 0, 1, NULL)`
			)
			.run();

		const now = vi.spyOn(Date, 'now');
		now.mockReturnValue(1_000_000);
		await writeFile(filePath, 'v1');
		await svc.resync(1); // verify() detects the mismatch -> local upsert -> office-ext auto-soft-checkout fires
		expect(lockPutCalls).toEqual([{ nodeId: 22, body: { mode: 'soft', deviceLabel: 'bobs-laptop' } }]);

		await writeFile(filePath, 'v2'); // a second edit inside the dedupe window
		await svc.resync(1);
		expect(lockPutCalls).toHaveLength(1); // deduped -- no second PUT within 10 min

		now.mockReturnValue(1_000_000 + 11 * 60 * 1000); // past the dedupe window
		await writeFile(filePath, 'v3');
		await svc.resync(1);
		expect(lockPutCalls).toHaveLength(2);

		now.mockRestore();
	});

	it.each(['notes.txt', 'report.CSV', 'letter.rtf'])('never requests a soft lock for edits to %s', async (file) => {
		const native = sqliteBackedNative();
		const state = { locks: [] as LockRowFixture[] };
		const lockPutCalls: Array<{ nodeId: number; body: unknown }> = [];
		const svc = new MirrorService({
			native,
			userDataDir,
			fetchFn: fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], state, lockPutCalls),
			mirrorBase,
			deviceLabel: 'bobs-laptop',
			locale: 'en',
			openPath: () => {},
			pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
		await svc.resync(1);

		try {
			const filePath = path.join(rootOf(svc), file);
			native.db.prepare(
				`INSERT INTO dc_mirror (node_id, space_id, rel_path, disk_sha256, disk_size, disk_mtime_ms, base_version_id, materialized_of_version)
				 VALUES (23, 1, ?, 'initial-sha', 0, 0, 1, NULL)`,
			).run(file);
			await writeFile(filePath, 'v1');
			await svc.resync(1);
			expect(lockPutCalls).toEqual([]);
		} finally {
			await svc.stop();
			native.db.close();
		}
	});

	it.each([
		...['report.docx', 'report.CSV', 'letter.rtf'].map((file) => ({
			name: `opens ${file} only after server authorization using the indexed path`, file,
			localBytes: 'x', baseVersionId: 1, error: null,
		})),
		{
			name: 'rejects checkout-only extensions before requesting local authorization', file: 'drawing.dwg',
			localBytes: 'x', baseVersionId: 1, error: 'not an editable mirrored Office file',
		},
		{
			name: 'refuses to open an Office file with a same-size local edit', file: 'report.docx',
			localBytes: 'y', baseVersionId: 1, error: 'local content differs from the synced version',
		},
		{
			name: 'refuses to open an Office file when the mirrored base version is stale', file: 'report.docx',
			localBytes: 'x', baseVersionId: 2, error: 'mirrored version is stale',
		},
		{
			name: 'retires Office approval when a fresh handoff repeats the bearer bytes', file: 'report.docx',
			localBytes: 'x', baseVersionId: 1, error: 'session changed during open', refreshDuringOpen: true,
		},
		{
			name: 'cancels Office launch when the document retires during editor lookup', file: 'report.docx',
			localBytes: 'x', baseVersionId: 1, error: 'session changed during open', retireDuringLookup: true,
		},
		{
			name: 'cancels Office launch at Drive token expiry during editor lookup', file: 'report.docx',
			localBytes: 'x', baseVersionId: 1, error: 'session changed during open', expireDuringLookup: true,
		},
		{
			name: 'cancels Office launch when membership drops during editor lookup', file: 'report.docx',
			localBytes: 'x', baseVersionId: 1, error: 'session changed during open', loseMembershipDuringLookup: true,
		},
		{
			name: 'requires fresh Office approval when membership returns during editor lookup', file: 'report.docx',
			localBytes: 'x', baseVersionId: 1, error: 'session changed during open',
			loseMembershipDuringLookup: true, restoreMembership: true,
		},
		{
			name: 'cancels Office launch when approval is withdrawn while membership is offline', file: 'report.docx',
			localBytes: 'x', baseVersionId: 1, error: 'session changed during open', withdrawDuringLookup: true,
		},
		{
			name: 'cancels Office launch when the Windows snapshot revokes this node during editor lookup',
			file: 'report.docx', localBytes: 'x', baseVersionId: 1, error: 'session changed during open',
			revokeDuringLookup: true,
		},
		{
			name: 'cancels Office launch when the file changes during editor lookup', file: 'report.docx',
			localBytes: 'x', baseVersionId: 1, error: 'file changed during open', editDuringLookup: 'edited',
		},
		{
			name: 'cancels Office launch when a linked parent redirects the same file outside the mirror',
			file: 'docs/report.docx', localBytes: 'x', baseVersionId: 1, error: 'file changed during open',
			redirectDuringLookup: true,
		},
		{
			name: 'cancels Office launch when the indexed version changes during editor lookup', file: 'report.docx',
			localBytes: 'x', baseVersionId: 1, error: 'mirror changed during open', syncDuringLookup: true,
		},
	])('$name', async (scenario) => {
		const { file, localBytes, baseVersionId, error } = scenario;
		const edit = 'editDuringLookup' in scenario ? scenario.editDuringLookup : undefined;
		const restoreMembership = 'restoreMembership' in scenario && scenario.restoreMembership;
		let revoked = false;
		const windowsRoots = 'revokeDuringLookup' in scenario && scenario.revokeDuringLookup
			? new WindowsRoots(userDataDir, {
				choose: async () => mirrorBase, review: async () => true, failed: async () => {},
			}) : undefined;
		if (windowsRoots) vi.spyOn(windowsRoots, 'select').mockResolvedValue({
			root: await realpath(mirrorBase), refresh: async () => {}, includes: () => !revoked, check: async () => {},
			downloadRevoked: (nodeId) => revoked && nodeId === 23,
		});
		const native = sqliteBackedNative();
		const sender = new AbortController();
		const launch = vi.fn(async () => undefined);
		let authorizationSignal: AbortSignal | null | undefined;
		let authorizations = 0;
		const expiresAt = Date.now() + 3_600_000;
		const cfg = { serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] };
		let baseFetch = fakeFetch([{ id: 1, name: 'Team Space' }]);
		const fetchFn: FetchLike = async (input, init) => {
			const url = new URL(input);
			if (url.pathname.endsWith('/files/23/office/local-open')) {
				authorizations++;
				authorizationSignal = init?.signal;
				expect(init?.headers).toEqual({ Authorization: expect.stringContaining('h.'), 'Content-Type': 'application/json' });
				expect(JSON.parse(String(init?.body))).toEqual({ appId: 'libreoffice', deviceId: 'd' });
				if ('refreshDuringOpen' in scenario && scenario.refreshDuringOpen) {
					await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
				}
				return jsonResponse({ accepted: true, baseVersionId });
			}
			return baseFetch(input, init);
		};
		const svc = new MirrorService({
			native,
			userDataDir,
			fetchFn,
			mirrorBase,
			deviceLabel: 'd',
			locale: 'en',
			openPath: () => {},
			windowsRoots,
			officeSenderSignal: () => sender.signal,
			localOffice: createLocalOfficeLauncher('linux', async () => {
				if (windowsRoots) revoked = true;
				if ('retireDuringLookup' in scenario && scenario.retireDuringLookup) sender.abort();
				if ('expireDuringLookup' in scenario && scenario.expireDuringLookup) {
					vi.useFakeTimers({ toFake: ['Date'] });
					vi.setSystemTime(expiresAt);
				}
				if ('loseMembershipDuringLookup' in scenario && scenario.loseMembershipDuringLookup && authorizations === 1) {
					baseFetch = fakeFetch([]);
					await svc.configure(cfg);
					expect((await svc.status()).perSpace[0].state).toBe('policy-blocked');
					if (restoreMembership) {
						baseFetch = fakeFetch([{ id: 1, name: 'Team Space' }]);
						await svc.configure(cfg);
						expect((await svc.status()).perSpace[0].aclMode).toBe('acl');
					}
				}
				if ('withdrawDuringLookup' in scenario && scenario.withdrawDuringLookup) {
					baseFetch = async () => { throw new Error('offline'); };
					await svc.configure({ ...cfg, spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: false }] });
					expect(svc.activeRoots()).toEqual([]);
					expect((await svc.status()).perSpace).toMatchObject([
						{ spaceId: 1, state: 'policy-blocked', unmanagedAclRiskAccepted: false },
					]);
				}
				if (typeof edit === 'string') await writeFile(path.join(rootOf(svc), file), edit);
				if ('redirectDuringLookup' in scenario && scenario.redirectDuringLookup) {
					const parent = path.dirname(path.join(rootOf(svc), file));
					const moved = path.join(mirrorBase, 'moved');
					await rename(parent, moved);
					await symlink(moved, parent, 'junction');
				}
				if ('syncDuringLookup' in scenario && scenario.syncDuringLookup) {
					const index = testMirrorIndex(native);
					const row = await index.getMirror(23);
					if (!row) throw new Error('Missing Office fixture');
					await index.upsertMirror({ ...row, baseVersionId: 2 });
				}
				return true;
			}, launch),
			pollMs: 10_000_000,
		});
		try {
			if (windowsRoots) await svc.setPaused(true);
			await svc.configure(cfg);
			await svc.refreshToken(fakeJwt(1), new Date(expiresAt).toISOString());
			await flush();
			const syncedSha = createHash('sha256').update('x').digest('hex');
			native.db.prepare(
				`INSERT INTO dc_mirror (node_id, space_id, rel_path, disk_sha256, disk_size, disk_mtime_ms, base_version_id, materialized_of_version)
				 VALUES (23, 1, ?, ?, 1, 0, 1, NULL)`,
			).run(file, syncedSha);
			const expected = path.join(rootOf(svc), file);
			if ('redirectDuringLookup' in scenario && scenario.redirectDuringLookup) await mkdir(path.dirname(expected));
			await writeFile(expected, localBytes);

			const open = svc.openLocalOffice(1, 23, 'libreoffice');
			if (error === null) {
				await open;
				expect(launch).toHaveBeenCalledExactlyOnceWith('/usr/bin/libreoffice', [expected]);
			} else {
				await expect(open).rejects.toThrow(error);
				expect(launch).not.toHaveBeenCalled();
				expect(await readFile(expected, 'utf8')).toBe(edit ?? localBytes);
			}
			expect(authorizations).toBe(file === 'drawing.dwg' ? 0 : 1);
			if (restoreMembership) {
				await svc.openLocalOffice(1, 23, 'libreoffice');
				expect(authorizations).toBe(2);
				expect(launch).toHaveBeenCalledExactlyOnceWith('/usr/bin/libreoffice', [expected]);
			}
			if ('retireDuringLookup' in scenario && scenario.retireDuringLookup) {
				expect(authorizationSignal?.aborted).toBe(true);
			}
		} finally {
			if ('expireDuringLookup' in scenario && scenario.expireDuringLookup) vi.useRealTimers();
			await svc.stop();
			native.db.close();
		}
	});

	it('runPass preserves replayStoppedChanges until scanLocal commits an unresolved inbound move and retires its stopped-watch row', async () => {
		const native = sqliteBackedNative();
		const sibBytes = Buffer.from('captured sib');
		const sibSha = createHash('sha256').update(sibBytes).digest('hex');
		const afterBytes = Buffer.from('after recover');
		const afterSha = createHash('sha256').update(afterBytes).digest('hex');
		const createNodeCalls: string[] = [];
		const baseFetch = fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], { locks: [] }, []);
		const fetchFn: FetchLike = async (input, init) => {
			const url = new URL(input);
			if (url.pathname.endsWith('/nodes') && init?.method === 'POST') {
				const body = JSON.parse(String(init.body)) as { name: string };
				createNodeCalls.push(body.name);
				return jsonResponse({ id: 500 + createNodeCalls.length }, 201);
			}
			if (url.pathname.endsWith('/chunks/presign-batch')) {
				return jsonResponse({ urls: {} });
			}
			if (/\/nodes\/\d+\/versions$/.test(url.pathname) && init?.method === 'PUT') {
				return jsonResponse({ versionId: 2, conflict: false, branchId: null, headVersionId: 2, wormPending: false });
			}
			return baseFetch(input, init);
		};
		native.driveImportFile = vi.fn(async (p) => {
			const content = await readFile(p);
			const sha = createHash('sha256').update(content).digest('hex');
			return JSON.stringify({ contentSha256: sha, size: content.length, chunks: [{ sha256: sha, size: content.length }] });
		});

		// Boot once to initialize SQLite schema + cursor, then stop and plant an interrupted inbound move + stopped-watch rows.
		const svcBoot = new MirrorService({
			native, userDataDir, fetchFn, mirrorBase, deviceLabel: 'd', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
		});
		await svcBoot.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svcBoot.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
		await svcBoot.resync(1);
		const spaceDir = rootOf(svcBoot);
		await svcBoot.stop();

		const idCommitFail = '94949494-9494-4949-8949-949494949494';
		await writeFile(path.join(spaceDir, 'sib-commit-orig.txt'), 'concurrent edit');
		await writeFile(path.join(spaceDir, `.setjoin-tmp-mv-${idCommitFail}`), sibBytes);
		await writeFile(
			path.join(spaceDir, `.setjoin-tmp-meta-${idCommitFail}.json`),
			JSON.stringify({
				oldRelPath: 'sib-commit-orig.txt',
				newRelPath: 'sib-commit-dest.txt',
				attemptedRelPaths: ['sib-commit-dest.txt', 'sib-commit-orig.txt'],
				stagedTargets: [],
				inboundNodeId: 47,
			}),
		);
		await writeFile(path.join(spaceDir, 'after-recover.txt'), afterBytes);
		native.db.prepare(
			`INSERT OR REPLACE INTO dc_mirror (node_id, space_id, rel_path, disk_sha256, disk_size, disk_mtime_ms, base_version_id, materialized_of_version)
			 VALUES (47, 1, 'sib-commit-orig.txt', ?, ?, 1, 1, NULL)`,
		).run(sibSha, sibBytes.length);
		const stoppedPrefix = `watch:${encodeURIComponent('http://gw')}:1:1:${encodeURIComponent(spaceDir)}:`;
		native.db.prepare(`INSERT OR REPLACE INTO dc_meta (k, v) VALUES (?, ?)`).run(stoppedPrefix + 'sib-commit-orig -2.txt', 'sib-commit-orig -2.txt');
		native.db.prepare(`INSERT OR REPLACE INTO dc_meta (k, v) VALUES (?, ?)`).run(stoppedPrefix + 'sib-commit-orig.txt', 'sib-commit-orig.txt');
		native.db.prepare(`INSERT OR REPLACE INTO dc_meta (k, v) VALUES (?, ?)`).run(stoppedPrefix + 'after-recover.txt', 'after-recover.txt');
		expect(afterSha.length).toBeGreaterThan(0);

		// Inject TWO SQLite busy failures on node 47 upsertMirror (mirror.start() + initial replayStoppedChanges());
		// the subsequent scanLocal() in the SAME runPass must commit dc_mirror and retire all stopped-watch rows.
		const origDbExec = native.dbExec;
		let busyFailures = 0;
		native.dbExec = (appKey, sql, paramsJson) => {
			if (busyFailures < 2 && sql.includes('dc_mirror')) {
				const params = JSON.parse(paramsJson) as unknown[];
				if (params[0] === 47 && params.includes('sib-commit-orig -2.txt')) {
					busyFailures += 1;
					throw new Error('sqlite busy');
				}
			}
			return origDbExec(appKey, sql, paramsJson);
		};

		const svc = new MirrorService({
			native, userDataDir, fetchFn, mirrorBase, deviceLabel: 'd', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
		await svc.resync(1);
		expect(busyFailures).toBe(2);
		expect(createNodeCalls).toContain('after-recover.txt');
		expect(createNodeCalls).toContain('sib-commit-orig.txt');
		const mirrorRow = native.db.prepare(`SELECT rel_path FROM dc_mirror WHERE node_id = 47`).get() as { rel_path: string } | undefined;
		expect(mirrorRow?.rel_path).toBe('sib-commit-orig -2.txt');
		expect(createNodeCalls).not.toContain('sib-commit-orig -2.txt');
		const leftoverStopped = native.db.prepare(`SELECT k FROM dc_meta WHERE instr(k, ?) = 1`).all(stoppedPrefix);
		expect(leftoverStopped).toEqual([]);
		const remainingMeta = await readFile(path.join(spaceDir, 'sib-commit-orig -2.txt'), 'utf8');
		expect(remainingMeta).toBe('captured sib');
		await svc.stop();
		native.db.close();
	});

	it('runPass refuses syncOnce outbound uploads while unresolved inbound moves leave dc_mirror pointing at oldRelPath', async () => {
		const native = sqliteBackedNative();
		const sibBytes = Buffer.from('captured sib');
		const sibSha = createHash('sha256').update(sibBytes).digest('hex');
		const versionBodies: Array<{ nodeId: number; contentSha256: string }> = [];
		const baseFetch = fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], { locks: [] }, []);
		const fetchFn: FetchLike = async (input, init) => {
			const url = new URL(input);
			if (url.pathname.includes('/chunks/') && (init?.method === 'HEAD' || init?.method === undefined)) {
				return new Response(null, { status: 200 });
			}
			const verMatch = url.pathname.match(/\/files\/(\d+)\/versions$/);
			if (verMatch && init?.method === 'POST') {
				const body = JSON.parse(String(init.body)) as { contentSha256: string };
				versionBodies.push({ nodeId: Number(verMatch[1]), contentSha256: body.contentSha256 });
				return jsonResponse({ versionId: 2, conflict: false, branchId: null, headVersionId: 2, wormPending: false });
			}
			return baseFetch(input, init);
		};
		native.driveImportFile = vi.fn(async (p) => {
			const content = await readFile(p);
			const sha = createHash('sha256').update(content).digest('hex');
			return JSON.stringify({ contentSha256: sha, size: content.length, chunks: [{ sha256: sha, size: content.length }] });
		});

		const svcBoot = new MirrorService({
			native, userDataDir, fetchFn, mirrorBase, deviceLabel: 'd', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
		});
		await svcBoot.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svcBoot.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
		await svcBoot.resync(1);
		const spaceDir = rootOf(svcBoot);
		await svcBoot.stop();

		const idHold = '9c9c9c9c-9c9c-49c9-89c9-9c9c9c9c9c9c';
		await writeFile(path.join(spaceDir, 'sib-commit-orig.txt'), 'concurrent edit should never upload to 47');
		await writeFile(path.join(spaceDir, `.setjoin-tmp-mv-${idHold}`), sibBytes);
		await writeFile(
			path.join(spaceDir, `.setjoin-tmp-meta-${idHold}.json`),
			JSON.stringify({
				oldRelPath: 'sib-commit-orig.txt',
				newRelPath: 'sib-commit-dest.txt',
				attemptedRelPaths: ['sib-commit-dest.txt', 'sib-commit-orig.txt'],
				stagedTargets: [],
				inboundNodeId: 47,
			}),
		);
		native.db.prepare(
			`INSERT OR REPLACE INTO dc_mirror (node_id, space_id, rel_path, disk_sha256, disk_size, disk_mtime_ms, base_version_id, materialized_of_version)
			 VALUES (47, 1, 'sib-commit-orig.txt', ?, ?, 1, 1, NULL)`,
		).run(sibSha, sibBytes.length);
		native.db.prepare(
			`INSERT OR REPLACE INTO dc_nodes (node_id, space_id, parent_id, kind, name, head_version_id, content_sha256, size_bytes, deleted_at)
			 VALUES (47, 1, NULL, 'file', 'sib-commit-dest.txt', 1, ?, ?, NULL)`,
		).run(sibSha, sibBytes.length);
		native.db.prepare(
			`INSERT OR REPLACE INTO dc_node_access (node_id, capabilities_json, traverse_only) VALUES (47, '["view","modify_content"]', 0)`,
		).run();
		native.db.prepare(
			`INSERT INTO dc_outbound (space_id, kind, payload, attempts, next_attempt_ms)
			 VALUES (1, 'upsert', ?, 0, 0)`,
		).run(JSON.stringify({ nodeId: 47 }));

		let blockCommit = true;
		const origDbExec = native.dbExec;
		native.dbExec = (appKey, sql, paramsJson) => {
			if (blockCommit && sql.includes('dc_mirror')) {
				const params = JSON.parse(paramsJson) as unknown[];
				if (params[0] === 47 && params.includes('sib-commit-orig -2.txt')) {
					throw new Error('sqlite busy');
				}
			}
			return origDbExec(appKey, sql, paramsJson);
		};

		const svc = new MirrorService({
			native, userDataDir, fetchFn, mirrorBase, deviceLabel: 'd', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
		});
		await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
		await svc.resync(1);
		// While recovery is unresolved, syncOnce MUST NOT upload oldRelPath bytes to node 47.
		expect(versionBodies).toEqual([]);
		expect((await svc.status()).perSpace.find((s) => s.spaceId === 1)?.state).toBe('error');

		// Clear DB failure -> next pass commits dc_mirror(47) to sib-commit-orig -2.txt and uploads captured sib bytes.
		blockCommit = false;
		await svc.resync(1);
		expect(versionBodies).toEqual([{ nodeId: 47, contentSha256: sibSha }]);
		const mirrorRow = native.db.prepare(`SELECT rel_path FROM dc_mirror WHERE node_id = 47`).get() as { rel_path: string } | undefined;
		expect(mirrorRow?.rel_path).toBe('sib-commit-orig -2.txt');
		await svc.stop();
		native.db.close();
	});

	it('runPass does not wedge syncOnce when a descendant directory raises persistent readdir EACCES', async () => {
		const native = sqliteBackedNative();
		const createdNames: string[] = [];
		const trashedNodeIds: number[] = [];
		const baseFetch = fakeFetchWithLocks([{ id: 1, name: 'Team Space' }], { locks: [] }, []);
		const fetchFn: FetchLike = async (input, init) => {
			const url = new URL(input);
			if (url.pathname.endsWith('/nodes') && init?.method === 'POST') {
				const body = JSON.parse(String(init.body)) as { name: string };
				createdNames.push(body.name);
				return jsonResponse({ id: 90 }, 201);
			}
			if (url.pathname.endsWith('/chunks/presign-batch')) {
				return jsonResponse({ urls: {} });
			}
			if (/\/nodes\/\d+\/versions$/.test(url.pathname) && init?.method === 'PUT') {
				return jsonResponse({ versionId: 1, conflict: false, branchId: null, headVersionId: 1, wormPending: false });
			}
			const trashMatch = url.pathname.match(/\/nodes\/(\d+)\/trash$/);
			if (trashMatch && init?.method === 'POST') {
				trashedNodeIds.push(Number(trashMatch[1]));
				return jsonResponse({});
			}
			return baseFetch(input, init);
		};
		native.driveImportFile = vi.fn(async (p) => {
			const content = await readFile(p);
			const sha = createHash('sha256').update(content).digest('hex');
			return JSON.stringify({ contentSha256: sha, size: content.length, chunks: [{ sha256: sha, size: content.length }] });
		});

		const svcBoot = new MirrorService({
			native, userDataDir, fetchFn, mirrorBase, deviceLabel: 'd', locale: 'en', openPath: () => {}, pollMs: 10_000_000,
		});
		await svcBoot.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
		await svcBoot.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
		await svcBoot.resync(1);
		const spaceDir = rootOf(svcBoot);
		await svcBoot.stop();

		await mkdir(path.join(spaceDir, 'restricted'), { recursive: true });
		await writeFile(path.join(spaceDir, 'ok.txt'), 'ok body');
		const delSha = createHash('sha256').update('deleted body').digest('hex');
		native.db.prepare(
			`INSERT OR REPLACE INTO dc_nodes (node_id, space_id, parent_id, kind, name, head_version_id, content_sha256, size_bytes, deleted_at)
			 VALUES (91, 1, NULL, 'file', 'deleted.txt', 1, ?, 12, NULL)`,
		).run(delSha);
		native.db.prepare(
			`INSERT OR REPLACE INTO dc_node_access (node_id, capabilities_json, traverse_only) VALUES (91, '["view","modify_content","delete"]', 0)`,
		).run();
		native.db.prepare(
			`INSERT OR REPLACE INTO dc_mirror (node_id, space_id, rel_path, disk_sha256, disk_size, disk_mtime_ms, base_version_id, materialized_of_version)
			 VALUES (91, 1, 'restricted/deleted.txt', ?, 12, 1, 1, NULL)`,
		).run(delSha);
		const stoppedPrefix = `watch:${encodeURIComponent('http://gw')}:1:1:${encodeURIComponent(spaceDir)}:`;
		native.db.prepare(`INSERT OR REPLACE INTO dc_meta (k, v) VALUES (?, ?)`).run(`${stoppedPrefix}ok.txt`, 'ok.txt');
		native.db.prepare(`INSERT OR REPLACE INTO dc_meta (k, v) VALUES (?, ?)`).run(
			`${stoppedPrefix}restricted/deleted.txt`,
			'restricted/deleted.txt',
		);

		let blockRestricted = true;
		const svc = new MirrorService({
			native,
			userDataDir,
			fetchFn,
			mirrorBase,
			deviceLabel: 'd',
			locale: 'en',
			openPath: () => {},
			pollMs: 10_000_000,
			mirrorReaddirFn: async (dirPath) => {
				if (blockRestricted && path.basename(dirPath) === 'restricted') {
					const err = new Error('EACCES') as NodeJS.ErrnoException;
					err.code = 'EACCES';
					throw err;
				}
				return readdir(dirPath, { withFileTypes: true });
			},
		});
		try {
			await svc.configure({ serverOrigin: 'http://gw', spaces: [{ spaceId: 1, excludes: [], acceptUnmanagedAclRisk: true }] });
			await svc.refreshToken(fakeJwt(1), new Date(Date.now() + 3_600_000).toISOString());
			await svc.resync(1);
			expect(createdNames).toContain('ok.txt');
			expect(trashedNodeIds).toEqual([]);
			expect((await svc.status()).perSpace.find((s) => s.spaceId === 1)?.state).toBe('idle');
			const retainedDeleted = native.db
				.prepare(`SELECT k FROM dc_meta WHERE k = ?`)
				.all(`${stoppedPrefix}restricted/deleted.txt`);
			expect(retainedDeleted).toHaveLength(1);

			blockRestricted = false;
			await svc.resync(1);
			expect(trashedNodeIds).toEqual([91]);
			const clearedDeleted = native.db
				.prepare(`SELECT k FROM dc_meta WHERE k = ?`)
				.all(`${stoppedPrefix}restricted/deleted.txt`);
			expect(clearedDeleted).toEqual([]);
		} finally {
			await svc.stop();
			native.db.close();
		}
	});
});

describe('makeDriveMirrorHandlers', () => {
	it('registers exactly the 11 drive_mirror_* channels (8 core + 3 Wave 2.8 wakeup nudge channels)', () => {
		const svc = new MirrorService({
			native: fakeNative(),
			userDataDir: '/tmp',
			fetchFn: fakeFetch([]),
			mirrorBase: '/tmp',
			deviceLabel: 'd',
			locale: 'en',
			openPath: () => {},
		});
		const map = makeDriveMirrorHandlers(svc);
		expect(Object.keys(map).sort()).toEqual(
			[
				'drive_mirror_configure',
				'drive_mirror_office_choices',
				'drive_mirror_open_root',
				'drive_mirror_open_office',
				'drive_mirror_refresh_token',
				'drive_mirror_resync',
				'drive_mirror_scope_revoked_nudge',
				'drive_mirror_set_paused',
				'drive_mirror_status',
				'drive_mirror_wakeup_nudge',
				'drive_mirror_wakeup_state',
			].sort()
		);
	});
});

describe('tray strings', () => {
	it('has all 8 keys for en/de/zh', () => {
		const keys = ['syncing', 'idle', 'paused', 'error', 'open', 'pause', 'resume', 'quit'];
		for (const locale of ['en', 'de', 'zh'] as const) {
			expect(Object.keys(TRAY_STRINGS[locale]).sort()).toEqual([...keys].sort());
		}
	});

	it('normalizeLocale picks de/zh by prefix, defaults to en', () => {
		expect(normalizeLocale('de-DE')).toBe('de');
		expect(normalizeLocale('zh-Hans')).toBe('zh');
		expect(normalizeLocale('fr-FR')).toBe('en');
		expect(normalizeLocale('en-US')).toBe('en');
	});
});
