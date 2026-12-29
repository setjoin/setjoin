// mirror.ts — the regular-space ContentStore adapter (spec §4.1). Owns: mirror
// root (~/setjoin Drive/<space>/ — injected), exclusive disk publication, the
// dc_mirror disk-index discipline (sha authoritative, mtime a gate), watcher
// intake -> move-pairing -> dc_outbound, and the §4.4 materialization rules.
// It does NOT own protocol order or cursors -- that is the engine's (engine.ts,
// frozen contract, not modified here). `index` is the SAME SqlMirrorIndex
// instance the engine uses (service.ts wires one DB per space to both), which
// is how a nodeId-keyed ContentStore call resolves a disk path.
import {
	isReservedRootEntryName, isSafeWindowsSegment, type PlannedDownload, windowsPathKey,
} from '../../../../../webmail/src/lib/drive/sync/rootSelection.js';
import type { RootSession } from './windowsRoot.js';
import { randomUUID } from 'node:crypto';
import * as fsp from 'node:fs/promises';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { CHUNK_SIZE } from '../../../../../webmail/src/lib/drive/sync/types.js';
import type {
	ChunkRef,
	DownloadPlan,
	LocalChange,
	Manifest,
	MirrorContentStore,
	NodeMeta,
	RevocationOutcome,
	SyncIssue,
} from '../../../../../webmail/src/lib/drive/sync/types.js';
import { boundedDedupeName, boundedPrefixName } from '../../../../../webmail/src/lib/drive/sync/names.js';
import type { SqlMirrorIndex, WatchScope } from '../../../../../webmail/src/lib/drive/sync/schema.js';
import { hashFile, readChunk } from './hash.js';
import { isIgnoredMirrorName, MirrorWatcher } from './watcher.js';

/** The 3 protocol calls FolderMirror makes directly (upload/download bytes) --
 *  a deliberately narrow slice of DriveHttp, mirroring engine.ts's own
 *  DriveHttpLike pattern. Everything else (versions, nodes, cursors) is the
 *  engine's job. */
export interface MirrorHttp {
	headChunk(spaceId: number, sha256: string): Promise<boolean>;
	pushChunk(spaceId: number, sha256: string, bytes: Uint8Array): Promise<void>;
	contentRange(versionId: number, start: number, endIncl: number, size: number, signal?: AbortSignal): Promise<Uint8Array>;
}

export interface FolderMirrorDeps {
	selection?: RootSession;
	root: string;
	spaceId: number;
	/** Cleanup can run without membership. Uploads require an explicit server mode. */
	aclMode?: 'acl';
	http: MirrorHttp;
	downloadSignal?: AbortSignal;
	index: SqlMirrorIndex;
	platform?: NodeJS.Platform;
	renameFn?: (oldPath: string, newPath: string) => Promise<void>;
	linkFn?: (existingPath: string, newPath: string) => Promise<void>;
	removeFn?: (targetPath: string) => Promise<void>;
	lstatFn?: (targetPath: string) => Promise<fs.Stats>;
	readFileFn?: (targetPath: string, encoding: BufferEncoding) => Promise<string>;
	readdirFn?: (dirPath: string) => Promise<fs.Dirent[]>;
	writeFileFn?: (targetPath: string, data: string, options?: fs.WriteFileOptions) => Promise<void>;
	writeRangeFn?: (file: fsp.FileHandle, bytes: Uint8Array, offset: number) => Promise<{ bytesWritten: number }>;
	renameMaxAttempts?: number;
	renameRetryMs?: number;
	/** Move/rename pairing window (default 5s, spec's "within 5 s" test). */
	movePairMs?: number;
	now?: () => number;
}

interface DeletedFile {
	relPath: string;
	nodeId: number;
	sha256: string;
	size: number;
	baseVersionId: number | null;
	materializedOfVersion: number | null;
}

type MoveCandidate =
	| ({ kind: 'delete' } & DeletedFile)
	| { kind: 'upsert'; relPath: string; sha256: string; size: number; sourceId: number };

class UnsafeMirrorPathError extends Error {}

interface LocalFile {
	stat: fs.Stats;
	manifest: Manifest;
}

function sameFile(a: fs.Stats, b: fs.Stats): boolean {
	return b.isFile() && a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs;
}

function checkDownloadPlan(versionId: number, size: number): void {
	if (!Number.isSafeInteger(versionId) || versionId < 1 || !Number.isSafeInteger(size) || size < 0) {
		throw new Error('Invalid Drive download plan');
	}
}

// The engine can persist error messages in sync issues. Keep native paths
// out of those messages while preserving the errno for callers.
function mirrorIoError(message: string, cause: unknown): Error {
	const code = (cause as NodeJS.ErrnoException | null | undefined)?.code;
	return Object.assign(new Error(code ? `${message} (${code})` : message, { cause }), { code });
}

export type RestoreOutcome =
	| { kind: 'restored-original' }
	| { kind: 'source-missing' }
	| { kind: 'restored-sibling'; relPath: string }
	| { kind: 'quarantined'; relPath: string }
	| { kind: 'preserved-temp'; relPath: string };

type ExclusiveMoveOutcome =
	| 'moved' | 'source-missing' | 'dest-exists'
	| { kind: 'dest-exists'; preservedRelPath: string }
	| { kind: 'quarantined'; relPath: string };

export class MirrorMoveError extends Error {
	readonly code: string | undefined;
	readonly rollback: RestoreOutcome;

	constructor(cause: unknown, rollback: RestoreOutcome) {
		super(cause instanceof Error ? cause.message : String(cause), { cause });
		this.name = 'MirrorMoveError';
		this.code = (cause as NodeJS.ErrnoException | null | undefined)?.code;
		this.rollback = rollback;
	}
}

/** FolderMirror: the regular/plaintext-space adapter. `implements
 *  MirrorContentStore` is asserted at the bottom of this file (Task 9 rule 10 --
 *  compile-time conformance). */
export class FolderMirror implements MirrorContentStore {
	private watcher: MirrorWatcher | null = null;
	private queue: LocalChange[] = [];
	private stoppedPaths?: string[];
	private watchJobs = new Map<string, Promise<void>>();
	private failedWatchPaths = new Set<string>();
	private pendingMoves = new Map<string, MoveCandidate>();
	private moveWindows = new Map<string, { seen: Map<string, MoveCandidate>; timer: NodeJS.Timeout; gen: number }>();
	private settling = new Set<Promise<void>>();
	private selfRemovedAtMs = new Map<string, number>();
	private activeMoveIds = new Set<string>();
	private activeQuarantineIds = new Set<string>();
	private deferredChanges = new Map<string, LocalChange>();
	private deferredTimers = new Set<NodeJS.Timeout>();
	private unresolvedInboundRels = new Set<string>();
	private unresolvedDirPrefixes = new Set<string>();
	private unresolvedByMeta = new Map<string, string[]>();
	private pendingReplayScope: WatchScope | null = null;
	private committedInboundRelsThisSession = new Set<string>();
	private hasPendingRecoveryBarrier = false;
	private missingHeads = new Map<number, PlannedDownload>();
	private heldReplayPaths = new Set<string>();

	hasUnresolvedInboundMoves(): boolean {
		return this.unresolvedInboundRels.size > 0 || this.hasPendingRecoveryBarrier;
	}

	hasPendingStoppedWatchReplay(): boolean {
		return this.pendingReplayScope !== null || this.hasUnresolvedInboundMoves();
	}

	private isPathShieldedByRecovery(relPath: string): boolean {
		if (this.hasPendingRecoveryBarrier) return true;
		const lower = relPath.toLowerCase();
		if (this.unresolvedInboundRels.has(lower)) return true;
		for (const prefix of this.unresolvedDirPrefixes) {
			if (lower === prefix.slice(0, -1) || lower.startsWith(prefix)) return true;
		}
		return false;
	}

	aclMode: 'acl' | undefined;

	constructor(private deps: FolderMirrorDeps) {
		this.aclMode = deps.aclMode;
	}

	// ── path helpers ──────────────────────────────────────────────────────────

	private absPath(relPath: string): string {
		// Server paths are portable slash-separated relative names.  Treat a
		// backslash as a separator even on POSIX so a name accepted on one host
		// cannot become `..\outside` when the same mirror is opened on Windows.
		const portable = relPath.replace(/\\/g, '/');
		const segments = portable.split('/');
		if (
			relPath.length === 0 ||
			path.posix.isAbsolute(portable) ||
			path.win32.isAbsolute(relPath) ||
			relPath.includes('\\') ||
			segments.some((segment) => isReservedRootEntryName(segment) || segment.length === 0 || segment === '.' || segment === '..')
		) {
			throw new UnsafeMirrorPathError(`unsafe Drive mirror path: ${JSON.stringify(relPath)}`);
		}
		const root = path.resolve(this.deps.root);
		const candidate = path.resolve(root, ...segments);
		const relative = path.relative(root, candidate);
		if (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
			throw new UnsafeMirrorPathError(`Drive mirror path escapes root: ${JSON.stringify(relPath)}`);
		}
		return this.confineWithinRoot(candidate, relPath);
	}

	/**
	 * Realpath confinement for a lexically-validated mirror path. Lexical
	 * checks cannot see a parent-directory symlink planted INSIDE the mirror
	 * root: a download/rename/remove walking such a parent would act outside
	 * the root. Every symlink hop in the candidate's ancestor chain is
	 * resolved and checked to stay inside the root's own resolved location —
	 * the same realpath-on-BOTH-sides discipline as handlers/drive.ts's
	 * isPathInsideRoots. Semantics:
	 *   - the FINAL component is deliberately never symlink-resolved:
	 *     removing a symlinked entry must unlink the link, never follow it to
	 *     the target (reads of symlinked files stay the scan/watcher's
	 *     recorded-issue business, unchanged);
	 *   - a root that does not exist YET resolves lexically — no planted
	 *     symlink can exist below a directory that does not exist;
	 *   - any unresolvable hop (EACCES/ELOOP/…) fails closed.
	 */
	private confineWithinRoot(candidate: string, relPath: string): string {
		const root = path.resolve(this.deps.root);
		let base: string;
		try {
			base = fs.realpathSync(root);
		} catch {
			base = root;
		}
		const ensureInside = (resolved: string): void => {
			const rel = path.relative(base, resolved);
			if (
				rel === '' ||
				rel === '..' ||
				rel.startsWith(`..${path.sep}`) ||
				path.isAbsolute(rel)
			) {
				throw new UnsafeMirrorPathError(
					`Drive mirror path escapes the root through a parent symlink: ${JSON.stringify(relPath)}`,
				);
			}
		};
		let current = base;
		const unresolved: string[] = [];
		const segments = path.relative(root, candidate).split(path.sep);
		const last = segments.pop() as string; // never empty: lexical checks refuse empty relPaths
		for (const segment of segments) {
			if (unresolved.length > 0) {
				unresolved.push(segment);
				continue;
			}
			const next = path.join(current, segment);
			let st: fs.Stats;
			try {
				st = fs.lstatSync(next);
			} catch {
				// Nothing exists here yet — everything below is created inside the
				// already-confined `current`, so the remaining segments need no
				// symlink resolution.
				unresolved.push(segment);
				continue;
			}
			if (!st.isSymbolicLink()) {
				current = next;
				continue;
			}
			try {
				current = fs.realpathSync(next);
			} catch {
				throw new UnsafeMirrorPathError(
					`Drive mirror path traverses an unresolvable symlink: ${JSON.stringify(relPath)}`,
				);
			}
			ensureInside(current);
		}
		// The final component joins unresolved: it is never symlink-resolved
		// (removing a symlinked entry must unlink the link, never follow it).
		unresolved.push(last);
		return path.join(current, ...unresolved);
	}
	private relOf(abs: string): string {
		return path.relative(this.deps.root, abs).split(path.sep).join('/');
	}
	private now(): number {
		return this.deps.now?.() ?? Date.now();
	}
	private push(c: LocalChange): void {
		this.queue.push(c);
	}

	/** Resolve where nodeId's content lives on disk. Prefers `dc_mirror`
	 *  (FolderMirror's own disk-state record, populated the instant a node is
	 *  created — including a brand-new LOCAL upload that has never round-
	 *  tripped through a remote apply and so has no `dc_nodes` row yet);
	 *  falls back to the `dc_nodes` walk (`index.relPath`, the server-tree
	 *  mirror populated by `applyNode`) for a remote-only node dc_mirror
	 *  hasn't recorded. Bug found via the Task 13 convergence suite: using
	 *  `index.relPath` alone here made every brand-new local upload silently
	 *  no-op (readLocalManifest returned null before any hash/upload ran). */
	private async resolveDiskRelPath(nodeId: number): Promise<string | null> {
		const mirror = await this.deps.index.getMirror(nodeId);
		if (mirror) return mirror.relPath;
		return this.deps.index.relPath(nodeId);
	}
	private async recordIssue(code: SyncIssue['code'], relPath: string, detail: string): Promise<void> {
		await this.deps.index.addIssue({ spaceId: this.deps.spaceId, code, relPath, detail, atMs: this.now() });
	}

	// ── lifecycle: watcher wiring ─────────────────────────────────────────────

	async start(): Promise<void> {
		this.stoppedPaths = undefined;
		await this.recoverInterruptedMoves((relPath) => {
			this.push({ kind: 'upsert', relPath });
		});
		this.watcher = new MirrorWatcher({
			root: this.deps.root,
			onChange: (c) => {
				if (this.watcher) void this.receiveWatchEvent(c);
			},
			onSkipped: (relPath, reason) => void this.recordIssue(reason, relPath, `${reason}s are not synced`),
		});
		await this.watcher.start();
	}

	async stop(finishObservedMoves = false): Promise<string[]> {
		if (this.stoppedPaths) return this.stoppedPaths;
		const unsettled = await this.watcher?.stop() ?? [];
		this.watcher = null;
		await Promise.all(this.watchJobs.values());
		if (finishObservedMoves) {
			for (const relPath of unsettled) {
				const change = await this.recheckWatchPath(relPath);
				if (change) await this.handleWatchEvent(change);
			}
		}
		const windows = [...this.moveWindows.values()];
		for (const window of windows) clearTimeout(window.timer);
		this.moveWindows.clear();
		await Promise.all(this.settling);
		if (finishObservedMoves) {
			for (const window of windows) await this.finishMoves(window.seen);
		}
		for (const t of this.deferredTimers) clearTimeout(t);
		this.deferredTimers.clear();
		const deferredPaths = [...this.deferredChanges.keys()];
		this.deferredChanges.clear();
		this.stoppedPaths = [...new Set([
			...this.pendingMoves.keys(), ...this.queue.map(c => c.relPath), ...deferredPaths, ...this.failedWatchPaths,
		])];
		this.failedWatchPaths.clear();
		this.pendingMoves.clear();
		return this.stoppedPaths;
	}

	/** Recheck observed paths against disk after restart; an unobserved file in
	 * the same directory is never adopted by this recovery pass. Interrupted
	 * moveLocalExclusive captures (.setjoin-tmp-mv-* + .setjoin-tmp-meta-*) are
	 * recovered before replaying stopped watch paths. */
	async replayStoppedChanges(scope: WatchScope, intake: (change: LocalChange) => Promise<void>): Promise<void> {
		const recovered = new Set<string>(this.committedInboundRelsThisSession);
		await this.recoverInterruptedMoves(
			async (relPath) => {
				if (this.isPathShieldedByRecovery(relPath)) {
					this.push({ kind: 'upsert', relPath });
					return;
				}
				recovered.add(relPath.toLowerCase());
				await intake({ kind: 'upsert', relPath });
			},
			(committedInboundRel) => {
				recovered.add(committedInboundRel.toLowerCase());
			},
		);
		let retainedUnresolved = false;
		for (const relPath of await this.deps.index.stoppedWatchPaths(scope)) {
			// An old checkpoint does not establish that the current absence is a
			// delete or that a possible rename destination is a new upload.
			if (this.heldReplayPaths.has(relPath.toLowerCase()) || this.isPathShieldedByRecovery(relPath)) {
				retainedUnresolved = true;
				continue;
			}
			if (!recovered.has(relPath.toLowerCase())) {
				const change = await this.changeOnDisk(relPath);
				if (change) await intake(change);
			}
			await this.deps.index.forgetStoppedWatchPath(scope, relPath);
		}
		this.pendingReplayScope = retainedUnresolved ? scope : null;
		if (!retainedUnresolved) {
			this.committedInboundRelsThisSession.clear();
		}
	}

	private serializeMoveJournal(state: {
		oldRelPath: string;
		newRelPath: string;
		attemptedRelPaths: string[];
		stagedTargets: Array<{ destRelPath: string; destTmpRel: string; dev: number; ino: number }>;
		inboundNodeId?: number | null;
		committedRelPath?: string | null;
		capturedNlink?: number | null;
		rollingBack?: boolean;
		captureRelPath?: string | null;
		quarantineRelPath?: string | null;
	}): string {
		const body: Record<string, unknown> = {
			oldRelPath: state.oldRelPath,
			newRelPath: state.newRelPath,
			attemptedRelPaths: state.attemptedRelPaths,
			stagedTargets: state.stagedTargets,
		};
		if (state.inboundNodeId != null) body.inboundNodeId = state.inboundNodeId;
		if (state.committedRelPath != null) body.committedRelPath = state.committedRelPath;
		if (state.capturedNlink != null) body.capturedNlink = state.capturedNlink;
		if (state.rollingBack) body.rollingBack = true;
		if (state.captureRelPath != null) body.captureRelPath = state.captureRelPath;
		if (state.quarantineRelPath != null) body.quarantineRelPath = state.quarantineRelPath;
		return JSON.stringify(body);
	}

	private async writeMoveMetaAtomic(
		metaAbs: string | null | undefined,
		moveId: string | null,
		oldRelPath: string,
		newRelPath: string,
		attemptedRelPaths: string[],
		stagedTargets: Array<{ destRelPath: string; destTmpRel: string; dev: number; ino: number }>,
		inboundNodeId?: number | null,
		committedRelPath?: string | null,
		capturedNlink?: number | null,
		rollingBack?: boolean,
		captureRelPath?: string | null,
		quarantineRelPath?: string | null,
		requireDbJournal = false,
	): Promise<void> {
		const json = this.serializeMoveJournal({
			oldRelPath,
			newRelPath,
			attemptedRelPaths,
			stagedTargets,
			inboundNodeId,
			committedRelPath,
			capturedNlink,
			rollingBack,
			captureRelPath,
			quarantineRelPath,
		});
		if (metaAbs) {
			const stagingMetaAbs = `${metaAbs}.tmp`;
			const writeFileFn = this.deps.writeFileFn ?? ((p: string, d: string, opts?: fs.WriteFileOptions) => fsp.writeFile(p, d, opts));
			await writeFileFn(stagingMetaAbs, json, { mode: 0o600 });
			await fsp.rename(stagingMetaAbs, metaAbs);
		}
		if (moveId) {
			try {
				await this.deps.index.saveMoveJournal(this.deps.spaceId, this.deps.root, moveId, json);
			} catch (dbErr) {
				if (requireDbJournal || !metaAbs) throw dbErr;
			}
		}
	}

	private async commitInboundMirrorPath(
		inboundNodeId: number | null,
		expectedFromRelPath: string,
		relPath: string,
	): Promise<void> {
		if (inboundNodeId === null || expectedFromRelPath === relPath) return;
		const existingMirror = await this.deps.index.getMirror(inboundNodeId);
		if (existingMirror && existingMirror.relPath === expectedFromRelPath) {
			await this.deps.index.upsertMirror({ ...existingMirror, relPath });
		}
	}

	private async sameQuarantineContent(
		captureAbs: string,
		candidateAbs: string,
		lstatFn: (p: string) => Promise<fs.Stats> = (p) => fsp.lstat(p),
	): Promise<boolean> {
		const [a, b] = await Promise.all([lstatFn(captureAbs), lstatFn(candidateAbs)]);
		if (!a.isFile() || !b.isFile()) return false;
		if (a.dev === b.dev && a.ino === b.ino) return true;
		if (a.size !== b.size) return false;
		const [ha, hb] = await Promise.all([hashFile(captureAbs), hashFile(candidateAbs)]);
		return ha.contentSha256 === hb.contentSha256;
	}

	private isValidQuarantineRelPath(relPath: string): boolean {
		if (!relPath.startsWith('.setjoin-quarantine/')) return false;
		const rest = relPath.slice('.setjoin-quarantine/'.length);
		if (!rest || rest.includes('/')) return false;
		try {
			this.absPath(relPath);
			return true;
		} catch {
			return false;
		}
	}

	private isValidCaptureRelPath(captureRelPath: string, expectedMoveId: string): boolean {
		if (path.posix.basename(captureRelPath) !== `.setjoin-tmp-mv-${expectedMoveId}`) return false;
		try {
			this.absPath(captureRelPath);
			return true;
		} catch {
			return false;
		}
	}

	private isValidStagedTarget(target: {
		destRelPath: string;
		destTmpRel: string;
		dev: number;
		ino: number;
	}): boolean {
		const base = path.posix.basename(target.destTmpRel);
		if (!base.startsWith('.setjoin-tmp-cp-') || base.length <= '.setjoin-tmp-cp-'.length) return false;
		if (path.posix.dirname(target.destTmpRel) !== path.posix.dirname(target.destRelPath)) return false;
		try {
			this.absPath(target.destTmpRel);
			this.absPath(target.destRelPath);
			return true;
		} catch {
			return false;
		}
	}

	private async unlinkVerifiedStagedTarget(target: {
		destRelPath: string;
		destTmpRel: string;
		dev: number;
		ino: number;
	}): Promise<void> {
		if (!this.isValidStagedTarget(target)) return;
		const cpAbs = this.absPath(target.destTmpRel);
		const st = await fsp.lstat(cpAbs).catch(() => null);
		if (st?.isFile() && st.dev === target.dev && st.ino === target.ino) {
			await fsp.unlink(cpAbs).catch(() => {});
		}
	}

	private async recoverInterruptedMoves(
		onRecovered?: (relPath: string) => Promise<void> | void,
		onInboundCommitted?: (relPath: string) => Promise<void> | void,
	): Promise<void> {
		const nextUnresolved = new Set<string>();
		const nextUnresolvedDirs = new Set<string>();
		const nextUnresolvedByMeta = new Map<string, string[]>();
		const markUnresolved = (metaPath: string, ...rels: string[]): void => {
			const normalized = rels.map((r) => r.toLowerCase());
			for (const r of normalized) nextUnresolved.add(r);
			const prev = nextUnresolvedByMeta.get(metaPath) ?? [];
			nextUnresolvedByMeta.set(metaPath, [...new Set([...prev, ...normalized])]);
		};
		const lstatFn = this.deps.lstatFn ?? ((p: string) => fsp.lstat(p));
		const readFileFn = this.deps.readFileFn ?? ((p: string, enc: BufferEncoding) => fsp.readFile(p, enc));
		const readdirFn = this.deps.readdirFn ?? ((d: string) => fsp.readdir(d, { withFileTypes: true }));
		let skipCpSweep = false;
		let nextBarrier = false;
		const pendingRecoveredRels: string[] = [];
		const retireCommittedInbound = async (committedRel: string): Promise<void> => {
			this.committedInboundRelsThisSession.add(committedRel.toLowerCase());
			await onInboundCommitted?.(committedRel);
			if (this.pendingReplayScope) {
				await this.deps.index.forgetStoppedWatchPath(this.pendingReplayScope, committedRel);
			}
		};
		const mvPrefix = '.setjoin-tmp-mv-';
		const revokePrefix = '.setjoin-tmp-revoke-';
		const metaPrefix = '.setjoin-tmp-meta-';
		const metaSuffix = '.json';
		const cpPrefix = '.setjoin-tmp-cp-';
		const qTmpPrefix = '.setjoin-tmp-q-';

		interface CaptureEntry {
			id: string;
			dirRel: string;
			tmpAbs: string;
			metaAbs?: string | null;
			dbMetaJson?: string;
		}
		const buildFallbackCandidates = (oldRel: string): Array<{ sib: string; sibRel: string; sibAbs: string }> => {
			const parentDir = path.dirname(oldRel);
			const base = path.basename(oldRel);
			// Seed `tried` with `base` (oldRelPath is already in `checkOrder`) so the
			// 20 fallback candidates cover `-2` through `-21` identically to live rollback.
			const tried = new Set<string>([base.toLowerCase()]);
			const list: Array<{ sib: string; sibRel: string; sibAbs: string }> = [];
			for (let i = 0; i < 20; i++) {
				const sib = boundedDedupeName(base, (n) => tried.has(n.toLowerCase()));
				const sibRel = parentDir === '.' ? sib : `${parentDir}/${sib}`;
				list.push({ sib, sibRel, sibAbs: this.absPath(sibRel) });
				tried.add(sib.toLowerCase());
			}
			return list;
		};
		const captures: CaptureEntry[] = [];
		const orphanMetas: Array<{ id: string; metaAbs: string | null; dbMetaJson?: string }> = [];
		const allTmpById = new Map<string, { dirRel: string; tmpAbs: string }>();
		const allMetaById = new Map<string, string>();
		const strayRevokes: Array<{ id: string; revokeAbs: string }> = [];
		const allStagingCpEntries: Array<{ relPath: string; dev: number; ino: number }> = [];
		const dbJournalsById = new Map<string, string>();
		const revokeJournalsById = new Map<string, string>();
		try {
			for (const row of await this.deps.index.listMoveJournals(this.deps.spaceId, this.deps.root)) {
				if (!row.moveId || this.activeMoveIds.has(row.moveId)) continue;
				let isRevoke = false;
				try {
					const kind = (JSON.parse(row.json) as { kind?: unknown }).kind;
					isRevoke = kind === 'revoke';
				} catch {
					isRevoke = false;
				}
				if (isRevoke) revokeJournalsById.set(row.moveId, row.json);
				else dbJournalsById.set(row.moveId, row.json);
			}
		} catch {
			nextBarrier = true;
			skipCpSweep = true;
		}

		// Pass 1: collect all captures, journals, and staging temps tree-wide before resolving
		// or sweeping any staging link so root journals and cross-directory captures always pair.
		const collectDir = async (dirAbs: string, dirRel: string): Promise<void> => {
			let entries: fs.Dirent[];
			try {
				entries = await readdirFn(dirAbs);
			} catch (dirErr) {
				if ((dirErr as NodeJS.ErrnoException).code !== 'ENOENT') {
					skipCpSweep = true;
					if (dirRel === '') {
						nextBarrier = true;
					} else {
						nextUnresolvedDirs.add(`${dirRel.toLowerCase()}/`);
						const unreadablePrefix = dirAbs.endsWith(path.sep) ? dirAbs : `${dirAbs}${path.sep}`;
						for (const [prevMetaAbs, prevRels] of this.unresolvedByMeta) {
							if (prevMetaAbs.startsWith(unreadablePrefix)) {
								markUnresolved(prevMetaAbs, ...prevRels);
								nextBarrier = true;
							}
						}
					}
				}
				return;
			}
			for (const e of entries) {
				if (e.isDirectory()) {
					if (e.name.toLowerCase() === '.setjoin-quarantine') continue;
					const subRel = dirRel ? `${dirRel}/${e.name}` : e.name;
					await collectDir(path.join(dirAbs, e.name), subRel);
					continue;
				}
				if (e.name.startsWith(mvPrefix)) {
					const id = e.name.slice(mvPrefix.length);
					if (id && !this.activeMoveIds.has(id)) allTmpById.set(id, { dirRel, tmpAbs: path.join(dirAbs, e.name) });
				} else if (e.name.startsWith(revokePrefix)) {
					const id = e.name.slice(revokePrefix.length);
					if (id && !this.activeMoveIds.has(id)) strayRevokes.push({ id, revokeAbs: path.join(dirAbs, e.name) });
				} else if (e.name.startsWith(metaPrefix) && e.name.endsWith(metaSuffix)) {
					const id = e.name.slice(metaPrefix.length, -metaSuffix.length);
					if (id && !this.activeMoveIds.has(id)) allMetaById.set(id, path.join(dirAbs, e.name));
				} else if (e.name.startsWith(cpPrefix) && this.activeMoveIds.size === 0) {
					const cpAbs = path.join(dirAbs, e.name);
					const cpSt = await fsp.lstat(cpAbs).catch(() => null);
					if (cpSt?.isFile()) {
						allStagingCpEntries.push({
							relPath: dirRel ? `${dirRel}/${e.name}` : e.name,
							dev: cpSt.dev,
							ino: cpSt.ino,
						});
					}
				}
			}
		};

		await collectDir(this.deps.root, '');
		for (const [id, metaAbs] of allMetaById) {
			if (!allTmpById.has(id)) orphanMetas.push({ id, metaAbs, dbMetaJson: dbJournalsById.get(id) });
		}
		for (const [id, json] of dbJournalsById) {
			if (!allTmpById.has(id) && !allMetaById.has(id)) {
				orphanMetas.push({ id, metaAbs: null, dbMetaJson: json });
			}
		}
		for (const [id, { dirRel, tmpAbs }] of allTmpById) {
			captures.push({ id, dirRel, tmpAbs, metaAbs: allMetaById.get(id) ?? null, dbMetaJson: dbJournalsById.get(id) });
		}
		const isUnderUnresolvedDir = (rel: string): boolean => {
			const lower = rel.toLowerCase();
			for (const prefix of nextUnresolvedDirs) {
				if (lower === prefix.slice(0, -1) || lower.startsWith(prefix)) return true;
			}
			return false;
		};
		const retireJournal = async (id: string, diskMetaAbs: string | null | undefined): Promise<void> => {
			if (diskMetaAbs) await fsp.unlink(diskMetaAbs).catch(() => {});
			await this.deps.index.deleteMoveJournal(this.deps.spaceId, this.deps.root, id).catch(() => {});
		};
		const pinnedStagingRels = new Set<string>();
		for (const { id: orphanId, metaAbs, dbMetaJson } of orphanMetas) {
			const metaKey = metaAbs ?? `db:${orphanId}`;
			let canUnlink = true;
			let parsedStaged: Array<{ destRelPath: string; destTmpRel: string; dev: number; ino: number }> = [];
			let orphanOldRel: string | null = null;
			let orphanNewRel: string | null = null;
			let orphanCommittedRel: string | null = null;
			let orphanAttempted: string[] = [];
			let orphanInbound = false;
			let keepUnresolvedForUnreadableCapture = false;
			try {
				const rawOrphan = metaAbs ? await readFileFn(metaAbs, 'utf8') : (dbMetaJson ?? '');
				const parsed = JSON.parse(rawOrphan) as {
					oldRelPath?: unknown;
					newRelPath?: unknown;
					committedRelPath?: unknown;
					attemptedRelPaths?: unknown;
					inboundNodeId?: unknown;
					stagedTargets?: unknown;
					captureRelPath?: unknown;
				};
				if (typeof parsed.oldRelPath === 'string') orphanOldRel = parsed.oldRelPath;
				if (typeof parsed.newRelPath === 'string') orphanNewRel = parsed.newRelPath;
				if (typeof parsed.committedRelPath === 'string') orphanCommittedRel = parsed.committedRelPath;
				if (Array.isArray(parsed.attemptedRelPaths)) {
					orphanAttempted = parsed.attemptedRelPaths.filter((x): x is string => typeof x === 'string');
				}
				if (typeof parsed.inboundNodeId === 'number' && Number.isInteger(parsed.inboundNodeId)) {
					orphanInbound = true;
				}
				if (Array.isArray(parsed.stagedTargets)) {
					parsedStaged = parsed.stagedTargets.filter(
						(x): x is { destRelPath: string; destTmpRel: string; dev: number; ino: number } =>
							typeof x === 'object' &&
							x !== null &&
							typeof (x as { destRelPath?: unknown }).destRelPath === 'string' &&
							typeof (x as { destTmpRel?: unknown }).destTmpRel === 'string' &&
							typeof (x as { dev?: unknown }).dev === 'number' &&
							typeof (x as { ino?: unknown }).ino === 'number' &&
							this.isValidStagedTarget(x as { destRelPath: string; destTmpRel: string; dev: number; ino: number }),
					);
				}
				if (typeof parsed.captureRelPath === 'string' && this.isValidCaptureRelPath(parsed.captureRelPath, orphanId)) {
					const captureAbs = this.absPath(parsed.captureRelPath);
					let captureSt: fs.Stats | null = null;
					let captureProbeErr: NodeJS.ErrnoException | null = null;
					try {
						captureSt = await lstatFn(captureAbs);
					} catch (capErr) {
						captureProbeErr = capErr as NodeJS.ErrnoException;
					}
					if (captureSt?.isFile()) {
						const capDir = path.posix.dirname(parsed.captureRelPath);
						captures.push({ id: orphanId, dirRel: capDir === '.' ? '' : capDir, tmpAbs: captureAbs, metaAbs, dbMetaJson });
						continue;
					}
					const isConfirmedGone =
						captureProbeErr?.code === 'ENOENT' && !isUnderUnresolvedDir(parsed.captureRelPath);
					if (!isConfirmedGone && (captureProbeErr !== null || isUnderUnresolvedDir(parsed.captureRelPath))) {
						keepUnresolvedForUnreadableCapture = true;
						canUnlink = false;
						skipCpSweep = true;
						for (const t of parsedStaged) pinnedStagingRels.add(t.destTmpRel);
						if (orphanInbound) {
							const siblings = orphanOldRel ? buildFallbackCandidates(orphanOldRel).map((c) => c.sibRel) : [];
							markUnresolved(
								metaKey,
								...[orphanOldRel, orphanNewRel, orphanCommittedRel].filter((x): x is string => x !== null),
								...orphanAttempted,
								...parsedStaged.map((t) => t.destRelPath),
								...siblings,
							);
						} else {
							nextBarrier = true;
						}
						continue;
					}
				}
				// Only reconcile dc_mirror from an orphan journal when committedRelPath was
				// explicitly persisted AFTER forward/sibling link succeeded; pre-capture or
				// rolled-back orphan journals never alter dc_mirror.
				if (
					typeof parsed.inboundNodeId === 'number' &&
					Number.isInteger(parsed.inboundNodeId) &&
					typeof parsed.oldRelPath === 'string' &&
					typeof parsed.committedRelPath === 'string'
				) {
					const committedAbs = this.absPath(parsed.committedRelPath);
					let committedSt: fs.Stats | null = null;
					try {
						committedSt = await lstatFn(committedAbs);
					} catch (statErr) {
						if ((statErr as NodeJS.ErrnoException).code !== 'ENOENT') throw statErr;
					}
					if (committedSt) {
						await this.commitInboundMirrorPath(parsed.inboundNodeId, parsed.oldRelPath, parsed.committedRelPath);
						this.clearSelfRemoved(parsed.committedRelPath);
						await retireCommittedInbound(parsed.committedRelPath);
					}
				}
			} catch (err) {
				if (keepUnresolvedForUnreadableCapture) continue;
				canUnlink = false;
				if (!(err instanceof SyntaxError)) skipCpSweep = true;
				if (orphanInbound && (orphanOldRel !== null || orphanCommittedRel !== null)) {
					markUnresolved(metaKey, ...[orphanOldRel, orphanCommittedRel].filter((x): x is string => x !== null));
				} else {
					if (!(err instanceof SyntaxError)) nextBarrier = true;
					if (this.unresolvedByMeta.has(metaKey)) {
						markUnresolved(metaKey, ...(this.unresolvedByMeta.get(metaKey) ?? []));
					}
				}
				for (const t of parsedStaged) pinnedStagingRels.add(t.destTmpRel);
			}
			if (canUnlink) {
				for (const t of parsedStaged) await this.unlinkVerifiedStagedTarget(t);
				await retireJournal(orphanId, metaAbs);
			}
		}

		const seenRevokeIds = new Set<string>();
		for (const { id: revokeId, revokeAbs } of strayRevokes) {
			seenRevokeIds.add(revokeId);
			let recordedQRel: string | undefined;
			const rawRevokeJson = revokeJournalsById.get(revokeId);
			if (rawRevokeJson) {
				try {
					const parsedRev = JSON.parse(rawRevokeJson) as { quarantineRelPath?: unknown };
					if (typeof parsedRev.quarantineRelPath === 'string' && this.isValidQuarantineRelPath(parsedRev.quarantineRelPath)) {
						recordedQRel = parsedRev.quarantineRelPath;
					}
				} catch {}
			}
			try {
				if (recordedQRel) {
					const qAbs = this.absPath(recordedQRel);
					const qSt = await lstatFn(qAbs).catch((e: NodeJS.ErrnoException) => {
						if (e.code === 'ENOENT') return null;
						throw e;
					});
					if (qSt?.isFile() && (await this.sameQuarantineContent(revokeAbs, qAbs, lstatFn))) {
						await fsp.unlink(revokeAbs).catch((e: NodeJS.ErrnoException) => {
							if (e.code !== 'ENOENT') throw e;
						});
						await this.deps.index.deleteMoveJournal(this.deps.spaceId, this.deps.root, revokeId).catch(() => {});
						continue;
					}
				}
				await this.moveIntoQuarantine(
					revokeAbs,
					path.basename(revokeAbs),
					true,
					recordedQRel,
					async (nextQRel) => {
						const payload = JSON.stringify({
							kind: 'revoke',
							captureRelPath: this.relOf(revokeAbs),
							quarantineRelPath: nextQRel,
						});
						await this.deps.index.saveMoveJournal(this.deps.spaceId, this.deps.root, revokeId, payload);
					},
				);
				await this.deps.index.deleteMoveJournal(this.deps.spaceId, this.deps.root, revokeId).catch(() => {});
			} catch {
				skipCpSweep = true;
			}
		}
		for (const [revokeId, rawRevokeJson] of revokeJournalsById) {
			if (seenRevokeIds.has(revokeId)) continue;
			try {
				const parsedRev = JSON.parse(rawRevokeJson) as { captureRelPath?: unknown };
				if (
					typeof parsedRev.captureRelPath === 'string' &&
					!isUnderUnresolvedDir(parsedRev.captureRelPath) &&
					path.posix.basename(parsedRev.captureRelPath) === `.setjoin-tmp-revoke-${revokeId}`
				) {
					const capAbs = this.absPath(parsedRev.captureRelPath);
					let capMissing = false;
					try {
						await lstatFn(capAbs);
					} catch (e) {
						if ((e as NodeJS.ErrnoException).code === 'ENOENT') capMissing = true;
					}
					if (capMissing) {
						await this.deps.index.deleteMoveJournal(this.deps.spaceId, this.deps.root, revokeId).catch(() => {});
					}
				}
			} catch {}
		}

		// Pass 2: resolve all captures across the entire tree.
		for (const { id: moveId, dirRel, tmpAbs, metaAbs, dbMetaJson } of captures) {
			const metaKey = metaAbs ?? `db:${moveId}`;
			const tmpName = path.basename(tmpAbs);
			const logicalTmpRel = dirRel ? `${dirRel}/${tmpName}` : tmpName;
			if (!metaAbs && !dbMetaJson) {
				try {
					const qRel = await this.moveIntoQuarantine(tmpAbs, tmpName, true);
					await this.recordIssue('transfer-failed', qRel, `recovered interrupted move without metadata; preserved local file in ${qRel}`);
				} catch {
					await this.recordIssue('transfer-failed', logicalTmpRel, `recovered interrupted move without metadata; bytes preserved in ${tmpName}`);
				}
				continue;
			}

			let rawMeta: string;
			if (metaAbs) {
				try {
					rawMeta = await readFileFn(metaAbs, 'utf8');
				} catch (readErr) {
					if ((readErr as NodeJS.ErrnoException).code !== 'ENOENT') {
						if (dbMetaJson) {
							rawMeta = dbMetaJson;
						} else {
							// Transient EACCES/EIO reading journal: keep capture, journal, staging pins, and hold barrier fail-closed.
							if (this.unresolvedByMeta.has(metaKey)) {
								markUnresolved(metaKey, ...(this.unresolvedByMeta.get(metaKey) ?? []));
							}
							nextBarrier = true;
							skipCpSweep = true;
							continue;
						}
					} else {
						rawMeta = dbMetaJson ?? '';
					}
				}
			} else {
				rawMeta = dbMetaJson ?? '';
			}
			let oldRelPath: string | null = null;
			let newRelPath: string | null = null;
			let oldAbs: string | null = null;
			let newAbs: string | null = null;
			let committedRelPath: string | null = null;
			let inboundNodeId: number | null = null;
			let capturedNlink: number | null = null;
			let rollingBack = false;
			let captureRelPath = this.relOf(tmpAbs);
			let quarantineRelPath: string | null = null;
			let attemptedRelPaths: string[] = [];
			let stagedTargets: Array<{ destRelPath: string; destTmpRel: string; dev: number; ino: number }> = [];
			try {
				const parsed = JSON.parse(rawMeta) as {
					oldRelPath?: unknown;
					newRelPath?: unknown;
					committedRelPath?: unknown;
					attemptedRelPaths?: unknown;
					stagedTargets?: unknown;
					inboundNodeId?: unknown;
					capturedNlink?: unknown;
					rollingBack?: unknown;
					captureRelPath?: unknown;
					quarantineRelPath?: unknown;
				};
				if (typeof parsed.oldRelPath === 'string' && typeof parsed.newRelPath === 'string') {
					oldRelPath = parsed.oldRelPath;
					newRelPath = parsed.newRelPath;
					oldAbs = this.absPath(oldRelPath);
					newAbs = this.absPath(newRelPath);
				}
				if (typeof parsed.committedRelPath === 'string') {
					committedRelPath = parsed.committedRelPath;
				}
				if (typeof parsed.inboundNodeId === 'number' && Number.isInteger(parsed.inboundNodeId)) {
					inboundNodeId = parsed.inboundNodeId;
				}
				if (typeof parsed.capturedNlink === 'number' && Number.isInteger(parsed.capturedNlink) && parsed.capturedNlink > 0) {
					capturedNlink = parsed.capturedNlink;
				}
				if (parsed.rollingBack === true) {
					rollingBack = true;
				}
				if (typeof parsed.captureRelPath === 'string' && this.isValidCaptureRelPath(parsed.captureRelPath, moveId)) {
					captureRelPath = parsed.captureRelPath;
				}
				if (typeof parsed.quarantineRelPath === 'string' && this.isValidQuarantineRelPath(parsed.quarantineRelPath)) {
					quarantineRelPath = parsed.quarantineRelPath;
				}
				if (Array.isArray(parsed.attemptedRelPaths)) {
					attemptedRelPaths = parsed.attemptedRelPaths.filter((x): x is string => typeof x === 'string');
				}
				if (Array.isArray(parsed.stagedTargets)) {
					stagedTargets = parsed.stagedTargets.filter(
						(x): x is { destRelPath: string; destTmpRel: string; dev: number; ino: number } =>
							typeof x === 'object' &&
							x !== null &&
							typeof (x as { destRelPath?: unknown }).destRelPath === 'string' &&
							typeof (x as { destTmpRel?: unknown }).destTmpRel === 'string' &&
							typeof (x as { dev?: unknown }).dev === 'number' &&
							typeof (x as { ino?: unknown }).ino === 'number' &&
							this.isValidStagedTarget(x as { destRelPath: string; destTmpRel: string; dev: number; ino: number }),
					);
				}
			} catch {
				oldRelPath = null;
			}
			if (!oldRelPath || !newRelPath || !oldAbs || !newAbs) {
				let quarantinedInvalid = false;
				try {
					const qRel = await this.moveIntoQuarantine(tmpAbs, tmpName, true);
					await this.recordIssue('transfer-failed', qRel, `recovered interrupted move with invalid metadata; preserved local file in ${qRel}`);
					quarantinedInvalid = true;
				} catch {
					await this.recordIssue('transfer-failed', logicalTmpRel, `recovered interrupted move with invalid metadata; bytes preserved in ${tmpName}`);
				}
				if (quarantinedInvalid) {
					await retireJournal(moveId, metaAbs);
				}
				continue;
			}

			const pinAll = (): void => {
				for (const t of stagedTargets) pinnedStagingRels.add(t.destTmpRel);
			};
			const fallbackCandidates = buildFallbackCandidates(oldRelPath);

			let tmpSt: fs.Stats;
			try {
				tmpSt = await lstatFn(tmpAbs);
			} catch (statErr) {
				if ((statErr as NodeJS.ErrnoException).code === 'ENOENT') {
					await retireJournal(moveId, metaAbs);
					for (const t of stagedTargets) await this.unlinkVerifiedStagedTarget(t);
				} else {
					// Transient EACCES/EIO: keep metadata, staging pins, and shield from intake until tmpAbs can be inspected.
					if (inboundNodeId !== null) {
						markUnresolved(
							metaKey,
							oldRelPath,
							newRelPath,
							...(committedRelPath ? [committedRelPath] : []),
							...attemptedRelPaths,
							...stagedTargets.map((t) => t.destRelPath),
							...fallbackCandidates.map((c) => c.sibRel),
						);
					} else {
						nextBarrier = true;
					}
					skipCpSweep = true;
					pinAll();
				}
				continue;
			}
			const lstatOrNull = async (abs: string): Promise<fs.Stats | null> => {
				try {
					return await lstatFn(abs);
				} catch (err) {
					if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
					throw err;
				}
			};
			const hasExactEntryStrict = async (targetAbs: string): Promise<boolean> => {
				try {
					const dirEntries = await readdirFn(path.dirname(targetAbs));
					return dirEntries.some((d) => d.name === path.basename(targetAbs));
				} catch (err) {
					if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false;
					throw err;
				}
			};
			const isCaseOnlyMove = newRelPath !== oldRelPath && newRelPath.toLowerCase() === oldRelPath.toLowerCase();
			const matchesCapturedOrStaged = async (relPath: string, targetAbs: string): Promise<boolean> => {
				const st = await lstatOrNull(targetAbs);
				if (!st) return false;
				if (isCaseOnlyMove && (relPath === oldRelPath || relPath === newRelPath)) {
					if (!(await hasExactEntryStrict(targetAbs))) return false;
				}
				if (st.dev === tmpSt.dev && st.ino === tmpSt.ino) {
					// On case-sensitive POSIX, a pre-existing hardlink at the target casing shares (dev, ino)
					// without placeExclusive ever linking into it (which raises nlink above capturedNlink).
					if (
						relPath === newRelPath &&
						isCaseOnlyMove &&
						committedRelPath !== newRelPath &&
						typeof capturedNlink === 'number' &&
						tmpSt.nlink <= capturedNlink
					) {
						return false;
					}
					return true;
				}
				for (const t of stagedTargets) {
					if (t.destRelPath !== relPath || t.dev !== st.dev || t.ino !== st.ino) continue;
					const cpAbs = this.absPath(t.destTmpRel);
					const cpSt = await lstatOrNull(cpAbs);
					if (cpSt?.isFile() && cpSt.dev === t.dev && cpSt.ino === t.ino) return true;
				}
				return false;
			};

			const unlinkCaptureOnly = async (): Promise<boolean> => {
				try {
					await fsp.unlink(tmpAbs);
					return true;
				} catch (e) {
					if ((e as NodeJS.ErrnoException).code === 'ENOENT') return true;
					pinAll();
					return false;
				}
			};

			const requireDbJournal = !metaAbs || path.dirname(metaAbs) !== this.deps.root;
			// If quarantine destination was recorded in journal and matches our capture identity/bytes,
			// quarantine copy completed before crash — finish cleanup without publishing a duplicate.
			if (quarantineRelPath !== null) {
				const qAbs = this.absPath(quarantineRelPath);
				let alreadyQuarantined: fs.Stats | null = null;
				let sameContent = false;
				let qProbeFailed = false;
				try {
					alreadyQuarantined = await lstatOrNull(qAbs);
					if (alreadyQuarantined?.isFile()) {
						sameContent = await this.sameQuarantineContent(tmpAbs, qAbs, lstatFn);
					}
				} catch {
					qProbeFailed = true;
				}
				if (qProbeFailed) {
					skipCpSweep = true;
					pinAll();
					if (inboundNodeId !== null) markUnresolved(metaKey, oldRelPath, newRelPath);
					else nextBarrier = true;
					continue;
				}
				if (sameContent) {
					if (await unlinkCaptureOnly()) {
						await retireJournal(moveId, metaAbs);
						for (const t of stagedTargets) await this.unlinkVerifiedStagedTarget(t);
						this.clearSelfRemoved(oldRelPath);
					}
					continue;
				}
				if (alreadyQuarantined) {
					// Unrelated occupant exists at quarantineRelPath; clear it so recovery never mistakes or overwrites it.
					quarantineRelPath = null;
				}
			}

			// Check every recorded path AND all 20 legacy sibling slots BEFORE
			// placing any new hardlink into oldRelPath or a freed lower slot.
			const rawCheckOrder =
				rollingBack && committedRelPath !== newRelPath
					? [oldRelPath, ...attemptedRelPaths.filter((r) => r !== newRelPath), ...fallbackCandidates.map((c) => c.sibRel)]
					: isCaseOnlyMove && committedRelPath !== newRelPath
						? [oldRelPath, newRelPath, ...attemptedRelPaths, ...fallbackCandidates.map((c) => c.sibRel)]
						: [newRelPath, oldRelPath, ...attemptedRelPaths, ...fallbackCandidates.map((c) => c.sibRel)];
			const checkOrder = [...new Set(rawCheckOrder)];
			let alreadyPlacedRel: string | null = null;
			let probeFailed = false;
			try {
				for (const candidateRel of checkOrder) {
					let candidateAbs: string;
					try { candidateAbs = this.absPath(candidateRel); } catch { continue; }
					if (await matchesCapturedOrStaged(candidateRel, candidateAbs)) {
						alreadyPlacedRel = candidateRel;
						break;
					}
				}
			} catch {
				probeFailed = true;
			}
			if (probeFailed) {
				skipCpSweep = true;
				pinAll();
				if (inboundNodeId !== null) {
					markUnresolved(
						metaKey,
						oldRelPath,
						newRelPath,
						...(committedRelPath ? [committedRelPath] : []),
						...attemptedRelPaths,
						...stagedTargets.map((t) => t.destRelPath),
						...fallbackCandidates.map((c) => c.sibRel),
					);
				} else {
					nextBarrier = true;
				}
				continue;
			}
			if (alreadyPlacedRel !== null) {
				try {
					if (inboundNodeId !== null) {
						if (alreadyPlacedRel !== oldRelPath) {
							await this.writeMoveMetaAtomic(
								metaAbs, moveId, oldRelPath, newRelPath, attemptedRelPaths, stagedTargets, inboundNodeId, alreadyPlacedRel, capturedNlink, rollingBack, captureRelPath, quarantineRelPath, requireDbJournal,
							);
							await this.commitInboundMirrorPath(inboundNodeId, oldRelPath, alreadyPlacedRel);
							await retireCommittedInbound(alreadyPlacedRel);
						}
					}
				} catch {
					// Placed file already exists on disk: preserve journal, capture, pins, and shield from intake until committed/retired.
					if (inboundNodeId !== null) markUnresolved(metaKey, oldRelPath, alreadyPlacedRel);
					pinAll();
					continue;
				}
				if (!(await unlinkCaptureOnly())) {
					continue;
				}
				await retireJournal(moveId, metaAbs);
				for (const t of stagedTargets) await this.unlinkVerifiedStagedTarget(t);
				if (alreadyPlacedRel === newRelPath || alreadyPlacedRel === oldRelPath) {
					this.clearSelfRemoved(alreadyPlacedRel);
				} else {
					await this.recordIssue('name-collision', oldRelPath, `kept local file as ${path.basename(alreadyPlacedRel)}`);
				}
				if (inboundNodeId !== null) {
					continue;
				}
				pendingRecoveredRels.push(alreadyPlacedRel);
				continue;
			}

			const verifiedOldRel = oldRelPath;
			const verifiedNewRel = newRelPath;
			const recordAttempt = async (rel: string): Promise<void> => {
				if (!attemptedRelPaths.includes(rel)) {
					attemptedRelPaths.push(rel);
					await this.writeMoveMetaAtomic(metaAbs, moveId, verifiedOldRel, verifiedNewRel, attemptedRelPaths, stagedTargets, inboundNodeId, committedRelPath, capturedNlink, rollingBack, captureRelPath, quarantineRelPath, requireDbJournal);
				}
			};
			const recordRecoveredStaged = async (info: { destRelPath: string; destTmpRel: string; dev: number; ino: number }): Promise<void> => {
				stagedTargets.push(info);
				await this.writeMoveMetaAtomic(metaAbs, moveId, verifiedOldRel, verifiedNewRel, attemptedRelPaths, stagedTargets, inboundNodeId, committedRelPath, capturedNlink, rollingBack, captureRelPath, quarantineRelPath, requireDbJournal);
			};

			let recoveredPath: string | null = null;
			let committedFallbackSib: { sib: string; sibRel: string } | null = null;
			let done = false;
			try {
				rollingBack = true;
				await this.writeMoveMetaAtomic(metaAbs, moveId, verifiedOldRel, verifiedNewRel, attemptedRelPaths, stagedTargets, inboundNodeId, committedRelPath, capturedNlink, true, captureRelPath, quarantineRelPath, requireDbJournal).catch(() => {});
				const back = await this.placeExclusive(tmpAbs, oldAbs, oldRelPath, recordRecoveredStaged);
				if (back === 'ok') {
					done = await unlinkCaptureOnly();
					this.clearSelfRemoved(oldRelPath);
					recoveredPath = oldRelPath;
				} else if (back === 'source-missing') {
					done = true;
				} else if (back === 'dest-exists') {
					for (const { sib, sibRel, sibAbs } of fallbackCandidates) {
						if (this.existsCI(sibRel)) continue;
						await recordAttempt(sibRel);
						const sibOutcome = await this.placeExclusive(tmpAbs, sibAbs, sibRel, recordRecoveredStaged);
						if (sibOutcome === 'ok') {
							committedFallbackSib = { sib, sibRel };
							break;
						}
						if (sibOutcome === 'source-missing') {
							done = true;
							break;
						}
					}
				}
			} catch {
				done = false;
			}
			if (committedFallbackSib !== null) {
				const { sib, sibRel } = committedFallbackSib;
				recoveredPath = sibRel;
				try {
					if (inboundNodeId !== null) {
						await this.writeMoveMetaAtomic(
							metaAbs, moveId, verifiedOldRel, verifiedNewRel, attemptedRelPaths, stagedTargets, inboundNodeId, sibRel, capturedNlink, rollingBack, captureRelPath, quarantineRelPath, requireDbJournal,
						);
						await this.commitInboundMirrorPath(inboundNodeId, verifiedOldRel, sibRel);
						await retireCommittedInbound(sibRel);
					}
					done = await unlinkCaptureOnly();
					await this.recordIssue('name-collision', oldRelPath, `kept local file as ${sib}`);
				} catch {
					// Sibling already linked on disk: keep journal, capture, pins, and shield from intake until committed.
					if (inboundNodeId !== null) markUnresolved(metaKey, verifiedOldRel, sibRel);
					pinAll();
					done = false;
				}
			} else if (!done && recoveredPath === null) {
				try {
					const qRel = await this.moveIntoQuarantine(
						tmpAbs,
						oldRelPath,
						true,
						quarantineRelPath ?? undefined,
						async (nextQRel) => {
							quarantineRelPath = nextQRel;
							await this.writeMoveMetaAtomic(
								metaAbs, moveId, verifiedOldRel, verifiedNewRel, attemptedRelPaths, stagedTargets, inboundNodeId, committedRelPath, capturedNlink, rollingBack, captureRelPath, quarantineRelPath, requireDbJournal,
							);
						},
					);
					await this.recordIssue('transfer-failed', oldRelPath, `recovered interrupted move; preserved local file in ${qRel}`);
					done = true;
				} catch {
					if (inboundNodeId !== null) {
						markUnresolved(
							metaKey,
							verifiedOldRel,
							verifiedNewRel,
							...(committedRelPath ? [committedRelPath] : []),
							...attemptedRelPaths,
							...stagedTargets.map((t) => t.destRelPath),
						);
					}
					pinAll();
					await this.recordIssue('transfer-failed', oldRelPath, `recovered interrupted move; bytes preserved in ${tmpName}`);
				}
			}
			if (done) {
				await retireJournal(moveId, metaAbs);
				for (const t of stagedTargets) await this.unlinkVerifiedStagedTarget(t);
			}
			if (recoveredPath !== null) {
				if (inboundNodeId !== null) {
					// Inbound move rolled back (oldRelPath) or updated dc_mirror (sibRel); skip local create intake.
					continue;
				}
				pendingRecoveredRels.push(recoveredPath);
			}
		}

		this.unresolvedInboundRels = nextUnresolved;
		this.unresolvedDirPrefixes = nextUnresolvedDirs;
		this.unresolvedByMeta = nextUnresolvedByMeta;
		this.hasPendingRecoveryBarrier = nextBarrier;

		// Pass 3: sweep stray .setjoin-tmp-cp-* files only when all journals could be read
		// and after verifying each path refers to the collected regular staging file (dev, ino).
		if (!skipCpSweep) {
		for (const cp of allStagingCpEntries) {
			if (pinnedStagingRels.has(cp.relPath)) continue;
			const cpAbs = this.absPath(cp.relPath);
			const st = await fsp.lstat(cpAbs).catch(() => null);
			if (st?.isFile() && st.dev === cp.dev && st.ino === cp.ino) {
				await fsp.unlink(cpAbs).catch(() => {});
			}
		}
		if (this.activeMoveIds.size === 0 && this.activeQuarantineIds.size === 0) {
			const qDir = this.absPath('.setjoin-quarantine');
			const qEntries = await readdirFn(qDir).catch(() => [] as fs.Dirent[]);
			for (const qe of qEntries) {
				if (!qe.isFile() || !qe.name.startsWith(qTmpPrefix)) continue;
				await fsp.unlink(path.join(qDir, qe.name)).catch(() => {});
			}
		}
		}
		for (const relPath of pendingRecoveredRels) {
			await onRecovered?.(relPath);
		}
	}

	private async changeOnDisk(relPath: string): Promise<LocalChange | null> {
		const st = await fsp.lstat(this.absPath(relPath)).catch((error: NodeJS.ErrnoException) => {
			if (error.code !== 'ENOENT') throw error;
			return null;
		});
		if (st && !st.isFile()) return null;
		return { relPath, kind: st ? 'upsert' : 'delete' };
	}

	// ── move/rename pairing (Task 9 rule 4/7) ────────────────────────────────

	private async recheckWatchPath(relPath: string): Promise<LocalChange | null> {
		this.failedWatchPaths.delete(relPath);
		try {
			return await this.changeOnDisk(relPath);
		} catch (err) {
			if (!(err instanceof UnsafeMirrorPathError)) this.failedWatchPaths.add(relPath);
			return null;
		}
	}

	// Hashing is asynchronous. A later change to the same path must supersede
	// its earlier pairing timer, even when other paths are hashing concurrently.
	private async receiveWatchEvent(c: LocalChange): Promise<void> {
		const preceding = this.watchJobs.get(c.relPath) ?? Promise.resolve();
		const job = preceding.then(() => this.handleWatchEvent(c));
		this.watchJobs.set(c.relPath, job);
		try {
			await job;
		} finally {
			if (this.watchJobs.get(c.relPath) === job) this.watchJobs.delete(c.relPath);
		}
	}

	private noteSelfRemoved(relPath: string): void {
		this.selfRemovedAtMs.set(relPath.toLowerCase(), this.now());
	}

	private clearSelfRemoved(relPath: string): void {
		this.selfRemovedAtMs.delete(relPath.toLowerCase());
	}

	private consumeSelfRemoved(relPath: string): boolean {
		const key = relPath.toLowerCase();
		const at = this.selfRemovedAtMs.get(key);
		if (at === undefined) return false;
		this.selfRemovedAtMs.delete(key);
		return this.now() - at <= 10_000;
	}

	private async handleWatchEvent(c: LocalChange): Promise<void> {
		// The watcher also reports delete on an inconclusive stat. Don't let
		// that erase a pending create unless the file really disappeared.
		if (c.kind === 'delete' && this.failedWatchPaths.has(c.relPath)) {
			const current = await this.recheckWatchPath(c.relPath);
			if (!current) return;
			c = current;
		}
		this.failedWatchPaths.delete(c.relPath);
		this.pendingMoves.delete(c.relPath);
		if (this.isPathShieldedByRecovery(c.relPath)) {
			this.push(c);
			return;
		}
		if (c.kind === 'delete') {
			if (this.consumeSelfRemoved(c.relPath)) return;
			const mirror = await this.deps.index.findByPathCI(this.deps.spaceId, c.relPath);
			if (!mirror || mirror.diskSha256 == null || mirror.diskSize == null) {
				this.push(c);
				return;
			}
			this.holdForMove({
				kind: 'delete', relPath: c.relPath, nodeId: mirror.nodeId,
				sha256: mirror.diskSha256, size: mirror.diskSize,
				baseVersionId: mirror.baseVersionId, materializedOfVersion: mirror.materializedOfVersion,
			});
			return;
		}

		// External recreation at this path supersedes any prior self-move echo so
		// a subsequent genuine delete cannot consume the stale marker and vanish.
		this.clearSelfRemoved(c.relPath);

		let manifest: Manifest | null;
		try {
			manifest = await this.readManifestAtPath(c.relPath);
		} catch (err) {
			// Only lstat can confirm absence. Even ENOENT from the subsequent
			// open can be an editor replacing the file under us.
			if (!(err instanceof UnsafeMirrorPathError)) this.failedWatchPaths.add(c.relPath);
			return;
		}
		if (!manifest) return;
		const { contentSha256: sha256, size } = manifest;
		const existingMirror = await this.deps.index.findByPathCI(this.deps.spaceId, c.relPath);
		if (existingMirror?.relPath === c.relPath) {
			if (existingMirror.diskSha256 === sha256 && existingMirror.diskSize === size) {
				return;
			}
			this.push(c);
			return;
		}
		const candidates = await this.deps.index.findByContent(this.deps.spaceId, sha256, size);
		if (!candidates.length) {
			this.push(c);
			return;
		}
		const missing = [];
		for (const row of candidates) {
			if (await this.sourceMissing(row.relPath)) missing.push(row.nodeId);
		}
		if (missing.length !== 1) {
			this.push(c);
			return;
		}
		this.holdForMove({ kind: 'upsert', relPath: c.relPath, sha256, size, sourceId: missing[0] });
	}

	private async sourceMissing(relPath: string): Promise<boolean> {
		try {
			await fsp.lstat(this.absPath(relPath));
			return false;
		} catch (error) {
			return (error as NodeJS.ErrnoException).code === 'ENOENT';
		}
	}

	/** Wait for the complete set of matching observations. Assigning the first
	 * equal file would transfer the original node's identity to an arbitrary copy. */
	private holdForMove(event: MoveCandidate): void {
		this.pendingMoves.set(event.relPath, event);
		const key = `${event.sha256}:${event.size}`;
		const open = this.moveWindows.get(key);
		if (open) {
			open.seen.set(event.relPath, event);
			open.gen += 1;
			open.timer.refresh();
			return;
		}
		const seen = new Map([[event.relPath, event]]);
		const entry = { seen, gen: 0, timer: undefined as unknown as NodeJS.Timeout };
		entry.timer = setTimeout(() => {
			const firedGen = entry.gen;
			const job = this.settleMoveWindow(key, entry, firedGen);
			this.settling.add(job);
			void job.finally(() => this.settling.delete(job));
		}, this.deps.movePairMs ?? 5000);
		this.moveWindows.set(key, entry);
	}

	private async settleMoveWindow(
		key: string,
		entry: { seen: Map<string, MoveCandidate>; timer: NodeJS.Timeout; gen: number },
		expectedGen: number,
	): Promise<void> {
		const inFlight = [...this.watchJobs.values()];
		if (inFlight.length > 0) await Promise.allSettled(inFlight);
		if (this.moveWindows.get(key) !== entry || entry.gen !== expectedGen) return;
		this.moveWindows.delete(key);
		await this.finishMoves(entry.seen);
	}

	private async finishMoves(seen: Map<string, MoveCandidate>): Promise<void> {
		const current = () => [...seen.values()].filter(e => this.pendingMoves.get(e.relPath) === e);
		const snapshot = current();
		const removed = snapshot.find(e => e.kind === 'delete');
		const added = snapshot.find(e => e.kind === 'upsert');
		// An edit supersedes its path's observation but cannot erase historical
		// ambiguity and make the other copy the original node retroactively.
		const unique = seen.size === 2 && removed && added && removed.nodeId === added.sourceId;
		const stillMissing = unique && await this.sourceMissing(removed.relPath);
		const active = current();
		for (const event of active) this.pendingMoves.delete(event.relPath);
		if (stillMissing && active.length === 2) {
			await this.pairAsMoveOrRename(removed, added.relPath);
		} else {
			for (const { kind, relPath } of active) this.push({ kind, relPath });
		}
	}

	private async resolveParentId(relPath: string): Promise<number | null | undefined> {
		const parts = relPath.split('/');
		parts.pop();
		let parentId: number | null = null;
		for (const seg of parts) {
			const child = await this.deps.index.findChildByName(this.deps.spaceId, parentId, seg);
			if (!child) return undefined; // unknown parent -- caller falls back to a plain upsert
			parentId = child.nodeId;
		}
		return parentId;
	}

	private async pairAsMoveOrRename(oldRow: DeletedFile, newRelPath: string): Promise<void> {
		const oldDir = path.dirname(oldRow.relPath);
		const newDir = path.dirname(newRelPath);
		const oldName = path.basename(oldRow.relPath);
		const newName = path.basename(newRelPath);

		if (oldDir !== newDir) {
			const newParentId = await this.resolveParentId(newRelPath);
			if (newParentId === undefined) {
				this.push({ kind: 'delete', relPath: oldRow.relPath });
				this.push({ kind: 'upsert', relPath: newRelPath }); // unknown parent -- preserve both observations
				return;
			}
			await this.deps.index.enqueue(this.deps.spaceId, 'move', { nodeId: oldRow.nodeId, newParentId });
		}
		if (oldName !== newName) {
			await this.deps.index.enqueue(this.deps.spaceId, 'rename', { nodeId: oldRow.nodeId, newName });
		}

		const st = await fsp.stat(this.absPath(newRelPath)).catch(() => null);
		await this.deps.index.upsertMirror({
			nodeId: oldRow.nodeId,
			spaceId: this.deps.spaceId,
			relPath: newRelPath,
			diskSha256: oldRow.sha256,
			diskSize: oldRow.size,
			diskMtimeMs: st?.mtimeMs ?? null,
			baseVersionId: oldRow.baseVersionId,
			materializedOfVersion: oldRow.materializedOfVersion,
		});
	}

	// ── ContentStore: upload leg ──────────────────────────────────────────────

	private assertUploadMode(): void {
		if (this.aclMode !== 'acl') throw new Error('Missing or invalid Drive upload ACL mode');
	}

	private assertResolvedForUpload(relPath: string | null): void {
		if (relPath !== null ? this.isPathShieldedByRecovery(relPath) : this.hasPendingRecoveryBarrier) {
			throw new Error('Drive mirror recovery pending; refusing to read unresolved path');
		}
	}

	async readLocalManifest(nodeId: number): Promise<Manifest | null> {
		const relPath = await this.resolveDiskRelPath(nodeId);
		this.assertResolvedForUpload(relPath);
		if (!relPath) return null;
		return this.readManifestAtPath(relPath);
	}

	/** P4 Task 17: the path-keyed counterpart — a branch sibling has no
	 *  server node_id of its own (it shares the main file's), so a branch
	 *  upload addresses it by relPath directly (via dc_branch_mirror). */
	async readManifestAtPath(relPath: string): Promise<Manifest | null> {
		return (await this.hashIfPresent(this.absPath(relPath)))?.manifest ?? null;
	}

	private async hashIfPresent(abs: string): Promise<LocalFile | null> {
		// Only an absent entry can acknowledge a vanished upload. Once an entry
		// exists, even a failed open during an editor's save must be retried.
		const st = await fsp.lstat(abs).catch((err: NodeJS.ErrnoException) => {
			if (err.code === 'ENOENT') return null;
			throw mirrorIoError('Could not inspect local file', err);
		});
		if (!st) return null;
		if (!st.isFile()) throw new UnsafeMirrorPathError('Expected a regular local file');
		try {
			return { stat: st, manifest: await hashFile(abs) };
		} catch (err) {
			throw mirrorIoError('Could not verify local file contents', err);
		}
	}

	/** Reads each missing chunk's bytes straight from the node's current local
	 *  file and PUTs it. Re-derives ordinals via a fresh hash pass (the chunk
	 *  list handed in has already been filtered down from the full manifest, so
	 *  the original ordinal position isn't preserved) -- ponytail: an extra
	 *  re-hash per upload; thread ordinals through if this shows up hot. */
	async pushMissingChunks(nodeId: number, chunks: ChunkRef[]): Promise<void> {
		this.assertUploadMode();
		const relPath = await this.resolveDiskRelPath(nodeId);
		this.assertResolvedForUpload(relPath);
		if (!relPath) throw new Error(`pushMissingChunks: no relPath known for node ${nodeId}`);
		await this.pushMissingChunksAtPath(relPath, chunks);
	}

	/** P4 Task 17: the path-keyed counterpart (branch sibling uploads). */
	async pushMissingChunksAtPath(relPath: string, chunks: ChunkRef[]): Promise<void> {
		this.assertUploadMode();
		const abs = this.absPath(relPath);
		const manifest = await hashFile(abs);
		for (const want of chunks) {
			const ordinal = manifest.chunks.findIndex((c) => c.sha256 === want.sha256 && c.size === want.size);
			if (ordinal === -1) throw new Error(`pushMissingChunksAtPath: chunk ${want.sha256} not found in ${relPath}`);
			const bytes = await readChunk(abs, ordinal, want.size);
			this.assertUploadMode();
			await this.deps.http.pushChunk(this.deps.spaceId, want.sha256, bytes);
		}
	}

	/** P4 Task 17: unconditional delete for an orphan sibling path (a
	 *  merged/discarded branch's materialization). ponytail: no dirty-guard
	 *  here, unlike nodeId-keyed `remove()` -- see the interface doc. */
	async removeAtPath(relPath: string): Promise<void> {
		await fsp.rm(this.absPath(relPath), { force: true });
	}

	async hasChunk(sha256: string): Promise<boolean> {
		this.assertUploadMode();
		return this.deps.http.headChunk(this.deps.spaceId, sha256);
	}

	/** Spec §4.1 ContentStore members reserved for a bearer-token chunk-transfer
	 *  model this engine doesn't use (uploads go through pushMissingChunks,
	 *  downloads through putLocal/materializeVersion — see types.ts's doc on
	 *  MirrorContentStore.pushMissingChunks). Kept for interface conformance;
	 *  nothing in this codebase calls them. */
	async fetchChunk(_c: ChunkRef, _url: string, _bearer: string): Promise<void> {
		throw new Error('FolderMirror.fetchChunk: unused by this engine design (see putLocal/materializeVersion)');
	}
	async pushChunk(_c: ChunkRef, _url: string, _bearer: string): Promise<void> {
		throw new Error('FolderMirror.pushChunk: unused by this engine design (see pushMissingChunks)');
	}

	// ── ContentStore: download leg ────────────────────────────────────────────

	async putLocal(nodeId: number, plan: Manifest | DownloadPlan): Promise<void> {
		if (!('headVersionId' in plan)) {
			throw new Error('FolderMirror.putLocal: only DownloadPlan is supported — this engine never downloads via a Manifest');
		}
		checkDownloadPlan(plan.headVersionId, plan.size);
		this.deps.downloadSignal?.throwIfAborted();
		// Bug found via the Task 13 convergence suite: resolveCollision must
		// run ONLY the first time this node materializes at this path (an
		// untracked-local-file-shares-the-name arrival, rule 6). A node
		// already tracked in dc_mirror is receiving an ORDINARY content
		// update the engine already decided was safe to apply (echo/clean-
		// remote-ahead) — treating its own prior (now-stale) content as a
		// "foreign collision" every time renamed it aside on every update.
		const mirror = await this.deps.index.getMirror(nodeId);
		const relPath = mirror?.relPath ?? (await this.deps.index.relPath(nodeId));
		if (!relPath) throw new Error(`putLocal: no relPath known for node ${nodeId}`);

		if (this.isInvalidForPlatform(relPath)) {
			// Skip unsupported paths so one invalid name cannot block the sync batch.
			// A failed replacement must reject to keep the previous mirror version.
			await this.recordIssue('invalid-name', relPath, 'name is not valid on this platform — kept server-side only');
			return;
		}
		await this.deps.selection?.check(nodeId, relPath, plan);
		let current = await this.hashIfPresent(this.absPath(relPath));
		this.deps.downloadSignal?.throwIfAborted();
		if (current && current.manifest.contentSha256 === plan.contentSha256 && current.manifest.size === plan.size) return;
		if (current && !mirror) {
			await this.resolveCollision(relPath);
			current = null;
		} else if (current && current.manifest.contentSha256 !== mirror?.diskSha256) {
			// Also close the gap between the engine's dirty check and this snapshot.
			throw new Error('Cannot replace an unsynced local file');
		}
		this.clearSelfRemoved(relPath);
		await this.writeDownload(relPath, plan, current);
	}

	/** C2: materialize a specific NON-head version at an explicit sibling path
	 *  (an orphan local file with no server node_id of its own). */
	async materializeVersion(versionId: number, relPath: string, contentSha256: string, size: number): Promise<void> {
		if (this.deps.selection) throw new Error('Non-head version outside selected scope');
		checkDownloadPlan(versionId, size);
		// An open branch can refresh at the same path while its upload is retrying.
		const current = await this.hashIfPresent(this.absPath(relPath));
		if (current) {
			if (current.manifest.contentSha256 === contentSha256 && current.manifest.size === size) return;
			const branch = await this.deps.index.findBranchMirrorByPath(this.deps.spaceId, relPath);
			if (current.manifest.contentSha256 !== branch?.diskSha256) {
				throw new Error('Cannot replace an unsynced local sibling');
			}
		}
		await this.writeDownload(relPath, { contentSha256, size, headVersionId: versionId }, current);
	}

	private isInvalidForPlatform(relPath: string): boolean {
		try {
			this.absPath(relPath);
		} catch {
			return true;
		}
		if ((this.deps.platform ?? process.platform) !== 'win32') return false;
		const base = path.win32.basename(relPath);
		if (/[<>:"|?*\x00-\x1f]/.test(base)) return true;
		// ponytail: skip-don't-mangle -- per-platform escaping is a deferred upgrade
		return /^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(base);
	}

	/** Rule 6 (adoption/collision): identical content already at the
	 *  destination -> silent adopt, no transfer needed. Different content ->
	 *  the pre-existing file is moved aside (G4 dedupe) and flagged, never
	 *  clobbered. (Simplification: a materialized-but-unedited sibling landing
	 *  here would ideally replace silently per the plan's finer rule; this
	 *  always flags a mismatch instead — safer, slightly noisier.) */
	private async resolveCollision(relPath: string): Promise<void> {
		const dir = path.dirname(relPath);
		const base = path.basename(relPath);
		const siblingName = boundedDedupeName(base, (n) => this.existsCI(dir === '.' ? n : `${dir}/${n}`));
		const siblingRel = dir === '.' ? siblingName : `${dir}/${siblingName}`;
		if ((await this.moveLocalExclusive(relPath, siblingRel)) !== 'moved') {
			throw new Error('Could not preserve the existing local file');
		}
		await this.recordIssue('name-collision', relPath, `kept the existing local file as ${siblingName}`);
	}

	/** Streams `plan`'s bytes into `.setjoin-tmp-dl-<versionId>` IN THE
	 *  DESTINATION DIRECTORY, chunk by chunk, then exclusively links onto the
	 *  final path. A crash mid-loop leaves only the temp file (never the
	 *  destination); re-running resumes from the temp file's current size
	 *  (C16: no per-chunk verification on the download leg -- the whole-file
	 *  sha after assembly is the sole authority). */
	private async writeDownload(relPath: string, plan: DownloadPlan, expected: LocalFile | null): Promise<void> {
		const signal = this.deps.downloadSignal;
		signal?.throwIfAborted();
		const abs = this.absPath(relPath);
		await fsp.mkdir(path.dirname(abs), { recursive: true });
		const tmp = path.join(path.dirname(abs), `.setjoin-tmp-dl-${plan.headVersionId}`);

		let offset = 0;
		try {
			offset = (await fsp.stat(tmp)).size;
		} catch {
			/* fresh download */
		}
		if (offset > plan.size) offset = 0; // stale/corrupt partial -- restart clean

		const fh = await fsp.open(tmp, offset > 0 ? 'r+' : 'w');
		try {
			while (offset < plan.size) {
				const end = Math.min(offset + CHUNK_SIZE, plan.size) - 1;
				const length = end - offset + 1;
				const bytes = await this.deps.http.contentRange(plan.headVersionId, offset, end, plan.size, signal);
				signal?.throwIfAborted();
				if (bytes.byteLength !== length) throw new Error('Invalid Drive range length');
				try {
					const { bytesWritten } = this.deps.writeRangeFn
						? await this.deps.writeRangeFn(fh, bytes, offset)
						: await fh.write(bytes, 0, length, offset);
					if (bytesWritten !== length) throw new Error('Incomplete Drive range write');
				} catch (err) {
					// The staging size is the next pass's resume offset. Keep only
					// complete ranges when the disk accepted a prefix of this one.
					await fh.truncate(offset);
					throw err;
				}
				offset = end + 1;
			}
		} finally {
			await fh.close();
		}

		signal?.throwIfAborted();
		const manifest = await hashFile(tmp);
		signal?.throwIfAborted();
		if (manifest.contentSha256 !== plan.contentSha256 || manifest.size !== plan.size) {
			await fsp.unlink(tmp).catch(() => {});
			throw new Error(`putLocal: whole-file sha mismatch for ${relPath}`);
		}
		// Prove hard-link support before capture. Retire the resumable name
		// before publication so a future resume can't write through a live
		// file. The existing staging sweep cleans up after a crash.
		const stageId = randomUUID();
		const ready = path.join(path.dirname(abs), `.setjoin-tmp-cp-${stageId}`);
		this.activeMoveIds.add(stageId);
		try {
			await fsp.link(tmp, ready);
		} catch (err) {
			this.activeMoveIds.delete(stageId);
			await fsp.unlink(tmp).catch(() => {});
			throw mirrorIoError('Could not stage download for exclusive publication', err);
		}
		try {
			signal?.throwIfAborted();
			await fsp.unlink(tmp);
			await this.publishDownload(ready, relPath, expected, manifest.contentSha256);
		} finally {
			await fsp.unlink(ready).catch(() => {});
			this.activeMoveIds.delete(stageId);
		}
	}

	/** Capture an existing destination under the move journal before testing
	 *  its bytes. A save before capture is restored on mismatch. A save after
	 *  capture wins the exclusive link and rollback preserves both files. */
	private async publishDownload(ready: string, relPath: string, expected: LocalFile | null, downloadSha256: string): Promise<void> {
		const link = this.deps.linkFn ?? fsp.link;
		const lstat = this.deps.lstatFn ?? ((file: string) => fsp.lstat(file));
		const staged = await fsp.lstat(ready);
		const conflict = new Error('Local file changed during download');
		// A writer can keep editing the original inode through an open handle,
		// both while we hash the capture and while we publish the new link.
		const captureChanged = async (capture: string, before: fs.Stats): Promise<boolean> => {
			const current = await lstat(capture);
			return !sameFile(before, current) || before.ctimeMs !== current.ctimeMs;
		};
		const publish = async (capture?: string): Promise<void> => {
			const previous = capture ? await this.hashIfPresent(capture) : null;
			if (
				expected &&
				(!previous || !sameFile(expected.stat, previous.stat)
					|| expected.manifest.contentSha256 !== previous.manifest.contentSha256)
			) {
				throw conflict;
			}
			if (capture && previous && (await captureChanged(capture, previous.stat))) throw conflict;
			try {
				await link(ready, this.absPath(relPath));
			} catch (err) {
				if ((err as NodeJS.ErrnoException).code === 'EEXIST') throw conflict;
				throw err;
			}
			const published = await fsp.lstat(this.absPath(relPath));
			if (!sameFile(staged, published)) throw conflict;
			if (capture && previous && (await captureChanged(capture, previous.stat))) {
				// Free the original path for the edited capture. Journal a second
				// rename so a racing save is restored if it replaced our link.
				await this.captureAndPlace(relPath, relPath, published.nlink, true, null, async (tmp) => {
					// An in-place save can retain the staged inode, size and mtime.
					// Restore the capture unless it still contains the download.
					try {
						const before = await fsp.lstat(tmp);
						if (sameFile(staged, before)
							&& (await hashFile(tmp)).contentSha256 === downloadSha256
							&& !(await captureChanged(tmp, before))) return;
					} catch {
						// Verification failed. Preserve both files as for a racing save.
					}
					throw conflict;
				});
				throw conflict;
			}
		};
		const maxAttempts = this.deps.renameMaxAttempts ?? 5;
		for (let attempt = 1; ; attempt++) {
			try {
				if (expected) {
					const current = await fsp.lstat(this.absPath(relPath)).catch((err: NodeJS.ErrnoException) => {
						if (err.code === 'ENOENT') throw conflict;
						throw err;
					});
					if (!sameFile(expected.stat, current)) throw conflict;
					const result = await this.captureAndPlace(relPath, relPath, expected.stat.nlink, true, null, publish);
					if (result !== 'moved') throw conflict;
				} else {
					await publish();
				}
				return;
			} catch (err) {
				if (err === conflict || (err instanceof MirrorMoveError && err.cause === conflict)) {
					await this.recordIssue('unsynced-local-edit', relPath, conflict.message);
					throw conflict;
				}
				if (err instanceof MirrorMoveError || !this.isBusyErrno((err as NodeJS.ErrnoException).code)) {
					throw mirrorIoError('Could not publish download', err);
				}
				if (attempt >= maxAttempts) {
					const failure = mirrorIoError(`Could not replace the local file after ${maxAttempts} attempts`, err);
					// The resolved destination may use a different spelling of the root.
					await this.recordIssue('locked-file', relPath, failure.message);
					throw failure;
				}
				await new Promise((r) => setTimeout(r, this.deps.renameRetryMs ?? 50));
			}
		}
	}

	// ── ContentStore: the three FS verbs ──────────────────────────────────────

	async remove(nodeId: number): Promise<void> {
		const mirror = await this.deps.index.getMirror(nodeId);
		if (!mirror) return;
		const abs = this.absPath(mirror.relPath);
		const fresh = await this.hashIfPresent(abs);
		if (!fresh) return;
		if (fresh.manifest.contentSha256 !== mirror.diskSha256) {
			await this.recordIssue('unsynced-local-edit', mirror.relPath, 'kept a local edit instead of deleting');
			return;
		}
		await fsp.rm(abs, { force: true });
	}

	private isBusyErrno(code: string | undefined): boolean {
		return code === 'EBUSY' || code === 'EPERM' || code === 'EACCES' || code === 'EAGAIN';
	}

	/** ACL revocation is deliberately different from an ordinary remote
	 *  delete: dirty or pending bytes move under the watcher-ignored
	 *  `.setjoin-quarantine` directory and are never uploaded. Clean bytes are
	 *  removed. A busy/locked file is reported so the engine does not advance
	 *  the access cursor and retries on the next pass. */
	async revoke(nodeId: number, forceQuarantine: boolean): Promise<RevocationOutcome> {
		const mirror = await this.deps.index.getMirror(nodeId);
		if (!mirror) return 'absent';
		let dirty = forceQuarantine;
		try {
			const fresh = await hashFile(this.absPath(mirror.relPath));
			dirty ||= mirror.diskSha256 == null || fresh.contentSha256 !== mirror.diskSha256;
		} catch (err) {
			if (err instanceof UnsafeMirrorPathError) throw err;
			const code = (err as NodeJS.ErrnoException).code;
			if (code === 'ENOENT') return 'absent';
			if (this.isBusyErrno(code)) {
				await this.recordIssue('revocation-busy', mirror.relPath, 'close the file so revoked local content can be removed');
				return 'busy';
			}
			throw err;
		}
		return this.revokeRelPath(mirror.relPath, dirty);
	}

	async revokePath(relPath: string, forceQuarantine: boolean): Promise<RevocationOutcome> {
		return this.revokeRelPath(relPath, forceQuarantine);
	}

	private async revokeRelPath(relPath: string, quarantine: boolean): Promise<RevocationOutcome> {
		const abs = this.absPath(relPath);
		try {
			await fsp.lstat(abs);
		} catch (err) {
			const code = (err as NodeJS.ErrnoException).code;
			if (code === 'ENOENT') return 'absent';
			if (this.isBusyErrno(code)) {
				await this.recordIssue('revocation-busy', relPath, 'close the file so revoked local content can be removed');
				return 'busy';
			}
			throw err;
		}
		try {
			if (!quarantine) {
				if (this.deps.removeFn) await this.deps.removeFn(abs);
				else await fsp.rm(abs, { force: true });
				return 'purged';
			}
			await this.moveIntoQuarantine(abs, relPath);
			return 'quarantined';
		} catch (err) {
			const code = (err as NodeJS.ErrnoException).code;
			if (code === 'ENOENT') return 'absent';
			if (this.isBusyErrno(code)) {
				await this.recordIssue('revocation-busy', relPath, 'close the file so revoked local content can be removed');
				return 'busy';
			}
			throw err;
		}
	}

	async hasLocalFile(relPath: string): Promise<boolean> {
		try {
			const st = await fsp.lstat(this.absPath(relPath));
			return st.isFile();
		} catch (err) {
			if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false;
			throw err;
		}
	}

	private findEntryCI(relPath: string): string | null {
		const abs = this.absPath(relPath);
		const dirAbs = path.dirname(abs);
		const baseLower = path.basename(abs).toLowerCase();
		let entries: string[];
		try {
			entries = fs.readdirSync(dirAbs);
		} catch {
			return null;
		}
		const match = entries.find((e) => e.toLowerCase() === baseLower);
		if (!match) return null;
		const parentRel = path.dirname(relPath);
		return parentRel === '.' ? match : `${parentRel}/${match}`;
	}

	private static readonly HARDLINK_UNSUPPORTED_CODES = new Set(['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS']);

	private async copyFdChunks(srcFh: fsp.FileHandle, dstFh: fsp.FileHandle): Promise<void> {
		const buf = Buffer.allocUnsafe(64 * 1024);
		let offset = 0;
		for (;;) {
			const { bytesRead } = await srcFh.read(buf, 0, buf.length, offset);
			if (bytesRead === 0) break;
			let written = 0;
			while (written < bytesRead) {
				const res = await dstFh.write(buf, written, bytesRead - written);
				written += res.bytesWritten;
			}
			offset += bytesRead;
		}
	}

	private async pickQuarantineRelPath(logicalRelPath: string, withUuidSuffix = false): Promise<string> {
		const quarantineDir = this.absPath('.setjoin-quarantine');
		await fsp.mkdir(quarantineDir, { recursive: true, mode: 0o700 });
		const base = path.basename(logicalRelPath);
		const stamp = withUuidSuffix ? `${Date.now()}-${randomUUID().slice(0, 8)}` : `${Date.now()}`;
		let candidate = boundedPrefixName(`${stamp}-`, base);
		let ordinal = 1;
		while (fs.existsSync(path.join(quarantineDir, candidate))) {
			candidate = boundedPrefixName(`${stamp}-${ordinal++}-`, base);
		}
		return `.setjoin-quarantine/${candidate}`;
	}

	private async moveIntoQuarantine(
		sourceAbs: string,
		logicalRelPath: string,
		withUuidSuffix = false,
		predeterminedRelPath?: string,
		onBeforePublish?: (qRel: string) => Promise<void>,
	): Promise<string> {
		const renameFn = this.deps.renameFn ?? ((a: string, b: string) => fsp.rename(a, b));
		const linkFn = this.deps.linkFn ?? ((a: string, b: string) => fsp.link(a, b));
		const srcBase = path.basename(sourceAbs);
		const isPrivateCapture = srcBase.startsWith('.setjoin-tmp-mv-') || srcBase.startsWith('.setjoin-tmp-revoke-');
		let revokeId: string | null = null;
		let copySourceAbs = sourceAbs;
		if (!isPrivateCapture) {
			revokeId = randomUUID();
			this.activeMoveIds.add(revokeId);
			copySourceAbs = path.join(path.dirname(sourceAbs), `.setjoin-tmp-revoke-${revokeId}`);
			try {
				await renameFn(sourceAbs, copySourceAbs);
			} catch (capErr) {
				this.activeMoveIds.delete(revokeId);
				throw capErr;
			}
		}
		try {
			const quarantineDir = this.absPath('.setjoin-quarantine');
			await fsp.mkdir(quarantineDir, { recursive: true, mode: 0o700 });
			const validPredetermined =
				predeterminedRelPath && this.isValidQuarantineRelPath(predeterminedRelPath) ? predeterminedRelPath : undefined;
			let destRel = validPredetermined ?? (await this.pickQuarantineRelPath(logicalRelPath, withUuidSuffix));
			let persistedDestRel: string | undefined = validPredetermined;
			let destAbs = this.absPath(destRel);
			if (validPredetermined) {
				const existingDest = await fsp.lstat(destAbs).catch(() => null);
				if (existingDest?.isFile()) {
					const matched = await this.sameQuarantineContent(copySourceAbs, destAbs).catch(() => false);
					if (matched) {
						if (isPrivateCapture || revokeId !== null) {
							await fsp.unlink(copySourceAbs).catch((e: NodeJS.ErrnoException) => {
								if (e.code !== 'ENOENT') throw e;
							});
						}
						if (revokeId !== null) {
							await this.deps.index.deleteMoveJournal(this.deps.spaceId, this.deps.root, revokeId).catch(() => {});
						}
						return destRel;
					}
					// Unrelated occupant exists at predeterminedRelPath — pick a fresh slot instead of overwriting it.
					destRel = await this.pickQuarantineRelPath(logicalRelPath, true);
					destAbs = this.absPath(destRel);
				} else if (existingDest) {
					destRel = await this.pickQuarantineRelPath(logicalRelPath, true);
					destAbs = this.absPath(destRel);
				}
			}
			const notifyDestination = async (qRel: string): Promise<void> => {
				if (persistedDestRel === qRel) return;
				if (onBeforePublish) {
					await onBeforePublish(qRel);
				} else if (revokeId !== null) {
					const payload = JSON.stringify({
						kind: 'revoke',
						captureRelPath: this.relOf(copySourceAbs),
						quarantineRelPath: qRel,
					});
					await this.deps.index.saveMoveJournal(this.deps.spaceId, this.deps.root, revokeId, payload);
				}
				persistedDestRel = qRel;
			};
			await notifyDestination(destRel);

			let published = false;
			let fallbackMode: 'none' | 'staged-copy' | 'direct-wx' = 'none';

			// Phase A: Same-mount kernel-atomic exclusive hardlink (never overwrites a concurrent occupant).
			for (let attempt = 0; attempt < 10 && !published; attempt++) {
				try {
					await linkFn(copySourceAbs, destAbs);
					published = true;
					break;
				} catch (pubErr) {
					const code = (pubErr as NodeJS.ErrnoException).code;
					if (code === 'EEXIST') {
						destRel = await this.pickQuarantineRelPath(logicalRelPath, true);
						destAbs = this.absPath(destRel);
						await notifyDestination(destRel);
						continue;
					}
					if (code === 'EXDEV' || code === 'EMLINK') {
						fallbackMode = 'staged-copy';
						break;
					}
					if (code && FolderMirror.HARDLINK_UNSUPPORTED_CODES.has(code)) {
						fallbackMode = 'direct-wx';
						break;
					}
					throw pubErr;
				}
			}

			// Phase B: Cross-mount EXDEV/EMLINK staged copy in .setjoin-quarantine + exclusive hardlink.
			if (!published && fallbackMode === 'staged-copy') {
				const qId = randomUUID();
				this.activeQuarantineIds.add(qId);
				const stagingAbs = path.join(quarantineDir, `.setjoin-tmp-q-${qId}`);
				let srcFh: fsp.FileHandle | null = null;
				let dstFh: fsp.FileHandle | null = null;
				try {
					srcFh = await fsp.open(copySourceAbs, 'r');
					const srcMode = (await srcFh.stat()).mode & 0o777;
					dstFh = await fsp.open(stagingAbs, 'wx', srcMode);
					await this.copyFdChunks(srcFh, dstFh);
					await dstFh.chmod(srcMode).catch(() => {});
					await dstFh.close();
					dstFh = null;
					await srcFh.close();
					srcFh = null;
					for (let attempt = 0; attempt < 10 && !published; attempt++) {
						try {
							await linkFn(stagingAbs, destAbs);
							published = true;
							await fsp.unlink(stagingAbs).catch(() => {});
							break;
						} catch (pubErr) {
							const code = (pubErr as NodeJS.ErrnoException).code;
							if (code === 'EEXIST') {
								destRel = await this.pickQuarantineRelPath(logicalRelPath, true);
								destAbs = this.absPath(destRel);
								await notifyDestination(destRel);
								continue;
							}
							if (code && FolderMirror.HARDLINK_UNSUPPORTED_CODES.has(code)) {
								fallbackMode = 'direct-wx';
								break;
							}
							throw pubErr;
						}
					}
				} finally {
					await dstFh?.close().catch(() => {});
					await srcFh?.close().catch(() => {});
					if (!published) {
						await fsp.unlink(stagingAbs).catch(() => {});
					}
					this.activeQuarantineIds.delete(qId);
				}
			}

			// Phase C: Filesystems without hardlinks (FAT32/exFAT/ENOTSUP): O_CREAT|O_EXCL ('wx') write directly, never rename overwrite.
			if (!published && fallbackMode === 'direct-wx') {
				const lstatFn = this.deps.lstatFn ?? ((p: string) => fsp.lstat(p));
				const srcFh = await fsp.open(copySourceAbs, 'r');
				try {
					const srcMode = (await srcFh.stat()).mode & 0o777;
					for (let attempt = 0; attempt < 10; attempt++) {
						let outFh: fsp.FileHandle | undefined;
						try {
							outFh = await fsp.open(destAbs, 'wx', srcMode);
						} catch (openErr) {
							if ((openErr as NodeJS.ErrnoException).code !== 'EEXIST') throw openErr;
						}

						if (outFh) {
							let createdSt: fs.Stats;
							try {
								createdSt = await outFh.stat();
								await this.copyFdChunks(srcFh, outFh);
								await outFh.chmod(srcMode).catch(() => {});
							} catch (copyErr) {
								await outFh.close().catch(() => {});
								// A pathname unlink could remove a concurrent replacement, even after a matching lstat.
								throw copyErr;
							}
							await outFh.close();

							const currentSt = await lstatFn(destAbs).catch((err: NodeJS.ErrnoException) => {
								if (err.code === 'ENOENT') return undefined;
								throw err;
							});
							if (currentSt && currentSt.dev === createdSt.dev && currentSt.ino === createdSt.ino) {
								published = true;
								break;
							}
						}

						if (attempt < 9) {
							destRel = await this.pickQuarantineRelPath(logicalRelPath, true);
							destAbs = this.absPath(destRel);
							await notifyDestination(destRel);
						}
					}
				} finally {
					await srcFh.close().catch(() => {});
				}
			}

			if (!published) throw new Error(`could not place quarantine file ${destRel}`);
			try {
				await fsp.unlink(copySourceAbs);
			} catch (unlinkErr) {
				if ((unlinkErr as NodeJS.ErrnoException).code !== 'ENOENT') throw unlinkErr;
			}
			if (revokeId !== null) {
				await this.deps.index.deleteMoveJournal(this.deps.spaceId, this.deps.root, revokeId).catch(() => {});
			}
			return destRel;
		} finally {
			if (revokeId !== null) this.activeMoveIds.delete(revokeId);
		}
	}

	private async placeExclusive(
		srcAbs: string,
		destAbs: string,
		destRelPath?: string,
		onStaged?: (info: { destRelPath: string; destTmpRel: string; dev: number; ino: number }) => Promise<void>,
	): Promise<'ok' | 'source-missing' | 'dest-exists'> {
		const linkFn = this.deps.linkFn ?? ((a: string, b: string) => fsp.link(a, b));
		const isSourceMissing = async (): Promise<boolean> => {
			try {
				await fsp.lstat(srcAbs);
				return false;
			} catch (statErr) {
				return (statErr as NodeJS.ErrnoException).code === 'ENOENT';
			}
		};
		try {
			await linkFn(srcAbs, destAbs);
			return 'ok';
		} catch (err) {
			const code = (err as NodeJS.ErrnoException).code;
			if (code === 'EEXIST') return 'dest-exists';
			if (code === 'ENOENT') {
				if (await isSourceMissing()) return 'source-missing';
				throw err;
			}
			// EXDEV (cross-device) and EMLINK (source inode hit LINK_MAX) are resolved by
			// staging into a fresh temp inode in dest's directory and hardlinking onto destAbs,
			// so ENOSPC/copy interruption never leaves partial bytes at destAbs. Hardlink-refusal
			// codes (EPERM/ENOTSUP/EOPNOTSUPP/ENOSYS) rethrow untouched.
			if (code !== 'EXDEV' && code !== 'EMLINK') throw err;
		}
		const destTmp = path.join(path.dirname(destAbs), `.setjoin-tmp-cp-${randomUUID()}`);
		let srcFh: fsp.FileHandle;
		try {
			srcFh = await fsp.open(srcAbs, 'r');
		} catch (err) {
			if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 'source-missing';
			throw err;
		}
		let tmpFh: fsp.FileHandle | null = null;
		let keepPinned = false;
		try {
			const srcMode = (await srcFh.stat()).mode & 0o777;
			tmpFh = await fsp.open(destTmp, 'wx', srcMode);
			await this.copyFdChunks(srcFh, tmpFh);
			await tmpFh.chmod(srcMode).catch(() => {});
			await tmpFh.close();
			tmpFh = null;
			if (onStaged && destRelPath !== undefined) {
				const st = await fsp.lstat(destTmp);
				await onStaged({ destRelPath, destTmpRel: this.relOf(destTmp), dev: st.dev, ino: st.ino });
				// Caller owns unlinking destTmp after unlinkTmp/metaAbs cleanup if linkFn succeeds
				// (so crashing between linkFn and unlinkTmp keeps destTmp pinned on disk).
				keepPinned = true;
			}
			try {
				await linkFn(destTmp, destAbs);
				return 'ok';
			} catch (err) {
				keepPinned = false;
				const code = (err as NodeJS.ErrnoException).code;
				if (code === 'EEXIST') return 'dest-exists';
				if (code === 'ENOENT') {
					if (await isSourceMissing()) return 'source-missing';
					throw err;
				}
				throw err;
			}
		} finally {
			await tmpFh?.close().catch(() => {});
			await srcFh.close().catch(() => {});
			if (!keepPinned) {
				await fsp.unlink(destTmp).catch(() => {});
			}
		}
	}

	async moveLocalExclusive(
		oldRelPath: string,
		newRelPath: string,
	): Promise<ExclusiveMoveOutcome> {
		return this.moveLocalExclusiveInternal(oldRelPath, newRelPath, true, null);
	}

	private async moveLocalExclusiveInternal(
		oldRelPath: string,
		newRelPath: string,
		recordQuarantineIssue: boolean,
		inboundNodeId: number | null,
		allowCaseOnlySameInode = false,
	): Promise<ExclusiveMoveOutcome> {
		const oldAbs = this.absPath(oldRelPath);
		const newAbs = this.absPath(newRelPath);
		let st: fs.Stats;
		try {
			st = await fsp.lstat(oldAbs);
		} catch (err) {
			if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 'source-missing';
			throw err;
		}
		if (!st.isFile()) return 'source-missing';
		const isCiAlias = allowCaseOnlySameInode && oldRelPath !== newRelPath && !this.hasExactEntry(newRelPath);
		if (oldRelPath.toLowerCase() === newRelPath.toLowerCase()) {
			const destSt = await fsp.lstat(newAbs).catch(() => null);
			if (destSt && destSt.dev === st.dev && destSt.ino === st.ino) {
				if (!isCiAlias) {
					return 'dest-exists';
				}
			}
		} else if (this.existsCI(newRelPath)) {
			return 'dest-exists';
		}

		return this.captureAndPlace(oldRelPath, newRelPath, st.nlink, recordQuarantineIssue, inboundNodeId);
	}

	// Journal moves, download replacements and their rollback. When onCaptured
	// resolves we unlink the capture. If it throws, restoreTmp preserves the file.
	private async captureAndPlace(
		oldRelPath: string,
		newRelPath: string,
		capturedNlink: number,
		recordQuarantineIssue: boolean,
		inboundNodeId: number | null,
		onCaptured?: (capture: string) => Promise<void>,
	): Promise<ExclusiveMoveOutcome> {
		const oldAbs = this.absPath(oldRelPath);
		const newAbs = this.absPath(newRelPath);
		const moveId = randomUUID();
		const tmpAbs = path.join(path.dirname(oldAbs), `.setjoin-tmp-mv-${moveId}`);
		const captureRelPath = this.relOf(tmpAbs);
		const rootMetaAbs = path.join(this.deps.root, `.setjoin-tmp-meta-${moveId}.json`);
		const localMetaAbs = path.join(path.dirname(oldAbs), `.setjoin-tmp-meta-${moveId}.json`);
		let metaAbs = rootMetaAbs;
		const renameFn = this.deps.renameFn ?? ((a: string, b: string) => fsp.rename(a, b));
		const writeFileFn = this.deps.writeFileFn ?? ((p: string, d: string, opts?: fs.WriteFileOptions) => fsp.writeFile(p, d, opts));
		this.activeMoveIds.add(moveId);
		let keepMeta = false;
		let isRollingBack = false;
		let quarantineRelPath: string | null = null;
		const attemptedRelPaths: string[] = [newRelPath, oldRelPath];
		const stagedTargets: Array<{ destRelPath: string; destTmpRel: string; dev: number; ino: number }> = [];
		let requireDbJournal = false;
		const recordAttempt = async (rel: string): Promise<void> => {
			if (!attemptedRelPaths.includes(rel)) {
				attemptedRelPaths.push(rel);
				await this.writeMoveMetaAtomic(metaAbs, moveId, oldRelPath, newRelPath, attemptedRelPaths, stagedTargets, inboundNodeId, null, capturedNlink, isRollingBack, captureRelPath, quarantineRelPath, requireDbJournal);
			}
		};
		const recordStagedTarget = async (info: { destRelPath: string; destTmpRel: string; dev: number; ino: number }): Promise<void> => {
			stagedTargets.push(info);
			await this.writeMoveMetaAtomic(metaAbs, moveId, oldRelPath, newRelPath, attemptedRelPaths, stagedTargets, inboundNodeId, null, capturedNlink, isRollingBack, captureRelPath, quarantineRelPath, requireDbJournal);
		};
		try {
			const initialMetaJson = this.serializeMoveJournal({
				oldRelPath,
				newRelPath,
				attemptedRelPaths,
				stagedTargets,
				inboundNodeId,
				capturedNlink,
				captureRelPath,
			});
			try {
				await writeFileFn(metaAbs, initialMetaJson, { flag: 'wx', mode: 0o600 });
			} catch (metaErr) {
				const code = (metaErr as NodeJS.ErrnoException).code;
				if ((code === 'EACCES' || code === 'EPERM' || code === 'EROFS') && localMetaAbs !== rootMetaAbs) {
					metaAbs = localMetaAbs;
					await writeFileFn(metaAbs, initialMetaJson, { flag: 'wx', mode: 0o600 });
				} else {
					throw metaErr;
				}
			}
			requireDbJournal = metaAbs !== rootMetaAbs;
			try {
				await this.deps.index.saveMoveJournal(this.deps.spaceId, this.deps.root, moveId, initialMetaJson);
			} catch (dbErr) {
				if (requireDbJournal) throw dbErr;
			}
			this.noteSelfRemoved(oldRelPath);
			try {
				await renameFn(oldAbs, tmpAbs);
			} catch (err) {
				this.clearSelfRemoved(oldRelPath);
				if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 'source-missing';
				throw err;
			}

			const tmpRel = this.relOf(tmpAbs);
			const unlinkTmp = async (): Promise<void> => {
				try {
					await fsp.unlink(tmpAbs);
				} catch (e) {
					if ((e as NodeJS.ErrnoException).code !== 'ENOENT') {
						keepMeta = true;
						throw e;
					}
				}
			};
			const quarantineTmp = async (reason: string): Promise<RestoreOutcome> => {
				try {
					const qRel = await this.moveIntoQuarantine(
						tmpAbs,
						oldRelPath,
						true,
						quarantineRelPath ?? undefined,
						async (nextQRel) => {
							quarantineRelPath = nextQRel;
							await this.writeMoveMetaAtomic(
								metaAbs, moveId, oldRelPath, newRelPath, attemptedRelPaths, stagedTargets, inboundNodeId, null, capturedNlink, isRollingBack, captureRelPath, quarantineRelPath, requireDbJournal,
							);
						},
					);
					if (recordQuarantineIssue) {
						await this.recordIssue('transfer-failed', oldRelPath, `${reason}; preserved local file in ${qRel}`);
					}
					return { kind: 'quarantined', relPath: qRel };
				} catch {
					keepMeta = true;
					if (recordQuarantineIssue) {
						await this.recordIssue('transfer-failed', oldRelPath, `${reason}; bytes preserved in ${path.basename(tmpAbs)}`);
					}
					return { kind: 'preserved-temp', relPath: tmpRel };
				}
			};
			const restoreTmp = async (): Promise<RestoreOutcome> => {
				isRollingBack = true;
				await this.writeMoveMetaAtomic(metaAbs, moveId, oldRelPath, newRelPath, attemptedRelPaths, stagedTargets, inboundNodeId, null, capturedNlink, true, captureRelPath, quarantineRelPath, requireDbJournal).catch(() => {});
				let back: 'ok' | 'source-missing' | 'dest-exists';
				try {
					back = await this.placeExclusive(tmpAbs, oldAbs, oldRelPath, recordStagedTarget);
				} catch {
					return await quarantineTmp('could not restore original path atomically');
				}
				if (back === 'ok') {
					await unlinkTmp();
					this.clearSelfRemoved(oldRelPath);
					return { kind: 'restored-original' };
				}
				if (back === 'source-missing') {
					return { kind: 'source-missing' };
				}
				if (back === 'dest-exists') {
					const dir = path.dirname(oldRelPath);
					const base = path.basename(oldRelPath);
					const tried = new Set<string>();
					for (let i = 0; i < 20; i++) {
						const sib = boundedDedupeName(
							base,
							(n) => tried.has(n.toLowerCase()) || this.existsCI(dir === '.' ? n : `${dir}/${n}`),
						);
						const sibRel = dir === '.' ? sib : `${dir}/${sib}`;
						const sibAbs = this.absPath(sibRel);
						let sibOutcome: 'ok' | 'source-missing' | 'dest-exists';
						try {
							await recordAttempt(sibRel);
							sibOutcome = await this.placeExclusive(tmpAbs, sibAbs, sibRel, recordStagedTarget);
						} catch {
							return await quarantineTmp('could not restore conflict sibling atomically');
						}
						if (sibOutcome === 'ok') {
							if (inboundNodeId !== null) {
								try {
									await this.writeMoveMetaAtomic(
										metaAbs, moveId, oldRelPath, newRelPath, attemptedRelPaths, stagedTargets, inboundNodeId, sibRel, capturedNlink, true, captureRelPath, quarantineRelPath, requireDbJournal,
									);
									await this.commitInboundMirrorPath(inboundNodeId, oldRelPath, sibRel);
									this.committedInboundRelsThisSession.add(sibRel.toLowerCase());
								} catch (commitErr) {
									keepMeta = true;
									this.unresolvedInboundRels.add(oldRelPath.toLowerCase());
									this.unresolvedInboundRels.add(sibRel.toLowerCase());
									throw commitErr;
								}
							}
							await unlinkTmp();
							await this.recordIssue('name-collision', oldRelPath, `kept local file as ${sib}`);
							return { kind: 'restored-sibling', relPath: sibRel };
						}
						if (sibOutcome === 'source-missing') {
							return { kind: 'source-missing' };
						}
						tried.add(sib.toLowerCase());
					}
				}
				return await quarantineTmp('could not restore local file');
			};

			let placed: 'ok' | 'source-missing' | 'dest-exists';
			try {
				if (onCaptured) {
					await onCaptured(tmpAbs);
					placed = 'ok';
				} else {
					await fsp.mkdir(path.dirname(newAbs), { recursive: true });
					placed = await this.placeExclusive(tmpAbs, newAbs, newRelPath, recordStagedTarget);
				}
			} catch (err) {
				const rollback = await restoreTmp();
				if (rollback.kind === 'source-missing') {
					return 'source-missing';
				}
				if (rollback.kind !== 'restored-original') {
					throw new MirrorMoveError(err, rollback);
				}
				throw err;
			}
			if (placed === 'dest-exists' || placed === 'source-missing') {
				const rollback = await restoreTmp();
				if (rollback.kind === 'source-missing') {
					return 'source-missing';
				}
				if (rollback.kind === 'quarantined' || rollback.kind === 'preserved-temp') {
					return { kind: 'quarantined', relPath: rollback.relPath };
				}
				if (rollback.kind === 'restored-sibling') {
					return { kind: 'dest-exists', preservedRelPath: rollback.relPath };
				}
				return placed;
			}

			if (inboundNodeId !== null) {
				try {
					await this.writeMoveMetaAtomic(
						metaAbs, moveId, oldRelPath, newRelPath, attemptedRelPaths, stagedTargets, inboundNodeId, newRelPath, capturedNlink, false, captureRelPath, quarantineRelPath, requireDbJournal,
					);
					await this.commitInboundMirrorPath(inboundNodeId, oldRelPath, newRelPath);
					this.committedInboundRelsThisSession.add(newRelPath.toLowerCase());
				} catch (indexErr) {
					keepMeta = true;
					this.unresolvedInboundRels.add(oldRelPath.toLowerCase());
					this.unresolvedInboundRels.add(newRelPath.toLowerCase());
					throw indexErr;
				}
			}
			await unlinkTmp();
			this.clearSelfRemoved(newRelPath);
			return 'moved';
		} finally {
			if (!keepMeta) {
				await fsp.unlink(metaAbs).catch(() => {});
				await this.deps.index.deleteMoveJournal(this.deps.spaceId, this.deps.root, moveId).catch(() => {});
				for (const t of stagedTargets) {
					await this.unlinkVerifiedStagedTarget(t);
				}
			}
			this.activeMoveIds.delete(moveId);
		}
	}

	/** `nodeId` isn't needed (the move is a pure path->path FS rename; the
	 *  engine already updated the index) — kept in the signature only because
	 *  `MirrorContentStore` declares it. Handles both files and folders, and
	 *  never silently overwrites a distinct local file (including case-variants)
	 *  occupying `newRelPath`. */
	async moveLocal(nodeId: number, oldRelPath: string, newRelPath: string): Promise<'moved' | 'blocked' | 'source-missing'> {
		const oldAbs = this.absPath(oldRelPath);
		const newAbs = this.absPath(newRelPath);
		let oldSt: fs.Stats;
		try {
			oldSt = await fsp.lstat(oldAbs);
		} catch (err) {
			if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 'source-missing';
			throw err;
		}
		if (oldRelPath === newRelPath) return 'moved';
		// On mounts without atomic no-replace hardlinks (FAT32/exFAT/SMB), never fall back
		// to an racy existsCI+rename over a user-visible path that could clobber a concurrent
		// save. Preserve the captured file in quarantine, record its path, and return cleanly.
		const moveExclusiveForInbound = async (
			fromRel: string,
			toRel: string,
			trackedNodeId: number | null,
		): Promise<ExclusiveMoveOutcome> => {
			try {
				const allowCaseOnly = trackedNodeId !== null && fromRel.toLowerCase() === toRel.toLowerCase();
				return await this.moveLocalExclusiveInternal(fromRel, toRel, false, trackedNodeId, allowCaseOnly);
			} catch (err) {
				const code = (err as NodeJS.ErrnoException).code;
				if (code && FolderMirror.HARDLINK_UNSUPPORTED_CODES.has(code) && err instanceof MirrorMoveError) {
					if (err.rollback.kind === 'quarantined' || err.rollback.kind === 'preserved-temp') {
						await this.recordIssue('transfer-failed', fromRel, `cannot move ${fromRel} to ${toRel} without hardlink support; preserved local file in ${err.rollback.relPath}`);
						return { kind: 'quarantined', relPath: err.rollback.relPath };
					}
					if (err.rollback.kind === 'restored-sibling') {
						await this.recordIssue('transfer-failed', fromRel, `cannot move ${fromRel} to ${toRel} without hardlink support; kept local file as ${path.basename(err.rollback.relPath)}`);
						return { kind: 'quarantined', relPath: err.rollback.relPath };
					}
				}
				throw err;
			}
		};
		const dir = path.dirname(newRelPath);
		const tried = new Set<string>();
		const preserveOccupant = async (): Promise<boolean> => {
			const occupantRel = this.findEntryCI(newRelPath);
			if (!occupantRel) return true;
			const occupantAbs = this.absPath(occupantRel);
			const newSt = await fsp.lstat(occupantAbs).catch(() => null);
			if (!newSt) return true;
			if (occupantRel.toLowerCase() === oldRelPath.toLowerCase() && newSt.dev === oldSt.dev && newSt.ino === oldSt.ino) return true; // same-name case-only rename on CI FS
			if (!newSt.isFile()) {
				await this.recordIssue('name-collision', newRelPath, 'kept the existing local entry at destination');
				return false;
			}
			const occupantBase = path.basename(occupantRel);
			for (let attempt = 0; attempt < 20; attempt++) {
				const siblingName = boundedDedupeName(
					occupantBase,
					(n) => tried.has(n.toLowerCase()) || this.existsCI(dir === '.' ? n : `${dir}/${n}`),
				);
				const siblingRel = dir === '.' ? siblingName : `${dir}/${siblingName}`;
				const outcome = await moveExclusiveForInbound(occupantRel, siblingRel, null);
				if (outcome === 'moved') {
					await this.recordIssue('name-collision', newRelPath, `kept the existing local file as ${siblingName}`);
					return true;
				}
				if (typeof outcome === 'object' && outcome.kind === 'dest-exists') {
					await this.recordIssue('name-collision', newRelPath, `kept the existing local file as ${path.basename(outcome.preservedRelPath)}`);
					return true;
				}
				if (typeof outcome === 'object' && outcome.kind === 'quarantined') {
					await this.recordIssue('name-collision', newRelPath, `kept the existing local file in ${outcome.relPath}`);
					return true;
				}
				if (outcome === 'source-missing') return true;
				tried.add(siblingName.toLowerCase());
			}
			await this.recordIssue('name-collision', newRelPath, 'kept the existing local file; could not preserve aside');
			return false;
		};

		if (!(await preserveOccupant())) return 'blocked';
		await fsp.mkdir(path.dirname(newAbs), { recursive: true });
		if (oldSt.isFile()) {
			let curOldRel = oldRelPath;
			for (let attempt = 0; attempt < 5; attempt++) {
				const moved = await moveExclusiveForInbound(curOldRel, newRelPath, nodeId);
				if (moved === 'moved' || moved === 'source-missing') return moved;
				if (typeof moved === 'object' && moved.kind === 'quarantined') {
					if (curOldRel !== oldRelPath) {
						await this.recordIssue('transfer-failed', oldRelPath, `could not place moved file; preserved local file in ${moved.relPath}`);
					}
					return 'blocked';
				}
				if (typeof moved === 'object' && moved.kind === 'dest-exists') {
					curOldRel = moved.preservedRelPath;
				}
				if (!(await preserveOccupant())) return 'blocked';
			}
			await this.recordIssue('name-collision', newRelPath, 'kept the existing local file; destination remained busy');
			return 'blocked';
		}
		// Pure Node.js fs.promises.rename calls POSIX rename(2) without RENAME_NOREPLACE,
		// so we never create an empty mkdir(newAbs) sentinel (which would leave a self-blocking
		// orphan on crash and still be replaceable by POSIX rename). preserveOccupant() rejects
		// pre-existing directories; rename(2) atomically rejects concurrent files (ENOTDIR) and
		// non-empty directories (ENOTEMPTY/EEXIST), guaranteeing zero user file data loss.
		const dirRenameFn = this.deps.renameFn ?? ((a: string, b: string) => fsp.rename(a, b));
		const isWindows = (this.deps.platform ?? process.platform) === 'win32';
		for (let attempt = 0; attempt < 5; attempt++) {
			this.noteSelfRemoved(oldRelPath);
			try {
				await dirRenameFn(oldAbs, newAbs);
				this.clearSelfRemoved(newRelPath);
				return 'moved';
			} catch (err) {
				this.clearSelfRemoved(oldRelPath);
				const code = (err as NodeJS.ErrnoException).code;
				if (code === 'ENOTEMPTY' || code === 'EEXIST') {
					await this.recordIssue('name-collision', newRelPath, 'kept the existing local entry at destination');
					return 'blocked';
				}
				if (code === 'ENOTDIR' || (isWindows && (code === 'EPERM' || code === 'EACCES'))) {
					if (!this.findEntryCI(newRelPath)) throw err;
					if (!(await preserveOccupant())) return 'blocked';
					continue;
				}
				if (code === 'ENOENT') {
					try {
						await fsp.lstat(oldAbs);
					} catch (statErr) {
						if ((statErr as NodeJS.ErrnoException).code === 'ENOENT') return 'source-missing';
					}
				}
				throw err;
			}
		}
		await this.recordIssue('name-collision', newRelPath, 'kept the existing local entry; destination remained busy');
		return 'blocked';
	}

	async renameToSibling(nodeId: number, siblingName: string): Promise<void> {
		const relPath = await this.resolveDiskRelPath(nodeId);
		if (!relPath) return;
		const dir = path.dirname(relPath);
		const newRel = dir === '.' ? siblingName : `${dir}/${siblingName}`;
		await fsp.rename(this.absPath(relPath), this.absPath(newRel));
	}

	existsCI(relPath: string): boolean {
		const abs = this.absPath(relPath);
		const dir = path.dirname(abs);
		const base = path.basename(abs).toLowerCase();
		let entries: string[];
		try {
			entries = fs.readdirSync(dir);
		} catch {
			return false;
		}
		return entries.some((e) => e.toLowerCase() === base);
	}

	private hasExactEntry(relPath: string): boolean {
		const abs = this.absPath(relPath);
		try {
			return fs.readdirSync(path.dirname(abs)).includes(path.basename(abs));
		} catch {
			return false;
		}
	}

	// ── spec conformance (unused by this engine, see localChanges' doc) ──────

	/** Spec §4.1 member -- no caller in this codebase drives it: SyncEngine
	 *  intake is wired directly from the watcher/scanLocal callback via
	 *  MirrorService (Task 10), not through this iterable. Drains whatever is
	 *  currently queued and completes (a real long-lived generator is unneeded
	 *  work for an interface member nothing here consumes). */
	async *localChanges(): AsyncIterable<LocalChange> {
		const held: LocalChange[] = [];
		try {
			while (this.queue.length > 0) {
				const change = this.queue.shift() as LocalChange;
				if (this.isPathShieldedByRecovery(change.relPath)) {
					held.push(change);
					continue;
				}
				yield change;
			}
		} finally {
			if (held.length > 0) this.queue = held.concat(this.queue);
		}
	}

	/** Test/service hook: pull whatever local changes have accumulated (from
	 *  the watcher and/or scanLocal) since the last drain. */
	deferLocalChange(change: LocalChange): void {
		if (this.stoppedPaths) return;
		this.deferredChanges.set(change.relPath, change);
		const timer = setTimeout(() => {
			this.deferredTimers.delete(timer);
			const pending = this.deferredChanges.get(change.relPath);
			if (pending && !this.stoppedPaths) {
				this.deferredChanges.delete(change.relPath);
				this.push(pending);
			}
		}, 100);
		timer.unref?.();
		this.deferredTimers.add(timer);
	}

	drainLocalChanges(): LocalChange[] {
		const out = this.queue;
		this.queue = [];
		return out;
	}

	/** Leave unacknowledged observations available for a later pass or shutdown.
	 *  Re-checks queued delete observations against disk so a self-move echo whose
	 *  path was already repopulated by inbound sync never trashes the remote node. */
	async consumeLocalChanges(intake: (change: LocalChange) => Promise<void>): Promise<LocalChange[]> {
		// Retry each failed observation at most once per pass through normal
		// pairing and echo suppression. A newer event supersedes the retry.
		for (const relPath of [...this.failedWatchPaths]) {
			if (this.failedWatchPaths.has(relPath) && !this.watchJobs.has(relPath)) {
				await this.receiveWatchEvent({ kind: 'upsert', relPath });
			}
		}
		const batch = this.drainLocalChanges();
		const accepted: LocalChange[] = [];
		const held: LocalChange[] = [];
		let applied = 0;
		try {
			for (const change of batch) {
				if (this.isPathShieldedByRecovery(change.relPath)) {
					held.push(change);
					applied++;
					continue;
				}
				if (change.kind === 'delete') {
					const current = await this.changeOnDisk(change.relPath).catch((err: unknown) => {
						if (err instanceof UnsafeMirrorPathError) return null;
						throw err;
					});
					if (current && current.kind !== 'delete') {
						applied++;
						continue;
					}
				} else if (change.kind === 'upsert') {
					const existingMirror = await this.deps.index.findByPathCI(this.deps.spaceId, change.relPath);
					if (existingMirror?.relPath === change.relPath && existingMirror.diskSha256 != null) {
						const fresh = await hashFile(this.absPath(change.relPath)).catch(() => null);
						if (fresh && fresh.contentSha256 === existingMirror.diskSha256 && fresh.size === existingMirror.diskSize) {
							applied++;
							continue;
						}
					}
				}
				await intake(change);
				accepted.push(change);
				applied++;
			}
		} catch (err) {
			this.queue = held.concat(batch.slice(applied), this.queue);
			throw err;
		}
		if (held.length > 0) this.queue = held.concat(this.queue);
		return accepted;
	}

	// ── lifecycle: startup reconcile + full re-verify ────────────────────────

	// A stopped watcher provides no move pair. Only remember the absence of
	// previously indexed heads here. No untracked bytes are read before ACL cleanup.
	async rememberMissingHeads(resident: ReadonlyMap<number, PlannedDownload>): Promise<void> {
		for (const row of resident.values()) {
			this.deps.downloadSignal?.throwIfAborted();
			if (row.spaceId !== String(this.deps.spaceId) || !row.headVersionId || !row.contentSha256
				|| !Number.isSafeInteger(row.bytes) || row.bytes < 0) continue;
			if (await this.sourceMissing(row.relPath)) this.missingHeads.set(row.nodeId, row);
		}
	}

	hasMissingHeads(): boolean {
		return this.missingHeads.size > 0;
	}

	// Called only after Windows root policy admits this head. Keep the engine
	// from treating a deferred file as a completed download or updating its base.
	deferMissingHead(meta: NodeMeta, relPath: string): boolean {
		const row = this.missingHeads.get(meta.nodeId);
		return !!row && meta.spaceId === this.deps.spaceId && row.relPath === relPath && row.headVersionId === meta.headVersionId
			&& row.contentSha256 === meta.contentSha256 && row.bytes === meta.sizeBytes;
	}

	/** Returns true if a deferred download needs a normal visibility pass.
	 * Matching bytes can suggest a rename, never identify its destination. */
	async reviewMissingHeads(excludes: readonly string[], guard: () => void): Promise<boolean> {
		const selection = this.deps.selection;
		if (!selection) return false;
		const excluded = excludes.map(prefix => windowsPathKey('C:/' + prefix));
		const inScope = (relPath: string) => {
			const key = windowsPathKey('C:/' + relPath);
			return !!key && !excluded.some(prefix => prefix && (key === prefix || key.startsWith(prefix + '\\')));
		};
		const verify = async (row: PlannedDownload) => {
			guard();
			await selection.check(row.nodeId, row.relPath, {
				headVersionId: row.headVersionId, size: row.bytes, contentSha256: row.contentSha256,
			});
			guard();
		};
		const admitted: PlannedDownload[] = [];
		for (const row of this.missingHeads.values()) {
			guard();
			const mirror = await this.deps.index.getMirror(row.nodeId);
			if (mirror?.spaceId !== this.deps.spaceId || mirror.relPath !== row.relPath
				|| mirror.baseVersionId !== row.headVersionId || mirror.diskSha256 !== row.contentSha256
				|| mirror.diskSize !== row.bytes || !inScope(row.relPath)) continue;
			const meta = await this.deps.index.getNode(row.nodeId);
			if (!meta || meta.deletedAt || !this.deferMissingHead(meta, row.relPath)
				|| !selection.includes(meta, row.relPath)) continue;
			await verify(row);
			admitted.push(row);
		}
		const sizes = new Set(admitted.map(row => row.bytes));
		const matches = new Map(admitted.map(row => [row.contentSha256, new Set<string>()]));
		if (admitted.length) {
			await this.walkDisk(async (relPath) => {
				guard();
				const abs = this.absPath(relPath);
				const before = await fsp.lstat(abs);
				if (!before.isFile() || before.nlink !== 1 || !sizes.has(before.size)) return;
				if (await this.deps.index.findByPathCI(this.deps.spaceId, relPath)
					|| await this.deps.index.findBranchMirrorByPath(this.deps.spaceId, relPath)) return;
				guard();
				const manifest = await hashFile(abs);
				const after = await fsp.lstat(this.absPath(relPath));
				if (!sameFile(before, after) || before.ctimeMs !== after.ctimeMs) {
					throw new Error('Local file changed during rename review');
				}
				matches.get(manifest.contentSha256)?.add(relPath.toLowerCase());
			}, (relPath) => inScope(relPath) && !this.isPathShieldedByRecovery(relPath));
		}

		const held = new Map<number, PlannedDownload>();
		const heldPaths = new Set<string>();
		for (const row of admitted) {
			const alternatives = matches.get(row.contentSha256);
			if (!alternatives?.size) continue;
			await verify(row);
			if ((await this.changeOnDisk(row.relPath))?.kind !== 'delete') continue;
			held.set(row.nodeId, row);
			heldPaths.add(row.relPath.toLowerCase());
			for (const alternative of alternatives) heldPaths.add(alternative);
		}
		guard();
		if (held.size) {
			const detail = 'Possible offline rename. The original is missing and matching local content exists. Review before restoring.';
			await this.deps.index.transaction(async () => {
				const issues = await this.deps.index.issues(this.deps.spaceId);
				for (const { relPath } of held.values()) {
					guard();
					if (!issues.some(i => i.code === 'unsynced-local-edit' && i.relPath === relPath && i.detail === detail)) {
						await this.recordIssue('unsynced-local-edit', relPath, detail);
					}
				}
				guard();
			});
		}
		this.missingHeads = held;
		this.heldReplayPaths = heldPaths;
		return held.size < admitted.length;
	}

	private async walkDisk(
		cb: (relPath: string, abs: string) => Promise<void>,
		reviewPath?: (relPath: string) => boolean,
	): Promise<void> {
		const readdirFn = this.deps.readdirFn ?? ((d: string) => fsp.readdir(d, { withFileTypes: true }));
		const walk = async (dir: string, prefix: string): Promise<void> => {
			let entries: fs.Dirent[];
			try {
				entries = await readdirFn(dir);
			} catch (error) {
				if (reviewPath) throw error;
				return;
			}
			for (const e of entries) {
				if (isIgnoredMirrorName(e.name)) continue;
				const rel = prefix ? `${prefix}/${e.name}` : e.name;
				if (reviewPath && (!isSafeWindowsSegment(e.name) || !reviewPath(rel))) continue;
				const abs = path.join(dir, e.name);
				if (e.isDirectory()) {
					await walk(abs, rel);
					continue;
				}
				await cb(rel, abs);
			}
		};
		await walk(this.deps.root, '');
	}

	/** `force=false` (scanLocal, startup reconcile): a file whose (size, mtime)
	 *  match the index is skipped -- no re-hash (the mtime-untrust rule gates
	 *  re-hashing, never cross-wire comparison). `force=true` (verify(), the
	 *  full re-hash pass wired to the bridge's `resync`): always re-hashes,
	 *  the escape hatch for a mtime-preserving edit. */
	private async scanOrVerify(force: boolean): Promise<void> {
		await this.recoverInterruptedMoves((relPath) => {
			this.push({ kind: 'upsert', relPath });
		});
		await this.walkDisk(async (relPath, abs) => {
			const st = await fsp.lstat(abs).catch(() => null);
			if (!st) return;
			if (this.isPathShieldedByRecovery(relPath)) return;
			if (st.isSymbolicLink()) {
				await this.recordIssue('symlink', relPath, 'symlinks are not synced');
				return;
			}
			const mirror = await this.deps.index.findByPathCI(this.deps.spaceId, relPath);
			if (!mirror) return; // untracked -- new-file discovery is the watcher's/engine's job, not scanLocal's
			if (!force && mirror.diskSize === st.size && mirror.diskMtimeMs === st.mtimeMs) return;
			const fresh = await hashFile(abs);
			if (fresh.contentSha256 === mirror.diskSha256) {
				await this.deps.index.upsertMirror({ ...mirror, diskSize: st.size, diskMtimeMs: st.mtimeMs });
				return;
			}
			this.push({ kind: 'upsert', relPath });
		});
	}

	async scanLocal(): Promise<void> {
		await this.scanOrVerify(false);
	}
	async verify(): Promise<void> {
		await this.scanOrVerify(true);
	}
}
