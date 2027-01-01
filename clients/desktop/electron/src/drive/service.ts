// service.ts — MirrorService: one FolderMirror + SyncEngine per selected
// space, sharing ONE SQLCipher 'drive' metadata store (schema.ts's dc_* tables
// are space_id-scoped, so one file serves every space on this device). Owns
// the auth story (C3/C14/C15 — see native/types.ts's DriveMirrorBridge doc):
// The SPA or the packaged Windows session mints a Drive-scoped bearer.
// Main renews it via POST /api/drive/native-token.
import { randomUUID } from 'node:crypto';
import * as fsp from 'node:fs/promises';
import * as path from 'node:path';
import { DriveApiError, DriveHttp } from '../../../../../webmail/src/lib/drive/sync/protocol.js';
import { applySchema, SqlMirrorIndex, type WatchScope } from '../../../../../webmail/src/lib/drive/sync/schema.js';
import { SyncEngine } from '../../../../../webmail/src/lib/drive/sync/engine.js';
import { isOfficeEditPath } from '../../../../../webmail/src/lib/drive/sync/names.js';
import type { DbLike, FetchLike, LocalChange, LockRow } from '../../../../../webmail/src/lib/drive/sync/types.js';
import type {
	DriveMirrorSpaceStatus,
	DriveMirrorStatus,
} from '../../../../../webmail/src/lib/native/types.js';
import { SyncCoordinator } from '../../../../../webmail/src/lib/sync/core/coordinator.js';
import type { ScopeRevokedEvent, StepOutcome, SyncStepContext } from '../../../../../webmail/src/lib/sync/core/types.js';
import {
	validateScopeRevoked,
	validateSyncWakeup,
} from '../../../../../webmail/src/lib/sync/core/validate.js';
import type { NativeBinding } from '../native.js';
import { appKeyDbFile } from '../handlers/db.js';
import {
	createRootMarker, ROOT_MARKER_FILE_NAME, rootDirectoryName, serializeRootMarker, type PlannedDownload,
} from '../../../../../webmail/src/lib/drive/sync/rootSelection.js';
import type { RootSession, WindowsRoots } from './windowsRoot.js';
import { FolderMirror, type FolderMirrorDeps } from './mirror.js';
import type { HandlerMap } from '../handlers/db.js';
import type { LocalOfficeApp, LocalOfficeAppId, LocalOfficeLauncher } from '../office/local.js';

// A Windows snapshot 404 needs a separate membership check before the
// shared engine can interpret it as an empty visibility set.
class MissingVisibilityError extends Error {}

type Membership = Awaited<ReturnType<DriveHttp['spaces']>>;

function validMembership(spaces: Membership, hosted = false): boolean {
	const modes = hosted ? ['acl', 'legacy', 'shadow'] : ['acl'];
	const ids = new Set<number>();
	return Array.isArray(spaces) && spaces.every((row) => {
		if (!row || typeof row !== 'object' || !Number.isSafeInteger(row.id) || row.id < 1 || ids.has(row.id) ||
			typeof row.name !== 'string' || !row.name.trim() || !['manager', 'editor', 'viewer'].includes(row.role) ||
			!['regular', 'secure', 'gxp'].includes(row.classification) || !modes.includes(row.aclMode) ||
			!Number.isSafeInteger(row.changeSeq) || row.changeSeq < 0 ||
			!Number.isSafeInteger(row.aclEpoch) || row.aclEpoch < 0) return false;
		ids.add(row.id);
		return true;
	});
}

// ── tray strings (main has no SPA i18n runtime) ──────────────────────────────

export const TRAY_STRINGS = {
	en: {
		syncing: 'Drive: syncing…',
		idle: 'Drive: up to date',
		paused: 'Drive: paused',
		error: 'Drive: sync issue',
		open: 'Open setjoin Drive folder',
		pause: 'Pause sync',
		resume: 'Resume sync',
		quit: 'Quit SetJoin',
	},
	de: {
		syncing: 'Drive: synchronisiert…',
		idle: 'Drive: aktuell',
		paused: 'Drive: pausiert',
		error: 'Drive: Sync-Problem',
		open: 'setjoin-Drive-Ordner öffnen',
		pause: 'Sync pausieren',
		resume: 'Sync fortsetzen',
		quit: 'SetJoin beenden',
	},
	zh: {
		syncing: 'Drive：正在同步…',
		idle: 'Drive：已是最新',
		paused: 'Drive：已暂停',
		error: 'Drive：同步问题',
		open: '打开 setjoin Drive 文件夹',
		pause: '暂停同步',
		resume: '继续同步',
		quit: '退出 SetJoin',
	},
} as const;
export type TrayLocale = keyof typeof TRAY_STRINGS;

export function normalizeLocale(locale: string): TrayLocale {
	const prefix = locale.slice(0, 2).toLowerCase();
	return prefix === 'de' || prefix === 'zh' ? (prefix as TrayLocale) : 'en';
}

// ── wiring surface ────────────────────────────────────────────────────────

export interface MirrorServiceDeps {
	windowsRoots?: WindowsRoots;
	serverOrigin?: string;
	native: NativeBinding;
	userDataDir: string;
	/** Raw, un-authenticated fetch (Node's global fetch / Electron's net.fetch).
	 *  MirrorService wraps it with the current bearer token per request. */
	fetchFn: FetchLike;
	mirrorBase: string;
	deviceLabel: string;
	locale: string;
	pollMs?: number;
	/** Safety-net poll interval while an active renderer wakeup bridge is connected (default 5 min). */
	safetyNetPollMs?: number;
	/** Per-space minimum interval (ms) between untrusted renderer wakeup hints (default 250ms). */
	wakeupMinIntervalMs?: number;
	/** Per-space minimum interval (ms) between untrusted renderer scope_revoked hints (default 500ms). */
	revokeMinIntervalMs?: number;
	/** Minimum interval (ms) between renderer disconnect-induced reconnect catch-ups (default 1000ms). */
	reconnectMinIntervalMs?: number;
	/** Retry interval (ms) for draining `'busy'` pending revocations after a revoked space detaches (default 5000ms). */
	busyRevocationRetryMs?: number;
	/** Renewal margin before the token's expiresAt (default 30 min). */
	renewMarginMs?: number;
	/** Synchronously update main's chunk-transfer owner after admission or invalidation. */
	onTokenChange?: (serverOrigin: string, token: string | null) => void;
	openPath: (p: string) => Promise<void> | void;
	localOffice?: LocalOfficeLauncher;
	officeSenderSignal?: () => AbortSignal;
	onStateChange?: (s: DriveMirrorStatus) => void;
	mirrorReaddirFn?: FolderMirrorDeps['readdirFn'];
}

interface SpaceRuntime {
	selection?: RootSession;
	spaceId: number;
	aclGeneration: number;
	awaitingMembership?: boolean;
	name: string;
	root: string;
	excludes: string[];
	mirror: FolderMirror;
	engine: SyncEngine;
	http: DriveHttp;
	state: DriveMirrorSpaceStatus['state'];
	lastSyncMs: number | null;
	lastPolledAtMs: number;
	verifyBeforeNextPass: boolean;
	reconcileOnNextPass: boolean;
	replayStoppedChanges: boolean;
	watchScope: WatchScope | null;
	manualResyncRequested: boolean;
	pendingFullRevocationVerify: ScopeRevokedEvent | null;
	unmanagedAclRiskAccepted: boolean;
}

interface SelectionEdit {
	expectedRevision: number;
	previous: MirrorSpaceConfig[];
}

interface BlockedSpace {
	spaceId: number;
	name: string;
	aclMode?: 'acl';
}

interface MirrorSpaceConfig {
	spaceId: number;
	excludes: string[];
	acceptUnmanagedAclRisk?: boolean;
}

/** LR-10-adjacent: the mirror's auto-soft-checkout re-fires at most once per
 *  node per this window (a human editor renews every 5 min; a mirror-detected
 *  office edit is coarser -- it only needs to keep presence roughly current,
 *  not race a save). */
const SOFT_LOCK_DEDUPE_MS = 10 * 60 * 1000;

function nativeDbLike(native: NativeBinding): DbLike {
	return {
		exec: async (sql, params = []) => native.dbExec('drive', sql, JSON.stringify(params)),
		query: async (sql, params = []) => JSON.parse(native.dbQuery('drive', sql, JSON.stringify(params))) as never,
	};
}

// Match officeFamily in office/local.ts. Auto-checkout has a separate policy.
const LOCAL_OFFICE_EXTENSIONS = new Set([
	'.doc', '.docx', '.odt', '.rtf', '.xls', '.xlsx', '.ods', '.csv', '.ppt', '.pptx', '.odp',
]);

async function hasLegacyIndex(db: DbLike): Promise<boolean> {
	for (const table of ['dc_meta', 'dc_nodes', 'dc_mirror', 'dc_outbound', 'dc_pending_revocations']) {
		if ((await db.query(`SELECT 1 FROM ${table} LIMIT 1`)).length) return true;
	}
	return false;
}

export class MirrorService {
	private index: SqlMirrorIndex | null = null;
	private vaultLocked = false;
	private token: string | null = null;
	private accountId: number | string | null = null;
	private tokenExpiresAt: number | null = null;
	private tokenGeneration = 0;
	private serverOrigin: string;
	private pendingSpaces: MirrorSpaceConfig[] = [];
	private selectionRevision = 0;
	private regularMembers?: Set<number>;
	private selectionScope?: { revision?: number; unavailable: Set<number>; members?: Set<number> };
	private applyingSelection?: Promise<Set<number> | undefined>;
	private handoffsInProgress = 0;
	private rootQueue = Promise.resolve();
	private spaces = new Map<number, SpaceRuntime>();
	private blockedSpaces = new Map<number, BlockedSpace>();
	// Status only. A confirmed detachment is distinct from waiting for a first token.
	private readonly detachedSelections = new Set<number>();
	private paused = false;
	/** Explicit running state independent of whether pollTimer is temporarily
	 *  slowed/suspended while renderer wakeup bridge is connected (#555). */
	private running = false;
	private readonly shutdown = new AbortController();
	private wakeupConnectedAll = false;
	private wakeupConnectedSpaces = new Set<number>();
	private pollTimer: ReturnType<typeof setInterval> | null = null;
	private activePollIntervalMs: number | null = null;
	/** Global concurrency = 1 serializes shared SQLCipher `drive` store transactions across spaces (#555). */
	private syncCoordinator = new SyncCoordinator({ maxGlobalConcurrency: 1 });
	private adapterUnsubs = new Map<number, () => void>();
	/** Untrusted renderer IPC rate-limiting & burst accounting (#555). */
	private lastWakeupAtMs = new Map<number, number>();
	private lastRevokeAtMs = new Map<string, number>();
	private lastReconnectAtMs = 0;
	private globalNudgeWindowStartMs = 0;
	private globalNudgeCount = 0;
	/** Detached revoked spaces that still have `'busy'` open files awaiting purge retry (#555 4d). */
	private busyRetryTimers = new Map<number, ReturnType<typeof setTimeout>>();
	/** LR-6: absolute paths this device has forced OS-read-only for a
	 *  hard-locked-by-another-user file. Idempotent chmod + the restore set
	 *  for stop() (a dead mirror must not strand read-only files). */
	private readOnlyApplied = new Set<string>();
	/** Task 16 auto-soft-checkout dedupe: nodeId -> last-fired wall-clock ms. */
	private lastSoftLockAtMs = new Map<number, number>();

	constructor(private deps: MirrorServiceDeps) {
		this.serverOrigin = deps.serverOrigin ?? '';
	}

	// ── bridge-facing API ──────────────────────────────────────────────────

	async configure(cfg: { serverOrigin: string; spaces: MirrorSpaceConfig[]; expectedRevision?: number }): Promise<void> {
		const scope = this.selectionScope;
		if (cfg.expectedRevision !== undefined &&
			(cfg.expectedRevision !== scope?.revision || cfg.expectedRevision !== this.selectionRevision ||
				(this.serverOrigin && (!this.regularMembers || !this.tokenExpiresAt || Date.now() >= this.tokenExpiresAt)))) {
			throw new Error('Drive selection changed');
		}
		if (scope && cfg.spaces.some(s => scope.unavailable.has(s.spaceId) ||
			(cfg.expectedRevision !== undefined && scope.members && !scope.members.has(s.spaceId)))) {
			throw new Error('Drive space unavailable');
		}
		const retained = this.pendingSpaces.filter(s => scope?.unavailable.has(s.spaceId))
			.map(s => ({ ...s, acceptUnmanagedAclRisk: false }));
		await this.applyConfiguration({ ...cfg, spaces: [...cfg.spaces, ...retained] });
	}

	private async applyConfiguration(
		cfg: { serverOrigin: string; spaces: MirrorSpaceConfig[]; expectedRevision?: number },
		paired?: { token: string; expiresAt: string; spaceId: number },
	): Promise<void> {
		this.shutdown.signal.throwIfAborted();
		if (this.serverOrigin && this.serverOrigin !== cfg.serverOrigin) {
			throw new Error('Drive origin changed');
		}
		if (this.applyingSelection || (!this.deps.windowsRoots && this.handoffsInProgress > 0)) {
			throw new Error('Drive configuration in progress');
		}
		const next = cfg.spaces.map(space => ({ ...space, excludes: [...space.excludes] }));
		const selected = new Map(next.map(space => [space.spaceId, space]));
		if (selected.size !== cfg.spaces.length) throw new Error('Duplicate Drive space');
		if (!paired && cfg.expectedRevision === undefined &&
			(next.some(s => s.excludes.length) || this.pendingSpaces.some(s => s.excludes.length))) {
			throw new Error('Drive selection revision required');
		}
		const expiry = paired ? this.checkBearerAndBindAccount(paired.token, paired.expiresAt) : null;
		this.serverOrigin = cfg.serverOrigin;
		const previous = this.pendingSpaces;
		this.pendingSpaces = next;
		// The SPA hands off a freshly minted Drive bearer immediately after
		// configure. Never open a new Windows root using a previous login.
		if (this.deps.windowsRoots) this.replaceToken(paired?.token ?? null, expiry);
		// Fence uploads and pending Office launches before any store or network wait.
		for (const [id, rt] of this.spaces) {
			if (selected.get(id)?.acceptUnmanagedAclRisk !== true) rt.mirror.aclMode = undefined;
		}
		try {
			const rechecking = !!this.token;
			const edit = cfg.expectedRevision !== undefined && rechecking && !this.deps.windowsRoots
				? { expectedRevision: cfg.expectedRevision, previous } : undefined;
			this.applyingSelection = this.refreshConfiguredSpaces(edit);
			const members = await this.applyingSelection;
			const scope = this.selectionScope;
			if (cfg.expectedRevision !== undefined &&
				(scope?.revision !== cfg.expectedRevision || (rechecking && !members))) {
				throw new Error('Drive selection changed');
			}
			if (paired && !this.spaces.has(paired.spaceId) && !this.blockedSpaces.has(paired.spaceId)) {
				throw new Error('Drive root unavailable');
			}
			for (const id of this.detachedSelections) {
				if (!selected.has(id) || (this.blockedSpaces.has(id) && selected.get(id)?.acceptUnmanagedAclRisk === false)) {
					this.detachedSelections.delete(id);
				}
			}
			this.selectionRevision++;
			if (scope && cfg.expectedRevision !== undefined) scope.revision = this.selectionRevision;
		} catch (error) {
			this.pendingSpaces = previous;
			for (const [id, rt] of this.spaces) {
				const saved = previous.find(space => space.spaceId === id);
				if (saved) rt.excludes = saved.excludes;
				if (saved?.acceptUnmanagedAclRisk !== true) rt.mirror.aclMode = undefined;
				else if (cfg.expectedRevision !== undefined && !this.deps.windowsRoots && !this.regularMembers) {
					if (rt.mirror.aclMode) rt.aclGeneration++;
					rt.mirror.aclMode = undefined;
					rt.awaitingMembership = true;
				}
			}
			throw error;
		} finally {
			this.applyingSelection = undefined;
		}
	}

	async addWindowsRoot(serverOrigin: string, token: string, expiresAt: string, spaceId: number): Promise<void> {
		if (!this.deps.windowsRoots || !Number.isSafeInteger(spaceId) || spaceId < 1) throw new Error('Invalid Drive space');
		if (!serverOrigin) throw new Error('Invalid Drive origin');
		if (this.spaces.has(spaceId) && this.serverOrigin === serverOrigin) {
			await this.refreshToken(token, expiresAt);
			return this.openRoot(spaceId);
		}
		await this.applyConfiguration({
			serverOrigin,
			spaces: [...this.pendingSpaces.filter((s) => s.spaceId !== spaceId),
				{ spaceId, excludes: this.pendingSpaces.find(s => s.spaceId === spaceId)?.excludes ?? [],
					acceptUnmanagedAclRisk: true }],
		}, { token, expiresAt, spaceId });
	}

	activeRoot(spaceId: number): string | undefined {
		return this.spaces.get(spaceId)?.root;
	}

	activeRoots(): string[] {
		return Array.from(this.spaces.values(), (rt) => rt.root);
	}

	private replaceToken(token: string | null, expiresAt: number | null): void {
		// A fresh handoff or renewal can return the same bearer bytes.
		this.tokenGeneration++;
		this.token = token;
		this.tokenExpiresAt = expiresAt;
		this.deps.onTokenChange?.(this.serverOrigin, token);
	}

	private checkAccount(token: string): void {
		const id = this.selfUserId(token);
		// An opaque bearer has no reusable account identity. Isolate it to
		// this one authenticated session and never persist the credential.
		if (!this.deps.windowsRoots && token && !token.includes('.') &&
			(this.accountId === null || (typeof this.accountId === 'string' && token === this.token))) {
			this.accountId ??= randomUUID();
			return;
		}
		if (!id || !Number.isSafeInteger(id) || id < 1 || (this.accountId !== null && id !== this.accountId)) {
			this.replaceToken(null, null);
			throw new Error('Drive account changed or unavailable');
		}
		this.accountId = id;
	}

	private checkBearerAndBindAccount(token: string, expiresAt: string): number {
		const expiry = Date.parse(expiresAt);
		if (!token || !(expiry > Date.now())) throw new Error('Invalid Drive bearer');
		this.checkAccount(token);
		return expiry;
	}

	async refreshToken(token: string, expiresAt: string): Promise<void> {
		await this.handoff(token, expiresAt);
	}

	private async handoff(token: string, expiresAt: string): Promise<Set<number> | undefined> {
		this.shutdown.signal.throwIfAborted();
		// Startup polling may precede configuration. The renderer sends a
		// fresh bearer after configure. Never attach an unbound one later.
		if (!this.serverOrigin) return;
		// The writer commits or rolls back its selection before a handoff can reconcile it.
		while (this.applyingSelection && !this.deps.windowsRoots) {
			await Promise.allSettled([this.applyingSelection]);
			this.shutdown.signal.throwIfAborted();
		}
		// Handoffs can supersede each other while an earlier watcher is stopping.
		this.handoffsInProgress++;
		try {
			const expiry = this.checkBearerAndBindAccount(token, expiresAt);
			this.replaceToken(token, expiry);
			return await this.refreshConfiguredSpaces();
		} finally {
			this.handoffsInProgress--;
		}
	}

	private async refreshConfiguredSpaces(edit?: SelectionEdit): Promise<Set<number> | undefined> {
		const generation = this.tokenGeneration;
		this.regularMembers = undefined;
		let members: Set<number> | undefined;
		if (await this.ensureReady(true)) {
			members = await this.reconcileSpaces(edit);
			this.startPollLoop();
		}
		// Reads queued before a newer handoff cannot publish its membership.
		if (!this.deps.windowsRoots && generation === this.tokenGeneration) this.regularMembers = members;
		// A locked store, a paused restart or deselecting the last space can
		// leave the tray without a subsequent sync pass to publish the change.
		if (!this.shutdown.signal.aborted) this.notify();
		return members;
	}

	async setPaused(paused: boolean): Promise<void> {
		this.paused = paused;
		this.notify();
	}

	async resync(spaceId?: number): Promise<void> {
		if (spaceId != null && !this.spaces.has(spaceId)) {
			throw new Error(`resync: unknown space ${spaceId}`);
		}
		const targets = spaceId != null ? [this.spaces.get(spaceId) as SpaceRuntime] : [...this.spaces.values()];
		// Route manual resync through SyncCoordinator so it respects single-flight
		// coalescing, shared-DB serialization, and revocation fencing (#555).
		for (const rt of targets) {
			rt.verifyBeforeNextPass = true;
			if (rt.mirror.hasMissingHeads()) rt.reconcileOnNextPass = true;
			rt.manualResyncRequested = true;
			this.syncCoordinator.trigger({ kind: 'space', id: String(rt.spaceId) }, { immediate: true });
		}
		await this.syncCoordinator.flush(spaceId != null ? { kind: 'space', id: String(spaceId) } : undefined);
	}

	async openRoot(spaceId: number): Promise<void> {
		const rt = this.spaces.get(spaceId);
		if (!rt) throw new Error('Drive root unavailable');
		await this.deps.openPath(rt.root);
	}

	async localOfficeChoices(): Promise<LocalOfficeApp[]> {
		return this.deps.localOffice?.available() ?? [];
	}

	async openLocalOffice(spaceId: number, nodeId: number, appId: LocalOfficeAppId): Promise<void> {
		const rt = this.spaces.get(spaceId);
		if (!rt || !this.index) throw new Error('office-local: space is not mirrored');
		const { token, tokenGeneration, serverOrigin } = this;
		const { aclGeneration } = rt;
		if (!token || this.vaultLocked) throw new Error('office-local: authorization is unavailable');
		const sender = this.deps.officeSenderSignal?.();
		const assertActive = () => {
			if (sender?.aborted || this.shutdown.signal.aborted || this.vaultLocked ||
				rt.mirror.aclMode !== 'acl' || rt.aclGeneration !== aclGeneration ||
				this.tokenExpiresAt === null || Date.now() >= this.tokenExpiresAt ||
				this.token !== token || this.tokenGeneration !== tokenGeneration ||
				this.serverOrigin !== serverOrigin || this.spaces.get(spaceId) !== rt ||
				rt.selection?.downloadRevoked?.(nodeId)) {
				throw new Error('office-local: mirror or session changed during open');
			}
		};
		const mirror = await this.index.getMirror(nodeId);
		if (!mirror || mirror.spaceId !== spaceId || mirror.materializedOfVersion !== null ||
			!LOCAL_OFFICE_EXTENSIONS.has(path.extname(mirror.relPath).toLowerCase())) {
			throw new Error('office-local: file is not an editable mirrored Office file');
		}
		const absolute = path.resolve(rt.root, mirror.relPath);
		const relative = path.relative(rt.root, absolute);
		if (relative === '' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
			throw new Error('office-local: resolved path escapes the mirror root');
		}
		const inspectFile = async () => {
			const file = await fsp.lstat(absolute).catch(() => null);
			if (!file?.isFile() || file.isSymbolicLink()) return null;
			const canonical = await fsp.realpath(absolute).catch(() => null);
			return canonical && path.relative(absolute, canonical) === '' ? file : null;
		};
		const stat = await inspectFile();
		if (!stat) throw new Error('office-local: path is not a regular file');
		assertActive();
		const auth = await this.fetch(
			`${serverOrigin}/api/drive/files/${nodeId}/office/local-open`,
			{
				method: 'POST',
				signal: sender,
				headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
				body: JSON.stringify({ appId, deviceId: this.deps.deviceLabel }),
			},
		);
		if (!auth.ok) throw new Error(`office-local: authorization failed (${auth.status})`);
		const approval: { accepted?: unknown; baseVersionId?: unknown } | null = await auth.json().catch(() => null);
		if (approval?.accepted !== true || typeof approval.baseVersionId !== 'number' ||
			!Number.isSafeInteger(approval.baseVersionId) || approval.baseVersionId < 1) {
			throw new Error('office-local: invalid authorization response');
		}
		if (approval.baseVersionId !== mirror.baseVersionId) {
			throw new Error('office-local: mirrored version is stale; sync before opening');
		}

		// Never refresh over a pending local edit. Check the file across both
		// authorization and hashing, then confirm sync still maps it to this base.
		const assertUnchanged = async () => {
			const now = await inspectFile();
			if (!now || now.dev !== stat.dev || now.ino !== stat.ino || now.size !== stat.size ||
				now.mtimeMs !== stat.mtimeMs || now.ctimeMs !== stat.ctimeMs) {
				throw new Error('office-local: file changed during open');
			}
		};
		await assertUnchanged();
		assertActive();
		const manifest = await rt.mirror.readManifestAtPath(mirror.relPath);
		if (!manifest || manifest.contentSha256 !== mirror.diskSha256 || manifest.size !== mirror.diskSize) {
			throw new Error('office-local: local content differs from the synced version');
		}
		assertActive();
		if (!this.deps.localOffice) throw new Error('office-local: launcher is unavailable');
		await this.deps.localOffice.open(appId, absolute, assertActive, async () => {
			assertActive();
			await assertUnchanged();
			const current = await this.index?.getMirror(nodeId);
			if (!current || current.spaceId !== spaceId || current.relPath !== mirror.relPath ||
				current.baseVersionId !== approval.baseVersionId || current.materializedOfVersion !== null ||
				current.diskSha256 !== manifest.contentSha256 || current.diskSize !== manifest.size) {
				throw new Error('office-local: mirror changed during open');
			}
		});
	}

	private async selectionStatus(auth: { token: string; expiresAt: string }): Promise<DriveMirrorStatus> {
		const revision = this.selectionRevision;
		const generation = this.tokenGeneration;
		const origin = this.serverOrigin;
		if (!origin) {
			if (!this.selfUserId(auth.token)) throw new Error('Drive account unavailable');
			this.checkBearerAndBindAccount(auth.token, auth.expiresAt);
		}
		const members = await this.handoff(auth.token, auth.expiresAt);
		const status = await this.status();
		// An overlapping write or revoked root can invalidate names and issue paths together.
		const withheld = (row: DriveMirrorSpaceStatus): DriveMirrorSpaceStatus => ({
			spaceId: row.spaceId, name: `space-${row.spaceId}`,
			state: row.state === 'vault-locked' ? row.state : 'policy-blocked',
			lastSyncMs: null, pendingUploads: 0, issues: 0, unmanagedAclRiskAccepted: false,
		});
		const unconfirmed = (): DriveMirrorStatus => ({ ...status, perSpace: status.perSpace.map(withheld), issues: [] });
		if (this.shutdown.signal.aborted || this.applyingSelection || revision !== this.selectionRevision ||
			origin !== this.serverOrigin || this.vaultLocked || !this.deps.native.vaultIsUnlocked() ||
			status.perSpace.length !== this.pendingSpaces.length) return unconfirmed();

		if (origin) {
			if (generation + 1 !== this.tokenGeneration || this.token !== auth.token || !this.tokenExpiresAt ||
				Date.now() >= this.tokenExpiresAt || !members || members !== this.regularMembers) return unconfirmed();
		} else if (generation !== this.tokenGeneration || this.pendingSpaces.length || Date.now() >= Date.parse(auth.expiresAt)) {
			return unconfirmed();
		}

		const configured = new Map(this.pendingSpaces.map(s => [s.spaceId, s]));
		const unavailable = new Set<number>();
		const perSpace: DriveMirrorSpaceStatus[] = [];
		const issues: DriveMirrorStatus['issues'] = [];
		let end = 0;
		for (const row of status.perSpace) {
			// Polls flatten issue slices in perSpace order. A root may detach after the poll.
			const start = end;
			end += row.issues;
			const cfg = configured.get(row.spaceId);
			if (!cfg || row.state === 'vault-locked') return unconfirmed();
			configured.delete(row.spaceId);
			if (!members?.has(row.spaceId) || this.detachedSelections.has(row.spaceId) ||
				(row.state === 'policy-blocked' && cfg.acceptUnmanagedAclRisk === true)) {
				unavailable.add(row.spaceId);
				perSpace.push({ ...withheld(row), selectionUnavailable: true });
				continue;
			}
			const needsSignIn = row.state === 'auth-expired' && !status.paused;
			if (row.aclMode !== 'acl' || needsSignIn) return unconfirmed();
			issues.push(...status.issues.slice(start, end));
			perSpace.push({ ...row, excludes: [...cfg.excludes] });
		}
		const previous = this.selectionScope;
		if (previous && (previous.revision === undefined || previous.unavailable.size !== unavailable.size ||
			[...previous.unavailable].some(id => !unavailable.has(id)))) {
			this.selectionRevision++;
		}
		this.selectionScope = { revision: this.selectionRevision, unavailable, members };
		return { ...status, perSpace, issues, selectionRevision: this.selectionRevision, selectionCount: this.pendingSpaces.length };
	}

	async status(auth?: { token: string; expiresAt: string }): Promise<DriveMirrorStatus> {
		if (auth) return this.selectionStatus(auth);
		if (this.vaultLocked) {
			return {
				running: false,
				paused: this.paused,
				perSpace: this.pendingSpaces.map((s) => ({
					spaceId: s.spaceId,
					name: `space-${s.spaceId}`,
					state: 'vault-locked' as const,
					lastSyncMs: null,
					pendingUploads: 0,
					issues: 0,
				})),
				issues: [],
			};
		}
		const perSpace: DriveMirrorSpaceStatus[] = [];
		const issues: DriveMirrorStatus['issues'] = [];
		const members = this.regularMembers;
		const activity = [];
		for (const rt of this.spaces.values()) {
			// Include retries in backoff. A sibling's backlog must not consume this space's limit.
			const pendingUploads = this.index
				? (await this.index.due(Number.MAX_SAFE_INTEGER, 10_000, rt.spaceId)).length
				: 0;
			const spaceIssues = this.index && members?.has(rt.spaceId) && rt.mirror.aclMode === 'acl'
				? await this.index.issues(rt.spaceId) : [];
			activity.push({ rt, pendingUploads, spaceIssues });
		}
		const current = members && members === this.regularMembers && this.token && this.tokenExpiresAt &&
			Date.now() < this.tokenExpiresAt && !this.vaultLocked &&
			activity.some(({ spaceIssues }) => spaceIssues.length > 0) && this.deps.native.vaultIsUnlocked();
		for (const { rt, pendingUploads, spaceIssues } of activity) {
			if (this.spaces.get(rt.spaceId) !== rt) continue;
			// A pass started before suspension can finish while a fresh membership check is pending.
			const state = rt.mirror.aclMode === 'acl' ? rt.state
				: rt.awaitingMembership ? 'auth-expired' : 'policy-blocked';
			const visible = current && rt.mirror.aclMode === 'acl' && state !== 'policy-blocked' ? spaceIssues : [];
			perSpace.push({
				spaceId: rt.spaceId,
				name: rt.name,
				state,
				lastSyncMs: rt.lastSyncMs,
				pendingUploads,
				issues: visible.length,
				aclMode: rt.mirror.aclMode,
				unmanagedAclRiskAccepted: rt.unmanagedAclRiskAccepted,
			});
			issues.push(...visible);
		}
		for (const blocked of this.blockedSpaces.values()) {
			perSpace.push({
				spaceId: blocked.spaceId,
				name: blocked.name,
				state: 'policy-blocked',
				lastSyncMs: null,
				pendingUploads: 0,
				issues: 0,
				aclMode: blocked.aclMode,
				unmanagedAclRiskAccepted: false,
			});
		}
		// Only an unresolved selection needs sign-in. Losing access to a single
		// space must not trigger another login for a valid session.
		for (const cfg of this.pendingSpaces) {
			if (this.spaces.has(cfg.spaceId) || this.blockedSpaces.has(cfg.spaceId)) continue;
			const detached = this.detachedSelections.has(cfg.spaceId);
			perSpace.push({
				spaceId: cfg.spaceId,
				name: `space-${cfg.spaceId}`,
				state: detached ? 'policy-blocked' : 'auth-expired',
				lastSyncMs: null,
				pendingUploads: 0,
				issues: 0,
				...(detached ? { aclMode: 'acl' as const, unmanagedAclRiskAccepted: false } : {}),
			});
		}
		return { running: this.running && !this.paused, paused: this.paused, perSpace, issues };
	}

	// ── wakeup bridge (untrusted renderer IPC hints, #555) ───────────────────

	private allowGlobalNudge(now: number): boolean {
		if (now - this.globalNudgeWindowStartMs >= 1_000) {
			this.globalNudgeWindowStartMs = now;
			this.globalNudgeCount = 0;
		}
		if (this.globalNudgeCount >= 32) return false;
		this.globalNudgeCount += 1;
		return true;
	}

	private isSpaceWakeupConnected(spaceId: number): boolean {
		return this.wakeupConnectedAll || this.wakeupConnectedSpaces.has(spaceId);
	}

	private allSpacesWakeupCovered(): boolean {
		if (this.spaces.size === 0) return false;
		if (this.wakeupConnectedAll) return true;
		for (const id of this.spaces.keys()) {
			if (!this.wakeupConnectedSpaces.has(id)) return false;
		}
		return true;
	}

	/**
	 * Marks whether an active renderer wakeup bridge is connected (globally when
	 * `spaceId` is omitted, or scoped to a single viewed space when `spaceId` is
	 * passed). Only spaces actively covered by a connected renderer WS slow to
	 * `safetyNetPollMs`; sibling mirrored spaces keep the 30s main-process poll.
	 * On disconnect / window close / render-process-gone, fast polling is restored
	 * immediately with rate-limited reconnect catch-up. `isRunning()` stays `true`.
	 */
	setWakeupConnected(connected: boolean, spaceId?: number): void {
		let changed = false;
		let disconnectedScope: number | null | 'all' = null;
		if (spaceId !== undefined) {
			if (connected) {
				const rt = this.spaces.get(spaceId);
				if (rt && !this.wakeupConnectedSpaces.has(spaceId)) {
					this.wakeupConnectedSpaces.add(spaceId);
					if (rt.lastPolledAtMs === 0) rt.lastPolledAtMs = Date.now();
					changed = true;
				}
			} else if (this.wakeupConnectedSpaces.delete(spaceId)) {
				changed = true;
				disconnectedScope = spaceId;
			}
		} else if (connected) {
			if (!this.wakeupConnectedAll) {
				this.wakeupConnectedAll = true;
				const now = Date.now();
				for (const rt of this.spaces.values()) {
					if (rt.lastPolledAtMs === 0) rt.lastPolledAtMs = now;
				}
				changed = true;
			}
		} else if (this.wakeupConnectedAll || this.wakeupConnectedSpaces.size > 0) {
			this.wakeupConnectedAll = false;
			this.wakeupConnectedSpaces.clear();
			changed = true;
			disconnectedScope = 'all';
		}

		if (!changed) return;
		if (this.running) {
			this.reschedulePollTimer();
			if (disconnectedScope !== null && !this.paused) {
				const now = Date.now();
				const minGap = this.deps.reconnectMinIntervalMs ?? 1_000;
				if (now - this.lastReconnectAtMs >= minGap) {
					this.lastReconnectAtMs = now;
					if (disconnectedScope === 'all') {
						this.syncCoordinator.handleReconnect();
					} else {
						this.syncCoordinator.trigger(
							{ kind: 'space', id: String(disconnectedScope) },
							{ immediate: true },
						);
					}
				}
			}
		}
	}

	isWakeupConnected(spaceId?: number): boolean {
		if (spaceId !== undefined) return this.isSpaceWakeupConnected(spaceId);
		return this.wakeupConnectedAll || this.wakeupConnectedSpaces.size > 0;
	}

	/**
	 * Untrusted renderer IPC wakeup nudge (#555): validated fail-closed via
	 * `core/validate.ts` and rate-limited per space + globally. Never trusts
	 * data payloads — solely nudges MirrorService to query the authenticated
	 * server using its own main-process bearer token.
	 */
	notifyWakeup(rawHint: unknown): boolean {
		if (this.paused || !this.running) return false;
		const wakeup = validateSyncWakeup(rawHint);
		if (wakeup?.scopeKind !== 'space') return false;
		const spaceId = Number(wakeup.scopeId);
		if (!Number.isSafeInteger(spaceId) || !this.spaces.has(spaceId)) return false;
		const now = Date.now();
		const minGap = this.deps.wakeupMinIntervalMs ?? 250;
		const last = this.lastWakeupAtMs.get(spaceId) ?? 0;
		if (now - last < minGap || !this.allowGlobalNudge(now)) return false;
		this.lastWakeupAtMs.set(spaceId, now);
		this.syncCoordinator.handleWakeup(wakeup);
		return true;
	}

	/**
	 * Untrusted renderer IPC scope_revoked nudge (#555): validated fail-closed
	 * and rate-limited. NEVER trusts renderer IPC as authority to delete mirrored
	 * files — always verifies access against the authenticated server using
	 * MirrorService's own main-process native token first, purging/detaching a
	 * full space ONLY if the server confirms access loss (HTTP 403/404 or space
	 * absent from `/spaces`).
	 */
	async notifyScopeRevoked(rawHint: unknown): Promise<boolean> {
		const evt = validateScopeRevoked(rawHint);
		if (evt?.scopeKind !== 'space') return false;
		const spaceId = Number(evt.scopeId);
		const rt = Number.isSafeInteger(spaceId) ? this.spaces.get(spaceId) : undefined;
		if (!rt) return false;
		const now = Date.now();
		const minGap = this.deps.revokeMinIntervalMs ?? 500;
		const rateKey = `${spaceId}:${evt.subtreeAnchorId ?? '*'}`;
		const last = this.lastRevokeAtMs.get(rateKey) ?? 0;
		if (now - last < minGap || !this.allowGlobalNudge(now)) return false;
		this.lastRevokeAtMs.set(rateKey, now);

		await this.maybeRenewToken();
		if (!this.token) {
			// Cannot confirm revocation with the authenticated server without a token;
			// never delete local files on an unverified renderer hint.
			return true;
		}

		if (evt.subtreeAnchorId !== undefined) {
			// Subtree revocation: purgeScopeCache runs server-authoritative
			// reconcileVisibility() via main's bearer token (never trusts local/renderer closure).
			await this.syncCoordinator.handleScopeRevoked(evt);
			return true;
		}

		// Full-space revocation hint: route server-authoritative confirmation through
		// SyncCoordinator's serialized single-flight loop so confirmFullSpaceRevocation()
		// NEVER runs concurrently with runPass() or overlapping SQLite transactions (#555).
		rt.pendingFullRevocationVerify = evt;
		this.syncCoordinator.trigger({ kind: 'space', id: String(rt.spaceId) }, { immediate: true });
		await this.syncCoordinator.flush({ kind: 'space', id: String(rt.spaceId) });
		return true;
	}

	private async confirmFullSpaceRevocation(rt: SpaceRuntime): Promise<boolean> {
		const generation = this.tokenGeneration;
		try {
			await rt.selection?.refresh();
			await rt.engine.reconcileVisibility();
		} catch (err) {
			// Only explicit HTTP 403 proves access revocation here — HTTP 404 can
			// arise from a transient feature-flag lookup failure (drive_core.rs:85)
			// and must NOT delete local mirrored files unless /spaces also returns
			// 200 OK omitting this spaceId (#555).
			if (err instanceof DriveApiError && err.status === 403) {
				return generation === this.tokenGeneration;
			}
			if (!(err instanceof MissingVisibilityError || (err instanceof DriveApiError && err.status === 404))) {
				// Transient network/5xx/401: fail safe — do NOT delete user files.
				return false;
			}
		}
		return this.membershipLost(rt);
	}

	private async membershipLost(rt: SpaceRuntime): Promise<boolean> {
		const generation = this.tokenGeneration;
		// Visibility probe returned 200 OK or ambiguous 404; check authoritative
		// membership via GET /spaces. Only 403 or a 200 OK list omitting rt.spaceId
		// confirms revocation.
		try {
			const remoteSpaces = await rt.http.spaces();
			return !!this.token && generation === this.tokenGeneration && validMembership(remoteSpaces) &&
				!remoteSpaces.some((s) => s.id === rt.spaceId);
		} catch (err) {
			if (!rt.selection && err instanceof DriveApiError && err.status === 403) {
				return generation === this.tokenGeneration;
			}
			return false;
		}
	}

	/** Exposed for tests to await coordinator-scheduled wakeup passes. */
	async flushSyncCoordinator(): Promise<void> {
		await this.syncCoordinator.flush();
	}

	// ── lifecycle ────────────────────────────────────────────────────────────

	async stop(): Promise<void> {
		this.shutdown.abort();
		this.replaceToken(null, null);
		this.running = false;
		this.wakeupConnectedAll = false;
		this.wakeupConnectedSpaces.clear();
		if (this.pollTimer) clearInterval(this.pollTimer);
		this.pollTimer = null;
		this.activePollIntervalMs = null;
		for (const timer of this.busyRetryTimers.values()) clearTimeout(timer);
		this.busyRetryTimers.clear();
		const runningSteps = this.syncCoordinator.flush();
		for (const unsub of this.adapterUnsubs.values()) unsub();
		this.adapterUnsubs.clear();
		this.syncCoordinator.dispose();
		await runningSteps;
		for (const rt of this.spaces.values()) {
			// An expired bearer can still checkpoint the authenticated runtime's
			// local work. Replaying it will require a new admitted session.
			const scope = this.token === null && rt.watchScope?.serverOrigin === this.serverOrigin
				? rt.watchScope : this.currentWatchScope(rt);
			const unfinished = await rt.mirror.stop(scope !== null);
			if (scope) await this.index?.saveStoppedWatchPaths(scope, unfinished);
		}
		for (const abs of this.readOnlyApplied) {
			await fsp.chmod(abs, 0o644).catch(() => {}); // best-effort -- the process is shutting down regardless
		}
		this.readOnlyApplied.clear();
	}

	isRunning(): boolean {
		return this.running && !this.paused;
	}

	// ── internals ────────────────────────────────────────────────────────────

	private async ensureReady(recheckSchema = false): Promise<boolean> {
		if (this.index && !recheckSchema) return true;
		try {
			const dbPath = path.join(this.deps.userDataDir, appKeyDbFile('drive'));
			this.deps.native.dbOpen(dbPath, 'drive', 'standard');
			const db = nativeDbLike(this.deps.native);
			await applySchema(db);
			if (!this.index) {
				this.index = new SqlMirrorIndex(db);
			}
			this.vaultLocked = false;
			return true;
		} catch {
			this.vaultLocked = true;
			return false;
		}
	}

	private fetch(input: string, init?: RequestInit): Promise<Response> {
		const shutdown = this.shutdown.signal;
		shutdown.throwIfAborted();
		const signal = init?.signal ? AbortSignal.any([shutdown, init.signal]) : shutdown;
		return this.deps.fetchFn(input, { ...init, signal });
	}

	private makeHttp(spaceId?: number): DriveHttp {
		const fetchFn: FetchLike = async (input, init) => {
			if (!this.token) throw new Error('drive: no auth token (waiting on refreshToken)');
			// The engine sends HEAD and version commits directly, including for
			// deduplicated files. Recheck admission if membership changed mid-pass.
			if (init?.method && init.method !== 'GET') {
				const active = spaceId === undefined ? undefined : this.spaces.get(spaceId);
				if (!active || active.http !== http || active.mirror.aclMode !== 'acl') {
					throw new Error('Missing or invalid Drive upload ACL mode');
				}
			}
			const response = await this.fetch(input, {
				...init,
				headers: { ...(init?.headers ?? {}), Authorization: `Bearer ${this.token}` },
			});
			if (response.ok && response.status !== 200 && input.endsWith('/spaces')) {
				throw new Error('Incomplete Drive membership response');
			}
			if (this.deps.windowsRoots && response.status === 404 && new URL(input).pathname.endsWith('/visibility-snapshot')) {
				throw new MissingVisibilityError();
			}
			return response;
		};
		const http = new DriveHttp(fetchFn, `${this.serverOrigin}/api/drive`);
		return http;
	}

	// Called by the packaged picker even when membership loss leaves no
	// selectable spaces. The IPC bridge cannot supply this list.
	async reconcileWindowsMembership(serverOrigin: string, token: string, remote: Membership): Promise<void> {
		const roots = this.deps.windowsRoots;
		if (!roots || !validMembership(remote) || (this.serverOrigin && this.serverOrigin !== serverOrigin)) {
			throw new Error('Invalid Drive membership');
		}
		this.checkAccount(token);
		const userId = this.selfUserId(token);
		const generation = this.tokenGeneration;
		const current = () => !this.shutdown.signal.aborted && this.tokenGeneration === generation &&
			(!this.serverOrigin || this.serverOrigin === serverOrigin);
		if (userId === null || !await this.ensureReady() || !this.index || !current()) return;
		const members = new Set(remote.map((space) => space.id));
		const active = new Set(this.spaces.keys());
		for (const id of active) {
			if (members.has(id)) continue;
			if (!current()) return;
			await this.syncCoordinator.handleScopeRevoked({
				scopeKind: 'space', scopeId: String(id), reason: 'server_confirmed_space_revoked',
			});
		}

		// The registry survives shutdown and deselection. Reuse the same
		// purge and durable busy-file retry path without starting a watcher.
		const revoked = await roots.revokedRoots(serverOrigin, userId, (id) => !members.has(id) && !active.has(id));
		for (const { spaceId, root } of revoked) {
			if (!current()) return;
			if (this.spaces.has(spaceId)) continue;
			const http = this.makeHttp();
			const store = new FolderMirror({ root, spaceId, http, index: this.index });
			const engine = new SyncEngine({
				http, index: this.index, store, spaceId, deviceLabel: this.deps.deviceLabel,
				isExcluded: () => false, todayYmd: () => new Date().toISOString().slice(0, 10), now: Date.now,
			});
			const scope = { serverOrigin, userId, spaceId, root };
			await this.index.discardStoppedWatchPaths(scope);
			if ((await engine.purgeSpaceLocal()).busy > 0) this.scheduleBusyRevocationRetry(spaceId, engine, scope);
		}
	}

	// The shared node index can belong to only one server/account. Keep its
	// owner and the selected paths in SQLCipher, and require the matching
	// marker on disk even after deselection or a remote rename.
	private async bindMirrorRoot(serverOrigin: string, spaceId: number, admitted: boolean): Promise<string> {
		if (!this.index || this.accountId === null || !Number.isSafeInteger(spaceId) || spaceId < 1) {
			throw new Error('Invalid Drive root identity');
		}
		const accountId = String(this.accountId);
		const db = nativeDbLike(this.deps.native);
		await fsp.mkdir(this.deps.mirrorBase, { recursive: true });
		if (!(await fsp.lstat(this.deps.mirrorBase)).isDirectory()) throw new Error('Invalid Drive base');
		const base = await fsp.realpath(this.deps.mirrorBase);
		const [saved] = await db.query<{ v: string }>("SELECT v FROM dc_meta WHERE k = 'mirror-owner'");
		if (!saved && await hasLegacyIndex(db)) throw new Error('Unattributed Drive index');
		const owner: { serverOrigin: string; accountId: string; base: string; managerId: string } =
			saved ? JSON.parse(saved.v) : { serverOrigin, accountId, base, managerId: randomUUID() };
		if (owner.serverOrigin !== serverOrigin || owner.accountId !== accountId || owner.base !== base) {
			throw new Error('Drive owner or base changed');
		}
		const id = String(spaceId);
		const marker = createRootMarker({
			serverOrigin, accountId, spaceId: id, rootObject: { kind: 'space', id },
		}, owner.managerId);
		if (!marker || marker.binding.serverOrigin !== serverOrigin) throw new Error('Invalid Drive binding');
		const root = path.join(base, rootDirectoryName(marker.binding));
		const markerPath = path.join(root, ROOT_MARKER_FILE_NAME);
		const key = `mirror-root:${id}`;
		const [known] = await db.query<{ v: string }>('SELECT v FROM dc_meta WHERE k = ?', [key]);
		if (known && known.v !== root) throw new Error('Drive root changed');
		if (!known && !admitted) throw new Error('Drive membership unavailable');

		// Exclusive creation refuses unbound folders, including legacy data.
		if (!known) await fsp.mkdir(root, { mode: 0o700 });
		const directory = await fsp.lstat(root, { bigint: true });
		if (!directory.isDirectory() || await fsp.realpath(root) !== root) throw new Error('Invalid Drive root');

		// Distinct canonical direct children cannot nest. Check directory
		// identity too, since bind mounts need not share a realpath.
		for (const active of this.activeRoots()) {
			const other = await fsp.realpath(active);
			const sibling = await fsp.lstat(active, { bigint: true });
			if (!sibling.isDirectory() || other !== active || other === root || path.dirname(other) !== base ||
				(sibling.dev === directory.dev && sibling.ino === directory.ino)) {
				throw new Error('Overlapping Drive roots');
			}
		}
		const contents = serializeRootMarker(marker);
		if (!known) {
			await fsp.writeFile(markerPath, contents, { flag: 'wx', mode: 0o600 });
			await this.index.transaction(async () => {
				if (!saved) await db.exec("INSERT INTO dc_meta (k, v) VALUES ('mirror-owner', ?)", [JSON.stringify(owner)]);
				await db.exec('INSERT INTO dc_meta (k, v) VALUES (?, ?)', [key, root]);
			});
		}
		const stat = await fsp.lstat(markerPath);
		if (!stat.isFile() || stat.nlink !== 1 || stat.size !== Buffer.byteLength(contents) ||
			await fsp.readFile(markerPath, 'utf8') !== contents) throw new Error('Drive root marker changed');
		const current = await fsp.lstat(root, { bigint: true });
		if (!current.isDirectory() || current.dev !== directory.dev || current.ino !== directory.ino ||
			await fsp.realpath(root) !== root) throw new Error('Drive root changed');
		return root;
	}

	private reconcileSpaces(edit?: SelectionEdit): Promise<Set<number> | undefined> {
		if (this.deps.windowsRoots) return this.applySpaces();
		// Concurrent configure/token handoffs must not race binding and watcher registration.
		const pending = this.rootQueue.then(() => this.applySpaces(edit));
		this.rootQueue = pending.then(() => {}, () => {});
		return pending;
	}

	private async residentHeads(spaceId: number): Promise<Map<number, PlannedDownload>> {
		const rows = await nativeDbLike(this.deps.native).query<PlannedDownload>(
			`SELECT node_id AS nodeId, CAST(space_id AS TEXT) AS spaceId, rel_path AS relPath,
			 base_version_id AS headVersionId, disk_sha256 AS contentSha256, disk_size AS bytes
			 FROM dc_mirror WHERE space_id = ? AND materialized_of_version IS NULL`, [spaceId],
		);
		return new Map(rows.map((row) => [row.nodeId, row]));
	}

	private async updateExistingMirrors(): Promise<void> {
		const wanted = new Map(this.pendingSpaces.map(s => [s.spaceId, s]));
		for (const [id, rt] of this.spaces) {
			const cfg = wanted.get(id);
			if (cfg?.acceptUnmanagedAclRisk !== true) {
				this.adapterUnsubs.get(id)?.();
				this.adapterUnsubs.delete(id);
				await rt.mirror.stop();
				this.spaces.delete(id); // files stay on disk -- un-mirroring never deletes
				if (cfg) this.blockedSpaces.set(id, { spaceId: id, name: rt.name });
			} else {
				const next = cfg.excludes;
				if (rt.excludes.some((prefix) => !next.includes(prefix))) rt.reconcileOnNextPass = true;
				rt.excludes = next;
			}
		}
		for (const id of this.blockedSpaces.keys()) {
			if (!wanted.has(id)) this.blockedSpaces.delete(id);
		}
	}

	private async applySpaces(edit?: SelectionEdit): Promise<Set<number> | undefined> {
		if (!this.index || this.shutdown.signal.aborted) return;
		if (!edit) await this.updateExistingMirrors();
		if (!this.token || !this.serverOrigin) return; // can't resolve space names / auth engines yet

		const checkedToken = this.token;
		const checkedOrigin = this.serverOrigin;
		const generation = this.tokenGeneration;
		const sessionCurrent = () => !this.shutdown.signal.aborted && this.tokenGeneration === generation &&
			this.serverOrigin === checkedOrigin;
		const probe = this.makeHttp();
		let remote: Membership;
		try {
			remote = await probe.spaces();
		} catch {
			return; // transient -- next poll/refreshToken retries
		}
		if (!sessionCurrent()) return;
		const userId = this.selfUserId();
		const members = validMembership(remote, !this.deps.windowsRoots)
			? new Set(remote.filter(s => s.classification === 'regular' && s.aclMode === 'acl').map(s => s.id)) : undefined;
		if (this.deps.windowsRoots) this.regularMembers = members;
		const scope = this.selectionScope;
		if (scope && members) {
			const changed = scope.members
				? scope.members.size !== members.size || [...scope.members].some(id => !members.has(id))
				: this.pendingSpaces.some(space => !members.has(space.spaceId));
			if (changed) scope.revision = undefined;
			scope.members = members;
		}
		if (edit) {
			if (!members) return;
			if (scope?.revision !== edit.expectedRevision) {
				this.pendingSpaces = edit.previous;
			} else {
				await this.updateExistingMirrors();
				if (!sessionCurrent()) return;
			}
		}
		if (this.deps.windowsRoots && members) {
			await this.reconcileWindowsMembership(checkedOrigin, checkedToken, remote);
			if (!sessionCurrent()) return;
		}
		const remoteById = new Map<number, Membership[number] | null>();
		if (Array.isArray(remote)) {
			for (const space of remote) {
				if (!space) continue;
				// Ambiguous membership must never pick a mode by row order.
				remoteById.set(space.id, remoteById.has(space.id) ? null : space);
			}
		}

		for (const cfg of this.pendingSpaces) {
			if (!sessionCurrent()) return;
			const remoteSpace = remoteById.get(cfg.spaceId);
			const name = remoteSpace?.name ?? `space-${cfg.spaceId}`;
			const aclMode = remoteSpace?.aclMode === 'acl' ? remoteSpace.aclMode : undefined;
			const invalidMode = remoteSpace !== undefined && (!aclMode || remoteSpace?.classification !== 'regular');
			const existing = this.spaces.get(cfg.spaceId);
			// An incomplete list can block an invalid target, never open a root
			// or clear a suspended root's request for a fresh membership check.
			if (!members && (!invalidMode || existing?.awaitingMembership)) continue;
			if (cfg.acceptUnmanagedAclRisk !== true || invalidMode || (this.deps.windowsRoots && !remoteSpace)) {
				if (existing) {
					existing.mirror.aclMode = undefined;
					this.adapterUnsubs.get(cfg.spaceId)?.();
					this.adapterUnsubs.delete(cfg.spaceId);
					await existing.mirror.stop();
					this.spaces.delete(cfg.spaceId);
				}
				this.blockedSpaces.set(cfg.spaceId, { spaceId: cfg.spaceId, name, aclMode });
				continue;
			}
			this.blockedSpaces.delete(cfg.spaceId);
			if (existing) {
				existing.awaitingMembership = false;
				if (existing.mirror.aclMode !== aclMode) {
					existing.aclGeneration++;
					existing.mirror.aclMode = aclMode;
					existing.state = aclMode ? 'idle' : 'policy-blocked';
					existing.replayStoppedChanges = !!aclMode;
				}
				if (existing.reconcileOnNextPass && !this.paused) {
					this.syncCoordinator.trigger({ kind: 'space', id: String(cfg.spaceId) }, { immediate: true });
				}
				continue;
			}
			const http = this.makeHttp(cfg.spaceId);
			let selection: RootSession | undefined;
			if (this.deps.windowsRoots) {
				if (!remoteSpace || userId === null) continue;
				const selected = await this.deps.windowsRoots.select({
					serverOrigin: checkedOrigin, accountId: userId, space: remoteSpace, http,
					currentSpace: async () => {
						const requestedAt = this.tokenGeneration;
						const membership = await http.spaces().catch((error: unknown) => {
							// A denied list request is not proof of space revocation.
							if (error instanceof DriveApiError && error.status === 403) throw new Error('Drive membership unavailable');
							throw error;
						});
						if (!this.token || requestedAt !== this.tokenGeneration || !validMembership(membership)) {
							throw new Error('Invalid Drive membership');
						}
						const space = membership.find((s) => s.id === cfg.spaceId);
						if (!space) throw new MissingVisibilityError();
						return space;
					},
					excludes: () => this.pendingSpaces.find((s) => s.spaceId === cfg.spaceId)?.excludes ?? [],
					resident: () => this.residentHeads(cfg.spaceId),
					current: () => !this.shutdown.signal.aborted && this.serverOrigin === checkedOrigin &&
						this.selfUserId() === userId && this.pendingSpaces.some((s) =>
							s.spaceId === cfg.spaceId && s.acceptUnmanagedAclRisk === true),
				}, () => hasLegacyIndex(nativeDbLike(this.deps.native)));
				if (!sessionCurrent()) return;
				if (!selected) {
					cfg.acceptUnmanagedAclRisk = false;
					this.blockedSpaces.set(cfg.spaceId, { spaceId: cfg.spaceId, name, aclMode });
					continue;
				}
				selection = selected;
			}
			const root = selection ? selection.root
				: await this.bindMirrorRoot(checkedOrigin, cfg.spaceId, !!remoteSpace).catch(() => null);
			const current = () => sessionCurrent() && this.pendingSpaces.includes(cfg);
			if (!current()) return;
			if (!root) {
				this.blockedSpaces.set(cfg.spaceId, { spaceId: cfg.spaceId, name, aclMode });
				continue;
			}
			const mirror = new FolderMirror({
				root, selection, spaceId: cfg.spaceId, aclMode, http, index: this.index,
				readdirFn: this.deps.mirrorReaddirFn, downloadSignal: this.shutdown.signal,
			});
			if (selection) {
				await mirror.rememberMissingHeads(await this.residentHeads(cfg.spaceId));
				if (!current()) return;
			}
			await mirror.start();
			if (!current()) {
				await mirror.stop();
				return;
			}
			const excludes = cfg.excludes;
			const engine = new SyncEngine({
				http,
				index: this.index,
				store: mirror,
				spaceId: cfg.spaceId,
				deviceLabel: this.deps.deviceLabel,
				includesHead: selection && ((meta, relPath) =>
					selection.includes(meta, relPath) && !mirror.deferMissingHead(meta, relPath)),
				downloadRevoked: selection?.downloadRevoked,
				isExcluded: (relPath) => (this.spaces.get(cfg.spaceId)?.excludes ?? excludes).some((ex) => relPath === ex || relPath.startsWith(`${ex}/`)),
				todayYmd: () => new Date().toISOString().slice(0, 10),
				now: () => Date.now(),
			});
			const runtime: SpaceRuntime = {
				selection,
				spaceId: cfg.spaceId,
				aclGeneration: 0,
				name,
				root,
				excludes,
				mirror,
				engine,
				http,
				state: aclMode ? 'idle' : 'policy-blocked',
				lastSyncMs: null,
				lastPolledAtMs: 0,
				verifyBeforeNextPass: false,
				reconcileOnNextPass: !!selection,
				replayStoppedChanges: !!aclMode,
				watchScope: userId === null ? null : { serverOrigin: checkedOrigin, userId, spaceId: cfg.spaceId, root },
				manualResyncRequested: false,
				pendingFullRevocationVerify: null,
				unmanagedAclRiskAccepted: cfg.acceptUnmanagedAclRisk === true,
			};
			this.spaces.set(cfg.spaceId, runtime);
			this.detachedSelections.delete(cfg.spaceId);
			this.registerSpaceAdapter(runtime);
			if (selection && this.running && !this.paused) {
				this.syncCoordinator.trigger({ kind: 'space', id: String(cfg.spaceId) }, { immediate: true });
			}
		}
		if (!this.deps.windowsRoots && !sessionCurrent()) return;
		if (this.running) {
			this.reschedulePollTimer();
		}
		return members;
	}

	private async verifiedPurgeRoot(scope: WatchScope | null): Promise<boolean> {
		const roots = this.deps.windowsRoots;
		if (!roots) return true;
		if (!scope) return false;
		const verified = await roots.revokedRoots(scope.serverOrigin, scope.userId, (id) => id === scope.spaceId);
		return !this.shutdown.signal.aborted && verified.some(({ spaceId, root }) =>
			spaceId === scope.spaceId && root === scope.root);
	}

	private scheduleBusyRevocationRetry(spaceId: number, engine: SyncEngine, scope: WatchScope | null): void {
		if (this.shutdown.signal.aborted || this.busyRetryTimers.has(spaceId)) return;
		const retryMs = this.deps.busyRevocationRetryMs ?? 5_000;
		const timer = setTimeout(() => {
			this.busyRetryTimers.delete(spaceId);
			if (this.shutdown.signal.aborted) return;
			void this.verifiedPurgeRoot(scope)
				.then((verified) => {
					if (!verified) throw new Error('Unverified Drive root');
					return engine.drainPendingRevocations();
				})
				.then((drained) => {
					if (drained.remaining > 0) {
						this.scheduleBusyRevocationRetry(spaceId, engine, scope);
					}
					this.notify();
				})
				.catch(() => {
					this.scheduleBusyRevocationRetry(spaceId, engine, scope);
				});
		}, retryMs);
		this.busyRetryTimers.set(spaceId, timer);
	}

	private registerSpaceAdapter(rt: SpaceRuntime): void {
		this.adapterUnsubs.get(rt.spaceId)?.();
		const unsub = this.syncCoordinator.register({
			consumerId: `electron-mirror:${rt.spaceId}`,
			scope: { kind: 'space', id: String(rt.spaceId) },
			lane: 'offline-native',
			debounceMs: 0,
			runDeltaStep: async (ctx: SyncStepContext): Promise<StepOutcome> => {
				ctx.fence.assertCommitAllowed();
				if (!this.spaces.has(rt.spaceId)) {
					rt.manualResyncRequested = false;
					rt.verifyBeforeNextPass = false;
					rt.pendingFullRevocationVerify = null;
					return { kind: 'complete', recordsProcessed: 0 };
				}
				// Serialized server-authoritative confirmation for untrusted full-space
				// revocation hints (#555): runs inside coordinator single-flight so it
				// never races runPass() or shared SQLite transactions.
				if (rt.pendingFullRevocationVerify) {
					rt.pendingFullRevocationVerify = null;
					await this.maybeRenewToken();
					ctx.fence.assertCommitAllowed();
					if (this.token) {
						const confirmed = await this.confirmFullSpaceRevocation(rt);
						ctx.fence.assertCommitAllowed();
						if (confirmed) {
							rt.manualResyncRequested = false;
							rt.verifyBeforeNextPass = false;
							return { kind: 'scopeRevoked', detail: 'server_confirmed_space_revoked' };
						}
					}
					if (this.paused && !rt.manualResyncRequested) {
						return { kind: 'complete', recordsProcessed: 0 };
					}
				}
				const manual = rt.manualResyncRequested;
				const verify = rt.verifyBeforeNextPass;
				rt.verifyBeforeNextPass = false;
				// A known root omitted from membership can still receive a confirmed
				// revocation above. Never scan it or drain already queued uploads.
				if (rt.mirror.aclMode !== 'acl' || (this.paused && !manual)) {
					rt.manualResyncRequested = false;
					return { kind: 'complete', recordsProcessed: 0 };
				}
				await this.maybeRenewToken();
				ctx.fence.assertCommitAllowed();
				if (verify) {
					await rt.mirror.verify();
					ctx.fence.assertCommitAllowed();
				}
				const pass = await this.runPass(rt, {
					signal: ctx.signal,
					fence: ctx.fence,
					budget: ctx.budget,
				});
				if (pass.revoked) {
					ctx.fence.assertCommitAllowed();
					return { kind: 'scopeRevoked', detail: 'server_confirmed_space_revoked' };
				}
				// Preserve manualResyncRequested across 'partial' pages so a paused
				// manual resync finishes every page before clearing the flag (#555).
				if (!pass.hasMore) {
					rt.manualResyncRequested = false;
				}
				return {
					kind: pass.hasMore ? 'partial' : 'complete',
					recordsProcessed: pass.processed,
					bytesProcessed: pass.bytesProcessed,
				};
			},
			reconcileScopeMembership: async (ctx: SyncStepContext): Promise<StepOutcome> => {
				ctx.fence.assertCommitAllowed();
				await this.maybeRenewToken();
				ctx.fence.assertCommitAllowed();
				await rt.selection?.refresh();
				ctx.fence.assertCommitAllowed();
				const res = await rt.engine.reconcileVisibility({
					signal: ctx.signal,
					fence: ctx.fence,
					budget: ctx.budget,
				});
				return { kind: 'complete', recordsProcessed: res.downloaded };
			},
			purgeScopeCache: async (event: ScopeRevokedEvent): Promise<void> => {
				if (event.scopeKind !== 'space' || event.scopeId !== String(rt.spaceId)) return;
				await this.maybeRenewToken();
				if (event.subtreeAnchorId !== undefined) {
					// ARCH-020: always run server-authoritative fullVisibilityReconcile().
					await rt.selection?.refresh();
					await rt.engine.reconcileVisibility();
					return;
				}
				// Server-confirmed full-space revocation (4b + 4d): stop watching & detach
				// space from active sync map so pollOnce() never syncs a revoked space,
				// purge local files, and keep a bounded retry timer alive while any file is 'busy'.
				this.spaces.delete(rt.spaceId);
				if (Array.isArray(this.pendingSpaces) && this.pendingSpaces.some((space) => space?.spaceId === rt.spaceId)) {
					this.detachedSelections.add(rt.spaceId);
					if (this.selectionScope) this.selectionScope.revision = undefined;
				}
				this.wakeupConnectedSpaces.delete(rt.spaceId);
				this.adapterUnsubs.get(rt.spaceId)?.();
				this.adapterUnsubs.delete(rt.spaceId);
				await rt.mirror.stop();
				const scope = this.currentWatchScope(rt);
				if (!await this.verifiedPurgeRoot(scope)) {
					this.notify();
					return; // Detached. A later membership check can retry the registered root.
				}
				if (scope) await this.index?.discardStoppedWatchPaths(scope);
				const purged = await rt.engine.purgeSpaceLocal();
				if (purged.busy > 0) {
					this.scheduleBusyRevocationRetry(rt.spaceId, rt.engine, scope);
				}
				this.notify();
			},
		});
		this.adapterUnsubs.set(rt.spaceId, unsub);
	}

	private safetyNetIntervalMs(): number {
		const base = this.deps.pollMs ?? 30_000;
		return this.deps.safetyNetPollMs ?? Math.max(300_000, base * 10);
	}

	private currentPollIntervalMs(): number {
		const base = this.deps.pollMs ?? 30_000;
		if (this.allSpacesWakeupCovered()) {
			return this.safetyNetIntervalMs();
		}
		return base;
	}

	private reschedulePollTimer(): void {
		if (!this.running) {
			if (this.pollTimer) clearInterval(this.pollTimer);
			this.pollTimer = null;
			this.activePollIntervalMs = null;
			return;
		}
		const nextIntervalMs = this.currentPollIntervalMs();
		// Keep existing timer running when effective interval did not change so
		// repeated space switches / WS flaps never reset and starve uncovered spaces (#555).
		if (this.pollTimer !== null && this.activePollIntervalMs === nextIntervalMs) {
			return;
		}
		if (this.pollTimer) {
			clearInterval(this.pollTimer);
			this.pollTimer = null;
		}
		this.activePollIntervalMs = nextIntervalMs;
		this.pollTimer = setInterval(() => void this.pollOnce(), nextIntervalMs);
	}

	private startPollLoop(): void {
		if (this.running || this.shutdown.signal.aborted) return;
		this.running = true;
		this.reschedulePollTimer();
		void this.pollOnce();
	}

	private async pollOnce(): Promise<void> {
		if (this.paused) return;
		await this.maybeRenewToken();
		const now = Date.now();
		const safetyMs = this.safetyNetIntervalMs();
		// Route periodic passes through SyncCoordinator so pollOnce() shares
		// single-flight coalescing, DB serialization, and revocation fencing (#555 4b).
		// Wakeup-covered spaces skip fast ticks until safetyNetIntervalMs elapses,
		// while non-covered sibling spaces keep polling on every base tick (#555).
		for (const rt of [...this.spaces.values()]) {
			if (this.isSpaceWakeupConnected(rt.spaceId) && rt.lastPolledAtMs > 0 && now - rt.lastPolledAtMs < safetyMs) {
				continue;
			}
			rt.lastPolledAtMs = now;
			this.syncCoordinator.trigger({ kind: 'space', id: String(rt.spaceId) }, { immediate: true });
		}
		await this.syncCoordinator.flush();
	}

	/** A thrown pass marks the space 'error' and keeps the loop alive — the
	 *  next tick retries (spec: a transient failure must not wedge sync). */
	private async runPass(
		rt: SpaceRuntime,
		exec?: {
			signal?: AbortSignal;
			fence?: { assertCommitAllowed(): void };
			budget?: { maxRecords: number; maxBytes: number; deadlineMonoMs: number };
		},
	): Promise<{ processed: number; bytesProcessed: number; hasMore: boolean; revoked?: boolean }> {
		if (!this.token) {
			rt.state = 'auth-expired';
			this.notify();
			return { processed: 0, bytesProcessed: 0, hasMore: false };
		}
		const generation = this.tokenGeneration;
		rt.state = 'syncing';
		this.notify();
		let processed = 0;
		let bytesProcessed = 0;
		let hasMore = false;
		try {
			exec?.fence?.assertCommitAllowed();
			await rt.selection?.refresh();
			exec?.fence?.assertCommitAllowed();
			if (rt.selection?.capacityShortfall || rt.reconcileOnNextPass) {
				// Consume before awaiting so a concurrent configuration change survives.
				rt.reconcileOnNextPass = false;
				try {
					await rt.engine.reconcileVisibility(exec);
					if (rt.selection && rt.mirror.hasMissingHeads()) {
						// Cleanup has committed. Only inspect local alternatives for heads
						// still admitted by the complete visibility snapshot.
						const guard = () => {
							exec?.fence?.assertCommitAllowed();
							this.shutdown.signal.throwIfAborted();
							if (generation !== this.tokenGeneration || !this.currentWatchScope(rt)
								|| this.spaces.get(rt.spaceId) !== rt) throw new Error('Drive session changed');
						};
						guard();
						if (await rt.mirror.reviewMissingHeads(rt.excludes, guard)) {
							guard();
							await rt.engine.reconcileVisibility(exec);
						}
					}
				} catch (error) {
					rt.reconcileOnNextPass = true;
					throw error;
				}
			}
			const intake = async (change: LocalChange) => {
				exec?.fence?.assertCommitAllowed();
				await rt.engine.onLocalChange(change);
			};
			const scope = this.currentWatchScope(rt);
			if (rt.replayStoppedChanges && scope) {
				await rt.mirror.replayStoppedChanges(scope, intake);
				rt.replayStoppedChanges = rt.mirror.hasPendingStoppedWatchReplay();
			}
			const changesBeforeScan = await rt.mirror.consumeLocalChanges(intake);
			await rt.mirror.scanLocal();
			if (rt.mirror.hasUnresolvedInboundMoves()) {
				rt.replayStoppedChanges = true;
				rt.state = 'error';
				this.notify();
				return { processed, bytesProcessed, hasMore: true };
			}
			if (rt.replayStoppedChanges && scope) {
				await rt.mirror.replayStoppedChanges(scope, intake);
				rt.replayStoppedChanges = rt.mirror.hasPendingStoppedWatchReplay();
				if (rt.mirror.hasUnresolvedInboundMoves()) {
					rt.state = 'error';
					this.notify();
					return { processed, bytesProcessed, hasMore: true };
				}
			}
			const changesAfterScan = await rt.mirror.consumeLocalChanges(intake);
			await this.maybeSoftCheckout(rt, [...changesBeforeScan, ...changesAfterScan]);
			const res = await rt.engine.syncOnce(exec);
			processed = Math.max(
				res.appliedChanges ?? 0,
				res.uploaded + res.downloaded,
				res.cursorAdvanced ? 1 : 0,
			);
			bytesProcessed = res.bytesProcessed ?? 0;
			hasMore = Boolean(res.hasMore);
			exec?.fence?.assertCommitAllowed();
			await this.applyLockChmods(rt);
			rt.state = rt.mirror.hasMissingHeads() ? 'error' : 'idle';
			rt.lastSyncMs = Date.now();
		} catch (err) {
			if (err instanceof Error && (err.name === 'SyncFenceAbortedError' || err.name === 'AbortError')) {
				return { processed, bytesProcessed, hasMore: false };
			}
			if (rt.selection && (err instanceof MissingVisibilityError ||
				(err instanceof DriveApiError && err.status === 404)) && await this.membershipLost(rt)) {
				return { processed, bytesProcessed, hasMore: false, revoked: true };
			}
			// If the Drive SQLite store was wiped mid-session (`db.wipe('drive')`),
			// re-open and re-apply schema idempotently so sync recovers cleanly
			// without restarting Electron (#555).
			const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
			if (msg.includes('no such table') || msg.includes('not open')) {
				await this.ensureReady(true);
			}
			if (err instanceof DriveApiError && err.status === 401 && generation === this.tokenGeneration) {
				rt.state = 'auth-expired';
				this.replaceToken(null, null);
			} else {
				rt.state = 'error';
			}
		}
		this.notify();
		return { processed, bytesProcessed, hasMore };
	}

	/** LR-6: the poll cycle learns hard locks from the live per-space lock list
	 *  (locks are deliberately not journal ops) and mirrors them as the OS
	 *  read-only bit on every synced path this device knows.
	 *  ponytail: chmod is the whole cross-platform story (maps to
	 *  FILE_ATTRIBUTE_READONLY on Windows); ACL-level enforcement is not
	 *  attempted — the server rejects the save regardless (this bit is UX,
	 *  not the enforcement boundary), so a locally-dirty file is chmod'd too. */
	private async applyLockChmods(rt: SpaceRuntime): Promise<void> {
		if (!this.index) return;
		let locks: LockRow[];
		try {
			locks = await rt.http.spaceLocks(rt.spaceId);
		} catch {
			return; // transient -- next pass retries, never wedges sync over a lock-list failure
		}
		const self = this.selfUserId();
		const hardLocked = new Set<string>();
		for (const lock of locks) {
			if (lock.mode !== 'hard' || lock.holderId === self) continue; // soft: tray-only; self: not "another user"
			const mirror = await this.index.getMirror(lock.nodeId);
			if (!mirror) continue; // not synced on this device -- nothing to chmod
			// Defense-in-depth containment (D-CLIENTS-DESKTOP-008): every absPath
			// sink resolves inside rt.root, matching revoke()/openLocalOffice().
			// A poisoned mirror row (relPath escaping the root) is skipped
			// fail-closed -- never chmod'd outside the mirror.
			const absolute = path.resolve(rt.root, mirror.relPath);
			const relative = path.relative(rt.root, absolute);
			if (relative === '' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
				continue; // poisoned row: never chmod outside the mirror root
			}
			hardLocked.add(absolute);
		}
		for (const abs of hardLocked) {
			if (this.readOnlyApplied.has(abs)) continue; // idempotent
			try {
				await fsp.chmod(abs, 0o444);
				this.readOnlyApplied.add(abs);
			} catch {
				/* not on disk yet (still downloading) -- next pass retries */
			}
		}
		for (const abs of [...this.readOnlyApplied]) {
			if (hardLocked.has(abs) || !abs.startsWith(rt.root + path.sep)) continue; // only this space's own paths
			await fsp.chmod(abs, 0o644).catch(() => {}); // already gone -- nothing to restore
			this.readOnlyApplied.delete(abs);
		}
	}

	private currentWatchScope(rt: SpaceRuntime): WatchScope | null {
		const scope = rt.watchScope;
		return scope && scope.serverOrigin === this.serverOrigin && scope.userId === this.selfUserId() ? scope : null;
	}

	/** Decode the bearer uid for local binding, recovery and lock self-exclusion.
	 *  The server authenticates the bearer on the membership request. */
	private selfUserId(token = this.token): number | null {
		if (!token) return null;
		try {
			const payload = token.split('.')[1];
			if (!payload) return null;
			const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as { uid?: unknown };
			return typeof claims.uid === 'number' ? claims.uid : null;
		} catch {
			return null;
		}
	}

	/** Auto-soft-checkout (§5.4's default courtesy for office types): a
	 *  detected local upsert on an OFFICE_EDIT_EXTS path fires ONE
	 *  best-effort soft lock PUT, deduped per node for SOFT_LOCK_DEDUPE_MS.
	 *  Failures are logged, never surfaced as a dc_issues row -- this is
	 *  presence UX layered on top of the always-on optimistic base-check, not
	 *  a save (Task 16 step 1.3). */
	private async maybeSoftCheckout(rt: SpaceRuntime, changes: LocalChange[]): Promise<void> {
		if (!this.index) return;
		const now = Date.now();
		for (const c of changes) {
			if (c.kind !== 'upsert' || !isOfficeEditPath(c.relPath)) continue;
			const mirror = await this.index.findByPathCI(rt.spaceId, c.relPath);
			if (!mirror) continue; // brand-new file -- no node yet; a later pass (post-create) catches it
			const last = this.lastSoftLockAtMs.get(mirror.nodeId) ?? 0;
			if (now - last < SOFT_LOCK_DEDUPE_MS) continue;
			this.lastSoftLockAtMs.set(mirror.nodeId, now);
			try {
				await rt.http.lockFile(mirror.nodeId, { mode: 'soft', deviceLabel: this.deps.deviceLabel });
			} catch (err) {
				console.error('drive: auto-soft-checkout failed', mirror.nodeId, err);
			}
		}
	}

	/** C15: slide the token forward via POST /api/drive/native-token before it
	 *  expires, using the still-valid current token as Bearer — no renderer
	 *  needed while the session stays valid. A failed renewal (session
	 *  revoked / token fully lapsed) drops the token; the next runPass then
	 *  surfaces 'auth-expired' instead of retry-looping. */
	private async maybeRenewToken(): Promise<void> {
		const { token, tokenGeneration, accountId, serverOrigin } = this;
		const tokenExpiresAt = this.tokenExpiresAt;
		if (!token || tokenExpiresAt == null || !serverOrigin || this.shutdown.signal.aborted) return;
		const margin = this.deps.renewMarginMs ?? 30 * 60 * 1000;
		if (Date.now() < tokenExpiresAt - margin) return;
		const current = () => !this.shutdown.signal.aborted && this.tokenGeneration === tokenGeneration &&
			this.serverOrigin === serverOrigin && this.token === token && this.accountId === accountId;
		try {
			const url = `${serverOrigin}/api/drive/native-token`;
			const res = await this.fetch(url, {
				method: 'POST', redirect: 'error',
				headers: { Authorization: `Bearer ${token}` },
			});
			if (!current() || res.status !== 200 || res.redirected || (res.url && res.url !== url)) {
				void res.body?.cancel().catch(() => {});
				if (current()) this.replaceToken(null, null);
				return;
			}
			const body = (await res.json()) as { token?: unknown; expiresAt?: unknown };
			// checkAccount can itself retire the token. Test ownership again
			// after reading the response, before any account or bearer change.
			if (!current()) return;
			const expiresAt = typeof body?.expiresAt === 'string' ? Date.parse(body.expiresAt) : NaN;
			if (typeof body?.token !== 'string' || !body.token || !(expiresAt > Date.now())) {
				throw new Error('Invalid Drive token renewal');
			}
			this.checkAccount(body.token);
			this.replaceToken(body.token, expiresAt);
		} catch {
			if (current()) this.replaceToken(null, null);
		}
	}

	private notify(): void {
		if (!this.deps.onStateChange) return;
		void this.status().then((s) => this.deps.onStateChange?.(s));
	}
}

/** IPC handler map (registered through the ONE origin-gated `registerHandlers`
 *  wrapper in main.ts — see ipc.ts). Mirrors the `makeDbHandlers` shape. */
export function makeDriveMirrorHandlers(service: MirrorService): HandlerMap {
	return {
		drive_mirror_status: () => service.status(),
		drive_mirror_configure: (cfg: unknown) =>
			service.configure(cfg as Parameters<MirrorService['configure']>[0]),
		drive_mirror_refresh_token: (token: unknown, expiresAt: unknown, selection: unknown) => selection === true
			? service.status({ token: String(token), expiresAt: String(expiresAt) })
			: service.refreshToken(String(token), String(expiresAt)),
		drive_mirror_set_paused: (paused: unknown) => service.setPaused(Boolean(paused)),
		drive_mirror_resync: (spaceId: unknown) => service.resync(spaceId == null ? undefined : Number(spaceId)),
		drive_mirror_open_root: (spaceId: unknown) => service.openRoot(Number(spaceId)),
		drive_mirror_office_choices: () => service.localOfficeChoices(),
		drive_mirror_open_office: (spaceId: unknown, nodeId: unknown, appId: unknown) =>
			service.openLocalOffice(Number(spaceId), Number(nodeId), String(appId) as LocalOfficeAppId),
		...makeDriveMirrorWakeupHandlers(service),
	};
}

/**
 * Origin-gated renderer→main wakeup nudge channels (#555), included in
 * `makeDriveMirrorHandlers` and registered exclusively through `registerHandlers`
 * in `ipc.ts`.
 */
export function makeDriveMirrorWakeupHandlers(service: MirrorService): HandlerMap {
	return {
		drive_mirror_wakeup_nudge: (hint: unknown) => service.notifyWakeup(hint),
		drive_mirror_wakeup_state: (connected: unknown, spaceId?: unknown) =>
			service.setWakeupConnected(
				Boolean(connected),
				typeof spaceId === 'number' && Number.isSafeInteger(spaceId) ? spaceId : undefined,
			),
		drive_mirror_scope_revoked_nudge: (hint: unknown) => service.notifyScopeRevoked(hint),
	};
}
