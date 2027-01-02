import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import * as fs from 'node:fs/promises';
import { win32 as path } from 'node:path';
import { promisify } from 'node:util';
import {
	ROOT_MARKER_FILE_NAME, RESERVED_ROOT_ENTRY_NAMES, isReservedRootEntryName, parseRootMarker, preflightRootSelection,
	rootBindingKey, serializeRootMarker, windowsPathRelation,
	type KnownRoot, type LocalTargetObservation, type PlannedDownload, type RootSelectionDecision,
	type SpaceSnapshot,
} from '../../../../../webmail/src/lib/drive/sync/rootSelection.js';
import type { DriveHttp } from '../../../../../webmail/src/lib/drive/sync/protocol.js';
import type { DownloadPlan, NodeMeta } from '../../../../../webmail/src/lib/drive/sync/types.js';

export interface RootDialogs {
	choose(space: SpaceSnapshot): Promise<string | undefined>;
	review(space: SpaceSnapshot, decision: RootSelectionDecision): Promise<boolean>;
	failed(): Promise<void>;
}

// Read the shell registrations in Unicode. No renderer input is executable.
// lstat alone does not expose every Windows reparse tag.
const inspect = String.raw`
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$folder = [IO.DirectoryInfo]::new($env:SETJOIN_SELECTED_ROOT)
while ($null -ne $folder) {
	if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point' }
	$folder = $folder.Parent
	if ($folder) {
		foreach ($name in $env:SETJOIN_CONTROL_NAMES.Split('|')) {
			if (Test-Path -LiteralPath ([IO.Path]::Combine($folder.FullName, $name))) { throw 'Managed ancestor' }
		}
	}
}
$roots = @($env:OneDrive, $env:OneDriveCommercial, $env:OneDriveConsumer)
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager'
if (Test-Path -LiteralPath $key) {
	foreach ($provider in Get-ChildItem -LiteralPath $key) {
		$users = $provider.OpenSubKey('UserSyncRoots')
		if ($users) {
			$roots += $users.GetValue($sid)
			$users.Dispose()
		}
	}
}
ConvertTo-Json -Compress -InputObject @($roots | Where-Object { $_ })
`;

export async function shellRoots(target: string): Promise<string[]> {
	const { stdout } = await promisify(execFile)(
		path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
		['-NoProfile', '-NonInteractive', '-Command', inspect],
		{ windowsHide: true, timeout: 15000, env: {
			...process.env, SETJOIN_SELECTED_ROOT: target, SETJOIN_CONTROL_NAMES: RESERVED_ROOT_ENTRY_NAMES.join('|'),
		} },
	);
	const roots: unknown = JSON.parse(stdout);
	if (!Array.isArray(roots) || roots.some((r) => typeof r !== 'string')) throw new Error('Invalid shell roots');
	return roots;
}

async function observe(root: string): Promise<LocalTargetObservation> {
	const canonicalPath = await fs.realpath(root);
	const entries = await fs.readdir(root);
	const marker = entries.find((entry) => entry.toLowerCase() === ROOT_MARKER_FILE_NAME);
	const target: LocalTargetObservation = {
		path: root, canonicalPath, kind: 'directory', entryNames: entries, reparsePoint: false,
		rootMarker: { state: 'absent' },
	};
	if (marker) {
		const file = path.join(root, marker);
		const stat = await fs.lstat(file);
		if (!stat.isFile() || stat.size > 16384 || stat.nlink !== 1) throw new Error('Unsafe root marker');
		target.rootMarker = { state: 'present', value: JSON.parse(await fs.readFile(file, 'utf8')) };
	}
	for (let dir = root; ; dir = path.dirname(dir)) {
		const stat = await fs.lstat(dir);
		if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Unsafe root');
		if (path.dirname(dir) === dir) break;
	}
	return target;
}

async function snapshot(http: Pick<DriveHttp, 'visibilitySnapshot'>, id: number) {
	let epoch: string | null = null;
	let after = '0';
	const nodes: NodeMeta[] = [];
	for (let i = 0; i < 10000; i++) {
		const page = await http.visibilitySnapshot(id, after, epoch);
		if (typeof page.epoch !== 'string' || !page.epoch || (epoch !== null && page.epoch !== epoch) ||
			typeof page.hasMore !== 'boolean' || !Array.isArray(page.nodes) ||
			typeof page.nextAfter !== 'string' || !Array.isArray(page.rootCapabilities)) {
			throw new Error('Invalid visibility page');
		}
		epoch = page.epoch;
		nodes.push(...page.nodes);
		if (!page.hasMore) {
			const edge = await http.visibilitySnapshot(id, page.nextAfter, epoch, 1);
			if (edge.epoch !== epoch || edge.hasMore !== false || edge.nodes.length !== 0) {
				throw new Error('Visibility changed');
			}
			return { nodes, epoch, rootCapabilities: page.rootCapabilities };
		}
		if (page.nextAfter === after || !page.nodes.length) break;
		after = page.nextAfter;
	}
	throw new Error('Incomplete visibility snapshot');
}

interface Registry {
	managerId: string;
	roots: KnownRoot[];
}

export interface RootSession {
	root: string;
	refresh(): Promise<void>;
	readonly capacityShortfall?: boolean;
	includes(meta: NodeMeta, relPath: string): boolean;
	downloadRevoked?(nodeId: number): boolean;
	check(nodeId: number, relPath: string, plan: DownloadPlan): Promise<void>;
}

interface Selection {
	serverOrigin: string;
	accountId: number;
	space: SpaceSnapshot & { id: number };
	currentSpace(): Promise<SpaceSnapshot>;
	http: Pick<DriveHttp, 'visibilitySnapshot'>;
	current(): boolean;
	excludes(): readonly string[];
	resident(): Promise<ReadonlyMap<number, PlannedDownload>>;
}

// One metadata database has globally keyed node IDs. Refuse to reuse it
// across principals or to adopt a legacy, unattributed index.
export class WindowsRoots {
	private readonly file: string;
	private busy = false;

	private readonly profile: string;
	private readonly dialogs: RootDialogs;
	private readonly providers: typeof shellRoots;

	constructor(profile: string, dialogs: RootDialogs, providers = shellRoots) {
		this.profile = profile;
		this.dialogs = dialogs;
		this.providers = providers;
		this.file = path.join(profile, 'drive-roots.json');
	}

	async select(input: Selection, legacy: () => Promise<boolean>): Promise<RootSession | null> {
		if (this.busy) throw new Error('Drive selection in progress');
		this.busy = true;
		try {
			return await this.bind(input, legacy);
		} catch {
			await this.dialogs.failed();
			return null;
		} finally {
			this.busy = false;
		}
	}

	private async registry(serverOrigin: string, accountId: number): Promise<Registry | null> {
		const previous = await fs.readFile(this.file, 'utf8').catch((err: NodeJS.ErrnoException) => {
			if (err.code !== 'ENOENT') throw err;
			return null;
		});
		if (previous === null) return null;
		const registry: Registry = JSON.parse(previous);
		if (!registry.roots.length) throw new Error('Empty registry');
		for (const r of registry.roots) {
			if (r.managerId !== registry.managerId || r.binding.serverOrigin !== serverOrigin ||
				r.binding.accountId !== String(accountId)) throw new Error('Different Drive account');
		}
		return registry;
	}

	// Never infer a stopped root from a display name or start a watcher for cleanup.
	async revokedRoots(serverOrigin: string, accountId: number, missing: (id: number) => boolean) {
		const registry = await this.registry(serverOrigin, accountId);
		const roots: { spaceId: number; root: string }[] = [];
		if (!registry) return roots;
		for (const known of registry.roots) {
			const id = Number(known.binding.spaceId);
			if (!Number.isSafeInteger(id) || id < 1 || !missing(id)) continue;
			// An offline volume or unreadable marker must not prevent cleanup
			// of other registered roots. Retry it on the next membership check.
			const target = await observe(known.path).catch(() => null);
			if (target?.rootMarker?.state !== 'present') continue;
			const otherSyncRoots = await this.providers(known.path).catch(() => null);
			if (!otherSyncRoots) continue;
			const decision = preflightRootSelection({
				managerId: registry.managerId, serverOrigin, accountId,
				space: { id, name: String(id), classification: 'regular', rootCapabilities: [] },
				nodes: [], target, capacity: { freeBytes: 0 }, knownRoots: registry.roots,
				otherSyncRoots, protectedPaths: this.protectedPaths(),
			});
			if (decision.binding && rootBindingKey(decision.binding) === rootBindingKey(known.binding) &&
				decision.blockers.every((b) => b.code === 'download-not-confirmed')) {
				roots.push({ spaceId: id, root: known.path });
			}
		}
		return roots;
	}

	private protectedPaths() {
		return [this.profile, process.env.SystemRoot, process.env.ProgramFiles].filter((p): p is string => !!p);
	}

	private async bind(input: Selection, legacy: () => Promise<boolean>): Promise<RootSession | null> {
		const { space, accountId, serverOrigin, http, current } = input;
		const saved = await this.registry(serverOrigin, accountId);
		if (!saved && await legacy()) throw new Error('Unattributed mirror');
		const registry: Registry = saved ?? { managerId: randomUUID(), roots: [] };
		const known = registry.roots.find((r) => r.binding.spaceId === String(space.id));
		const root = known?.path ?? await this.dialogs.choose(space);
		if (!root || !current()) return null;
		let checkedEpoch = '';
		const regularSpace = async () => {
			const latest = await input.currentSpace();
			if (latest.id !== space.id || latest.classification !== 'regular' || !current()) {
				throw new Error('Plaintext sync unavailable');
			}
			return latest;
		};
		const decide = async () => {
			const latest = await regularSpace();
			const { nodes, rootCapabilities, epoch } = await snapshot(http, space.id);
			checkedEpoch = epoch;
			const otherSyncRoots = await this.providers(root);
			const target = await observe(root);
			const volume = await fs.statfs(root, { bigint: true });
			const freeBytes = Number(volume.bavail * volume.bsize);
			const resident = known || target.rootMarker?.state === 'present' ? await input.resident() : new Map<number, PlannedDownload>();
			if (!current()) throw new Error('Stale selection');
			return preflightRootSelection({
				managerId: registry.managerId, serverOrigin, accountId, space: { ...latest, rootCapabilities },
				nodes, target, capacity: { freeBytes }, knownRoots: registry.roots, otherSyncRoots,
				protectedPaths: this.protectedPaths(),
			}, { excludes: input.excludes(), resident });
		};
		const canOpen = (result: RootSelectionDecision) => result.ok || (!!known &&
			result.blockers.every((b) => b.code === 'capacity-shortfall' || b.code === 'download-not-confirmed'));
		const decision = await decide();
		const confirmed = await this.dialogs.review(space, { ...decision, ok: canOpen(decision) });
		if (!confirmed || !canOpen(decision) || !current()) return null;
		if (!decision.binding) throw new Error('Missing binding');
		const binding = decision.binding;
		const verify = async () => {
			const target = await observe(root);
			const marker = target.rootMarker;
			const parsed = marker?.state === 'present' ? parseRootMarker(marker.value) : undefined;
			if (!parsed?.ok || parsed.marker.managerId !== registry.managerId ||
				rootBindingKey(parsed.marker.binding) !== rootBindingKey(binding) ||
				!target.canonicalPath || windowsPathRelation(root, target.canonicalPath) !== 'same' ||
				target.entryNames?.some((n) => n.toLowerCase() !== ROOT_MARKER_FILE_NAME && isReservedRootEntryName(n)) ||
				!current()) throw new Error('Root changed');
		};
		const fresh = await decide();
		if (!canOpen(fresh) || JSON.stringify(fresh.downloads) !== JSON.stringify(decision.downloads) || !current()) {
			throw new Error('Selection changed');
		}
		if (!known) {
			if (!decision.marker || (await fs.readdir(root)).length || !current()) throw new Error('Selection changed');
			const markerPath = path.join(root, ROOT_MARKER_FILE_NAME);
			const contents = serializeRootMarker(decision.marker);
			const temp = this.file + '.' + randomUUID();
			registry.roots.push({ path: root, managerId: registry.managerId, binding });
			const staged = `${markerPath}.${randomUUID()}`;
			try {
				await fs.writeFile(temp, JSON.stringify(registry), { flag: 'wx' });
				await fs.writeFile(staged, contents, { flag: 'wx', flush: true });
				const entries = await fs.readdir(root);
				if (entries.length !== 1 || entries[0] !== path.basename(staged) || !current()) {
					throw new Error('Selection changed');
				}
				// A hard link publishes flushed bytes atomically and fails on EEXIST.
				await fs.link(staged, markerPath);
				try {
					await fs.rm(staged);
					await verify();
					await fs.rename(temp, this.file);
				} catch (error) {
					if (await fs.readFile(markerPath, 'utf8') === contents) await fs.rm(markerPath);
					throw error;
				}
			} finally {
				await Promise.all([fs.rm(temp, { force: true }), fs.rm(staged, { force: true })]);
			}
		}
		await verify();
		let allowed = new Map<number, PlannedDownload>();
		let excluded = new Map<number, string>(fresh.excluded.map((file) => [file.nodeId, file.reason]));
		let shortfall = fresh.blockers.some((b) => b.code === 'capacity-shortfall');
		return {
			root,
			async refresh() {
				allowed.clear();
				await verify();
				const next = await decide();
				// A complete loss of download grants must still allow the engine
				// to reconcile revocations, with an empty download allowlist.
				if (next.blockers.some((b) => b.code !== 'download-not-confirmed' && b.code !== 'capacity-shortfall')) {
					throw new Error('Drive preflight blocked');
				}
				excluded = new Map(next.excluded.map((file) => [file.nodeId, file.reason]));
				allowed = new Map(next.downloads.map((file) => [file.nodeId, file]));
				shortfall = next.blockers.some((b) => b.code === 'capacity-shortfall');
			},
			get capacityShortfall() {
				return shortfall;
			},
			downloadRevoked(nodeId) {
				const reason = excluded.get(nodeId);
				return reason === 'download-not-granted' || reason === 'traverse-only';
			},
			includes(meta, relPath) {
				const file = allowed.get(meta.nodeId);
				if (!file) {
					if (excluded.has(meta.nodeId)) return false;
					if (shortfall) throw new Error('Insufficient space');
					throw new Error('Node outside snapshot');
				}
				if (meta.traverseOnly || (meta.capabilities !== undefined &&
					(!Array.isArray(meta.capabilities) || !meta.capabilities.includes('download')))) return false;
				if (meta.spaceId !== space.id || file.relPath !== relPath || file.headVersionId !== meta.headVersionId ||
					file.contentSha256 !== meta.contentSha256 || file.bytes !== meta.sizeBytes) throw new Error('Stale head');
				return true;
			},
			async check(nodeId, relPath, plan) {
				const file = allowed.get(nodeId);
				if (!file || file.relPath !== relPath || file.headVersionId !== plan.headVersionId ||
					file.contentSha256 !== plan.contentSha256 || file.bytes !== plan.size) throw new Error('Download denied');
				const edge = await http.visibilitySnapshot(space.id, '0', checkedEpoch, 1);
				if (edge.epoch !== checkedEpoch) throw new Error('Visibility changed');
				await regularSpace();
				const volume = await fs.statfs(root, { bigint: true });
				if (volume.bavail * volume.bsize < BigInt(file.bytes)) throw new Error('Insufficient space');
				await verify();
			},
		};
	}
}
