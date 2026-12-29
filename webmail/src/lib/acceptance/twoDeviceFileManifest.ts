import { canonicalStableId, isSafeWindowsSegment, windowsPathKey } from '../drive/sync/rootSelection';

/** Synthetic final observations. A tombstone retains identity and its last relative path. */
export type FileManifestEntry = Readonly<{
	fileId: string;
	path: string;
	conflictOf: string | null;
	restoreHistory: readonly string[];
}> & (
	| Readonly<{ deleted: false; sizeBytes: number; sha256: string }>
	| Readonly<{ deleted: true; sizeBytes: null; sha256: null }>
);

export interface FileManifest {
	readonly runId: string;
	readonly accountId: string;
	readonly spaceId: string;
	readonly buildId: string;
	readonly unexpectedDeletion: boolean;
	readonly files: readonly FileManifestEntry[];
}

export interface WindowsFileManifest extends FileManifest {
	readonly deviceId: string;
	readonly unconfirmedQueueLoss: boolean;
}

type Source = 'deviceA' | 'deviceB' | 'gateway';
type Difference = 'identity' | 'path' | 'sizeBytes' | 'sha256' | 'deleted' | 'conflictOf' | 'restoreHistory';
type StopReason = 'invalid-manifest' | 'scope-mismatch' | 'same-device' | 'build-mismatch'
	| 'unexpected-deletion' | 'unconfirmed-queue-loss' | 'duplicate-id' | 'duplicate-path'
	| 'deletion-mismatch';

export interface FileComparison {
	readonly fileId: string;
	readonly deviceA: FileManifestEntry | null;
	readonly deviceB: FileManifestEntry | null;
	readonly gateway: FileManifestEntry | null;
	readonly missingFrom: readonly Source[];
	readonly differences: readonly Difference[];
	readonly conflictCopy: boolean;
}

export interface TwoDeviceFileComparison {
	readonly labStatus: 'pending';
	readonly comparison: 'matching' | 'different' | 'incomplete' | 'stopped';
	readonly gatewayMissing: boolean;
	readonly stops: readonly StopReason[];
	readonly files: readonly FileComparison[];
}

function validId(value: string): boolean {
	return typeof value === 'string' && canonicalStableId(value) !== null;
}

// Validate each segment before Windows normalization can collapse traversal or empty segments.
function relativeKey(path: string): string | null {
	if (typeof path !== 'string' || !path.split(/[\\/]/).every(isSafeWindowsSegment)) return null;
	return windowsPathKey('C:/' + path);
}

// A live file cannot also be a directory required by another file in the same inventory.
function hasFileAncestor(paths: ReadonlySet<string>): boolean {
	for (const key of paths) {
		for (let end = key.lastIndexOf('\\'); end > 0; end = key.lastIndexOf('\\', end - 1)) {
			if (paths.has(key.slice(0, end))) return true;
		}
	}
	return false;
}

function validEntry(file: FileManifestEntry): boolean {
	if (!validId(file.fileId) || !Array.isArray(file.restoreHistory)
		|| ![...file.restoreHistory].every(validId)) return false;
	if (file.conflictOf !== null && (!validId(file.conflictOf) || file.conflictOf === file.fileId)) {
		return false;
	}
	if (file.deleted === true) return file.sizeBytes === null && file.sha256 === null;
	return file.deleted === false && Number.isSafeInteger(file.sizeBytes) && file.sizeBytes >= 0
		&& typeof file.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(file.sha256);
}

function snapshot(file: FileManifestEntry): FileManifestEntry {
	const metadata = {
		fileId: file.fileId,
		path: file.path,
		conflictOf: file.conflictOf,
		restoreHistory: Object.freeze([...file.restoreHistory]),
	};
	return file.deleted
		? Object.freeze({ ...metadata, deleted: true as const, sizeBytes: null, sha256: null })
		: Object.freeze({ ...metadata, deleted: false as const, sizeBytes: file.sizeBytes, sha256: file.sha256 });
}

interface Observation {
	readonly source: Source;
	readonly key: string;
	readonly file: FileManifestEntry;
}

function compareFile(
	fileId: string,
	observations: readonly Observation[],
	sources: readonly Source[],
	identityConflicts: ReadonlySet<string>,
): FileComparison {
	const first = observations[0];
	const files = new Map(observations.map(({ source, file }) => [source, file]));
	const differences: Difference[] = [];
	if (identityConflicts.has(fileId)) differences.push('identity');
	if (observations.some(({ key }) => key !== first.key)) differences.push('path');
	const live = observations.map(({ file }) => file).filter((file) => !file.deleted);
	if (live.length && live.length !== observations.length) differences.push('deleted');
	if (live.some((file) => file.sizeBytes !== live[0].sizeBytes)) differences.push('sizeBytes');
	if (live.some((file) => file.sha256.toLowerCase() !== live[0].sha256.toLowerCase())) {
		differences.push('sha256');
	}
	if (observations.some(({ file }) => file.conflictOf !== first.file.conflictOf)) {
		differences.push('conflictOf');
	}
	const history = first.file.restoreHistory;
	if (observations.some(({ file }) => file.restoreHistory.length !== history.length
		|| file.restoreHistory.some((id, i) => id !== history[i]))) differences.push('restoreHistory');
	return Object.freeze({
		fileId,
		deviceA: files.get('deviceA') ?? null,
		deviceB: files.get('deviceB') ?? null,
		gateway: files.get('gateway') ?? null,
		missingFrom: Object.freeze(sources.filter((source) => !files.has(source))),
		differences: Object.freeze(differences),
		conflictCopy: observations.some(({ file }) => file.conflictOf !== null),
	});
}

function checkScope(
	deviceA: WindowsFileManifest,
	deviceB: WindowsFileManifest,
	sources: ReadonlyMap<Source, FileManifest>,
): Set<StopReason> {
	const stops = new Set<StopReason>();
	if (deviceA == null || deviceB == null) {
		stops.add('invalid-manifest');
		return stops;
	}
	for (const manifest of sources.values()) {
		if (![manifest.runId, manifest.accountId, manifest.spaceId, manifest.buildId].every(validId)
			|| !Array.isArray(manifest.files) || typeof manifest.unexpectedDeletion !== 'boolean') {
			stops.add('invalid-manifest');
		}
		if (manifest.accountId !== deviceA.accountId || manifest.spaceId !== deviceA.spaceId
			|| manifest.runId !== deviceA.runId) stops.add('scope-mismatch');
		if (manifest.unexpectedDeletion) stops.add('unexpected-deletion');
	}
	for (const device of [deviceA, deviceB]) {
		if (!validId(device.deviceId) || typeof device.unconfirmedQueueLoss !== 'boolean') {
			stops.add('invalid-manifest');
		}
		if (device.unconfirmedQueueLoss) stops.add('unconfirmed-queue-loss');
	}
	if (deviceA.deviceId === deviceB.deviceId) stops.add('same-device');
	if (deviceA.buildId !== deviceB.buildId) stops.add('build-mismatch');
	return stops;
}

/** Compare evidence only. An absent gateway snapshot says nothing about individual deletions. */
export function compareTwoDeviceFileManifests(
	deviceA: WindowsFileManifest,
	deviceB: WindowsFileManifest,
	gateway: FileManifest | null = null,
): TwoDeviceFileComparison {
	const sources = new Map<Source, FileManifest>([['deviceA', deviceA], ['deviceB', deviceB]]);
	if (gateway !== null) sources.set('gateway', gateway);
	const stops = checkScope(deviceA, deviceB, sources);
	function result(
		comparison: TwoDeviceFileComparison['comparison'],
		files: readonly FileComparison[] = [],
	): TwoDeviceFileComparison {
		return Object.freeze({
			labStatus: 'pending' as const,
			comparison,
			gatewayMissing: gateway === null,
			stops: Object.freeze([...stops].sort()),
			files: Object.freeze(files),
		});
	}
	if (stops.size) return result('stopped');

	const byId = new Map<string, Observation[]>();
	const liveOwners = new Map<string, string>();
	const identityConflicts = new Set<string>();
	for (const [source, manifest] of sources) {
		const ids = new Set<string>();
		const paths = new Set<string>();
		for (const file of manifest.files) {
			const key = relativeKey(file?.path);
			if (key === null || !validEntry(file)) {
				stops.add('invalid-manifest');
				continue;
			}
			if (ids.has(file.fileId)) stops.add('duplicate-id');
			ids.add(file.fileId);
			// A new file may legitimately reuse a tombstone's former path.
			if (!file.deleted) {
				if (paths.has(key)) stops.add('duplicate-path');
				paths.add(key);
				const owner = liveOwners.get(key);
				if (owner !== undefined && owner !== file.fileId) {
					identityConflicts.add(owner);
					identityConflicts.add(file.fileId);
				}
				liveOwners.set(key, file.fileId);
			}
			const observations = byId.get(file.fileId) ?? [];
			observations.push({ source, key, file: snapshot(file) });
			byId.set(file.fileId, observations);
		}
		if (hasFileAncestor(paths)) stops.add('duplicate-path');
	}
	if (stops.size) return result('stopped');

	const present = [...sources.keys()];
	const files = [...byId]
		.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
		.map(([id, observations]) => compareFile(id, observations, present, identityConflicts));
	if (files.some((file) => file.differences.includes('deleted'))) {
		stops.add('deletion-mismatch');
		return result('stopped', files);
	}
	if (files.some((file) => file.missingFrom.length || file.differences.length)) {
		return result('different', files);
	}
	return result(gateway === null || files.length === 0 ? 'incomplete' : 'matching', files);
}
