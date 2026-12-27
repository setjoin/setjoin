// Deterministic metadata model for one managed mirror root. Digests are
// observations supplied by the caller. No content or device access is needed.
import { boundedConflictSiblingName, boundedDedupeName } from './names.js';
import { isSafeWindowsSegment, windowsPathKey } from './rootSelection.js';
import type { Manifest } from './types.js';

type Device = 'A' | 'B';
type Content = Pick<Manifest, 'contentSha256' | 'size'>;

export interface DeviceFile extends Content {
	nodeId: number;
	relPath: string;
	version: number;
	// Tombstones retain the last content metadata, never the bytes.
	tombstone: boolean;
	// A sibling carries the original nodeId and its own non-head version.
	conflict?: boolean;
}

export interface DeviceSnapshot {
	files: readonly DeviceFile[];
	pending: number;
	revoked: boolean;
}

export type DeviceStep =
	| ({ device: Device; op: 'edit'; nodeId: number } & Content)
	| { device: Device; op: 'move'; nodeId: number; relPath: string }
	| { device: Device; op: 'delete'; nodeId: number }
	| { device: Device; op: 'sync' }
	| { op: 'revoke' };

function pathKey(relPath: string): string {
	// Validate before anchoring. The absolute-path helper would otherwise
	// silently resolve traversal and empty components.
	if (!relPath.split(/[\\/]/).every(isSafeWindowsSegment)) {
		throw new Error(`Unsafe Windows relative path: ${relPath}`);
	}
	const key = windowsPathKey('X:/' + relPath);
	if (!key) throw new Error(`Invalid Windows path: ${relPath}`);
	return key.slice(3).replaceAll('\\', '/');
}

export function canonicalManifest(files: readonly DeviceFile[]): DeviceFile[] {
	const paths = new Set<string>();
	const heads = new Set<number>();
	const result = files.map((file) => {
		const relPath = pathKey(file.relPath);
		if (paths.has(relPath)) throw new Error(`Windows path collision: ${relPath}`);
		paths.add(relPath);
		if (!file.conflict) {
			if (heads.has(file.nodeId)) throw new Error(`Duplicate head: ${file.nodeId}`);
			heads.add(file.nodeId);
		}
		if (
			!Number.isSafeInteger(file.nodeId) || file.nodeId <= 0 ||
			!Number.isSafeInteger(file.version) || file.version <= 0 ||
			!Number.isSafeInteger(file.size) || file.size < 0 ||
			typeof file.tombstone !== 'boolean' ||
			typeof file.contentSha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(file.contentSha256)
		) throw new Error(`Invalid file metadata: ${relPath}`);
		return { ...file, relPath, contentSha256: file.contentSha256.toLowerCase() };
	});
	for (const { relPath } of result) {
		for (let i = relPath.indexOf('/'); i !== -1; i = relPath.indexOf('/', i + 1)) {
			if (paths.has(relPath.slice(0, i))) throw new Error(`File blocks directory: ${relPath}`);
		}
	}
	return result.sort((a, b) => a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0);
}

type Pair = Record<Device, DeviceSnapshot>;

/** Compare against an independent oracle so even identical losses fail.
 * Invalid manifests throw. Valid but divergent snapshots return diagnostics. */
export function verifyTwoDeviceConvergence(
	devices: Pair,
	expected: readonly DeviceFile[] | 'revoked',
): string[] {
	const target = canonicalManifest(expected === 'revoked' ? [] : expected);
	const issues: string[] = [];
	for (const device of ['A', 'B'] as const) {
		const snapshot = devices[device];
		if (snapshot.revoked !== (expected === 'revoked')) issues.push(`${device}: access state`);
		if (snapshot.pending !== 0) issues.push(`${device}: pending changes`);
		const actual = new Map(canonicalManifest(snapshot.files).map(file => [file.relPath, file]));
		for (const file of target) {
			const row = actual.get(file.relPath);
			if (!row) {
				issues.push(`${device}: missing ${file.conflict ? 'conflict ' : ''}${file.relPath}`);
				continue;
			}
			for (const field of ['nodeId', 'contentSha256', 'size', 'version', 'tombstone', 'conflict'] as const) {
				if ((file[field] ?? false) !== (row[field] ?? false)) {
					issues.push(`${device}: ${file.relPath} ${field}`);
				}
			}
			actual.delete(file.relPath);
		}
		for (const path of actual.keys()) issues.push(`${device}: unexpected ${path}`);
	}
	return issues;
}

function conflictCopy(head: DeviceFile, edit: DeviceFile, device: Device, files: DeviceFile[]) {
	const start = head.relPath.lastIndexOf('/') + 1;
	const dir = head.relPath.slice(0, start);
	const name = boundedConflictSiblingName(head.relPath.slice(start), `Device ${device}`, '2026-01-01');
	const sibling = boundedDedupeName(name, candidate =>
		files.some(file => file.relPath === pathKey(dir + candidate)));
	return { ...edit, relPath: dir + sibling, conflict: true };
}

/** Local steps remain offline until that device syncs. Each pass drains
 * changes against its last observed versions, then pulls the current tree.
 * Moves follow node identity without advancing the content version. */
export function simulateTwoDevices(seed: readonly DeviceFile[], steps: readonly DeviceStep[]): Pair {
	let server = canonicalManifest(seed);
	let revoked = false;
	function replica() {
		return {
			files: canonicalManifest(server),
			base: new Map<number, DeviceFile>(),
			revoked: false,
		};
	}
	const devices = { A: replica(), B: replica() };
	for (const step of steps) {
		if (step.op === 'revoke') {
			revoked = true;
			continue;
		}
		const local = devices[step.device];
		if (step.op !== 'sync') {
			const file = local.files.find(row => !row.conflict && row.nodeId === step.nodeId);
			if (!file || file.tombstone) throw new Error(`No live head: ${step.nodeId}`);
			if (!local.base.has(file.nodeId)) local.base.set(file.nodeId, { ...file });
			if (step.op === 'edit') {
				file.contentSha256 = step.contentSha256;
				file.size = step.size;
			} else if (step.op === 'move') {
				file.relPath = step.relPath;
			} else {
				file.tombstone = true;
			}
			local.files = canonicalManifest(local.files);
			continue;
		}

		// Access reconciliation precedes uploads, even for a dirty replica.
		if (revoked) {
			local.revoked = true;
			local.files = [];
			local.base.clear();
			continue;
		}
		for (const [id, base] of local.base) {
			const edit = local.files.find(row => !row.conflict && row.nodeId === id)!;
			const head = server.find(row => !row.conflict && row.nodeId === id)!;
			if (head.tombstone && edit.tombstone) continue;
			if (head.tombstone || (head.version !== base.version && edit.tombstone)) {
				throw new Error(`Concurrent deletion: ${id}`);
			}
			if (edit.relPath !== base.relPath) head.relPath = edit.relPath;
			// Sibling versions share the node's sequence with its head.
			const version = server.reduce((latest, row) =>
				row.nodeId === id ? Math.max(latest, row.version) : latest, 0) + 1;
			if (edit.tombstone) {
				head.tombstone = true;
				head.version = version;
			} else if (edit.contentSha256 !== base.contentSha256 || edit.size !== base.size) {
				if (head.version === base.version) {
					Object.assign(head, { contentSha256: edit.contentSha256, size: edit.size, version });
				} else if (head.contentSha256 !== edit.contentSha256 || head.size !== edit.size) {
					server.push(conflictCopy(head, { ...edit, version }, step.device, server));
				}
			}
			server = canonicalManifest(server);
		}
		local.base.clear();
		local.files = canonicalManifest(server);
	}
	function snapshot(local: ReturnType<typeof replica>): DeviceSnapshot {
		return { files: local.files, pending: local.base.size, revoked: local.revoked };
	}
	return { A: snapshot(devices.A), B: snapshot(devices.B) };
}
