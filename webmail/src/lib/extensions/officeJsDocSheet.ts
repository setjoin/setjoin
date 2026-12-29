import { SvelteSet } from 'svelte/reactivity';
import type { createOfficeJsHost, OfficeJsIdentity, OfficeJsInspection } from './officeJsHost';

export type OfficeJsSelection = Readonly<{ documentId: string } & (
	| { host: 'Word'; rangeId: string }
	| { host: 'Excel'; worksheetId: string; rowIndex: number; columnIndex: number;
		rowCount: number; columnCount: number }
	| { host: 'PowerPoint'; slideId: string; shapeId: string }
)>;

type Cell = string | number | boolean;
type Content = string | readonly (readonly Cell[])[];
type Permission = 'ReadDocument' | 'WriteDocument' | 'ReadWriteDocument';

export interface OfficeJsDocumentApproval {
	readonly identity: OfficeJsIdentity;
	readonly review: OfficeJsInspection;
	readonly permission: Permission;
	readonly target: OfficeJsSelection;
}

export interface OfficeJsSnapshot {
	readonly target: OfficeJsSelection;
	readonly revision: number;
	readonly value: Content;
}

export interface OfficeJsWrite {
	readonly target: OfficeJsSelection;
	readonly requestId: string;
	readonly baseRevision: number;
	readonly value: Content;
}

export type OfficeJsReceipt = Omit<OfficeJsWrite, 'value'> & (
	| { readonly status: 'saved'; readonly revision: number }
	| { readonly status: 'failed' | 'conflict' | 'unsupported' }
);

/** The trusted host must atomically check authorization, request ID and base revision at commit. */
export type OfficeJsSave = (write: OfficeJsWrite, signal: AbortSignal) => Promise<OfficeJsReceipt>;

export interface OfficeJsDocumentEvent {
	readonly type: 'selected' | 'changed';
	readonly target: OfficeJsSelection;
	readonly revision: number;
}

type Refusal = 'permission-denied' | 'revoked' | 'not-selected' | 'unsupported' | 'conflict'
	| 'busy' | 'duplicate' | 'failed' | 'uncertain';

export class OfficeJsDocumentError extends Error {
	constructor(readonly code: Refusal) {
		super(code);
	}
}

function refuse(code: Refusal): never {
	throw new OfficeJsDocumentError(code);
}

// Capture own data values once. A proxy's property reads can differ from its descriptors.
function ownData(value: unknown, keys: readonly string[]): Record<string, unknown> | null {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
	const proto = Object.getPrototypeOf(value);
	if (proto !== Object.prototype && proto !== null) return null;
	const names = Reflect.ownKeys(value);
	if (names.length !== keys.length || !keys.every(key => names.includes(key))) return null;
	const fields: Record<string, unknown> = {};
	for (const key of keys) {
		const field = Object.getOwnPropertyDescriptor(value, key);
		if (!field?.enumerable || !('value' in field)) return null;
		fields[key] = field.value;
	}
	return fields;
}

function exact<T extends object>(value: T, keys: readonly string[]): T {
	const fields = ownData(value, keys);
	if (!fields) refuse('unsupported');
	return fields as T;
}

function identifier(value: unknown): value is string {
	return typeof value === 'string' && /^[a-zA-Z0-9_][a-zA-Z0-9_.:-]*$/.test(value);
}

function index(value: unknown): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function selection(input: OfficeJsSelection): OfficeJsSelection {
	if (!input) refuse('unsupported');
	const host = Object.getOwnPropertyDescriptor(input, 'host')?.value;
	const keys = host === 'Word' ? ['rangeId'] : host === 'PowerPoint' ? ['slideId', 'shapeId']
		: ['worksheetId', 'rowIndex', 'columnIndex', 'rowCount', 'columnCount'];
	const target = exact(input, ['host', 'documentId', ...keys]);
	if (target.host !== host || !identifier(target.documentId)) refuse('unsupported');
	switch (target.host) {
		case 'Word':
			if (!identifier(target.rangeId)) refuse('unsupported');
			break;
		case 'PowerPoint':
			if (!identifier(target.slideId) || !identifier(target.shapeId)) refuse('unsupported');
			break;
		case 'Excel':
			if (!identifier(target.worksheetId) || !index(target.rowIndex) || !index(target.columnIndex) ||
				!index(target.rowCount) || !index(target.columnCount) || !target.rowCount || !target.columnCount ||
				target.rowIndex + target.rowCount > 1048576 || target.columnIndex + target.columnCount > 16384) {
				refuse('unsupported');
			}
			break;
		default:
			refuse('unsupported');
	}
	return Object.freeze(target);
}

function matches(target: OfficeJsSelection, input: unknown): boolean {
	const fields = ownData(input, Object.keys(target));
	return fields !== null && Object.entries(target).every(([key, value]) => fields[key] === value);
}

function plainText(value: unknown): value is string {
	if (typeof value !== 'string') return false;
	for (const ch of value) {
		const n = ch.charCodeAt(0);
		if ((n < 32 && n !== 9 && n !== 10) || (n >= 127 && n <= 159)) return false;
	}
	return true;
}

function vector(value: unknown, size: number): readonly unknown[] {
	if (!Array.isArray(value) || value.length !== size || Reflect.ownKeys(value).length !== size + 1) {
		refuse('unsupported');
	}
	return Array.from({ length: size }, (_, i): unknown => {
		const field = Object.getOwnPropertyDescriptor(value, i);
		if (!field || !('value' in field)) refuse('unsupported');
		return field.value;
	});
}

function content(target: OfficeJsSelection, value: unknown): Content {
	if (target.host !== 'Excel') return plainText(value) ? value : refuse('unsupported');
	return Object.freeze(vector(value, target.rowCount).map(row =>
		Object.freeze(vector(row, target.columnCount).map(cell => {
			if (typeof cell === 'boolean' || (typeof cell === 'number' && Number.isFinite(cell))) return cell;
			// Excel Range.values may interpret a string with these prefixes as a formula.
			if (plainText(cell) && !/^\s*[=+@-]/.test(cell)) return cell;
			return refuse('unsupported');
		}))
	));
}

function receiptRevision(receipt: OfficeJsReceipt, write: OfficeJsWrite): number {
	const keys = ['target', 'requestId', 'baseRevision', 'status'];
	const result = ownData(receipt, [...keys, 'revision']) ?? ownData(receipt, keys);
	if (!result || !matches(write.target, result.target) || result.requestId !== write.requestId ||
		result.baseRevision !== write.baseRevision) refuse('uncertain');
	switch (result.status) {
		case 'saved':
			if (!Object.hasOwn(result, 'revision') || !index(result.revision) ||
				result.revision <= write.baseRevision) refuse('uncertain');
			return result.revision;
		case 'failed':
		case 'conflict':
		case 'unsupported':
			if (Object.hasOwn(result, 'revision')) refuse('uncertain');
			return refuse(result.status);
		default:
			return refuse('uncertain');
	}
}

interface WriteState {
	readonly attempted: Set<string>;
	pending: string | null;
	revision: number;
}

/** Trusted shell only. Keep open, the host, and the persistence callback outside the add-in. */
export function createOfficeJsDocSheet(
	host: ReturnType<typeof createOfficeJsHost>, approval: OfficeJsDocumentApproval, save: OfficeJsSave
) {
	const { review, permission, identity: owner, target: selected } =
		exact(approval, ['identity', 'review', 'permission', 'target']);
	const identity = Object.freeze({ ...owner });
	const target = selection(selected);
	if (!review || host.review !== review || review.manifest.host !== target.host ||
		(permission !== 'ReadDocument' && permission !== 'WriteDocument' && permission !== 'ReadWriteDocument')) {
		refuse('permission-denied');
	}
	const session = host.approve(identity, review, [permission]) ?? refuse('permission-denied');
	const writes: WriteState = { attempted: new SvelteSet<string>(), pending: null, revision: 0 };

	function open(kind: 'commands' | 'taskPanes', name: string, initial: OfficeJsSnapshot) {
		if (host.review !== review) refuse('revoked');
		const fields = exact(initial, ['target', 'revision', 'value']);
		if (!index(fields.revision)) refuse('unsupported');
		if (!matches(target, fields.target)) refuse('permission-denied');
		const snapshot = Object.freeze({ target, revision: fields.revision, value: content(target, fields.value) });
		if (snapshot.revision < writes.revision) refuse('conflict');
		const entry = session.open(identity, kind, name);
		if (!entry) refuse('permission-denied');
		writes.revision = snapshot.revision;
		return documentEntry(entry, () => host.review === review, permission, snapshot, writes, save);
	}
	return Object.freeze({ open });
}

function documentEntry(
	entry: { signal: AbortSignal; close(): void }, current: () => boolean, permission: Permission,
	initial: OfficeJsSnapshot, writes: WriteState, save: OfficeJsSave
) {
	const { signal } = entry;
	const { target } = initial;
	const listeners = new SvelteSet<(event: OfficeJsDocumentEvent) => void>();
	let snapshot: OfficeJsSnapshot | null = initial;
	let selected = false;
	let notifying = false;
	let cancel: (() => void) | undefined;

	signal.addEventListener('abort', () => {
		snapshot = null;
		selected = false;
		listeners.clear();
		cancel?.();
		cancel = undefined;
	}, { once: true });

	function active(): OfficeJsSnapshot {
		if (!snapshot || signal.aborted || !current()) refuse('revoked');
		return snapshot;
	}

	function subscribe(listener: (event: OfficeJsDocumentEvent) => void) {
		active();
		if (permission === 'WriteDocument') refuse('permission-denied');
		if (typeof listener !== 'function') refuse('unsupported');
		listeners.add(listener);
		return () => listeners.delete(listener);
	}

	function notify(type: OfficeJsDocumentEvent['type']) {
		const event = Object.freeze({ type, target, revision: active().revision });
		let listenerFailures = 0;
		notifying = true;
		try {
			for (const listener of [...listeners]) {
				if (signal.aborted || !current()) break;
				if (!listeners.has(listener)) continue;
				try {
					listener(event);
				} catch {
					// A broken observer must not turn an acknowledged write into a retry.
					listenerFailures++;
				}
			}
		} finally {
			notifying = false;
		}
		// Teardown stops delivery, but an acknowledged change is already committed.
		if (type === 'selected') active();
		return Object.freeze({ ...event, listenerFailures });
	}

	function select(input: OfficeJsSelection) {
		const before = active();
		if (notifying || cancel) refuse('busy');
		selected = false;
		if (!matches(target, input)) refuse('permission-denied');
		if (before.revision !== writes.revision) refuse('conflict');
		selected = true;
		return notify('selected');
	}

	function read() {
		const result = active();
		if (permission === 'WriteDocument') refuse('permission-denied');
		if (!selected) refuse('not-selected');
		if (result.revision !== writes.revision) refuse('conflict');
		return result;
	}

	async function write(input: OfficeJsWrite) {
		const before = active();
		if (permission === 'ReadDocument') refuse('permission-denied');
		if (!selected) refuse('not-selected');
		const fields = ownData(input, ['target', 'requestId', 'baseRevision', 'value']);
		if (!fields) refuse('unsupported');
		const { requestId, baseRevision } = fields;
		if (!identifier(requestId) || !index(baseRevision)) refuse('unsupported');
		if (!matches(target, fields.target)) refuse('permission-denied');
		const value = content(target, fields.value);
		const request = Object.freeze({ target, requestId, baseRevision, value });
		if (writes.attempted.has(requestId)) refuse('duplicate');
		if (writes.pending || notifying) refuse('busy');
		if (baseRevision !== before.revision || baseRevision !== writes.revision) refuse('conflict');
		active();
		writes.attempted.add(requestId);
		writes.pending = requestId;
		try {
			const result = await new Promise<OfficeJsReceipt>((resolve, reject) => {
				cancel = () => {
					writes.pending = null;
					reject(new OfficeJsDocumentError('revoked'));
				};
				save(request, signal).then(resolve, reject);
			});
			cancel = undefined;
			active();
			const revision = receiptRevision(result, request);
			active();
			if (revision <= writes.revision) refuse('conflict');
			writes.revision = revision;
			snapshot = Object.freeze({ target, revision, value });
			return notify('changed');
		} catch (error) {
			cancel = undefined;
			active();
			// Reopen on fresh authoritative state before acting on a conflict or unknown outcome.
			entry.close();
			if (error instanceof OfficeJsDocumentError) throw error;
			return refuse('uncertain');
		} finally {
			// An abort listener may already have started a different entry's write.
			if (writes.pending === requestId) writes.pending = null;
		}
	}

	return Object.freeze({ select, read, write, subscribe, close: entry.close });
}
