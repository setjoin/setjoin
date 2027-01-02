import { SvelteSet } from 'svelte/reactivity';
import type { components } from '$lib/edge/schema';

type Schema = components['schemas'];
export type FileMeta = Pick<Schema['Drive.DriveNodeMeta'],
	'nodeId' | 'spaceId' | 'name' | 'kind' | 'deletedAt' | 'traverseOnly' | 'capabilities' |
	'headVersionId' | 'contentSha256' | 'contentType'>;
export type Version = Pick<Schema['Drive.DriveVersion'],
	'id' | 'sha256' | 'branchId' | 'authorName' | 'createdAt' | 'contentType' |
	'deleteProtected' | 'effectiveDeleteProtected' | 'legalHoldActive' | 'wormActive'>;

const formats = {
	docx: { route: 'word', mime: 'wordprocessingml.document' },
	xlsx: { route: 'excel', mime: 'spreadsheetml.sheet' },
	pptx: { route: 'powerpoint', mime: 'presentationml.presentation' }
} as const;
type Format = keyof typeof formats;

export interface History {
	file: FileMeta;
	versions: readonly Version[];
	head: Version;
	format: Format | null;
	destination: string | null;
	writable: boolean;
}

function positive(id: number | null): id is number {
	return id !== null && Number.isSafeInteger(id) && id > 0;
}

export function parseFileId(values: readonly string[]) {
	if (values.length !== 1 || !/^[1-9]\d*$/.test(values[0])) return null;
	const id = Number(values[0]);
	return positive(id) ? id : null;
}

function matchesType(format: Format, type: Version['contentType']) {
	if (type == null || type === '') return true;
	if (typeof type !== 'string') return false;
	const mime = type.toLowerCase().split(';')[0].trim();
	return mime === 'application/octet-stream' ||
		mime === 'application/vnd.openxmlformats-officedocument.' + formats[format].mime;
}

function fileFormat(file: FileMeta, head: Version): Format | null {
	const ext = file.name.slice(file.name.lastIndexOf('.') + 1).toLowerCase();
	if (file.name.lastIndexOf('.') < 1 || (ext !== 'docx' && ext !== 'xlsx' && ext !== 'pptx')) return null;
	return matchesType(ext, file.contentType) && matchesType(ext, head.contentType) ? ext : null;
}

function clear(version: Version) {
	return version.deleteProtected === false && version.effectiveDeleteProtected === false &&
		version.legalHoldActive === false && version.wormActive === false;
}

export function readableFile(id: number, rows: readonly FileMeta[]): FileMeta | null {
	if (!positive(id) || !Array.isArray(rows) || rows.length !== 1) return null;
	const [file] = rows;
	if (file?.nodeId !== id || !positive(file.spaceId) || file.kind !== 'file' ||
		file.deletedAt !== null || file.traverseOnly !== false || typeof file.name !== 'string' ||
		!file.name.trim() || !Array.isArray(file.capabilities) || !file.capabilities.includes('read_metadata')) return null;
	return file;
}

// Only Drive metadata identifies the main version. A newer row can belong to a branch.
export function historyFor(file: FileMeta, versions: readonly Version[]): History | null {
	if (!Array.isArray(versions)) return null;
	const ids = new SvelteSet<number>();
	for (const row of versions) {
		if (!row || !positive(row.id) || ids.has(row.id) || (row.branchId !== null && !positive(row.branchId))
			|| typeof row.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(row.sha256)
			|| typeof row.createdAt !== 'string' || !Number.isFinite(Date.parse(row.createdAt))
			|| (row.authorName != null && typeof row.authorName !== 'string')) return null;
		ids.add(row.id);
	}
	const head: Version | undefined = versions.find(row => row.id === file.headVersionId);
	if (!head || head.branchId !== null || head.sha256 !== file.contentSha256) return null;
	const format = fileFormat(file, head);
	const download = file.capabilities.includes('download');
	const writable = !!format && download && file.capabilities.includes('modify_content') && clear(head);
	const destination = format && download ? '/office/' + formats[format].route + '?fileId=' + file.nodeId : null;
	return { file, versions, head, format, destination, writable };
}

export function canRestore(history: History, source: Version) {
	return history.writable && history.format !== null && source.id !== history.head.id &&
		matchesType(history.format, source.contentType);
}

export function selectRestore(history: History, sourceId: number) {
	const source = history.versions.find(row => row.id === sourceId);
	if (!source || !canRestore(history, source)) return null;
	const { file, head } = history;
	return {
		fileId: file.nodeId, spaceId: file.spaceId, name: file.name,
		baseVersionId: head.id, baseDigest: head.sha256, versionId: source.id, digest: source.sha256
	};
}

export type Selection = NonNullable<ReturnType<typeof selectRestore>>;

// Pin both versions across the confirmation and the final preflight read.
export function confirmedRestore(history: History, selected: Selection, input: string) {
	const fresh = selectRestore(history, selected.versionId);
	if (!fresh || fresh.fileId !== selected.fileId || fresh.spaceId !== selected.spaceId ||
		fresh.name !== selected.name || fresh.baseVersionId !== selected.baseVersionId ||
		fresh.baseDigest !== selected.baseDigest || fresh.digest !== selected.digest ||
		input !== fresh.digest) return null;
	return { id: fresh.fileId, versionId: fresh.versionId, baseVersionId: fresh.baseVersionId };
}

export function restoreOutcome(
	before: History, history: History, selected: Selection, result: Schema['Drive.PutVersionResult']
): 'uncertain' | 'conflictReplay' | 'conflict' | 'replayed' | 'restored' {
	if (!result || history.file.nodeId !== selected.fileId || history.file.spaceId !== selected.spaceId ||
		typeof result.conflict !== 'boolean' || (result.replayed !== undefined && typeof result.replayed !== 'boolean') ||
		!positive(result.headVersionId) || result.versionId === selected.versionId ||
		result.versionId === selected.baseVersionId || result.wormPending !== false) return 'uncertain';
	if (!result.replayed && before.versions.some(row => row.id === result.versionId)) return 'uncertain';
	if (history.versions.find(row => row.id === result.headVersionId)?.branchId !== null) return 'uncertain';
	const saved = history.versions.find(row => row.id === result.versionId);
	if (!saved || saved.sha256 !== selected.digest || saved.branchId !== result.branchId) return 'uncertain';
	if (result.conflict) {
		if (!positive(saved.branchId) || result.headVersionId === saved.id) return 'uncertain';
		return result.replayed ? 'conflictReplay' : 'conflict';
	}
	if (saved.branchId !== null) return 'uncertain';
	if (result.replayed) return 'replayed';
	return result.headVersionId === saved.id && history.head.id === saved.id ? 'restored' : 'uncertain';
}

type Key = Pick<KeyboardEvent, 'key' | 'shiftKey' | 'altKey' | 'ctrlKey' | 'metaKey' |
	'defaultPrevented' | 'repeat' | 'isComposing'>;

// Dialog owns the topmost focus trap, including reverse Tab and return to the trigger.
export function keyboardAction(event: Key, state: { trapped: boolean; typing: boolean; editor: boolean }) {
	if (state.trapped) return 'delegate';
	if (event.defaultPrevented || event.repeat || event.isComposing || state.typing ||
		!event.altKey || !event.shiftKey || event.ctrlKey || event.metaKey) return null;
	const key = event.key.toLowerCase();
	if (key === 'v') return 'history';
	if (key === 'o' && state.editor) return 'editor';
	return null;
}
