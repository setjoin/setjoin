/** Presentation only. Rebuild from the current Drive snapshot after an access change. */
export interface MediaRef {
	readonly spaceId: number;
	readonly nodeId: number;
	readonly versionId: number;
}

export interface MediaBlob extends MediaRef {
	readonly contentSha256: string;
}

export interface MediaScope {
	readonly viewerId: number;
	/** Current readable versions supplied independently of album and scan membership. */
	readonly readableBlobs: readonly (MediaBlob & {
		readonly ownerId: number;
		readonly activeShareUserIds: readonly number[];
	})[];
}

export interface Photo extends MediaBlob {
	readonly kind: 'photo' | 'screenshot';
	readonly exif?: {
		readonly dateTimeOriginal: string;
		readonly offsetTimeOriginal?: string;
	};
	readonly capturedAt?: string;
	readonly uploadedAt?: string;
}

export interface TimelineItem extends MediaRef {
	readonly kind: Photo['kind'];
	readonly instant: string;
	readonly offset: string;
	readonly source: 'exif' | 'capture' | 'upload';
}

export interface TimelineDay {
	readonly day: string;
	readonly count: number;
	readonly items: readonly TimelineItem[];
}

export type PhotoTimeline =
	| { readonly ok: true; readonly count: number; readonly days: readonly TimelineDay[] }
	| { readonly ok: false; readonly reason: 'invalid-time' | 'duplicate-photo' | 'invalid-kind' };

function validId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function versionKey(ref: MediaRef): string {
	return `${ref.spaceId}/${ref.nodeId}/${ref.versionId}`;
}

function validRef(ref: MediaRef): boolean {
	return validId(ref?.spaceId) && validId(ref.nodeId) && validId(ref.versionId);
}

function reference({ spaceId, nodeId, versionId }: MediaRef): MediaRef {
	return Object.freeze({ spaceId, nodeId, versionId });
}

function visibility({ viewerId, readableBlobs }: MediaScope): (blob: MediaBlob) => boolean {
	const versions = new Map<string, string | null>();
	if (!validId(viewerId)) return () => false;
	for (const grant of readableBlobs) {
		if (!validRef(grant) || !validId(grant.ownerId)) continue;
		const shared = Array.isArray(grant.activeShareUserIds) && grant.activeShareUserIds.includes(viewerId);
		if (grant.ownerId !== viewerId && !shared) continue;
		const key = versionKey(grant);
		// A version must resolve to exactly one readable original, even with deduplication.
		const hash = grant.contentSha256;
		if (typeof hash !== 'string' || !/^[a-f0-9]{64}$/.test(hash)) continue;
		versions.set(key, versions.has(key) && versions.get(key) !== hash ? null : hash);
	}
	return (blob) => validRef(blob) && typeof blob.contentSha256 === 'string' &&
		versions.get(versionKey(blob)) === blob.contentSha256;
}

const instantPattern = /^(\d{4}-\d{2}-\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?(Z|[+-]\d{2}:[0-5]\d)$/;
const exifPattern = /^(\d{4}):(\d{2}):(\d{2}) (\d{2}:\d{2}:\d{2})$/;

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) return false;
	// Reject rollover (e.g. February 30) before applying the explicit offset.
	const date = new Date(day + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

function parseTime(value: string | undefined, source: TimelineItem['source']) {
	if (typeof value !== 'string') return null;
	const match = instantPattern.exec(value);
	if (!match || !validDay(match[1])) return null;
	const day = match[1];
	const offset = match[2];
	// RFC 3339 -00:00 means the local offset is unknown.
	if (offset === '-00:00' || (offset !== 'Z' && offset.slice(1) > '14:00')) return null;
	const date = new Date(value);
	if (!Number.isFinite(date.getTime())) return null;
	return { day, instant: date.toISOString(), offset, source };
}

function photoTime(photo: Photo) {
	const capture = parseTime(photo.capturedAt, 'capture');
	const upload = parseTime(photo.uploadedAt, 'upload');
	if (photo.capturedAt !== undefined && !capture) return null;
	if (photo.uploadedAt !== undefined && !upload) return null;
	if (photo.exif === undefined) return capture ?? upload;

	// EXIF wall time without OffsetTimeOriginal cannot disambiguate a DST fold.
	const original = photo.exif?.dateTimeOriginal;
	const offset = photo.exif?.offsetTimeOriginal;
	if (typeof original !== 'string' || typeof offset !== 'string' || !/^[+-]\d{2}:\d{2}$/.test(offset)) return null;
	const parts = exifPattern.exec(original);
	if (!parts) return null;
	const exif = parseTime(`${parts[1]}-${parts[2]}-${parts[3]}T${parts[4]}${offset}`, 'exif');
	if (!exif || (capture && capture.instant !== exif.instant)) return null;
	return exif;
}

function newestFirst(a: TimelineItem, b: TimelineItem): number {
	return Date.parse(b.instant) - Date.parse(a.instant) ||
		a.spaceId - b.spaceId || a.nodeId - b.nodeId || a.versionId - b.versionId;
}

/** Group by the recorded local calendar day. Upload fallback retains its own day and label. */
export function buildPhotoTimeline(
	scope: MediaScope,
	photos: readonly Photo[],
	filter: { readonly day?: string; readonly album?: readonly MediaRef[] } = {}
): PhotoTimeline {
	if (filter.day !== undefined && !validDay(filter.day)) {
		return Object.freeze({ ok: false, reason: 'invalid-time' });
	}
	const visible = visibility(scope);
	const album = filter.album && new Set(filter.album.filter(validRef).map(versionKey));
	const seen = new Set<string>();
	const groups = new Map<string, TimelineItem[]>();
	let count = 0;
	for (const photo of photos) {
		if (!visible(photo)) continue;
		const key = versionKey(photo);
		if (album && !album.has(key)) continue;
		if (seen.has(key)) return Object.freeze({ ok: false, reason: 'duplicate-photo' });
		seen.add(key);
		if (photo.kind !== 'photo' && photo.kind !== 'screenshot') {
			return Object.freeze({ ok: false, reason: 'invalid-kind' });
		}
		const time = photoTime(photo);
		if (!time) return Object.freeze({ ok: false, reason: 'invalid-time' });
		const { day, instant, offset, source } = time;
		if (filter.day !== undefined && filter.day !== day) continue;
		const items = groups.get(day) ?? [];
		items.push(Object.freeze({ ...reference(photo), kind: photo.kind, instant, offset, source }));
		groups.set(day, items);
		count++;
	}
	const days = [...groups.keys()].sort().reverse().map((day) => {
		const items = groups.get(day) ?? [];
		return Object.freeze({ day, count: items.length, items: Object.freeze(items.sort(newestFirst)) });
	});
	return Object.freeze({ ok: true, count, days: Object.freeze(days) });
}

export interface ScanCapabilities {
	readonly deskew: boolean;
	readonly ocr: boolean;
	readonly multiPagePdf: boolean;
}

type LocalResult<T> = Readonly<{
	status: 'ready';
	engine: string;
	processing: 'local';
} & T>;

type Attempt<T> = LocalResult<T> | { readonly status: 'failed' };
type ProcessingState<T> = Attempt<T> | { readonly status: 'unavailable' | 'not-run' };
type Deskew = { degrees: number };
type Ocr = { language: string; confidence: number };

export interface ScanPage {
	/** Both the requested position and the page within the immutable source are one-based. */
	readonly position: number;
	readonly original: MediaBlob;
	readonly sourcePage: number;
	readonly deskew?: Attempt<Deskew>;
	readonly ocr?: Attempt<Ocr>;
}

export interface OrganizedPage {
	readonly position: number;
	readonly original: MediaRef;
	readonly sourcePage: number;
	readonly deskew: ProcessingState<Deskew>;
	readonly ocr: ProcessingState<Ocr>;
}

export type OrganizedScan =
	| { readonly ok: true; readonly pages: readonly OrganizedPage[]; readonly canCreateMultiPagePdf: boolean }
	| { readonly ok: false; readonly reason: 'unavailable' | 'invalid-pages' };

const unavailable = Object.freeze({ status: 'unavailable' } as const);
const notRun = Object.freeze({ status: 'not-run' } as const);
const failed = Object.freeze({ status: 'failed' } as const);

function localEngine(result: LocalResult<Deskew | Ocr>): boolean {
	return result.processing === 'local' &&
		typeof result.engine === 'string' && /^[\w.-]{1,64}$/.test(result.engine);
}

function deskewState(enabled: boolean, result: ScanPage['deskew']): ProcessingState<Deskew> {
	if (enabled !== true) return unavailable;
	if (result === undefined) return notRun;
	if (result?.status !== 'ready' || !localEngine(result) ||
		!Number.isFinite(result.degrees) || Math.abs(result.degrees) > 180) return failed;
	return Object.freeze({
		status: 'ready', processing: 'local', engine: result.engine, degrees: result.degrees
	});
}

function ocrState(enabled: boolean, result: ScanPage['ocr']): ProcessingState<Ocr> {
	if (enabled !== true) return unavailable;
	if (result === undefined) return notRun;
	if (result?.status !== 'ready' || !localEngine(result) ||
		typeof result.language !== 'string' || !/^[a-z]{2,3}(?:-[a-z0-9]{1,8})*$/i.test(result.language) ||
		!Number.isFinite(result.confidence) || result.confidence < 0 || result.confidence > 1) return failed;
	return Object.freeze({
		status: 'ready', processing: 'local', engine: result.engine,
		language: result.language, confidence: result.confidence
	});
}

/** Refuse the entire document on lost access. Failed processing leaves each original intact. */
export function organizeScan(
	scope: MediaScope,
	pages: readonly ScanPage[],
	capabilities: ScanCapabilities
): OrganizedScan {
	const visible = visibility(scope);
	for (const page of pages) {
		if (!visible(page.original)) return Object.freeze({ ok: false, reason: 'unavailable' });
	}
	if (!pages.length) return Object.freeze({ ok: false, reason: 'invalid-pages' });
	const ordered = [...pages].sort((a, b) => a.position - b.position);
	const sources = new Set<string>();
	const result: OrganizedPage[] = [];
	for (const page of ordered) {
		const { position, original, sourcePage } = page;
		const key = `${versionKey(original)}/${sourcePage}`;
		if (position !== result.length + 1 || !validId(sourcePage) || sources.has(key)) {
			return Object.freeze({ ok: false, reason: 'invalid-pages' });
		}
		sources.add(key);
		result.push(Object.freeze({
			position, original: reference(original), sourcePage,
			deskew: deskewState(capabilities.deskew, page.deskew),
			ocr: ocrState(capabilities.ocr, page.ocr)
		}));
	}
	return Object.freeze({
		ok: true,
		pages: Object.freeze(result),
		canCreateMultiPagePdf: result.length > 1 && capabilities.multiPagePdf === true
	});
}
