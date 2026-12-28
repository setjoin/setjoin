import {
	buildPhotoTimeline,
	organizeScan,
	type MediaRef,
	type MediaScope,
	type Photo,
	type ScanPage,
	type TimelineItem
} from '$lib/drive/photoScanTimeline';

type Scan = Omit<Photo, 'kind' | 'exif'> & {
	readonly kind: 'scan';
	/** A standalone scan is a single Drive blob. Composite scans also require every source page. */
	readonly pages?: readonly Pick<ScanPage, 'original' | 'position' | 'sourcePage'>[];
};

export type TimelineMedia = (Photo | Scan) & { readonly name: string };
export type KindFilter = 'all' | TimelineMedia['kind'];

interface Entry {
	readonly key: string;
	readonly name: string;
	readonly kind: TimelineMedia['kind'];
	readonly instant: string;
	readonly source: TimelineItem['source'];
}

interface Day {
	readonly day: string;
	readonly items: readonly Entry[];
}

function versionKey(ref: MediaRef): string {
	return `${ref.spaceId}/${ref.nodeId}/${ref.versionId}`;
}

// Only the timestamp and blob reference go to the shared photo parser.
function scanTimestamp(scan: Scan): Photo {
	const { spaceId, nodeId, versionId, contentSha256, capturedAt, uploadedAt } = scan;
	return { spaceId, nodeId, versionId, contentSha256, capturedAt, uploadedAt, kind: 'photo' };
}

function newestFirst(a: Entry, b: Entry): number {
	// The Drive parser returns fixed-precision ISO UTC strings.
	if (a.instant !== b.instant) return a.instant > b.instant ? -1 : 1;
	return a.key < b.key ? -1 : a.key > b.key ? 1 : 0;
}

/** Rebuild on every scope change. A null result indicates inconsistent readable metadata. */
export function utcTimeline(scope: MediaScope, items: readonly TimelineMedia[]): readonly Day[] | null {
	// Keep all grants for a version together, including conflicting digests. The Drive
	// helpers own visibility. Indexing avoids rescanning the full snapshot for each item.
	const grants = Map.groupBy(scope.readableBlobs, (grant) => versionKey(grant));
	const entries = new Map<string, Entry>();
	for (const item of items) {
		const key = versionKey(item);
		const readableBlobs = grants.get(key);
		if (!readableBlobs) continue;

		if (item.kind === 'scan' && item.pages !== undefined) {
			const pages = item.pages.map(({ original, position, sourcePage }) => ({ original, position, sourcePage }));
			const pageScope = {
				viewerId: scope.viewerId,
				readableBlobs: pages.flatMap(({ original }) => grants.get(versionKey(original)) ?? [])
			};
			if (!organizeScan(pageScope, pages, { deskew: false, ocr: false, multiPagePdf: false }).ok) continue;
		}

		const candidate = item.kind === 'scan' ? scanTimestamp(item) : item;
		const result = buildPhotoTimeline({ viewerId: scope.viewerId, readableBlobs }, [candidate]);
		if (!result.ok) return null;
		const time = result.days[0]?.items[0];
		if (!time) continue;
		// An offset at the limits of the calendar can move UTC outside years 0001–9999.
		if (entries.has(key) || !/^\d{4}-/.test(time.instant) || time.instant.startsWith('0000')) return null;
		entries.set(key, { key, name: item.name, kind: item.kind, instant: time.instant, source: time.source });
	}

	// Recorded days can overlap across offsets. Sort all instants before bucketing in UTC.
	const sorted = [...entries.values()].sort(newestFirst);
	return Array.from(Map.groupBy(sorted, (item) => item.instant.slice(0, 10)), ([day, items]) => ({ day, items }));
}

export function filterTimeline(days: readonly Day[], kind: KindFilter, utcDay: string) {
	const matches: Day[] = [];
	let count = 0;
	for (const group of days) {
		if (utcDay && group.day !== utcDay) continue;
		const items = kind === 'all' ? group.items : group.items.filter((item) => item.kind === kind);
		if (!items.length) continue;
		matches.push({ day: group.day, items });
		count += items.length;
	}
	return { days: matches, count };
}
