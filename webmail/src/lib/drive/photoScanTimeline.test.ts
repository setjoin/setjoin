import { describe, expect, it } from 'vitest';
import {
	buildPhotoTimeline,
	organizeScan,
	type MediaBlob,
	type MediaScope,
	type Photo,
	type ScanPage
} from './photoScanTimeline';

const owned = { spaceId: 1, nodeId: 10, versionId: 2, contentSha256: 'a'.repeat(64) };
const shared = { ...owned, nodeId: 20, contentSha256: 'b'.repeat(64) };
const privateCopy = { ...owned, nodeId: 30 };
const scope: MediaScope = {
	viewerId: 7,
	readableBlobs: [
		{ ...owned, ownerId: 7, activeShareUserIds: [] },
		{ ...shared, ownerId: 8, activeShareUserIds: [7] },
		{ ...privateCopy, ownerId: 8, activeShareUserIds: [9] }
	]
};
const photo: Photo = {
	...owned,
	kind: 'photo',
	exif: { dateTimeOriginal: '2024:06:15 00:15:00', offsetTimeOriginal: '+08:00' },
	uploadedAt: '2024-06-16T10:00:00Z'
};
const screenshot: Photo = { ...shared, kind: 'screenshot', capturedAt: '2024-06-15T00:10:00Z' };
const empty = { ok: true, count: 0, days: [] };
const badTime = { ok: false, reason: 'invalid-time' };

describe('buildPhotoTimeline', () => {
	it('keeps the EXIF day across UTC midnight and sorts by instant within the day', () => {
		const withLocation = { ...photo, gps: 'synthetic', capturedAt: '2024-06-14T16:15:00Z' };
		const timeline = buildPhotoTimeline(scope, [withLocation, screenshot]);
		expect(timeline).toEqual({
			ok: true, count: 2,
			days: [{
				day: '2024-06-15', count: 2,
				items: [
					{
						spaceId: 1, nodeId: 20, versionId: 2, kind: 'screenshot',
						instant: '2024-06-15T00:10:00.000Z', offset: 'Z', source: 'capture'
					},
					{
						spaceId: 1, nodeId: 10, versionId: 2, kind: 'photo',
						instant: '2024-06-14T16:15:00.000Z', offset: '+08:00', source: 'exif'
					}
				]
			}]
		});
		if (!timeline.ok) throw new Error(timeline.reason);
		const day = timeline.days[0];
		for (const part of [timeline, timeline.days, day, day.items, ...day.items]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
		expect(Object.isFrozen(withLocation)).toBe(false);
	});

	it('labels upload fallback, sorts days newest first and searches the recorded day', () => {
		const fallback: Photo = { ...owned, kind: 'photo', uploadedAt: '2024-06-16T23:45:00.125-04:00' };
		const photos = [screenshot, fallback];
		const timeline = buildPhotoTimeline(scope, photos);
		if (!timeline.ok) throw new Error(timeline.reason);
		expect(timeline.days.map((group) => group.day)).toEqual(['2024-06-16', '2024-06-15']);
		expect(timeline.days[0].items[0]).toMatchObject({
			source: 'upload', instant: '2024-06-17T03:45:00.125Z', offset: '-04:00'
		});
		expect(buildPhotoTimeline(scope, photos, { day: '2024-06-16' })).toEqual({
			ok: true, count: 1, days: [timeline.days[0]]
		});
		expect(buildPhotoTimeline(scope, photos, { day: '2024-06-17' })).toEqual(empty);
		expect(buildPhotoTimeline(scope, photos, { day: '2024-02-30' })).toEqual(badTime);
	});

	it('breaks equal-instant ties by reference and rejects duplicate versions', () => {
		const sameTime: Photo = { ...owned, kind: 'photo', capturedAt: '2024-06-15T02:10:00+02:00' };
		const timeline = buildPhotoTimeline(scope, [screenshot, sameTime]);
		expect(timeline).toEqual(buildPhotoTimeline(scope, [sameTime, screenshot]));
		if (!timeline.ok) throw new Error(timeline.reason);
		expect(timeline.days[0].items.map((item) => item.nodeId)).toEqual([10, 20]);
		expect(buildPhotoTimeline(scope, [photo, sameTime])).toEqual({ ok: false, reason: 'duplicate-photo' });
	});

	it('intersects albums with current owner/share visibility before time validation or counting', () => {
		const hidden = { ...screenshot, ...privateCopy, capturedAt: 'corrupt' };
		const photos = [hidden, photo, screenshot];
		const album = [privateCopy, shared, shared];
		expect(buildPhotoTimeline(scope, photos)).toEqual(buildPhotoTimeline(scope, [photo, screenshot]));
		expect(buildPhotoTimeline(scope, photos, { album })).toEqual(buildPhotoTimeline(scope, [screenshot]));
		const revoked = {
			...scope,
			readableBlobs: scope.readableBlobs.map((grant) => ({ ...grant, activeShareUserIds: [] }))
		};
		expect(buildPhotoTimeline(revoked, photos, { album })).toEqual(empty);
		expect(buildPhotoTimeline({ viewerId: 7, readableBlobs: [] }, [photo], { album: [owned] })).toEqual(empty);
		expect(buildPhotoTimeline(scope, photos, { album: [] })).toEqual(empty);
		expect(buildPhotoTimeline({ ...scope, viewerId: 0 }, photos)).toEqual(empty);
	});

	it.each([
		'', '2024-06-15', '2024-11-03T01:30:00', '2024-06-15T00:00:00-00:00',
		'2023-02-29T00:00:00Z', '2024-04-31T00:00:00Z', '2024-06-15T24:00:00Z',
		'2024-06-15T00:00:60Z', '2024-06-15T00:00:00+14:01', '2024-06-15T00:00:00+01:60',
		'2024-06-15T00:00:00Z\n', '2024-06-15T00:00:00.1234Z'
	])('refuses an invalid or ambiguous timestamp %j even with a valid upload', (capturedAt) => {
		const invalid = { ...screenshot, capturedAt, uploadedAt: '2024-06-16T00:00:00Z' };
		expect(buildPhotoTimeline(scope, [photo, invalid])).toEqual(badTime);
	});

	it('refuses incomplete, impossible or inconsistent EXIF and missing fallback', () => {
		const ambiguous = { dateTimeOriginal: '2024:11:03 01:30:00' };
		expect(buildPhotoTimeline(scope, [{ ...photo, exif: ambiguous }])).toEqual(badTime);
		const impossible = { dateTimeOriginal: '2024:02:30 07:30:00', offsetTimeOriginal: '+01:00' };
		expect(buildPhotoTimeline(scope, [{ ...photo, exif: impossible }])).toEqual(badTime);
		expect(buildPhotoTimeline(scope, [{ ...photo, capturedAt: '2024-06-15T00:15:00Z' }])).toEqual(badTime);
		expect(buildPhotoTimeline(scope, [{ ...photo, uploadedAt: 'unknown' }])).toEqual(badTime);
		expect(buildPhotoTimeline(scope, [{ ...owned, kind: 'photo' }])).toEqual(badTime);
	});
});

const capabilities = { deskew: true, ocr: true, multiPagePdf: true };
const deskew = { status: 'ready', processing: 'local', engine: 'align-1', degrees: -1.25 } as const;
const ocr = {
	status: 'ready', processing: 'local', engine: 'reader-2', language: 'zh-Hans', confidence: 0.94
} as const;
const first: ScanPage = { position: 1, original: owned, sourcePage: 2, deskew, ocr };
const second: ScanPage = { position: 2, original: owned, sourcePage: 1 };

describe('organizeScan', () => {
	it('orders source pages without mutating input and projects only local processing metadata', () => {
		const recognized = { ...ocr, text: 'synthetic', gps: 'synthetic' };
		const pages = Object.freeze([second, { ...first, ocr: recognized }]);
		const scan = organizeScan(scope, pages, capabilities);
		const original = { spaceId: 1, nodeId: 10, versionId: 2 };
		expect(scan).toEqual({
			ok: true, canCreateMultiPagePdf: true,
			pages: [
				{ position: 1, original, sourcePage: 2, deskew, ocr },
				{ position: 2, original, sourcePage: 1, deskew: { status: 'not-run' }, ocr: { status: 'not-run' } }
			]
		});
		if (!scan.ok) throw new Error(scan.reason);
		const page = scan.pages[0];
		for (const part of [scan, scan.pages, page, page.original, page.deskew, page.ocr]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
		expect(pages[0]).toBe(second);
		expect(Object.isFrozen(recognized)).toBe(false);
	});

	it('keeps originals when capabilities are missing or processing fails', () => {
		const disabled = { deskew: false, ocr: false, multiPagePdf: false };
		const scan = organizeScan(scope, [first, second], disabled);
		if (!scan.ok) throw new Error(scan.reason);
		expect(scan.canCreateMultiPagePdf).toBe(false);
		expect(scan.pages[0]).toMatchObject({
			original: { nodeId: 10 }, deskew: { status: 'unavailable' }, ocr: { status: 'unavailable' }
		});
		const failed: ScanPage = { ...first, ocr: { status: 'failed' }, deskew: { status: 'failed' } };
		const corrupt = { ...first, deskew: { ...deskew, degrees: NaN }, ocr: { ...ocr, confidence: 2 } };
		for (const page of [failed, corrupt]) {
			expect(organizeScan(scope, [page], capabilities)).toMatchObject({
				ok: true, canCreateMultiPagePdf: false,
				pages: [{
					original: { nodeId: 10, versionId: 2 }, sourcePage: 2,
					deskew: { status: 'failed' }, ocr: { status: 'failed' }
				}]
			});
		}
	});

	it('rejects empty, missing, fractional, duplicate and repeated source pages', () => {
		for (const pages of [
			[], [second], [first, { ...second, position: 1 }], [{ ...first, position: 1.5 }],
			[{ ...first, sourcePage: 0 }], [first, { ...second, sourcePage: 2 }]
		]) {
			expect(organizeScan(scope, pages, capabilities)).toEqual({ ok: false, reason: 'invalid-pages' });
		}
	});

	it('filters mismatched blobs and refuses scans atomically before reporting page errors', () => {
		const mismatches: MediaBlob[] = [
			privateCopy, { ...owned, spaceId: 2 }, { ...owned, versionId: 3 },
			{ ...owned, contentSha256: shared.contentSha256 }, { ...owned, contentSha256: '' }
		];
		for (const original of mismatches) {
			expect(buildPhotoTimeline(scope, [{ ...photo, ...original }])).toEqual(empty);
			expect(organizeScan(scope, [first, { ...second, original, position: 5 }], capabilities))
				.toEqual({ ok: false, reason: 'unavailable' });
		}
		const conflicting = { ...scope.readableBlobs[0], contentSha256: 'c'.repeat(64) };
		const uncertain = { ...scope, readableBlobs: [...scope.readableBlobs, conflicting] };
		expect(organizeScan(uncertain, [first], capabilities)).toEqual({ ok: false, reason: 'unavailable' });
	});
});
