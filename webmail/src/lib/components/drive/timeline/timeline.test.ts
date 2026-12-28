import { describe, expect, it } from 'vitest';
import type { MediaScope } from '$lib/drive/photoScanTimeline';
import { filterTimeline, utcTimeline, type TimelineMedia } from './timeline';

const owned = { spaceId: 1, nodeId: 10, versionId: 3, contentSha256: 'a'.repeat(64) };
const shared = { ...owned, nodeId: 20, contentSha256: 'b'.repeat(64) };
const other = { ...owned, spaceId: 2 };
const ownerGrant = { ...owned, ownerId: 7, activeShareUserIds: [] };
const shareGrant = { ...shared, ownerId: 8, activeShareUserIds: [7] };
const scope: MediaScope = {
	viewerId: 7,
	readableBlobs: [ownerGrant, shareGrant, { ...ownerGrant, ...other }]
};
const photo = {
	...owned, name: 'Dawn.jpg', kind: 'photo',
	exif: { dateTimeOriginal: '2024:03:01 00:05:00', offsetTimeOriginal: '+08:00' }
} satisfies TimelineMedia;
const scan = {
	...shared, name: 'Receipt.pdf', kind: 'scan', uploadedAt: '2024-02-29T23:15:00.12-02:00'
} satisfies TimelineMedia;
const screenshot = {
	...other, name: 'Map.png', kind: 'screenshot', capturedAt: '2024-02-29T23:59:59.999Z'
} satisfies TimelineMedia;
const items = Object.freeze([photo, scan, screenshot]);

describe('utcTimeline', () => {
	it('regroups across both sides of leap-day midnight, sorts globally and only emits display metadata', () => {
		const extra = { ...photo, gps: 'private', thumbnailUrl: '/private', ocrText: 'private' };
		expect(utcTimeline(scope, [extra, scan, screenshot])).toStrictEqual([
			{ day: '2024-03-01', items: [
				{ key: '1/20/3', name: 'Receipt.pdf', kind: 'scan', instant: '2024-03-01T01:15:00.120Z', source: 'upload' }
			] },
			{ day: '2024-02-29', items: [
				{ key: '2/10/3', name: 'Map.png', kind: 'screenshot', instant: '2024-02-29T23:59:59.999Z', source: 'capture' },
				{ key: '1/10/3', name: 'Dawn.jpg', kind: 'photo', instant: '2024-02-29T16:05:00.000Z', source: 'exif' }
			] }
		]);
	});

	it('breaks equal-instant ties by full version key regardless of recorded day or input order', () => {
		const same = { ...scan, capturedAt: '2024-02-29T16:05:00Z' };
		const days = utcTimeline(scope, [same, photo]);
		expect(days).toStrictEqual(utcTimeline(scope, [photo, same]));
		expect(days?.map(({ items }) => items.map(({ name }) => name))).toStrictEqual([['Dawn.jpg', 'Receipt.pdf']]);
		expect(utcTimeline(scope, [same, scan])).toBeNull();
	});

	it.each([
		'2024-11-03T01:30:00', '2024-02-30T10:00:00Z', '2024-01-01T00:00:00-00:00',
		'0001-01-01T00:00:00+01:00', '9999-12-31T23:59:59-02:00'
	])('refuses an ambiguous or out-of-range capture %s even with an upload fallback', (capturedAt) => {
		expect(utcTimeline(scope, [{ ...scan, capturedAt }])).toBeNull();
	});

	it('ignores revoked, mismatched and stale versions before counting or reporting date errors', () => {
		const revoked = { ...scope, readableBlobs: [ownerGrant, { ...shareGrant, activeShareUserIds: [9] }] };
		const invalid = { ...photo, name: 'Hidden', capturedAt: 'invalid' };
		expect(utcTimeline(revoked, [
			{ ...scan, uploadedAt: 'invalid' }, { ...invalid, contentSha256: shared.contentSha256 },
			{ ...invalid, versionId: 4 }, { ...invalid, spaceId: 2 }, { ...invalid, nodeId: 11 }, photo
		])).toStrictEqual(utcTimeline(scope, [photo]));
		expect(utcTimeline({ ...scope, viewerId: 0 }, items)).toStrictEqual([]);
		expect(utcTimeline({ ...scope, viewerId: 9 }, items)).toStrictEqual([]);
		const conflict = { ...ownerGrant, contentSha256: shared.contentSha256 };
		expect(utcTimeline({ ...scope, readableBlobs: [ownerGrant, conflict] }, [photo])).toStrictEqual([]);
	});

	it('requires the scan itself and every original, without reading OCR or thumbnail data', () => {
		const first = {
			position: 1, sourcePage: 1, original: owned,
			get ocr(): never { throw new Error('Unexpected OCR access'); }
		};
		const second = { position: 2, sourcePage: 1, original: other };
		const composite = {
			...scan, pages: [first, second],
			get thumbnailUrl(): never { throw new Error('Unexpected thumbnail access'); }
		};
		expect(utcTimeline(scope, [composite])).toStrictEqual(utcTimeline(scope, [scan]));
		expect(utcTimeline({ viewerId: 7, readableBlobs: [ownerGrant, shareGrant] }, [composite])).toStrictEqual([]);
		expect(utcTimeline({ viewerId: 7, readableBlobs: [ownerGrant, { ...ownerGrant, ...other }] }, [composite]))
			.toStrictEqual([]);
		expect(utcTimeline(scope, [{ ...scan, pages: [first, first] }])).toStrictEqual([]);
		expect(utcTimeline(scope, [{ ...scan, pages: [] }])).toStrictEqual([]);
	});
});

describe('filterTimeline', () => {
	it('intersects kind with the UTC day, drops empty groups and keeps the snapshot intact', () => {
		const days = utcTimeline(scope, items);
		if (!days) throw new Error('Expected readable timeline');
		expect(filterTimeline(days, 'scan', '2024-03-01')).toStrictEqual({ count: 1, days: [days[0]] });
		expect(filterTimeline(days, 'scan', '2024-02-29')).toStrictEqual({ count: 0, days: [] });
		expect(filterTimeline(days, 'all', '2024-02-29')).toStrictEqual({ count: 2, days: [days[1]] });
		expect(filterTimeline(days, 'screenshot', '').days[0].items).toStrictEqual([days[1].items[0]]);
		expect(filterTimeline(days, 'all', '')).toStrictEqual({ count: 3, days: utcTimeline(scope, items) });
	});
});
