import { describe, expect, it } from 'vitest';
import { formatTimestamp, validateAudioBookmarks, type AudioBookmarkSnapshot } from './audioBookmarks';

const now = 1_800_000_000_000;
const mark = { blockId: 'block-a', offsetMs: 1200, label: 'Opening' };
const page = {
	sectionId: 'section-a', access: 'unlocked', relockAtMs: now + 60_000,
	pageId: 'page-a', recordingId: 'clip-a', durationMs: 1200,
	playback: 'playable', canRecover: true, bookmarks: [mark]
} satisfies AudioBookmarkSnapshot;

describe('Recording bookmark validation', () => {
	it('projects only display fields, preserves ties and accepts both endpoints without mutating input', () => {
		const first = { blockId: 'block-b', offsetMs: 0, label: 'First' };
		const second = { blockId: 'block-c', offsetMs: 0, label: 'Second' };
		const bookmarks = Object.freeze([
			{ ...mark, label: ' \u202eOpening\u2069\u0000 ', preview: 'hidden' }, first, second
		]);
		const input = { ...page, bookmarks, body: 'hidden' };
		expect(validateAudioBookmarks(input, now)).toEqual({ ...page, bookmarks: [first, second, mark] });
		expect(bookmarks[0].blockId).toBe(mark.blockId);
	});

	it.each(['missing', 'revoked'] as const)('keeps authorized notes when playback is %s', playback => {
		const input = { ...page, playback, canRecover: false };
		expect(validateAudioBookmarks(input, now)).toEqual(input);
	});

	it('distinguishes an empty open index from unavailable data', () => {
		const input = { ...page, access: 'open', relockAtMs: undefined, bookmarks: [] };
		expect(validateAudioBookmarks(input, now)).toMatchObject({ access: 'open', bookmarks: [] });
		expect(validateAudioBookmarks(null, now)).toBeNull();
		expect(validateAudioBookmarks(page, NaN)).toBeNull();
	});

	it.each([
		{ access: 'unknown' }, { access: 'open' }, { access: 'locked' },
		{ sectionId: '' }, { pageId: 'page\u202e' }, { recordingId: 'x'.repeat(129) },
		{ playback: 'unknown' }, { canRecover: 'true' }, { retryAtMs: now },
		{ relockAtMs: undefined }, { relockAtMs: now + 86_400_001 }, { relockAtMs: 0 },
		{ durationMs: 0 }, { durationMs: Number.MAX_SAFE_INTEGER + 1 }, { durationMs: 0.1 },
		{ bookmarks: null }, { bookmarks: [null] }, { bookmarks: [mark, { ...mark, offsetMs: 0 }] },
		{ bookmarks: Array.from({ length: 2001 }, (_, i) => ({ ...mark, blockId: String(i) })) }
	])('rejects malformed or ambiguous snapshots %#', patch => {
		expect(validateAudioBookmarks({ ...page, ...patch }, now)).toBeNull();
	});

	it.each([
		{ offsetMs: -1 }, { offsetMs: 0.5 }, { offsetMs: NaN }, { offsetMs: Infinity },
		{ offsetMs: 1201 }, { offsetMs: '1' }, { blockId: 'bad id' }, { label: null },
		{ label: ' \u2069 ' }, { label: 'x'.repeat(201) }
	])('rejects a malformed bookmark without publishing a partial list %#', patch => {
		const other = { ...mark, blockId: 'block-b', ...patch };
		expect(validateAudioBookmarks({ ...page, bookmarks: [mark, other] }, now)).toBeNull();
	});

	it('does not inspect protected data when locked or exactly at expiry', () => {
		const locked = { access: 'locked', sectionId: page.sectionId };
		for (const gate of [locked, { ...page, relockAtMs: now }]) {
			const input = {
				...gate,
				get pageId(): string { throw new Error('Private page read'); },
				get bookmarks(): never { throw new Error('Private list read'); }
			};
			expect(validateAudioBookmarks(input, now)).toEqual(locked);
		}
	});

	it('enforces bounded lock backoff and clears it at the exact deadline', () => {
		const locked = { access: 'locked', sectionId: page.sectionId };
		const waiting = { ...locked, retryAtMs: now + 300_000 };
		expect(validateAudioBookmarks(waiting, now)).toEqual(waiting);
		expect(validateAudioBookmarks(waiting, waiting.retryAtMs)).toEqual(locked);
		expect(validateAudioBookmarks(waiting, now - 1)).toBeNull();
		expect(validateAudioBookmarks({ ...locked, retryAtMs: NaN }, now)).toBeNull();
	});

	it.each([
		[0, '00:00:00.000'], [1, '00:00:00.001'], [59_999, '00:00:59.999'],
		[3_661_005, '01:01:01.005'], [360_000_000, '100:00:00.000']
	] as const)('formats %i ms without losing precision or wrapping the day', (ms, timestamp) => {
		expect(formatTimestamp(ms)).toBe(timestamp);
	});
});
