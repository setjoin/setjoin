import { describe, expect, it } from 'vitest';
import { copy, sampleDeck } from './copy';
import {
	clock, frameAt, planTimeline, presenterNotes, validDuration, validTrim, viewerFrame, zoom,
	type Slide, type Zoom
} from './show';

const sample = () => sampleDeck(copy.en);

describe('show timing in whole milliseconds', () => {
	it.each([
		['transition', 100, 10_000],
		['animation', 1, 600_000]
	] as const)('enforces both inclusive %s limits in the planner', (kind, min, max) => {
		const [slide] = sample();
		for (const ms of [min, max]) {
			expect(validDuration(kind, ms)).toBe(true);
			slide.timing[kind === 'transition' ? 'transitionMs' : 'animationMs'] = ms;
			expect(() => planTimeline([slide])).not.toThrow();
		}
		for (const ms of [-1, 0, min - 1, min + 0.1, max + 1, NaN, Infinity, -Infinity]) {
			expect(validDuration(kind, ms)).toBe(false);
			slide.timing[kind === 'transition' ? 'transitionMs' : 'animationMs'] = ms;
			expect(() => planTimeline([slide])).toThrow(RangeError);
		}
	});

	it('accepts the full source or the last millisecond', () => {
		for (const startMs of [0, 999]) {
			expect(validTrim({ startMs, endMs: 1000, durationMs: 1000 })).toBe(true);
		}
	});

	it.each([
		[-1, 5, 10], [5, 5, 10], [6, 5, 10], [0, 11, 10], [0, 0, 0], [0, 1, -1],
		[0.5, 5, 10], [0, 5.1, 10], [0, 5, 10.5], [0, 5, Number.MAX_SAFE_INTEGER + 1],
		[NaN, 5, 10], [0, NaN, 10], [0, 5, NaN], [0, Infinity, Infinity], [0, 5, Infinity]
	])('refuses invalid trim (%s, %s, %s) without coercion', (startMs, endMs, durationMs) => {
		const [slide] = sample();
		slide.timing.trim = { startMs, endMs, durationMs };
		expect(validTrim(slide.timing.trim)).toBe(false);
		expect(() => planTimeline([slide])).toThrow(RangeError);
	});

	it('rejects cumulative overflow even when each clip fits', () => {
		const [first, second] = sample();
		first.timing.trim = { startMs: 0, endMs: Number.MAX_SAFE_INTEGER - 1200, durationMs: Number.MAX_SAFE_INTEGER };
		expect(planTimeline([first]).totalMs).toBe(Number.MAX_SAFE_INTEGER);
		expect(() => planTimeline([first, second])).toThrow(RangeError);
	});

	it('orders transition, object, trimmed source and next slide without overlap', () => {
		const timeline = planTimeline(sample());
		expect(timeline.totalMs).toBe(22_500);
		expect(timeline.cues.map(cue => [cue.startMs, cue.animationAtMs, cue.mediaAtMs, cue.endMs]))
			.toEqual([[0, 500, 1200, 7200], [7200, 7600, 8100, 14_600], [14_600, 15_200, 16_000, 22_500]]);
		expect(frameAt(timeline, 250)).toMatchObject({ transitionProgress: 0.5, animationProgress: 0, sourceMs: null });
		expect(frameAt(timeline, 850)).toMatchObject({ transitionProgress: 1, animationProgress: 0.5, sourceMs: null });
		expect(frameAt(timeline, 1200)).toMatchObject({ animationProgress: 1, sourceMs: 1000 });
		expect(frameAt(timeline, 7199).sourceMs).toBe(6999);
		expect(frameAt(timeline, 7200)).toMatchObject({ index: 1, transitionProgress: 0, sourceMs: null });
		expect(frameAt(timeline, 22_500)).toMatchObject({ index: 2, animationProgress: 1, sourceMs: null });
		for (const at of [-1, NaN, 10.5, 22_501]) expect(() => frameAt(timeline, at)).toThrow(RangeError);
		expect(clock(65_001)).toBe('01:05.001');
	});

	it('skips disabled effects without leaving dead time or dividing by zero', () => {
		const [slide] = sample();
		slide.timing.transition = 'none';
		slide.timing.animation = 'none';
		const timeline = planTimeline([slide]);
		expect(timeline.totalMs).toBe(6000);
		expect(frameAt(timeline, 0)).toMatchObject({ transitionProgress: 1, animationProgress: 1, sourceMs: 1000 });
	});
});

describe('audience projection and navigation', () => {
	it('copies public geometry, cells and series without retaining draft references', () => {
		const deck = sample();
		const timeline = planTimeline(deck);
		expect(timeline.cues.map(cue => cue.visual)).toEqual(deck.map(slide => slide.visual));
		expect(timeline.cues.map(cue => cue.visual.kind)).toEqual(['shapes', 'table', 'chart']);
		for (const [i, slide] of deck.entries()) {
			expect(timeline.cues[i].visual).not.toBe(slide.visual);
		}
		const chart = deck[2].visual;
		if (chart.kind !== 'chart') throw new Error('chart');
		chart.bars[0].value = 999;
		expect(timeline.cues[2].visual).toEqual(sample()[2].visual);
	});

	it('omits notes, nested review fields and hidden content from every public path', () => {
		const deck = sample();
		deck[1].hidden = true;
		const chart = deck[2].visual;
		if (chart.kind !== 'chart') throw new Error('chart');
		Object.assign(chart.bars[0], { comment: 'private review' });
		Object.assign(deck[0], { presenter: 'private name' });
		const timeline = planTimeline(deck);
		expect(timeline.cues.map(cue => cue.id)).toEqual(['route', 'climb']);
		expect(timeline.totalMs).toBe(15_100);
		for (const view of [timeline, frameAt(timeline, 0), viewerFrame(timeline, 7200, null), viewerFrame(timeline, 0, 1)]) {
			const serialized = JSON.stringify(view);
			for (const secret of ['notes', 'private', deck[1].title, ...deck.map(slide => slide.notes)]) {
				expect(serialized).not.toContain(secret);
			}
		}
		expect(presenterNotes(deck, 'route', true)).toBe(deck[0].notes);
		expect(presenterNotes(deck, 'route', false)).toBeNull();
		expect(presenterNotes(deck, 'segments', true)).toBeNull();
		expect(presenterNotes(deck, 'unknown', true)).toBeNull();
	});

	it('rejects empty, hidden-only and ambiguous decks', () => {
		const [slide] = sample();
		const cases: Slide[][] = [[], [{ ...slide, hidden: true }], [slide, slide], [{ ...slide, id: ' ' }]];
		for (const deck of cases) expect(() => planTimeline(deck)).toThrow(RangeError);
	});

	it('browses independently, then rejoins the presenter without changing playback', () => {
		const timeline = planTimeline(sample());
		const live = frameAt(timeline, 8200);
		expect(viewerFrame(timeline, 8200, 2)).toMatchObject({
			index: 2, transitionProgress: 1, animationProgress: 1, sourceMs: null
		});
		expect(viewerFrame(timeline, 8200, null)).toEqual(live);
		expect(live).toMatchObject({ index: 1, sourceMs: 100 });
		for (const index of [-1, 3, 1.5, Infinity, NaN]) {
			expect(() => viewerFrame(timeline, 0, index)).toThrow(RangeError);
		}
	});

	it('returns from nested zooms in reverse order and bounds the stack', () => {
		const timeline = planTimeline(sample());
		const start: Zoom = { index: 0, returns: [] };
		const first = zoom(timeline, start, 2);
		const second = zoom(timeline, first, 1);
		expect(second).toEqual({ index: 1, returns: [0, 2] });
		expect(zoom(timeline, second, 'back')).toEqual(first);
		expect(zoom(timeline, first, 'back')).toEqual(start);
		for (const invalid of [-1, 0, 1.5, 3, NaN, 'back'] as const) {
			expect(zoom(timeline, start, invalid)).toBe(start);
		}
		let cursor = start;
		for (let i = 0; i < 32; i++) cursor = zoom(timeline, cursor, 1 - cursor.index);
		expect(cursor.returns).toHaveLength(32);
		expect(zoom(timeline, cursor, 1)).toBe(cursor);
	});
});

describe('local copy', () => {
	it('keeps the same labels, public slide IDs and timings through language changes', () => {
		for (const labels of Object.values(copy)) {
			expect(Object.keys(labels).sort()).toEqual(Object.keys(copy.en).sort());
			expect(Object.values(labels).every(value => value.trim().length > 0)).toBe(true);
			expect(sampleDeck(labels).map(({ id, timing }) => ({ id, timing })))
				.toEqual(sample().map(({ id, timing }) => ({ id, timing })));
		}
		expect(copy.zh.share).toContain('您');
		expect(copy.de.share).toContain('Sie');
	});
});
