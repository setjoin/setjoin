// Milliseconds throughout. Match the PowerPoint inspector and animation timeline.
export const limits = {
	transition: { min: 100, max: 10_000 },
	animation: { min: 1, max: 600_000 }
} as const;

export const transitions = ['none', 'fade', 'push'] as const;
export const animations = ['none', 'appear', 'rise'] as const;

export interface Trim {
	durationMs: number;
	startMs: number;
	endMs: number;
}

export interface Timing {
	transition: (typeof transitions)[number];
	transitionMs: number;
	animation: (typeof animations)[number];
	animationMs: number;
	trim: Trim;
}

export function validDuration(kind: keyof typeof limits, ms: number): boolean {
	const { min, max } = limits[kind];
	return Number.isSafeInteger(ms) && ms >= min && ms <= max;
}

export function validTrim({ durationMs, startMs, endMs }: Trim): boolean {
	return [durationMs, startMs, endMs].every(Number.isSafeInteger)
		&& startMs >= 0 && startMs < endMs && endMs <= durationMs;
}

export type Visual =
	| { kind: 'shapes'; stops: readonly string[] }
	| { kind: 'table'; columns: readonly string[]; rows: readonly (readonly string[])[] }
	| { kind: 'chart'; unit: string; bars: readonly { label: string; value: number }[] };

export interface Slide {
	id: string;
	title: string;
	visual: Visual;
	timing: Timing;
	notes: string;
	hidden?: boolean;
}

// Never spread a source slide, even below the top level. Audience and remote
// viewers only get the public fields, detached from the presenter's draft.
function publicVisual(visual: Visual): Visual {
	switch (visual.kind) {
		case 'shapes': return { kind: 'shapes', stops: [...visual.stops] };
		case 'table': return {
			kind: 'table', columns: [...visual.columns], rows: visual.rows.map(row => [...row])
		};
		case 'chart': return {
			kind: 'chart', unit: visual.unit, bars: visual.bars.map(({ label, value }) => ({ label, value }))
		};
	}
}

export interface Cue {
	id: string;
	title: string;
	visual: Visual;
	transition: Timing['transition'];
	animation: Timing['animation'];
	startMs: number;
	animationAtMs: number;
	mediaAtMs: number;
	sourceStartMs: number;
	endMs: number;
}

export interface Timeline {
	cues: readonly Cue[];
	totalMs: number;
}

// The sample uses one object entrance and one trimmed narration per slide.
// No effect consumes time when disabled. Hidden slides consume no position or time.
export function planTimeline(deck: readonly Slide[]): Timeline {
	const cues: Cue[] = [];
	const ids = new Set<string>();
	let totalMs = 0;
	for (const slide of deck) {
		const { id, hidden } = slide;
		if (!id.trim() || ids.has(id)) throw new RangeError('id');
		ids.add(id);
		if (hidden) continue;
		const { transition, animation, transitionMs, animationMs, trim } = slide.timing;
		if (!transitions.includes(transition) || !validDuration('transition', transitionMs)
			|| !animations.includes(animation) || !validDuration('animation', animationMs)
			|| !validTrim(trim)) throw new RangeError('timing');

		const startMs = totalMs;
		const animationAtMs = startMs + (transition === 'none' ? 0 : transitionMs);
		const mediaAtMs = animationAtMs + (animation === 'none' ? 0 : animationMs);
		totalMs = mediaAtMs + (trim.endMs - trim.startMs);
		if (!Number.isSafeInteger(totalMs)) throw new RangeError('totalMs');
		cues.push({
			id, title: slide.title, visual: publicVisual(slide.visual), transition, animation,
			startMs, animationAtMs, mediaAtMs, sourceStartMs: trim.startMs, endMs: totalMs
		});
	}
	if (!cues.length) throw new RangeError('empty');
	return { cues, totalMs };
}

export function presenterNotes(deck: readonly Slide[], id: string, privateDisplay: boolean) {
	if (!privateDisplay) return null;
	return deck.find(slide => slide.id === id && !slide.hidden)?.notes ?? null;
}

export interface Frame {
	index: number;
	cue: Cue;
	transitionProgress: number;
	animationProgress: number;
	sourceMs: number | null;
}

function progress(at: number, start: number, end: number) {
	if (at >= end) return 1;
	return Math.max(0, (at - start) / (end - start));
}

// Half-open intervals. Freeze the final image at the end, with no active media.
export function frameAt({ cues, totalMs }: Timeline, at: number): Frame {
	if (!Number.isSafeInteger(at) || at < 0 || at > totalMs) throw new RangeError('at');
	const index = at === totalMs ? cues.length - 1 : cues.findIndex(cue => at < cue.endMs);
	const cue = cues[index];
	return {
		index, cue,
		transitionProgress: progress(at, cue.startMs, cue.animationAtMs),
		animationProgress: progress(at, cue.animationAtMs, cue.mediaAtMs),
		sourceMs: at >= cue.mediaAtMs && at < cue.endMs
			? cue.sourceStartMs + (at - cue.mediaAtMs) : null
	};
}

// A viewer can browse a still slide independently and rejoin the live position.
export function viewerFrame(timeline: Timeline, at: number, browse: number | null): Frame {
	if (browse === null) return frameAt(timeline, at);
	const cue = timeline.cues[browse];
	if (!cue || !Number.isInteger(browse)) throw new RangeError('browse');
	return { index: browse, cue, transitionProgress: 1, animationProgress: 1, sourceMs: null };
}

export interface Zoom {
	index: number;
	returns: readonly number[];
}

export const maxZoomDepth = 32;

export function zoom(timeline: Timeline, from: Zoom, target: number | 'back'): Zoom {
	const { index, returns } = from;
	const next = target === 'back' ? returns.at(-1) : target;
	if (next === undefined || !Number.isInteger(next) || !timeline.cues[next]) return from;
	if (target === 'back') return { index: next, returns: returns.slice(0, -1) };
	if (index === next || returns.length >= maxZoomDepth || !timeline.cues[index]) return from;
	return { index: next, returns: [...returns, index] };
}

export function clock(ms: number): string {
	const pad = (n: number) => String(n).padStart(2, '0');
	return pad(Math.floor(ms / 60_000)) + ':' + pad(Math.floor(ms / 1000) % 60)
		+ '.' + String(ms % 1000).padStart(3, '0');
}
