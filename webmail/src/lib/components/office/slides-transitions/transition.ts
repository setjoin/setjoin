// Match the editor's categories and authoring bounds in PptxTransitionInspector.
export const categories = ['subtle', 'exciting', 'dynamic', 'morph'] as const;
export type TransitionCategory = (typeof categories)[number];
export const durationSeconds = { min: 0.1, max: 10 } as const;
export const advanceSeconds = { min: 0, max: 86_400 } as const;

export interface TransitionDraft {
	category: string;
	duration: string;
	/** A null delay means advance on click. Zero means advance immediately. */
	advanceAfter: string | null;
}

export interface SlideTransition {
	category: TransitionCategory;
	durationMs: number;
	advanceAfterMs: number | null;
}

function milliseconds(text: string, bounds: { min: number; max: number }): number | undefined {
	// Check precision before conversion so fractions of a millisecond never round into range.
	if (!/^-?(?:\d+|\d*\.\d{1,3})$/.test(text)) return undefined;
	const seconds = Number(text);
	if (seconds < bounds.min || seconds > bounds.max) return undefined;
	return seconds === 0 ? 0 : Math.round(seconds * 1000);
}

export function validateTransition(draft: TransitionDraft) {
	const category = categories.find(key => key === draft.category);
	const durationMs = milliseconds(draft.duration, durationSeconds);
	const advanceAfterMs = draft.advanceAfter === null
		? null
		: milliseconds(draft.advanceAfter, advanceSeconds);

	const value: SlideTransition | null =
		category && durationMs !== undefined && advanceAfterMs !== undefined
			? { category, durationMs, advanceAfterMs }
			: null;

	return {
		value,
		category,
		invalidDuration: durationMs === undefined,
		invalidAdvance: advanceAfterMs === undefined
	};
}
