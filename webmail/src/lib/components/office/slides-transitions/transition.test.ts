import { describe, expect, it } from 'vitest';
import { validateTransition, type TransitionDraft } from './transition';

const draft: TransitionDraft = { category: 'subtle', duration: '1', advanceAfter: null };

describe('validateTransition', () => {
	it.each(['subtle', 'exciting', 'dynamic', 'morph'])('accepts the %s category', category => {
		const input = Object.freeze({ ...draft, category });
		expect(validateTransition(input).value).toEqual({ category, durationMs: 1000, advanceAfterMs: null });
	});

	it.each(['', 'unknown', 'Morph', 'constructor', '__proto__'])('rejects category %s', category => {
		expect(validateTransition({ ...draft, category })).toMatchObject({ value: null, category: undefined });
	});

	it.each([
		{ duration: '0.1', advanceAfter: '0', durationMs: 100, advanceAfterMs: 0 },
		{ duration: '1', advanceAfter: '-0', durationMs: 1000, advanceAfterMs: 0 },
		{ duration: '1.001', advanceAfter: '.009', durationMs: 1001, advanceAfterMs: 9 },
		{ duration: '10.000', advanceAfter: '86400', durationMs: 10_000, advanceAfterMs: 86_400_000 }
	])('converts $duration s and $advanceAfter s to integer milliseconds', ({
		duration, advanceAfter, durationMs, advanceAfterMs
	}) => {
		expect(validateTransition({ ...draft, duration, advanceAfter }).value)
			.toEqual({ category: draft.category, durationMs, advanceAfterMs });
	});

	it.each(['0', '0.099', '10.001', '9.9999'])('rejects duration %s without clamping', duration => {
		expect(validateTransition({ ...draft, duration })).toMatchObject({
			value: null, invalidDuration: true, invalidAdvance: false
		});
	});

	it.each(['-0.001', '86400.001', '0.0001', ''])('rejects automatic delay %s', advanceAfter => {
		expect(validateTransition({ ...draft, advanceAfter })).toMatchObject({
			value: null, invalidDuration: false, invalidAdvance: true
		});
	});

	it.each(['', ' ', 'NaN', 'Infinity', '1e0', '0x1', '1.00000000000000001'])(
		'reports all invalid fields together for malformed timing %s', text => {
			expect(validateTransition({ category: '', duration: text, advanceAfter: text })).toEqual({
				value: null, category: undefined, invalidDuration: true, invalidAdvance: true
			});
		}
	);
});
