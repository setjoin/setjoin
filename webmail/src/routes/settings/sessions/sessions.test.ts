import { describe, expect, it } from 'vitest';
import {
	cancelReview, confirmRevocation, createPreview, reviewRevocation,
	type Preview, type Target
} from './sessions';

function pending(preview: Preview) {
	if (!preview.review) throw new Error('Expected a pending review');
	return preview.review;
}

function evicted(preview: Preview) {
	return preview.sessions.filter(session => session.evicted).map(session => session.id);
}

describe('session revocation preview', () => {
	it('starts with one current session and no evictions or pending review', () => {
		const preview = createPreview();
		expect(preview.sessions.filter(row => row.current).map(row => row.id)).toEqual(['web']);
		expect(evicted(preview)).toEqual([]);
		expect(preview.review).toBeNull();
	});

	it.each([
		{ kind: 'session', id: 'web' },
		{ kind: 'device', device: 'laptop' },
		{ kind: 'session', id: 'missing' }
	] satisfies Target[])('rejects a protected or missing target %o', target => {
		const preview = createPreview();
		expect(reviewRevocation(preview, target)).toBe(preview);
	});

	it('isolates a session even when another session has the same generation or device', () => {
		const original = createPreview();
		const target = { kind: 'session', id: 'app' } as const;
		const preview = reviewRevocation(original, target);
		expect(pending(preview).sessions.map(row => row.id)).toEqual(['app']);
		expect(evicted(preview)).toEqual([]);
		const result = confirmRevocation(preview, pending(preview));
		expect(evicted(result)).toEqual(['app']);
		expect(evicted(original)).toEqual([]);
		expect(result.review).toBeNull();
		expect(reviewRevocation(result, target)).toBe(result);
		expect(confirmRevocation(result, pending(preview))).toBe(result);
	});

	it('revokes a device together and counts only still active sessions in a subsequent global review', () => {
		const phone = { kind: 'device', device: 'phone' } as const;
		const preview = reviewRevocation(createPreview(), phone);
		const result = confirmRevocation(preview, pending(preview));
		expect(evicted(result)).toEqual(['app', 'mobile']);
		expect(reviewRevocation(result, phone)).toBe(result);
		const all = reviewRevocation(result, { kind: 'all' });
		expect(pending(all).sessions.map(row => row.id)).toEqual(['web', 'work']);
		expect(evicted(all)).toEqual(['app', 'mobile']);
		const finished = confirmRevocation(all, pending(all));
		expect(evicted(finished)).toEqual(['web', 'app', 'mobile', 'work']);
		expect(reviewRevocation(finished, { kind: 'all' })).toBe(finished);
	});

	it('cannot replace a pending review or replay it after cancellation, reopening or reset', () => {
		const all = { kind: 'all' } as const;
		const preview = reviewRevocation(createPreview(), all);
		const old = pending(preview);
		expect(reviewRevocation(preview, { kind: 'session', id: 'work' })).toBe(preview);
		const cancelled = cancelReview(preview);
		expect(cancelled.review).toBeNull();
		for (const state of [cancelled, reviewRevocation(cancelled, all), reviewRevocation(createPreview(), all)]) {
			expect(confirmRevocation(state, old)).toBe(state);
			expect(evicted(state)).toEqual([]);
		}
	});
});
