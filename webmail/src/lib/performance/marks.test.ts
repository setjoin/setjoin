import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { markProductInteractive, markProductReady } from './marks';

describe('product performance marks', () => {
	beforeEach(() => {
		performance.clearMarks();
	});

	afterEach(() => {
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it('records each product state at most once', () => {
		markProductReady('public-visible');
		markProductReady('public-visible');
		expect(performance.getEntriesByName('public-visible', 'mark')).toHaveLength(1);
	});

	it('skips recording when existing marks cannot be queried', () => {
		const mark = vi.fn();
		vi.stubGlobal('performance', { mark });

		markProductReady('shell-visible');
		expect(mark).not.toHaveBeenCalled();
	});

	it('suppresses a cancelled frame even when cancelAnimationFrame is unavailable', () => {
		const callbacks: FrameRequestCallback[] = [];
		vi.stubGlobal('requestAnimationFrame', (callback: FrameRequestCallback) =>
			callbacks.push(callback)
		);
		vi.stubGlobal('cancelAnimationFrame', undefined);

		const cancel = markProductInteractive('public-interactive');
		cancel();
		expect(callbacks).toHaveLength(1);
		callbacks[0](performance.now());
		expect(performance.getEntriesByName('public-interactive', 'mark')).toHaveLength(0);
	});

	it('records interactive readiness on the next animation frame', () => {
		const callbacks: FrameRequestCallback[] = [];
		vi.spyOn(globalThis, 'requestAnimationFrame').mockImplementation((callback) => {
			callbacks.push(callback);
			return callbacks.length;
		});
		vi.spyOn(globalThis, 'cancelAnimationFrame').mockImplementation(() => {});

		markProductInteractive('inbox-interactive');
		expect(performance.getEntriesByName('inbox-interactive', 'mark')).toHaveLength(0);
		callbacks[0](performance.now());
		expect(performance.getEntriesByName('inbox-interactive', 'mark')).toHaveLength(1);
	});
});
