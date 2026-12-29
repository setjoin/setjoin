import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { applyTheme, applyDensity } from './apply';

describe('applyTheme', () => {
	beforeEach(() => {
		localStorage.clear();
		delete document.documentElement.dataset.theme;
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it.each([true, false])('resolves system mode with dark preference %s and persists system', (matches) => {
		const matchMedia = vi.fn(() => ({ matches }));
		vi.stubGlobal('matchMedia', matchMedia);
		if (!matches) document.documentElement.dataset.theme = 'dark';

		applyTheme('system');

		expect(matchMedia).toHaveBeenCalledWith('(prefers-color-scheme: dark)');
		expect(document.documentElement.dataset.theme).toBe(matches ? 'dark' : undefined);
		expect(localStorage.getItem('sj-theme')).toBe('system');
	});

	it('preserves the previous theme without notifying listeners when system lookup fails', () => {
		applyTheme('dark');
		const failure = new Error('Media query unavailable');
		vi.stubGlobal('matchMedia', () => { throw failure; });
		const onChange = vi.fn();
		window.addEventListener('sj-theme-change', onChange);
		try {
			expect(() => applyTheme('system')).toThrow(failure);
			expect(localStorage.getItem('sj-theme')).toBe('dark');
			expect(document.documentElement.dataset.theme).toBe('dark');
			expect(onChange).not.toHaveBeenCalled();
		} finally {
			window.removeEventListener('sj-theme-change', onChange);
		}
	});

	it("sets dataset.theme='dark' and persists 'dark' for mode 'dark'", () => {
		applyTheme('dark');
		expect(document.documentElement.dataset.theme).toBe('dark');
		expect(localStorage.getItem('sj-theme')).toBe('dark');
	});

	it("clears dataset.theme and persists 'light' for mode 'light'", () => {
		document.documentElement.dataset.theme = 'dark'; // simulate prior state
		applyTheme('light');
		expect(document.documentElement.dataset.theme).toBeUndefined();
		expect(localStorage.getItem('sj-theme')).toBe('light');
	});
});

describe('applyDensity', () => {
	beforeEach(() => {
		localStorage.clear();
		delete document.documentElement.dataset.density;
	});

	it("sets dataset.density='compact' and persists it", () => {
		applyDensity('compact');
		expect(document.documentElement.dataset.density).toBe('compact');
		expect(localStorage.getItem('density')).toBe('compact');
	});

	it('clears dataset.density for comfortable', () => {
		document.documentElement.dataset.density = 'compact';
		applyDensity('comfortable');
		expect(document.documentElement.dataset.density).toBeUndefined();
		expect(localStorage.getItem('density')).toBe('comfortable');
	});
});
