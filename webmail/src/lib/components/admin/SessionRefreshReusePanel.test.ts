import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SessionRefreshReuseReport } from './SessionRefreshReusePanel.svelte';
import source from './SessionRefreshReusePanel.svelte?raw';

const report: SessionRefreshReuseReport = {
	rotatedTokens: 1234, replayDetections: 5, revokedFamilies: 2, expiredWindowReclaims: 17
};
const empty: SessionRefreshReuseReport = {
	rotatedTokens: -0, replayDetections: 0, revokedFamilies: -0, expiredWindowReclaims: 0
};

const clear = 'No replays or family revocations reported.';
const replayed = 'Refresh token reuse was detected.';
const revoked = 'Refresh token families were revoked.';
const both = replayed + ' ' + revoked;
const unavailable = 'Refresh token counts are unavailable. Please try again later.';

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectUnavailable(container: HTMLElement) {
	expectStatus(within(container).getByRole('status'), unavailable, true);
	expect(container.querySelector('dl, bdi, button')).toBeNull();
	expect(container.innerHTML).not.toContain('private-');
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Refresh token reuse protection', () => {
	it('reads each counter once and excludes all other fields from the DOM', () => {
		const forbidden = vi.fn(() => { throw new Error('private-detail'); });
		const data = {
			...report, token: 'private-token', familyId: 'private-family', email: 'private-email', ip: 'private-ip'
		};
		Object.defineProperty(data, 'details', { enumerable: true, get: forbidden });
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn(() => value);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'Refresh token reuse protection' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(dt => dt.textContent)).toEqual([
			'Rotated tokens', 'Replay detections', 'Revoked token families', 'Expired windows reclaimed'
		]);
		expect(Array.from(container.querySelectorAll('dd > bdi[dir="auto"]'), node => node.textContent))
			.toEqual(['1,234', '5', '2', '17']);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, both, true);
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(forbidden).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-');
	});

	it('names each warning independently and together while rotations and reclaims stay neutral', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expectStatus(status, clear, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const [key, message] of Object.entries({
			rotatedTokens: clear, replayDetections: replayed, revokedFamilies: revoked, expiredWindowReclaims: clear
		})) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, message, message !== clear);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
		await rerender({ report });
		expectStatus(status, both, true);
		await rerender({ report: null });
		expectStatus(status, unavailable, true);
		expect(screen.getByRole('status')).toBe(status);
	});

	it('drops partial results and exception details when the last getter throws', () => {
		const get = vi.fn(() => { throw new Error('private-detail'); });
		const unreadable = Object.defineProperty({ ...report }, 'expiredWindowReclaims', { get });
		const { container } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		expect(get).toHaveBeenCalledTimes(1);
		expectUnavailable(container);
	});

	it.each(['replayDetections', 'revokedFamilies', 'expiredWindowReclaims'])(
		'prevents cross-field TOCTOU when a getter exposes an inherited %s', key => {
			const fallback = vi.fn(() => 0);
			const prototype = Object.defineProperty({}, key, { get: fallback });
			const data = {
				...report,
				get rotatedTokens() {
					Reflect.deleteProperty(this, key);
					return 1;
				}
			};
			Object.setPrototypeOf(data, prototype);
			const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
			expect(Object.hasOwn(data, key)).toBe(false);
			expect(fallback).not.toHaveBeenCalled();
			expectUnavailable(container);
		}
	);

	it('withdraws the report and action for arrays, missing or inherited counts and unsafe values', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const invalid: unknown[] = [null, {}, Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 1.5, '0', 'private-detail', false, null, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as SessionRefreshReuseReport | null });
			expectUnavailable(container);
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('removes controls, formatting marks, line separators and grapheme joiners from formatted counts', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u061c\u034f\u202e' + original(n) + '\u2028\u2029\ufeff\u034f'
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '5', '2', '17']);
	});

	it('localizes counts and both warnings and redacts synchronous refresh errors', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, both + ' Could not refresh the counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-detail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(screen.getByText('Durch Rotation ersetzte Token').nextElementSibling?.textContent).toBe('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus(status, 'Die Wiederverwendung von Aktualisierungstoken wurde erkannt. Tokenfamilien wurden widerrufen. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('已轮换的令牌数').nextElementSibling?.textContent).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus(status, '检测到刷新令牌被重复使用。有刷新令牌族被撤销。无法刷新统计信息。请您重试。', true);
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('blocks duplicate activation, announces pending once and allows retry after failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		const { container } = render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, clear + ' Refreshing counts…', false);
		task.reject(new Error('private-detail'));
		await expect(task.promise).rejects.toThrow('private-detail');
		await tick();
		expectStatus(status, clear + ' Could not refresh the counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-detail');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		expect(screen.getAllByRole('definition')).toHaveLength(4);
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, clear + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('ignores stale results after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const run = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(run));
		const { rerender } = render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else {
			callback.current = () => next.promise;
			await tick();
		}
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.resolve();
		else old.reject(new Error('private-detail'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, both + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, both + ' Refresh requested.', true);
	});

	it.each(['report', 'callback'])('moves focus before %s withdrawal only in the affected panel', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(own.getByRole('heading').id).not.toBe(other.getByRole('heading').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('Session refresh reuse panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.session-refresh-reuse :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and sets both touch dimensions', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal', maxWidth: '100%'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves heading and button focus and system borders in forced colors', () => {
		for (const selector of ['h2:focus', '.session-refresh-reuse :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.session-refresh-reuse', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy text and borders legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.session-refresh-reuse :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
			expect(style(disabled)?.opacity || '1').toBe('1');
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
