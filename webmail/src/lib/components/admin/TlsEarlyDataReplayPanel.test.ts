import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type TlsEarlyDataReplayReport } from './TlsEarlyDataReplayPanel.svelte';
import source from './TlsEarlyDataReplayPanel.svelte?raw';

const report: TlsEarlyDataReplayReport = {
	admittedSafeRequests: 1234, replayRejections: 23, nonIdempotentBlocks: 7, disabledListenerLatches: 2
};
const empty: TlsEarlyDataReplayReport = {
	admittedSafeRequests: -0, replayRejections: 0, nonIdempotentBlocks: -0, disabledListenerLatches: 0
};
const clear = 'No 0-RTT rejections, blocks or listener latches reported.';
const replayed = 'Replayed requests were rejected.';
const blocked = 'Non-idempotent requests were blocked.';
const latched = '0-RTT was disabled on one or more listeners.';
const allWarnings = [replayed, blocked, latched].join(' ');

function expectStatus(text: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent?.trim()).toBe(text);
	const dot = status.querySelector('.tls-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('tls-warning')).toBe(warning);
}

function expectUnavailable() {
	expectStatus('0-RTT counts are unavailable. Please try again later.', true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('TLS 1.3 0-RTT early data replay counts', () => {
	it('reads each aggregate once and ignores all session and client metadata', () => {
		const metadata = vi.fn(() => 'private-detail');
		const data = { ...report };
		for (const field of ['sni', 'ticketId', 'ip', 'sessionHash']) {
			Object.defineProperty(data, field, { enumerable: true, get: metadata });
		}
		const reads = (Object.keys(report) as (keyof TlsEarlyDataReplayReport)[]).map(key => {
			const get = vi.fn(() => report[key]);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const { container } = render(Panel, { props: { report: data } });
		const panel = screen.getByRole('region', { name: 'TLS 1.3 0-RTT early data replay protection' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Safe requests admitted', 'Replays rejected',
			'Non-idempotent requests blocked', 'Disabled-listener latches'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '23', '7', '2']);
		expect(screen.getByRole('status')).toHaveAttribute('aria-atomic', 'true');
		expectStatus(allWarnings, true);
		for (const read of reads) expect(read).toHaveBeenCalledOnce();
		expect(metadata).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('normalizes zero and pairs each warning dot with its specific reason in the same live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(clear, false);
		for (const [key, text] of [
			['admittedSafeRequests', clear], ['replayRejections', replayed],
			['nonIdempotentBlocks', blocked], ['disabledListenerLatches', latched]
		]) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(text, key !== 'admittedSafeRequests');
		}
	});

	it('isolates counts and strips controls, joiners, Hangul fillers, variation selectors and Zs spaces', () => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		const fillers = '\u115f\u1160\u3164\uffa0';
		const selectors = '\ufe00\ufe0f\u{e0100}\u{e01ef}';
		const spaces = '\u0020\u00a0\u2007\u202f\u3000';
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u000c\u0085\u2066\u034f' + fillers + spaces + format(n)
				+ selectors + '\u202e\u2028\u2029\u034f\u2069'
		);
		render(Panel, { props: { report } });
		const values = screen.getByRole('region').querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(values, node => node.textContent)).toEqual(['1,234', '23', '7', '2']);
	});

	it('withdraws counts and refresh on malformed, missing or inherited data and recovers in place', async () => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.25, NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1, '0', false, null]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as TlsEarlyDataReplayReport | null });
			expectUnavailable();
			expect(screen.getByRole('status')).toBe(status);
		}
		await rerender({ report });
		expectStatus(allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('fails closed without exposing a throwing counter getter’s error', () => {
		const read = vi.fn(() => { throw new Error('private-detail'); });
		const data = { ...report, get nonIdempotentBlocks() { return read(); } };
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(read).toHaveBeenCalledOnce();
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it.each(['replayRejections', 'nonIdempotentBlocks', 'disabledListenerLatches'])(
		'rejects prototype fallback when the first getter deletes %s', key => {
			const inherited = vi.fn(() => 0);
			const data = { ...report };
			Object.setPrototypeOf(data, Object.defineProperty({}, key, { get: inherited }));
			const first = vi.fn(() => {
				Reflect.deleteProperty(data, key);
				return report.admittedSafeRequests;
			});
			Object.defineProperty(data, 'admittedSafeRequests', { get: first });
			render(Panel, { props: { report: data, onRefresh: vi.fn() } });
			expect(first).toHaveBeenCalledOnce();
			expect(Object.hasOwn(data, key)).toBe(false);
			expect(inherited).not.toHaveBeenCalled();
			expectUnavailable();
		}
	);
});

describe('0-RTT count refresh', () => {
	it('keeps focus, suppresses duplicates and preserves warnings through failure and retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.tls-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allWarnings + ' Refreshing counts…', true);
		pending.reject(new Error('private-error'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expectStatus(allWarnings + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(allWarnings + ' Refresh requested.', true);
		expect(container.innerHTML).not.toContain('private-');
		expect(button).toHaveFocus();
	});

	it('announces a refresh failure even with no blocks and updates formal guidance in place', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		const { container, rerender } = render(Panel, { props: {
			report: { ...empty, admittedSafeRequests: 1234 }, onRefresh
		} });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(clear + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-error');
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveTextContent('Zugelassene sichere Anfragen');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus('Keine abgewiesenen oder blockierten 0-RTT-Anfragen und keine Listener-Sperren gemeldet. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('获准通过的安全请求数');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expectStatus('未报告 0-RTT 请求被拒绝或阻止，也未报告监听器禁用锁定事件。无法刷新统计。请您重试。', true);
		await rerender({ report });
		expectStatus('已拒绝重放请求。已阻止非幂等请求。一个或多个监听器曾禁用 0-RTT。', true);
		setLocale('de');
		await tick();
		expectStatus('Wiederholte Anfragen wurden abgewiesen. Nicht idempotente Anfragen wurden blockiert. ' +
			'0-RTT wurde an einem oder mehreren Listenern deaktiviert.', true);
		await rerender({ report: null });
		expectStatus('Die 0-RTT-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.', true);
		setLocale('zh');
		await tick();
		expectStatus('暂时无法获取 0-RTT 统计。请您稍后再试。', true);
	});

	it.each(['report', 'callback'])('ignores late completions after replacing the %s', async change => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report: empty, onRefresh } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender(change === 'report' ? { report: { ...empty } } : { onRefresh: () => next.promise });
		expectStatus(clear, false);
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') stale.reject(new Error('stale'));
		else stale.resolve();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(clear + ' Refreshing counts…', false);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(clear + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the focused panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		const otherStatus = within(second.container).getByRole('status');
		expect(otherStatus.id).not.toBe(status.id);
		expect(other).toHaveAttribute('aria-describedby', otherStatus.id);
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveReturnedWith(true);
		expect(heading).toHaveFocus();
		expect(status.textContent?.trim()).toBe(change === 'report'
			? '0-RTT counts are unavailable. Please try again later.' : allWarnings);
		expect(otherStatus.textContent?.trim()).toBe(allWarnings);
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('0-RTT replay panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.tls-early-data :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.tls-spinner')?.display).toBe('inline-flex');
		expect(style('.tls-early-data')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.tls-early-data')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', paddingBlock: 'var(--space-1)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.tls-early-data :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.tls-early-data :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.tls-early-data :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});

	it('shows keyboard and programmatic focus and preserves status contrast in forced colors', () => {
		for (const selector of ['h2:focus', '.tls-early-data :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.tls-early-data', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.tls-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
