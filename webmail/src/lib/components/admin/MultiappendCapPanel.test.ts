import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type MultiappendCapReport } from './MultiappendCapPanel.svelte';
import source from './MultiappendCapPanel.svelte?raw';

const report: MultiappendCapReport = {
	admittedBatches: 1234, messageCountRefusals: 52, literalByteOrQuotaDenials: 8, latchedAbortResets: 3
};
const quiet: MultiappendCapReport = {
	admittedBatches: 0, messageCountRefusals: 0, literalByteOrQuotaDenials: 0, latchedAbortResets: 0
};
const unavailable = 'MULTIAPPEND counts are unavailable. Please try again later.';
const clear = 'No batch refusals, denials or abort resets reported.';
const warnings = {
	messageCountRefusals: 'Some batches exceeded the message count limit.',
	literalByteOrQuotaDenials: 'Some batches exceeded a literal byte limit or quota.',
	latchedAbortResets: 'The guard reset batches after a latched abort.'
} satisfies Record<Exclude<keyof MultiappendCapReport, 'admittedBatches'>, string>;
const allWarnings = Object.values(warnings).join(' ');

function counts() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('IMAP MULTIAPPEND limits (RFC 3502)', () => {
	it('reads only the four counters once and never renders identifying details', async () => {
		const read = vi.fn(() => 'private-detail');
		const reads = vi.fn((key: keyof MultiappendCapReport) => report[key]);
		const data = {
			get admittedBatches() { return reads('admittedBatches'); },
			get messageCountRefusals() { return reads('messageCountRefusals'); },
			get literalByteOrQuotaDenials() { return reads('literalByteOrQuotaDenials'); },
			get latchedAbortResets() { return reads('latchedAbortResets'); },
			get mailboxName() { return read(); },
			get subject() { return read(); },
			get username() { return read(); },
			get messageContents() { return read(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const panel = screen.getByRole('region', { name: 'IMAP MULTIAPPEND limits (RFC 3502)' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Admitted batches',
			'Batches refused for message count',
			'Batches denied for literal size or quota',
			'Latched abort resets'
		]);
		expect(counts()).toEqual(['1,234', '52', '8', '3']);
		setLocale('de');
		await tick();
		expect(counts()).toEqual(['1.234', '52', '8', '3']);
		expect(reads.mock.calls).toEqual(Object.keys(report).map(key => [key]));
		expect(read).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-detail');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('names each individual warning and combined warnings in one persistent status', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, unavailable, true);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report: quiet });
		expectStatus(status, clear, false);
		expect(counts()).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...quiet, admittedBatches: Number.MAX_SAFE_INTEGER } });
		expectStatus(status, clear, false);
		expect(counts()).toEqual(['9,007,199,254,740,991', '0', '0', '0']);
		for (const [key, warning] of Object.entries(warnings)) {
			await rerender({ report: { ...quiet, [key]: Number.MAX_SAFE_INTEGER } });
			expectStatus(status, warning, true);
			expect(counts()).toContain('9,007,199,254,740,991');
		}
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(status.querySelector('dl')).toBeNull();
	});

	it('normalizes negative zero and strips controls, bidi marks, separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u034f\u0000\u0085\u202e' + (Object.is(n, -0) ? '-0' : String(n)) + '\u2028\u2029\u2066\u034f');
		render(Panel, { props: { report: { ...report, messageCountRefusals: -0 } } });
		expect(counts()).toEqual(['1234', '0', '8', '3']);
	});

	it('withdraws all counts and the action when a field is missing, inherited or invalid', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, {}, Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.1, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '0', 'private-detail', false, null]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as MultiappendCapReport | null });
			expect(status.textContent).toBe(unavailable);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-detail');
		}
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('discards partial counts if the last getter throws and never exposes its error', () => {
		const get = vi.fn(() => { throw new Error('private-detail'); });
		const data = Object.defineProperty({ ...report }, 'latchedAbortResets', { get });
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(get).toHaveBeenCalledTimes(1);
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('rejects cross-field prototype fallback when the first getter removes a later counter', () => {
		const fallback = vi.fn(() => 42);
		const data = { ...report };
		Object.setPrototypeOf(data, Object.defineProperty({}, 'latchedAbortResets', { get: fallback }));
		const first = vi.fn(() => {
			Reflect.deleteProperty(data, 'latchedAbortResets');
			return 1;
		});
		Object.defineProperty(data, 'admittedBatches', { get: first });
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(first).toHaveBeenCalledTimes(1);
		expect(Object.hasOwn(data, 'latchedAbortResets')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('updates warning text, formal guidance and number formatting in place after a synchronous error', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, allWarnings + ' Could not refresh the counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-detail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(counts()[0]).toBe('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus(status, 'Einige Stapel enthielten zu viele Nachrichten. ' +
			'Einige Stapel überschritten das Bytelimit für Literale oder das Kontingent. ' +
			'Nach einem festgeschriebenen Abbruch wurden Stapel zurückgesetzt. ' +
			'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'IMAP MULTIAPPEND 限制（RFC 3502）' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('中止状态锁定后的重置次数')).toBeVisible();
		expect(counts()[0]).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus(status, '部分批次的邮件数量超出上限。部分批次的字面量字节数超出上限或超出配额。' +
			'中止状态锁定后，系统已重置相关批次。无法刷新统计信息。请您重试。', true);
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('keeps focus, blocks duplicate requests, hides errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(task.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report: quiet, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveFocus();
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, clear + ' Refreshing counts…', false);
		task.reject(new Error('private-detail'));
		await Promise.allSettled([task.promise]);
		await tick();
		expectStatus(status, clear + ' Could not refresh the counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private-detail');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, clear + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('ignores late results after replacing the %s', async change => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		const run = vi.fn<() => Promise<void>>().mockReturnValueOnce(first.promise).mockReturnValue(second.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh: run } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else await rerender({ onRefresh: () => second.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') first.resolve();
		else first.reject(new Error('stale'));
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		second.resolve();
		await second.promise;
		await tick();
		expectStatus(status, allWarnings + ' Refresh requested.', true);
	});

	it.each(['report', 'callback'])('blurs the connected button before %s withdrawal in its own panel', async change => {
		const task = Promise.withResolvers<void>();
		const onRefresh = () => task.promise;
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		const status = own.getByRole('status');
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await fireEvent.click(button);
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		task.reject(new Error('stale'));
		await tick();
		expect(own.getByRole('status')).toBe(status);
		expect(status.textContent).toBe(allWarnings);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('MULTIAPPEND panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.multiappend-cap :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and uses 44 by 44 touch targets', () => {
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal' });
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('keeps the disabled border opaque at rest, on hover and while pressed', () => {
		const disabled = '.multiappend-cap :global(button.sj-btn[aria-disabled="true"]';
		expect(style(disabled + ')')?.cursor).toBe('wait');
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		for (const state of ['', ':hover', ':active']) {
			const selector = disabled + state + ')';
			expect(style(selector)?.opacity).toBeFalsy();
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});

	it('provides visible keyboard and programmatic focus in both color modes', () => {
		for (const selector of ['h2:focus', '.multiappend-cap :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
