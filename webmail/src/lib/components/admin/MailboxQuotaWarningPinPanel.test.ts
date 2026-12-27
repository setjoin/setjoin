import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type MailboxQuotaWarningPinReport } from './MailboxQuotaWarningPinPanel.svelte';
import source from './MailboxQuotaWarningPinPanel.svelte?raw';

const report: MailboxQuotaWarningPinReport = {
	admittedUpdates: 1234, orderingDenials: 5, unlimitedBypassBlocks: 6, legalHoldLatches: 7
};
const empty: MailboxQuotaWarningPinReport = {
	admittedUpdates: -0, orderingDenials: 0, unlimitedBypassBlocks: -0, legalHoldLatches: 0
};

const clear = 'No ordering denials, blocked bypasses or legal hold locks reported.';
const denied = 'Quota thresholds were out of order. The updates were denied.';
const blocked = 'The guard blocked attempts to bypass limits with unlimited quotas.';
const held = 'Legal holds triggered locks.';
const warnings = [denied, blocked, held].join(' ');
const unavailable = 'Mailbox quota counts are unavailable. Please try again later.';

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.quota-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Mailbox quota thresholds', () => {
	it('reads only the four authorized counts once and never renders mailbox, user or actor details', () => {
		const data = { ...report };
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn(() => value);
			Object.defineProperty(data, key, { get });
			return get;
		});
		const forbidden = vi.fn(() => { throw new Error('sensitive-detail'); });
		for (const key of ['mailbox', 'mailboxId', 'user', 'userId', 'actor', 'actorId', 'email', 'token']) {
			Object.defineProperty(data, key, { enumerable: true, get: forbidden });
		}
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'Mailbox quota thresholds' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(forbidden).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('sensitive-');
		expect(container.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(4);
		expect(count('Admitted updates')?.textContent).toBe('1,234');
		expect(count('Updates denied for incorrect threshold order')?.textContent).toBe('5');
		expect(count('Blocked attempts to bypass limits with unlimited quotas')?.textContent).toBe('6');
		expect(count('Legal hold latches')?.textContent).toBe('7');
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, warnings, true);
		expect(status.querySelector('dl')).toBeNull();
		expect(status.id).not.toBe('');
		expect(screen.getByRole('region')).toHaveAttribute('aria-labelledby', screen.getByRole('heading', { level: 2 }).id);
	});

	it('keeps admitted updates neutral and names every active warning in the same live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expectStatus(status, clear, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		for (const [key, message] of Object.entries({
			admittedUpdates: clear, orderingDenials: denied,
			unlimitedBypassBlocks: blocked, legalHoldLatches: held
		})) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, message, key !== 'admittedUpdates');
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
		await rerender({ report: { ...report, legalHoldLatches: 0 } });
		expectStatus(status, denied + ' ' + blocked, true);
		await rerender({ report: { ...report, unlimitedBypassBlocks: 0 } });
		expectStatus(status, denied + ' ' + held, true);
		await rerender({ report: { ...report, orderingDenials: 0 } });
		expectStatus(status, blocked + ' ' + held, true);
		await rerender({ report });
		expectStatus(status, warnings, true);
	});

	it('discards partial counts and exception details when the last getter throws', () => {
		const get = vi.fn(() => { throw new Error('sensitive-detail'); });
		const unreadable = Object.defineProperty({ ...report }, 'legalHoldLatches', { get });
		const { container } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		expect(get).toHaveBeenCalledTimes(1);
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive-detail');
	});

	it('fails closed when the ownership check itself throws', () => {
		const unreadable = new Proxy(report, {
			getOwnPropertyDescriptor(target, key) {
				if (key === 'orderingDenials') throw new Error('sensitive-detail');
				return Reflect.getOwnPropertyDescriptor(target, key);
			}
		});
		const { container } = render(Panel, { props: { report: unreadable, onRefresh: vi.fn() } });
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('sensitive-detail');
	});

	it.each(['orderingDenials', 'unlimitedBypassBlocks', 'legalHoldLatches'])(
		'prevents cross-field TOCTOU when an earlier getter exposes a prototype fallback for %s', key => {
			const fallback = vi.fn(() => 0);
			const prototype = Object.defineProperty({}, key, { get: fallback });
			const mutating = {
				...report,
				get admittedUpdates() {
					Reflect.deleteProperty(this, key);
					return 1;
				}
			};
			Object.setPrototypeOf(mutating, prototype);
			const { container } = render(Panel, { props: { report: mutating, onRefresh: vi.fn() } });
			expect(Object.hasOwn(mutating, key)).toBe(false);
			expect(fallback).not.toHaveBeenCalled();
			expectStatus(screen.getByRole('status'), unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
		}
	);

	it('withdraws all counts and actions for missing, inherited or unsafe values', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, {}, true, 1, 'sensitive-detail', Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 1.5, 1n, '0', 'sensitive-detail', false, null, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as MailboxQuotaWarningPinReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('sensitive-detail');
		}
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ report });
		expectStatus(status, warnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it.each([
		['controls, format characters, line and paragraph separators', '\u0000\f\u0085\u061c\u202e\u2028\u2029\ufeff'],
		['combining grapheme joiners', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['space separators (Zs)', ' \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000']
	])('strips all %s while preserving digits and punctuation', (_, marks) => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => marks + original(n).split('').join(marks) + marks
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '5', '6', '7']);
	});

	it('localizes counts and formal retry guidance without losing focus or leaking synchronous errors', async () => {
		const onRefresh = () => { throw new Error('sensitive-detail'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, warnings + ' Could not refresh the counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('sensitive-detail');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(count('Zugelassene Änderungen')?.textContent).toBe('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus(status, 'Änderungen wurden wegen einer falschen Reihenfolge der Schwellenwerte abgelehnt. ' +
			'Versuche, die Grenzen mit einem unbegrenzten Kontingent zu umgehen, wurden blockiert. ' +
			'Die Sperre zur Beweissicherung wurde ausgelöst. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('获准更新次数')?.textContent).toBe('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus(status, '部分更新因配额阈值顺序错误而被拒绝。已拦截通过设置无限配额绕过限制的尝试。已触发法律保留锁定。无法刷新统计信息。请您重试。', true);
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('withdraws a pending refresh on invalid input and ignores its result after recovery', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => task.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(button).toHaveAttribute('aria-busy', 'true');
		await rerender({ report: { ...report, unlimitedBypassBlocks: NaN } });
		expectStatus(status, unavailable, true);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		task.resolve();
		await task.promise;
		await tick();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, warnings, true);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it('blocks duplicate activation, hides spinner announcements and recovers from a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report: empty, onRefresh } });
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
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button.querySelector('.quota-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, clear + ' Refreshing counts…', false);
		task.reject(new Error('private-detail'));
		await expect(task.promise).rejects.toThrow('private-detail');
		await tick();
		expectStatus(status, clear + ' Could not refresh the counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('private-detail');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		expect(count('Admitted updates')?.textContent).toBe('0');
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
		expectStatus(status, warnings, true);
		await fireEvent.click(button);
		if (change === 'report') old.resolve();
		else old.reject(new Error('private-detail'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, warnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, warnings + ' Refresh requested.', true);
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

describe('Mailbox quota threshold panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.mailbox-quota-warning-pin :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and uses the 44px touch target in both dimensions', () => {
		expect(style('.mailbox-quota-warning-pin')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.quota-dot')?.background).toBe('var(--info-solid)');
		expect(style('.quota-dot.warning')?.background).toBe('var(--warning-solid)');
		expect(style('.quota-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', whiteSpace: 'normal', maxWidth: '100%' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves heading and button focus and system borders in forced colors', () => {
		for (const selector of ['h2:focus', '.mailbox-quota-warning-pin :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.mailbox-quota-warning-pin', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.quota-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps busy text and borders legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.mailbox-quota-warning-pin :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cursor).toBe('wait');
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('1');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
