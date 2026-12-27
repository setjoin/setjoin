import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SpfPtrDeprecatedBanReport } from './SpfPtrDeprecatedBanPanel.svelte';
import source from './SpfPtrDeprecatedBanPanel.svelte?raw';

const empty: SpfPtrDeprecatedBanReport = {
	acceptedRecords: 0, ptrBanDenials: 0, voidLookupBlocks: 0, compromisedDomainLatches: 0
};
const report: SpfPtrDeprecatedBanReport = {
	acceptedRecords: 1234, ptrBanDenials: 2, voidLookupBlocks: 3, compromisedDomainLatches: 4
};
const warnings = {
	ptrBanDenials: 'The policy denied records using the deprecated ptr mechanism.',
	voidLookupBlocks: 'SPF checks exceeded the void lookup limit.',
	compromisedDomainLatches: 'Compromised domains remain locked.'
} satisfies Record<Exclude<keyof SpfPtrDeprecatedBanReport, 'acceptedRecords'>, string>;
const allWarnings = Object.values(warnings).join(' ');
const unavailable = 'SPF counts are unavailable. Please try again later.';
const noActivity = 'No SPF checks reported.';

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(text);
	expect(status.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SPF ban on deprecated ptr and +all', () => {
	it('reads only the four counters and reuses the snapshot across locale changes', async () => {
		const reads: PropertyKey[] = [];
		const data = new Proxy({
			...report, domain: 'private-domain', ip: 'private-ip',
			record: 'private-record', sender: 'private-sender'
		}, {
			get(target, key) {
				reads.push(key);
				return Reflect.get(target, key);
			},
			ownKeys() { throw new Error('Unexpected enumeration'); }
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'SPF ban on deprecated ptr and +all' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.getAllByRole('term').map(dt => [dt.textContent, dt.nextElementSibling?.textContent])).toEqual([
			['Accepted SPF records', '1,234'],
			['Records denied for using ptr', '2'],
			['Checks blocked by the void lookup limit', '3'],
			['Domains locked due to compromise', '4']
		]);
		expect(reads).toEqual(Object.keys(report));
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
		expectStatus(status, allWarnings, true);
		setLocale('de');
		await tick();
		expect(region).toHaveTextContent('1.234');
		expect(reads).toEqual(Object.keys(report));
		expect(container.innerHTML).not.toContain('private-');
	});

	it.each(Object.entries(warnings))('announces %s even without accepted records', (key, message) => {
		render(Panel, { props: { report: { ...empty, [key]: 1 } } });
		expectStatus(screen.getByRole('status'), message, true);
	});

	it('distinguishes no activity from accepted records and normalizes signed zero', async () => {
		const counts = { acceptedRecords: -0, ptrBanDenials: -0, voidLookupBlocks: -0, compromisedDomainLatches: -0 };
		const { rerender } = render(Panel, { props: { report: counts } });
		const status = screen.getByRole('status');
		expectStatus(status, noActivity, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, acceptedRecords: Number.MAX_SAFE_INTEGER } });
		expectStatus(status, 'SPF records were accepted. No denials, blocks or domain locks reported.', false);
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
	});

	it('withdraws every count and the action on invalid input and recovers in place', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private-value', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, acceptedRecords: Number.MAX_SAFE_INTEGER + 1 }, { ...report, ptrBanDenials: NaN },
			{ ...report, voidLookupBlocks: 0.5 }, { ...report, compromisedDomainLatches: Infinity },
			{ ...report, acceptedRecords: 'private-value' }, { ...report, ptrBanDenials: false },
			{ ...report, voidLookupBlocks: null }
		];
		for (const key of Object.keys(report)) {
			const incomplete = { ...report };
			Reflect.deleteProperty(incomplete, key);
			invalid.push(incomplete, Object.setPrototypeOf({ ...incomplete }, report), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as SpfPtrDeprecatedBanReport | null });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, bdi, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-value');
		}
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it.each(Object.keys(report))('withdraws stale counts for a throwing %s getter without disclosing the error', async key => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const get = vi.fn(() => { throw new Error('private'); });
		const throwing = Object.defineProperty({ ...report }, key, { get });
		await rerender({ report: throwing });
		expect(get).toHaveBeenCalledTimes(1);
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it.each([
		['acceptedRecords', 'ptrBanDenials'],
		['ptrBanDenials', 'voidLookupBlocks'],
		['voidLookupBlocks', 'compromisedDomainLatches']
	] as const)('blocks cross-field TOCTOU prototype fallback when reading %s deletes %s', (first, key) => {
		const fallback = vi.fn(() => 0);
		const data = { ...report };
		Object.setPrototypeOf(data, Object.defineProperty({}, key, { get: fallback }));
		Object.defineProperty(data, first, {
			get() {
				Reflect.deleteProperty(data, key);
				return report[first];
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, key)).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('withdraws the report if an ownership check throws', () => {
		const data = new Proxy(report, {
			getOwnPropertyDescriptor(target, key) {
				if (key === 'voidLookupBlocks') throw new Error('private-error');
				return Reflect.getOwnPropertyDescriptor(target, key);
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-error');
	});

	it.each([
		['controls, bidi marks, line and paragraph separators', '\u000c\u0085\u202e\u2066\u2028\u2029'],
		['combining grapheme joiners', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs spaces', ' \u00a0\u1680\u2007\u2009\u202f\u205f\u3000']
	])('isolates counts and strips %s from localized output', (_, chars) => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => chars + format(n).replace(',', chars + ',') + chars
		);
		const { container } = render(Panel, { props: { report } });
		const values = container.querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(values, value => value.textContent)).toEqual(['1,234', '2', '3', '4']);
	});

	it('localizes simultaneous warnings and a synchronous refresh failure in place', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, allWarnings + ' Could not refresh SPF counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('private-error');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'SPF-Verbot für den veralteten ptr-Mechanismus und +all' })).toHaveAttribute('lang', 'de');
		expect(screen.getByText('Akzeptierte SPF-Einträge').nextElementSibling).toHaveTextContent(/^1\.234$/);
		expectStatus(status, 'Die Richtlinie hat Einträge mit dem veralteten ptr-Mechanismus abgelehnt. '
			+ 'SPF-Prüfungen haben das Limit für DNS-Abfragen ohne Ergebnis überschritten. '
			+ 'Kompromittierte Domains bleiben gesperrt. '
			+ 'Die SPF-Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: 'SPF 对 ptr 和 +all 的禁令' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('已接受的 SPF 记录数').nextElementSibling).toHaveTextContent(/^1,234$/);
		expectStatus(status, '策略已拒绝使用已弃用的 ptr 机制的记录。部分 SPF 检查的空结果查询次数超出限制。'
			+ '遭入侵的域名仍处于锁定状态。无法刷新 SPF 统计数据。请您重试。', true);
		expect(button).toHaveAccessibleName('刷新统计数据');
		expect(button).toHaveFocus();
	});
});

describe('Refresh counts', () => {
	it('calls refresh unbound once, preserves focus and allows retry after failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expectStatus(status, noActivity + ' Refreshing SPF counts…', false);
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		task.reject(new Error('private-error'));
		await expect(task.promise).rejects.toThrow('private-error');
		await tick();
		expectStatus(status, noActivity + ' Could not refresh SPF counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('private-error');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, noActivity + ' Refresh requested.', false);
	});

	it.each(['report', 'callback'])('ignores stale completion after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(original));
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
		expectStatus(status, allWarnings, true);
		await fireEvent.click(button);
		if (change === 'report') old.reject(new Error('private-stale'));
		else old.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing SPF counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, allWarnings + ' Refresh requested.', true);
	});

	it('keeps counts and refresh withdrawn when a pending request fails late', async () => {
		const request = Promise.withResolvers<void>();
		const { container, rerender } = render(Panel, { props: { report, onRefresh: () => request.promise } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expectStatus(status, allWarnings + ' Refreshing SPF counts…', true);
		await rerender({ report: null });
		expectStatus(status, unavailable, true);
		request.reject(new Error('private-stale'));
		await tick();
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-stale');
		await rerender({ report: empty });
		expectStatus(status, noActivity, false);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it.each(['report', 'callback'])('moves focus before disconnect when withdrawing the %s', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report: empty, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(button).toHaveAttribute('aria-describedby', own.getByRole('status').id);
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
		expect(other.getByRole('status').textContent).toBe(noActivity);
	});
});

describe('SPF ptr and +all panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.spf-ptr-deprecated-ban :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and increases touch targets only on small or coarse screens', () => {
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal'
		});
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.spf-ptr-deprecated-ban :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves visible boundaries and focus for the button and fallback heading', () => {
		for (const selector of ['h2:focus', '.spf-ptr-deprecated-ban :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.spf-ptr-deprecated-ban', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps the busy border and text fully opaque at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.spf-ptr-deprecated-ban :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cssText).toBe('cursor: wait;');
			else expect(style(disabled)).toBeUndefined();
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
