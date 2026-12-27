import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type EdiscoveryExportHashReport } from './EdiscoveryExportHashPanel.svelte';
import source from './EdiscoveryExportHashPanel.svelte?raw';

const empty: EdiscoveryExportHashReport = {
	verifiedExports: 0, hashMismatchDenials: 0, partialExportRefusals: 0, legalHoldFences: 0
};
const report: EdiscoveryExportHashReport = {
	verifiedExports: 1234, hashMismatchDenials: 2, partialExportRefusals: 3, legalHoldFences: 4
};
const warnings = {
	hashMismatchDenials: 'Manifest hash mismatches blocked some exports.',
	partialExportRefusals: 'Partial exports were refused.',
	legalHoldFences: 'Legal holds blocked some exports.'
} satisfies Record<Exclude<keyof EdiscoveryExportHashReport, 'verifiedExports'>, string>;
const allWarnings = Object.values(warnings).join(' ');
const unavailable = 'Export counts are unavailable. Please try again later.';
const noActivity = 'No export activity was reported.';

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

describe('eDiscovery export verification', () => {
	it('reads each counter once without enumerating or rendering export details', () => {
		const reads: PropertyKey[] = [];
		const data = new Proxy({
			...report, caseName: 'private-case', subject: 'private-subject',
			email: 'private-address', manifestHash: 'private-hash'
		}, {
			get(target, key) {
				reads.push(key);
				return Reflect.get(target, key);
			},
			ownKeys() { throw new Error('Unexpected enumeration'); }
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'eDiscovery export verification' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(within(region).getByText('Verification compares the SHA-256 hash of each export manifest with its pinned hash.')).toBeVisible();
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.getAllByRole('term').map(dt => [dt.textContent, dt.nextElementSibling?.textContent])).toEqual([
			['Verified exports', '1,234'],
			['Exports denied for a hash mismatch', '2'],
			['Partial exports refused', '3'],
			['Exports blocked by legal holds', '4']
		]);
		expect(reads).toEqual(Object.keys(report));
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
		expectStatus(status, allWarnings, true);
	});

	it.each(Object.entries(warnings))('announces %s with and without verified exports', async (key, message) => {
		const counts = { ...empty, [key]: 1 };
		const { rerender } = render(Panel, { props: { report: counts } });
		const status = screen.getByRole('status');
		expectStatus(status, message, true);
		await rerender({ report: { ...counts, verifiedExports: 1 } });
		expectStatus(status, message, true);
	});

	it('distinguishes no activity from verified exports and normalizes signed zero', async () => {
		const { rerender } = render(Panel, { props: { report: { ...empty, verifiedExports: -0, legalHoldFences: -0 } } });
		const status = screen.getByRole('status');
		expectStatus(status, noActivity, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, verifiedExports: Number.MAX_SAFE_INTEGER } });
		expectStatus(status, 'Exports were verified. No restrictions were reported.', false);
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
	});

	it('withdraws every count and the action on invalid input and recovers in place', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private-value', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, verifiedExports: Number.MAX_SAFE_INTEGER + 1 }, { ...report, hashMismatchDenials: NaN },
			{ ...report, partialExportRefusals: 0.5 }, { ...report, legalHoldFences: Infinity },
			{ ...report, verifiedExports: 'private-value' }, { ...report, hashMismatchDenials: false },
			{ ...report, partialExportRefusals: null }
		];
		for (const key of Object.keys(report)) {
			const incomplete = { ...report };
			Reflect.deleteProperty(incomplete, key);
			invalid.push(incomplete, Object.setPrototypeOf({ ...incomplete }, report), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as EdiscoveryExportHashReport | null });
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

	it.each(Object.keys(report))('fails closed for a throwing %s getter without disclosing the error', key => {
		const get = vi.fn(() => { throw new Error('private'); });
		const throwing = Object.defineProperty({ ...report }, key, { get });
		const { container } = render(Panel, { props: { report: throwing, onRefresh: vi.fn() } });
		expect(get).toHaveBeenCalledTimes(1);
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it('withdraws the action if the own-property check throws', () => {
		const data = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private-descriptor'); }
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-descriptor');
	});

	it.each(Object.keys(report).slice(1))('prevents prototype fallback when an earlier getter deletes %s', key => {
		const fallback = vi.fn(() => 0);
		const data = { ...report };
		Object.setPrototypeOf(data, Object.defineProperty({}, key, { get: fallback }));
		Object.defineProperty(data, 'verifiedExports', {
			get() {
				Reflect.deleteProperty(data, key);
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, key)).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('isolates numbers and strips controls, separators, fillers and variation selectors', () => {
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u000c\u0085\u00a0\u3000\u202e\u034f\u115f\u1160\u3164\uffa0' + format(n)
				+ '\u034f\u2028\u2029\u2066\ufe00\ufe0f\u{e0100}\u{e01ef}'
		);
		const { container } = render(Panel, { props: { report } });
		const values = container.querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(values, value => value.textContent)).toEqual(['1,234', '2', '3', '4']);
	});

	it('localizes simultaneous warnings and a synchronous refresh failure in place', async () => {
		const onRefresh = () => { throw new Error('private-export'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, allWarnings + ' Could not refresh the counts. Please try again.', true);
		expect(document.body.innerHTML).not.toContain('private-export');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Exportprüfung in eDiscovery' })).toHaveAttribute('lang', 'de');
		expect(screen.getByText('Verifizierte Exporte').nextElementSibling).toHaveTextContent(/^1\.234$/);
		expectStatus(status, 'Einige Exporte wurden wegen abweichender Manifest-Hashwerte abgelehnt. '
			+ 'Teilexporte wurden abgelehnt. '
			+ 'Aufbewahrungspflichten blockierten einige Exporte. '
			+ 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '电子取证导出验证' })).toHaveAttribute('lang', 'zh');
		expect(screen.getByText('通过验证的导出次数').nextElementSibling).toHaveTextContent(/^1,234$/);
		expectStatus(status, '部分导出因清单哈希值不匹配而被拒绝。系统已拒绝不完整的导出。'
			+ '诉讼保留阻止了部分导出。无法刷新统计数据。请您重试。', true);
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
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expectStatus(status, noActivity + ' Refreshing counts…', false);
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		task.reject(new Error('private-error'));
		await expect(task.promise).rejects.toThrow('private-error');
		await tick();
		expectStatus(status, noActivity + ' Could not refresh the counts. Please try again.', true);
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
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, allWarnings + ' Refresh requested.', true);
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

describe('eDiscovery export verification styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.ediscovery-export-hash :global(button.sj-btn)';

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
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.ediscovery-export-hash :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves visible boundaries and focus for the button and fallback heading', () => {
		for (const selector of ['h2:focus', '.ediscovery-export-hash :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.ediscovery-export-hash', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
	});

	it('keeps the busy border and text fully opaque at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.ediscovery-export-hash :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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
