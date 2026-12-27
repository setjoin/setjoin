import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type BimiVmcLogoPinReport } from './BimiVmcLogoPinPanel.svelte';
import source from './BimiVmcLogoPinPanel.svelte?raw';

const report: BimiVmcLogoPinReport = {
	verifiedLogos: 1234, dmarcFloorDenials: 23, svgActiveContentBlocks: 17, disabledDomainLatches: 5
};
const quiet: BimiVmcLogoPinReport = {
	verifiedLogos: 42, dmarcFloorDenials: -0, svgActiveContentBlocks: 0, disabledDomainLatches: 0
};
const warnings = {
	dmarcFloorDenials: 'The DMARC policy fell below the required minimum.',
	svgActiveContentBlocks: 'SVG logos with active content were blocked.',
	disabledDomainLatches: 'Disabled domains triggered persistent BIMI blocks.'
} satisfies Record<Exclude<keyof BimiVmcLogoPinReport, 'verifiedLogos'>, string>;
const allWarnings = Object.values(warnings).join(' ');
const unavailable = 'BIMI counts are unavailable. Please try again later.';
const clear = 'Logos verified. No blocks or denials reported.';

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(status.textContent?.trim()).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('BIMI/VMC logo pinning', () => {
	it('reads only the four counters once without exposing sender, certificate or logo data', () => {
		const sensitive = vi.fn(() => { throw new Error('private'); });
		const input = {
			...report,
			get domain() { return sensitive(); },
			get url() { return sensitive(); },
			get certificate() { return sensitive(); },
			get svgHash() { return sensitive(); },
			get svgMarkup() { return sensitive(); }
		};
		const reads: string[] = [];
		const guarded = new Proxy(input, {
			get(target, key, receiver) {
				if (typeof key === 'string' && Object.hasOwn(report, key)) reads.push(key);
				return Reflect.get(target, key, receiver);
			},
			ownKeys() { throw new Error('private'); }
		});
		const { container } = render(Panel, { props: { report: guarded } });
		const region = screen.getByRole('region', { name: 'BIMI/VMC logo pinning' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Verified logos', 'Logos denied for insufficient DMARC enforcement',
			'SVG Tiny PS logos blocked for active content', 'Persistent BIMI blocks for disabled domains'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '23', '17', '5']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allWarnings, true);
		expect(reads).toEqual(Object.keys(report));
		expect(sensitive).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
		expect(region.querySelector('a, [src], [href], img, svg, script, iframe, object, embed')).toBeNull();
	});

	it('distinguishes no activity from verified logos and normalizes negative zero', async () => {
		const { rerender } = render(Panel, { props: { report: { ...quiet, verifiedLogos: 0 } } });
		const status = screen.getByRole('status');
		expectStatus(status, 'No logo pin checks reported.', false);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: quiet });
		expect(screen.getByText('42')).toBeVisible();
		expectStatus(status, clear, false);
	});

	it('announces all three findings even when no logos were verified', () => {
		render(Panel, { props: { report: { ...report, verifiedLogos: 0 } } });
		expectStatus(screen.getByRole('status'), allWarnings, true);
	});

	it.each(Object.entries(warnings))('announces %s as the only finding', async (key, warning) => {
		const { rerender } = render(Panel, { props: { report: quiet } });
		const status = screen.getByRole('status');
		await rerender({ report: { ...quiet, verifiedLogos: Number.MAX_SAFE_INTEGER, [key]: 1 } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expectStatus(status, warning, true);
		await rerender({ report: quiet });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, clear, false);
	});

	it('isolates counts and removes controls, bidi marks, separators and combining grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '23', '17', '5']);
	});

	it.each(Object.keys(report))('rejects inherited and throwing %s without exposing a partial report', async key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		const { container, rerender } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();

		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		const get = vi.fn(() => { throw new Error('private'); });
		await rerender({ report: Object.defineProperty({ ...report }, key, { get }) });
		expect(get).toHaveBeenCalledTimes(1);
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it.each(Object.keys(warnings))('prevents cross-field TOCTOU fallback to inherited %s', key => {
		const fallback = vi.fn(() => 1);
		const input = { ...report };
		Object.setPrototypeOf(input, Object.defineProperty({}, key, { get: fallback }));
		Object.defineProperty(input, 'verifiedLogos', {
			get() {
				Reflect.deleteProperty(input, key);
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expect(Object.hasOwn(input, key)).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
	});

	it('withholds counts when a property ownership check throws', () => {
		const input = new Proxy(report, {
			getOwnPropertyDescriptor(target, key) {
				if (key === 'svgActiveContentBlocks') throw new Error('private');
				return Reflect.getOwnPropertyDescriptor(target, key);
			}
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, verifiedLogos: '1' },
		{ ...report, dmarcFloorDenials: NaN }, { ...report, disabledDomainLatches: Infinity },
		{ ...report, svgActiveContentBlocks: -1 }, { ...report, dmarcFloorDenials: 0.5 },
		{ ...report, verifiedLogos: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, svgActiveContentBlocks: null }, { ...report, disabledDomainLatches: false }
	].map(value => ({ value })))('withdraws counts and refresh for invalid snapshot %#', async ({ value }) => {
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as BimiVmcLogoPinReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('localizes counts, warnings and synchronous refresh errors in place', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('BIMI/VMC-Logo-Pinning');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus(status, 'Die DMARC-Mindestanforderungen wurden nicht erfüllt. ' +
			'SVG-Logos mit aktiven Inhalten wurden blockiert. ' +
			'Deaktivierte Domains haben dauerhafte BIMI-Sperren ausgelöst. ' +
			'Die BIMI-Prüfzahlen konnten nicht aktualisiert werden. Versuchen Sie es später erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('BIMI/VMC 标志固定校验');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expectStatus(status, '未达到 DMARC 最低策略要求。已拦截含有活动内容的 SVG 标志。' +
			'已停用的域名触发了 BIMI 持续封锁。无法刷新 BIMI 统计。请您稍后再试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取 BIMI 统计。请您稍后再试。', true);
		setLocale('de');
		await tick();
		expectStatus(status, 'Die BIMI-Prüfzahlen sind nicht verfügbar. Versuchen Sie es später erneut.', true);
	});
});

describe('BIMI logo pin count refresh', () => {
	it('keeps findings and focus during refresh, blocks duplicates and allows a retry after failure', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon?.parentElement).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing BIMI counts…', true);
		pending.reject(new Error('private'));
		await waitFor(() => expectStatus(status, allWarnings + ' Could not refresh BIMI counts. Please try again later.', true));
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('announces a refresh failure even without any findings', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: quiet, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(status, clear + ' Could not refresh BIMI counts. Please try again later.', true);
		await fireEvent.click(button);
		expectStatus(status, clear + ' Refresh requested.', false);
	});

	it('keeps a pending refresh scoped to its report even when replacement counts are identical', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report: quiet, onRefresh: () => pending.promise } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(status, clear + ' Refreshing BIMI counts…', false);
		await rerender({ report: { ...quiet } });
		expect(button).toHaveAttribute('aria-busy', 'false');
		pending.resolve();
		await pending.promise;
		await tick();
		expectStatus(status, clear, false);
	});

	it('retires pending feedback when the parent replaces the report', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		await rerender({ report: quiet });
		pending.reject(new Error('stale'));
		await expect(pending.promise).rejects.toThrow('stale');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(screen.getByRole('status'), clear, false);
	});

	it.each(['resolve', 'reject'] as const)('ignores a stale %s after the original callback returns', async settle => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const callback = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		callback.current = () => Promise.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		callback.current = original;
		await tick();
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(screen.getByRole('status'), allWarnings + ' Refreshing BIMI counts…', true);
		current.resolve();
		await waitFor(() => expectStatus(screen.getByRole('status'), allWarnings + ' Refresh requested.', true));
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
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		expect(heading.id).not.toBe(within(second.container).getByRole('heading').id);
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveReturnedWith(true);
		expect(heading).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('BIMI logo pin panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.bimi-vmc-logo-pin :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style('.bimi-vmc-logo-pin')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.bimi-vmc-logo-pin')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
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
		const hover = '.bimi-vmc-logo-pin :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.bimi-vmc-logo-pin :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.bimi-vmc-logo-pin :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		expect(style('.status-dot')?.background).toBe('var(--info-solid)');
		expect(style('.warning')?.background).toBe('var(--warning-solid)');
		for (const selector of ['h2:focus', '.bimi-vmc-logo-pin :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.bimi-vmc-logo-pin', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
