import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type EasAutodiRedirectCapSummary } from './EasAutodiRedirectCapPanel.svelte';
import source from './EasAutodiRedirectCapPanel.svelte?raw';

const summary: EasAutodiRedirectCapSummary = {
	admittedRedirects: 1234, depthLimitBlocks: 17, ssrfPrivateIpDenials: 9, quarantinedTenantLatches: 2
};
const empty: EasAutodiRedirectCapSummary = {
	admittedRedirects: -0, depthLimitBlocks: 0, ssrfPrivateIpDenials: -0, quarantinedTenantLatches: 0
};
const warnings = {
	depthLimitBlocks: 'Redirect chains reached the depth limit.',
	ssrfPrivateIpDenials: 'SSRF or private IP checks blocked redirects.',
	quarantinedTenantLatches: 'Redirects remain blocked for quarantined tenants.'
};
const allWarnings = Object.values(warnings).join(' ');
const noEvents = 'No redirect activity reported.';
const clear = 'Redirects admitted. No blocks reported.';
const unavailable = 'Redirect counts are unavailable. Please try again later.';
const sensitiveDetail = 'REDACTION_TEST_MARKER';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(message);
	expect(status.querySelector('.status-dot')).toHaveAttribute('aria-hidden', 'true');
	expect(status.classList.contains('warning')).toBe(warning);
}

describe('ActiveSync Autodiscover redirect limits', () => {
	it('reads only the four aggregates once and shows every active warning', () => {
		const sensitive = vi.fn(() => { throw new Error(sensitiveDetail); });
		const read = vi.fn((key: keyof EasAutodiRedirectCapSummary) => summary[key]);
		const data = {
			get admittedRedirects() { return read('admittedRedirects'); },
			get depthLimitBlocks() { return read('depthLimitBlocks'); },
			get ssrfPrivateIpDenials() { return read('ssrfPrivateIpDenials'); },
			get quarantinedTenantLatches() { return read('quarantinedTenantLatches'); },
			get domain() { return sensitive(); },
			get url() { return sensitive(); },
			get ip() { return sensitive(); },
			get tenantId() { return sensitive(); }
		};
		const { container } = render(Panel, { props: { summary: data } });
		expect(screen.getByRole('region', { name: 'ActiveSync Autodiscover redirect limits' })).toHaveAttribute('lang', 'en');
		expect(sensitive).not.toHaveBeenCalled();
		expect(read.mock.calls.flat()).toEqual(Object.keys(summary));
		expect(container.innerHTML).not.toContain(sensitiveDetail);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Admitted redirects', 'Redirects blocked by the depth limit',
			'SSRF or private IP denials', 'Active blocks on quarantined tenants'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '17', '9', '2']);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, allWarnings, true);
	});

	it('keeps one live region for unavailable, zero and each independent warning', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		await rerender({ summary: empty });
		expectStatus(status, noEvents, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ summary: { ...empty, admittedRedirects: 12 } });
		expectStatus(status, clear, false);
		for (const [field, message] of Object.entries(warnings)) {
			await rerender({ summary: { ...empty, [field]: Number.MAX_SAFE_INTEGER } });
			expectStatus(status, message, true);
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		}
		await rerender({ summary: { ...summary, depthLimitBlocks: 0 } });
		expectStatus(status, warnings.ssrfPrivateIpDenials + ' ' + warnings.quarantinedTenantLatches, true);
	});

	it.each([
		['controls and format marks', '\u0000\u000c\u0085\u061c\u202e\u2069\u{e0020}'],
		['line and paragraph separators', '\u2028\u2029'],
		['combining grapheme joiners', '\u034f\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['space separators (Zs)', ' \u00a0\u1680\u2003\u2007\u202f\u205f\u3000']
	])('removes %s from every formatted count', (_, marks) => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			marks + original(n).replace(',', marks + ',') + marks);
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '17', '9', '2']);
	});

	it('withdraws all counts and refresh for malformed, missing or inherited fields', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			undefined, {}, sensitiveDetail, Object.assign([], summary), Object.assign(() => {}, summary),
			new Proxy(summary, { getOwnPropertyDescriptor() { throw new Error(sensitiveDetail); } })
		];
		for (const key of Object.keys(summary)) {
			const missing = { ...summary };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, summary));
			for (const value of [-1, 0.1, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, sensitiveDetail, 1n, null, false]) {
				invalid.push({ ...summary, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ summary: value as EasAutodiRedirectCapSummary });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, button')).toBeNull();
			expect(container.innerHTML).not.toContain(sensitiveDetail);
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('fails closed on a throwing getter without rendering its error or earlier counts', () => {
		const data = { ...summary, get quarantinedTenantLatches(): number { throw new Error(sensitiveDetail); } };
		const { container } = render(Panel, { props: { summary: data, onRefresh: vi.fn() } });
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain(sensitiveDetail);
	});

	it.each([
		'depthLimitBlocks', 'ssrfPrivateIpDenials', 'quarantinedTenantLatches'
	])('never reads a prototype fallback if an earlier getter deletes %s', field => {
		const inherited = vi.fn(() => 5);
		const data = {
			...summary,
			get admittedRedirects(): number {
				Reflect.deleteProperty(this, field);
				return 1;
			}
		};
		Object.setPrototypeOf(data, { get [field]() { return inherited(); } });
		const { container } = render(Panel, { props: { summary: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, field)).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});
});

describe('Refresh counts', () => {
	it('preserves focus and warnings, blocks duplicate clicks and allows retry after a redacted failure', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(request.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { summary, onRefresh } });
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
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		request.reject(new Error(sensitiveDetail));
		await expect(request.promise).rejects.toThrow(sensitiveDetail);
		await tick();
		expectStatus(status, allWarnings + ' Refresh failed. Please try again.', true);
		expect(container.innerHTML).not.toContain(sensitiveDetail);
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('announces a synchronous failure even with zero counts and relocalizes in place', async () => {
		const onRefresh = () => { throw new Error(sensitiveDetail); };
		const { rerender } = render(Panel, { props: { summary: empty, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, noEvents + ' Refresh failed. Please try again.', true);
		await rerender({ summary: { ...summary, depthLimitBlocks: 1234 } });
		expectStatus(status, allWarnings, true);
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(screen.getByText('Sperren wegen zu vieler Weiterleitungen').nextElementSibling).toHaveTextContent('1.234');
		expectStatus(status, [
			'Weiterleitungsketten haben die maximale Tiefe erreicht.',
			'Der SSRF-Schutz oder die Prüfung auf private IP-Adressen hat Weiterleitungen blockiert.',
			'Weiterleitungen bleiben für Mandanten in Quarantäne gesperrt.',
			'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		].join(' '), true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(screen.getByText('因达到重定向深度上限而拦截的次数').nextElementSibling).toHaveTextContent('1,234');
		expectStatus(status, '重定向链已达到深度上限。SSRF 或私有 IP 检查已拦截重定向。' +
			'已隔离租户的重定向仍被阻止。刷新失败。请您重试。', true);
		expect(button).toHaveFocus();
	});

	it('keeps admitted redirects informational during refresh and discards feedback on withdrawal', async () => {
		const request = Promise.withResolvers<void>();
		const { rerender } = render(Panel, {
			props: { summary: { ...empty, admittedRedirects: 1 }, onRefresh: () => request.promise }
		});
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expectStatus(status, clear + ' Refreshing counts…', false);
		request.resolve();
		await request.promise;
		await tick();
		expectStatus(status, clear + ' Refresh requested.', false);
		await rerender({ summary: null });
		expectStatus(status, unavailable, true);
	});

	it.each(['summary', 'callback', 'withdrawal'])('ignores stale results after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'callback') {
			await rerender({ onRefresh: () => next.promise });
		} else {
			if (change === 'withdrawal') await rerender({ summary: null });
			await rerender({ summary: { ...summary } });
		}
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(status, allWarnings, true);
		await fireEvent.click(button);
		if (change === 'callback') old.resolve();
		else old.reject(new Error('obsolete'));
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, allWarnings + ' Refresh requested.', true);
	});

	it.each(['summary', 'callback'])('moves focus before disconnect only in the panel losing its %s', async change => {
		const props = { summary, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const other = within(second.container);
		const button = panel.getByRole('button');
		const outside = other.getByRole('button');
		const status = panel.getByRole('status');
		expect(status.id).not.toBe('');
		expect(status.id).not.toBe(other.getByRole('status').id);
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'summary' ? { summary: null } : { onRefresh: undefined });
		expect(connectedAtBlur).toEqual([true]);
		expect(button).not.toBeInTheDocument();
		expect(panel.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
		outside.focus();
		await first.rerender(props);
		await first.rerender({ summary: null });
		expect(outside).toHaveFocus();
	});
});

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.autodi-redirect-cap :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves touch targets', () => {
		expect(style('.autodi-redirect-cap')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('preserves the busy button border and foreground at rest, on hover and on press', () => {
		const hover = '.autodi-redirect-cap :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.autodi-redirect-cap :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.autodi-redirect-cap :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('1');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
		}
	});

	it('keeps the heading and button focus visible with and without forced colors', () => {
		for (const selector of ['h2:focus', '.autodi-redirect-cap :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.autodi-redirect-cap', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.warning .status-dot')?.background).toBe('var(--warning-solid)');
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
