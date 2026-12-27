import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type OauthRefreshReuseBanReport } from './OauthRefreshReuseBanPanel.svelte';
import source from './OauthRefreshReuseBanPanel.svelte?raw';

const report: OauthRefreshReuseBanReport = {
	rotatedTokens: 1234,
	reuseAttackDetections: 15,
	expiredFamilyEvictions: 7,
	compromisedFamilyLatches: 2
};
const empty: OauthRefreshReuseBanReport = {
	rotatedTokens: -0, reuseAttackDetections: 0, expiredFamilyEvictions: -0,
	compromisedFamilyLatches: -0
};
const quiet = 'No token reuse or compromised families reported.';
const unavailable = 'Refresh token counts are unavailable. Please try again later.';
const failure = 'Could not refresh counts. Please try again later.';
const warnings = {
	reuseAttackDetections: 'Refresh token reuse was detected.',
	compromisedFamilyLatches: 'Compromised token families were locked.'
};
const allWarnings = Object.values(warnings).join(' ');

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent?.trim()).toBe(message);
	const dot = status.querySelector('.reuse-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('reuse-warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('OAuth 2.1 refresh token rotation', () => {
	it('reads only aggregate counts once and keeps request data out of the panel', () => {
		const secret = vi.fn(() => 'private-detail');
		const count = vi.fn((key: keyof OauthRefreshReuseBanReport) => report[key]);
		const extra = {
			get rotatedTokens() { return count('rotatedTokens'); },
			get reuseAttackDetections() { return count('reuseAttackDetections'); },
			get expiredFamilyEvictions() { return count('expiredFamilyEvictions'); },
			get compromisedFamilyLatches() { return count('compromisedFamilyLatches'); },
			get refresh_token() { return secret(); },
			get access_token() { return secret(); },
			get user_id() { return secret(); },
			get client_id() { return secret(); },
			get family_id() { return secret(); }
		};
		const { container } = render(Panel, { props: { report: extra } });
		const region = screen.getByRole('region', { name: 'OAuth 2.1 refresh token rotation' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Rotated tokens', 'Reuse attacks detected',
			'Expired token families removed', 'Token families locked as compromised'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '15', '7', '2']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allWarnings, true);
		expect(count.mock.calls).toEqual(Object.keys(report).map(key => [key]));
		expect(secret).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('keeps rotations and expired-family evictions quiet and announces both security events independently', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, quiet, false);
		await rerender({ report: { ...empty, rotatedTokens: Number.MAX_SAFE_INTEGER, expiredFamilyEvictions: 46 } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(screen.getByText('46')).toBeVisible();
		expectStatus(status, quiet, false);
		for (const [key, message] of Object.entries(warnings)) {
			await rerender({ report: { ...empty, [key]: 1 } });
			expectStatus(status, message, true);
			await rerender({ report: { ...report, [key]: 0 } });
			const remaining = Object.values(warnings).filter(line => line !== message);
			expectStatus(status, remaining.join(' '), true);
		}
	});

	it.each([
		['controls and separators', '\u0000\u000c\u0085\u2066\u202e\u2028\u2029\u2069'],
		['grapheme joiners', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs spaces', '\u0020\u00a0\u2007\u202f\u3000']
	])('isolates each count and strips %s from formatted numbers', (_, characters) => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => characters + n + characters
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '15', '7', '2']);
	});

	it.each(Object.keys(report))('rejects inherited and throwing %s getters without exposing errors', async key => {
		const fallback = vi.fn(() => 1);
		const inherited = { ...report };
		Reflect.deleteProperty(inherited, key);
		Object.setPrototypeOf(inherited, Object.defineProperty({}, key, { get: fallback }));
		const { rerender, container } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(fallback).not.toHaveBeenCalled();

		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		const read = vi.fn(() => { throw new Error('private-detail'); });
		await rerender({ report: Object.defineProperty({ ...report }, key, { get: read }) });
		expect(read).toHaveBeenCalledTimes(1);
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it.each(Object.keys(report).slice(1))('blocks cross-field TOCTOU prototype fallback for %s', key => {
		const fallback = vi.fn(() => 42);
		const changing = { ...report };
		Object.setPrototypeOf(changing, Object.defineProperty({}, key, { get: fallback }));
		const first = vi.fn(() => {
			Reflect.deleteProperty(changing, key);
			return 1;
		});
		Object.defineProperty(changing, 'rotatedTokens', { get: first });
		const { container } = render(Panel, { props: { report: changing, onRefresh: vi.fn() } });
		expect(first).toHaveBeenCalledTimes(1);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('withdraws all counts and actions on malformed input and recovers in place', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, {}, 'private-detail', Object.assign([], report)];
		for (const key of Object.keys(report)) {
			for (const value of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1', false, null]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as OauthRefreshReuseBanReport | null });
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-detail');
		}
		await rerender({ report });
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('localizes counts, warnings and formal retry guidance in place after synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private-detail'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(region.innerHTML).not.toContain('private-detail');
		expectStatus(status, allWarnings + ' ' + failure, true);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Durch Rotation ersetzte Tokens');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zählerstände aktualisieren');
		expectStatus(status, 'Die Wiederverwendung von Refresh-Tokens wurde erkannt. ' +
			'Kompromittierte Tokenfamilien wurden gesperrt. Die Zählerstände konnten nicht aktualisiert werden. Versuchen Sie es später erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('已轮换的令牌数');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计数据');
		expect(button).toHaveFocus();
		expectStatus(status, '检测到刷新令牌被重复使用。已锁定泄露的令牌族。' +
			'无法刷新统计数据。请您稍后再试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取刷新令牌统计数据。请您稍后再试。', true);
	});
});

describe('Refresh token counter updates', () => {
	it('prevents duplicate requests without dropping focus or hiding warnings, redacts failures and allows retry', async () => {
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
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		const spinner = button.querySelector('.sj-spinner--16');
		expect(spinner?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(spinner).toHaveAttribute('aria-label', 'Refreshing counts…');
		expect(button).toHaveAccessibleName('Refresh counts');
		pending.reject(new Error('private'));
		await waitFor(() => expectStatus(status, allWarnings + ' ' + failure, true));
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner--16')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveFocus();
	});

	it('announces a failed refresh even with no security events and resets the warning on retry', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(status, quiet + ' ' + failure, true);
		await fireEvent.click(button);
		expectStatus(status, quiet + ' Refresh requested.', false);
	});

	it('retires pending feedback when the parent replaces the report', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		await rerender({ report: empty });
		pending.reject(new Error('stale'));
		await expect(pending.promise).rejects.toThrow('stale');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(screen.getByRole('status'), quiet, false);
	});

	it('withdraws a pending refresh if an ownership check throws and ignores its late result', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender, container } = render(Panel, { props: { report: empty, onRefresh: () => pending.promise } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, quiet + ' Refreshing counts…', false);

		const unreadable = new Proxy(report, {
			getOwnPropertyDescriptor(target, key) {
				if (key === 'expiredFamilyEvictions') throw new Error('private-detail');
				return Reflect.getOwnPropertyDescriptor(target, key);
			}
		});
		await rerender({ report: unreadable });
		expectStatus(status, unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-detail');
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();

		await rerender({ report: empty });
		pending.resolve();
		await pending.promise;
		await tick();
		expectStatus(status, quiet, false);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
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
		expectStatus(screen.getByRole('status'), allWarnings + ' Refreshing counts…', true);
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

describe('Refresh token panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.oauth-refresh-reuse-ban :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.reuse-warning')?.background).toBe('var(--warning-solid)');
		expect(style('.reuse-spinner')?.display).toBe('inline-flex');
		expect(style('.oauth-refresh-reuse-ban')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.oauth-refresh-reuse-ban')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', minWidth: 'var(--control-height)',
			paddingBlock: 'var(--space-1)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.oauth-refresh-reuse-ban :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.oauth-refresh-reuse-ban :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.oauth-refresh-reuse-ban :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.oauth-refresh-reuse-ban :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.oauth-refresh-reuse-ban', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.reuse-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
