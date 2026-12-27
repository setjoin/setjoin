import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type JwtAlgConfusionReport } from './JwtAlgConfusionPanel.svelte';
import source from './JwtAlgConfusionPanel.svelte?raw';

const report: JwtAlgConfusionReport = {
	verifiedTokens: 1234, noneAlgBlocks: 12, hmacDowngradeRefusals: 5, compromisedKidLatches: 2
};
const empty: JwtAlgConfusionReport = {
	verifiedTokens: -0, noneAlgBlocks: 0, hmacDowngradeRefusals: -0, compromisedKidLatches: 0
};
const quiet = 'No algorithm rejections or key blocks reported.';
const unavailable = 'JWT counts are unavailable. Please try again later.';
const failed = 'Could not refresh counts. Please try again.';
const warnings = {
	noneAlgBlocks: 'Tokens with alg=none were blocked.',
	hmacDowngradeRefusals: 'Downgrades to HMAC were refused.',
	compromisedKidLatches: 'Compromised key IDs remain blocked.'
} satisfies Record<Exclude<keyof JwtAlgConfusionReport, 'verifiedTokens'>, string>;
const allWarnings = Object.values(warnings).join(' ');

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(status).toBeInTheDocument();
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.jwt-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('jwt-warning')).toBe(warning);
}

function expectUnavailable(status: HTMLElement) {
	expect(screen.getByRole('status')).toBe(status);
	expectStatus(status, unavailable, true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('JWT algorithm confusion protection (RFC 8725)', () => {
	it('reads only the four counts once and never enumerates or renders JWTs, key IDs, subjects or issuers', () => {
		const read = vi.fn((target: object, key: PropertyKey) => Reflect.get(target, key));
		const extra = {
			...report, jwt: 'private-token', kid: 'private-key', sub: 'private-subject', iss: 'private-issuer'
		};
		const enumerate = vi.fn(() => { throw new Error('private'); });
		const input = new Proxy<JwtAlgConfusionReport>(extra as JwtAlgConfusionReport, { get: read, ownKeys: enumerate });
		const { container } = render(Panel, { props: { report: input } });
		const region = screen.getByRole('region', { name: 'JWT algorithm confusion protection (RFC 8725)' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Verified tokens', 'Tokens blocked for alg=none', 'HMAC downgrades refused',
			'Compromised key IDs still blocked'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '12', '5', '2']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allWarnings, true);
		expect(read.mock.calls.map(([, key]) => key)).toEqual(Object.keys(report));
		expect(enumerate).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('names each warning in the persistent live region and normalizes negative zero', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, quiet, false);
		await rerender({ report: { ...empty, verifiedTokens: 42 } });
		expect(screen.getByText('42')).toBeVisible();
		expectStatus(status, quiet, false);
		for (const [key, message] of Object.entries(warnings)) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expectStatus(status, message, true);
		}
	});

	it('isolates numbers and strips controls, bidi marks, line separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u000c\u0085\u2066\u034f\u115f\u1160\u3164\uffa0\ufe0f\u{e0100}' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '12', '5', '2']);
	});

	it.each(Object.keys(report))('rejects an inherited or throwing %s without disclosing the error', async key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		const { rerender, container } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectUnavailable(status);

		const read = vi.fn(() => { throw new Error('private'); });
		const throwing = Object.defineProperty({ ...report }, key, { get: read });
		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		await rerender({ report: throwing });
		expect(read).toHaveBeenCalledTimes(1);
		expectUnavailable(status);
		expect(container.innerHTML).not.toContain('private');
	});

	it.each(Object.keys(warnings))(
		'never falls back to the prototype if an earlier getter removes %s', key => {
			const fallback = vi.fn(() => 17);
			const input = { ...report };
			Object.setPrototypeOf(input, Object.defineProperty({}, key, { get: fallback }));
			const remove = vi.fn(() => {
				Reflect.deleteProperty(input, key);
				return 1;
			});
			Object.defineProperty(input, 'verifiedTokens', { get: remove });
			render(Panel, { props: { report: input, onRefresh: vi.fn() } });
			expect(remove).toHaveBeenCalledTimes(1);
			expect(fallback).not.toHaveBeenCalled();
			expectUnavailable(screen.getByRole('status'));
		}
	);

	it('fails closed if a proxy throws during the ownership check', () => {
		const input = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable(screen.getByRole('status'));
		expect(container.innerHTML).not.toContain('private');
	});

	it.each([
		null, {}, 7, Object.assign([], report), { ...report, verifiedTokens: '1' },
		{ ...report, noneAlgBlocks: NaN }, { ...report, hmacDowngradeRefusals: Infinity },
		{ ...report, compromisedKidLatches: -1 }, { ...report, verifiedTokens: 0.5 },
		{ ...report, noneAlgBlocks: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, hmacDowngradeRefusals: null }, { ...report, compromisedKidLatches: false }
	].map(value => ({ value })))('withdraws all data and actions for invalid report %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as JwtAlgConfusionReport | null });
		expectUnavailable(status);
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('localizes counts and formal retry guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(status, allWarnings + ' ' + failed, true);
		expect(region.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Weiterhin gesperrte IDs kompromittierter Schlüssel');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus(status, 'Token mit alg=none wurden blockiert. ' +
			'Downgrades auf HMAC wurden abgelehnt. ' +
			'Die IDs kompromittierter Schlüssel bleiben gesperrt. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('仍被禁用的泄露密钥 ID 数');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计数据');
		expect(button).toHaveFocus();
		expectStatus(status, '已拦截使用 alg=none 的令牌。已拒绝降级到 HMAC 的请求。' +
			'已泄露的密钥 ID 仍被禁用。无法刷新统计数据。请您重试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取 JWT 统计数据。请您稍后再试。', true);
	});
});

describe('JWT refresh', () => {
	it('announces a refresh failure even when all counts are zero', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce('private');
		const { container } = render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(status, quiet + ' ' + failed, true);
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expectStatus(status, quiet + ' Refresh requested.', false);
		expect(container.innerHTML).not.toContain('private');
	});

	it('prevents duplicate requests without dropping focus or hiding warnings, redacts failures and allows retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(status.id).not.toBe('');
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
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		expect(screen.getByRole('status')).toBe(status);
		const spinner = button.querySelector('.sj-spinner--16');
		expect(spinner?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(spinner).toHaveAttribute('aria-label', 'Refreshing counts…');
		expect(button).toHaveAccessibleName('Refresh counts');
		pending.reject(new Error('private'));
		await waitFor(() => expectStatus(status, allWarnings + ' ' + failed, true));
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner--16')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('retires pending feedback when the parent replaces the report', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(screen.getByRole('status'), allWarnings + ' Refreshing counts…', true);
		await rerender({ report: empty });
		pending.reject(new Error('stale'));
		await expect(pending.promise).rejects.toThrow('stale');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(screen.getByRole('status'), quiet, false);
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
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('JWT panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.jwt-alg-confusion :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.jwt-dot')?.background).toBe('var(--info-solid)');
		expect(style('.jwt-warning')?.background).toBe('var(--warning-solid)');
		expect(style('.jwt-spinner')?.display).toBe('inline-flex');
		expect(style('.jwt-alg-confusion')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.jwt-alg-confusion')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', paddingBlock: 'var(--space-1)',
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.jwt-alg-confusion :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.jwt-alg-confusion :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.jwt-alg-confusion :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.jwt-alg-confusion :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.jwt-alg-confusion', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.jwt-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
