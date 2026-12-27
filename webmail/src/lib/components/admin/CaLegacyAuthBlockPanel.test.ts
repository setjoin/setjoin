import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type CaLegacyAuthBlockReport } from './CaLegacyAuthBlockPanel.svelte';
import source from './CaLegacyAuthBlockPanel.svelte?raw';

const report: CaLegacyAuthBlockReport = {
	blockedAttempts: 1234, activeExceptions: 7, expiredExceptionEvictions: 3, compromisedPolicyLatches: 2
};
const quiet: CaLegacyAuthBlockReport = {
	blockedAttempts: 0, activeExceptions: 0, expiredExceptionEvictions: 0, compromisedPolicyLatches: 0
};
const clear = 'No blocked attempts, exceptions or policy locks reported.';
const findings = {
	blockedAttempts: 'Legacy sign-in attempts were blocked.',
	activeExceptions: 'Some exceptions are active.',
	expiredExceptionEvictions: 'Expired exceptions were removed.',
	compromisedPolicyLatches: 'Compromised policies remain locked.'
} satisfies Record<keyof CaLegacyAuthBlockReport, string>;
const allWarnings = Object.values(findings).join(' ');

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectStatus(message: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectUnavailable() {
	expectStatus('Legacy authentication counts are unavailable. Please try again later.', true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('Conditional access for legacy authentication', () => {
	it('pairs each aggregate with its label and keeps the live region separate', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'Conditional access for legacy authentication' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(within(panel).getAllByRole('term').map(node => node.textContent)).toEqual([
			'Blocked attempts', 'Active exceptions', 'Expired exceptions removed', 'Compromised policies still locked'
		]);
		const counts = () => within(panel).getAllByRole('definition').map(node => node.textContent);
		expect(counts()).toEqual(['1,234', '7', '3', '2']);
		expectStatus(allWarnings, true);
		await rerender({ report: {
			blockedAttempts: Number.MAX_SAFE_INTEGER, activeExceptions: -0,
			expiredExceptionEvictions: -0, compromisedPolicyLatches: -0
		} });
		expect(counts()).toEqual(['9,007,199,254,740,991', '0', '0', '0']);
		expectStatus(findings.blockedAttempts, true);
	});

	it.each(Object.entries(findings))('announces %s alone and clears it in place', async (field, message) => {
		const { rerender } = render(Panel, { props: { report: { ...quiet, [field]: 1 } } });
		expectStatus(message, true);
		await rerender({ report: quiet });
		expectStatus(clear, false);
	});

	it.each([
		['controls and line separators', '\u0000\u000c\u0085\u2066\u2028\u2029\u202e\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs spaces', '\u0020\u00a0\u1680\u2007\u202f\u205f\u3000']
	])('strips %s from every isolated number', (_, marks) => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) => marks + n + marks);
		const { container } = render(Panel, { props: { report } });
		const numbers = container.querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['1234', '7', '3', '2']);
	});

	it('withdraws all counts and refresh on invalid input, then recovers in place', async () => {
		const onRefresh = vi.fn();
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report)];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report));
			for (const value of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1', 1n, true, null, [1]]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as CaLegacyAuthBlockReport | null });
			expectUnavailable();
			expect(screen.getByRole('status')).toBe(status);
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it.each(Object.keys(report))('fails closed when the %s getter throws', field => {
		const input = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-getter'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-getter');
	});

	it.each([
		['blockedAttempts', 'activeExceptions'],
		['activeExceptions', 'expiredExceptionEvictions'],
		['expiredExceptionEvictions', 'compromisedPolicyLatches']
	])('rejects prototype fallback if reading %s removes %s', (earlier, later) => {
		const inherited = vi.fn(() => 88);
		const changing = { ...report };
		Object.setPrototypeOf(changing, Object.defineProperty({}, later, { get: inherited }));
		Object.defineProperty(changing, earlier, {
			get() {
				Reflect.deleteProperty(changing, later);
				return 1;
			}
		});
		render(Panel, { props: { report: changing, onRefresh: vi.fn() } });
		expect(Object.hasOwn(changing, later)).toBe(false);
		expect(inherited).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('rejects a report when the ownership check itself throws', () => {
		const input = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private-descriptor'); }
		});
		const { container } = render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-descriptor');
	});

	it('localizes simultaneous warnings and synchronous errors without losing focus', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus(allWarnings + ' Could not refresh counts. Please try again.', true);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveTextContent('Entfernte abgelaufene Ausnahmen');
		expect(panel).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expectStatus('Anmeldeversuche mit älteren Verfahren wurden blockiert. Es sind Ausnahmen aktiv. ' +
			'Abgelaufene Ausnahmen wurden entfernt. Kompromittierte Richtlinien bleiben gesperrt. ' +
			'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('已移除的过期例外数');
		expect(panel).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计数据');
		expect(button).toHaveFocus();
		expectStatus('已拦截使用旧式身份验证的登录尝试。有例外正在生效。已移除过期例外。受损策略仍处于锁定状态。无法刷新统计数据。请您重试。', true);
		await rerender({ report: null });
		expectStatus('暂时无法获取旧式身份验证统计数据。请您稍后再试。', true);
		setLocale('de');
		await tick();
		expectStatus('Die Statistik zur älteren Authentifizierung ist nicht verfügbar. Versuchen Sie es später erneut.', true);
	});
});

describe('Scoped refresh', () => {
	it('reads each count once, ignores identity data and never forwards or renders refresh details', async () => {
		const privateData = {
			ip: 'private-address', email: 'private-email', client: 'private-client', policyId: 'private-policy'
		};
		const read = vi.fn((target: typeof quiet & typeof privateData, key: PropertyKey) => Reflect.get(target, key));
		const enumerate = vi.fn(() => { throw new Error('private-metadata'); });
		const input = new Proxy({ ...quiet, ...privateData }, { get: read, ownKeys: enumerate });
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error(privateData.policyId)).mockResolvedValueOnce(privateData as unknown as void);
		const { container } = render(Panel, { props: { report: input, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expectStatus(clear + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expectStatus(clear + ' Refresh requested.', false);
		expect(container.innerHTML).not.toContain('private');
		expect(enumerate).not.toHaveBeenCalled();
		expect(read.mock.calls.map(([, key]) => key)).toEqual(Object.keys(quiet));
		expect(onRefresh).toHaveBeenCalledTimes(2);
	});

	it('preserves a quiet report through a pending refresh and announces a failure', async () => {
		const pending = Promise.withResolvers<void>();
		const { container } = render(Panel, { props: { report: quiet, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(clear + ' Refreshing counts…', false);
		pending.reject(new Error('private'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expectStatus(clear + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-busy', 'false');
	});

	it('blocks duplicate clicks and retires a pending failure on report replacement', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledTimes(1);
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAccessibleName('Refresh counts');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const spinner = button.querySelector('.sj-spinner--16');
		expect(spinner?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(spinner).toHaveAttribute('aria-label', 'Refreshing counts…');
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allWarnings + ' Refreshing counts…', true);
		await rerender({ report: quiet });
		pending.reject(new Error('late'));
		await expect(pending.promise).rejects.toThrow('late');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expectStatus(clear, false);
	});

	it.each(['resolve', 'reject'] as const)('ignores a stale %s after restoring a handler', async settle => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender({ onRefresh: vi.fn() });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await rerender({ onRefresh });
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(allWarnings + ' Refreshing counts…', true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(allWarnings + ' Refresh requested.', true);
	});

	it.each(['report', 'callback'])('moves focus before disconnect only in the panel losing its %s', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props: { ...props } });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const heading = panel.getByRole('heading', { level: 2 });
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const otherStatus = within(second.container).getByRole('status');
		expect(otherStatus.id).not.toBe(status.id);
		expect(other).toHaveAttribute('aria-describedby', otherStatus.id);
		const blur = vi.fn(() => button.isConnected);
		button.addEventListener('blur', blur);
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(blur).toHaveBeenCalledTimes(1);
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

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.ca-legacy-auth-block :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule).find(rule => {
			const selectors = rule.selectorText.replaceAll("'", '"');
			return selectors === selector || selectors.split(/,\s*/).includes(selector);
		})?.style;
	}

	it('wraps long labels, preserves the touch target and aligns the spinner', () => {
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal',
			minWidth: 'var(--control-height)', minHeight: 'var(--control-height)'
		});
		const spacing = readFileSync(join(import.meta.dirname, '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
	});

	it('maintains disabled contrast at rest, on hover and while pressed', () => {
		const hover = '.ca-legacy-auth-block :global(button.sj-btn:hover:not(:disabled, [aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.ca-legacy-auth-block :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = '.ca-legacy-auth-block :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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

	it('keeps focus visible on both the button and its fallback heading', () => {
		for (const selector of ['h2:focus', '.ca-legacy-auth-block :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.ca-legacy-auth-block', forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
