import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type AuthzDelegationChainCapReport } from './AuthzDelegationChainCapPanel.svelte';
import source from './AuthzDelegationChainCapPanel.svelte?raw';

const report: AuthzDelegationChainCapReport = {
	admittedHops: 1234, scopeWideningBlocks: 17, cycleRefusals: 9, compromisedChainLatches: 2
};
const empty: AuthzDelegationChainCapReport = {
	admittedHops: -0, scopeWideningBlocks: 0, cycleRefusals: -0, compromisedChainLatches: 0
};
const inactive = 'No delegation activity reported.';
const quiet = 'No blocks, cycle refusals or chain locks reported.';
const unavailable = 'Delegation counts are unavailable. Please try again later.';
const warnings = {
	scopeWideningBlocks: 'Requests for broader permissions were blocked.',
	cycleRefusals: 'Delegations that would create a cycle were refused.',
	compromisedChainLatches: 'Compromised delegation chains remain locked.'
} satisfies Record<Exclude<keyof AuthzDelegationChainCapReport, 'admittedHops'>, string>;
const allWarnings = Object.values(warnings).join(' ');

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(status.textContent).toBe(message);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('On-behalf-of (OBO) delegation chains', () => {
	it('reads only the four counters once and never enumerates or displays delegation details', () => {
		const sensitive = vi.fn(() => 'private');
		const reads: string[] = [];
		const data = new Proxy({
			...report,
			get actorId() { return sensitive(); },
			get scopes() { return sensitive(); },
			get accessToken() { return sensitive(); },
			get token() { return sensitive(); }
		}, {
			ownKeys() { throw new Error('private'); },
			get(target, key) {
				if (typeof key === 'string' && Object.hasOwn(report, key)) reads.push(key);
				return Reflect.get(target, key);
			}
		});
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'On-behalf-of (OBO) delegation chains' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => [term.textContent, term.nextElementSibling?.textContent])).toEqual([
			['Admitted hops', '1,234'],
			['Blocked attempts to expand permissions', '17'],
			['Refused delegation cycles', '9'],
			['Locks on compromised chains', '2']
		]);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, allWarnings, true);
		expect(reads).toEqual(Object.keys(report));
		expect(sensitive).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('normalizes signed zero and distinguishes inactivity, admitted hops and each warning', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, inactive, false);
		await rerender({ report: { ...empty, admittedHops: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expectStatus(status, quiet, false);
		for (const [key, message] of Object.entries(warnings)) {
			await rerender({ report: { ...empty, [key]: 1 } });
			expectStatus(status, message, true);
		}
	});

	it('isolates formatted counts and removes controls, bidi marks, line separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u0085\u034f\u2066' + n + '\u202e\u2028\u2029\u2069\u034f\u{e0020}');
		const { container } = render(Panel, { props: { report } });
		const counts = container.querySelectorAll('dd > bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '17', '9', '2']);
	});

	it('withdraws all counts and refresh for malformed reports and restores them in place', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, admittedHops: Number.MAX_SAFE_INTEGER + 1 },
			{ ...report, scopeWideningBlocks: '1' }, { ...report, cycleRefusals: Infinity },
			{ ...report, compromisedChainLatches: false }, { ...report, admittedHops: NaN },
			{ ...report, scopeWideningBlocks: 0.5 }, { ...report, cycleRefusals: null }
		];
		const hostile = new Proxy(report, {
			getOwnPropertyDescriptor() { throw new Error('private'); }
		});
		invalid.push(hostile);
		for (const key of Object.keys(report)) {
			const inherited = { ...report };
			Reflect.deleteProperty(inherited, key);
			Object.setPrototypeOf(inherited, report);
			invalid.push(inherited, { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as AuthzDelegationChainCapReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expectStatus(status, unavailable, true);
			expect(container.querySelector('dl, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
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

	it.each(Object.keys(report).slice(1))('prevents prototype fallback when an earlier getter deletes %s', key => {
		const fallback = vi.fn(() => 0);
		const data = { ...report };
		Object.setPrototypeOf(data, Object.defineProperty({}, key, { get: fallback }));
		Object.defineProperty(data, 'admittedHops', {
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
});

describe('Refreshing delegation counts', () => {
	it('announces a refresh failure even when every counter is zero and clears it on retry', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		expectStatus(status, inactive, false);
		await fireEvent.click(button);
		expectStatus(status, inactive + ' Could not refresh counts. Please try again.', true);
		await fireEvent.click(button);
		expectStatus(status, inactive + ' Refresh requested.', false);
	});

	it('retains warnings and focus, suppresses duplicate clicks and retries after a private failure', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		pending.reject(new Error('private failure'));
		await expect(pending.promise).rejects.toThrow('private failure');
		await tick();
		expectStatus(status, allWarnings + ' Could not refresh counts. Please try again.', true);
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
	});

	it('localizes warnings, numbers and formal retry guidance in place after a synchronous throw', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(region.innerHTML).not.toContain('private');
		expectStatus(status, allWarnings + ' Could not refresh counts. Please try again.', true);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Delegationsketten im Benutzerauftrag (OBO)');
		expect(screen.getByText('Zugelassene Delegationsschritte').nextElementSibling).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus(status, 'Anfragen nach erweiterten Rechten wurden blockiert. ' +
			'Zyklische Delegationen wurden abgelehnt. Kompromittierte Delegationsketten bleiben gesperrt. ' +
			'Die Aktualisierung ist fehlgeschlagen. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('代表用户执行操作的委托链（OBO）');
		expect(screen.getByText('允许的委托跳数').nextElementSibling).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计数据');
		expect(button).toHaveFocus();
		expectStatus(status, '扩大权限范围的请求已被拦截。会形成循环委托的请求已被拒绝。' +
			'受损的委托链仍处于锁定状态。无法刷新统计数据。请您重试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取委托统计数据。请您稍后再试。', true);
		setLocale('de');
		await tick();
		expectStatus(status, 'Die Delegationszahlen sind nicht verfügbar. Versuchen Sie es später erneut.', true);
	});

	it.each(['report', 'callback'])('ignores a late response after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender(change === 'report' ? { report: empty } : { onRefresh: () => next.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.reject(new Error('late'));
		else old.resolve();
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		const summary = change === 'report' ? inactive : allWarnings;
		expectStatus(status, summary + ' Refreshing counts…', change !== 'report');
		next.resolve();
		await next.promise;
		await tick();
		expectStatus(status, summary + ' Refresh requested.', change !== 'report');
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

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.authz-delegation-chain-cap :global(button.sj-btn)';
	const disabled = '.authz-delegation-chain-cap :global(button.sj-btn[aria-disabled="true"]';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('allows wrapping, aligns the spinner and preserves mobile and coarse pointer targets', () => {
		expect(style('.authz-delegation-chain-cap')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('keeps busy controls opaque and distinct from enabled hover in both color modes', () => {
		const hover = '.authz-delegation-chain-cap :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style(disabled + ')')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const selector = disabled + suffix + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			const system = style(selector, forced);
			expect(system?.background).toMatch(/^ButtonFace$/i);
			expect(system?.color).toMatch(/^GrayText$/i);
			expect(system?.borderColor).toMatch(/^GrayText$/i);
			expect(system?.opacity).toBe('1');
		}
	});

	it('keeps the heading, refresh focus and structural boundaries visible in forced colors', () => {
		for (const selector of ['h2:focus', '.authz-delegation-chain-cap :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.authz-delegation-chain-cap', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
