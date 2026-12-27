import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type OidcNonceReplayReport } from './OidcNonceReplayPanel.svelte';
import source from './OidcNonceReplayPanel.svelte?raw';

const report: OidcNonceReplayReport = {
	verifiedNonces: 1234, replayBlocks: 15, skewCapRefusals: 7, compromisedClientLatches: 3
};
const empty: OidcNonceReplayReport = {
	verifiedNonces: -0, replayBlocks: 0, skewCapRefusals: -0, compromisedClientLatches: 0
};
const quiet = 'No replay blocks, clock skew refusals or client locks reported.';
const unavailable = 'OIDC nonce counts are unavailable. Please try again later.';
const failure = 'Could not refresh counts. Please try again later.';
const warnings = {
	replayBlocks: 'Nonce replay attempts were blocked.',
	skewCapRefusals: 'ID tokens were rejected because clock skew exceeded the limit.',
	compromisedClientLatches: 'Compromised clients were locked out.'
};
const allWarnings = Object.values(warnings).join(' ');

function expectStatus(status: HTMLElement, message: string, warning: boolean) {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent?.trim()).toBe(message);
	const dot = status.querySelector('.replay-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('replay-warning')).toBe(warning);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('OIDC nonce replay protection', () => {
	it('reads each aggregate once and never accesses identity or token details', () => {
		const secret = vi.fn(() => 'private-detail');
		const input = {
			...report,
			get id_token() { return secret(); },
			get access_token() { return secret(); },
			get nonce() { return secret(); },
			get sub() { return secret(); },
			get client_id() { return secret(); },
			get subject() { return secret(); },
			get clientId() { return secret(); },
			get idToken() { return secret(); }
		};
		const reads = Object.entries(report).map(([key, count]) => {
			const get = vi.fn(() => count);
			Object.defineProperty(input, key, { get });
			return get;
		});
		const { container } = render(Panel, { props: { report: input } });
		const region = screen.getByRole('region', { name: 'Nonce replay protection for OIDC ID tokens' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Verified nonces', 'Blocked replay attempts', 'Refusals for excessive clock skew',
			'Locks on compromised clients'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '15', '7', '3']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allWarnings, true);
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(secret).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('distinguishes zeros and verified nonces from each warning in the same live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, quiet, false);
		await rerender({ report: { ...empty, verifiedNonces: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expectStatus(status, quiet, false);
		for (const [key, message] of Object.entries(warnings)) {
			await rerender({ report: { ...empty, [key]: 1 } });
			expectStatus(status, message, true);
			await rerender({ report: { ...report, [key]: 0 } });
			const pair = Object.values(warnings).filter(text => text !== message).join(' ');
			expectStatus(status, pair, true);
		}
	});

	it('isolates numbers and strips controls, format characters, separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '15', '7', '3']);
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

	it.each(Object.keys(warnings))('blocks cross-field TOCTOU prototype fallback for %s', key => {
		const fallback = vi.fn(() => 42);
		const changing = { ...report };
		Object.setPrototypeOf(changing, Object.defineProperty({}, key, { get: fallback }));
		const first = vi.fn(() => {
			Reflect.deleteProperty(changing, key);
			return 1;
		});
		Object.defineProperty(changing, 'verifiedNonces', { get: first });
		const { container } = render(Panel, { props: { report: changing, onRefresh: vi.fn() } });
		expect(first).toHaveBeenCalledTimes(1);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, true);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('withdraws all counts and actions on malformed input and recovers in place', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const revoked = Proxy.revocable(report, {});
		revoked.revoke();
		const invalid: unknown[] = [
			null, {}, 'private-detail', Object.assign([], report), revoked.proxy,
			new Proxy(report, { getOwnPropertyDescriptor() { throw new Error('private-detail'); } })
		];
		for (const key of Object.keys(report)) {
			for (const value of [-1, 0.5, NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1, '1', false, null, undefined, 1n]) {
				invalid.push({ ...report, [key]: value });
			}
		}
		for (const value of invalid) {
			await rerender({ report: value as OidcNonceReplayReport | null });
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
		expect(region).toHaveTextContent('Verifizierte Nonces');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zählerstände aktualisieren');
		expectStatus(status, 'Die erneute Verwendung von Nonces wurde blockiert. ' +
			'ID-Token wurden wegen zu großer Zeitabweichung abgelehnt. Kompromittierte Clients wurden gesperrt. ' +
			'Die Zählerstände konnten nicht aktualisiert werden. Versuchen Sie es später erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('已验证的随机数总数');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计数据');
		expect(button).toHaveFocus();
		expectStatus(status, '已阻止随机数重放。因时钟偏差超过上限，已拒绝相关 ID 令牌。已锁定受侵的客户端。' +
			'无法刷新统计数据。请您稍后再试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取 OIDC 随机数统计数据。请您稍后再试。', true);
	});
});

describe('OIDC nonce replay refresh', () => {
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

	it('announces a failed refresh even with no guard warnings and resets the warning on retry', async () => {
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
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(other).toHaveAttribute('aria-describedby', within(second.container).getByRole('status').id);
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

describe('OIDC nonce replay panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.oidc-nonce-replay :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.replay-warning')?.background).toBe('var(--warning-solid)');
		expect(style('.replay-spinner')?.display).toBe('inline-flex');
		expect(style('.oidc-nonce-replay')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.oidc-nonce-replay')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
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
		const hover = '.oidc-nonce-replay :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.oidc-nonce-replay :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.oidc-nonce-replay :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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
		for (const selector of ['h2:focus', '.oidc-nonce-replay :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.oidc-nonce-replay', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.replay-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
