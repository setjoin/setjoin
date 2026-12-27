import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SharedSendAsPolicyReport } from './SharedSendAsPolicyPanel.svelte';
import source from './SharedSendAsPolicyPanel.svelte?raw';

const report: SharedSendAsPolicyReport = {
	activeSendAsGrants: 1234, activeSendOnBehalfGrants: 87,
	silentUpgradeDenials: 6, crossTenantBlocks: 5, guestBlocks: 4, latchedRevocations: 3
};
const empty: SharedSendAsPolicyReport = {
	activeSendAsGrants: -0, activeSendOnBehalfGrants: 0,
	silentUpgradeDenials: 0, crossTenantBlocks: 0, guestBlocks: 0, latchedRevocations: -0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Shared mailbox sending permissions', () => {
	it('shows independent grants, denials and revocations without reading identifying fields', () => {
		const read = vi.fn();
		const data = {
			...report, mailboxEmail: 'mailbox@example.invalid', delegateEmail: 'delegate@example.invalid',
			displayName: 'private-name', grantId: 'private-grant'
		};
		Object.defineProperty(data, 'delegates', { enumerable: true, get: read });
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'Shared mailbox sending permissions' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(read).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private-|@example/);
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Active Send As grants', 'Active Send on Behalf grants', 'Silent upgrades to Send As denied',
			'Cross-tenant attempts blocked', 'Guest attempts blocked', 'Revocations still in effect'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent))
			.toEqual(['1,234', '87', '6', '5', '4', '3']);
		expect(container.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(6);
		expect(screen.getByText(/Only Send As shows the shared mailbox alone/)).toBeVisible();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Revoked grants cannot be reused.');
		expect(status).toHaveTextContent('Send on Behalf never grants Send As.');
		expect(status).toHaveTextContent('Only users in the same tenant who are not guests can send.');
	});

	it('normalizes signed zero and reports each restriction independently of active grants', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array(6).fill('0'));
		expect(status).toHaveTextContent(/^No blocked attempts or revocations reported\.$/);
		for (const [key, message] of [
			['silentUpgradeDenials', 'Send on Behalf never grants Send As.'],
			['crossTenantBlocks', 'Only users in the same tenant who are not guests can send.'],
			['guestBlocks', 'Only users in the same tenant who are not guests can send.'],
			['latchedRevocations', 'Revoked grants cannot be reused.']
		]) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expect(status.textContent).toBe(message);
		}
	});

	it('reads each approved value once even across locale changes', async () => {
		const data = { ...report };
		const reads = Object.entries(report).map(([key, value]) => {
			const get = vi.fn().mockReturnValueOnce(value).mockReturnValue('private-value');
			Object.defineProperty(data, key, { get });
			return get;
		});
		const { container } = render(Panel, { props: { report: data } });
		setLocale('de');
		await tick();
		expect(screen.getByText('1.234')).toBeVisible();
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(container.innerHTML).not.toContain('private-value');
	});

	it('rejects prototype fallback when an earlier getter deletes a later own count', () => {
		const inherited = vi.fn(() => 0);
		const data = { ...report };
		Object.setPrototypeOf(data, Object.defineProperty({}, 'latchedRevocations', { get: inherited }));
		const first = vi.fn(() => {
			Reflect.deleteProperty(data, 'latchedRevocations');
			return report.activeSendAsGrants;
		});
		Object.defineProperty(data, 'activeSendAsGrants', { get: first });
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(first).toHaveBeenCalledTimes(1);
		expect(inherited).not.toHaveBeenCalled();
		expect(container.querySelector('dl, button')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Sending permission counts are unavailable.');
	});

	it('withdraws a previous report and action if a later getter throws', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const get = vi.fn(() => { throw new Error('private-grant'); });
		await rerender({ report: Object.defineProperty({ ...report }, 'latchedRevocations', { get }) });
		expect(get).toHaveBeenCalledTimes(1);
		expect(status).toHaveTextContent('Sending permission counts are unavailable.');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-grant');
	});

	it('withholds every count and action for missing, inherited or malformed input', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, activeSendAsGrants: Number.MAX_SAFE_INTEGER + 1 }, { ...report, guestBlocks: NaN },
			{ ...report, activeSendOnBehalfGrants: false }, { ...report, silentUpgradeDenials: 'private' },
			{ ...report, latchedRevocations: 0.1 }, { ...report, crossTenantBlocks: Infinity }
		];
		for (const key of Object.keys(report)) {
			const missing = { ...report };
			Reflect.deleteProperty(missing, key);
			invalid.push(missing, Object.setPrototypeOf({ ...missing }, report), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as SharedSendAsPolicyReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('Sending permission counts are unavailable.');
			expect(container.querySelector('dl, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('removes invisible characters from formatted numbers', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u0085\u034f\u061c\u202e' + original(n) + '\u2028\u2029\u2069\u034f\u{e0020}');
		render(Panel, { props: { report } });
		expect(screen.getByText('Active Send As grants').nextElementSibling?.textContent).toBe('1,234');
	});

	it('switches language in place, including numbers, joined warnings and formal retry guidance', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Refresh failed. Please try again.');
		expect(region.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Sendeberechtigungen für freigegebene Postfächer');
		expect(screen.getByText('Aktive Berechtigungen für „Senden als“').nextElementSibling).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(status).toHaveTextContent('Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('共享邮箱发送权限');
		expect(screen.getByText('有效的“以共享邮箱身份发送”授权数').nextElementSibling).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('只有同一租户内的非访客用户才能发送邮件。刷新失败。请您重试。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('暂时无法获取发送权限统计。请您稍后再试。');
	});
});

describe('Refresh counts', () => {
	it('keeps focus and warnings during a single refresh, hides rejection details and allows retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(request.promise).mockResolvedValueOnce(undefined);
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
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Revoked grants cannot be reused');
		expect(status).toHaveTextContent('Refreshing counts…');
		request.reject(new Error('private failure'));
		await expect(request.promise).rejects.toThrow('private failure');
		await tick();
		expect(status).toHaveTextContent('Refresh failed. Please try again.');
		expect(container.innerHTML).not.toContain('private failure');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh requested.');
		expect(status).not.toHaveTextContent('failed');
	});

	it.each(['report', 'callback'])('ignores a late result after replacing the %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		await rerender(change === 'report' ? { report: { ...report, activeSendAsGrants: 5 } } : { onRefresh: () => next.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.reject(new Error('late'));
		else old.resolve();
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await next.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the active panel', async change => {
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
	const button = '.shared-send-as :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves touch targets', () => {
		expect(style('.shared-send-as')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('preserves the busy button border and foreground at rest, on hover and on press', () => {
		const hover = '.shared-send-as :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.shared-send-as :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.shared-send-as :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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
		for (const selector of ['h2:focus', '.shared-send-as :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.shared-send-as', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
