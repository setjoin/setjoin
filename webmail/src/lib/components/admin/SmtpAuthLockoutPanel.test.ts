import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SmtpAuthLockoutReport } from './SmtpAuthLockoutPanel.svelte';
import source from './SmtpAuthLockoutPanel.svelte?raw';

const report: SmtpAuthLockoutReport = {
	failureBursts: 1234, activeIpLockouts: 9, activeAccountLockouts: 3, tarpitDelays: 56, constantTimeVerifyRejections: 78
};
const empty: SmtpAuthLockoutReport = {
	failureBursts: -0, activeIpLockouts: 0, activeAccountLockouts: 0, tarpitDelays: 0, constantTimeVerifyRejections: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SMTP AUTH lockout report', () => {
	it('projects only the five aggregate counts and never reads private fields', () => {
		const read = vi.fn(() => 'private detail');
		const extra = {
			...report,
			get clientIp() { return read(); },
			get username() { return read(); },
			get email() { return read(); },
			get password() { return read(); }
		};
		const { container } = render(Panel, { props: { report: extra } });
		const region = screen.getByRole('region', { name: 'SMTP AUTH lockouts' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(/^IP and account lockouts are active\.$/);
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Bursts of failed sign-ins', 'Active IP lockouts', 'Active account lockouts',
			'Responses delayed by the tarpit', 'Sign-ins rejected by constant-time verification'
		]);
		expect(screen.getAllByRole('definition').map(node => node.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '9', '3', '56', '78']);
		expect(screen.queryByRole('button')).toBeNull();
		expect(read).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private detail');
	});

	it('distinguishes zero activity, historical events and each kind of active lockout', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/^No failure bursts, lockouts, delays or rejections reported\.$/);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0', '0']);
		for (const key of ['failureBursts', 'tarpitDelays', 'constantTimeVerifyRejections']) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expect(status).toHaveTextContent('No active lockouts.');
		}
		await rerender({ report: { ...empty, activeAccountLockouts: 1 } });
		expect(status).toHaveTextContent(/^Account lockouts are active\.$/);
		await rerender({ report: { ...empty, activeIpLockouts: 1 } });
		expect(status).toHaveTextContent(/^IP lockouts are active\.$/);
	});

	it('removes controls, bidi marks, line separators and combining grapheme joiners from formatted numbers', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u034f\u202e' + n + '\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1234', '9', '3', '56', '78']);
	});

	it.each(Object.keys(report))('requires an own %s counter', key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, failureBursts: '1234' },
		{ ...report, activeIpLockouts: -1 }, { ...report, activeAccountLockouts: 1.5 },
		{ ...report, tarpitDelays: Infinity }, { ...report, constantTimeVerifyRejections: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, failureBursts: NaN }, { ...report, activeAccountLockouts: false },
		{ ...report, tarpitDelays: null }, { ...report, get activeIpLockouts() { throw new Error('private detail'); } }
	].map(value => ({ value })))('withdraws all counts and refresh for invalid input %#', async ({ value }) => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as SmtpAuthLockoutReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^SMTP AUTH counts are unavailable\. Please try again later\.$/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private detail');
		await rerender({ report });
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		expect(screen.getByText('1,234')).toBeVisible();
	});
});

describe('SMTP AUTH refresh', () => {
	it('retains focus and warnings, blocks duplicate requests and allows retry after a redacted failure', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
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
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.refresh-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('IP and account lockouts are active. Refreshing counts…');
		pending.reject(new Error('private detail'));
		await waitFor(() => expect(status).toHaveTextContent('Could not refresh the counts. Please try again later.'));
		expect(container.innerHTML).not.toContain('private detail');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('IP and account lockouts are active. Refresh requested.');
		expect(button).toHaveFocus();
	});

	it('localizes counts and synchronous failure guidance without remounting', async () => {
		const onRefresh = () => { throw new Error('private detail'); };
		const { container } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(container.innerHTML).not.toContain('private detail');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(region).toHaveTextContent('1.234');
		expect(status).toHaveTextContent('IP- und Kontosperren sind aktiv. Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es später erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(region).toHaveTextContent('1,234');
		expect(status).toHaveTextContent('当前有 IP 地址和账户被锁定。无法刷新统计数据。请您稍后再试。');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('ignores stale completion after replacing the %s', async change => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else await rerender({ onRefresh: () => current.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') stale.reject(new Error('stale'));
		else stale.resolve();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing counts…');
		current.resolve();
		await waitFor(() => expect(status).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal within the focused panel', async change => {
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

describe('SMTP AUTH panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.smtp-lockouts :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and provides a 44 by 44 touch target', () => {
		expect(style('.refresh-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('keeps busy controls opaque and bordered at rest, on hover and while pressed', () => {
		const hover = '.smtp-lockouts :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.smtp-lockouts :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = '.smtp-lockouts :global(button.sj-btn[aria-disabled="true"]' + state + ')';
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

	it('preserves keyboard focus, heading focus and visible boundaries in forced colors', () => {
		for (const selector of ['h2:focus', '.smtp-lockouts :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.smtp-lockouts', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
