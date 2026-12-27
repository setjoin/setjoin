import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type SigninFreqWindowReport } from './SigninFreqWindowPanel.svelte';
import source from './SigninFreqWindowPanel.svelte?raw';

const report: SigninFreqWindowReport = {
	validSessions: 1234, forcedReauthTriggers: 7, expiredWindowBlocks: 3, revokedPolicyLatches: 2
};
const empty: SigninFreqWindowReport = {
	validSessions: -0, forcedReauthTriggers: 0, expiredWindowBlocks: -0, revokedPolicyLatches: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

const revoked = 'Revoked policies remain blocked.';
const expired = 'Access was blocked because the sign-in window expired.';
const reauth = 'Users were asked to sign in again.';
const warnings = [revoked, expired, reauth].join(' ');
const unavailable = 'Sign-in counts are unavailable. Please try again later.';

function expectStatus(status: HTMLElement, text: string, tone: 'info' | 'warning' | 'critical') {
	expect(screen.getByRole('status')).toBe(status);
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(tone === 'warning');
	expect(dot?.classList.contains('critical')).toBe(tone === 'critical');
}

describe('Conditional Access sign-in frequency', () => {
	it('reads each aggregate once and leaves session and identity fields untouched', async () => {
		const readPrivate = vi.fn(() => 'private-detail');
		const reads = Object.keys(report).map(key => vi.fn(() => report[key as keyof SigninFreqWindowReport]));
		const data = {
			get validSessions() { return reads[0](); },
			get forcedReauthTriggers() { return reads[1](); },
			get expiredWindowBlocks() { return reads[2](); },
			get revokedPolicyLatches() { return reads[3](); },
			get username() { return readPrivate(); },
			get sessionId() { return readPrivate(); },
			get ip() { return readPrivate(); },
			get token() { return readPrivate(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'Conditional Access sign-in frequency' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expectStatus(status, warnings, 'critical');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Valid sessions', 'Required re-authentication prompts',
			'Access blocks after the sign-in window expired', 'Persistent blocks for revoked policies'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '7', '3', '2']);
		expect(screen.queryByRole('button')).toBeNull();
		setLocale('de');
		await tick();
		for (const read of reads) expect(read).toHaveBeenCalledTimes(1);
		expect(readPrivate).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-detail');
	});

	it('explains each dot in the same live region, including simultaneous warnings', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expectStatus(status, 'No sign-in activity reported.', 'info');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, validSessions: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expectStatus(status, 'Sessions are within the sign-in window.', 'info');
		await rerender({ report: { ...empty, forcedReauthTriggers: 1 } });
		expectStatus(status, reauth, 'warning');
		await rerender({ report: { ...empty, expiredWindowBlocks: 1 } });
		expectStatus(status, expired, 'warning');
		await rerender({ report: { ...empty, revokedPolicyLatches: 1 } });
		expectStatus(status, revoked, 'critical');
		await rerender({ report });
		expectStatus(status, warnings, 'critical');
	});

	it('removes controls, bidi marks, line separators and grapheme joiners from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u034f\u0000\u0085\u20661\u2028,\u200b23\u20294\u2069\ufeff\u034f'
		);
		render(Panel, { props: { report } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array<string>(4).fill('1,234'));
	});

	it('withdraws counts and refresh together on incomplete or invalid data and recovers on replacement', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		for (const invalid of [
			null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, validSessions: -1 }, { ...report, forcedReauthTriggers: 1.25 },
			{ ...report, expiredWindowBlocks: Infinity }, { ...report, revokedPolicyLatches: NaN },
			{ ...report, forcedReauthTriggers: Number.MAX_SAFE_INTEGER + 1 }, { ...report, expiredWindowBlocks: '0' },
			{ ...report, revokedPolicyLatches: false }, { ...report, validSessions: 'private-value' }
		]) {
			await rerender({ report: invalid as SigninFreqWindowReport | null });
			expectStatus(status, unavailable, 'warning');
			expect(screen.queryByRole('definition')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(container.innerHTML).not.toContain('private-value');
		}
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		expect(screen.getByText('1,234')).toBeVisible();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it.each(Object.keys(report))('fails closed for inherited or throwing %s', async field => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, field);
		const { rerender, container } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectStatus(status, unavailable, 'warning');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		const throwing = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-value'); }
		});
		await rerender({ report: throwing });
		expectStatus(status, unavailable, 'warning');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-value');
	});

	it('never falls back to a prototype when an earlier getter deletes a later count', () => {
		const fallback = vi.fn(() => 99);
		const data = {
			...report,
			get validSessions() {
				Reflect.deleteProperty(this, 'revokedPolicyLatches');
				return 1;
			}
		};
		Object.setPrototypeOf(data, { get revokedPolicyLatches() { return fallback(); } });
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, 'revokedPolicyLatches')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectStatus(screen.getByRole('status'), unavailable, 'warning');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});
});

describe('Refresh counts', () => {
	it('keeps the revocation warning and focus, blocks repeat clicks, redacts errors and allows retry', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, warnings + ' Refreshing counts…', 'critical');
		expect(button).toHaveAccessibleDescription(status.textContent ?? '');
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		task.reject(new Error('private-value'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expectStatus(status, warnings + ' Could not refresh the counts. Please try again.', 'critical');
		expect(container.innerHTML).not.toContain('private-value');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, warnings + ' Refresh requested.', 'critical');
		expect(container.innerHTML).not.toContain('private-result');
		expect(button).toHaveFocus();
	});

	it('announces a synchronous failure even with no policy warnings', async () => {
		const onRefresh = () => { throw new Error('private-failure'); };
		const { container } = render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expectStatus(status, 'No sign-in activity reported. Could not refresh the counts. Please try again.', 'warning');
		expect(container.innerHTML).not.toContain('private-failure');
	});

	it.each(['callback', 'snapshot', 'withdrawal'])('ignores a stale result after %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ report: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ report: { ...report } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') {
			old.resolve();
			await old.promise;
		} else {
			old.reject(new Error('obsolete'));
			await expect(old.promise).rejects.toThrow('obsolete');
		}
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'callback', 'invalid callback'])('moves focus before disconnect on %s withdrawal', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		if (change === 'report') await first.rerender({ report: null });
		else await first.rerender({ onRefresh: change === 'callback' ? undefined : true as unknown as () => void });
		expect(connectedAtBlur).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});

	it('keeps pending work across locale changes and uses formal, localized recovery guidance', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => void | Promise<void>>(() => { throw new Error('private-value'); })
			.mockReturnValueOnce(task.promise);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('Anmeldehäufigkeit für bedingten Zugriff');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		const german = 'Widerrufene Richtlinien bleiben gesperrt. Der Zugriff wurde wegen des abgelaufenen Anmeldezeitfensters gesperrt. Benutzer wurden zur erneuten Anmeldung aufgefordert.';
		expectStatus(status, german + ' Statistik wird aktualisiert…', 'critical');
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		await fireEvent.click(button);
		expectStatus(status, german + ' Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.', 'critical');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('条件访问登录频率');
		expect(button).toHaveAccessibleName('刷新统计');
		expectStatus(status, '已撤销的策略仍被阻止。登录有效期已过，访问已被阻止。系统已要求用户重新登录。无法刷新统计数据。请您重试。', 'critical');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(container.innerHTML).not.toContain('private-value');
		expect(button).toHaveFocus();
	});
});

describe('Sign-in frequency panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.signin-freq :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, aligns the spinner and preserves both touch dimensions', () => {
		expect(style('.signin-freq')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal', minHeight: 'var(--control-height)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('keeps the wait cursor and full disabled contrast at rest, on hover and on press', () => {
		const hover = '.signin-freq :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.signin-freq :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.signin-freq :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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

	it('preserves panel boundaries and visibly focuses the heading and action in both color modes', () => {
		for (const selector of ['h2:focus', '.signin-freq :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.signin-freq', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
	});
});
