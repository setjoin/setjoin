import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type MfaSmsOtpDisableReport } from './MfaSmsOtpDisablePanel.svelte';
import source from './MfaSmsOtpDisablePanel.svelte?raw';

const report: MfaSmsOtpDisableReport = {
	migratedUsers: 1234, smsBlockedAttempts: 7, graceWindowAdmits: 3, compromisedAccountLatches: 2
};
const empty: MfaSmsOtpDisableReport = {
	migratedUsers: -0, smsBlockedAttempts: 0, graceWindowAdmits: -0, compromisedAccountLatches: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

const compromised = 'SMS OTP remains blocked for compromised accounts.';
const blocked = 'SMS OTP attempts were blocked.';
const grace = 'The grace period allowed some SMS OTP attempts.';
const migrated = 'Users switched to other authentication methods.';
const combined = [compromised, blocked, grace, migrated].join(' ');
const unavailable = 'SMS OTP counts are unavailable. Please try again later.';
const failed = 'Could not refresh the counts. Please try again.';

describe('SMS OTP phaseout for MFA', () => {
	it('reads just the four counters once and never exposes private fields', async () => {
		const privateField = vi.fn(() => 'private-value');
		const read = vi.fn((key: keyof MfaSmsOtpDisableReport) => report[key]);
		const data = {
			get migratedUsers() { return read('migratedUsers'); },
			get smsBlockedAttempts() { return read('smsBlockedAttempts'); },
			get graceWindowAdmits() { return read('graceWindowAdmits'); },
			get compromisedAccountLatches() { return read('compromisedAccountLatches'); },
			get otpCode() { return privateField(); },
			get phoneNumber() { return privateField(); },
			get userId() { return privateField(); },
			get username() { return privateField(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'SMS OTP phaseout for MFA' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.dot')).toHaveAttribute('aria-hidden', 'true');
		expect(status.textContent?.trim()).toBe(combined);
		expect(status).toHaveClass('warning');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Users migrated from SMS OTP', 'Blocked SMS OTP attempts',
			'Attempts allowed during the grace period', 'Compromised accounts with SMS OTP blocked'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '7', '3', '2']);
		expect(screen.queryByRole('button')).toBeNull();
		setLocale('de');
		await tick();
		expect(read.mock.calls).toEqual(Object.keys(report).map(key => [key]));
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-value');
	});

	it('distinguishes no activity from migration and announces concurrent guard outcomes', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status.textContent?.trim()).toBe('No SMS OTP phaseout activity reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, migratedUsers: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status.textContent?.trim()).toBe(migrated);
		expect(status).not.toHaveClass('warning');
		for (const [data, message] of [
			[{ ...empty, smsBlockedAttempts: 1 }, blocked],
			[{ ...empty, graceWindowAdmits: 1 }, grace],
			[{ ...empty, compromisedAccountLatches: 1 }, compromised],
			[{ ...empty, smsBlockedAttempts: 1, graceWindowAdmits: 1 }, blocked + ' ' + grace],
			[{ ...empty, smsBlockedAttempts: 1, compromisedAccountLatches: 1 }, compromised + ' ' + blocked],
			[{ ...empty, graceWindowAdmits: 1, compromisedAccountLatches: 1 }, compromised + ' ' + grace],
			[report, combined]
		] as const) {
			await rerender({ report: data });
			expect(screen.getByRole('status')).toBe(status);
			expect(status.classList.contains('critical')).toBe(data.compromisedAccountLatches > 0);
			expect(status.classList.contains('warning')).toBe(data.smsBlockedAttempts > 0 || data.graceWindowAdmits > 0);
			expect(status.textContent?.trim()).toBe(message);
		}
		await rerender({ report: empty });
		expect(status).not.toHaveClass('critical');
		expect(status).not.toHaveClass('warning');
		expect(status.textContent?.trim()).toBe('No SMS OTP phaseout activity reported.');
	});

	it.each([
		['controls and separators', '\u0000\u000c\u0085\u202e\u061c\u2066\u2028\u200b\u2029\u2069\ufeff'],
		['combining grapheme joiner', '\u034f'],
		['Hangul fillers', '\u115f\u1160\u3164\uffa0'],
		['variation selectors', '\u180b\u180f\ufe00\ufe0f\u{e0100}\u{e01ef}'],
		['Zs space separators', ' \u00a0\u1680\u2000\u2007\u2009\u202f\u205f\u3000']
	])('strips %s from formatted numbers while preserving punctuation', (_, marks) => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => marks + '1,' + marks + '234' + marks
		);
		render(Panel, { props: { report } });
		for (const dd of screen.getAllByRole('definition')) {
			expect(dd.textContent).toBe('1,234');
			expect(dd.textContent).not.toContain("\u034f");
			expect(dd.textContent).not.toMatch(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/u);
		}
	});

	it('withdraws counts and refresh together on incomplete or invalid data and recovers on replacement', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const revoked = Proxy.revocable(report, {});
		revoked.revoke();
		for (const invalid of [
			revoked.proxy,
			null, undefined, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, migratedUsers: -1 }, { ...report, smsBlockedAttempts: 1.25 },
			{ ...report, graceWindowAdmits: Infinity }, { ...report, compromisedAccountLatches: NaN },
			{ ...report, smsBlockedAttempts: Number.MAX_SAFE_INTEGER + 1 }, { ...report, graceWindowAdmits: '0' },
			{ ...report, compromisedAccountLatches: false }, { ...report, migratedUsers: 'private-value' }
		]) {
			await rerender({ report: invalid as MfaSmsOtpDisableReport | null });
			expect(status).toHaveClass('warning');
			expect(status.textContent?.trim()).toBe(unavailable);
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
		expect(status.textContent?.trim()).toBe(unavailable);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report });
		const throwing = Object.defineProperty({ ...report }, field, {
			get() { throw new Error('private-value'); }
		});
		await rerender({ report: throwing });
		expect(status.textContent?.trim()).toBe(unavailable);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private-value');
	});

	it.each([
		['migratedUsers', 'smsBlockedAttempts'],
		['migratedUsers', 'graceWindowAdmits'],
		['migratedUsers', 'compromisedAccountLatches'],
		['smsBlockedAttempts', 'graceWindowAdmits'],
		['smsBlockedAttempts', 'compromisedAccountLatches'],
		['graceWindowAdmits', 'compromisedAccountLatches']
	])('rejects prototype fallback when reading %s deletes %s', (earlier, later) => {
		const fallback = vi.fn(() => 99);
		const data = Object.defineProperty({ ...report }, earlier, {
			get() {
				Reflect.deleteProperty(this, later);
				return 1;
			}
		});
		Object.setPrototypeOf(data, { get [later]() { return fallback(); } });
		render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(Object.hasOwn(data, later)).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expect(screen.getByRole('status').textContent?.trim()).toBe(unavailable);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});
});

describe('Refresh counts', () => {
	it('keeps all three warnings and focus, blocks repeat clicks, redacts errors and allows retry', async () => {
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
		expect(button).toHaveAccessibleDescription(combined + ' Refreshing counts…');
		expect(status.textContent?.trim()).toBe(combined + ' Refreshing counts…');
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		task.reject(new Error('private-value'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status.textContent?.trim()).toBe(combined + ' ' + failed);
		expect(container.innerHTML).not.toContain('private-value');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status.textContent?.trim()).toBe(combined + ' Refresh requested.');
		expect(container.innerHTML).not.toContain('private-result');
		expect(button).toHaveFocus();
	});

	it('announces a refresh failure even when the counts alone would show no warning', async () => {
		const onRefresh = vi.fn(() => { throw new Error('private-value'); });
		render(Panel, { props: { report: { ...empty, migratedUsers: 1 }, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveClass('warning');
		expect(status.textContent?.trim()).toBe(migrated + ' ' + failed);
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
		expect(screen.getByRole('status').textContent?.trim()).toBe(combined + ' Refreshing counts…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status').textContent?.trim()).toBe(combined + ' Refresh requested.'));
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
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(region).toHaveAccessibleName('Abschaltung von SMS-Einmalpasswörtern für die MFA');
		const german = 'Für kompromittierte Konten bleiben SMS-Einmalpasswörter gesperrt. '
			+ 'Anmeldeversuche per SMS wurden blockiert. '
			+ 'Während der Übergangsfrist wurden einige Anmeldeversuche per SMS zugelassen. '
			+ 'Nutzer sind auf andere Anmeldeverfahren umgestiegen.';
		expect(status.textContent?.trim()).toBe(german + ' Statistik wird aktualisiert…');
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		await fireEvent.click(button);
		expect(status.textContent?.trim()).toBe(german + ' Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('多因素认证逐步停用短信验证码');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status.textContent?.trim()).toBe(
			'受侵账户仍无法使用短信验证。已拦截短信验证请求。宽限期内允许了部分短信验证请求。已有用户改用其他验证方式。无法刷新统计数据。请您重试。'
		);
		expect(screen.getByText('1,234')).toBeVisible();
		expect(container.innerHTML).not.toContain('private-value');
		expect(button).toHaveFocus();
		await rerender({ report: null });
		expect(status.textContent?.trim()).toBe('暂时无法获取短信验证统计数据。请您稍后再试。');
	});
});

describe('SMS OTP phaseout for MFA styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.mfa-sms-otp-disable :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner, and preserves both touch dimensions and enabled hover', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', maxWidth: '100%', borderColor: 'var(--border-active)',
			minHeight: 'var(--control-height)', minWidth: 'var(--control-height)'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px\s*;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		const hover = '.mfa-sms-otp-disable :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves visible focus on the heading and action, including in forced colors', () => {
		for (const selector of ['h2:focus', '.mfa-sms-otp-disable :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.mfa-sms-otp-disable', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('preserves the wait cursor and disabled contrast at rest, on hover and on press', () => {
		expect(style('.mfa-sms-otp-disable :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.mfa-sms-otp-disable :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
		for (const rule of Array.from(media.find(rule => rule.conditionText === forced)?.cssRules ?? [])) {
			if (rule instanceof CSSStyleRule && /GrayText/i.test(rule.style.cssText)) {
				for (const selector of rule.selectorText.split(',')) expect(selector).toContain('aria-disabled');
			}
		}
	});
});
