import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type MfaPushNumberMatchReport } from './MfaPushNumberMatchPanel.svelte';
import source from './MfaPushNumberMatchPanel.svelte?raw';

const report: MfaPushNumberMatchReport = {
	verifiedMatches: 1234, mismatchDenials: 7, fatigueCapBlocks: 3, compromisedUserLatches: 2
};
const empty: MfaPushNumberMatchReport = {
	verifiedMatches: -0, mismatchDenials: 0, fatigueCapBlocks: -0, compromisedUserLatches: 0
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

const mismatch = 'Requests with mismatched numbers were denied.';
const fatigue = 'The push limit blocked repeated prompts.';
const compromised = 'Push approvals remain blocked for compromised accounts.';
const combined = [compromised, mismatch, fatigue].join(' ');
const unavailable = 'Push number matching counts are unavailable. Please try again later.';
const clear = 'No mismatches or blocks reported.';
const failed = 'Could not refresh the counts. Please try again.';

describe('MFA push number matching', () => {
	it('reads just the four counters once and never exposes private fields', async () => {
		const privateField = vi.fn(() => 'private-value');
		const read = vi.fn((key: keyof MfaPushNumberMatchReport) => report[key]);
		const data = {
			get verifiedMatches() { return read('verifiedMatches'); },
			get mismatchDenials() { return read('mismatchDenials'); },
			get fatigueCapBlocks() { return read('fatigueCapBlocks'); },
			get compromisedUserLatches() { return read('compromisedUserLatches'); },
			get challengeCode() { return privateField(); },
			get deviceId() { return privateField(); },
			get userId() { return privateField(); },
			get username() { return privateField(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'MFA push number matching' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.dot')).toHaveAttribute('aria-hidden', 'true');
		expect(status.textContent?.trim()).toBe(combined);
		expect(status).toHaveClass('warning');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Verified matches', 'Denials for mismatched numbers',
			'Pushes blocked by the fatigue limit', 'Compromised accounts with push blocked'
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

	it('names each protection alone and in combination in the same live region', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status.textContent?.trim()).toBe('No push number matching activity reported.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		const verified = { ...empty, verifiedMatches: Number.MAX_SAFE_INTEGER };
		await rerender({ report: verified });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status.textContent?.trim()).toBe(clear);
		expect(status).not.toHaveClass('warning');
		for (const [data, message] of [
			[{ ...verified, mismatchDenials: 1 }, mismatch],
			[{ ...verified, fatigueCapBlocks: 1 }, fatigue],
			[{ ...empty, compromisedUserLatches: 1 }, compromised],
			[{ ...empty, mismatchDenials: 1, fatigueCapBlocks: 1 }, mismatch + ' ' + fatigue],
			[{ ...empty, mismatchDenials: 1, compromisedUserLatches: 1 }, compromised + ' ' + mismatch],
			[{ ...empty, fatigueCapBlocks: 1, compromisedUserLatches: 1 }, compromised + ' ' + fatigue],
			[report, combined]
		] as const) {
			await rerender({ report: data });
			expect(screen.getByRole('status')).toBe(status);
			expect(status.classList.contains('critical')).toBe(data.compromisedUserLatches > 0);
			expect(status.classList.contains('warning')).toBe(data.mismatchDenials > 0 || data.fatigueCapBlocks > 0);
			expect(status.textContent?.trim()).toBe(message);
		}
		await rerender({ report: empty });
		expect(status).not.toHaveClass('critical');
		expect(status).not.toHaveClass('warning');
		expect(status.textContent?.trim()).toBe('No push number matching activity reported.');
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
			{ ...report, verifiedMatches: -1 }, { ...report, mismatchDenials: 1.25 },
			{ ...report, fatigueCapBlocks: Infinity }, { ...report, compromisedUserLatches: NaN },
			{ ...report, mismatchDenials: Number.MAX_SAFE_INTEGER + 1 }, { ...report, fatigueCapBlocks: '0' },
			{ ...report, compromisedUserLatches: false }, { ...report, verifiedMatches: 'private-value' }
		]) {
			await rerender({ report: invalid as MfaPushNumberMatchReport | null });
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
		['verifiedMatches', 'mismatchDenials'],
		['verifiedMatches', 'fatigueCapBlocks'],
		['verifiedMatches', 'compromisedUserLatches'],
		['mismatchDenials', 'fatigueCapBlocks'],
		['mismatchDenials', 'compromisedUserLatches'],
		['fatigueCapBlocks', 'compromisedUserLatches']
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
		render(Panel, { props: { report: { ...empty, verifiedMatches: 1 }, onRefresh } });
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveClass('warning');
		expect(status.textContent?.trim()).toBe(clear + ' ' + failed);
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
		expect(region).toHaveAccessibleName('Zahlenabgleich bei MFA-Push-Anfragen');
		const german = 'Für kompromittierte Konten bleiben Push-Freigaben gesperrt. '
			+ 'Anfragen mit abweichenden Zahlen wurden abgelehnt. '
			+ 'Das Push-Limit hat wiederholte Anfragen blockiert.';
		expect(status.textContent?.trim()).toBe(german + ' Statistik wird aktualisiert…');
		expect(screen.getByText('1.234')).toBeVisible();
		task.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		await fireEvent.click(button);
		expect(status.textContent?.trim()).toBe(german + ' Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status.textContent?.trim()).toBe(
			'受侵账户仍无法通过推送确认登录。已拒绝数字不匹配的请求。推送次数已达上限，已拦截重复提示。无法刷新统计数据。请您重试。'
		);
		expect(screen.getByText('1,234')).toBeVisible();
		expect(container.innerHTML).not.toContain('private-value');
		expect(button).toHaveFocus();
		await rerender({ report: null });
		expect(status.textContent?.trim()).toBe('暂时无法获取推送数字匹配统计数据。请您稍后再试。');
	});
});

describe('MFA push number matching styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.mfa-push-number-match :global(button.sj-btn)';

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
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		const hover = '.mfa-push-number-match :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves visible focus on the heading and action, including in forced colors', () => {
		for (const selector of ['h2:focus', '.mfa-push-number-match :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.mfa-push-number-match', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('preserves the wait cursor and disabled contrast at rest, on hover and on press', () => {
		expect(style('.mfa-push-number-match :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.mfa-push-number-match :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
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
