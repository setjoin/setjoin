import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type TotpSeedProvisionReport } from './TotpSeedProvisionPanel.svelte';
import source from './TotpSeedProvisionPanel.svelte?raw';

const report: TotpSeedProvisionReport = {
	confirmedEnrollments: 1234, entropyFloorRefusals: 17, stepUpDenials: 5, revokedSeedLatches: 2
};
const empty: TotpSeedProvisionReport = {
	confirmedEnrollments: -0, entropyFloorRefusals: -0, stepUpDenials: -0, revokedSeedLatches: -0
};
const entropy = 'Some seeds were rejected for insufficient entropy.';
const denied = 'Step-up verification blocked some enrollments.';
const revoked = 'Revoked seeds remain permanently blocked.';
const allWarnings = [entropy, denied, revoked].join(' ');
const unavailable = 'TOTP enrollment counts are unavailable. Please try again later.';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function expectUnavailable(container: HTMLElement) {
	const status = within(container).getByRole('status');
	expect(status.textContent).toBe(unavailable);
	expect(status).toHaveClass('warning');
	expect(container.querySelector('dl, bdi, button')).toBeNull();
	expect(container.innerHTML).not.toContain('private');
}

describe('TOTP seed provisioning', () => {
	it('reads only the four aggregates and isolates each formatted number', () => {
		const privateRead = vi.fn(() => 'private');
		const data = {
			...report,
			get seed() { return privateRead(); },
			get qrUri() { return privateRead(); },
			get username() { return privateRead(); },
			get otp() { return privateRead(); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'TOTP seed provisioning' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Confirmed enrollments', 'Refusals for insufficient entropy', 'Step-up denials', 'Permanently revoked seeds'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '17', '5', '2']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('.dot')).toHaveAttribute('aria-hidden', 'true');
		expect(status.textContent).toBe(allWarnings);
		expect(status).toHaveClass('warning');
		expect(screen.queryByRole('button')).toBeNull();
		expect(privateRead).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('announces each warning independently and together, distinguishing empty and confirmed-only reports', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(status.textContent).toBe('No TOTP enrollment activity reported.');
		expect(status).not.toHaveClass('warning');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...empty, confirmedEnrollments: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expect(status.textContent).toBe('No refusals, denials or revoked seeds reported.');
		expect(status).not.toHaveClass('warning');
		for (const [counts, text] of [
			[{ entropyFloorRefusals: 1 }, entropy],
			[{ stepUpDenials: 1 }, denied],
			[{ revokedSeedLatches: 1 }, revoked],
			[{ entropyFloorRefusals: 1, stepUpDenials: 2 }, entropy + ' ' + denied],
			[{ entropyFloorRefusals: 2, revokedSeedLatches: 1 }, entropy + ' ' + revoked],
			[{ stepUpDenials: 1, revokedSeedLatches: 3 }, denied + ' ' + revoked],
			[report, allWarnings]
		] as const) {
			await rerender({ report: { ...empty, ...counts } });
			expect(screen.getByRole('status')).toBe(status);
			expect(status.textContent).toBe(text);
			expect(status).toHaveClass('warning');
		}
	});

	it('withdraws counts and refresh together for malformed, missing or inherited data', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, confirmedEnrollments: Number.MAX_SAFE_INTEGER + 1 }, { ...report, stepUpDenials: false },
			{ ...report, entropyFloorRefusals: '1' }, { ...report, revokedSeedLatches: NaN },
			{ ...report, stepUpDenials: Infinity }, { ...report, confirmedEnrollments: 0.5 }
		];
		for (const field of Object.keys(report)) {
			const partial = { ...report };
			Reflect.deleteProperty(partial, field);
			invalid.push(partial, Object.assign(Object.create(report), partial), { ...report, [field]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as TotpSeedProvisionReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expectUnavailable(container);
		}
		expect(onRefresh).not.toHaveBeenCalled();
		await rerender({ report });
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		expect(status.textContent).toBe(allWarnings);
	});

	it('contains a throwing count getter without exposing the exception or partial data', () => {
		const data = { ...report, get stepUpDenials(): number { throw new Error('private'); } };
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expectUnavailable(container);
	});

	it('never reads a valid prototype fallback when an earlier getter deletes a later count', () => {
		const data = { ...report };
		const fallback = vi.fn(() => 0);
		Object.setPrototypeOf(data, { get revokedSeedLatches() { return fallback(); } });
		const first = vi.fn(() => {
			Reflect.deleteProperty(data, 'revokedSeedLatches');
			return 1;
		});
		Object.defineProperty(data, 'confirmedEnrollments', { get: first });
		const { container } = render(Panel, { props: { report: data, onRefresh: vi.fn() } });
		expect(first).toHaveBeenCalledOnce();
		expect(Object.hasOwn(data, 'revokedSeedLatches')).toBe(false);
		expect(fallback).not.toHaveBeenCalled();
		expectUnavailable(container);
	});

	it('reads counts once across locale switches and strips hidden characters from formatted values', async () => {
		const read = vi.fn((key: keyof TotpSeedProvisionReport) => report[key]);
		const data = {
			get confirmedEnrollments() { return read('confirmedEnrollments'); },
			get entropyFloorRefusals() { return read('entropyFloorRefusals'); },
			get stepUpDenials() { return read('stepUpDenials'); },
			get revokedSeedLatches() { return read('revokedSeedLatches'); }
		};
		const format = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u202e' + format(n) + '\u2028\u2029\u2066\u034f'
		);
		render(Panel, { props: { report: data } });
		setLocale('zh');
		await tick();
		expect(read.mock.calls.flat()).toEqual(Object.keys(report));
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '17', '5', '2']);
	});
});

describe('Refresh counts', () => {
	it('blocks duplicate requests, preserves warnings and focus, and allows retry after failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise).mockResolvedValueOnce('private-result');
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		expect(onRefresh.mock.contexts).toEqual([undefined]);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.sj-spinner--16')?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expect(status.textContent).toBe(allWarnings + ' Refreshing counts…');
		task.reject(new Error('private-error'));
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(status.textContent).toBe(allWarnings + ' Could not refresh the counts. Please try again.');
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status.textContent).toBe(allWarnings + ' Refresh requested.');
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveFocus();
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
		expect(screen.getByRole('status').textContent).toBe(allWarnings + ' Refreshing counts…');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status').textContent).toBe(allWarnings + ' Refresh requested.'));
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

	it('keeps every warning and the pending refresh across locale changes', async () => {
		const task = Promise.withResolvers<void>();
		render(Panel, { props: { report, onRefresh: () => task.promise } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(status.textContent).toBe(
			'Einige Schlüssel wurden wegen zu geringer Entropie abgelehnt. ' +
			'Die Step-up-Authentifizierung hat einige Registrierungen blockiert. ' +
			'Widerrufene Schlüssel bleiben dauerhaft gesperrt. Statistik wird aktualisiert…'
		);
		setLocale('zh');
		await tick();
		const warnings = '部分密钥因未达到最低熵要求而被拒绝。部分注册请求未通过加强验证。已撤销的密钥永久停用。';
		expect(status.textContent).toBe(warnings + '正在刷新统计…');
		expect(button).toHaveAttribute('aria-busy', 'true');
		task.resolve();
		await waitFor(() => expect(status.textContent).toBe(warnings + '已请求刷新。'));
		expect(button).toHaveAttribute('aria-busy', 'false');
	});

	it('announces a refresh failure even without policy warnings and translates it in place', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { container } = render(Panel, { props: { report: { ...empty, confirmedEnrollments: 1234 }, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(status).toHaveClass('warning');
		expect(status.textContent).toBe('No refusals, denials or revoked seeds reported. Could not refresh the counts. Please try again.');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Statistik aktualisieren');
		expect(screen.getByText('1.234')).toBeVisible();
		expect(status.textContent).toBe('Keine Ablehnungen oder widerrufenen Schlüssel gemeldet. Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(screen.getByText('1,234')).toBeVisible();
		expect(status.textContent).toBe('暂无拒绝注册或撤销密钥的记录。无法刷新统计数据。请您重试。');
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveFocus();
	});
});

describe('TOTP provisioning styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.totp-seed :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner, and preserves both touch dimensions and enabled hover', () => {
		expect(style('.spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', maxWidth: '100%', borderColor: 'var(--text-caption)',
			minHeight: 'var(--control-height)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
		const hover = '.totp-seed :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('preserves visible focus on the heading and action, including in forced colors', () => {
		for (const selector of ['h2:focus', '.totp-seed :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.totp-seed', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('preserves the wait cursor and disabled contrast at rest, on hover and on press', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.totp-seed :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cssText).toBe('cursor: wait;');
			else expect(style(disabled)).toBeUndefined();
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
