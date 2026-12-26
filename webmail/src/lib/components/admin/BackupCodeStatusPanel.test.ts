import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type BackupCodeStatusReport } from './BackupCodeStatusPanel.svelte';
import source from './BackupCodeStatusPanel.svelte?raw';

const report: BackupCodeStatusReport = {
	exhaustedAccounts: 7, oneRemaining: 12, twoToFourRemaining: 51, fiveOrMoreRemaining: 1234,
	activeLockouts: 3, replayDenials: 17, latchedRegenerations: 22
};

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('MFA backup codes', () => {
	it('shows account bands and events without reading or exposing individual records', () => {
		const read = vi.fn(() => report.oneRemaining);
		const data = {
			...report, email: 'hidden@example.invalid', accountId: 'private-account',
			code: 'private-code', hash: 'private-hash',
			get oneRemaining() { return read(); },
			get codes() { throw new Error('Unexpected access to individual records'); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'MFA backup codes' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.getByRole('heading', { level: 3, name: 'Accounts by codes remaining' })).toBeVisible();
		expect(count('0 codes left (exhausted)')).toHaveTextContent(/^7$/);
		expect(count('1 code left')).toHaveTextContent(/^12$/);
		expect(count('2–4 codes left')).toHaveTextContent(/^51$/);
		expect(count('5 or more codes left')).toHaveTextContent(/^1,234$/);
		expect(screen.getByRole('heading', { level: 3, name: 'Lockouts and events' })).toBeVisible();
		expect(count('Active lockouts')).toHaveTextContent(/^3$/);
		expect(count('Blocked replays')).toHaveTextContent(/^17$/);
		expect(count('Recorded regenerations')).toHaveTextContent(/^22$/);
		expect(read).toHaveBeenCalledTimes(1);
		expect(region.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(7);
		expect(container.innerHTML).not.toMatch(/hidden@|private-/);
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent('Backup code lockouts are active. Some accounts have no backup codes left.');
	});

	it('keeps latched events independent of balances, replay denials and current lockouts', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const status = screen.getByRole('status');
		await rerender({ report: { ...report, activeLockouts: 0 } });
		expect(status).toHaveTextContent('No active backup code lockouts. Some accounts have no backup codes left.');
		await rerender({ report: { ...report, exhaustedAccounts: 0, activeLockouts: 0, fiveOrMoreRemaining: 1241 } });
		expect(status).toHaveTextContent(/^No active backup code lockouts\.$/);
		expect(count('Recorded regenerations')).toHaveTextContent(/^22$/);
		expect(count('Blocked replays')).toHaveTextContent(/^17$/);
		await rerender({ report: {
			exhaustedAccounts: -0, oneRemaining: -0, twoToFourRemaining: -0, fiveOrMoreRemaining: -0,
			activeLockouts: -0, replayDenials: -0, latchedRegenerations: -0
		} });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array(7).fill('0'));
	});

	it('withdraws all counts and refresh for incomplete, inherited or malformed reports', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, replayDenials: 'hidden@example.invalid' }, { ...report, oneRemaining: '0' },
			{ ...report, exhaustedAccounts: NaN }, { ...report, fiveOrMoreRemaining: Infinity },
			{ ...report, activeLockouts: 1.5 }, { ...report, latchedRegenerations: Number.MAX_SAFE_INTEGER + 1 }
		];
		for (const key of Object.keys(report)) {
			const incomplete = { ...report };
			Reflect.deleteProperty(incomplete, key);
			invalid.push(incomplete, Object.assign(Object.create(report), incomplete), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as BackupCodeStatusReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('Backup code status is unavailable. Please try again later.');
			expect(container.querySelector('button, h3, dl, bdi')).toBeNull();
			expect(container.innerHTML).not.toContain('hidden@');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('fails closed when a required getter throws and recovers on a fresh report', async () => {
		const broken = {
			...report,
			get latchedRegenerations(): number { throw new Error('private-error'); }
		};
		const { container, rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: broken });
		expect(status).toHaveTextContent('Backup code status is unavailable.');
		expect(container.querySelector('button, dl')).toBeNull();
		expect(container.innerHTML).not.toContain('private-error');
		await rerender({ report });
		expect(count('Recorded regenerations')).toHaveTextContent(/^22$/);
		expect(screen.getByRole('button')).toBeVisible();
	});

	it('rejects cross-field TOCTOU when an earlier getter deletes a later own property', async () => {
		const onRefresh = vi.fn();
		const mutating = Object.assign(Object.create(report), report);
		Object.defineProperty(mutating, 'exhaustedAccounts', {
			enumerable: true,
			configurable: true,
			get() {
				Reflect.deleteProperty(this, 'latchedRegenerations');
				return 1;
			}
		});
		const { container } = render(Panel, { props: { report: mutating as BackupCodeStatusReport, onRefresh } });
		expect(screen.getByRole('status')).toHaveTextContent('Backup code status is unavailable.');
		expect(container.querySelector('dl, bdi, button')).toBeNull();
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('strips controls, formatting marks, line separators and grapheme joiners from numbers', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u202e' + original(n) + '\u2028\u2029\u2066\u034f'
		);
		render(Panel, { props: { report } });
		expect(count('5 or more codes left')?.textContent).toBe('1,234');
	});

	it('switches languages in place and keeps formal recovery instructions free of exception text', async () => {
		const onRefresh = () => { throw new Error('private-error'); };
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		expect(document.body.innerHTML).not.toContain('private-error');
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(count('5 oder mehr übrig')).toHaveTextContent(/^1\.234$/);
		expect(status).toHaveTextContent('Es bestehen Sperren für Ersatzcodes. Bei einigen Konten');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('剩余 5 个及以上')).toHaveTextContent(/^1,234$/);
		expect(status).toHaveTextContent('当前有账户的备用码验证已锁定。部分账户的备用码已用完。无法刷新状态。请您重试。');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
	});
});

describe('Refresh status', () => {
	it('prevents duplicate requests, preserves focus and supports retry after a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('.backup-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Refreshing status…');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		task.reject(new Error('private-details'));
		await expect(task.promise).rejects.toThrow('private-details');
		await tick();
		expect(status).toHaveTextContent('Could not refresh the status. Please try again.');
		expect(document.body.innerHTML).not.toContain('private-details');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh requested.');
		expect(status).not.toHaveTextContent('Could not refresh');
		expect(status).toHaveTextContent('Some accounts have no backup codes left.');
	});

	it.each(['report', 'callback'])('retires pending work when the %s changes', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const callback = fromStore(writable<() => Promise<void>>(original));
		const { rerender } = render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else {
			callback.current = () => next.promise;
			await tick();
		}
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.reject(new Error('stale'));
		else old.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing status…');
		next.resolve();
		await next.promise;
		await tick();
		expect(status).toHaveTextContent('Refresh requested.');
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only within its own panel', async change => {
		const onRefresh = vi.fn();
		const first = render(Panel, { props: { report, onRefresh } });
		const second = render(Panel, { props: { report, onRefresh } });
		const own = within(first.container);
		const other = within(second.container);
		const button = own.getByRole('button');
		const outside = other.getByRole('button');
		expect(own.getByRole('status').id).not.toBe(other.getByRole('status').id);
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(own.queryByRole('button')).toBeNull();
		expect(own.getByRole('heading', { level: 2 })).toHaveFocus();
		outside.focus();
		await first.rerender({ report, onRefresh });
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
	});
});

describe('Backup code panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.backup-codes :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, aligns the spinner and preserves touch targets', () => {
		expect(style('.backup-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', maxWidth: '100%',
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.backup-codes :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps heading and button focus visible with system outlines in forced colors', () => {
		for (const selector of ['h2:focus', '.backup-codes :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.backup-codes', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
	});

	it('keeps the busy border legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.backup-codes :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cssText).toBe('cursor: wait;');
			else expect(style(disabled)).toBeUndefined();
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('1');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
