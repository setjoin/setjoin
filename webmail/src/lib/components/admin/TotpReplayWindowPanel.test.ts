import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type TotpReplayWindowReport } from './TotpReplayWindowPanel.svelte';
import source from './TotpReplayWindowPanel.svelte?raw';

const report: TotpReplayWindowReport = {
	replayDenials: 1234, driftWindowViolations: 17, activeLockouts: 3, revokedCredentials: 2
};

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('TOTP replay protection', () => {
	it('separates blocked attempts from current state and exposes only aggregate counts', () => {
		const data = {
			...report, email: 'hidden@example.invalid', seed: 'private-seed', code: 'private-code',
			get details() { throw new Error('Unexpected access to individual records'); }
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'TOTP replay protection' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('heading', { level: 2 })).toHaveAttribute('id', region.getAttribute('aria-labelledby'));
		expect(screen.getByRole('heading', { name: 'Blocked attempts', level: 3 })).toBeVisible();
		expect(screen.getByRole('heading', { name: 'Current status', level: 3 })).toBeVisible();
		expect(count('Blocked replays')).toHaveTextContent(/^1,234$/);
		expect(count('Outside the allowed time window')).toHaveTextContent(/^17$/);
		expect(count('Active lockouts')).toHaveTextContent(/^3$/);
		expect(count('Revoked credentials')).toHaveTextContent(/^2$/);
		expect(region.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(4);
		expect(container.innerHTML).not.toMatch(/hidden@|private-/);
		expect(screen.queryByRole('button')).toBeNull();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(status).toHaveTextContent('TOTP lockouts are active. Revoked credentials stay blocked');
	});

	it('does not infer lockouts from past denials or clear revocations when lockouts end', async () => {
		const { rerender } = render(Panel, { props: { report } });
		const status = screen.getByRole('status');
		await rerender({ report: { ...report, activeLockouts: 0 } });
		expect(status).toHaveTextContent('No active TOTP lockouts. Revoked credentials stay blocked');
		expect(count('Revoked credentials')).toHaveTextContent(/^2$/);
		expect(count('Blocked replays')).toHaveTextContent(/^1,234$/);
		await rerender({ report: {
			replayDenials: -0, driftWindowViolations: -0, activeLockouts: -0, revokedCredentials: -0
		} });
		expect(status).toHaveTextContent(/^No active TOTP lockouts\.$/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
	});

	it('withdraws the entire report and action on malformed, incomplete or inherited data', async () => {
		const onRefresh = vi.fn();
		const { container, rerender } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, {}, Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, replayDenials: 'hidden@example.invalid' }, { ...report, activeLockouts: '0' },
			{ ...report, revokedCredentials: NaN }, { ...report, driftWindowViolations: Infinity },
			{ ...report, activeLockouts: 1.5 }, { ...report, replayDenials: Number.MAX_SAFE_INTEGER + 1 },
			{ ...report, get activeLockouts() { throw new Error('hidden@private-seed'); } }
		];
		for (const key of Object.keys(report)) {
			const incomplete = { ...report };
			Reflect.deleteProperty(incomplete, key);
			invalid.push(incomplete, Object.assign(Object.create(report), incomplete), { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as TotpReplayWindowReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('TOTP status is unavailable. Please try again later.');
			expect(container.querySelector('button, h3, dl, bdi')).toBeNull();
			expect(container.innerHTML).not.toContain('hidden@');
		}
		expect(onRefresh).not.toHaveBeenCalled();
	});

	it('strips controls, formatting marks, line separators and grapheme joiners from numbers', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u202e' + original(n) + '\u2028\u2029\u2066\u034f'
		);
		render(Panel, { props: { report } });
		expect(count('Blocked replays')?.textContent).toBe('1,234');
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
		expect(count('Blockierte Wiederholungen')).toHaveTextContent(/^1\.234$/);
		expect(status).toHaveTextContent('TOTP-Sperren sind aktiv. Widerrufene Anmeldedaten');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('已阻止的重放次数')).toHaveTextContent(/^1,234$/);
		expect(status).toHaveTextContent('当前存在 TOTP 锁定。锁定结束后，已撤销的凭据仍不可使用。无法刷新状态。请您重试。');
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
		expect(button.querySelector('.totp-spinner[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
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
		expect(status).toHaveTextContent('Revoked credentials stay blocked');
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

describe('TOTP panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.totp-replay :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels, aligns the spinner and preserves touch targets', () => {
		expect(style(button)).toMatchObject({ height: 'auto', whiteSpace: 'normal', maxWidth: '100%' });
		expect(style('.totp-spinner')?.display).toBe('inline-flex');
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.totp-replay :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps heading and button focus visible with system outlines in forced colors', () => {
		for (const selector of ['h2:focus', '.totp-replay :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.totp-replay', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		}
	});

	it('keeps the busy border legible at rest, on hover and while pressed', () => {
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.totp-replay :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (!suffix) expect(style(disabled)?.cssText).toBe('cursor: wait;');
			else expect(style(disabled)).toBeUndefined();
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
