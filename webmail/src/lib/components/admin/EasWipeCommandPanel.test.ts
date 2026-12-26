import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type EasWipeCommandReport } from './EasWipeCommandPanel.svelte';
import source from './EasWipeCommandPanel.svelte?raw';

const report: EasWipeCommandReport = {
	pending: 1234, acknowledged: 21, executed: 13,
	dualApprovalBlocks: 7, latchedWipeFences: 8, staleCommandRefusals: 3
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('ActiveSync remote wipe', () => {
	it('separates receipt, execution and access restrictions without exposing command details', () => {
		const data = {
			...report, deviceId: 'hidden-device', email: 'hidden@example.invalid',
			token: 'hidden-value', get evidence() { throw new Error('Unexpected metadata read'); }
		};
		const { container } = render(Panel, { props: { report: data } });
		expect(screen.getByRole('region', { name: 'ActiveSync remote wipe' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/hidden-device|hidden@|hidden-value/);
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Pending', 'Acknowledged', 'Executed', 'Blocked for missing dual approval',
			'Latched wipe fences', 'Stale commands refused'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent))
			.toEqual(['1,234', '21', '13', '7', '8', '3']);
		expect(container.querySelectorAll('dd > bdi[dir="auto"]')).toHaveLength(6);
		expect(screen.getByText('Acknowledgment confirms receipt only. Neither receipt nor execution restores access.')).toBeVisible();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Access remains blocked for fenced devices.');
		expect(status).toHaveTextContent('Two different administrators must approve each wipe.');
		expect(status).toHaveTextContent('Stale commands cannot be reused.');
	});

	it('keeps independent fences visible even with no outstanding commands and normalizes negative zero', async () => {
		const zero = {
			pending: -0, acknowledged: -0, executed: -0,
			dualApprovalBlocks: -0, latchedWipeFences: -0, staleCommandRefusals: -0
		};
		const { rerender } = render(Panel, { props: { report: { ...zero, latchedWipeFences: 1 } } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Access remains blocked');
		expect(screen.getByText('Latched wipe fences').nextElementSibling).toHaveTextContent(/^1$/);
		await rerender({ report: zero });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array(6).fill('0'));
		expect(status).toHaveTextContent(/^Two different administrators must approve each wipe\.$/);
	});

	it('removes invisible characters from formatted numbers', () => {
		const original = new Intl.NumberFormat('en').format;
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u0085\u034f\u061c\u202e' + original(n) + '\u2028\u2029\u2069\u034f\u{e0020}');
		render(Panel, { props: { report } });
		expect(screen.getByText('Pending').nextElementSibling?.textContent).toBe('1,234');
	});

	it('withdraws the entire report and action for malformed, inherited or incomplete counts', async () => {
		const onRefresh = vi.fn();
		const { rerender, container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [
			null, undefined, {}, 'private', Object.assign([], report), Object.assign(() => {}, report),
			{ ...report, pending: Number.MAX_SAFE_INTEGER + 1 }, { ...report, acknowledged: NaN },
			{ ...report, executed: false }, { ...report, dualApprovalBlocks: 'private' },
			{ ...report, latchedWipeFences: 0.1 }, { ...report, staleCommandRefusals: Infinity },
			{ ...report, get pending() { throw new Error('private'); } }
		];
		for (const key of Object.keys(report)) {
			const inherited = { ...report };
			Reflect.deleteProperty(inherited, key);
			Object.setPrototypeOf(inherited, report);
			invalid.push(inherited, { ...report, [key]: -1 });
		}
		for (const value of invalid) {
			await rerender({ report: value as EasWipeCommandReport | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('Remote wipe status is unavailable.');
			expect(container.querySelector('dl, button')).toBeNull();
			expect(container.innerHTML).not.toContain('private');
		}
		expect(onRefresh).not.toHaveBeenCalled();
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
		expect(region).toHaveAccessibleName('ActiveSync-Fernlöschung');
		expect(screen.getByText('Ausstehend').nextElementSibling).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		expect(status).toHaveTextContent('Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('ActiveSync 远程擦除');
		expect(screen.getByText('待处理').nextElementSibling).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
		expect(status).toHaveTextContent('过期命令无法重复使用。刷新失败。请您重试。');
		await rerender({ report: null });
		expect(status).toHaveTextContent('暂时无法获取远程擦除状态。请您稍后再试。');
	});
});

describe('Refresh status', () => {
	it('keeps focus and warnings during a single refresh, hides rejection details and allows retry', async () => {
		const request = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(request.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.refresh-icon[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Access remains blocked');
		expect(status).toHaveTextContent('Refreshing status…');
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
		await rerender(change === 'report' ? { report: { ...report, pending: 5 } } : { onRefresh: () => next.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') old.reject(new Error('late'));
		else old.resolve();
		await Promise.allSettled([old.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing status…');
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
	const button = '.eas-wipe :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and preserves touch targets', () => {
		expect(style('.eas-wipe')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('preserves the busy button border and foreground at rest, on hover and on press', () => {
		const hover = '.eas-wipe :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.eas-wipe :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.eas-wipe :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, normal)?.opacity).toBe('');
			expect(style(disabled, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.opacity).toBe('1');
		}
	});

	it('keeps the heading and button focus visible with and without forced colors', () => {
		for (const selector of ['h2:focus', '.eas-wipe :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.eas-wipe', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
