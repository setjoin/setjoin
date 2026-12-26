import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type AbqOverrideGroup, type AbqQuarantineSummary } from './AbqQuarantineStatusPanel.svelte';
import source from './AbqQuarantineStatusPanel.svelte?raw';

const summary: AbqQuarantineSummary = {
	allow: 1234, block: 12, quarantine: 7, wiped: 2, revoked: 3, overrides: []
};

function group(ms: number, decision: AbqOverrideGroup['decision'] = 'allow'): AbqOverrideGroup {
	return { decision, count: 4, expiresAtMs: Date.now() + ms };
}

function count(label: string) {
	return screen.getByText(label, { selector: 'dt' }).nextElementSibling;
}

function inheritedFields<T extends object>(input: T) {
	return Object.keys(input).map(key => {
		const value = { ...input };
		Reflect.deleteProperty(value, key);
		Object.setPrototypeOf(value, input);
		return value;
	});
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	vi.useRealTimers();
	setLocale('en');
});

describe('ActiveSync access summary', () => {
	it('shows only aggregate counts and keeps wipe and revocation precedence explicit', async () => {
		const { rerender } = render(Panel, { props: { summary } });
		expect(screen.getByRole('region', { name: 'ActiveSync device access' })).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByText('No temporary overrides.')).toBeVisible();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('A wipe takes precedence over revocation.');
		expect(status.querySelector('dl')).toBeNull();
		expect(count('Allow')).toHaveTextContent('1,234');
		expect(count('Block')).toHaveTextContent('12');
		expect(count('Quarantine')).toHaveTextContent('7');
		expect(count('Wiped')).toHaveTextContent('2');
		expect(count('Revoked')).toHaveTextContent('3');

		await rerender({ summary: { ...summary, wiped: 0, overrides: [group(60000)] } });
		expect(status).toHaveTextContent('Overrides cannot restore revoked access.');
		expect(count('Allow')).toHaveTextContent('1,234');
		await rerender({ summary: { allow: -0, block: 0, quarantine: 0, wiped: 0, revoked: 0, overrides: [] } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/^$/);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0', '0']);
	});

	it('ignores identifiers, labels and markup even on valid groups and isolates values', () => {
		const extra = { deviceId: 'hidden-device', user: 'hidden-user', label: '\u202e<img>\u2028\u2029' };
		const data = { ...summary, ...extra, overrides: [{ ...group(60000), ...extra }] };
		const { container } = render(Panel, { props: { summary: data } });
		expect(container.innerHTML).not.toMatch(/hidden-device|hidden-user|img|\p{Cf}|\p{Zl}|\p{Zp}/u);
		expect(container.querySelectorAll('dd bdi[dir="auto"]')).toHaveLength(5);
		expect(screen.getByRole('timer').querySelector('bdi[dir="auto"]')).toBeVisible();
	});

	it('withdraws all details, timers and actions on missing or malformed evidence', async () => {
		vi.useFakeTimers();
		const valid = group(5000);
		const { rerender } = render(Panel, { props: {
			summary: { ...summary, overrides: [valid] }, onRefresh: vi.fn()
		} });
		const status = screen.getByRole('status');
		for (const invalid of [
			Object.assign([], summary), Object.assign(() => {}, summary), ...inheritedFields(summary),
			...[Object.assign([], valid), Object.assign(() => {}, valid), ...inheritedFields(valid)]
				.map(entry => ({ ...summary, overrides: [entry] })),
			null, { ...summary, allow: -1 }, { ...summary, block: 1.5 }, { ...summary, quarantine: NaN },
			{ ...summary, revoked: Number.MAX_SAFE_INTEGER + 1 }, { ...summary, wiped: '0' },
			{ ...summary, overrides: null }, { ...summary, overrides: [valid, null] },
			{ ...summary, overrides: [valid, { ...valid }] },
			{ ...summary, overrides: Array.from({ length: 257 }, (_, i) => group(i + 1)) },
			...[0, -1, Infinity, NaN, 12.5, Number.MAX_SAFE_INTEGER].map(expiresAtMs =>
				({ ...summary, overrides: [{ ...valid, expiresAtMs }] })),
			{ ...summary, overrides: [{ ...valid, count: 0 }] },
			...['constructor', '<img>', 'al\u202elow', 'allow\u0000', '\u2066allow', 'allow\u2028\u2029']
				.map(decision => ({ ...summary, overrides: [{ ...valid, decision }] }))
		]) {
			await rerender({ summary: invalid as AbqQuarantineSummary | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(/^ActiveSync status is unavailable\.$/);
			expect(screen.queryByRole('definition')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByRole('list')).toBeNull();
			expect(vi.getTimerCount()).toBe(0);
		}
	});

	it('counts down in expiry order, announces expiry without changing totals or calling back', async () => {
		vi.useFakeTimers();
		const onRefresh = vi.fn();
		const data = { ...summary, overrides: [group(61050, 'block'), group(1050)] };
		const { rerender } = render(Panel, { props: { summary: data, onRefresh } });
		const [first, last] = screen.getAllByRole('timer');
		expect(first).toHaveAccessibleName('Time left on overrides Allow × 4');
		expect(first).toHaveTextContent('2 sec');
		expect(last).toHaveTextContent('1 min 2 sec');
		expect(first).toHaveAttribute('aria-live', 'off');
		expect(first.closest('[role="status"]')).toBeNull();
		expect(vi.getTimerCount()).toBe(1);
		const status = screen.getByRole('status');
		const before = status.textContent;
		await vi.advanceTimersByTimeAsync(1049);
		expect(first).toHaveTextContent('1 sec');
		expect(status.textContent).toBe(before);
		await rerender({ summary: { ...data } });
		await vi.advanceTimersByTimeAsync(1);
		expect(screen.getByText('Expired')).toBeVisible();
		expect(screen.getByRole('timer')).toHaveTextContent('1 min');
		expect(status).toHaveTextContent('Some overrides have expired.');
		expect(status).toHaveTextContent('A wipe takes precedence');
		await vi.advanceTimersByTimeAsync(60000);
		expect(screen.queryByRole('timer')).toBeNull();
		expect(screen.getAllByText('Expired')).toHaveLength(2);
		expect(count('Allow')).toHaveTextContent('1,234');
		expect(count('Block')).toHaveTextContent('12');
		expect(onRefresh).not.toHaveBeenCalled();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('uses one timer for staggered second boundaries regardless of expiry order', async () => {
		vi.useFakeTimers();
		const overrides = [group(1800), group(3100, 'block'), group(4000, 'quarantine')];
		render(Panel, { props: { summary: { ...summary, overrides } } });
		const times = () => screen.getAllByRole('timer').map(timer => timer.textContent);
		await vi.advanceTimersByTimeAsync(99);
		expect(times()).toEqual(['2 sec', '4 sec', '4 sec']);
		await vi.advanceTimersByTimeAsync(1);
		expect(times()).toEqual(['2 sec', '3 sec', '4 sec']);
		await vi.advanceTimersByTimeAsync(700);
		expect(times()).toEqual(['1 sec', '3 sec', '4 sec']);
		await vi.advanceTimersByTimeAsync(200);
		expect(times()).toEqual(['1 sec', '3 sec', '3 sec']);
		expect(vi.getTimerCount()).toBe(1);
		await vi.advanceTimersByTimeAsync(3000);
		expect(screen.getAllByText('Expired')).toHaveLength(3);
		expect(vi.getTimerCount()).toBe(0);
	});

	it('keeps ticking when the wall clock repeats a millisecond', async () => {
		vi.useFakeTimers();
		const start = Date.now();
		const clock = vi.spyOn(Date, 'now').mockReturnValue(start);
		render(Panel, { props: { summary: { ...summary, overrides: [group(1), group(2)] } } });
		await vi.advanceTimersByTimeAsync(1);
		expect(screen.getAllByRole('timer')).toHaveLength(2);
		expect(vi.getTimerCount()).toBe(1);
		clock.mockReturnValue(start + 2);
		await vi.advanceTimersByTimeAsync(1);
		expect(screen.getAllByText('Expired')).toHaveLength(2);
		expect(vi.getTimerCount()).toBe(0);
	});

	it('restarts a stopped clock with fresh time and cleans up on replacement and unmount', async () => {
		vi.useFakeTimers();
		const { rerender, unmount } = render(Panel, { props: { summary: { ...summary, overrides: [group(0)] } } });
		expect(vi.getTimerCount()).toBe(0);
		vi.advanceTimersByTime(90000);
		await rerender({ summary: { ...summary, overrides: [group(3000, 'quarantine')] } });
		expect(screen.getByRole('timer')).toHaveTextContent(/^3 sec$/);
		await rerender({ summary: { ...summary, overrides: [group(30 * 86400000)] } });
		expect(screen.getByRole('timer')).toHaveTextContent(/^30 days$/);
		expect(vi.getTimerCount()).toBe(1);
		unmount();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('updates language, numbers, countdowns and formal guidance without remounting', async () => {
		vi.useFakeTimers();
		render(Panel, { props: { summary: { ...summary, overrides: [group(2000), group(-1)] }, onRefresh: vi.fn() } });
		const button = screen.getByRole('button');
		button.focus();
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(count('Zulassen')).toHaveTextContent('1.234');
		expect(screen.getByRole('timer')).toHaveTextContent('2 Sek.');
		expect(screen.getByRole('status')).toHaveTextContent('Prüfen Sie');
		expect(button).toHaveAccessibleName('Status aktualisieren');
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(count('隔离')).toHaveTextContent('7');
		expect(screen.getByRole('timer')).toHaveTextContent('2秒');
		expect(screen.getByRole('status')).toHaveTextContent('请您');
		expect(button).toHaveAccessibleName('刷新状态');
		expect(button).toHaveFocus();
	});
});

describe('Refresh status', () => {
	it('keeps focus while pending, blocks repeated activation and redacts failures', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(task.promise);
		render(Panel, { props: { summary, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing status…');
		await fireEvent.click(button);
		expect(onRefresh.mock.calls).toEqual([[]]);
		task.reject(new Error('private details'));
		await expect(task.promise).rejects.toThrow('private details');
		await tick();
		expect(status).toHaveTextContent('Refresh failed. Please try again.');
		expect(document.body.innerHTML).not.toContain('private details');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).not.toHaveTextContent('Refresh failed');
	});

	it.each(['withdrawal', 'replacement', 'callback change'])('ignores a stale rejection after %s', async change => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ summary: null });
		if (change === 'callback change') await rerender({ onRefresh: () => next.promise });
		else await rerender({ summary: { ...summary, revoked: 8 } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		old.reject(new Error('outdated'));
		await expect(old.promise).rejects.toThrow('outdated');
		await tick();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status…');
		next.resolve();
		await next.promise;
		await tick();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(screen.getByRole('status')).not.toHaveTextContent('Refresh failed');
	});

	it('moves focus before removing its own action and leaves other panels alone', async () => {
		const onRefresh = vi.fn();
		const view = render(Panel, { props: { summary, onRefresh } });
		const heading = screen.getByRole('heading', { level: 2 });
		const button = screen.getByRole('button');
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await view.rerender({ onRefresh: true as unknown as () => void });
		expect(screen.queryByRole('button')).toBeNull();
		expect(connected).toEqual([true]);
		expect(heading).toHaveFocus();
		await view.rerender({ onRefresh });
		screen.getByRole('button').focus();
		await view.rerender({ summary: null });
		expect(heading).toHaveFocus();
		const other = render(Panel, { props: { summary, onRefresh } });
		const outside = within(other.container).getByRole('button');
		outside.focus();
		await view.rerender({ summary });
		await view.rerender({ summary: null });
		expect(outside).toHaveFocus();
		expect(outside).toHaveAccessibleDescription(/A wipe takes precedence/);
	});
});

describe('Panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.abq-panel :global(button.sj-btn)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('overrides the shared button size and preserves both touch dimensions', () => {
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', maxWidth: '100%'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('strengthens the enabled hover border in both color modes', () => {
		const hover = '.abq-panel :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button)?.borderColor).toBe('var(--border-hover)');
		expect(style(hover)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('uses system boundaries and focus outlines and restricts GrayText to disabled controls', () => {
		for (const selector of ['h2:focus', '.abq-panel :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, '(forced-colors: none)')).toMatchObject({
				outline: 'none', boxShadow: 'var(--focus-ring)'
			});
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.abq-panel', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('dt::before', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.abq-panel :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			expect(style(disabled)?.background).toBe('var(--surface-disabled)');
			expect(style(disabled)?.borderColor).toBe('var(--border-disabled)');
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
