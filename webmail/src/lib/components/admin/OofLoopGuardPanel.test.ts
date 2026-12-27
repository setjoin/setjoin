import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type OofLoopGuardSummary } from './OofLoopGuardPanel.svelte';
import source from './OofLoopGuardPanel.svelte?raw';

const summary: OofLoopGuardSummary = {
	autoSubmitted: 1234, precedence: 37, mailingList: 0, cooldownHits: 18
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Out-of-office loop prevention', () => {
	it('isolates four localized counters and keeps private fields out of the DOM and live region', () => {
		const extra = { ...summary, sender: 'sender@example.invalid', body: 'private body', subject: 'private subject' };
		const { container } = render(Panel, { props: { summary: extra } });
		const region = screen.getByRole('region', { name: 'Out-of-office loop prevention' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Auto-Submitted', 'Precedence', 'Mailing-List', 'Cooldown hits'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent))
			.toEqual(['1,234', '37', '0', '18']);
		expect(container.innerHTML).not.toMatch(/@|private body|private subject/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('strips control, directional and line separator characters from formatted text', () => {
		// Intl exposes format as a getter returning a bound function, typed as a method in TS.
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get')
			.mockReturnValue(() => '\u0000\u0085\u061c\u202e1\u2028,\u2029234\u2069');
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array<string>(4).fill('1,234'));
	});

	it('distinguishes confirmed zeros from unavailable counts without replacing the status', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ summary: { autoSubmitted: 0, precedence: 0, mailingList: 0, cooldownHits: 0 } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/No automatic replies/);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
	});

	it('rejects inherited counters even when all four values look valid', () => {
		const inherited = Object.create(summary) as OofLoopGuardSummary;
		render(Panel, { props: { summary: inherited, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		{ autoSubmitted: -1 }, { precedence: 1.5 }, { mailingList: Number.NaN },
		{ cooldownHits: Number.MAX_SAFE_INTEGER + 1 }, { precedence: Infinity },
		{ autoSubmitted: '1\u202e2' }, { mailingList: undefined }, { cooldownHits: null }
	])('withholds the entire snapshot and action for an invalid counter (case %#)', change => {
		const invalid = { ...summary, ...change } as unknown as OofLoopGuardSummary;
		render(Panel, { props: { summary: invalid, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('retains focus while busy, fences duplicate clicks, redacts failures and allows retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(status).toHaveTextContent('Refreshing counts');
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		pending.reject(new Error('private body sender@example.invalid'));
		await waitFor(() => expect(status).toHaveTextContent('Please try again.'));
		expect(container.innerHTML).not.toMatch(/@|private body/);
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expect(status).toHaveTextContent('Refresh complete.'));
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'summary'])('moves focus before withdrawing the %s only in the affected panel', async change => {
		const props = { summary, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const status = within(first.container).getByRole('status');
		const button = within(first.container).getByRole('button');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		let beforeRemoval = false;
		status.addEventListener('focus', () => { beforeRemoval = button.isConnected; }, { once: true });
		button.focus();
		await first.rerender(change === 'callback' ? { onRefresh: undefined } : { summary: null });
		expect(beforeRemoval).toBe(true);
		expect(status).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ summary: null });
		expect(other).toHaveFocus();
		expect(status).toHaveTextContent(/unavailable/);
		expect(within(first.container).queryByRole('definition')).toBeNull();
	});

	it.each(['replacement', 'withdrawal', 'handler'])('ignores late results after %s', async change => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ summary: null });
		if (change === 'handler') await rerender({ onRefresh: () => next.promise });
		else await rerender({ summary: { ...summary } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		if (change === 'handler') {
			stale.resolve();
			await stale.promise;
		} else {
			stale.reject(new Error('stale'));
			await expect(stale.promise).rejects.toThrow('stale');
		}
		await tick();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing counts');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh complete.'));
	});

	it('updates language, formal recovery guidance and number formatting in place', async () => {
		const onRefresh = () => { throw new Error('private detail'); };
		render(Panel, { props: { summary, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(screen.getByRole('button', { name: 'Zahlen aktualisieren' })).toBeVisible();
		expect(screen.getByText('1.234')).toBeVisible();
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('请您重试。');
		expect(screen.getByRole('button', { name: '刷新统计' })).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('checks touch targets, focus, status dots and button contrast in the CSSOM', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
		function style(selector: string, condition?: string) {
			const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => {
					const selectors = rule.selectorText.replaceAll("'", '"');
					return selectors === selector || selectors.split(/,\s*/).includes(selector);
				})?.style;
		}
		const button = '.oof-guard :global(button.sj-btn)';
		const forced = '(forced-colors: active)';
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', maxWidth: '100%'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		for (const selector of ['p:focus-visible', '.oof-guard :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, '(forced-colors: none)')).toMatchObject({
				outline: 'none', boxShadow: 'var(--focus-ring)'
			});
			expect(style(selector, forced)).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		for (const selector of ['.oof-guard', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.oof-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		const enabledHover = '.oof-guard :global(button.sj-btn:hover:not(:disabled, [aria-disabled="true"]))';
		expect(style(enabledHover, forced)?.borderColor).toMatch(/^Highlight$/i);
		for (const selector of [
			'.oof-guard :global(button.sj-btn[aria-disabled="true"])',
			'.oof-guard :global(button.sj-btn[aria-disabled="true"]:hover)',
			'.oof-guard :global(button.sj-btn[aria-disabled="true"]:active)'
		]) {
			expect(style(selector)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)'
			});
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
