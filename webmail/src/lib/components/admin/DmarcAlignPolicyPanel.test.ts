import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import Panel, { type DmarcAlignPolicySummary } from './DmarcAlignPolicyPanel.svelte';
import source from './DmarcAlignPolicyPanel.svelte?raw';

const summary: DmarcAlignPolicySummary = {
	spfStrictPasses: 1234, spfRelaxedPasses: 85, dkimStrictPasses: 77, dkimRelaxedPasses: 99,
	quarantined: 16, rejected: 28, invalidPctRefusals: 101, multiFromBlocks: 4
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('DMARC alignment and policy', () => {
	it('pairs each pass and policy count with its label without reading or exposing message details', () => {
		const readHeaders = vi.fn(() => 'private header');
		const extra = { ...summary, senderDomain: 'private.invalid', from: 'hidden@private.invalid' };
		Object.defineProperty(extra, 'headers', { enumerable: true, get: readHeaders });
		const { container } = render(Panel, { props: { summary: extra } });
		const region = screen.getByRole('region', { name: 'DMARC alignment and policy' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('A message can pass both SPF and DKIM alignment.');
		expect(status.querySelector('dl')).toBeNull();
		expect([...region.querySelectorAll('dl')].map(list =>
			document.getElementById(list.getAttribute('aria-labelledby') ?? '')?.textContent
		)).toEqual(['Alignment passes', 'Policy outcomes']);
		expect(within(region).getAllByRole('term').map(term => [
			term.textContent, term.nextElementSibling?.querySelector('bdi[dir="auto"]')?.textContent
		])).toEqual([
			['SPF · strict', '1,234'], ['SPF · relaxed', '85'],
			['DKIM · strict', '77'], ['DKIM · relaxed', '99'],
			['Messages quarantined', '16'], ['Messages rejected', '28'],
			['Policies refused for invalid pct', '101'],
			['Spoofing attempts blocked for multiple From fields', '4']
		]);
		expect(readHeaders).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/private|hidden@/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('strips controls, directional marks, separators and combining grapheme joiners from formatted counts', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			() => '\u0000\u00851\u034f,\u202e2\u20283\u20294\ufeff\u2069\u034f'
		);
		render(Panel, { props: { summary } });
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array<string>(8).fill('1,234'));
	});

	it('distinguishes unavailable data from zero and preserves the largest safe count', async () => {
		const { rerender } = render(Panel, { props: { summary: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('DMARC counts are unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('term')).toBeNull();
		const zero = {
			spfStrictPasses: -0, spfRelaxedPasses: 0, dkimStrictPasses: 0, dkimRelaxedPasses: -0,
			quarantined: 0, rejected: -0, invalidPctRefusals: 0, multiFromBlocks: -0
		};
		await rerender({ summary: zero });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('No alignment passes or policy actions recorded.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(Array<string>(8).fill('0'));
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		await rerender({ summary: { ...zero, multiFromBlocks: Number.MAX_SAFE_INTEGER } });
		expect(status).not.toHaveTextContent('No alignment passes');
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
	});

	it('withdraws every count and action for malformed, incomplete, inherited or array snapshots', async () => {
		const { rerender, container } = render(Panel, { props: { summary, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		const invalid: unknown[] = [null, undefined, false, 'private.invalid', Object.assign([], summary)];
		for (const key of Object.keys(summary)) {
			const partial = Object.fromEntries(Object.entries(summary).filter(([name]) => name !== key));
			invalid.push(partial, Object.setPrototypeOf({ ...partial }, summary));
		}
		for (const [index, value] of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '28', null, true].entries()) {
			invalid.push({ ...summary, [Object.keys(summary)[index]]: value });
		}
		invalid.push({ ...summary, rejected: { toString: () => 'private.invalid' } });
		for (const value of invalid) {
			await rerender({ summary: value as DmarcAlignPolicySummary | null });
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent('unavailable');
			expect(container.querySelector('dl, button')).toBeNull();
			expect(container.innerHTML).not.toMatch(/1,234|private\.invalid/);
		}
	});

	it('switches language and number formatting in place and uses formal localized feedback', async () => {
		const task = Promise.withResolvers<void>();
		render(Panel, { props: { summary, onRefresh: () => task.promise } });
		const panel = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('alignment. Refreshing counts…');
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveAccessibleName('DMARC 对齐与策略');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(status).toHaveTextContent('对齐检查。正在刷新统计数据…');
		expect(screen.getByText('DKIM · 宽松对齐')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
		task.reject(new Error('private.invalid'));
		await expect(task.promise).rejects.toThrow('private.invalid');
		await tick();
		expect(status).toHaveTextContent('无法刷新统计数据。请您重试。');
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveAccessibleName('DMARC-Abgleich und Richtlinie');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expect(screen.getByText('Abgewiesene Nachrichten')).toBeVisible();
		expect(screen.getByText('1.234')).toBeVisible();
		expect(status).toHaveTextContent('bestehen. Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.');
		expect(button).toHaveFocus();
		expect(panel.innerHTML).not.toContain('private.invalid');
	});
});

describe('Scoped refresh', () => {
	it('retains focus, suppresses duplicate requests and lets the user retry after a redacted failure', async () => {
		const task = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => void | Promise<void>>()
			.mockReturnValueOnce(task.promise)
			.mockImplementationOnce(() => { throw new Error('private header'); });
		const { container } = render(Panel, { props: { summary, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(button).toHaveFocus();
		expect(button).toBeEnabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(/Refreshing counts/);
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		task.reject(new Error('private.invalid'));
		await expect(task.promise).rejects.toThrow('private.invalid');
		await tick();
		expect(status).toHaveTextContent('Please try again.');
		expect(container.innerHTML).not.toContain('private.invalid');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Please try again.');
		expect(container.innerHTML).not.toContain('private header');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(3);
		expect(status).toHaveTextContent('Refresh complete.');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveFocus();
	});

	it.each(['callback', 'summary', 'withdrawal'])('ignores stale results after %s changes', async change => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { summary, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ summary: null });
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		else await rerender({ summary: { ...summary } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'callback') {
			stale.resolve();
			await stale.promise;
		} else {
			stale.reject(new Error('obsolete'));
			await expect(stale.promise).rejects.toThrow('obsolete');
		}
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing counts…');
		next.resolve();
		await next.promise;
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(screen.getByRole('status')).toHaveTextContent('Refresh complete.');
	});

	it.each(['callback', 'summary'])('moves focus before disconnect on %s loss without stealing outside focus', async loss => {
		const props = { summary, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const panel = within(first.container);
		const heading = panel.getByRole('heading', { level: 2 });
		const button = panel.getByRole('button');
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(loss === 'callback' ? { onRefresh: undefined } : { summary: null });
		expect(connected).toEqual([true]);
		expect(button.isConnected).toBe(false);
		expect(heading).toHaveFocus();
		await first.rerender(props);
		const other = within(render(Panel, { props }).container);
		const outside = other.getByRole('button');
		outside.focus();
		await first.rerender({ summary: null });
		expect(outside).toHaveFocus();
		expect(outside).toHaveAttribute('aria-describedby', other.getByRole('status').id);
		expect(other.getByRole('status').id).not.toBe(panel.getByRole('status').id);
	});
});

describe('DMARC panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.dmarc-alignment :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps controls, maintains touch targets and strengthens the enabled hover border', () => {
		expect(style('.dmarc-alignment')).toMatchObject({ minWidth: '0px', gridTemplateColumns: 'minmax(0, 1fr)' });
		expect(style(button)).toMatchObject({
			height: 'auto', paddingBlock: 'var(--space-1)', whiteSpace: 'normal', borderColor: 'var(--border-hover)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		const hover = '.dmarc-alignment :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
	});

	it('keeps visible boundaries, dots and programmatic heading focus in high contrast', () => {
		for (const selector of ['h2:focus', '.dmarc-alignment :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.dmarc-alignment', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('dt', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.dmarc-dot')?.verticalAlign).toBe('middle');
		expect(style('.dmarc-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('keeps the wait cursor in both modes and overrides busy hover and active styles', () => {
		const disabled = '.dmarc-alignment :global(button.sj-btn[aria-disabled="true"]';
		expect(style(disabled + ')')).toMatchObject({ cursor: 'wait' });
		for (const suffix of [')', ':hover)', ':active)']) {
			expect(style(disabled + suffix, normal)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			const busy = style(disabled + suffix, forced);
			expect(busy?.background).toMatch(/^ButtonFace$/i);
			expect(busy?.opacity).toBe('1');
			expect(busy?.color).toMatch(/^GrayText$/i);
			expect(busy?.borderColor).toMatch(/^GrayText$/i);
		}
		for (const rule of Array.from(media.find(rule => rule.conditionText === forced)?.cssRules ?? [])) {
			if (rule instanceof CSSStyleRule && /GrayText/i.test(rule.style.cssText)) {
				for (const selector of rule.selectorText.split(',')) expect(selector).toContain('aria-disabled');
			}
		}
	});
});
