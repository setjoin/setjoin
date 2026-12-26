import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type MailflowLoopDepthReport } from './MailflowLoopDepthPanel.svelte';
import source from './MailflowLoopDepthPanel.svelte?raw';

const report: MailflowLoopDepthReport = {
	hopCap: 10, detectedLoopMarkers: 1234, wallTimeBudgetRefusals: 37
};

function values() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Transport rule loop prevention', () => {
	it('projects only the hop limit and aggregate counts, without reading message fields', () => {
		const readHeaders = vi.fn(() => 'private marker');
		const extra = { ...report, sender: 'hidden@example.invalid', get headers() { return readHeaders(); } };
		const { container } = render(Panel, { props: { report: extra } });
		const panel = screen.getByRole('region', { name: 'Transport rule loop prevention' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(within(panel).getAllByRole('term').map(term => term.textContent)).toEqual([
			'Hop limit for rule re-evaluation', 'Loop markers detected',
			'Re-evaluations refused at the wall-clock time limit'
		]);
		expect(values()).toEqual(['10', '1,234', '37']);
		expect(readHeaders).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toMatch(/@|private marker/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('normalizes negative zero and strips controls, direction marks and separators from every number', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u0085\u061c\u202e' + (Object.is(n, -0) ? '-0' : String(n)) + '\u2028\u2029\u2069');
		render(Panel, { props: { report: { ...report, detectedLoopMarkers: -0, wallTimeBudgetRefusals: -0 } } });
		expect(values()).toEqual(['10', '0', '0']);
	});

	it('keeps one feedback region separate from the report through withdrawal and recovery', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('The loop prevention report is unavailable. Please try again later.');
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		const quiet = { hopCap: 1, detectedLoopMarkers: 0, wallTimeBudgetRefusals: 0 };
		await rerender({ report: quiet });
		expect(values()).toEqual(['1', '0', '0']);
		expect(status).toHaveTextContent('No loop markers or timeouts reported.');
		expect(status.querySelector('dl')).toBeNull();
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		const markers = 'The guard detected loop markers.';
		const timeout = 'The guard refused further evaluation because the time limit expired.';
		await rerender({ report: { ...quiet, detectedLoopMarkers: 1 } });
		expect(status.textContent).toBe(markers);
		await rerender({ report: { ...quiet, wallTimeBudgetRefusals: 1 } });
		expect(status.textContent).toBe(timeout);
		await rerender({ report });
		expect(status.textContent).toBe(markers + ' ' + timeout);
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('definition')).toBeNull();
	});

	it.each(Object.keys(report))('rejects an inherited %s even when the value looks valid', key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		Object.assign([], report), {}, { ...report, hopCap: 0 }, { ...report, hopCap: 2.5 },
		{ ...report, hopCap: Infinity }, { ...report, detectedLoopMarkers: -1 },
		{ ...report, detectedLoopMarkers: NaN }, { ...report, detectedLoopMarkers: '1\u202e2' },
		{ ...report, wallTimeBudgetRefusals: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, wallTimeBudgetRefusals: null }, { ...report, wallTimeBudgetRefusals: -1 }
	].map(invalid => ({ invalid })))('withdraws all data and actions for malformed report %#', async ({ invalid }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		await rerender({ report: invalid as MailflowLoopDepthReport });
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps keyboard focus, blocks duplicate refreshes, redacts failures and allows retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Refreshing the report…');
		pending.reject(new Error('private marker hidden@example.invalid'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expect(status).toHaveTextContent('Could not refresh the report. Please try again later.');
		expect(container.innerHTML).not.toMatch(/@|private marker/);
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh requested.');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('blurs the connected button before %s withdrawal in its own panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const here = within(first.container);
		const button = here.getByRole('button');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', here.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(here.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
	});

	it.each(['resolve', 'reject'] as const)('fences stale callback results (%s) even after reinstatement', async settle => {
		const old = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const original = vi.fn<() => Promise<void>>().mockReturnValueOnce(old.promise).mockReturnValueOnce(next.promise);
		const handler = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return handler.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		handler.current = vi.fn<() => Promise<void>>();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		handler.current = original;
		await tick();
		await fireEvent.click(button);
		expect(original).toHaveBeenCalledTimes(2);
		old[settle]();
		await Promise.allSettled([old.promise]);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing the report…');
		expect(button).toHaveAttribute('aria-busy', 'true');
		next.resolve();
		await next.promise;
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.');
	});

	it('discards late failures after replacement with an identical report', async () => {
		const stale = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => stale.promise } });
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ report: { ...report } });
		stale.reject();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(/^The guard detected loop markers/);
		expect(screen.getByRole('button')).toHaveAttribute('aria-busy', 'false');
	});

	it('localizes labels, grouping and formal retry guidance in place after a synchronous failure', async () => {
		render(Panel, { props: { report, onRefresh: () => { throw new Error(); } } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(screen.getByRole('region', { name: 'Schleifenschutz für Transportregeln' })).toHaveAttribute('lang', 'de');
		expect(button).toHaveAccessibleName('Bericht aktualisieren');
		expect(status).toHaveTextContent('Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es später erneut.');
		expect(values()).toEqual(['10', '1.234', '37']);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('region', { name: '传输规则循环防护' })).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName('刷新报告');
		expect(status).toHaveTextContent('无法刷新报告。请您稍后再试。');
		expect(values()).toEqual(['10', '1,234', '37']);
	});
});

describe('Mailflow panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';
	const button = '.mailflow-loop :global(button.sj-btn)';

	function style(selector: string, condition?: string) {
		const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === condition);
		const rules = condition ? media?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('allows wrapping and preserves touch targets and focus indicators', () => {
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', maxWidth: '100%'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		for (const selector of ['h2:focus', '.mailflow-loop :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		for (const selector of ['.mailflow-loop', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.mailflow-dot')?.verticalAlign).toBe('middle');
		expect(style('.mailflow-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});

	it('strengthens enabled hover contrast and keeps disabled hover and press inert', () => {
		const hover = '.mailflow-loop :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.mailflow-loop :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = '.mailflow-loop :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, normal)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});
});
