import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type DlpRulePriorityReport } from './DlpRulePriorityPanel.svelte';
import source from './DlpRulePriorityPanel.svelte?raw';

const block = { priority: -0, action: 'hardBlock', conditionCount: 2 } as const;
const allow = { priority: 10, action: 'allow', conditionCount: 1 } as const;
const pair = { hardBlockPriority: 0, allowPriority: 10, attempts: 1234 };
const report: DlpRulePriorityReport = {
	rules: [allow, block], ruleCap: 4, conditionCap: 3, blockedOverrides: [pair]
};

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('DLP rule priority', () => {
	it('orders active rules, accounts for both caps and shows only confirmed conflicts', () => {
		const extra = { ...allow, priority: 2, conditionCount: 0, pattern: 'private-pattern', ruleText: 'private-rule' };
		const rules = Object.freeze([allow, extra, block]);
		const data = {
			...report, rules, ruleCap: 3, raw: 'private-content',
			blockedOverrides: [{ ...pair, evidence: 'private-evidence' }, { ...pair, allowPriority: 2, attempts: 6 }]
		};
		const { container } = render(Panel, { props: { report: data } });
		const region = screen.getByRole('region', { name: 'DLP rule priority' });
		expect(region).toHaveAttribute('lang', 'en');
		const status = within(region).getByRole('status');
		expect(status).toHaveTextContent('A lower-priority allow rule cannot override a hard block.');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl, ol, ul')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Active rules', 'Active conditions', 'Blocked override attempts'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent?.trim())).toEqual([
			'3 of 3', 'Limit reached', '3 of 3', 'Limit reached', '1,240'
		]);
		const order = screen.getByRole('list', { name: 'Evaluation order' });
		expect(order.tagName).toBe('OL');
		expect(order).toHaveAccessibleDescription(/smaller priority numbers run first/);
		const rows = within(order).getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent('Priority 0 Hard block Conditions 2');
		expect(rows[1]).toHaveTextContent('Priority 2 Allow Conditions 0');
		expect(rows[2]).toHaveTextContent('Priority 10 Allow Conditions 1');
		const conflicts = within(screen.getByRole('list', { name: 'Conflicting rules' })).getAllByRole('listitem');
		expect(conflicts[0]).toHaveTextContent('Hard block (Priority 0) Allow (Priority 10) Attempts 1,234');
		expect(conflicts[1]).toHaveTextContent('Hard block (Priority 0) Allow (Priority 2) Attempts 6');
		expect(container.innerHTML).not.toContain('private-');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('keeps a single status for missing, empty and conflict-free reports without inferring attempts', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report: { ...report, rules: [], blockedOverrides: [] } });
		expect(status).toHaveTextContent('No DLP rules are active.');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.getAllByRole('definition').map(node => node.textContent?.trim())).toEqual(['0 of 4', '0 of 3', '0']);
		await rerender({ report: { ...report, blockedOverrides: [] } });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getAllByRole('list')).toHaveLength(1);
		expect(screen.getAllByRole('definition').at(-1)).toHaveTextContent('0');
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
	});

	it.each([
		{ ...report, rules: {} }, { ...report, blockedOverrides: null },
		Object.create(report) as unknown, Object.assign([], report),
		{ ...report, ruleCap: 1 }, { ...report, conditionCap: 2 },
		{ ...report, conditionCap: Infinity }, { ...report, ruleCap: 2.5 },
		{ ...report, ruleCap: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, rules: [block, allow, { ...allow, priority: 0 }] },
		{ ...report, rules: [block, Object.create(allow)] },
		{ ...report, rules: [block, Object.assign([], allow)] },
		{ ...report, rules: [block, { ...allow, action: 'constructor' }] },
		{ ...report, rules: [block, { ...allow, conditionCount: -1 }] },
		{ ...report, rules: [block, { ...allow, priority: '10' }] },
		{ ...report, rules: [block, { ...allow, priority: NaN }], blockedOverrides: [] },
		{ ...report, rules: [block, null] }, { ...report, rules: Array<unknown>(2) },
		{ ...report, blockedOverrides: [Object.create(pair)] },
		{ ...report, blockedOverrides: [Object.assign([], pair)] },
		{ ...report, blockedOverrides: Object.setPrototypeOf(Array<unknown>(1), [pair]) },
		{ ...report, blockedOverrides: [pair, pair] },
		{ ...report, blockedOverrides: [{ ...pair, attempts: 0 }] },
		{ ...report, blockedOverrides: [{ ...pair, attempts: 1.5 }] },
		{ ...report, blockedOverrides: [{ ...pair, hardBlockPriority: 1 }] },
		{ ...report, blockedOverrides: [{ ...pair, allowPriority: 0 }] },
		{ ...report, rules: [{ ...block, priority: 11 }, allow], blockedOverrides: [{ ...pair, hardBlockPriority: 11 }] },
		{ ...report, rules: [block, { ...allow, action: 'hardBlock' }] },
		{
			...report, rules: [block, allow, { ...allow, priority: 20, conditionCount: 0 }],
			blockedOverrides: [pair, { ...pair, allowPriority: 20, attempts: Number.MAX_SAFE_INTEGER }]
		},
		{
			...report, ruleCap: 201, conditionCap: 201, blockedOverrides: [],
			rules: Array.from({ length: 201 }, (_, priority) => ({ ...allow, priority }))
		},
		{
			ruleCap: 64, conditionCap: 96,
			rules: Array.from({ length: 64 }, (_, priority) => ({ ...(priority < 32 ? block : allow), priority })),
			blockedOverrides: Array.from({ length: 1001 }, (_, i) => ({
				hardBlockPriority: Math.floor(i / 32), allowPriority: 32 + i % 32, attempts: 1
			}))
		}
	].map(invalid => ({ invalid })))('withdraws the entire report and callback for invalid input (case %#)', ({ invalid }) => {
		render(Panel, { props: { report: invalid as DlpRulePriorityReport, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
	});

	it('isolates localized numbers and strips controls, directional marks and line separators', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get')
			.mockReturnValue(() => '\u0000\u0085\u061c\u202e1\u2028,\u2029234\u2069\u034f\u{e0020}');
		const { container } = render(Panel, { props: { report } });
		const numbers = container.querySelectorAll('bdi[dir="auto"]');
		expect(numbers).toHaveLength(12);
		for (const number of numbers) expect(number.textContent).toBe('1,234');
	});

	it('keeps the focused button busy, blocks duplicate activation and redacts failures on retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh report' });
		const status = screen.getByRole('status');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAccessibleDescription(/hard block\. Refreshing the report/);
		pending.reject(new Error('private-pattern'));
		await waitFor(() => expect(status).toHaveTextContent('Please try again.'));
		expect(container.innerHTML).not.toContain('private-pattern');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expect(status).toHaveTextContent('Refresh requested.'));
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'handler', 'withdrawal'])('fences late callback results after %s changes', async change => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'withdrawal') await rerender({ report: null });
		if (change === 'handler') await rerender({ onRefresh: () => next.promise });
		else await rerender({ report: { ...report } });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		if (change === 'handler') stale.resolve();
		else stale.reject(new Error('stale'));
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing the report');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh requested.'));
	});

	it.each(['report', 'handler'])('moves focus before disconnecting the button on %s withdrawal', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const heading = panel.getByRole('heading', { level: 2 });
		const button = panel.getByRole('button');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', panel.getByRole('status').id);
		const connected: boolean[] = [];
		button.addEventListener('blur', () => connected.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connected).toEqual([true]);
		expect(heading).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
	});

	it('localizes counts, sentence spacing and formal recovery guidance in place', async () => {
		const onRefresh = () => { throw new Error('private-pattern'); };
		render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(status.textContent).toContain('aufheben. Der Bericht');
		expect(status).toHaveTextContent('Versuchen Sie es erneut.');
		expect(screen.getByRole('button', { name: 'Bericht aktualisieren' })).toBeVisible();
		expect(screen.getAllByRole('definition').at(-1)).toHaveTextContent('1.234');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(status.textContent).toContain('规则。无法刷新报告。请您重试。');
		expect(screen.getByRole('button', { name: '刷新报告' })).toBeVisible();
		expect(screen.getAllByRole('definition').at(-1)).toHaveTextContent('1,234');
	});

	it('checks target geometry, focus, disabled and hover styles in the CSSOM', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
		function style(selector: string, condition?: string) {
			const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
			return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
		}
		const normal = '(forced-colors: none)';
		const forced = '(forced-colors: active)';
		const button = '.dlp-priority :global(button.sj-btn)';
		const hover = '.dlp-priority :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style('.dlp-priority')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', maxWidth: '100%'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style(button, normal)?.borderColor).toBe('var(--border-hover)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		for (const selector of ['h2:focus', '.dlp-priority :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.dlp-priority', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.dlp-dot')?.verticalAlign).toBe('middle');
		expect(style('.dlp-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		for (const state of ['', ':hover', ':active']) {
			const selector = `.dlp-priority :global(button.sj-btn[aria-disabled="true"]${state})`;
			if (!state) expect(style(selector)).toMatchObject({ cursor: 'wait', opacity: '' });
			expect(style(selector, normal)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			expect(style(selector, forced)?.opacity).toBe('');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
