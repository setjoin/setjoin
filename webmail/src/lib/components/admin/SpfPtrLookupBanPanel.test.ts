import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type SpfPtrLookupBanReport } from './SpfPtrLookupBanPanel.svelte';
import source from './SpfPtrLookupBanPanel.svelte?raw';

const report: SpfPtrLookupBanReport = {
	compliantChecks: 1234, ptrBanDenials: 23, plusAllBlocks: 7, disabledDomainLatches: 4
};
const empty: SpfPtrLookupBanReport = {
	compliantChecks: -0, ptrBanDenials: 0, plusAllBlocks: -0, disabledDomainLatches: 0
};
const clear = 'No SPF denials, blocks or domain locks reported.';
const unavailable = 'SPF counts are unavailable. Please try again later.';
const warnings = [
	['ptrBanDenials', 'Policy denied deprecated ptr lookups.'],
	['plusAllBlocks', 'Policy blocked +all.'],
	['disabledDomainLatches', 'Locks recorded for disabled domains.']
] as const;
const allWarnings = warnings.map(([, warning]) => warning).join(' ');

function expectStatus(text: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.spf-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('spf-warning')).toBe(warning);
}

function expectUnavailable() {
	expectStatus(unavailable, true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('SPF ptr and +all policy counts', () => {
	it('reads only aggregate counters, once per snapshot, and names all simultaneous warnings', () => {
		const privateField = vi.fn(() => 'private-data');
		const count = vi.fn(() => report.plusAllBlocks);
		const extra = {
			...report,
			get plusAllBlocks() { return count(); },
			get domain() { return privateField(); },
			get ip() { return privateField(); },
			get spf() { return privateField(); },
			get sender() { return privateField(); }
		};
		const { container } = render(Panel, { props: { report: extra } });
		const panel = screen.getByRole('region', { name: 'SPF policy for ptr and +all (RFC 7208)' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Compliant checks',
			'Deprecated ptr lookups denied',
			'Checks blocked for +all',
			'Locks on disabled domains'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '23', '7', '4']);
		const status = within(panel).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(allWarnings, true);
		expect(count).toHaveBeenCalledTimes(1);
		expect(privateField).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private-data');
	});

	it.each(warnings)('announces even one reported event for %s', (key, warning) => {
		render(Panel, { props: { report: { ...empty, [key]: 1 } } });
		expectStatus(warning, true);
	});

	it('keeps compliant checks neutral even when they are the only nonzero count', () => {
		render(Panel, { props: { report: { ...empty, compliantChecks: 1234 } } });
		expectStatus(clear, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['1,234', '0', '0', '0']);
	});

	it('normalizes negative zero and accepts safe counts without adding or capping them', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		expectStatus(clear, false);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '0']);
		await rerender({ report: { ...report, disabledDomainLatches: Number.MAX_SAFE_INTEGER } });
		expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
		expectStatus(allWarnings, true);
	});

	it('isolates formatted counts and removes control characters, bidi marks, separators and joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const values = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(values, node => node.textContent)).toEqual(['1234', '23', '7', '4']);
	});
});

describe('Snapshot validation', () => {
	it.each(Object.keys(report))('requires an own %s', key => {
		const input = { ...report };
		Reflect.deleteProperty(input, key);
		Object.setPrototypeOf(input, report);
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it('never reads a prototype fallback when an earlier getter deletes a later count', () => {
		const input = { ...report };
		const fallback = vi.fn(() => report.disabledDomainLatches);
		Object.setPrototypeOf(input, { get disabledDomainLatches() { return fallback(); } });
		const read = vi.fn(() => {
			Reflect.deleteProperty(input, 'disabledDomainLatches');
			return report.compliantChecks;
		});
		Object.defineProperty(input, 'compliantChecks', { get: read });
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expect(read).toHaveBeenCalledTimes(1);
		expect(fallback).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('withdraws stale counts and redacts a throwing getter', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const unreadable = Object.defineProperty({ ...report }, 'ptrBanDenials', {
			get() { throw new Error('private-error'); }
		});
		await rerender({ report: unreadable });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-error');
	});

	it.each([
		null, {}, Object.assign([], report), Object.assign(() => 0, report), { ...report, compliantChecks: '1' },
		{ ...report, ptrBanDenials: NaN }, { ...report, plusAllBlocks: Infinity },
		{ ...report, ptrBanDenials: -1 }, { ...report, disabledDomainLatches: 0.5 },
		{ ...report, compliantChecks: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, plusAllBlocks: null }, { ...report, ptrBanDenials: true }
	].map(value => ({ value })))('fails closed and recovers in place for invalid input %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as SpfPtrLookupBanReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expectUnavailable();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});
});

describe('SPF refresh and focus', () => {
	it('keeps focus and one live region while busy, blocks duplicate clicks, redacts errors and retries', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button.querySelector('.spf-spinner[aria-hidden="true"] .sj-spinner--16')).toBeVisible();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus('Refreshing SPF counts… ' + allWarnings, true);
		pending.reject(new Error('private'));
		await waitFor(() => expectStatus('Could not refresh SPF counts. Please try again. ' + allWarnings, true));
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		await waitFor(() => expectStatus('Refresh requested. ' + allWarnings, true));
		expect(button).toHaveFocus();
	});

	it('localizes counts and synchronous failures in place without exposing the error', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { container } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		await fireEvent.click(button);
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('1.234');
		expect(region).toHaveTextContent('Richtlinienkonforme Prüfungen');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus(
			'Die SPF-Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut. ' +
			'Die Richtlinie hat veraltete ptr-Abfragen abgelehnt. Die Richtlinie hat +all blockiert. ' +
			'Sperren für deaktivierte Domains wurden erfasst.', true
		);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('1,234');
		expect(region).toHaveTextContent('已停用域的锁定次数');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus('无法刷新 SPF 统计数据。请您重试。策略已拒绝已弃用的 ptr 查询。策略已拦截 +all。已记录对停用域的锁定。', true);
		expect(container.innerHTML).not.toContain('private');
	});

	it('keeps the pending message neutral for a clean report', async () => {
		const pending = Promise.withResolvers<void>();
		render(Panel, { props: { report: empty, onRefresh: () => pending.promise } });
		await fireEvent.click(screen.getByRole('button'));
		expectStatus('Refreshing SPF counts… ' + clear, false);
		pending.resolve();
		await waitFor(() => expectStatus('Refresh requested. ' + clear, false));
	});

	it('warns about a refresh failure even if all counters are zero', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce(undefined);
		render(Panel, { props: { report: empty, onRefresh } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus('Could not refresh SPF counts. Please try again. ' + clear, true);
		await fireEvent.click(button);
		expectStatus('Refresh requested. ' + clear, false);
	});

	it.each(['report', 'callback'])('ignores late results after replacing the %s', async change => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		if (change === 'report') await rerender({ report: { ...report } });
		else await rerender({ onRefresh: () => current.promise });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		if (change === 'report') stale.reject(new Error('private'));
		else stale.resolve();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus('Refreshing SPF counts… ' + allWarnings, true);
		current.resolve();
		await waitFor(() => expectStatus('Refresh requested. ' + allWarnings, true));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in its own panel', async change => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props });
		const panel = within(first.container);
		const button = panel.getByRole('button');
		const status = panel.getByRole('status');
		const other = within(second.container).getByRole('button');
		expect(other).not.toHaveAttribute('aria-describedby', status.id);
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		await first.rerender(change === 'report' ? { report: null } : { onRefresh: undefined });
		expect(connectedAtBlur).toEqual([true]);
		expect(panel.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(button).not.toBeInTheDocument();
		other.focus();
		await first.rerender(props);
		await first.rerender({ report: null });
		expect(other).toHaveFocus();
		expect(panel.getByRole('status')).toBe(status);
	});
});

describe('SPF panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.spf-ptr-lookup-ban :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels, aligns the spinner and uses 44 by 44 touch targets', () => {
		expect(style('.spf-spinner')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ height: 'auto', minHeight: 'var(--control-height)', maxWidth: '100%', whiteSpace: 'normal' });
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('keeps the disabled border opaque at rest, on hover and while pressed', () => {
		const disabled = '.spf-ptr-lookup-ban :global(button.sj-btn[aria-disabled="true"]';
		expect(style(disabled + ')')?.cursor).toBe('wait');
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		for (const state of ['', ':hover', ':active']) {
			const selector = disabled + state + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});

	it('provides visible keyboard and programmatic focus in both color modes', () => {
		for (const selector of ['h2:focus', '.spf-ptr-lookup-ban :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.spf-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
