import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type SharedSendAsPolicyReport } from './SharedSendAsPolicyPanel.svelte';
import source from './SharedSendAsPolicyPanel.svelte?raw';

const report: SharedSendAsPolicyReport = {
	sendAs: 1234, sendOnBehalf: 2, fullAccess: 7, sentCopyMode: 'both'
};

function counts() {
	return screen.getAllByRole('definition').map(dd => dd.querySelector('bdi[dir="auto"]')?.textContent);
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Shared mailbox delegation', () => {
	it('shows only independent grant counts and policy, without projecting private fields', () => {
		const extra = { ...report, address: 'private@example.invalid', delegates: ['private name'] };
		const { container } = render(Panel, { props: { report: extra } });
		const region = screen.getByRole('region', { name: 'Shared mailbox delegation' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getAllByRole('term').map(dt => dt.textContent)).toEqual([
			'Send as', 'Send on behalf of', 'Full access'
		]);
		expect(counts()).toEqual(['1,234', '2', '7']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(container.innerHTML).not.toMatch(/private|@/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['both', 'Dual write is on. The shared mailbox and the delegate’s mailbox each get a copy.'],
		['shared_only', 'Dual write is off. Only the shared mailbox gets a copy.'],
		['delegate_only', 'Dual write is off. Only the delegate’s mailbox gets a copy.']
	] as const)('describes the destination for %s even without sending grants', (sentCopyMode, description) => {
		render(Panel, { props: { report: { ...report, sendAs: 0, sendOnBehalf: 0, sentCopyMode } } });
		expect(counts()).toEqual(['0', '0', '7']);
		expect(screen.getByText(description)).toBeVisible();
	});

	it('isolates formatted numbers and removes controls, bidi marks and line separators', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get')
			.mockReturnValue(() => '\u0000\u0085\u061c\u202e1\u2028,\u2029234\u2069\u034f');
		render(Panel, { props: { report } });
		expect(counts()).toEqual(['1,234', '1,234', '1,234']);
	});

	it('keeps a single live region across withdrawal and confirmed zero grants', async () => {
		const { rerender } = render(Panel, { props: { report: null, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByText('Sent copies')).toBeNull();
		await rerender({ report: { ...report, sendAs: -0, sendOnBehalf: 0, fullAccess: -0 } });
		expect(counts()).toEqual(['0', '0', '0']);
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('No delegates');
		expect(screen.getByRole('button')).toHaveAttribute('aria-describedby', status.id);
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByText(/Dual write/)).toBeNull();
	});

	it.each([
		{ sendAs: -1 }, { sendOnBehalf: 1.5 }, { fullAccess: Number.MAX_SAFE_INTEGER + 1 },
		{ fullAccess: NaN }, { sendAs: Infinity }, { sendAs: '1' }, { sendOnBehalf: null },
		{ sentCopyMode: undefined }, { sentCopyMode: 'toString' }, { sentCopyMode: ['both'] }
	])('withholds the entire snapshot for invalid input %#', change => {
		const invalid = { ...report, ...change } as unknown as SharedSendAsPolicyReport;
		render(Panel, { props: { report: invalid, onRefresh: vi.fn() } });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByText('Sent copies')).toBeNull();
	});

	it('rejects arrays and inherited fields even when all values look valid', async () => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		for (const input of [
			Object.assign([], report),
			Object.assign(Object.create(report) as SharedSendAsPolicyReport, { sentCopyMode: 'both' }),
			Object.assign(Object.create(report) as SharedSendAsPolicyReport, { sendAs: 1, sendOnBehalf: 2, fullAccess: 3 })
		]) {
			await rerender({ report: input });
			expect(screen.getByRole('status')).toHaveTextContent('unavailable');
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByRole('definition')).toBeNull();
		}
	});

	it('keeps focus and blocks duplicate refreshes, then allows retry without exposing errors', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn<() => Promise<void>>().mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh status' });
		const status = screen.getByRole('status');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription(/Refreshing status/);
		pending.reject(new Error('private@example.invalid'));
		await waitFor(() => expect(status).toHaveTextContent('Please try again.'));
		expect(container.innerHTML).not.toContain('private');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expect(status).toHaveTextContent('Refresh complete.');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback', 'withdrawal'])('fences late refresh results after changing %s', async change => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		if (change === 'callback') await rerender({ onRefresh: () => next.promise });
		if (change === 'report') await rerender({ report: { ...report } });
		if (change === 'withdrawal') {
			await rerender({ report: null });
			await rerender({ report });
		}
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(button);
		if (change === 'callback') stale.resolve();
		else stale.reject(new Error('stale'));
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Refreshing status');
		next.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Refresh complete.'));
	});

	it('transfers focus before disconnecting the action and respects other panels', async () => {
		const props = { report, onRefresh: vi.fn() };
		const first = render(Panel, { props });
		const second = render(Panel, { props: { ...props } });
		const panel = within(first.container);
		const outside = within(second.container).getByRole('button');
		const status = panel.getByRole('status');
		expect(outside.getAttribute('aria-describedby')).not.toBe(status.id);
		for (const change of [{ report: null }, { onRefresh: undefined }]) {
			const button = panel.getByRole('button');
			const connected: boolean[] = [];
			button.addEventListener('blur', () => connected.push(button.isConnected));
			button.focus();
			await first.rerender(change);
			expect(connected).toEqual([true]);
			expect(button).not.toBeInTheDocument();
			expect(panel.getByRole('heading', { level: 2 })).toHaveFocus();
			await first.rerender(props);
		}
		outside.focus();
		await first.rerender({ report: null });
		expect(outside).toHaveFocus();
		expect(outside).toHaveAccessibleDescription('Each permission is counted separately.');
	});

	it('updates localized counts, destinations and formal guidance in place after a synchronous error', async () => {
		const onRefresh = () => { throw new Error('private'); };
		render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button'));
		expect(status).toHaveTextContent('Please try again. Each permission');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(counts()[0]).toBe('1.234');
		expect(region).toHaveTextContent('Doppelte Ablage aktiv.');
		expect(status).toHaveTextContent('Versuchen Sie es erneut. Jede Berechtigung');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(counts()[0]).toBe('1,234');
		expect(region).toHaveTextContent('已启用双写。');
		expect(status.textContent).toContain('请您重试。每项权限');
	});
});

describe('Shared send-as styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.shared-sendas :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and preserves both touch dimensions', () => {
		expect(style('.shared-sendas')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.shared-sendas')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', maxWidth: '100%'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minHeight: 'var(--touch-target-min)', minWidth: 'var(--touch-target-min)'
		});
	});

	it('strengthens enabled hover borders and shields busy controls from primitive states', () => {
		const hover = '.shared-sendas :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--border-hover)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		for (const suffix of ['', ':hover', ':active']) {
			const disabled = '.shared-sendas :global(button.sj-btn[aria-disabled="true"]' + suffix + ')';
			if (suffix === '') expect(style(disabled)?.cursor).toBe('wait');
			else expect(style(disabled)).toBeUndefined();
			expect(style(disabled, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)'
			});
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});

	it('preserves heading focus, control boundaries and the policy dot in forced colors', () => {
		for (const selector of ['h2:focus', '.shared-sendas :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		for (const selector of ['.shared-sendas', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.sendas-dot')?.verticalAlign).toBe('middle');
		expect(style('.sendas-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
