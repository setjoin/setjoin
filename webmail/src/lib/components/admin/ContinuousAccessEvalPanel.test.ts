import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { setLocale } from '$lib/i18n';
import Panel, { type ContinuousAccessEvalReport } from './ContinuousAccessEvalPanel.svelte';
import source from './ContinuousAccessEvalPanel.svelte?raw';

const report: ContinuousAccessEvalReport = {
	activeTokens: 1234, epochMismatchDenials: 12, criticalEventRevocations: 5, staleEventRefusals: 2
};
const empty: ContinuousAccessEvalReport = {
	activeTokens: -0, epochMismatchDenials: 0, criticalEventRevocations: -0, staleEventRefusals: 0
};
const quiet = 'No denials, revocations or stale events reported.';
const unavailable = 'CAE counts are unavailable. Please try again later.';
const failed = 'Could not refresh counts. Please try again.';
const warnings = {
	epochMismatchDenials: 'Access was denied because token epochs did not match.',
	criticalEventRevocations: 'Critical events triggered token revocations.',
	staleEventRefusals: 'Stale events were refused.'
} satisfies Record<Exclude<keyof ContinuousAccessEvalReport, 'activeTokens'>, string>;
const allWarnings = Object.values(warnings).join(' ');

function expectStatus(status: HTMLElement, text: string, warning: boolean) {
	expect(status.textContent).toBe(text);
	const dot = status.querySelector('.cae-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('cae-warning')).toBe(warning);
}

function expectUnavailable(status: HTMLElement) {
	expect(screen.getByRole('status')).toBe(status);
	expectStatus(status, unavailable, true);
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

describe('Continuous Access Evaluation (CAE)', () => {
	it('reads only the four counts once and never enumerates or renders token or user metadata', () => {
		const read = vi.fn((target: ContinuousAccessEvalReport, key: keyof ContinuousAccessEvalReport) => target[key]);
		const extra = {
			...report, token: 'private-token', jti: 'private-id', username: 'private-user', ip: 'private-address'
		};
		const enumerate = vi.fn(() => { throw new Error('private'); });
		const input = new Proxy(extra, { get: read, ownKeys: enumerate });
		const { container } = render(Panel, { props: { report: input } });
		const region = screen.getByRole('region', { name: 'Continuous Access Evaluation (CAE)' });
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Active tokens', 'Epoch mismatch denials', 'Critical event revocations', 'Stale event refusals'
		]);
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['1,234', '12', '5', '2']);
		const status = within(region).getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expectStatus(status, allWarnings, true);
		expect(read.mock.calls.map(([, key]) => key)).toEqual(Object.keys(report));
		expect(enumerate).not.toHaveBeenCalled();
		expect(container.innerHTML).not.toContain('private');
	});

	it('names each warning in the persistent live region and normalizes negative zero', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['0', '0', '0', '0']);
		expectStatus(status, quiet, false);
		await rerender({ report: { ...empty, activeTokens: 42 } });
		expect(screen.getByText('42')).toBeVisible();
		expectStatus(status, quiet, false);

		// Historical events still matter when no tokens are active.
		for (const [key, message] of Object.entries(warnings)) {
			await rerender({ report: { ...empty, [key]: Number.MAX_SAFE_INTEGER } });
			expect(screen.getByText('9,007,199,254,740,991')).toBeVisible();
			expectStatus(status, message, true);
		}
	});

	it('isolates numbers and strips controls, bidi marks, line separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u0085\u2066\u034f' + n + '\u202e\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const counts = screen.getByRole('region').querySelectorAll('dd bdi[dir="auto"]');
		expect(Array.from(counts, node => node.textContent)).toEqual(['1234', '12', '5', '2']);
	});

	it.each(Object.keys(report))('rejects an inherited or throwing %s without disclosing the error', async key => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, key);
		const { rerender, container } = render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expectUnavailable(status);

		const read = vi.fn(() => { throw new Error('private'); });
		const throwing = Object.defineProperty({ ...report }, key, { get: read });
		await rerender({ report });
		expect(screen.getByRole('button')).toBeVisible();
		await rerender({ report: throwing });
		expect(read).toHaveBeenCalledTimes(1);
		expectUnavailable(status);
		expect(container.innerHTML).not.toContain('private');
	});

	it.each(['epochMismatchDenials', 'criticalEventRevocations', 'staleEventRefusals'])(
		'never falls back to the prototype if an earlier getter removes %s', key => {
			const fallback = vi.fn(() => 17);
			const input = { ...report };
			Object.setPrototypeOf(input, Object.defineProperty({}, key, { get: fallback }));
			const remove = vi.fn(() => {
				Reflect.deleteProperty(input, key);
				return 1;
			});
			Object.defineProperty(input, 'activeTokens', { get: remove });
			render(Panel, { props: { report: input, onRefresh: vi.fn() } });
			expect(remove).toHaveBeenCalledTimes(1);
			expect(fallback).not.toHaveBeenCalled();
			expectUnavailable(screen.getByRole('status'));
		}
	);

	it.each([
		null, {}, Object.assign([], report), { ...report, activeTokens: '1' },
		{ ...report, epochMismatchDenials: NaN }, { ...report, criticalEventRevocations: Infinity },
		{ ...report, staleEventRefusals: -1 }, { ...report, activeTokens: 0.5 },
		{ ...report, epochMismatchDenials: Number.MAX_SAFE_INTEGER + 1 },
		{ ...report, criticalEventRevocations: null }, { ...report, staleEventRefusals: false }
	].map(value => ({ value })))('withdraws all data and actions for invalid report %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		await rerender({ report: value as ContinuousAccessEvalReport | null });
		expectUnavailable(status);
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expectStatus(status, allWarnings, true);
		expect(screen.getByRole('button')).toBeVisible();
		expect(screen.getByText('1,234')).toBeVisible();
	});

	it('localizes counts and formal retry guidance in place after a synchronous failure', async () => {
		const onRefresh = () => { throw new Error('private'); };
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expect(region.innerHTML).not.toContain('private');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Aktive Token');
		expect(region).toHaveTextContent('1.234');
		expect(button).toHaveAccessibleName('Zählerstände aktualisieren');
		expectStatus(status, 'Der Zugriff wurde wegen abweichender Token-Epochen verweigert. ' +
			'Kritische Ereignisse führten zum Widerruf von Token. Veraltete Ereignisse wurden abgelehnt. ' +
			'Die Zählerstände konnten nicht aktualisiert werden. Versuchen Sie es erneut.', true);
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('活跃令牌数');
		expect(region).toHaveTextContent('1,234');
		expect(button).toHaveAccessibleName('刷新统计数据');
		expect(button).toHaveFocus();
		expectStatus(status, '部分访问请求因令牌版本不匹配而被拒绝。关键事件触发了令牌撤销。已拒绝过期事件。无法刷新统计数据。请您重试。', true);
		await rerender({ report: null });
		expectStatus(status, '暂时无法获取 CAE 统计数据。请您稍后再试。', true);
	});
});

describe('CAE refresh', () => {
	it('announces a refresh failure even when all counts are zero', async () => {
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce('private');
		const { container } = render(Panel, { props: { report: empty, onRefresh } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expectStatus(status, quiet + ' ' + failed, true);
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expect(container.innerHTML).not.toContain('private');
		await fireEvent.click(button);
		expectStatus(status, quiet + ' Refresh requested.', false);
		expect(container.innerHTML).not.toContain('private');
	});

	it('prevents duplicate requests without dropping focus or hiding warnings, redacts failures and allows retry', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(pending.promise).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		const status = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button).toHaveAttribute('aria-describedby', status.id);
		const icon = button.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		button.focus();
		button.click();
		button.click();
		await tick();
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).not.toBeDisabled();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(status, allWarnings + ' Refreshing counts…', true);
		expect(screen.getByRole('status')).toBe(status);
		const spinner = button.querySelector('.sj-spinner--16');
		expect(spinner?.parentElement).toHaveAttribute('aria-hidden', 'true');
		expect(spinner).toHaveAttribute('aria-label', 'Refreshing counts…');
		expect(button).toHaveAccessibleName('Refresh counts');
		pending.reject(new Error('private'));
		await waitFor(() => expectStatus(status, allWarnings + ' ' + failed, true));
		expect(container.innerHTML).not.toContain('private');
		expect(button.querySelector('.sj-spinner--16')).toBeNull();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		expectStatus(status, allWarnings + ' Refresh requested.', true);
		expect(button).toHaveFocus();
	});

	it('retires pending feedback when the parent replaces the report', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { report, onRefresh: () => pending.promise } });
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		await rerender({ report: empty });
		pending.reject(new Error('stale'));
		await expect(pending.promise).rejects.toThrow('stale');
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-busy', 'false');
		expectStatus(screen.getByRole('status'), quiet, false);
	});

	it.each(['resolve', 'reject'] as const)('ignores a stale %s after the original callback returns', async settle => {
		const stale = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const original = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(current.promise);
		const callback = fromStore(writable<() => Promise<void>>(original));
		render(Panel, { props: { report, get onRefresh() { return callback.current; } } });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		callback.current = () => Promise.resolve();
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'false');
		callback.current = original;
		await tick();
		await fireEvent.click(button);
		stale[settle]();
		await Promise.allSettled([stale.promise]);
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus(screen.getByRole('status'), allWarnings + ' Refreshing counts…', true);
		current.resolve();
		await waitFor(() => expectStatus(screen.getByRole('status'), allWarnings + ' Refresh requested.', true));
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the focused panel', async change => {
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

describe('CAE panel styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.cae-panel :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps labels and provides a 44 by 44 target on coarse pointers and narrow screens', () => {
		expect(style('.cae-spinner')?.display).toBe('inline-flex');
		expect(style('.cae-panel')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.cae-panel')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			minHeight: 'var(--control-height)', paddingBlock: 'var(--space-1)',
			height: 'auto', maxWidth: '100%', whiteSpace: 'normal'
		});
		const spacing = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../../theme/spacing.css'), 'utf8');
		expect(spacing).toMatch(/--touch-target-min:\s*44px;/);
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves the disabled border at rest, on hover and while pressed in both color modes', () => {
		const hover = '.cae-panel :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(button, normal)?.borderColor).toBe('var(--text-caption)');
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.cae-panel :global(button.sj-btn[aria-disabled="true"])')).toMatchObject({ cursor: 'wait' });
		for (const state of ['', ':hover', ':active']) {
			const selector = '.cae-panel :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)',
				color: 'var(--text-secondary)', opacity: '1'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
		}
	});

	it('shows keyboard and programmatic focus and preserves status contrast in forced colors', () => {
		for (const selector of ['h2:focus', '.cae-panel :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)?.outline).toMatch(/^var\(--space-0-5\) solid Highlight$/i);
			expect(style(selector, forced)?.outlineOffset).toBe('var(--space-0-5)');
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		for (const selector of ['.cae-panel', button]) {
			expect(style(selector, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
			expect(style(selector, forced)?.boxShadow).toBe('none');
		}
		expect(style('p', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.cae-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
