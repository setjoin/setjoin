import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type DkimAlignScoreReport } from './DkimAlignScorePanel.svelte';
import source from './DkimAlignScorePanel.svelte?raw';

const report: DkimAlignScoreReport = {
	strictAlignedPasses: 2048, relaxedAlignedPasses: 17, weakKeyDowngrades: 3,
	unalignedDowngrades: 2, signatureCapDenials: 1
};
const empty: DkimAlignScoreReport = {
	strictAlignedPasses: -0, relaxedAlignedPasses: -0, weakKeyDowngrades: -0,
	unalignedDowngrades: -0, signatureCapDenials: -0
};
const weak = 'Weak keys lowered alignment scores.';
const unaligned = 'Unaligned signatures lowered alignment scores.';
const limit = 'The signature limit was exceeded and checks were denied.';
const warnings = [weak, unaligned, limit].join(' ');
const clear = 'No downgrades or denials recorded.';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
	setLocale('en');
});

function values() {
	return screen.getAllByRole('definition').map(dd => dd.textContent);
}

function expectStatus(text: string, warning: boolean) {
	const status = screen.getByRole('status');
	expect(status.textContent?.trim()).toBe(text);
	const dot = status.querySelector('.status-dot');
	expect(dot).toHaveAttribute('aria-hidden', 'true');
	expect(dot?.classList.contains('warning')).toBe(warning);
}

function expectUnavailable() {
	expectStatus('DKIM alignment counts are unavailable. Please try again later.', true);
	expect(screen.queryByRole('term')).toBeNull();
	expect(screen.queryByRole('definition')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
}

describe('DKIM alignment scores', () => {
	it('pairs all five counts with their labels and announces every warning together', () => {
		render(Panel, { props: { report } });
		const panel = screen.getByRole('region', { name: 'DKIM alignment scores' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Strict alignment passes', 'Relaxed alignment passes', 'Downgrades for weak keys',
			'Downgrades for unaligned signatures', 'Denials for exceeding the signature limit'
		]);
		expect(values()).toEqual(['2,048', '17', '3', '2', '1']);
		expectStatus(warnings, true);
	});

	it('distinguishes no events from passes and normalizes negative zero', async () => {
		const { rerender } = render(Panel, { props: { report: empty } });
		expectStatus('No DKIM scoring events recorded.', false);
		expect(values()).toEqual(['0', '0', '0', '0', '0']);
		await rerender({ report: { ...empty, strictAlignedPasses: Number.MAX_SAFE_INTEGER } });
		expectStatus(clear, false);
		expect(values()[0]).toBe('9,007,199,254,740,991');
		await rerender({ report: { ...empty, relaxedAlignedPasses: 1 } });
		expectStatus(clear, false);
	});

	it.each([
		['weakKeyDowngrades', weak],
		['unalignedDowngrades', unaligned],
		['signatureCapDenials', limit]
	])('announces %s independently', (field, warning) => {
		render(Panel, { props: { report: { ...empty, [field]: 1 } } });
		expectStatus(warning, true);
	});

	it('isolates formatted values and strips controls, bidi marks, separators and grapheme joiners', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u034f\u0000\u0085\u202e' + n + '\u2028\u2029\u2069\u034f'
		);
		render(Panel, { props: { report } });
		const numbers = screen.getByRole('region').querySelectorAll('bdi[dir="auto"]');
		expect(Array.from(numbers, node => node.textContent)).toEqual(['2048', '17', '3', '2', '1']);
	});
});

describe('Report validation', () => {
	it.each(Object.keys(report))('requires an own %s value', field => {
		const inherited = { ...report };
		Object.setPrototypeOf(inherited, report);
		Reflect.deleteProperty(inherited, field);
		render(Panel, { props: { report: inherited, onRefresh: vi.fn() } });
		expectUnavailable();
	});

	it('rejects a prototype fallback when an earlier getter deletes a later field', () => {
		const fallback = vi.fn(() => report.signatureCapDenials);
		const input = { ...report };
		Object.setPrototypeOf(input, { get signatureCapDenials() { return fallback(); } });
		const read = vi.fn(() => {
			Reflect.deleteProperty(input, 'signatureCapDenials');
			return report.strictAlignedPasses;
		});
		Object.defineProperty(input, 'strictAlignedPasses', { get: read });
		render(Panel, { props: { report: input, onRefresh: vi.fn() } });
		expect(read).toHaveBeenCalledOnce();
		expect(fallback).not.toHaveBeenCalled();
		expectUnavailable();
	});

	it('clears the previous snapshot when a required getter throws', async () => {
		const { rerender, container } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const unreadable = Object.defineProperty({ ...report }, 'unalignedDowngrades', {
			get() { throw new Error('private-error'); }
		});
		await rerender({ report: unreadable });
		expectUnavailable();
		expect(container.innerHTML).not.toContain('private-error');
	});

	it.each([
		null, {}, Object.assign([], report), { ...report, strictAlignedPasses: -1 },
		{ ...report, relaxedAlignedPasses: 0.5 }, { ...report, weakKeyDowngrades: NaN },
		{ ...report, unalignedDowngrades: Infinity }, { ...report, signatureCapDenials: '1' },
		{ ...report, weakKeyDowngrades: 3n }, { ...report, unalignedDowngrades: null },
		{ ...report, signatureCapDenials: Number.MAX_SAFE_INTEGER + 1 }
	].map(value => ({ value })))('withdraws data and actions for malformed report %#', async ({ value }) => {
		const { rerender } = render(Panel, { props: { report, onRefresh: vi.fn() } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		await rerender({ report: value as DkimAlignScoreReport | null });
		expect(screen.getByRole('status')).toBe(status);
		expectUnavailable();
		await rerender({ report });
		expect(screen.getByRole('status')).toBe(status);
		expect(screen.getByText('2,048')).toBeVisible();
	});
});

describe('Scoped refresh', () => {
	it('reads only aggregate numbers once, invokes refresh without a receiver or data and hides errors', async () => {
		const sensitive = vi.fn(() => 'private-data');
		const read = vi.fn(() => report.strictAlignedPasses);
		const input = {
			...report, get strictAlignedPasses() { return read(); },
			get domain() { return sensitive(); }, get selector() { return sensitive(); },
			get messageId() { return sensitive(); }, get senderEmail() { return sensitive(); }
		};
		const onRefresh = vi.fn().mockRejectedValueOnce(new Error('private-error')).mockResolvedValueOnce(undefined);
		const { container } = render(Panel, { props: { report: input, onRefresh } });
		const button = screen.getByRole('button', { name: 'Refresh counts' });
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledExactlyOnceWith();
		expect(onRefresh.mock.contexts[0]).toBeUndefined();
		expectStatus('Could not refresh the counts. Please try again. ' + warnings, true);
		expect(container.innerHTML).not.toContain('private-');
		await fireEvent.click(button);
		expectStatus('Refresh requested. ' + warnings, true);
		expect(sensitive).not.toHaveBeenCalled();
		expect(read).toHaveBeenCalledOnce();
	});

	it('announces a failed refresh even when there are no scoring warnings', async () => {
		const onRefresh = () => { throw new Error('hidden'); };
		const { rerender } = render(Panel, { props: { report: { ...empty, strictAlignedPasses: 2048 }, onRefresh } });
		const panel = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		expectStatus('Could not refresh the counts. Please try again. ' + clear, true);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(values()[0]).toBe('2.048');
		expect(button).toHaveAccessibleName('Zahlen aktualisieren');
		expectStatus('Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut. ' +
			'Keine Abwertungen oder Ablehnungen erfasst.', true);
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(values()[0]).toBe('2,048');
		expect(button).toHaveAccessibleName('刷新统计');
		expect(button).toHaveFocus();
		expectStatus('无法刷新统计数据。请您重试。暂无降分或拒绝检查的记录。', true);
		await rerender({ report });
		expectStatus('密钥过弱导致对齐评分降低。签名未对齐导致对齐评分降低。签名数量超过上限，检查已被拒绝。', true);
		await rerender({ report: null });
		expectStatus('暂时无法获取 DKIM 对齐统计数据。请您稍后再试。', true);
		expect(screen.getByRole('status')).toBe(status);
	});

	it('preserves focus, rejects repeat clicks and ignores a late failure after report replacement', async () => {
		const pending = Promise.withResolvers<void>();
		const onRefresh = vi.fn(() => pending.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		const button = screen.getByRole('button');
		const status = screen.getByRole('status');
		button.focus();
		button.click();
		button.click();
		await tick();
		expect(onRefresh).toHaveBeenCalledTimes(1);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button.querySelector('[aria-hidden="true"] .sj-spinner--16')).toBeInTheDocument();
		expect(screen.getByRole('status')).toBe(status);
		expectStatus('Refreshing counts… ' + warnings, true);
		await rerender({ report: { ...empty, relaxedAlignedPasses: 12 } });
		pending.reject(new Error('stale'));
		await Promise.allSettled([pending.promise]);
		await tick();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveAttribute('aria-busy', 'false');
		expect(button.querySelector('.sj-spinner')).toBeNull();
		expectStatus(clear, false);
		expect(screen.getByText('12')).toBeVisible();
	});

	it('ignores an earlier completion after the same callback is reinstated', async () => {
		const stale = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		const onRefresh = vi.fn().mockReturnValueOnce(stale.promise).mockReturnValueOnce(next.promise);
		const { rerender } = render(Panel, { props: { report, onRefresh } });
		await fireEvent.click(screen.getByRole('button'));
		await rerender({ onRefresh: undefined });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ onRefresh });
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(onRefresh).toHaveBeenCalledTimes(2);
		stale.resolve();
		await stale.promise;
		await tick();
		expect(button).toHaveAttribute('aria-busy', 'true');
		expectStatus('Refreshing counts… ' + warnings, true);
		next.resolve();
		await next.promise;
		await tick();
		expectStatus('Refresh requested. ' + warnings, true);
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal only in the owning panel', async change => {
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

describe('DKIM alignment score styles', () => {
	const sheet = new CSSStyleSheet();
	sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
	const media = Array.from(sheet.cssRules).filter(rule => rule instanceof CSSMediaRule);
	const button = '.dkim-align-score :global(button.sj-btn)';
	const normal = '(forced-colors: none)';
	const forced = '(forced-colors: active)';

	function style(selector: string, condition?: string) {
		const rules = condition ? media.find(rule => rule.conditionText === condition)?.cssRules : sheet.cssRules;
		return Array.from(rules ?? []).filter(rule => rule instanceof CSSStyleRule)
			.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
	}

	it('wraps long labels and keeps the spinner inline and touch targets at least 44 by 44', () => {
		expect(style('.dkim-align-score')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style('.refresh-icon')?.display).toBe('inline-flex');
		expect(style(button)).toMatchObject({ minHeight: 'var(--control-height)', height: 'auto', maxWidth: '100%', whiteSpace: 'normal' });
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
	});

	it('preserves disabled contrast on hover and press in both color modes', () => {
		const hover = '.dkim-align-score :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		expect(style(hover, normal)?.borderColor).toBe('var(--text-primary)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('.dkim-align-score :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const selector = `.dkim-align-score :global(button.sj-btn[aria-disabled="true"]${state})`;
			expect(style(selector, normal)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(selector, normal)?.opacity).toBe('1');
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});

	it('keeps keyboard and programmatic focus visible with system colors', () => {
		for (const selector of ['h2:focus', '.dkim-align-score :global(button.sj-btn:focus-visible)']) {
			expect(style(selector, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(selector, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style('.status-dot', forced)?.border).toMatch(/^1px solid CanvasText$/i);
	});
});
