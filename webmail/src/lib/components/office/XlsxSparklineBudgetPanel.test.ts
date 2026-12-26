import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import XlsxSparklineBudgetPanel, { type XlsxSparklineBudgetSummary } from './XlsxSparklineBudgetPanel.svelte';
import source from './XlsxSparklineBudgetPanel.svelte?raw';

const group = { kind: 'Line', sparklineCount: 2, pointCount: 16_384, largestSparklinePoints: 10_000 } as const;
const summary = { groups: [group], refusedExternalFormulaCount: 3 } satisfies XlsxSparklineBudgetSummary;
const clean = { ...summary, refusedExternalFormulaCount: 0 };

function setup(input: XlsxSparklineBudgetSummary | null = summary) {
	const onReview = vi.fn<() => void | Promise<void>>();
	return { ...render(XlsxSparklineBudgetPanel, { summary: input, onReview }), onReview };
}

const action = () => screen.getByRole('button');
const status = () => screen.getByRole('status');
const heading = () => screen.getByRole('heading', { level: 2 });

afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('XlsxSparklineBudgetPanel', () => {
	it('keeps budgets per group and allows the exact limits, including empty ranges', () => {
		setup({
			...clean,
			groups: [
				group,
				{ kind: 'Column', sparklineCount: 64, pointCount: 32_768, largestSparklinePoints: 16_384 },
				{ kind: 'WinLoss', sparklineCount: 1, pointCount: 0, largestSparklinePoints: 0 }
			]
		});
		const panel = screen.getByRole('region', { name: 'Sparkline limits' });
		expect(panel).toHaveAttribute('lang', 'en');
		expect(status()).toHaveTextContent('Sparkline groups 3');
		expect(panel).toHaveTextContent('64 / 64');
		expect(panel).toHaveTextContent('16,384 / 16,384');
		expect(panel).toHaveTextContent('32,768 / 32,768');
		expect(panel).toHaveTextContent(/including blank cells/);
		const meters = screen.getAllByRole('meter');
		expect(meters.map(meter => meter.getAttribute('aria-valuetext'))).toEqual(['50%', '100%', '0%']);
		expect(meters[0]).toHaveAccessibleName('Group 1 · Line Group points');
		expect(meters[1]).toHaveAttribute('max', '32768');
		expect(meters[2]).toHaveAccessibleName('Group 3 · Win/loss Group points');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		[{ ...group, sparklineCount: 65 }, '65 / 64'],
		[{ ...group, sparklineCount: 4, pointCount: 32_769 }, '32,769 / 32,768'],
		[{ ...group, largestSparklinePoints: 16_385, pointCount: 16_385 }, '16,385 / 16,384']
	] as const)('identifies an overrun without hiding actual usage for %s', (over, fraction) => {
		setup({ ...clean, groups: [over] });
		expect(screen.getByRole('alert')).toHaveTextContent('Limit exceeded');
		expect(screen.getByText(fraction).closest('dd')).toHaveTextContent('Limit exceeded');
		expect(action()).toBeEnabled();
	});

	it('keeps both alerts and distinguishes one point over budget from a full group', () => {
		setup({ ...summary, groups: [{ ...group, sparklineCount: 4, pointCount: 32_769 }] });
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('Limit exceeded');
		expect(alert).toHaveTextContent('Blocked formulas with external workbook references 3');
		expect(screen.getByRole('meter')).toHaveAttribute('aria-valuetext', '100.003%');
		expect(screen.getByText('100.003%')).toBeVisible();
	});

	it('reports refused external formulas independently of groups and passes no data to review', async () => {
		const { onReview } = setup({ ...summary, groups: [] });
		expect(status()).toHaveTextContent('Sparkline groups 0');
		expect(screen.getByRole('alert')).toHaveTextContent('Blocked formulas with external workbook references 3');
		expect(screen.queryByRole('meter')).toBeNull();
		expect(action()).toHaveAccessibleName('Review issues');
		expect(action()).toHaveAttribute('type', 'button');
		expect(onReview).not.toHaveBeenCalled();
		await fireEvent.click(action());
		expect(onReview).toHaveBeenCalledExactlyOnceWith();
	});

	it('isolates known labels, strips controls and never reflects extra workbook fields', () => {
		const controls = '\u0000\u0085\u061c\u200f\u2028\u2029\u202e\u2066\u2069\ufeff';
		const input = {
			...summary, formula: '=[private.xlsx]Data!A1',
			groups: [{ ...group, kind: 'Li' + controls + 'ne', value: '<img src=x>', target: 'secret' }]
		};
		const { container } = setup(input as XlsxSparklineBudgetSummary);
		expect(screen.getByText('Line').tagName).toBe('BDI');
		expect(screen.getByText('Line')).toHaveAttribute('dir', 'auto');
		expect(container.innerHTML).not.toMatch(/private|Data!A1|img|secret|[\p{Cf}\p{Zl}\p{Zp}]/u);
		expect(screen.queryByRole('link')).toBeNull();
	});

	it('strips controls, format characters and separators from counts and meter text', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		const format = new Intl.NumberFormat('en').format;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u2066\u0000' + (n === 0.5 ? '50%' : format(n)) + '\u0085\u2028\u2029\u2069');
		setup();
		const values = screen.getByRole('region').querySelectorAll('bdi[dir="auto"]');
		expect(Array.from(values, node => node.textContent)).toEqual([
			'1', '3', 'Line', '2 / 64', '10,000 / 16,384', '16,384 / 32,768', '50%'
		]);
		expect(screen.getByRole('meter')).toHaveAttribute('aria-valuetext', '50%');
	});

	function inherited<T extends object>(record: T, field: string) {
		const input = { ...record };
		Object.setPrototypeOf(input, record);
		Reflect.deleteProperty(input, field);
		return input;
	}

	const sparseGroups = new Array<typeof group>(1);
	Object.setPrototypeOf(sparseGroups, summary.groups);
	it.each([
		['group entry', { ...summary, groups: sparseGroups }],
		...Object.keys(summary).map(field => [field, inherited(summary, field)] as const),
		...Object.keys(group).map(field => [field, { ...summary, groups: [group, inherited(group, field)] }] as const)
	] as const)('rejects inherited %s without showing partial results', (_, input) => {
		setup(input);
		expect(status()).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('meter')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['missing summary', null],
		['invalid refusals', { ...summary, refusedExternalFormulaCount: -1 }],
		['missing refusals', { groups: [group] }],
		['non-array', { ...summary, groups: 'Line' }],
		['oversized report', { ...summary, groups: Array.from({ length: 257 }, () => group) }],
		['unknown kind', { ...summary, groups: [group, { ...group, kind: '=PRIVATE()' }] }],
		['missing entry', { ...summary, groups: [group, null] }],
		['fraction', { ...summary, groups: [{ ...group, sparklineCount: 1.5 }] }],
		['nonfinite', { ...summary, groups: [{ ...group, pointCount: Infinity }] }],
		['unsafe count', { ...summary, groups: [{ ...group, sparklineCount: 2 ** 53 }] }],
		['points without sparklines', { ...summary, groups: [{ ...group, sparklineCount: 0 }] }],
		['impossible maximum', { ...summary, groups: [{ ...group, largestSparklinePoints: 1 }] }],
		['maximum above total', { ...summary, groups: [{ ...group, pointCount: 1 }] }]
	] as const)('fails closed for %s without partial results', (_, input) => {
		const { container } = setup(input as unknown as XlsxSparklineBudgetSummary | null);
		expect(status()).toHaveTextContent(/unavailable/);
		expect(container).not.toHaveTextContent(/PRIVATE|Blocked formulas|Group 1/);
		expect(screen.queryByRole('meter')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('preserves the live region and moves focus before disable or removal only when needed', async () => {
		const { rerender, onReview } = setup();
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		action().focus();
		await rerender({ onReview: undefined });
		expect(heading()).toHaveFocus();
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onReview).not.toHaveBeenCalled();
		await rerender({ onReview });
		action().focus();
		await rerender({ summary: clean });
		expect(heading()).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		heading().blur();
		await rerender({ summary: null });
		expect(heading()).not.toHaveFocus();
		expect(status()).toBe(live);
		expect(live).toHaveTextContent(/unavailable/);
	});

	it('guards repeat activation, permits retry and discards late errors from replaced summaries', async () => {
		const { onReview, rerender, container } = setup();
		let fail!: () => void;
		const first = new Promise<void>((_, reject) => { fail = () => reject(new Error('private detail')); });
		onReview.mockReturnValueOnce(first);
		action().focus();
		await fireEvent.click(action());
		expect(action()).toHaveFocus();
		expect(action()).toHaveAttribute('aria-disabled', 'true');
		expect(status()).toHaveTextContent('Opening review');
		await fireEvent.click(action());
		expect(onReview).toHaveBeenCalledTimes(1);
		fail();
		await expect(first).rejects.toThrow('private detail');
		await tick();
		expect(status()).toHaveTextContent('Please try again');
		expect(container).not.toHaveTextContent('private detail');
		const second = new Promise<void>((_, reject) => { fail = () => reject(new Error('late error')); });
		onReview.mockReturnValueOnce(second);
		await fireEvent.click(action());
		expect(onReview).toHaveBeenCalledTimes(2);
		await rerender({ summary: null });
		expect(heading()).toHaveFocus();
		await rerender({ summary: { ...summary, refusedExternalFormulaCount: 1 } });
		fail();
		await expect(second).rejects.toThrow('late error');
		await tick();
		expect(status()).not.toHaveTextContent(/try again|Opening/);
		expect(action()).toBeEnabled();
	});

	it('updates formal copy, accessible labels and numbers in place', async () => {
		setup();
		const panel = screen.getByRole('region');
		const button = action();
		button.focus();
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('alert')).toHaveTextContent('请您');
		expect(button).toHaveAccessibleName('查看问题');
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('alert')).toHaveTextContent('Verwenden Sie');
		expect(panel).toHaveTextContent('16.384 / 32.768');
		expect(button).toHaveAccessibleName('Probleme prüfen');
		expect(button).toHaveFocus();
	});

	it('preserves wrapping, touch targets, status contrast and both focus modes in the CSSOM', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, condition?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === condition);
			return Array.from(condition ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(/,\s*/).includes(selector))?.style;
		}
		const target = '.sparkline-budget :global(button.sj-btn)';
		const forced = '(forced-colors: active)';
		expect(style(target)).toMatchObject({
			paddingBlock: 'var(--space-1)', height: 'auto', whiteSpace: 'normal'
		});
		expect(style(target, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		for (const selector of ['h2:focus-visible', '.sparkline-budget :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, '(forced-colors: none)')).toMatchObject({
				outline: 'none', boxShadow: 'var(--focus-ring)'
			});
			expect(style(selector, forced)).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		expect(style(target, forced)?.borderColor).toMatch(/^ButtonBorder$/i);
		expect(style('.sparkline-alert', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.sparkline-alert p:first-child::before', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		for (const state of ['', ':hover', ':active']) {
			const selector = '.sparkline-budget :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector, '(forced-colors: none)')).toMatchObject({
				cursor: 'not-allowed', opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			const disabled = style(selector, forced);
			expect(disabled?.color).toMatch(/^GrayText$/i);
			expect(disabled?.borderColor).toMatch(/^GrayText$/i);
			expect(disabled?.opacity).toBe('1');
		}
	});
});
