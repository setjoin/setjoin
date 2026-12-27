import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import XlsxPivotCachePanel, { type XlsxPivotCacheReport } from './XlsxPivotCachePanel.svelte';
import source from './XlsxPivotCachePanel.svelte?raw';

const empty = {
	maxFieldsPerCache: 0, maxItemsPerField: 0, maxSourceCellsPerCache: 0,
	refusedExternalCount: 0, refusedOlapCount: 0, refusedOdbcCount: 0
} satisfies XlsxPivotCacheReport;
const full = { ...empty, maxFieldsPerCache: 128, maxItemsPerField: 32_768, maxSourceCellsPerCache: 500_000 };
const blocked = { ...full, refusedExternalCount: 2, refusedOlapCount: 1, refusedOdbcCount: 3 };

function setup(report: XlsxPivotCacheReport | null = blocked) {
	const onReview = vi.fn<() => void | Promise<void>>();
	return { ...render(XlsxPivotCachePanel, { report, onReview }), onReview };
}

const status = () => screen.getByRole('status');
const action = () => screen.getByRole('button');

afterEach(() => setLocale('en'));

describe('XlsxPivotCachePanel', () => {
	it('shows inclusive per-cache and per-field limits outside the persistent live region', async () => {
		const { rerender } = setup(null);
		const panel = screen.getByRole('region', { name: 'Pivot cache limits' });
		expect(panel).toHaveAttribute('lang', 'en');
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveAttribute('aria-atomic', 'true');
		expect(live).toHaveTextContent('could not be checked');
		expect(panel.querySelector('dl')).toBeNull();
		await rerender({ report: empty });
		expect(live).toHaveTextContent('No pivot caches found');
		await rerender({ report: full });
		expect(status()).toBe(live);
		expect(live).toHaveTextContent('within limits');
		expect(live.querySelector('dl')).toBeNull();
		expect(panel.querySelector('dl')).toHaveAccessibleName('Highest count / limit');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Fields per cache', 'Distinct items per field', 'Source cells per cache'
		]);
		expect(screen.getAllByRole('definition').map(dd => dd.textContent?.trim())).toEqual([
			'128 / 128', '32,768 / 32,768', '500,000 / 500,000'
		]);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['maxFieldsPerCache', 129, '129 / 128'],
		['maxItemsPerField', 32_769, '32,769 / 32,768'],
		['maxSourceCellsPerCache', 500_001, '500,001 / 500,000']
	] as const)('marks only the exceeded %s budget and preserves the measured count', (key, value, ratio) => {
		const { container } = setup({ ...full, [key]: value });
		expect(screen.getByRole('alert')).toHaveTextContent('Limit exceeded');
		expect(container.querySelectorAll('dd strong')).toHaveLength(1);
		expect(screen.getByText(ratio).closest('dd')).toHaveTextContent('Limit exceeded');
		expect(action()).toBeEnabled();
	});

	it.each([
		['refusedExternalCount', 'Blocked external sources'],
		['refusedOlapCount', 'Blocked OLAP sources'],
		['refusedOdbcCount', 'Blocked ODBC sources']
	] as const)('reports %s even when no internal cache could be measured', (key, label) => {
		setup({ ...empty, [key]: 4 });
		expect(status()).toHaveTextContent('issues found');
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent(label + ' 4');
		expect(alert).toHaveTextContent('Please use a range or table in this workbook.');
		expect(alert).not.toHaveTextContent('Limit exceeded');
		expect(action()).toHaveAccessibleDescription(label + ' 4 Please use a range or table in this workbook.');
	});

	it('shows simultaneous refusals and overruns without exposing cell contents or source details', async () => {
		const extra = {
			...blocked, maxFieldsPerCache: 130, rawCells: ['<img src=x>', 'private value'],
			formula: '=PRIVATE()', connection: 'private source', name: '\u0000\u0085\u061c\u200f\u2028\u2029\u202e\u2066'
		};
		const { container, onReview } = setup(extra);
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('Limit exceeded');
		expect(alert).toHaveTextContent('Blocked external sources 2');
		expect(alert).toHaveTextContent('Blocked OLAP sources 1');
		expect(alert).toHaveTextContent('Blocked ODBC sources 3');
		expect(container.innerHTML).not.toMatch(/private|img|[\p{Cf}\p{Zl}\p{Zp}]/iu);
		expect(container.querySelectorAll('bdi[dir="auto"]')).toHaveLength(6);
		expect(container.querySelector('a, img')).toBeNull();
		expect(action()).toHaveAttribute('type', 'button');
		expect(action()).toHaveAccessibleName('Review issues');
		expect(onReview).not.toHaveBeenCalled();
		await fireEvent.click(action());
		expect(onReview).toHaveBeenCalledExactlyOnceWith();
	});

	it('strips controls, bidi marks and line separators from localized numbers', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		const formatter = vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(value: number) => '\u2066\u0000\u0085\u061c' + value + '\u2028\u2029\u202e\u2069'
		);
		try {
			const { container } = setup();
			expect(container.querySelector('dl bdi[dir="auto"]')?.textContent).toBe('128 / 128');
			expect(screen.getByRole('alert').querySelector('bdi[dir="auto"]')?.textContent).toBe('2');
		} finally {
			formatter.mockRestore();
		}
	});

	it.each(Object.keys(blocked))('rejects an inherited %s without showing partial results', field => {
		const report = { ...blocked };
		Object.setPrototypeOf(report, blocked);
		Reflect.deleteProperty(report, field);
		const { container } = setup(report);
		expect(status()).toHaveTextContent('could not be checked');
		expect(container.querySelector('dl, button')).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it.each([
		['missing report', null],
		['array with report fields', Object.assign([], blocked)],
		['missing source evidence', { ...full, refusedOlapCount: undefined }],
		['negative count', { ...full, refusedExternalCount: -1 }],
		['negative zero', { ...full, refusedOdbcCount: -0 }],
		['fraction', { ...full, maxFieldsPerCache: 1.5 }],
		['non-finite peak', { ...full, maxItemsPerField: Infinity }],
		['unsafe count', { ...full, maxSourceCellsPerCache: 2 ** 53 }],
		['text', { ...full, maxFieldsPerCache: '1\u202e\u2028\u2029private' }],
		['more items than cells', { ...full, maxSourceCellsPerCache: 1 }],
		['cells without fields', { ...full, maxFieldsPerCache: 0 }],
		['cells without items', { ...full, maxItemsPerField: 0 }]
	] as const)('fails closed without partial results for %s', (_, input) => {
		const { container } = setup(input as unknown as XlsxPivotCacheReport | null);
		expect(status()).toHaveTextContent('could not be checked');
		expect(container).not.toHaveTextContent(/private|within limits|No pivot caches/);
		expect(container.querySelector('dl, button')).toBeNull();
	});

	it('moves focus before disabling or removing the action and leaves other panels alone', async () => {
		const { rerender, onReview } = setup();
		const heading = screen.getByRole('heading');
		action().focus();
		await rerender({ onReview: undefined });
		expect(heading).toHaveFocus();
		expect(action()).toBeDisabled();
		await fireEvent.click(action());
		expect(onReview).not.toHaveBeenCalled();
		await rerender({ onReview });
		action().focus();
		await rerender({ report: full });
		expect(heading).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ report: blocked });
		setup();
		const other = screen.getAllByRole('button')[1];
		other.focus();
		await rerender({ report: null });
		expect(other).toHaveFocus();
	});

	it('keeps focus while pending, suppresses repeat activation and permits retry after a safe error', async () => {
		const { onReview, container } = setup();
		let fail!: () => void;
		const request = new Promise<void>((_, reject) => {
			fail = () => reject(new Error('private source'));
		});
		onReview.mockReturnValueOnce(request);
		const button = action();
		button.focus();
		await fireEvent.click(button);
		await fireEvent.click(button);
		expect(onReview).toHaveBeenCalledTimes(1);
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(status()).toHaveTextContent('Opening review');
		fail();
		await expect(request).rejects.toThrow('private source');
		await tick();
		expect(status()).toHaveTextContent('Please try again');
		expect(container).not.toHaveTextContent('private');
		expect(button).toHaveFocus();
		await fireEvent.click(button);
		expect(onReview).toHaveBeenCalledTimes(2);
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(status()).toHaveTextContent('issues found');
	});

	it.each(['report', 'callback'] as const)('fences pending work when the %s changes', async (kind) => {
		const { rerender, onReview } = setup();
		let fail!: () => void;
		const first = new Promise<void>((_, reject) => { fail = () => reject(new Error('stale')); });
		onReview.mockReturnValueOnce(first);
		action().focus();
		await fireEvent.click(action());
		const next = kind === 'callback' ? vi.fn<() => Promise<void>>() : onReview;
		if (kind === 'callback') await rerender({ onReview: next });
		else await rerender({ report: { ...blocked, refusedOlapCount: 7 } });
		expect(action()).toHaveFocus();
		expect(action()).toHaveAttribute('aria-busy', 'false');
		let finish!: () => void;
		const second = new Promise<void>(resolve => { finish = resolve; });
		next.mockReturnValueOnce(second);
		await fireEvent.click(action());
		fail();
		await expect(first).rejects.toThrow('stale');
		await tick();
		expect(status()).toHaveTextContent('Opening review');
		expect(action()).toHaveAttribute('aria-busy', 'true');
		finish();
		await second;
		await tick();
		expect(status()).toHaveTextContent('issues found');
		expect(action()).toHaveFocus();
		await rerender({ report: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(status()).toHaveTextContent('could not be checked');
	});

	it('switches formal copy and localized numbers in place', async () => {
		setup();
		const panel = screen.getByRole('region');
		const button = action();
		button.focus();
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('alert')).toHaveTextContent('请您使用当前工作簿');
		expect(button).toHaveAccessibleName('查看问题');
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('alert')).toHaveTextContent('Verwenden Sie');
		expect(panel).toHaveTextContent('32.768 / 32.768');
		expect(button).toHaveAccessibleName('Probleme prüfen');
		expect(button).toHaveFocus();
		setLocale('en');
		await tick();
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.getByRole('alert')).toHaveTextContent('Please use a range or table in this workbook.');
		expect(button).toHaveAccessibleName('Review issues');
		expect(button).toHaveFocus();
	});

	it('preserves wrapping, touch targets, disabled hover and focus contrast in the CSSOM', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, condition?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === condition);
			return Array.from(condition ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
		}
		const target = '.pivot-cache :global(button.sj-btn)';
		const normal = '(forced-colors: none)';
		const forced = '(forced-colors: active)';
		expect(style('.pivot-cache')?.minWidth).toMatch(/^0(px)?$/);
		expect(style('.pivot-cache')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(target)).toMatchObject({
			paddingBlock: 'var(--space-1)', height: 'auto', whiteSpace: 'normal', maxWidth: '100%'
		});
		expect(style(target, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		for (const selector of ['h2:focus', '.pivot-cache :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({
				outline: 'none', boxShadow: 'var(--focus-ring)'
			});
			expect(style(selector, forced)).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
		expect(style(target, forced)?.borderColor).toMatch(/^ButtonBorder$/i);
		expect(style('.pivot-alert', forced)?.color).toMatch(/^CanvasText$/i);
		expect(style('.pivot-alert p:first-child::before')?.verticalAlign).toBe('middle');
		expect(style('.pivot-alert p:first-child::before', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		for (const state of ['', ':hover', ':active']) {
			const selector = '.pivot-cache :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(selector)).toBeUndefined();
			expect(style(selector, normal)).toMatchObject({
				cursor: 'not-allowed', opacity: '0.5', color: '',
				background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			expect(style(selector, forced)?.background).toMatch(/^ButtonFace$/i);
			expect(style(selector, forced)?.opacity).toBe('1');
			expect(style(selector, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
	});
});
