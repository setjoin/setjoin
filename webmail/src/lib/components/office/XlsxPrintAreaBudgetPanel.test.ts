import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import XlsxPrintAreaBudgetPanel, { type XlsxPrintAreaBudgetReport } from './XlsxPrintAreaBudgetPanel.svelte';
import source from './XlsxPrintAreaBudgetPanel.svelte?raw';

const report = {
	pageCount: 4, pageLimit: 4, renderedCells: 12_000, cellLimit: 12_000,
	repeatRows: 2, repeatColumns: 1, refusedExternalSheets: 0
} satisfies XlsxPrintAreaBudgetReport;

function setup(input: XlsxPrintAreaBudgetReport | null = report) {
	const onRecheck = vi.fn<() => void | Promise<void>>();
	return { ...render(XlsxPrintAreaBudgetPanel, { report: input, onRecheck }), onRecheck };
}

function deferred() {
	let resolve!: () => void;
	let reject!: () => void;
	const promise = new Promise<void>((done, fail) => {
		resolve = done;
		reject = () => fail(new Error('private formula'));
	});
	return { promise, resolve, reject };
}

afterEach(() => setLocale('en'));

describe('XlsxPrintAreaBudgetPanel', () => {
	it('uses inclusive limits and distinguishes expanded grid positions from non-empty cells', () => {
		const input = { ...report, printedCells: 9 };
		render(XlsxPrintAreaBudgetPanel, { report: input });
		const region = screen.getByRole('region', { name: 'Excel print area for PDF' });
		expect(region).toHaveAttribute('lang', 'en');
		const panel = within(region);
		const status = panel.getByRole('status');
		expect(status).toHaveTextContent('The print area is within the PDF limits.');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(panel.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Pages', 'Cells across all pages', 'Repeated rows per page', 'Repeated columns per page'
		]);
		expect(panel.getAllByRole('definition').map(value => value.textContent)).toEqual([
			'4 (Limit 4)', '12,000 (Limit 12,000)', '2 (Limit 256)', '1 (Limit 64)'
		]);
		expect(region).toHaveTextContent('hidden and blank cells and repeated headers');
		expect(panel.queryByRole('alert')).toBeNull();
		expect(panel.queryByRole('button')).toBeNull();
	});

	it('accepts the preflight ceilings and counts the intersection of repeated rows and columns once', () => {
		setup({
			...report, pageCount: 1, pageLimit: 10_000, renderedCells: 16_384, cellLimit: 1_000_000,
			repeatRows: 256, repeatColumns: 64
		});
		expect(screen.getByRole('status')).toHaveTextContent('within the PDF limits');
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it.each([
		[{ pageCount: 5 }, 'Too many pages.'],
		[{ renderedCells: 12_001 }, 'Too many cells.'],
		[{ repeatRows: 257 }, 'Please reduce the number of repeated rows or columns'],
		[{ repeatColumns: 65 }, 'Please reduce the number of repeated rows or columns'],
		[{ refusedExternalSheets: 3 }, 'External sheets refused 3']
	] as const)('blocks independently for %o and describes the refusal on the action', (change, message) => {
		setup({ ...report, ...change });
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('PDF export blocked.');
		expect(within(alert).getByRole('listitem')).toHaveTextContent(message);
		expect(screen.getByRole('button')).toHaveAccessibleDescription(expect.stringContaining(message));
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
	});

	it('keeps every refusal, including a refusal before layout, and clears stale findings', async () => {
		const { rerender } = setup({ ...report, pageCount: 5, renderedCells: 12_001, refusedExternalSheets: 2 });
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('listitem')).toHaveLength(3);
		await rerender({ report: { ...report, pageCount: 0, renderedCells: 0, refusedExternalSheets: 1 } });
		expect(screen.getByRole('listitem')).toHaveTextContent('External sheets refused 1');
		expect(status).toBeEmptyDOMElement();
		await rerender({ report: { ...report, pageCount: 1, renderedCells: 1, repeatRows: 0, repeatColumns: 0 } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('within the PDF limits');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('button')).not.toHaveAttribute('aria-describedby');
	});

	it('only renders isolated numbers and never echoes cell data, formulas or external targets', () => {
		const input = {
			...report, refusedExternalSheets: 1,
			cellValue: 'private\u0000<img src=x>', formula: '=SUM(A2:A5)',
			sheetName: '\u202eexternal\u2066.xlsx', diagnostic: '\u2028secret\u2029'
		};
		const { container } = setup(input);
		expect(container.innerHTML).not.toMatch(/private|<img|SUM|\.xlsx|secret|[\p{Cf}\u2028\u2029]/u);
		const numbers = container.querySelectorAll('bdi');
		expect(numbers).toHaveLength(9);
		for (const number of numbers) {
			expect(number).toHaveAttribute('dir', 'auto');
			expect(number.textContent).toMatch(/^[\d,]+$/);
		}
	});

	it.each([
		['missing', null],
		['partial', { pageCount: 1 }],
		['zero page limit', { ...report, pageLimit: 0 }],
		['zero cell limit', { ...report, cellLimit: 0 }],
		['inflated page limit', { ...report, pageLimit: 10_001 }],
		['inflated cell limit', { ...report, cellLimit: 1_000_001 }],
		['negative zero', { ...report, repeatRows: -0 }],
		['negative', { ...report, refusedExternalSheets: -1 }],
		['fractional', { ...report, repeatColumns: 1.5 }],
		['nonfinite', { ...report, renderedCells: Infinity }],
		['unsafe', { ...report, pageCount: Number.MAX_SAFE_INTEGER + 1 }],
		['text', { ...report, refusedExternalSheets: '0\u202eprivate' }],
		['missing pages', { ...report, pageCount: 0 }],
		['incomplete expansion', { ...report, renderedCells: 0 }],
		['impossible band counts', { ...report, repeatColumns: 3, renderedCells: 23 }],
		['out-of-range rows', { ...report, repeatRows: 1_048_577, refusedExternalSheets: 1 }],
		['out-of-range columns', { ...report, repeatColumns: 16_385, refusedExternalSheets: 1 }]
	] as const)('fails closed for a %s report', (_, input) => {
		const { container, onRecheck } = setup(input as unknown as XlsxPrintAreaBudgetReport | null);
		expect(screen.getByRole('alert')).toHaveTextContent('Print area check unavailable.');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
		expect(onRecheck).not.toHaveBeenCalled();
	});

	it('keeps focus while pending, suppresses duplicate checks and enables retry after failure', async () => {
		const { container, onRecheck } = setup();
		const check = deferred();
		onRecheck.mockReturnValueOnce(check.promise);
		const action = screen.getByRole('button', { name: 'Check print area again' });
		const status = screen.getByRole('status');
		expect(action).toHaveAttribute('type', 'button');
		expect(action.querySelector('svg')).toHaveAttribute('width', '16');
		action.focus();
		await fireEvent.click(action);
		await fireEvent.click(action);
		expect(onRecheck).toHaveBeenCalledExactlyOnceWith();
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-disabled', 'true');
		expect(action).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Checking the print area…');
		check.reject();
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not check the print area.');
		expect(container.innerHTML).not.toContain('private');
		expect(status).toBeEmptyDOMElement();
		expect(action).toHaveFocus();
		await fireEvent.click(action);
		expect(onRecheck).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('within the PDF limits');
	});

	it('fences pending work across report and callback replacements even with identical counts', async () => {
		const { rerender, onRecheck } = setup();
		const first = deferred();
		const second = deferred();
		const replacement = vi.fn(() => second.promise);
		onRecheck.mockReturnValueOnce(first.promise);
		const action = screen.getByRole('button');
		action.focus();
		await fireEvent.click(action);
		await rerender({ onRecheck: replacement });
		await fireEvent.click(action);
		expect(replacement).toHaveBeenCalledOnce();
		first.resolve();
		await tick();
		expect(action).toHaveAttribute('aria-busy', 'true');
		await rerender({ report: { ...report } });
		second.reject();
		await tick();
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-busy', 'false');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('within the PDF limits');
	});

	it('returns focus before removing the action and preserves the live region through null', async () => {
		const { rerender, onRecheck } = setup();
		const check = deferred();
		onRecheck.mockReturnValueOnce(check.promise);
		const action = screen.getByRole('button');
		const status = screen.getByRole('status');
		action.focus();
		await fireEvent.click(action);
		await rerender({ report: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toBeEmptyDOMElement();
		await rerender({ report });
		check.reject();
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		screen.getByRole('button').focus();
		await rerender({ onRecheck: undefined });
		expect(screen.getByRole('heading')).toHaveFocus();
	});

	it('leaves focus and alerts scoped to their own panel', async () => {
		const first = setup({ ...report, refusedExternalSheets: 2 });
		setup({ ...report, pageCount: 7 });
		const second = screen.getAllByRole('button')[1];
		second.focus();
		expect(second).toHaveAccessibleDescription(/Too many pages/);
		await first.rerender({ report: null });
		expect(second).toHaveFocus();
	});

	it('updates formal Chinese and German copy and number formatting in place', async () => {
		const { rerender } = setup({ ...report, pageCount: 5, refusedExternalSheets: 2 });
		const action = screen.getByRole('button');
		const region = screen.getByRole('region');
		action.focus();
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('alert')).toHaveTextContent('请您缩小打印区域');
		expect(screen.getByRole('alert')).toHaveTextContent('已拒绝的外部工作表数 2');
		expect(action).toHaveAccessibleName('重新检查打印区域');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('alert')).toHaveTextContent('Verkleinern Sie den Druckbereich');
		expect(screen.getByRole('alert')).toHaveTextContent('Abgelehnte externe Tabellenblätter 2');
		expect(screen.getAllByRole('definition')[1]).toHaveTextContent('12.000 (Grenzwert 12.000)');
		expect(action).toHaveAccessibleName('Druckbereich erneut prüfen');
		expect(action).toHaveFocus();
		await rerender({ report: null });
		expect(screen.getByRole('alert')).toHaveTextContent('Warten Sie vor dem Export');
	});

	it('keeps wrapping, touch targets, disabled hover and focus rules in the component stylesheet', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, condition?: string, property?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === condition);
			return Array.from(condition ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector)
					&& (!property || rule.style.getPropertyValue(property)))?.style;
		}
		const button = '.print-budget :global(button.sj-btn)';
		const hover = '.print-budget :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		const disabledHover = '.print-budget :global(button.sj-btn[aria-disabled="true"]:hover)';
		const forced = '(forced-colors: active)';
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', maxWidth: '100%'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style(button)?.borderColor).toBe('var(--border-hover)');
		expect(style(hover)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style(disabledHover)?.background).toBe('var(--surface-disabled)');
		expect(style(disabledHover)?.borderColor).toBe('var(--border-disabled)');
		expect(style(disabledHover, forced)?.color).toMatch(/^GrayText$/i);
		expect(style(disabledHover, forced)?.borderColor).toMatch(/^GrayText$/i);
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style(button, forced)?.boxShadow).toBe('none');
		for (const [dot, token] of [
			['[role="alert"] p::before', 'var(--danger-solid)'],
			['p[role="alert"]::before', 'var(--warning-solid)'],
			['[role="status"]:not(:empty)::before', 'var(--info-solid)']
		]) {
			expect(style(dot)?.verticalAlign).toBe('middle');
			expect(style(dot, undefined, 'background')?.background).toBe(token);
			expect(style(dot, forced)?.border).toMatch(/^1px solid CanvasText$/i);
		}
		for (const focus of ['h2:focus', '.print-budget :global(button.sj-btn:focus-visible)']) {
			expect(style(focus)).toBeUndefined();
			expect(style(focus, '(forced-colors: none)')).toMatchObject({
				outline: 'none', boxShadow: 'var(--focus-ring)'
			});
			expect(style(focus, forced)).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
	});
});
