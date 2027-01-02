import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DocxTableSafetyPanel, { type DocxTableSafetyReport } from './DocxTableSafetyPanel.svelte';
import source from './DocxTableSafetyPanel.svelte?raw';

const report = {
	maxNestingDepth: 4, depthLimit: 4, maxGridSpan: 8, spanLimit: 8,
	gridCells: 1234, mergedCells: 37, refusedVMerge: 0, refusedGridSpan: 0
} satisfies DocxTableSafetyReport;

function setup(input: DocxTableSafetyReport | null = report) {
	const onRecheck = vi.fn<() => void | Promise<void>>();
	return { ...render(DocxTableSafetyPanel, { report: input, onRecheck }), onRecheck };
}

afterEach(() => setLocale('en'));

describe('DocxTableSafetyPanel', () => {
	it('shows aggregate grid counts and treats both limits as inclusive', () => {
		render(DocxTableSafetyPanel, { report });
		const panel = within(screen.getByRole('region', { name: 'Word table safety' }));
		expect(panel.getByRole('status')).toHaveTextContent('The check found no table issues.');
		expect(panel.queryByRole('alert')).toBeNull();
		expect(panel.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Maximum nesting depth', 'Maximum column span', 'Grid cells', 'Merged cells'
		]);
		expect(panel.getAllByRole('definition').map(value => value.textContent)).toEqual([
			'4 (Limit 4)', '8 (Limit 8)', '1,234', '37'
		]);
		expect(panel.queryByRole('button')).toBeNull();
	});

	it.each([
		[{ maxNestingDepth: 5 }, 'Table nesting exceeds the depth limit.'],
		[{ maxGridSpan: 9 }, 'A cell spans more columns than allowed.'],
		[{ refusedVMerge: 3 }, 'Invalid vertical merges refused (vMerge) 3'],
		[{ refusedGridSpan: 2 }, 'Invalid column spans refused (gridSpan) 2']
	] as const)('reports each refusal independently for %o', (change, message) => {
		setup({ ...report, ...change });
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('Keep the document read-only.');
		expect(within(alert).getByRole('listitem')).toHaveTextContent(message);
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expect(screen.getByRole('button')).toHaveAccessibleDescription(expect.stringContaining(message));
	});

	it('preserves all findings even when refusal prevented grid expansion, then clears them for no tables', async () => {
		const { rerender } = setup({
			...report, maxNestingDepth: 5, maxGridSpan: 9, gridCells: 0, mergedCells: 0,
			refusedVMerge: 2, refusedGridSpan: 1
		});
		const status = screen.getByRole('status');
		expect(screen.getAllByRole('listitem')).toHaveLength(4);
		await rerender({ report: { ...report, maxNestingDepth: 0, maxGridSpan: 0, gridCells: 0, mergedCells: 0 } });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('No tables found.');
	});

	it('accepts a wide merge and a second region that exactly fill the grid', () => {
		setup({ ...report, maxNestingDepth: 1, gridCells: 10, mergedCells: 2 });
		expect(screen.getByRole('status')).toHaveTextContent('The check found no table issues.');
	});

	it('only renders isolated numbers and never copies document content or diagnostics into the DOM', () => {
		const input = {
			...report, refusedVMerge: 1, refusedGridSpan: 2,
			documentName: 'private.docx', cellText: '\u202eprivate\u0000<img src=x>',
			diagnostic: '<w:t>confidential</w:t>'
		};
		const { container } = setup(input);
		expect(container.innerHTML).not.toMatch(/private|confidential|<img|[\p{Cf}\p{Zl}\p{Zp}]/u);
		const values = container.querySelectorAll('bdi');
		expect(values).toHaveLength(8);
		for (const value of values) {
			expect(value).toHaveAttribute('dir', 'auto');
			expect(value.textContent).toMatch(/^[\d,]+$/);
		}
	});

	it.each([
		['missing', null],
		['partial', { maxGridSpan: 1 }],
		['inherited counters', Object.create(report) as DocxTableSafetyReport],
		['negative', { ...report, refusedVMerge: -1 }],
		['fractional', { ...report, maxNestingDepth: 1.2 }],
		['nonfinite', { ...report, spanLimit: Infinity }],
		['out-of-range integer', { ...report, gridCells: Number.MAX_SAFE_INTEGER + 1 }],
		['invalid limit', { ...report, depthLimit: 0 }],
		['text in a count', { ...report, refusedGridSpan: '0\u202eprivate' }],
		['impossible merge count', { ...report, mergedCells: 618 }],
		['wide span without a merge', { ...report, mergedCells: 0 }],
		['insufficient slots for both merges', { ...report, maxNestingDepth: 1, gridCells: 9, mergedCells: 2 }],
		['missing depth', { ...report, maxNestingDepth: 0 }],
		['missing span', { ...report, maxGridSpan: 0 }],
		['incomplete grid', { ...report, gridCells: 4, mergedCells: 0 }]
	] as const)('fails closed for a %s report', (_, input) => {
		const { container, onRecheck } = setup(input as unknown as DocxTableSafetyReport | null);
		expect(screen.getByRole('alert')).toHaveTextContent('Table safety report unavailable.');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
		expect(onRecheck).not.toHaveBeenCalled();
	});

	it('guards duplicate checks, retains focus and allows retry without exposing callback errors', async () => {
		const { onRecheck, container } = setup();
		let fail!: () => void;
		onRecheck.mockReturnValueOnce(new Promise<void>((_, reject) => {
			fail = () => reject(new Error('private cell text'));
		}));
		const action = screen.getByRole('button', { name: 'Check tables again' });
		const status = screen.getByRole('status');
		expect(action).toHaveAttribute('type', 'button');
		action.focus();
		await fireEvent.click(action);
		await fireEvent.click(action);
		expect(onRecheck).toHaveBeenCalledExactlyOnceWith();
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-disabled', 'true');
		expect(action).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Checking tables…');
		fail();
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not check the tables again.');
		expect(container.innerHTML).not.toContain('private');
		expect(action).toHaveFocus();
		await fireEvent.click(action);
		expect(onRecheck).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toBe(status);
	});

	it('keeps a replacement check pending when the previous callback fails on the same report', async () => {
		const { rerender, onRecheck } = setup();
		const previous = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(previous.promise);
		const replacement = vi.fn(() => current.promise);
		const action = screen.getByRole('button');
		const status = screen.getByRole('status');
		action.focus();
		await fireEvent.click(action);
		expect(action).toHaveAttribute('aria-busy', 'true');
		await rerender({ onRecheck: replacement });
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(action);
		previous.reject(new Error('superseded'));
		await expect(previous.promise).rejects.toThrow('superseded');
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(status).toHaveTextContent('Checking tables…');
		expect(action).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(action);
		expect(onRecheck).toHaveBeenCalledExactlyOnceWith();
		expect(replacement).toHaveBeenCalledExactlyOnceWith();
		current.resolve();
		await waitFor(() => expect(status).toHaveTextContent('The check found no table issues.'));
		expect(action).toHaveAttribute('aria-disabled', 'false');
		expect(action).toHaveFocus();
	});

	it('moves focus before removing an action and ignores late failures from an unavailable report', async () => {
		const { rerender, onRecheck } = setup();
		let fail!: () => void;
		onRecheck.mockReturnValueOnce(new Promise<void>((_, reject) => { fail = () => reject(); }));
		const action = screen.getByRole('button');
		action.focus();
		await fireEvent.click(action);
		await rerender({ report: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
		await rerender({ report });
		fail();
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('The check found no table issues.');
		screen.getByRole('button').focus();
		await rerender({ onRecheck: undefined });
		expect(screen.getByRole('heading')).toHaveFocus();
	});

	it('switches formal Chinese and German copy and number formatting without remounting', async () => {
		const { rerender } = setup({ ...report, refusedVMerge: 2, maxGridSpan: 9 });
		const action = screen.getByRole('button');
		action.focus();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('请您以只读方式查看文档');
		expect(screen.getByRole('alert')).toHaveTextContent('单元格跨列数超出上限');
		expect(action).toHaveAccessibleName('重新检查表格');
		setLocale('de');
		await tick();
		expect(action).toHaveFocus();
		expect(action).toHaveAccessibleName('Tabellen erneut prüfen');
		expect(screen.getByRole('alert')).toHaveTextContent('Öffnen Sie das Dokument nur schreibgeschützt.');
		expect(screen.getByText('1.234')).toHaveAttribute('dir', 'auto');
		await rerender({ report: null });
		expect(screen.getByRole('alert')).toHaveTextContent('Der Prüfbericht ist nicht verfügbar.');
	});

	it('leaves focus in another panel when the report is withdrawn', async () => {
		const first = setup();
		setup();
		const second = screen.getAllByRole('button')[1];
		second.focus();
		await first.rerender({ report: null });
		expect(second).toHaveFocus();
	});

	it('keeps the button wrapping, touch sized and visibly focused in both color modes', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, condition?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === condition);
			return Array.from(condition ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(/,\s*/).includes(selector))?.style;
		}
		const button = '.docx-table-safety :global(button.sj-btn)';
		const focus = '.docx-table-safety :global(button.sj-btn:focus-visible)';
		const hover = '.docx-table-safety :global(button.sj-btn[aria-disabled="true"]:hover)';
		expect(style('[role="alert"]')?.color).toBe('var(--danger-fg)');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style(hover, '(forced-colors: none)')?.background).toBe('var(--surface-card)');
		expect(style(hover, '(forced-colors: active)')?.borderColor).toMatch(/^GrayText$/i);
		expect(style(focus)).toBeUndefined();
		expect(style(focus, '(forced-colors: none)')).toMatchObject({
			outline: 'none', boxShadow: 'var(--focus-ring)'
		});
		expect(style(focus, '(forced-colors: active)')).toMatchObject({
			outline: '2px solid Highlight', boxShadow: 'none'
		});
	});
});
