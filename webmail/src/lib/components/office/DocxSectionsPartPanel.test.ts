import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DocxSectionsPartPanel, { type DocxSectionsPartReport } from './DocxSectionsPartPanel.svelte';
import source from './DocxSectionsPartPanel.svelte?raw';

const noBreaks = { nextPage: 0, continuous: 0, evenPage: 0, oddPage: 0, nextColumn: 0 };
const report = {
	sectPrCount: 16,
	breaks: { nextPage: 1, continuous: 2, evenPage: 3, oddPage: 4, nextColumn: 5 },
	maxColumns: 3, columnLimit: 3, marginViolations: 0, pageDimensionViolations: 0,
	headerRefs: 48, footerRefs: 12
} satisfies DocxSectionsPartReport;

function setup(input: DocxSectionsPartReport | null = report) {
	const onRecheck = vi.fn<() => void | Promise<void>>();
	return { ...render(DocxSectionsPartPanel, { report: input, onRecheck }), onRecheck };
}

afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('DocxSectionsPartPanel', () => {
	it('separates the final properties from all five break types and accepts the inclusive budget', () => {
		render(DocxSectionsPartPanel, { report });
		const region = screen.getByRole('region', { name: 'Word sections' });
		expect(region).toHaveAttribute('lang', 'en');
		const panel = within(region);
		const status = panel.getByRole('status');
		expect(status).toHaveTextContent('All sections are within the layout limits.');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('dl')).toBeNull();
		expect(panel.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Section properties (w:sectPr)', 'Section breaks', 'Next page', 'Continuous',
			'Even page', 'Odd page', 'Next column', 'Most columns in a section',
			'Column limit', 'Header references', 'Footer references'
		]);
		expect(panel.getAllByRole('definition').map(dd => dd.textContent)).toEqual([
			'16', '15', '1', '2', '3', '4', '5', '3', '3', '48', '12'
		]);
		expect(panel.queryByRole('alert')).toBeNull();
		expect(panel.queryByRole('button')).toBeNull();
	});

	it('accepts an implicit final section and distinguishes empty properties from unavailable data', async () => {
		const { rerender } = setup({
			...report, sectPrCount: 15, headerRefs: 45, maxColumns: 45, columnLimit: 45
		});
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('within the layout limits');
		await rerender({ report: {
			...report, sectPrCount: -0, breaks: noBreaks, maxColumns: -0, headerRefs: -0, footerRefs: 0
		} });
		expect(status).toHaveTextContent('No explicit section properties found.');
		expect(screen.getAllByRole('definition').map(dd => dd.textContent)).toEqual(['0', '0', '0', '3', '0', '0']);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it.each([
		[{ maxColumns: 4 }, 'The number of columns exceeds the limit.'],
		[{ marginViolations: 2 }, 'Sections with out-of-bounds margins 2'],
		[{ pageDimensionViolations: 1 }, 'Sections with invalid page width or height 1']
	] as const)('announces each violation independently for %o', (change, message) => {
		setup({ ...report, ...change });
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('Some sections exceed the layout limits. Please keep the document read-only.');
		expect(within(alert).getByRole('listitem')).toHaveTextContent(message);
		expect(screen.getByRole('button')).toHaveAccessibleDescription(expect.stringContaining(message));
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
	});

	it('shows concurrent violations, strips formatter controls and never renders document text or IDs', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		const format = new Intl.NumberFormat('en').format;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u202e\u0000\u034f' + format(n) + '\u0085\u2028\u2029\u2069\u034f');
		const input = {
			...report, maxColumns: 46, columnLimit: 45, marginViolations: 16, pageDimensionViolations: 16,
			documentText: 'secret<img src=x>', headerId: 'rIdPrivate', footerId: 'private-footer',
			breaks: { ...report.breaks, private: 'hidden text' }
		};
		const { container } = setup(input);
		expect(screen.getAllByRole('listitem')).toHaveLength(3);
		expect(container.innerHTML).not.toMatch(/secret|private|hidden text|<img/i);
		const numbers = container.querySelectorAll('bdi');
		expect(numbers).toHaveLength(13);
		for (const number of numbers) {
			expect(number).toHaveAttribute('dir', 'auto');
			expect(number.textContent).toMatch(/^\d+$/);
		}
	});

	it.each([
		['missing', null],
		['partial', { sectPrCount: 1 }],
		['array', Object.assign([], report)],
		['inherited counts', Object.setPrototypeOf({}, report)],
		['missing breaks', { ...report, breaks: null }],
		['array of breaks', { ...report, breaks: Object.assign([], report.breaks) }],
		['inherited breaks', { ...report, breaks: Object.setPrototypeOf({}, report.breaks) }],
		['partial breaks', { ...report, breaks: { nextPage: 15 } }],
		['negative', { ...report, marginViolations: -1 }],
		['fractional', { ...report, maxColumns: 2.5 }],
		['nonfinite', { ...report, footerRefs: Infinity }],
		['unsafe', { ...report, sectPrCount: Number.MAX_SAFE_INTEGER + 1 }],
		['invalid budget', { ...report, columnLimit: 0 }],
		['inflated budget', { ...report, columnLimit: 46 }],
		['missing column count', { ...report, maxColumns: 0 }],
		['text in a count', { ...report, headerRefs: '1\u202eprivate' }],
		['invalid break', { ...report, breaks: { ...report.breaks, oddPage: NaN } }],
		['excess breaks', { ...report, breaks: { ...report.breaks, nextColumn: 7 } }],
		['multiple final properties', { ...report, sectPrCount: 17 }],
		['too many header slots', { ...report, headerRefs: 49 }],
		['too many footer slots', { ...report, footerRefs: 49 }],
		['impossible margins', { ...report, marginViolations: 17 }],
		['impossible dimensions', { ...report, pageDimensionViolations: 17 }]
	] as const)('fails closed for %s', (_, input) => {
		const { container, onRecheck } = setup(input as unknown as DocxSectionsPartReport | null);
		expect(screen.getByRole('alert')).toHaveTextContent('The section report is unavailable.');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
		expect(onRecheck).not.toHaveBeenCalled();
	});

	it('keeps focus, rejects duplicate clicks and allows retry without disclosing errors', async () => {
		const { container, onRecheck } = setup();
		const check = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(check.promise);
		const status = screen.getByRole('status');
		const action = screen.getByRole('button', { name: 'Check sections again' });
		expect(action).toHaveAttribute('type', 'button');
		const icon = action.querySelector('svg');
		expect(icon).toHaveAttribute('width', '16');
		expect(icon).toHaveAttribute('height', '16');
		expect(icon).toHaveAttribute('aria-hidden', 'true');
		action.focus();
		await fireEvent.click(action);
		await fireEvent.click(action);
		expect(onRecheck).toHaveBeenCalledExactlyOnceWith();
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-busy', 'true');
		expect(action).toHaveAttribute('aria-disabled', 'true');
		expect(status).toHaveTextContent('Checking sections…');
		check.reject(new Error('private document ID'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not check the sections. Please try again.');
		expect(action).toHaveAccessibleDescription('Could not check the sections. Please try again.');
		expect(status).toBeEmptyDOMElement();
		expect(container.innerHTML).not.toContain('private');
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-disabled', 'false');
		await fireEvent.click(action);
		expect(onRecheck).toHaveBeenCalledTimes(2);
		expect(action).toHaveAttribute('aria-busy', 'false');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(status).toHaveTextContent('within the layout limits');
		expect(action).toHaveAccessibleDescription('All sections are within the layout limits.');
	});

	it('keeps the original findings in the retry description after a synchronous failure', async () => {
		const { onRecheck } = setup({ ...report, pageDimensionViolations: 2 });
		onRecheck.mockImplementationOnce(() => { throw new Error('private'); });
		const action = screen.getByRole('button');
		await fireEvent.click(action);
		expect(action).toHaveAccessibleDescription(/invalid page width or height 2.*Please try again\./);
		expect(action).toHaveAttribute('aria-busy', 'false');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
	});

	it('fences pending checks across callback and report replacements with identical counts', async () => {
		const { rerender, onRecheck } = setup();
		const old = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(old.promise);
		const replacement = vi.fn(() => current.promise);
		const action = screen.getByRole('button');
		action.focus();
		await fireEvent.click(action);
		await rerender({ onRecheck: replacement });
		expect(action).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(action);
		old.resolve();
		await tick();
		expect(replacement).toHaveBeenCalledExactlyOnceWith();
		expect(action).toHaveAttribute('aria-busy', 'true');
		await rerender({ report: { ...report } });
		current.reject(new Error('superseded'));
		await tick();
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-busy', 'false');
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('within the layout limits');
	});

	it('blurs the connected action into its heading before either prop removes it', async () => {
		const { rerender, onRecheck } = setup();
		const status = screen.getByRole('status');
		const heading = screen.getByRole('heading', { level: 2 });
		const pending = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(pending.promise);
		for (const change of [{ report: null }, { onRecheck: undefined }]) {
			const action = screen.getByRole('button');
			const blur = vi.fn();
			action.addEventListener('blur', event => blur(action.isConnected, event.relatedTarget));
			action.focus();
			await fireEvent.click(action);
			await rerender(change);
			expect(blur).toHaveBeenCalledExactlyOnceWith(true, heading);
			expect(heading).toHaveFocus();
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.getByRole('status')).toBe(status);
			await rerender({ report, onRecheck });
		}
		pending.reject();
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(status).toHaveTextContent('within the layout limits');
	});

	it('scopes issue descriptions, focus and status updates to each instance', async () => {
		const first = setup({ ...report, marginViolations: 2 });
		setup({ ...report, maxColumns: 4 });
		const [one, two] = screen.getAllByRole('button');
		expect(one).toHaveAccessibleDescription(/out-of-bounds margins 2/);
		expect(two).toHaveAccessibleDescription(/number of columns exceeds/);
		two.focus();
		await first.rerender({ report: null });
		expect(two).toHaveFocus();
		expect(two).toHaveAccessibleDescription(/number of columns exceeds/);
	});

	it('changes language, sentence spacing and number formatting without replacing the action', async () => {
		const { rerender } = setup({
			...report, sectPrCount: 1234, breaks: { ...noBreaks, nextPage: 1233 }, marginViolations: 1
		});
		const region = screen.getByRole('region');
		const action = screen.getByRole('button');
		action.focus();
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('alert')).toHaveTextContent('部分节的布局超出限制。请您以只读方式查看文档。');
		expect(action).toHaveAccessibleName('重新检查分节');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('alert')).toHaveTextContent('Layoutgrenzen. Öffnen Sie das Dokument nur schreibgeschützt.');
		expect(screen.getByText('1.234')).toHaveAttribute('dir', 'auto');
		expect(action).toHaveAccessibleName('Abschnitte erneut prüfen');
		expect(action).toHaveFocus();
		await rerender({ report: null });
		expect(screen.getByRole('alert')).toHaveTextContent('Der Abschnittsbericht ist nicht verfügbar.');
	});

	it('preserves wrapping, touch targets, pending states and focus in both color modes', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, condition?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === condition);
			return Array.from(condition ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll("'", '"').split(/,\s*/).includes(selector))?.style;
		}
		const button = '.sections-part :global(button.sj-btn)';
		const hover = '.sections-part :global(button.sj-btn:hover:not([aria-disabled="true"]))';
		const normal = '(forced-colors: none)';
		const forced = '(forced-colors: active)';
		expect(style('.sections-part')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.sections-part')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', borderColor: 'var(--border-hover)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style(hover)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style('.sections-part :global(button.sj-btn[aria-disabled="true"])')?.cursor).toBe('wait');
		for (const state of ['', ':hover', ':active']) {
			const disabled = '.sections-part :global(button.sj-btn[aria-disabled="true"]' + state + ')';
			expect(style(disabled, normal)).toMatchObject({
				opacity: '', background: 'var(--surface-disabled)',
				borderColor: 'var(--border-active)', color: 'var(--text-secondary)'
			});
			expect(style(disabled, forced)).toMatchObject({
				opacity: '1', background: expect.stringMatching(/^ButtonFace$/i),
				color: expect.stringMatching(/^GrayText$/i), borderColor: expect.stringMatching(/^GrayText$/i)
			});
		}
		for (const dot of ['[role="alert"] p::before', 'p[role="alert"]::before', '[role="status"]:not(:empty)::before']) {
			expect(style(dot)?.verticalAlign).toBe('middle');
			expect(style(dot, forced)?.border).toMatch(/^1px solid CanvasText$/i);
		}
		for (const focus of ['h2:focus', '.sections-part :global(button.sj-btn:focus-visible)']) {
			expect(style(focus)).toBeUndefined();
			expect(style(focus, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(focus, forced)).toMatchObject({
				outline: 'var(--space-0-5) solid Highlight', outlineOffset: 'var(--space-0-5)', boxShadow: 'none'
			});
		}
	});
});
