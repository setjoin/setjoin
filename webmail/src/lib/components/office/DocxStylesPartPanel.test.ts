import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DocxStylesPartPanel, { type DocxStylesPartReport } from './DocxStylesPartPanel.svelte';
import source from './DocxStylesPartPanel.svelte?raw';

const report = {
	styleCount: 4096, styleLimit: 4096, maxInheritanceDepth: 32, depthLimit: 32,
	refusedBasedOnCycles: 0, refusedNextCycles: 0, refusedLinkCycles: 0, duplicateIds: 0
} satisfies DocxStylesPartReport;

function setup(input: DocxStylesPartReport | null = report) {
	const onRecheck = vi.fn<() => void | Promise<void>>();
	return { ...render(DocxStylesPartPanel, { report: input, onRecheck }), onRecheck };
}

afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('DocxStylesPartPanel', () => {
	it('accepts both inclusive ceilings and distinguishes an empty part from a missing report', async () => {
		const { rerender } = render(DocxStylesPartPanel, { report });
		const panel = screen.getByRole('region', { name: 'Word styles (styles.xml)' });
		expect(panel).toHaveAttribute('lang', 'en');
		const live = within(panel).getByRole('status');
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveAttribute('aria-atomic', 'true');
		expect(live).toHaveTextContent(/^The style check found no issues\.$/);
		expect(live.querySelector('dl')).toBeNull();
		expect(screen.getAllByRole('term').map(node => node.textContent)).toEqual([
			'Styles', 'Maximum inheritance depth', 'Duplicate style IDs'
		]);
		const values = screen.getAllByRole('definition');
		expect(values[0]).toHaveTextContent('4,096 (Limit 4,096)');
		expect(values[1]).toHaveTextContent('32 (Limit 32)');
		expect(values[2]).toHaveTextContent(/^0$/);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();

		await rerender({ report: { ...report, styleCount: -0, maxInheritanceDepth: -0, duplicateIds: -0 } });
		expect(live).toHaveTextContent('No styles found.');
		expect(panel.textContent).not.toContain('-0');
		await rerender({ report: null });
		expect(screen.getByRole('status')).toBe(live);
		expect(live).toBeEmptyDOMElement();
		expect(screen.getByRole('alert')).toHaveTextContent('The style report is unavailable. Please keep the document read-only.');
		expect(screen.queryByRole('definition')).toBeNull();
	});

	it.each([
		[{ styleCount: 4097 }, 'The style count exceeds the limit.'],
		[{ maxInheritanceDepth: 33 }, 'The inheritance chain is too deep.'],
		[{ refusedBasedOnCycles: 1 }, 'Refused cycles (basedOn) 1'],
		[{ refusedNextCycles: 2 }, 'Refused cycles (next) 2'],
		[{ refusedLinkCycles: 3 }, 'Refused cycles (link) 3'],
		[{ duplicateIds: 4 }, 'Each style needs a unique ID.']
	] as const)('blocks each finding independently for %o', (change, reason) => {
		setup({ ...report, ...change });
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('The style check failed. Please keep the document read-only.');
		expect(within(alert).getByRole('listitem')).toHaveTextContent(reason);
		expect(screen.getByRole('button')).toHaveAccessibleDescription(expect.stringContaining(reason));
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
	});

	it('keeps all findings and isolates every formatted count without exposing names, IDs or text', () => {
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		const format = new Intl.NumberFormat('en').format;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue((n: number) =>
			'\u0000\u061c\u200f\u202e\u2066' + format(n) + '\u0085\u2028\u2029\u2069\ufeff');
		const input = {
			...report, styleLimit: 3200, depthLimit: 16, refusedBasedOnCycles: 1234,
			refusedNextCycles: 2, refusedLinkCycles: 3, duplicateIds: 4,
			styleName: 'private', styleId: 'secret', documentText: '<img src=x>',
			get diagnostic() { throw new Error('Unexpected access to document content'); }
		};
		const { container } = setup(input);
		expect(screen.getAllByRole('listitem')).toHaveLength(6);
		expect(container.innerHTML).not.toMatch(/private|secret|<img|[\p{Cf}\p{Zl}\p{Zp}]/u);
		expect(Array.from(container.querySelectorAll('bdi[dir="auto"]'), node => node.textContent)).toEqual([
			'1,234', '2', '3', '4,096', '3,200', '32', '16', '4'
		]);
	});

	it('keeps a refusal visible if resolution stopped before measuring depth', () => {
		setup({ ...report, maxInheritanceDepth: 0, refusedLinkCycles: 1 });
		expect(screen.getByRole('alert')).toHaveTextContent('Refused cycles (link) 1');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
	});

	it.each(Object.keys(report))('requires %s on the report itself', key => {
		const input = { ...report };
		Object.setPrototypeOf(input, report);
		Reflect.deleteProperty(input, key);
		setup(input);
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('definition')).toBeNull();
	});

	it.each([
		['absent', null],
		['partial', { styleCount: 2 }],
		['array with fields', Object.assign([], report)],
		['negative', { ...report, duplicateIds: -1 }],
		['fractional', { ...report, maxInheritanceDepth: 1.1 }],
		['nonfinite', { ...report, refusedNextCycles: Infinity }],
		['unsafe', { ...report, styleCount: 2 ** 53 }],
		['non-numeric', { ...report, refusedLinkCycles: '0\u202eprivate' }],
		['zero count limit', { ...report, styleLimit: 0 }],
		['zero depth limit', { ...report, depthLimit: -0 }],
		['inflated count limit', { ...report, styleLimit: 4097 }],
		['inflated depth limit', { ...report, depthLimit: 33 }],
		['missing depth', { ...report, maxInheritanceDepth: 0 }],
		['impossible depth', { ...report, styleCount: 31 }],
		['cycles without styles', { ...report, styleCount: 0, maxInheritanceDepth: 0, refusedBasedOnCycles: 1 }],
		['no original IDs', { ...report, duplicateIds: report.styleCount }]
	] as const)('fails closed for %s', (_, input) => {
		const { container, onRecheck } = setup(input as unknown as DocxStylesPartReport | null);
		expect(screen.getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
		expect(onRecheck).not.toHaveBeenCalled();
	});

	it('guards repeat activation, keeps keyboard focus and permits retry without leaking errors', async () => {
		const { onRecheck, container } = setup();
		const request = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(request.promise);
		const button = screen.getByRole('button', { name: 'Check styles again' });
		const live = screen.getByRole('status');
		expect(button).toHaveAttribute('type', 'button');
		expect(button.querySelector('svg')).toHaveAttribute('width', '16');
		button.focus();
		await fireEvent.click(button);
		await fireEvent.click(button);
		expect(onRecheck).toHaveBeenCalledExactlyOnceWith();
		expect(button).toHaveFocus();
		expect(button).toHaveAttribute('aria-disabled', 'true');
		expect(button).toHaveAttribute('aria-busy', 'true');
		expect(button).toHaveAccessibleDescription('Checking styles…');
		expect(live).toHaveTextContent('Checking styles…');
		request.reject(new Error('private document text'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Please try again.');
		expect(button).toHaveAccessibleDescription(/Please try again/);
		expect(container.innerHTML).not.toContain('private');
		expect(live).toBeEmptyDOMElement();
		await fireEvent.click(button);
		expect(onRecheck).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('status')).toBe(live);
		expect(live).toHaveTextContent('The style check found no issues.');
		expect(button).toHaveAttribute('aria-disabled', 'false');
		expect(button).toHaveFocus();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it.each(['report', 'callback'])('fences pending checks when the %s changes', async changed => {
		const { rerender, onRecheck } = setup();
		const old = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
		const replacement = vi.fn(() => current.promise);
		const button = screen.getByRole('button');
		button.focus();
		await fireEvent.click(button);
		if (changed === 'report') await rerender({ report: { ...report } });
		else await rerender({ onRecheck: replacement });
		expect(button).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(button);
		expect(onRecheck).toHaveBeenCalledTimes(changed === 'report' ? 2 : 1);
		expect(replacement).toHaveBeenCalledTimes(changed === 'callback' ? 1 : 0);
		old.reject(new Error('superseded'));
		await expect(old.promise).rejects.toThrow('superseded');
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(button).toHaveAttribute('aria-busy', 'true');
		current.resolve();
		await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'false'));
		expect(button).toHaveFocus();
	});

	it.each(['report', 'callback'])('moves focus before disconnect on %s withdrawal', async changed => {
		const { rerender, onRecheck } = setup();
		const request = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(request.promise);
		const button = screen.getByRole('button');
		const live = screen.getByRole('status');
		const heading = screen.getByRole('heading', { level: 2 });
		const connectedAtBlur: boolean[] = [];
		button.addEventListener('blur', () => connectedAtBlur.push(button.isConnected));
		button.focus();
		await fireEvent.click(button);
		if (changed === 'report') await rerender({ report: null });
		else await rerender({ onRecheck: undefined });
		expect(connectedAtBlur).toEqual([true]);
		expect(button.isConnected).toBe(false);
		expect(heading).toHaveFocus();
		await rerender({ report, onRecheck });
		request.reject(new Error('superseded'));
		await expect(request.promise).rejects.toThrow('superseded');
		await tick();
		expect(screen.getByRole('status')).toBe(live);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(heading).toHaveFocus();
	});

	it('scopes descriptions and focus recovery to the owning instance', async () => {
		const first = setup({ ...report, refusedLinkCycles: 1 });
		setup({ ...report, refusedNextCycles: 2 });
		const [one, two] = screen.getAllByRole('button');
		expect(one).toHaveAccessibleDescription(/Refused cycles \(link\) 1/);
		expect(two).toHaveAccessibleDescription(/Refused cycles \(next\) 2/);
		two.focus();
		await first.rerender({ report: null });
		expect(two).toHaveFocus();
	});

	it('updates formal copy, sentence spacing and numbers in place', async () => {
		setup({ ...report, refusedNextCycles: 1234 });
		const panel = screen.getByRole('region');
		const button = screen.getByRole('button');
		button.focus();
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('alert')).toHaveTextContent('样式未通过检查。请您以只读方式查看文档。');
		expect(button).toHaveAccessibleName('重新检查样式');
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('alert')).toHaveTextContent('fehlgeschlagen. Öffnen Sie das Dokument nur schreibgeschützt.');
		expect(screen.getByRole('alert')).toHaveTextContent('Abgelehnte Zirkelverweise (next) 1.234');
		expect(button).toHaveAccessibleName('Formatvorlagen erneut prüfen');
		expect(button).toHaveFocus();
	});

	it('keeps wrapping, touch, contrast, busy and focus rules in the component stylesheet', () => {
		const element = document.createElement('style');
		element.textContent = source.split('<style>')[1].split('</style>')[0];
		document.head.append(element);
		const rules = Array.from(element.sheet?.cssRules ?? []);
		element.remove();
		function style(selector: string, condition?: string) {
			const media = rules.find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === condition);
			return (condition ? Array.from(media?.cssRules ?? []) : rules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll('"', "'").split(/,\s*/).includes(selector))?.style;
		}
		const button = '.styles-part :global(button.sj-btn)';
		const hover = ".styles-part :global(button.sj-btn:hover:not([aria-disabled='true']))";
		const normal = '(forced-colors: none)';
		const forced = '(forced-colors: active)';
		expect(style('.styles-part')?.minWidth).toMatch(/^0(?:px)?$/);
		expect(style('.styles-part')?.gridTemplateColumns).toBe('minmax(0, 1fr)');
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)', borderColor: 'var(--border-hover)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style(hover, normal)?.borderColor).toBe('var(--border-active)');
		expect(style(hover, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		for (const dot of ["[role='alert'] p::before", "p[role='alert']::before", "[role='status']:not(:empty)::before"]) {
			expect(style(dot)?.verticalAlign).toBe('middle');
			expect(style(dot, forced)?.border).toMatch(/^1px solid CanvasText$/i);
		}
		for (const state of ['', ':hover', ':active']) {
			const disabled = ".styles-part :global(button.sj-btn[aria-disabled='true']" + state + ')';
			if (!state) expect(style(disabled)?.cursor).toBe('wait');
			expect(style(disabled, normal)).toMatchObject({
				opacity: '0.5', background: 'var(--surface-card)', borderColor: 'var(--border-default)'
			});
			expect(style(disabled, forced)?.opacity).toBe('1');
			expect(style(disabled, forced)?.color).toMatch(/^GrayText$/i);
			expect(style(disabled, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
		for (const focus of ['h2:focus', '.styles-part :global(button.sj-btn:focus-visible)']) {
			expect(style(focus)).toBeUndefined();
			expect(style(focus, normal)).toMatchObject({ outline: 'none', boxShadow: 'var(--focus-ring)' });
			expect(style(focus, forced)?.outline).toMatch(/^2px solid Highlight$/i);
			expect(style(focus, forced)).toMatchObject({ outlineOffset: '2px', boxShadow: 'none' });
		}
	});
});
