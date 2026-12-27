import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DocxCommentAnchorPanel, { type DocxCommentAnchorReport } from './DocxCommentAnchorPanel.svelte';
import source from './DocxCommentAnchorPanel.svelte?raw';

const report = {
	commentCount: 4, rootCount: 2, maxThreadDepth: 3,
	rangeStarts: 2, rangeEnds: 2, matchedRanges: 2,
	references: 4, matchedReferences: 4, refusedOrphans: 0
} satisfies DocxCommentAnchorReport;

const empty = {
	commentCount: 0, rootCount: 0, maxThreadDepth: 0,
	rangeStarts: 0, rangeEnds: 0, matchedRanges: 0,
	references: 0, matchedReferences: 0, refusedOrphans: 0
} satisfies DocxCommentAnchorReport;

function setup(input: DocxCommentAnchorReport | null = report) {
	const onRecheck = vi.fn<() => void | Promise<void>>();
	return { ...render(DocxCommentAnchorPanel, { report: input, onRecheck }), onRecheck };
}

afterEach(() => {
	vi.restoreAllMocks();
	setLocale('en');
});

describe('DocxCommentAnchorPanel', () => {
	it('expects one range per root and a separate reference for every reply', () => {
		render(DocxCommentAnchorPanel, { report });
		const region = screen.getByRole('region', { name: 'Word comment anchors' });
		const panel = within(region);
		expect(region).toHaveAttribute('lang', 'en');
		const status = panel.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('All comment ranges and references match.');
		expect(status.querySelector('dl')).toBeNull();
		expect(panel.queryByRole('alert')).toBeNull();
		expect(panel.queryByRole('button')).toBeNull();
		expect(panel.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Comments including replies', 'Maximum thread depth', 'Comment threads',
			'Range starts (w:commentRangeStart)', 'Range ends (w:commentRangeEnd)',
			'Matched ranges', 'References (w:commentReference)', 'Matched references'
		]);
		expect(panel.getAllByRole('definition').map(dd => dd.textContent?.trim())).toEqual([
			'4 (Limit 1,024)', '3 (Limit 32)', '2', '2', '2', '2', '4', '4'
		]);
	});

	it.each([
		[{ rangeStarts: 1, matchedRanges: 1 }, 'one matching range start and end'],
		[{ rangeEnds: 3, matchedRanges: 1 }, 'one matching range start and end'],
		[{ rangeStarts: 3 }, 'one matching range start and end'],
		[{ rangeEnds: 3 }, 'one matching range start and end'],
		[{ references: 3, matchedReferences: 3 }, 'including each reply'],
		[{ references: 5 }, 'including each reply'],
		// The totals still agree when a duplicate ID masks a missing one.
		[{ matchedRanges: 1 }, 'one matching range start and end'],
		[{ matchedReferences: 3 }, 'including each reply'],
		[{ refusedOrphans: 2 }, 'Orphan anchors refused 2'],
		[{ commentCount: 33, rootCount: 1, rangeStarts: 1, rangeEnds: 1, matchedRanges: 1,
			maxThreadDepth: 33, references: 33, matchedReferences: 33 }, 'exceeds the depth limit'],
		[{ commentCount: 1025, references: 1025, matchedReferences: 1025 }, 'exceeds the comment limit']
	] as const)('blocks each finding independently for %o', (changes, reason) => {
		setup({ ...report, ...changes });
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent('Please keep the document read-only.');
		expect(within(alert).getByRole('listitem')).toHaveTextContent(reason);
		expect(screen.getByRole('button')).toHaveAccessibleDescription(expect.stringContaining(reason));
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
	});

	it('treats both caps as inclusive and keeps simultaneous findings visible through a recheck', async () => {
		const { rerender, onRecheck } = setup({
			...report, commentCount: 1024, references: 1024, matchedReferences: 1024, maxThreadDepth: 32
		});
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('All comment ranges and references match.');
		await rerender({ report: {
			...report, commentCount: 1025, maxThreadDepth: 33, matchedRanges: 0, refusedOrphans: 7
		} });
		expect(screen.getAllByRole('listitem')).toHaveLength(5);
		expect(screen.getByRole('alert')).toHaveTextContent('Orphan anchors refused 7');
		await fireEvent.click(screen.getByRole('button'));
		expect(onRecheck).toHaveBeenCalledExactlyOnceWith();
		expect(screen.getAllByRole('listitem')).toHaveLength(5);
		await rerender({ report: { ...empty, rangeStarts: 1, refusedOrphans: 1 } });
		expect(screen.getByRole('alert')).toHaveTextContent('Orphan anchors refused 1');
		expect(status).toBeEmptyDOMElement();
		await rerender({ report: { ...empty, commentCount: -0, rangeEnds: -0, refusedOrphans: -0 } });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('No comments found.');
		expect(screen.getByRole('region')).not.toHaveTextContent('-0');
	});

	it('isolates formatted counts, strips control characters and ignores document content', () => {
		// Intl exposes a getter for the bound formatter, typed as a method in lib.d.ts.
		const prototype: { readonly format: unknown } = Intl.NumberFormat.prototype;
		vi.spyOn(prototype, 'format', 'get').mockReturnValue(
			(n: number) => '\u0000\u061c\u202e' + String(n) + '\u2069\u2028\u2029'
		);
		const input = {
			...report, refusedOrphans: 1, author: 'private', commentText: '<img src=x>',
			anchorText: 'secret', xml: '<w:t>confidential</w:t>'
		};
		const { container } = setup(input);
		expect(container.innerHTML).not.toMatch(/private|secret|confidential|img src/);
		const values = container.querySelectorAll('bdi');
		expect(values).toHaveLength(11);
		for (const value of values) {
			expect(value).toHaveAttribute('dir', 'auto');
			expect(value.textContent).toMatch(/^\d+$/);
		}
	});

	it.each([
		['absent', null],
		['array', Object.assign([], report)],
		['partial', { rootCount: 1 }],
		['inherited', Object.create(report) as DocxCommentAnchorReport],
		['negative', { ...report, refusedOrphans: -1 }],
		['fractional', { ...report, references: 1.5 }],
		['nonfinite', { ...report, maxThreadDepth: Infinity }],
		['NaN', { ...report, matchedRanges: NaN }],
		['unsafe', { ...report, rangeStarts: Number.MAX_SAFE_INTEGER + 1 }],
		['text', { ...report, rangeEnds: '2\u202eprivate' }],
		['excess roots', { ...report, rootCount: 5 }],
		['missing roots', { ...report, rootCount: 0, matchedRanges: 0 }],
		['impossible depth', { ...report, maxThreadDepth: 4 }],
		['missing reply depth', { ...report, maxThreadDepth: 1 }],
		['impossible matched ranges', { ...report, rangeStarts: 1 }],
		['impossible matched references', { ...report, matchedReferences: 5 }]
	] as const)('fails closed for %s input', (_, input) => {
		const { container, onRecheck } = setup(input as unknown as DocxCommentAnchorReport | null);
		expect(screen.getByRole('alert')).toHaveTextContent('Comment anchor report unavailable.');
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toContain('private');
		expect(onRecheck).not.toHaveBeenCalled();
	});

	it('retains focus and rejects duplicate activation until a check settles, then permits retry', async () => {
		const { onRecheck, container } = setup();
		const pending = Promise.withResolvers<void>();
		onRecheck.mockReturnValueOnce(pending.promise);
		const action = screen.getByRole('button', { name: 'Check anchors again' });
		const status = screen.getByRole('status');
		expect(action).toHaveAttribute('type', 'button');
		action.focus();
		await fireEvent.click(action);
		await fireEvent.click(action);
		expect(onRecheck).toHaveBeenCalledExactlyOnceWith();
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-disabled', 'true');
		expect(action).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Checking comment anchors…');
		pending.reject(new Error('private'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not check comment anchors.');
		expect(container.innerHTML).not.toContain('private');
		expect(status).toBeEmptyDOMElement();
		expect(action).toHaveFocus();
		await fireEvent.click(action);
		expect(onRecheck).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(action).toHaveAttribute('aria-disabled', 'false');
	});

	it.each(['report', 'callback'])('fences late errors after replacing the %s', async (changed) => {
		const { rerender, onRecheck } = setup();
		const previous = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const replacement = vi.fn(() => current.promise);
		onRecheck.mockReturnValueOnce(previous.promise).mockReturnValueOnce(current.promise);
		const action = screen.getByRole('button');
		action.focus();
		await fireEvent.click(action);
		if (changed === 'report') await rerender({ report: { ...report } });
		else await rerender({ onRecheck: replacement });
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-busy', 'false');
		await fireEvent.click(action);
		expect(onRecheck).toHaveBeenCalledTimes(changed === 'report' ? 2 : 1);
		expect(replacement).toHaveBeenCalledTimes(changed === 'callback' ? 1 : 0);
		previous.reject(new Error('superseded'));
		await expect(previous.promise).rejects.toThrow('superseded');
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Checking comment anchors…');
		expect(action).toHaveAttribute('aria-busy', 'true');
		current.resolve();
		await waitFor(() => expect(action).toHaveAttribute('aria-busy', 'false'));
		expect(action).toHaveFocus();
	});

	it('moves focus to the owning heading only when the focused action disappears', async () => {
		const first = setup();
		setup();
		const [one, two] = screen.getAllByRole('region');
		const action = within(two).getByRole('button');
		const status = within(one).getByRole('status');
		action.focus();
		await first.rerender({ report: null });
		expect(action).toHaveFocus();
		await first.rerender({ report });
		within(one).getByRole('button').focus();
		await first.rerender({ onRecheck: undefined });
		expect(within(one).getByRole('heading')).toHaveFocus();
		await first.rerender({ onRecheck: first.onRecheck });
		within(one).getByRole('button').focus();
		await first.rerender({ report: null });
		expect(within(one).getByRole('heading')).toHaveFocus();
		expect(within(one).getByRole('status')).toBe(status);
		expect(status).toBeEmptyDOMElement();
	});

	it('switches the panel language and formats counts without losing focus', async () => {
		const { rerender } = setup({ ...report, refusedOrphans: 1234 });
		const region = screen.getByRole('region');
		const action = screen.getByRole('button');
		action.focus();
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('alert')).toHaveTextContent('请您以只读方式查看文档');
		expect(action).toHaveAccessibleName('重新检查锚点');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(action).toHaveFocus();
		expect(action).toHaveAccessibleName('Anker erneut prüfen');
		expect(screen.getByRole('alert')).toHaveTextContent('Öffnen Sie das Dokument nur schreibgeschützt.');
		expect(screen.getByText('1.234')).toHaveAttribute('dir', 'auto');
		await rerender({ report: null });
		expect(screen.getByRole('alert')).toHaveTextContent('Der Prüfbericht ist nicht verfügbar.');
	});

	it('preserves wrapping, touch targets, hover states and focus in the CSSOM', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		function style(selector: string, condition?: string) {
			const media = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === condition);
			return Array.from(condition ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.replaceAll('"', "'").split(/,\s*/).includes(selector))?.style;
		}
		const button = '.comment-anchor :global(button.sj-btn)';
		const enabled = ".comment-anchor :global(button.sj-btn:not([aria-disabled='true']):hover)";
		const forced = '(forced-colors: active)';
		expect(style(button)).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)'
		});
		expect(style(button, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		for (const selector of [
			".comment-anchor :global(button.sj-btn[aria-disabled='true'])",
			".comment-anchor :global(button.sj-btn[aria-disabled='true']:hover)",
			".comment-anchor :global(button.sj-btn[aria-disabled='true']:active)"
		]) {
			expect(style(selector)).toMatchObject({
				background: 'var(--surface-disabled)', borderColor: 'var(--border-active)'
			});
			expect(style(selector, forced)?.borderColor).toMatch(/^GrayText$/i);
		}
		expect(style(button, forced)?.border).toMatch(/^1px solid ButtonBorder$/i);
		expect(style(enabled, forced)?.borderColor).toMatch(/^Highlight$/i);
		expect(style('p:not(:empty)::before', forced)?.border).toMatch(/^1px solid CanvasText$/i);
		for (const selector of ['h2:focus-visible', '.comment-anchor :global(button.sj-btn:focus-visible)']) {
			expect(style(selector)).toBeUndefined();
			expect(style(selector, '(forced-colors: none)')).toMatchObject({
				outline: 'none', boxShadow: 'var(--focus-ring)'
			});
			expect(style(selector, forced)).toMatchObject({
				outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
			});
		}
	});
});
