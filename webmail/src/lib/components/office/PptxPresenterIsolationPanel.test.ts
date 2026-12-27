import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import panelSource from './PptxPresenterIsolationPanel.svelte?raw';
import Panel, { type PptxPresenterIsolationReport } from './PptxPresenterIsolationPanel.svelte';

const clear: PptxPresenterIsolationReport = {
	hiddenSlidesExcluded: true,
	speakerNotesStripped: true,
	privateReviewCommentsWithheld: true
};

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('PptxPresenterIsolationPanel', () => {
	it('keeps wrapped actions padded and preserves focus and status dots in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const button = rules.find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === '.pptx-isolation :global(button.sj-btn)');
		expect(button?.style).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)'
		});
		const forced = rules.find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		const styles = Array.from(forced?.cssRules ?? []).filter(rule => rule instanceof CSSStyleRule);
		expect(styles.find(rule => rule.selectorText === 'dd::before')?.style.border)
			.toBe('1px solid canvastext');
		for (const selector of ['h2:focus-visible', '.pptx-isolation :global(button.sj-btn:focus-visible)']) {
			const focus = styles.find(rule => rule.selectorText.split(', ').includes(selector));
			expect(focus?.style).toMatchObject({ outline: '2px solid Highlight', boxShadow: 'none' });
		}
	});

	it('reports all three protections for the audience view without offering projection controls', () => {
		render(Panel, { report: clear });
		expect(screen.getByRole('region', { name: 'Audience view privacy' })).toBeVisible();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelector('bdi[dir="auto"]')).toHaveTextContent('3 / 3');
		expect(screen.getAllByRole('term').map(term => term.textContent)).toEqual([
			'Hidden slides', 'Speaker notes', 'Private review comments'
		]);
		expect(screen.getAllByRole('definition').map(result => result.textContent)).toEqual([
			'Excluded', 'Removed', 'Withheld'
		]);
		expect(screen.getAllByRole('button')).toHaveLength(1);
		expect(screen.getByRole('button', { name: 'Show sharing tips' })).toBeEnabled();
	});

	it.each([
		['hiddenSlidesExcluded', 'Hidden slides', 'Not excluded'],
		['speakerNotesStripped', 'Speaker notes', 'Not removed'],
		['privateReviewCommentsWithheld', 'Private review comments', 'Not withheld']
	] as const)('warns on an isolated failure of %s', (key, name, failure) => {
		render(Panel, { report: { ...clear, [key]: false } });
		expect(screen.getByText(name).nextElementSibling).toHaveTextContent(failure);
		expect(screen.getByRole('status')).toHaveTextContent('2 / 3');
		expect(screen.getByRole('status')).toHaveTextContent('Please stop sharing');
	});

	it('never copies presenter data into text, hidden elements or attributes, even with tips open', async () => {
		const extra = {
			notes: '\u202eNOTE-CANARY\u202c',
			speakerNotes: '<img src="SPEAKER-CANARY">',
			comments: [{ text: 'COMMENT-CANARY', replies: ['REPLY-CANARY'] }],
			hiddenSlides: [{ title: 'SLIDE-CANARY' }],
			message: '\u0007\u2067DETAIL-CANARY\u2069'
		};
		const { container, rerender } = render(Panel, { report: { ...clear, ...extra } });
		await fireEvent.click(screen.getByRole('button'));
		expect(container.innerHTML).not.toMatch(/CANARY|\p{Bidi_Control}/u);
		expect(container.innerHTML).not.toContain('\u0007');
		await rerender({ report: {
			...extra, hiddenSlidesExcluded: false, speakerNotesStripped: false, privateReviewCommentsWithheld: false
		} });
		expect(screen.getByRole('status')).toHaveTextContent('0 / 3');
		expect(container.innerHTML).not.toMatch(/CANARY|\p{Bidi_Control}/u);
		expect(container.innerHTML).not.toContain('\u0007');
		expect(container.querySelector('img')).toBeNull();
	});

	it('withholds the entire result for absent, partial, inherited or malformed checks', async () => {
		const { rerender, container } = render(Panel, { report: null });
		const invalid: unknown[] = [
			null, {}, Object.create(clear), { hiddenSlidesExcluded: true, speakerNotesStripped: true },
			{ ...clear, hiddenSlidesExcluded: 1 }, { ...clear, speakerNotesStripped: '\u202eNOTE-CANARY' },
			{ ...clear, privateReviewCommentsWithheld: null }
		];
		for (const report of invalid) {
			await rerender({ report: report as PptxPresenterIsolationReport | null });
			expect(screen.getByRole('status')).toHaveTextContent('Privacy checks are unavailable');
			expect(screen.queryByRole('term')).toBeNull();
			expect(screen.getByRole('button')).toBeDisabled();
			expect(container.innerHTML).not.toMatch(/CANARY|\p{Bidi_Control}|3 \/ 3/u);
		}
	});

	it('retains focus on refresh and moves it before the focused disclosure is disabled', async () => {
		const { rerender } = render(Panel, { report: clear });
		const button = screen.getByRole('button');
		expect(button).toHaveAttribute('type', 'button');
		button.focus();
		await fireEvent.click(button);
		expect(button).toHaveAttribute('aria-expanded', 'true');
		const tips = screen.getByText(/Share only the slide show window/);
		expect(tips).toBeVisible();
		expect(button).toHaveAttribute('aria-controls', tips.id);
		await rerender({ report: { ...clear, speakerNotesStripped: false } });
		expect(button).toHaveFocus();
		const heading = screen.getByRole('heading', { level: 2 });
		let enabledAtFocus = false;
		heading.addEventListener('focus', () => { enabledAtFocus = !button.matches(':disabled'); }, { once: true });
		await rerender({ report: null });
		expect(enabledAtFocus).toBe(true);
		expect(heading).toHaveFocus();
		expect(button).toBeDisabled();
		expect(tips).not.toBeVisible();
		expect(screen.queryByRole('definition')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		await rerender({ report: clear });
		expect(button).toHaveAttribute('aria-expanded', 'false');
		expect(screen.getByRole('status')).not.toHaveTextContent('stop sharing');
	});

	it('keeps focus and disclosure IDs independent across panels', async () => {
		const first = render(Panel, { report: clear });
		render(Panel, { report: clear });
		const [one, two] = screen.getAllByRole('button');
		expect(one.getAttribute('aria-controls')).not.toBe(two.getAttribute('aria-controls'));
		two.focus();
		await first.rerender({ report: null });
		expect(two).toHaveFocus();
	});

	it('switches language in place and uses formal advice in German and Chinese', async () => {
		const { rerender } = render(Panel, { report: { ...clear, speakerNotesStripped: false } });
		const button = screen.getByRole('button');
		button.focus();
		setLocale('de');
		await tick();
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('status')).toHaveTextContent('Beenden Sie die Freigabe');
		expect(screen.getByText('Sprechernotizen').nextElementSibling).toHaveTextContent('Nicht entfernt');
		expect(button).toHaveAccessibleName('Tipps zur Freigabe anzeigen');
		await rerender({ locale: 'zh' });
		expect(screen.getByRole('region')).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('status')).toHaveTextContent('请您停止共享');
		expect(screen.getByText('演讲者备注').nextElementSibling).toHaveTextContent('未移除');
		expect(button).toHaveAccessibleName('显示共享提示');
		expect(button).toHaveFocus();
		await rerender({ report: null });
		expect(screen.getByRole('status')).toHaveTextContent('请您暂时将观众屏幕设为黑屏');
	});
});
