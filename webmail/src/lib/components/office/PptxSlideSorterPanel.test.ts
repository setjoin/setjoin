import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick, type ComponentProps } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import PptxSlideSorterPanel, { type SorterSlide } from './PptxSlideSorterPanel.svelte';
import panelSource from './PptxSlideSorterPanel.svelte?raw';

type Props = ComponentProps<typeof PptxSlideSorterPanel>;
const intro = { id: 'intro', title: 'Welcome', section: 'Opening' };
const draft = { id: 263, title: 'Draft', section: 'Opening', hidden: true };
const end = { id: 'end', title: 'Questions', section: 'Discussion' };
const slides = [intro, draft, end] as const;

function setup(overrides: Partial<Props> = {}) {
	const onMove = vi.fn<NonNullable<Props['onMove']>>();
	const onSetHidden = vi.fn<NonNullable<Props['onSetHidden']>>();
	const onDuplicate = vi.fn<NonNullable<Props['onDuplicate']>>();
	const props: Props = { slides, onMove, onSetHidden, onDuplicate, ...overrides };
	return { ...render(PptxSlideSorterPanel, { props }), onMove, onSetHidden, onDuplicate };
}

const button = (name: string) => screen.getByRole('button', { name });
const groups = () => screen.getAllByRole('group').map(group => group.getAttribute('aria-label'));

// jsdom does not synthesize the browser's activation click for native buttons.
async function activate(control: HTMLElement, key: 'Enter' | ' ') {
	expect(control).toBeInstanceOf(HTMLButtonElement);
	expect(control).toHaveAttribute('type', 'button');
	control.focus();
	expect(control).toHaveFocus();
	expect(await fireEvent.keyDown(control, { key })).toBe(true);
	if (key === ' ') expect(await fireEvent.keyUp(control, { key })).toBe(true);
	await fireEvent.click(control);
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('PptxSlideSorterPanel', () => {
	it('keeps contiguous runs, repeated headings and hidden slides in deck order', () => {
		setup({ slides: [...slides, { ...intro, id: 'recap' }] });
		expect(screen.getByRole('region', { name: 'Slide sorter' })).toBeVisible();
		const lists = screen.getAllByRole('list');
		expect(lists.map(list => list.getAttribute('start'))).toEqual(['1', '3', '4']);
		expect(lists[0]).toHaveAccessibleName('Opening');
		expect(lists[1]).toHaveAccessibleName('Discussion');
		expect(lists[2]).toHaveAccessibleName('Opening');
		expect(within(lists[0]).getAllByRole('listitem')).toHaveLength(2);
		expect(within(lists[0]).getByText('Hidden')).toBeVisible();
		expect(groups()).toEqual(['Slide 1, Welcome', 'Slide 2, Draft', 'Slide 3, Questions', 'Slide 4, Welcome']);
	});

	it('groups unsectioned slides, gives blanks a title and renders authored text literally', () => {
		setup({ slides: [{ id: 'a', title: '  ' }, { id: 'b', title: '<b>Text</b>', section: '  ' }] });
		const list = screen.getByRole('list', { name: 'No section' });
		expect(within(list).getByText('Untitled slide')).toBeVisible();
		expect(within(list).getByText('<b>Text</b>')).toBeVisible();
	});

	it('isolates authored text and strips bidi controls before naming slide actions', () => {
		const { container } = setup({ slides: [
			{ ...intro, section: '\u2067افتتاح\u2069', title: '\u202Eשלום\u202C' },
			{ ...end, section: '\u200F', title: '\u061C' }
		] });
		expect(container.querySelector('h3 bdi[dir="auto"]')).toHaveTextContent('افتتاح');
		expect(container.querySelector('strong bdi[dir="auto"]')).toHaveTextContent('שלום');
		expect(screen.getByRole('list', { name: 'No section' })).toBeVisible();
		expect(groups()).toEqual(['Slide 1, שלום', 'Slide 2, Untitled slide']);
		expect(button('Hide, Slide 1, שלום')).toBeEnabled();
		expect(container.innerHTML).not.toMatch(/\p{Bidi_Control}/u);
	});

	it('lets both read-only and hidden badges wrap at zoom', () => {
		setup({ slides: [draft], readOnly: true });
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const badge = Array.from(sheet.cssRules).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === 'section :global(.badge)');
		for (const label of ['Read-only', 'Hidden']) expect(screen.getByText(label)).toHaveClass('badge');
		expect(badge?.style.height).toBe('auto');
		expect(badge?.style.whiteSpace).toBe('normal');
		expect(badge?.style.overflowWrap).toBe('anywhere');
	});

	it('emits one intent per activation without changing order, visibility or slide count', async () => {
		const { onMove, onSetHidden, onDuplicate, rerender } = setup();
		await activate(button('Move down, Slide 1, Welcome'), 'Enter');
		await activate(button('Move up, Slide 3, Questions'), ' ');
		await activate(button('Hide, Slide 1, Welcome'), ' ');
		await activate(button('Unhide, Slide 2, Draft'), 'Enter');
		await activate(button('Duplicate, Slide 2, Draft'), 'Enter');
		expect(onMove.mock.calls).toEqual([['intro', 'down'], ['end', 'up']]);
		expect(onSetHidden.mock.calls).toEqual([['intro', true], [263, false]]);
		expect(onDuplicate.mock.calls).toEqual([[263]]);
		expect(groups()).toEqual(['Slide 1, Welcome', 'Slide 2, Draft', 'Slide 3, Questions']);
		expect(button('Unhide, Slide 2, Draft')).toBeEnabled();
		expect(draft.hidden).toBe(true);
		await rerender({ slides: [intro, { ...draft, hidden: false }, end] });
		expect(screen.queryByText('Hidden')).toBeNull();
		await fireEvent.click(button('Hide, Slide 2, Draft'));
		expect(onSetHidden).toHaveBeenLastCalledWith(263, true);
	});

	it('preserves focus across section boundaries after the host confirms a keyboard move', async () => {
		const { onMove, rerender } = setup();
		const down = button('Move down, Slide 2, Draft');
		expect(down).toHaveAttribute('aria-keyshortcuts', 'Alt+ArrowDown');
		down.focus();
		expect(await fireEvent.keyDown(down, { key: 'ArrowDown', altKey: true })).toBe(false);
		expect(onMove.mock.calls).toEqual([[263, 'down']]);
		expect(down).toHaveFocus();
		await rerender({ slides: [intro, { ...end, section: 'Opening' }, { ...draft, section: 'Discussion' }] });
		await tick();
		const up = button('Move up, Slide 3, Draft');
		expect(up).toHaveFocus();
		expect(up).toHaveAttribute('aria-keyshortcuts', 'Alt+ArrowUp');
		expect(button('Move down, Slide 3, Draft')).toBeDisabled();
		await fireEvent.keyDown(up, { key: 'ArrowUp', altKey: true });
		expect(onMove.mock.calls).toEqual([[263, 'down'], [263, 'up']]);
	});

	it('ignores unrelated keys, modified shortcuts, composition and repeated keydown', async () => {
		const { onMove } = setup();
		const control = button('Unhide, Slide 2, Draft');
		for (const modifier of [
			{ altKey: false }, { ctrlKey: true }, { metaKey: true }, { shiftKey: true },
			{ isComposing: true }, { repeat: true }, { key: 'ArrowLeft' }
		]) {
			await fireEvent.keyDown(control, { key: 'ArrowUp', altKey: true, ...modifier });
		}
		expect(onMove).not.toHaveBeenCalled();
	});

	it('blocks both deck edges and all moves for a single slide', async () => {
		const { onMove, rerender } = setup();
		for (const control of [button('Move up, Slide 1, Welcome'), button('Move down, Slide 3, Questions')]) {
			expect(control).toBeDisabled();
			expect(control).not.toHaveAttribute('aria-keyshortcuts');
			await fireEvent.click(control);
		}
		await rerender({ slides: [draft] });
		expect(button('Move up, Slide 1, Draft')).toBeDisabled();
		expect(button('Move down, Slide 1, Draft')).toBeDisabled();
		for (const key of ['ArrowUp', 'ArrowDown']) {
			await fireEvent.keyDown(button('Unhide, Slide 1, Draft'), { key, altKey: true });
		}
		expect(onMove).not.toHaveBeenCalled();
	});

	it('disables missing callbacks independently and fences all actions on read-only and revoked decks', async () => {
		const { rerender, onMove, onDuplicate, onSetHidden } = setup();
		await rerender({ readOnly: true });
		expect(screen.getByText('Read-only')).toBeVisible();
		for (const control of screen.getAllByRole('button')) {
			expect(control).toBeDisabled();
			await fireEvent.click(control);
			await fireEvent.keyDown(control, { key: 'ArrowDown', altKey: true });
		}
		expect(onMove).not.toHaveBeenCalled();
		expect(onDuplicate).not.toHaveBeenCalled();
		expect(onSetHidden).not.toHaveBeenCalled();
		await rerender({ readOnly: false, onSetHidden: undefined, onMove: undefined });
		expect(button('Duplicate, Slide 1, Welcome')).toBeEnabled();
		expect(button('Move down, Slide 1, Welcome')).toBeDisabled();
		expect(button('Hide, Slide 1, Welcome')).toBeDisabled();
		await rerender({ onDuplicate: undefined });
		expect(button('Duplicate, Slide 1, Welcome')).toBeDisabled();
		await rerender({ revoked: true });
		expect(screen.getByRole('status')).toHaveTextContent('Slides are unavailable.');
		expect(screen.queryByText('Opening')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('clears stale slide content on null and distinguishes an empty deck from unavailable data', async () => {
		const { rerender } = setup();
		await rerender({ slides: null });
		expect(screen.getByRole('status')).toHaveTextContent('Slides are unavailable.');
		expect(screen.queryByText('Welcome')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ slides: [] });
		expect(screen.getByRole('status')).toHaveTextContent('No slides in this presentation.');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ slides });
		expect(button('Hide, Slide 1, Welcome')).toBeEnabled();
	});

	it.each(['intro', '263', 263, '', '  ', ' intro ', 0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'rejects duplicate or invalid ID %s across the entire deck before rendering keyed rows',
		async id => {
			const { rerender } = setup();
			await rerender({ slides: [intro, draft, { ...end, id }] });
			expect(screen.getByRole('alert')).toHaveTextContent('each ID is unique');
			expect(screen.queryByText('Opening')).toBeNull();
			expect(screen.queryByRole('listitem')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			await rerender({ slides });
			expect(screen.queryByRole('alert')).toBeNull();
			expect(screen.getAllByRole('listitem')).toHaveLength(3);
		}
	);

	it('fails closed on malformed projections or more slides than the sorter supports', async () => {
		const { rerender } = setup();
		for (const malformed of [null, { ...end, title: null }, { ...end, section: 3 }, { ...end, hidden: 'false' }]) {
			await rerender({ slides: [intro, malformed as unknown as SorterSlide] });
			expect(screen.getByRole('alert')).toBeVisible();
			expect(screen.queryByRole('button')).toBeNull();
		}
		await rerender({ slides: Array.from({ length: 1001 }, (_, i) => ({ ...intro, id: i + 256 })) });
		expect(screen.getByRole('alert')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it.each([
		['zh', '幻灯片浏览', '未分节', '取消隐藏, 幻灯片 1, 无标题幻灯片', '幻灯片暂不可用。'],
		['de', 'Foliensortierung', 'Ohne Abschnitt', 'Einblenden, Folie 1, Folie ohne Titel', 'Folien sind nicht verfügbar.']
	] as const)('updates headings, controls and unavailable copy live in %s', async (language, title, section, action, message) => {
		const { rerender } = setup({ slides: [{ ...draft, title: '', section: null }] });
		setLocale(language);
		await tick();
		expect(screen.getByRole('region', { name: title })).toBeVisible();
		expect(screen.getByRole('list', { name: section })).toBeVisible();
		expect(button(action)).toBeEnabled();
		await rerender({ slides: null });
		expect(screen.getByRole('status')).toHaveTextContent(message);
	});
});
