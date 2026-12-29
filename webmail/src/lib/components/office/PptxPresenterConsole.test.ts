import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import type { ComponentProps } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import PptxPresenterConsole from './PptxPresenterConsole.svelte';

afterEach(cleanup);

const slides = [
	{ id: 'intro', lines: ['Opening', 'Quarterly review'], notes: 'Welcome the team.\nAsk for questions.' },
	{ id: 'draft', lines: ['Internal draft'], notes: 'Do not present', hidden: true },
	{ id: 'results', lines: ['Results', 'Revenue rose 12%'], notes: 'Thank the analysts.' },
	{ id: 'plans', lines: ['Roadmap'] },
	{ id: 'finish', lines: ['Closing'] },
];

function setup(overrides: Partial<ComponentProps<typeof PptxPresenterConsole>> = {}) {
	const callbacks = {
		onSlideChange: vi.fn(),
		onBlackScreenChange: vi.fn(),
		onPauseChange: vi.fn(),
		onEnd: vi.fn(),
	};
	const view = render(PptxPresenterConsole, {
		slides, displayMode: 'dual-screen', elapsedSeconds: 3723, ...callbacks, ...overrides,
	});
	return { ...view, ...callbacks };
}

const button = (name: string) => screen.getByRole('button', { name });
const current = () => screen.getByRole('figure', { name: 'Current slide' });
const next = () => screen.getByRole('figure', { name: 'Next slide' });
const key = (key: string) => fireEvent.keyDown(document.body, { key });

// jsdom dispatches the key events without the browser's native button click.
async function activate(target: HTMLElement, key: 'Enter' | ' ') {
	target.focus();
	if (!await fireEvent.keyDown(target, { key })) return;
	if (key === ' ' && !await fireEvent.keyUp(target, { key })) return;
	await fireEvent.click(target);
}

describe('PPTX presenter console', () => {
	it('separates slide text, private notes, status announcements and the host clock', async () => {
		const { rerender, onSlideChange, onPauseChange } = setup();
		expect(screen.getByRole('region', { name: 'Presenter console' })).toBeVisible();
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Dual screen connected');
		expect(status).toHaveTextContent('Slide 1 of 5');
		expect(current()).toHaveTextContent('Quarterly review');
		expect(current()).not.toHaveTextContent('Welcome');
		expect(next()).toHaveTextContent('Results');
		expect(screen.queryByText('Internal draft')).toBeNull();
		expect(screen.queryByText('Thank the analysts.')).toBeNull();
		expect(screen.getByRole('region', { name: 'Speaker notes' })).toHaveTextContent('Welcome the team.');
		const timer = screen.getByRole('timer', { name: 'Elapsed time' });
		expect(timer).toHaveTextContent('01:02:03');
		await rerender({ elapsedSeconds: 3724.9 });
		expect(timer).toHaveTextContent('01:02:04');
		expect(onSlideChange).not.toHaveBeenCalled();
		expect(onPauseChange).not.toHaveBeenCalled();
	});

	it.each([0, null, ''])('excludes slides with malformed visibility %j from frames and navigation', async hidden => {
		const draft = { ...slides[1], hidden: hidden as unknown as boolean };
		const { onSlideChange } = setup({ slides: [draft, { ...slides[0], hidden: false }, slides[2]] });
		expect(current()).toHaveTextContent('Opening');
		expect(screen.queryByText('Do not present')).toBeNull();
		expect(button('Previous')).toBeDisabled();
		await fireEvent.click(button('Jump to slide'));
		expect(screen.queryByRole('button', { name: /Internal draft/ })).toBeNull();
		await fireEvent.click(button('Slide 3 Results'));
		expect(onSlideChange).toHaveBeenCalledExactlyOnceWith(2);
	});

	it('keeps jump targets distinct by deck index when slide IDs repeat', async () => {
		const { onSlideChange } = setup({ slides: [slides[0], { ...slides[2], id: slides[0].id }] });
		await fireEvent.click(button('Jump to slide'));
		await fireEvent.click(button('Slide 2 Results'));
		expect(onSlideChange).toHaveBeenCalledExactlyOnceWith(1);
		expect(current()).toHaveTextContent('Results');
	});

	it('navigates visible slides by deck index, updates notes and stops at both ends', async () => {
		const { onSlideChange } = setup();
		expect(button('Previous')).toBeDisabled();
		expect(button('Next')).toHaveAttribute('aria-keyshortcuts', 'ArrowRight Space');
		await key('ArrowLeft');
		await fireEvent.click(button('Next'));
		expect(current()).toHaveTextContent('Results');
		expect(next()).toHaveTextContent('Roadmap');
		expect(screen.getByText('Thank the analysts.')).toBeVisible();
		await key('ArrowRight');
		expect(screen.getByText('No speaker notes')).toBeVisible();
		await key(' ');
		expect(next()).toHaveTextContent('End of presentation');
		expect(button('Next')).toBeDisabled();
		await key('ArrowRight');
		await key('ArrowLeft');
		await fireEvent.click(button('Previous'));
		expect(onSlideChange.mock.calls).toEqual([[2], [3], [4], [3], [2]]);
	});

	it.each([false, 'false'])('requires host confirmation to pause or blank the screen from %j', async flag => {
		const { rerender, onSlideChange, onBlackScreenChange, onPauseChange } = setup({
			currentIndex: 0, blackScreen: flag as boolean, paused: flag as boolean,
		});
		expect(screen.getByRole('status')).not.toHaveTextContent(/Timer paused|Audience screen is black/);
		await key('ArrowRight');
		await key('b');
		await fireEvent.click(button('Pause timer'));
		await rerender({ elapsedSeconds: 3724 });
		expect(onSlideChange.mock.calls).toEqual([[2]]);
		expect(onBlackScreenChange.mock.calls).toEqual([[true]]);
		expect(onPauseChange.mock.calls).toEqual([[true]]);
		expect(current()).toHaveTextContent('Opening');
		expect(button('Black screen')).toHaveAttribute('aria-pressed', 'false');
		expect(button('Pause timer')).toBeVisible();

		await rerender({ currentIndex: 2, blackScreen: true, paused: true });
		expect(current()).toHaveTextContent('Results');
		expect(button('Black screen')).toHaveAttribute('aria-pressed', 'true');
		expect(button('Resume timer')).toBeVisible();
	});

	it.each([4, undefined])('falls back to the first visible slide after shrinking (currentIndex %s)', async (currentIndex) => {
		const { rerender, onSlideChange } = setup({ currentIndex });
		if (currentIndex === undefined) {
			await fireEvent.click(button('Jump to slide'));
			await fireEvent.click(button('Slide 5 Closing'));
			onSlideChange.mockClear();
		}
		expect(current()).toHaveTextContent('Closing');
		await rerender({ slides: slides.slice(1, 4) });
		expect(current()).toHaveTextContent('Results');
		expect(next()).toHaveTextContent('Roadmap');
		expect(button('Previous')).toBeDisabled();
		expect(onSlideChange).not.toHaveBeenCalled();
		await key('ArrowRight');
		expect(onSlideChange).toHaveBeenCalledWith(2);
	});

	it('bounds notes size, preserves it across slides and treats markup as text', async () => {
		const notes = '<strong>Private</strong>';
		setup({ slides: [{ ...slides[0], notes }, slides[2]] });
		const text = screen.getByText(notes);
		expect(text.childElementCount).toBe(0);
		const larger = button('Increase notes font size');
		const smaller = button('Decrease notes font size');
		await fireEvent.click(larger);
		expect(text.style.fontSize).toBe('var(--text-2xl)');
		await fireEvent.click(larger);
		expect(larger).toBeDisabled();
		await key('ArrowRight');
		expect(screen.getByText('Thank the analysts.').style.fontSize).toBe('var(--text-3xl)');
		for (let i = 0; i < 4; i++) await fireEvent.click(smaller);
		expect(smaller).toBeDisabled();
	});

	it('blacks out only the audience and pauses only the timer', async () => {
		const { onBlackScreenChange, onPauseChange, onSlideChange } = setup();
		const black = button('Black screen');
		await key('b');
		expect(black).toHaveAttribute('aria-pressed', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Audience screen is black');
		expect(current()).toHaveTextContent('Opening');
		await activate(black, ' ');
		expect(black).toHaveAttribute('aria-pressed', 'false');
		expect(onBlackScreenChange.mock.calls).toEqual([[true], [false]]);
		expect(onSlideChange).not.toHaveBeenCalled();
		await fireEvent.click(button('Pause timer'));
		expect(screen.getByRole('status')).toHaveTextContent('Timer paused');
		await key('ArrowRight');
		expect(onSlideChange).toHaveBeenCalledWith(2);
		await fireEvent.click(button('Resume timer'));
		expect(onPauseChange.mock.calls).toEqual([[true], [false]]);
	});

	it('traps focus, moves within the grid, jumps with Enter and restores focus', async () => {
		const { onSlideChange, onEnd } = setup();
		const trigger = button('Jump to slide');
		expect(trigger).toHaveAttribute('aria-haspopup', 'dialog');
		await activate(trigger, 'Enter');
		const dialog = screen.getByRole('dialog', { name: 'Jump to slide' });
		expect(dialog).toHaveAttribute('aria-modal', 'true');
		expect(trigger).toHaveAttribute('aria-expanded', 'true');
		expect(trigger).toHaveAttribute('aria-controls', dialog.id);
		expect(within(dialog).queryByText('Internal draft')).toBeNull();
		const first = button('Slide 1 Opening');
		const last = button('Slide 5 Closing');
		expect(first).toHaveFocus();
		expect(first).toHaveAttribute('aria-current', 'step');
		await fireEvent.keyDown(first, { key: 'ArrowDown' });
		expect(last).toHaveFocus();
		await fireEvent.keyDown(last, { key: 'Tab' });
		expect(button('Close')).toHaveFocus();
		await fireEvent.keyDown(button('Close'), { key: 'Tab', shiftKey: true });
		expect(last).toHaveFocus();
		await fireEvent.keyDown(last, { key: 'ArrowUp' });
		await fireEvent.keyDown(first, { key: 'ArrowRight' });
		const result = button('Slide 3 Results');
		expect(result).toHaveFocus();
		expect(onSlideChange).not.toHaveBeenCalled();
		await activate(result, 'Enter');
		expect(onSlideChange).toHaveBeenCalledWith(2);
		expect(trigger).toHaveFocus();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		await fireEvent.click(trigger);
		await fireEvent.keyDown(button('Slide 3 Results'), { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		expect(onEnd).not.toHaveBeenCalled();
	});

	it.each(['Escape', 'button'])('ends once via %s and removes private content', async (action) => {
		const { onEnd, onSlideChange } = setup();
		if (action === 'Escape') await key('Escape');
		else await fireEvent.click(button('End presentation'));
		await key('Escape');
		await key('ArrowRight');
		expect(onEnd).toHaveBeenCalledOnce();
		expect(onSlideChange).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent('Presentation ended');
		expect(screen.queryByRole('timer')).toBeNull();
		expect(screen.queryByText(/Welcome the team/)).toBeNull();
	});

	it('handles shortcuts targeted at the document element', async () => {
		const { onSlideChange } = setup();
		await fireEvent.keyDown(document.documentElement, { key: 'ArrowRight' });
		expect(onSlideChange.mock.calls).toEqual([[2]]);
		expect(current()).toHaveTextContent('Results');
	});

	it('ignores modified, repeated and unrelated keyboard events', async () => {
		const { onSlideChange, onBlackScreenChange } = setup();
		await fireEvent.keyDown(document.body, { key: 'ArrowRight', ctrlKey: true });
		await fireEvent.keyDown(document.body, { key: 'b', repeat: true });
		const input = document.createElement('input');
		document.body.append(input);
		try {
			await fireEvent.keyDown(input, { key: ' ' });
		} finally {
			input.remove();
		}
		expect(onSlideChange).not.toHaveBeenCalled();
		expect(onBlackScreenChange).not.toHaveBeenCalled();
	});

	it('defaults out-of-bounds indices and rejects hidden or fractional selections, empty decks and invalid time', async () => {
		const { rerender, onSlideChange } = setup({ currentIndex: 1 });
		for (const currentIndex of [-1, slides.length]) {
			await rerender({ currentIndex });
			expect(current()).toHaveTextContent('Opening');
		}
		for (const currentIndex of [1, 0.5]) {
			await rerender({ currentIndex });
			expect(screen.getByRole('alert')).toHaveTextContent('hidden or out of range');
			expect(screen.queryByRole('figure')).toBeNull();
			await key('ArrowRight');
		}
		await rerender({ slides: [] });
		expect(screen.getByRole('alert')).toHaveTextContent('No visible slides');
		await rerender({ slides: [slides[1], slides[2]], currentIndex: undefined, elapsedSeconds: Number.NaN });
		expect(current()).toHaveTextContent('Results');
		expect(screen.getByRole('alert')).toHaveTextContent('Elapsed time unavailable');
		expect(screen.queryByRole('timer')).toBeNull();
		expect(onSlideChange).not.toHaveBeenCalled();
	});

	it('disables every control and closes the picker when the session becomes read-only', async () => {
		const { rerender, onSlideChange, onBlackScreenChange, onPauseChange, onEnd } = setup();
		await fireEvent.click(button('Jump to slide'));
		await rerender({ readOnly: true });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Read-only');
		expect(current()).toHaveTextContent('Opening');
		for (const control of screen.getAllByRole('button')) expect(control).toBeDisabled();
		await fireEvent.click(button('Pause timer'));
		for (const name of ['ArrowRight', ' ', 'b', 'Escape']) await key(name);
		for (const callback of [onSlideChange, onBlackScreenChange, onPauseChange, onEnd]) {
			expect(callback).not.toHaveBeenCalled();
		}
	});

	it.each(['single-screen', 'shielded'] as const)('removes private data on %s and on revocation', async (displayMode) => {
		const { rerender, onSlideChange, onEnd } = setup();
		await fireEvent.click(button('Jump to slide'));
		await rerender({ displayMode });
		expect(screen.getByRole('status')).toHaveTextContent(displayMode === 'shielded' ? 'Displays shielded' : 'Single screen');
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('timer')).toBeNull();
		expect(screen.queryByText('Results')).toBeNull();
		expect(screen.queryByText(/Welcome the team/)).toBeNull();
		await key(' ');
		await rerender({ displayMode: 'dual-screen' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(current()).toHaveTextContent('Opening');
		await fireEvent.click(button('Jump to slide'));
		await rerender({ revoked: true });
		expect(screen.getByRole('status')).toHaveTextContent('Presentation access revoked');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('figure')).toBeNull();
		expect(screen.queryByText(/Welcome the team/)).toBeNull();
		await key('Escape');
		await key('ArrowRight');
		expect(onSlideChange).not.toHaveBeenCalled();
		expect(onEnd).not.toHaveBeenCalled();
	});
});
