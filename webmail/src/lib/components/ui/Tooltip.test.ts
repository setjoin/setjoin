// webmail/src/lib/components/ui/Tooltip.test.ts
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { createRawSnippet, tick } from 'svelte';
import Tooltip from './Tooltip.svelte';
import { computeTooltipPosition } from './tooltipPosition';

const trigger = createRawSnippet(() => ({ render: () => '<button>Archive</button>' }));
const triggerWithDescribedBy = createRawSnippet(() => ({
	render: () => '<button aria-describedby="existing-hint">Archive</button>'
}));

function wrapper(container: HTMLElement): HTMLElement {
	return container.querySelector('.tooltip-root') as HTMLElement;
}

describe('computeTooltipPosition', () => {
	it('clamps left position within viewport near the left rail edge', () => {
		const pos = computeTooltipPosition(
			{ top: 120, bottom: 158, left: 9, right: 47, width: 38, height: 38 },
			{ width: 120, height: 26 },
			{ width: 1280, height: 800 }
		);
		expect(pos.placement).toBe('above');
		expect(pos.left).toBe(8);
		expect(pos.top).toBe(88);
	});

	it('clamps right position within a 360px mobile viewport', () => {
		const pos = computeTooltipPosition(
			{ top: 200, bottom: 232, left: 310, right: 350, width: 40, height: 32 },
			{ width: 140, height: 26 },
			{ width: 360, height: 640 }
		);
		expect(pos.left).toBe(360 - 140 - 8);
	});

	it('flips below when there is insufficient room above', () => {
		const pos = computeTooltipPosition(
			{ top: 12, bottom: 44, left: 100, right: 140, width: 40, height: 32 },
			{ width: 100, height: 26 },
			{ width: 1024, height: 768 }
		);
		expect(pos.placement).toBe('below');
		expect(pos.top).toBe(50);
	});
});

describe('Tooltip', () => {
	beforeEach(() => {
		vi.useFakeTimers();
	});
	afterEach(() => {
		vi.useRealTimers();
	});

	it('shows after a 500ms hover delay', async () => {
		const { container } = render(Tooltip, { text: 'Archive conversation', children: trigger });
		await fireEvent.mouseEnter(wrapper(container));
		vi.advanceTimersByTime(499);
		await tick();
		expect(screen.queryByRole('tooltip')).toBeNull();
		vi.advanceTimersByTime(1);
		await tick();
		expect(screen.getByRole('tooltip')).toHaveTextContent('Archive conversation');
	});

	it('cancels the pending show when the pointer leaves early', async () => {
		const { container } = render(Tooltip, { text: 'Archive conversation', children: trigger });
		await fireEvent.mouseEnter(wrapper(container));
		vi.advanceTimersByTime(300);
		await fireEvent.mouseLeave(wrapper(container));
		vi.advanceTimersByTime(500);
		await tick();
		expect(screen.queryByRole('tooltip')).toBeNull();
	});

	it('shows immediately on focus', async () => {
		const { container } = render(Tooltip, { text: 'Archive conversation', children: trigger });
		await fireEvent.focusIn(wrapper(container));
		expect(screen.getByRole('tooltip')).toBeInTheDocument();
	});

	it('remains hoverable across the close grace window and hides after leaving the tooltip (WCAG 1.4.13)', async () => {
		const { container } = render(Tooltip, { text: 'Archive conversation', children: trigger });
		await fireEvent.mouseEnter(wrapper(container));
		vi.advanceTimersByTime(500);
		await tick();
		const tip = screen.getByRole('tooltip');
		expect(tip).toBeInTheDocument();

		// Leave trigger: stays open during grace window so pointer can move onto tooltip
		await fireEvent.mouseLeave(wrapper(container));
		vi.advanceTimersByTime(50);
		await tick();
		expect(screen.getByRole('tooltip')).toBeInTheDocument();

		// Hovering the tooltip cancels the close timer
		await fireEvent.mouseEnter(tip);
		vi.advanceTimersByTime(500);
		await tick();
		expect(screen.getByRole('tooltip')).toBeInTheDocument();

		// Leaving the tooltip closes it after the grace window
		await fireEvent.mouseLeave(tip);
		vi.advanceTimersByTime(200);
		await tick();
		expect(screen.queryByRole('tooltip')).toBeNull();
	});

	it('keeps the tooltip description on pointer exit while the trigger has focus', async () => {
		const { container } = render(Tooltip, { text: 'Archive conversation', children: trigger });
		const button = screen.getByRole('button', { name: 'Archive' });
		button.focus();
		await tick();
		const tip = screen.getByRole('tooltip');
		await fireEvent.mouseEnter(wrapper(container));
		await fireEvent.mouseLeave(wrapper(container));
		vi.advanceTimersByTime(500);
		await tick();
		expect(button).toHaveFocus();
		expect(tip).toBeInTheDocument();
		expect(button).toHaveAttribute('aria-describedby', tip.id);
		button.blur();
		await tick();
		expect(screen.queryByRole('tooltip')).toBeNull();
		expect(button).not.toHaveAttribute('aria-describedby');
	});

	it('hides on blur', async () => {
		const { container } = render(Tooltip, { text: 'Archive conversation', children: trigger });
		await fireEvent.focusIn(wrapper(container));
		expect(screen.getByRole('tooltip')).toBeInTheDocument();
		await fireEvent.focusOut(wrapper(container));
		expect(screen.queryByRole('tooltip')).toBeNull();
	});

	it('hides on Escape', async () => {
		const { container } = render(Tooltip, { text: 'Archive conversation', children: trigger });
		await fireEvent.focusIn(wrapper(container));
		expect(screen.getByRole('tooltip')).toBeInTheDocument();
		await fireEvent.keyDown(window, { key: 'Escape' });
		expect(screen.queryByRole('tooltip')).toBeNull();
	});

	it('attaches aria-describedby only while open and preserves existing IDs', async () => {
		const { container } = render(Tooltip, {
			text: 'Archive conversation',
			children: triggerWithDescribedBy
		});
		await tick();
		const btn = screen.getByRole('button', { name: 'Archive' });
		expect(btn.getAttribute('aria-describedby')).toBe('existing-hint');

		await fireEvent.focusIn(wrapper(container));
		await tick();
		const tipId = screen.getByRole('tooltip').id;
		expect(tipId).toBeTruthy();
		expect(btn.getAttribute('aria-describedby')).toBe(`existing-hint ${tipId}`);

		await fireEvent.keyDown(window, { key: 'Escape' });
		await tick();
		expect(btn.getAttribute('aria-describedby')).toBe('existing-hint');
	});

	it('removes aria-describedby completely on close when no prior IDs existed', async () => {
		const { container } = render(Tooltip, { text: 'Archive conversation', children: trigger });
		await tick();
		const btn = screen.getByRole('button', { name: 'Archive' });
		expect(btn.hasAttribute('aria-describedby')).toBe(false);

		await fireEvent.focusIn(wrapper(container));
		await tick();
		expect(btn.getAttribute('aria-describedby')).toBe(screen.getByRole('tooltip').id);

		await fireEvent.focusOut(wrapper(container));
		await tick();
		expect(btn.hasAttribute('aria-describedby')).toBe(false);
	});

	it('renders an optional shortcut badge inside the tooltip', async () => {
		const { container } = render(Tooltip, {
			text: 'Archive conversation',
			shortcut: 'E',
			children: trigger
		});
		await fireEvent.focusIn(wrapper(container));
		await tick();
		const tip = screen.getByRole('tooltip');
		expect(tip).toHaveTextContent('Archive conversation');
		expect(tip.querySelector('kbd')?.textContent).toBe('E');
	});

	it('does not show an empty tooltip when text is blank', async () => {
		const { container } = render(Tooltip, { text: '', children: trigger });
		await fireEvent.focusIn(wrapper(container));
		await tick();
		expect(screen.queryByRole('tooltip')).toBeNull();
	});

	it('flips below the trigger when there is no room above', async () => {
		// jsdom reports zero-size rects, so "no room above" is the deterministic branch here.
		const { container } = render(Tooltip, { text: 'Archive conversation', children: trigger });
		await fireEvent.focusIn(wrapper(container));
		await tick();
		expect(screen.getByRole('tooltip').dataset.placement).toBe('below');
	});
});
