import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { createRawSnippet, tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import { focusTrap, hasActiveEscapeLayer } from '$lib/actions/focusTrap';
import SplitButton, { type SplitButtonItem } from './SplitButton.svelte';

const items: SplitButtonItem[] = [
	{ id: 'reply-all', label: 'Reply all' },
	{ id: 'forward', label: 'Forward' },
	{ id: 'delete', label: 'Delete draft', destructive: true }
];

describe('SplitButton', () => {
	beforeEach(() => {
		setLocale('en');
	});

	it('renders primary action button and attached closed menu trigger', () => {
		render(SplitButton, {
			props: {
				label: 'Reply',
				items
			}
		});

		const primary = screen.getByRole('button', { name: 'Reply' });
		const trigger = screen.getByRole('button', { name: 'More options' });
		expect(primary).toBeInTheDocument();
		expect(trigger).toHaveAttribute('aria-haspopup', 'menu');
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(screen.queryByRole('menu')).toBeNull();
	});

	it('fires onclick when primary button is clicked without opening menu', async () => {
		const onclick = vi.fn();
		const onSelect = vi.fn();
		render(SplitButton, {
			props: {
				label: 'Send',
				items,
				onclick,
				onSelect
			}
		});

		await fireEvent.click(screen.getByRole('button', { name: 'Send' }));
		expect(onclick).toHaveBeenCalledTimes(1);
		expect(onSelect).not.toHaveBeenCalled();
		expect(screen.queryByRole('menu')).toBeNull();
	});

	it('releases the open menu and keeps primary focus when the primary action runs', async () => {
		const onclick = vi.fn();
		render(SplitButton, { label: 'Reply', items, onclick });
		const trigger = screen.getByRole('button', { name: 'More options' });
		const primary = screen.getByRole('button', { name: 'Reply' });
		await fireEvent.keyDown(trigger, { key: 'ArrowDown' });
		await tick();
		expect(hasActiveEscapeLayer()).toBe(true);
		await fireEvent.pointerDown(primary);
		primary.focus();
		await fireEvent.click(primary);
		expect(onclick).toHaveBeenCalledTimes(1);
		expect(primary).toHaveFocus();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(screen.queryByRole('menu')).toBeNull();
		expect(hasActiveEscapeLayer()).toBe(false);
	});

	it('applies size and variant classes and supports iconOnly mode', () => {
		const icon = createRawSnippet(() => ({ render: () => '<svg data-testid="reply-icon"></svg>' }));
		const { container } = render(SplitButton, {
			props: {
				label: 'Reply',
				items,
				variant: 'secondary',
				size: 'sm',
				iconOnly: true,
				icon
			}
		});

		const root = container.querySelector('.sj-splitbtn');
		expect(root).toHaveClass('sj-splitbtn--secondary', 'sj-splitbtn--sm');
		const primary = screen.getByRole('button', { name: 'Reply' });
		expect(primary).toHaveClass('sj-splitbtn__primary--icon-only');
		expect(screen.getByTestId('reply-icon')).toBeInTheDocument();
	});

	it('opens dropdown menu on trigger click, focuses first item, and calls onSelect + restores focus', async () => {
		const onSelect = vi.fn();
		render(SplitButton, {
			props: {
				label: 'Reply',
				items,
				onSelect
			}
		});

		const trigger = screen.getByRole('button', { name: 'More options' });
		await fireEvent.click(trigger);
		await tick();

		expect(trigger).toHaveAttribute('aria-expanded', 'true');
		expect(screen.getByRole('menu')).toBeInTheDocument();
		const menuitems = screen.getAllByRole('menuitem');
		expect(menuitems).toHaveLength(3);
		expect(menuitems[0]).toHaveFocus();

		await fireEvent.click(screen.getByRole('menuitem', { name: 'Forward' }));
		expect(onSelect).toHaveBeenCalledTimes(1);
		expect(onSelect).toHaveBeenCalledWith('forward');
		expect(screen.queryByRole('menu')).toBeNull();
		expect(trigger).toHaveAttribute('aria-expanded', 'false');
		expect(trigger).toHaveFocus();
	});

	it('supports ArrowDown/ArrowUp/Home/End/Escape keyboard navigation and skips disabled items', async () => {
		const mixedItems: SplitButtonItem[] = [
			{ id: 'a', label: 'Option A' },
			{ id: 'b', label: 'Option B', disabled: true },
			{ id: 'c', label: 'Option C' }
		];
		render(SplitButton, {
			props: {
				label: 'Reply',
				items: mixedItems
			}
		});

		const trigger = screen.getByRole('button', { name: 'More options' });
		await fireEvent.keyDown(trigger, { key: 'ArrowDown' });
		await tick();

		const menuitems = screen.getAllByRole('menuitem');
		expect(menuitems[0]).toHaveFocus();

		// ArrowDown skips disabled item B and moves to C
		await fireEvent.keyDown(menuitems[0], { key: 'ArrowDown' });
		expect(menuitems[2]).toHaveFocus();

		// ArrowDown wraps back to A
		await fireEvent.keyDown(menuitems[2], { key: 'ArrowDown' });
		expect(menuitems[0]).toHaveFocus();

		// ArrowUp wraps to C (skipping disabled B)
		await fireEvent.keyDown(menuitems[0], { key: 'ArrowUp' });
		expect(menuitems[2]).toHaveFocus();

		// Home jumps to A, End jumps to C
		await fireEvent.keyDown(menuitems[2], { key: 'Home' });
		expect(menuitems[0]).toHaveFocus();
		await fireEvent.keyDown(menuitems[0], { key: 'End' });
		expect(menuitems[2]).toHaveFocus();

		// Escape closes and restores focus to trigger
		await fireEvent.keyDown(menuitems[2], { key: 'Escape' });
		expect(screen.queryByRole('menu')).toBeNull();
		expect(trigger).toHaveFocus();

		// ArrowUp from trigger opens on last enabled item
		await fireEvent.keyDown(trigger, { key: 'ArrowUp' });
		await tick();
		expect(screen.getAllByRole('menuitem')[2]).toHaveFocus();
	});

	it('closes on pointerdown outside without stealing focus', async () => {
		render(SplitButton, {
			props: {
				label: 'Reply',
				items
			}
		});

		await fireEvent.click(screen.getByRole('button', { name: 'More options' }));
		await tick();
		expect(screen.getByRole('menu')).toBeInTheDocument();

		await fireEvent.pointerDown(document.body);
		expect(screen.queryByRole('menu')).toBeNull();
	});

	it('guards both primary click and menu trigger when disabled', async () => {
		const onclick = vi.fn();
		const onSelect = vi.fn();
		render(SplitButton, {
			props: {
				label: 'Reply',
				items,
				disabled: true,
				onclick,
				onSelect
			}
		});

		const primary = screen.getByRole('button', { name: 'Reply' });
		const trigger = screen.getByRole('button', { name: 'More options' });
		expect(primary).toBeDisabled();
		expect(trigger).toBeDisabled();

		await fireEvent.click(primary);
		await fireEvent.click(trigger);
		await fireEvent.keyDown(trigger, { key: 'ArrowDown' });
		expect(onclick).not.toHaveBeenCalled();
		expect(onSelect).not.toHaveBeenCalled();
		expect(screen.queryByRole('menu')).toBeNull();
	});

	it('consumes first Escape before an enclosing focusTrap and releases Escape after closing', async () => {
		const host = document.createElement('div');
		host.tabIndex = -1;
		document.body.appendChild(host);
		const onTrapEscape = vi.fn();
		const trap = focusTrap(host, { onEscape: onTrapEscape });

		try {
			render(SplitButton, {
				target: host,
				props: { label: 'Reply', items }
			});
			const trigger = screen.getByRole('button', { name: 'More options' });
			await fireEvent.keyDown(trigger, { key: 'ArrowDown' });
			await tick();
			const firstItem = screen.getAllByRole('menuitem')[0];
			expect(firstItem).toHaveFocus();

			await fireEvent.keyDown(firstItem, { key: 'Escape' });
			expect(screen.queryByRole('menu')).toBeNull();
			expect(trigger).toHaveFocus();
			expect(onTrapEscape).not.toHaveBeenCalled();

			await fireEvent.keyDown(trigger, { key: 'Escape' });
			expect(onTrapEscape).toHaveBeenCalledTimes(1);
		} finally {
			trap.destroy();
			host.remove();
		}
	});

	it('uses semantic tokens only, forced-colors rules, and zero press-scale', () => {
		const src = readFileSync(
			join(dirname(fileURLToPath(import.meta.url)), 'SplitButton.svelte'),
			'utf-8'
		);
		expect(src).toContain('var(--focus-ring)');
		expect(src).toContain('@media (forced-colors: active)');
		expect(src).not.toMatch(/var\(--(gray|indigo)-/);
		expect(src).not.toMatch(/transform:\s*scale/);
	});
});
