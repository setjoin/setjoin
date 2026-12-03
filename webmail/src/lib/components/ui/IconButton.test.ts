import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render, fireEvent, screen } from '@testing-library/svelte/svelte5';
import { createRawSnippet, tick } from 'svelte';
import IconButton from './IconButton.svelte';

const icon = createRawSnippet(() => ({ render: () => `<svg data-icon="archive"></svg>` }));

describe('IconButton', () => {
	it('exposes label as accessible name and shows accessible Tooltip instead of native title', async () => {
		render(IconButton, { props: { label: 'Archive', children: icon } });
		const btn = screen.getByRole('button', { name: 'Archive' });
		expect(btn).toHaveAttribute('aria-label', 'Archive');
		expect(btn).not.toHaveAttribute('title');
		expect(btn).toHaveAttribute('type', 'button');

		await fireEvent.focusIn(btn);
		await tick();
		expect(screen.getByRole('tooltip')).toHaveTextContent('Archive');
	});

	it('allows the tooltip and optional shortcut badge to differ without changing the accessible name', async () => {
		render(IconButton, {
			props: { label: 'Compose', tooltip: 'Read-only mailbox', shortcut: 'C', children: icon }
		});
		const btn = screen.getByRole('button', { name: 'Compose' });
		expect(btn).toHaveAttribute('aria-label', 'Compose');
		expect(btn).not.toHaveAttribute('title');

		await fireEvent.focusIn(btn);
		await tick();
		const tip = screen.getByRole('tooltip');
		expect(tip).toHaveTextContent('Read-only mailbox');
		expect(tip.querySelector('kbd')?.textContent).toBe('C');
	});

	it('defaults to ghost md', () => {
		render(IconButton, { props: { label: 'Archive', children: icon } });
		const btn = screen.getByRole('button');
		expect(btn.classList.contains('sj-iconbtn--md')).toBe(true);
		expect(btn.classList.contains('sj-iconbtn--outline')).toBe(false);
		expect(btn.classList.contains('sj-iconbtn--active')).toBe(false);
	});

	it('applies outline variant, sm size, and active state', () => {
		render(IconButton, {
			props: { label: 'Snooze', variant: 'outline', size: 'sm', active: true, children: icon }
		});
		const btn = screen.getByRole('button');
		expect(btn.classList.contains('sj-iconbtn--outline')).toBe(true);
		expect(btn.classList.contains('sj-iconbtn--sm')).toBe(true);
		expect(btn.classList.contains('sj-iconbtn--active')).toBe(true);
	});

	it('renders the icon snippet', () => {
		const { container } = render(IconButton, { props: { label: 'Archive', children: icon } });
		expect(container.querySelector('svg[data-icon="archive"]')).not.toBeNull();
	});

	it('calls onclick when clicked and not when disabled', async () => {
		const onclick = vi.fn();
		const first = render(IconButton, { props: { label: 'Archive', onclick, children: icon } });
		await fireEvent.click(first.getByRole('button'));
		expect(onclick).toHaveBeenCalledTimes(1);
		first.unmount();

		const onclickDisabled = vi.fn();
		const second = render(IconButton, {
			props: { label: 'Archive', onclick: onclickDisabled, disabled: true, children: icon }
		});
		const btn = second.getByRole('button');
		expect(btn).toBeDisabled();
		await fireEvent.click(btn);
		expect(onclickDisabled).not.toHaveBeenCalled();
	});

	it('wires semantic hover/pressed/selected tokens with zero base-palette reads or press-scale', () => {
		const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'IconButton.svelte'), 'utf-8');
		expect(src).toContain('var(--surface-hover)');
		expect(src).toContain('var(--surface-pressed)');
		expect(src).toContain('var(--surface-selected-hover)');
		expect(src).toContain('var(--surface-selected-active)');
		expect(src).toContain('var(--border-hover)');
		expect(src).not.toMatch(/var\(--(gray|indigo)-/);
		expect(src).not.toMatch(/transform:\s*scale/);
	});
});
