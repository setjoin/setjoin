/// <reference types="node" />
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, within } from '@testing-library/svelte/svelte5';
import { createRawSnippet } from 'svelte';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setLocale } from '$lib/i18n';
import Drawer from './Drawer.svelte';
import Dialog from './Dialog.svelte';

const body = createRawSnippet(() => ({ render: () => '<div><p>Drawer body</p><button type="button">Inner action</button></div>' }));
const headerActions = createRawSnippet(() => ({ render: () => '<button type="button">Filter</button>' }));
const footer = createRawSnippet(() => ({ render: () => '<button type="button">Apply</button>' }));

function stubMatchMedia(matches: boolean) {
	const listeners = new Set<(e: MediaQueryListEvent) => void>();
	let current = matches;
	vi.stubGlobal(
		'matchMedia',
		vi.fn((query: string) => ({
			matches: current,
			media: query,
			onchange: null,
			addEventListener: (_type: string, fn: (e: MediaQueryListEvent) => void) => listeners.add(fn),
			removeEventListener: (_type: string, fn: (e: MediaQueryListEvent) => void) => listeners.delete(fn),
			addListener: () => {},
			removeListener: () => {},
			dispatchEvent: () => true,
		})),
	);
	return {
		setMatches(next: boolean) {
			current = next;
			const event = { matches: next } as MediaQueryListEvent;
			for (const fn of listeners) fn(event);
		},
	};
}

describe('Drawer', () => {
	beforeEach(async () => {
		await setLocale('en');
	});

	afterEach(async () => {
		vi.unstubAllGlobals();
		await setLocale('en');
	});

	it('renders nothing when open is false', () => {
		const { container } = render(Drawer, { open: false, title: 'Details', children: body });
		expect(container.querySelector('.sj-drawer')).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('renders title, headerActions, body, and footer when open', () => {
		render(Drawer, {
			open: true,
			title: 'Version history',
			mode: 'inline',
			headerActions,
			footer,
			children: body,
		});
		expect(screen.getByText('Version history')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Filter' })).toBeTruthy();
		expect(screen.getByText('Drawer body')).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Apply' })).toBeTruthy();
	});

	it('applies compact (default) and wide size classes and data attributes', () => {
		const compact = render(Drawer, { open: true, title: 'Compact', mode: 'inline', children: body });
		const compactEl = compact.container.querySelector('.sj-drawer') as HTMLElement;
		expect(compactEl.classList.contains('sj-drawer--compact')).toBe(true);
		expect(compactEl.getAttribute('data-drawer-size')).toBe('compact');
		compact.unmount();

		const wide = render(Drawer, { open: true, title: 'Wide', size: 'wide', mode: 'inline', children: body });
		const wideEl = wide.container.querySelector('.sj-drawer') as HTMLElement;
		expect(wideEl.classList.contains('sj-drawer--wide')).toBe(true);
		expect(wideEl.getAttribute('data-drawer-size')).toBe('wide');
	});

	it('in inline mode renders a non-blocking <aside> without role=dialog, scrim, or focus hijack', async () => {
		const outside = document.createElement('button');
		outside.textContent = 'Outside trigger';
		document.body.appendChild(outside);
		outside.focus();

		const onClose = vi.fn();
		const { container } = render(Drawer, {
			open: true,
			title: 'Properties',
			ariaLabel: 'File properties',
			mode: 'inline',
			onClose,
			children: body,
		});

		const aside = screen.getByRole('complementary', { name: 'File properties' });
		expect(aside.tagName).toBe('ASIDE');
		expect(aside.getAttribute('aria-modal')).toBeNull();
		expect(container.querySelector('.sj-drawer-scrim')).toBeNull();
		expect(document.activeElement).toBe(outside);

		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onClose).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
		expect(onClose).toHaveBeenCalledTimes(1);
		outside.remove();
	});

	it('in overlay mode renders scrim + role="dialog" + aria-modal="true" and respects lightDismiss', async () => {
		const onClose = vi.fn();
		const { container, rerender } = render(Drawer, {
			open: true,
			title: 'Filters',
			mode: 'overlay',
			onClose,
			children: body,
		});

		const dialog = screen.getByRole('dialog', { name: 'Filters' });
		expect(dialog.getAttribute('aria-modal')).toBe('true');
		expect(dialog.getAttribute('tabindex')).toBe('-1');
		const scrim = container.querySelector('.sj-drawer-scrim') as HTMLElement;
		expect(scrim).toBeTruthy();

		await fireEvent.click(scrim);
		expect(onClose).toHaveBeenCalledTimes(1);

		onClose.mockClear();
		await rerender({ lightDismiss: false });
		await fireEvent.click(scrim);
		expect(onClose).not.toHaveBeenCalled();
	});

	it('in overlay mode uses ariaLabel when provided while keeping visible title', () => {
		render(Drawer, {
			open: true,
			title: 'report.pdf',
			ariaLabel: 'Version timeline',
			mode: 'overlay',
			children: body,
		});
		expect(screen.getByRole('dialog', { name: 'Version timeline' })).toBeTruthy();
		expect(screen.getByText('report.pdf')).toBeTruthy();
	});

	it('falls back to the visible title for blank drawer and scroll region labels', async () => {
		const { rerender } = render(Drawer, {
			open: true, title: 'Details', mode: 'overlay', ariaLabel: '   ', children: body,
		});
		const dialog = screen.getByRole('dialog', { name: 'Details' });
		expect(within(dialog).getByRole('region', { name: 'Details' })).toHaveAttribute('tabindex', '0');

		await rerender({ mode: 'inline', ariaLabel: '' });
		const aside = screen.getByRole('complementary', { name: 'Details' });
		expect(within(aside).getByRole('region', { name: 'Details' })).toHaveAttribute('tabindex', '0');
	});

	it('keeps a static scroll body reachable in the overlay focus cycle and inline', async () => {
		const { rerender } = render(Drawer, {
			open: true,
			title: 'Details',
			mode: 'overlay',
			onClose: vi.fn(),
			children: createRawSnippet(() => ({ render: () => '<p>Read-only details</p>' })),
		});
		const region = screen.getByRole('region', { name: 'Details' });
		expect(region).toHaveAttribute('tabindex', '0');
		expect(region).toContainElement(screen.getByText('Read-only details'));
		const close = screen.getByRole('button', { name: 'Close' });
		close.focus();
		await fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
		expect(region).toHaveFocus();
		await fireEvent.keyDown(region, { key: 'Tab' });
		expect(close).toHaveFocus();

		await rerender({ mode: 'inline', ariaLabel: 'File details' });
		const inline = screen.getByRole('region', { name: 'File details' });
		expect(inline).toHaveAttribute('tabindex', '0');
		inline.focus();
		expect(inline).toHaveFocus();
	});

	it('in overlay mode traps Tab focus, closes on Escape, and restores focus to triggering control', async () => {
		const trigger = document.createElement('button');
		trigger.textContent = 'Open drawer';
		document.body.appendChild(trigger);
		trigger.focus();

		const onClose = vi.fn();
		const { rerender } = render(Drawer, {
			open: true,
			title: 'Inspector',
			mode: 'overlay',
			onClose,
			children: body,
			footer,
		});

		const dialog = screen.getByRole('dialog', { name: 'Inspector' });
		expect(document.activeElement).toBe(dialog);

		const buttons = within(dialog).getAllByRole('button');
		const first = buttons[0];
		const last = buttons[buttons.length - 1];
		last.focus();
		await fireEvent.keyDown(document, { key: 'Tab' });
		expect(document.activeElement).toBe(first);
		await fireEvent.keyDown(document, { key: 'Tab', shiftKey: true });
		expect(document.activeElement).toBe(last);

		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);
		await rerender({ open: false });
		expect(document.activeElement).toBe(trigger);
		trigger.remove();
	});

	it('in responsive mode switches dynamically between inline (>=1280px) and overlay (<=1279px)', async () => {
		const mq = stubMatchMedia(false);
		const onClose = vi.fn();
		const { container } = render(Drawer, {
			open: true,
			title: 'Responsive',
			mode: 'responsive',
			onClose,
			children: body,
		});

		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('complementary', { name: 'Responsive' })).toBeTruthy();
		expect(container.querySelector('.sj-drawer-scrim')).toBeNull();

		mq.setMatches(true);
		await vi.waitFor(() => {
			expect(screen.getByRole('dialog', { name: 'Responsive' })).toBeTruthy();
		});
		expect(container.querySelector('.sj-drawer-scrim')).toBeTruthy();

		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);

		mq.setMatches(false);
		await vi.waitFor(() => {
			expect(screen.queryByRole('dialog')).toBeNull();
		});
		expect(container.querySelector('.sj-drawer-scrim')).toBeNull();
	});

	it('shares focusTrap stack with nested Dialog so Escape closes only the topmost Dialog and restores focus inside Drawer', async () => {
		const pageTrigger = document.createElement('button');
		pageTrigger.textContent = 'File row';
		document.body.appendChild(pageTrigger);
		pageTrigger.focus();

		const onDrawerClose = vi.fn();
		const onDialogClose = vi.fn();

		const drawerRender = render(Drawer, {
			open: true,
			title: 'Version history',
			mode: 'overlay',
			onClose: onDrawerClose,
			children: body,
		});

		const innerBtn = screen.getByRole('button', { name: 'Inner action' });
		innerBtn.focus();
		expect(document.activeElement).toBe(innerBtn);

		const dialogRender = render(Dialog, {
			open: true,
			title: 'Compare versions',
			onClose: onDialogClose,
			children: createRawSnippet(() => ({ render: () => '<p>Diff</p>' })),
		});

		const dialogs = screen.getAllByRole('dialog');
		expect(dialogs).toHaveLength(2);
		expect(document.activeElement).toBe(dialogs[1]);

		// Escape closes ONLY the topmost Dialog
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onDialogClose).toHaveBeenCalledTimes(1);
		expect(onDrawerClose).not.toHaveBeenCalled();

		// Unmounting/closing the Dialog restores focus to innerBtn inside Drawer
		dialogRender.unmount();
		expect(document.activeElement).toBe(innerBtn);

		// Next Escape closes the Drawer and restores focus to pageTrigger
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onDrawerClose).toHaveBeenCalledTimes(1);
		drawerRender.unmount();
		expect(document.activeElement).toBe(pageTrigger);
		pageTrigger.remove();
	});

	it('localizes the close button across en, zh, and de', async () => {
		await setLocale('zh');
		const zhRender = render(Drawer, { open: true, title: 'T', onClose: vi.fn(), children: body });
		expect(screen.getByRole('button', { name: '关闭' })).toBeTruthy();
		zhRender.unmount();

		await setLocale('de');
		render(Drawer, { open: true, title: 'T', onClose: vi.fn(), children: body });
		expect(screen.getByRole('button', { name: 'Schließen' })).toBeTruthy();
	});

	it('uses semantic tokens, 767px full-sheet rule, and forced-colors support in stylesheet', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const src = readFileSync(join(here, 'Drawer.svelte'), 'utf-8');
		expect(src).toContain('var(--drawer-width-compact)');
		expect(src).toContain('var(--drawer-width-wide)');
		expect(src).toMatch(/@media\s*\(max-width:\s*767px\)/);
		expect(src).toMatch(/width:\s*100vw/);
		expect(src).toMatch(/@media\s*\(forced-colors:\s*active\)/);
		expect(src).not.toMatch(/var\(--(gray|indigo)-/);
		expect(src).not.toMatch(/backdrop-filter|blur\(|transform:\s*scale/);
	});
});
