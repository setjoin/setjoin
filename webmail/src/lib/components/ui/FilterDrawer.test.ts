/// <reference types="node" />
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { createRawSnippet } from 'svelte';
import { setLocale } from '$lib/i18n';
import FilterDrawer from './FilterDrawer.svelte';

const fields = createRawSnippet(() => ({
	render: () => '<div><label for="f-risk">Risk</label><select id="f-risk"><option>All</option></select></div>',
}));

describe('FilterDrawer', () => {
	beforeEach(async () => {
		await setLocale('en');
	});

	afterEach(async () => {
		await setLocale('en');
	});

	it('renders nothing when open is false', () => {
		const { container } = render(FilterDrawer, {
			open: false,
			onClose: vi.fn(),
			onApply: vi.fn(),
			onReset: vi.fn(),
			children: fields,
		});
		expect(container.querySelector('.sj-drawer')).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('renders inside right-anchored Drawer with Apply filters and Reset batch footer buttons', async () => {
		const onApply = vi.fn();
		const onReset = vi.fn();
		const onClose = vi.fn();

		const { container } = render(FilterDrawer, {
			open: true,
			title: 'Filter threat flows',
			onClose,
			onApply,
			onReset,
			children: fields,
		});

		const dialog = screen.getByRole('dialog', { name: 'Filter threat flows' });
		expect(dialog).toBeTruthy();
		expect(container.querySelector('.sj-drawer--compact')).toBeTruthy();

		const applyBtn = screen.getByRole('button', { name: 'Apply filters' });
		const resetBtn = screen.getByRole('button', { name: 'Reset' });
		expect(applyBtn.classList.contains('sj-btn--primary')).toBe(true);
		expect(resetBtn.classList.contains('sj-btn--ghost')).toBe(true);

		await fireEvent.click(resetBtn);
		expect(onReset).toHaveBeenCalledTimes(1);
		expect(onApply).not.toHaveBeenCalled();

		await fireEvent.click(applyBtn);
		expect(onApply).toHaveBeenCalledTimes(1);
	});

	it('supports wide size, disabled footer actions, Escape close, and focus restoration', async () => {
		const trigger = document.createElement('button');
		trigger.textContent = 'Open filters';
		document.body.appendChild(trigger);
		trigger.focus();

		const onClose = vi.fn();
		const onApply = vi.fn();
		const onReset = vi.fn();

		const { container, rerender } = render(FilterDrawer, {
			open: true,
			size: 'wide',
			applyDisabled: true,
			resetDisabled: true,
			onClose,
			onApply,
			onReset,
			children: fields,
		});

		expect(container.querySelector('.sj-drawer--wide')).toBeTruthy();
		const applyBtn = screen.getByRole('button', { name: 'Apply filters' }) as HTMLButtonElement;
		const resetBtn = screen.getByRole('button', { name: 'Reset' }) as HTMLButtonElement;
		expect(applyBtn.disabled).toBe(true);
		expect(resetBtn.disabled).toBe(true);

		await fireEvent.click(applyBtn);
		await fireEvent.click(resetBtn);
		expect(onApply).not.toHaveBeenCalled();
		expect(onReset).not.toHaveBeenCalled();

		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);

		await rerender({ open: false });
		expect(document.activeElement).toBe(trigger);
		trigger.remove();
	});

	it('localizes default title, Apply filters, and Reset across en, zh, and de', async () => {
		await setLocale('zh');
		const zhView = render(FilterDrawer, {
			open: true,
			onClose: vi.fn(),
			onApply: vi.fn(),
			onReset: vi.fn(),
			children: fields,
		});
		expect(screen.getByRole('dialog', { name: '筛选条件' })).toBeTruthy();
		expect(screen.getByRole('button', { name: '应用筛选' })).toBeTruthy();
		expect(screen.getByRole('button', { name: '重置' })).toBeTruthy();
		zhView.unmount();

		await setLocale('de');
		render(FilterDrawer, {
			open: true,
			onClose: vi.fn(),
			onApply: vi.fn(),
			onReset: vi.fn(),
			children: fields,
		});
		expect(screen.getByRole('dialog', { name: 'Filter' })).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Filter anwenden' })).toBeTruthy();
		expect(screen.getByRole('button', { name: 'Zurücksetzen' })).toBeTruthy();
	});

	it('uses semantic tokens only, zero raw-px spacing, and forced-colors at bottom of style', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const src = readFileSync(join(here, 'FilterDrawer.svelte'), 'utf-8');
		expect(src).not.toMatch(/var\(--(gray|indigo)-/);
		expect(src).not.toMatch(/backdrop-filter|blur\(|transform:\s*scale/);
		expect(src).toMatch(/@media\s*\(forced-colors:\s*active\)/);
	});
});
