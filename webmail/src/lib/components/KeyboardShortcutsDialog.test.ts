import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { loadLocale, setLocale } from '$lib/i18n';
import KeyboardShortcutsDialog from './KeyboardShortcutsDialog.svelte';

describe('KeyboardShortcutsDialog', () => {
	beforeEach(async () => {
		await Promise.all([loadLocale('en'), loadLocale('zh'), loadLocale('de')]);
		setLocale('en');
	});

	afterEach(() => {
		setLocale('en');
		vi.restoreAllMocks();
	});

	it('is hidden when open=false', () => {
		render(KeyboardShortcutsDialog, { open: false });
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('makes the read-only shortcuts list reachable for keyboard scrolling', () => {
		render(KeyboardShortcutsDialog, { open: true });
		const list = screen.getByRole('region', { name: 'Keyboard shortcuts' });
		expect(list.tabIndex).toBe(0);
		list.focus();
		expect(list).toHaveFocus();
		expect(list).toContainElement(screen.getByText('Compose new message'));
	});

	it('renders accessible dialog with Global, Mail, and Meet shortcut sections from registry', () => {
		render(KeyboardShortcutsDialog, { open: true });
		const dialog = screen.getByRole('dialog');
		expect(dialog.getAttribute('aria-modal')).toBe('true');
		const titleId = dialog.getAttribute('aria-labelledby');
		expect(titleId).toBeTruthy();
		expect(document.getElementById(titleId!)?.textContent).toBe('Keyboard shortcuts');

		expect(screen.getByRole('heading', { name: 'Global' })).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Mail' })).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Meet' })).toBeInTheDocument();

		expect(screen.getByText('Open command palette')).toBeInTheDocument();
		expect(screen.getByText('Compose new message')).toBeInTheDocument();
		expect(screen.getByText('Mute or unmute microphone')).toBeInTheDocument();
		expect(dialog.textContent).not.toMatch(/\bG\s+[ISDTCPK,]/);
	});

	it('localizes title, headings, and descriptions across en, zh, and de', async () => {
		render(KeyboardShortcutsDialog, { open: true });

		setLocale('zh');
		await tick();
		expect(screen.getByText('键盘快捷键')).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: '全局' })).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: '邮件' })).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: '会议' })).toBeInTheDocument();
		expect(screen.getByText('打开命令面板')).toBeInTheDocument();

		setLocale('de');
		await tick();
		expect(screen.getByText('Tastaturkürzel')).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Global' })).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'E-Mail' })).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Meet' })).toBeInTheDocument();
		expect(screen.getByText('Befehlspalette öffnen')).toBeInTheDocument();
	});

	it('renders OS-aware modifier hints for Apple and non-Apple hosts', () => {
		const macRender = render(KeyboardShortcutsDialog, { open: true, apple: true });
		expect(macRender.getByText('⌘K')).toBeInTheDocument();
		expect(macRender.getByText('⌘E')).toBeInTheDocument();
		macRender.unmount();

		const winRender = render(KeyboardShortcutsDialog, { open: true, apple: false });
		expect(winRender.getByText('Ctrl+K')).toBeInTheDocument();
		expect(winRender.getByText('Ctrl+E')).toBeInTheDocument();
	});

	it('filters sections for guest sessions and capability-gated apps', () => {
		render(KeyboardShortcutsDialog, {
			open: true,
			guest: true,
			enabledApps: ['chat', 'meet'],
		});
		expect(screen.getByRole('heading', { name: 'Global' })).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Meet' })).toBeInTheDocument();
		expect(screen.queryByRole('heading', { name: 'Mail' })).toBeNull();
		expect(screen.queryByText('Compose new message')).toBeNull();
	});

	it('closes on Escape and close button and restores focus to trigger', async () => {
		const trigger = document.createElement('button');
		trigger.textContent = 'Trigger';
		document.body.appendChild(trigger);
		trigger.focus();

		const onClose = vi.fn();
		const { rerender } = render(KeyboardShortcutsDialog, { open: true, onclose: onClose });
		const dialog = screen.getByRole('dialog');

		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(onClose).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
		expect(onClose).toHaveBeenCalledTimes(2);

		await rerender({ open: false, onclose: onClose });
		expect(document.activeElement).toBe(trigger);
		trigger.remove();
	});

	it('uses defined --tracking-caps token without var() fallback literals in styles', () => {
		const src = readFileSync(
			join(process.cwd(), 'src/lib/components/KeyboardShortcutsDialog.svelte'),
			'utf-8'
		);
		const css = src.match(/<style>([\s\S]*?)<\/style>/)?.[1] ?? '';
		expect(css).not.toContain('--tracking-label');
		expect(css).not.toMatch(/var\(--[a-z0-9-]+,\s*[^)]+\)/);
		expect(css).toContain('var(--tracking-caps)');
	});
});
