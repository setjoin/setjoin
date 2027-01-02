import { describe, it, expect, afterEach } from 'vitest';
import { setLocale } from '$lib/i18n';
import { EMAIL_SHORTCUTS } from '$lib/hooks/useKeyboard.svelte';
import { COMMAND_PALETTE_SHORTCUT } from './format';
import {
	SHORTCUT_CATEGORIES,
	SHORTCUT_REGISTRY,
	formatShortcut,
	formatShortcutById,
	formatShortcutParts,
	isApplePlatform,
	shortcutsForCategory,
} from './registry';

describe('shortcuts registry', () => {
	afterEach(() => {
		setLocale('en');
	});

	it('detects Apple platforms from platform or userAgent', () => {
		expect(isApplePlatform({ platform: 'MacIntel', userAgent: '' })).toBe(true);
		expect(isApplePlatform({ platform: '', userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)' })).toBe(true);
		expect(isApplePlatform({ platform: 'Win32', userAgent: 'Windows NT 10.0' })).toBe(false);
		expect(isApplePlatform({ platform: 'Linux x86_64', userAgent: 'X11; Linux x86_64' })).toBe(false);
		expect(isApplePlatform(null)).toBe(false);
	});

	it('keeps Ctrl for Android model names containing "mac"', () => {
		const apple = isApplePlatform({
			platform: 'Linux armv8l',
			userAgent: 'Mozilla/5.0 (Linux; Android 9; motorola one macro) AppleWebKit/537.36',
		});
		expect(apple).toBe(false);
		expect(formatShortcutById('global.command_palette', apple)).toBe('Ctrl+K');
	});

	it.each(['Macintosh', 'Mac OS X', 'macOS'])('recognizes the %s user agent token alone', (token) => {
		const apple = isApplePlatform({ platform: '', userAgent: `Mozilla/5.0 (${token})` });
		expect(formatShortcutById('global.command_palette', apple)).toBe('⌘K');
	});

	it('formats OS-aware modifier shortcuts cleanly', () => {
		expect(SHORTCUT_REGISTRY.find(shortcut => shortcut.id === 'global.command_palette'))
			.toBe(COMMAND_PALETTE_SHORTCUT);
		expect(formatShortcutById('global.command_palette', true)).toBe('⌘K');
		expect(formatShortcutById('global.command_palette', false)).toBe('Ctrl+K');
		expect(formatShortcutById('meet.toggle_camera', true)).toBe('⌘E');
		expect(formatShortcutById('meet.toggle_camera', false)).toBe('Ctrl+E');
		expect(formatShortcutById('global.shortcuts', true)).toBe('?');
		expect(formatShortcutById('global.shortcuts', false)).toBe('?');
	});

	it('covers global, mail, and meet categories with no phantom G-* chords', () => {
		expect(SHORTCUT_CATEGORIES).toEqual(['global', 'mail', 'meet']);
		const ids = SHORTCUT_REGISTRY.map((s) => s.id);
		expect(new Set(ids).size).toBe(ids.length);

		for (const def of SHORTCUT_REGISTRY) {
			const formatted = formatShortcut(def, false);
			expect(formatted).not.toMatch(/^G\s/i);
			expect(formatShortcutParts(def, false).length).toBeGreaterThan(0);
		}

		expect(shortcutsForCategory('global').length).toBeGreaterThanOrEqual(3);
		expect(shortcutsForCategory('mail').length).toBeGreaterThanOrEqual(13);
		expect(shortcutsForCategory('meet').length).toBeGreaterThanOrEqual(3);
	});

	it('keeps Mail shortcut keys aligned with EMAIL_SHORTCUTS', () => {
		const mailShortcuts = shortcutsForCategory('mail');
		const keys = new Set(mailShortcuts.map((s) => s.key));
		const wiredMailKeys = [
			EMAIL_SHORTCUTS.compose,
			EMAIL_SHORTCUTS.nextMessage,
			EMAIL_SHORTCUTS.prevMessage,
			EMAIL_SHORTCUTS.reply,
			EMAIL_SHORTCUTS.replyAll,
			EMAIL_SHORTCUTS.forward,
			EMAIL_SHORTCUTS.archive,
			EMAIL_SHORTCUTS.delete,
			EMAIL_SHORTCUTS.star,
			EMAIL_SHORTCUTS.snooze,
			EMAIL_SHORTCUTS.markRead,
			EMAIL_SHORTCUTS.markUnread,
			EMAIL_SHORTCUTS.search,
		];
		for (const key of wiredMailKeys) {
			expect(keys.has(key)).toBe(true);
		}
	});

	it('resolves every category and shortcut labelKey across en, zh, and de', async () => {
		const { t, loadLocale } = await import('$lib/i18n');
		await Promise.all([loadLocale('en'), loadLocale('zh'), loadLocale('de')]);
		for (const loc of ['en', 'zh', 'de'] as const) {
			setLocale(loc);
			for (const cat of SHORTCUT_CATEGORIES) {
				const catKey = `shortcuts.category.${cat}`;
				expect(t(catKey)).not.toBe(catKey);
			}
			for (const def of SHORTCUT_REGISTRY) {
				expect(t(def.labelKey)).not.toBe(def.labelKey);
			}
		}
	});
});
