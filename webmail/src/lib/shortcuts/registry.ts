/**
 * Single-source keyboard shortcut registry covering actually wired Global,
 * Mail, and Meet shortcuts. Consumed by CommandPalette and KeyboardShortcutsDialog.
 */

export type ShortcutCategory = 'global' | 'mail' | 'meet';

export interface ShortcutDef {
	id: string;
	category: ShortcutCategory;
	/** Primary key token matching KeyboardEvent.key (or display token). */
	key: string;
	/** True when the shortcut uses Cmd on Apple platforms and Ctrl elsewhere. */
	mod?: boolean;
	/** Optional multiple key caps for paired navigation shortcuts (e.g. arrows). */
	keys?: readonly string[];
	/** Translation key describing the action. */
	labelKey: string;
}

export const SHORTCUT_CATEGORIES: readonly ShortcutCategory[] = ['global', 'mail', 'meet'];

export const SHORTCUT_REGISTRY: readonly ShortcutDef[] = [
	// ── Global ──
	{
		id: 'global.command_palette',
		category: 'global',
		key: 'k',
		mod: true,
		labelKey: 'shortcuts.global.command_palette',
	},
	{
		id: 'global.shortcuts',
		category: 'global',
		key: '?',
		labelKey: 'shortcuts.global.shortcuts_dialog',
	},
	{
		id: 'global.close',
		category: 'global',
		key: 'Escape',
		keys: ['Esc'],
		labelKey: 'shortcuts.global.close_dialog',
	},

	// ── Mail (inbox/+page.svelte via EMAIL_SHORTCUTS) ──
	{
		id: 'mail.compose',
		category: 'mail',
		key: 'c',
		labelKey: 'shortcuts.mail.compose',
	},
	{
		id: 'mail.next_message',
		category: 'mail',
		key: 'j',
		labelKey: 'shortcuts.mail.next_message',
	},
	{
		id: 'mail.prev_message',
		category: 'mail',
		key: 'k',
		labelKey: 'shortcuts.mail.prev_message',
	},
	{
		id: 'mail.reply',
		category: 'mail',
		key: 'r',
		labelKey: 'shortcuts.mail.reply',
	},
	{
		id: 'mail.reply_all',
		category: 'mail',
		key: 'a',
		labelKey: 'shortcuts.mail.reply_all',
	},
	{
		id: 'mail.forward',
		category: 'mail',
		key: 'f',
		labelKey: 'shortcuts.mail.forward',
	},
	{
		id: 'mail.archive',
		category: 'mail',
		key: 'e',
		labelKey: 'shortcuts.mail.archive',
	},
	{
		id: 'mail.delete',
		category: 'mail',
		key: '#',
		labelKey: 'shortcuts.mail.delete',
	},
	{
		id: 'mail.star',
		category: 'mail',
		key: 's',
		labelKey: 'shortcuts.mail.star',
	},
	{
		id: 'mail.snooze',
		category: 'mail',
		key: 'z',
		labelKey: 'shortcuts.mail.snooze',
	},
	{
		id: 'mail.mark_read',
		category: 'mail',
		key: 'i',
		labelKey: 'shortcuts.mail.mark_read',
	},
	{
		id: 'mail.mark_unread',
		category: 'mail',
		key: 'u',
		labelKey: 'shortcuts.mail.mark_unread',
	},
	{
		id: 'mail.search',
		category: 'mail',
		key: '/',
		labelKey: 'shortcuts.mail.search',
	},

	// ── Meet (ControlsBar.svelte & PresentationStage.svelte) ──
	{
		id: 'meet.toggle_mic',
		category: 'meet',
		key: 'm',
		labelKey: 'shortcuts.meet.toggle_mic',
	},
	{
		id: 'meet.toggle_camera',
		category: 'meet',
		key: 'e',
		mod: true,
		labelKey: 'shortcuts.meet.toggle_camera',
	},
	{
		id: 'meet.slides',
		category: 'meet',
		key: 'ArrowLeft',
		keys: ['←', '→'],
		labelKey: 'shortcuts.meet.slides',
	},
];

const SHORTCUT_BY_ID = new Map(SHORTCUT_REGISTRY.map((s) => [s.id, s]));

/** Detect whether the current host uses Apple Command (⌘) modifier conventions. */
export function isApplePlatform(
	nav: Pick<Navigator, 'platform' | 'userAgent'> | null | undefined =
		typeof navigator !== 'undefined' ? navigator : null
): boolean {
	if (!nav) return false;
	const platform = (nav.platform ?? '').toUpperCase();
	if (platform.includes('MAC') || platform.includes('IPHONE') || platform.includes('IPAD') || platform.includes('IPOD')) {
		return true;
	}
	return /Mac|iPhone|iPad|iPod/i.test(nav.userAgent ?? '');
}

function displayKeyToken(key: string): string {
	return key.length === 1 ? key.toUpperCase() : key;
}

/** Return individual display key-cap tokens for a shortcut definition. */
export function formatShortcutParts(
	def: Pick<ShortcutDef, 'key' | 'mod' | 'keys'>,
	apple: boolean = isApplePlatform()
): string[] {
	if (def.keys && def.keys.length > 0) {
		return [...def.keys];
	}
	const keyToken = displayKeyToken(def.key);
	if (def.mod) {
		return [apple ? `⌘${keyToken}` : `Ctrl+${keyToken}`];
	}
	return [keyToken];
}

/** Format a shortcut definition into a compact human-readable label. */
export function formatShortcut(
	def: Pick<ShortcutDef, 'key' | 'mod' | 'keys'>,
	apple: boolean = isApplePlatform()
): string {
	return formatShortcutParts(def, apple).join(' / ');
}

/** Format a registered shortcut by id, returning '' if not found. */
export function formatShortcutById(id: string, apple: boolean = isApplePlatform()): string {
	const def = SHORTCUT_BY_ID.get(id);
	return def ? formatShortcut(def, apple) : '';
}

/** Return all shortcuts belonging to a given category in declared order. */
export function shortcutsForCategory(category: ShortcutCategory): readonly ShortcutDef[] {
	return SHORTCUT_REGISTRY.filter((s) => s.category === category);
}
