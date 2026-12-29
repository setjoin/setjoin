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

// The topbar shows this binding before the full shortcuts list is needed.
export const COMMAND_PALETTE_SHORTCUT: ShortcutDef = {
	id: 'global.command_palette',
	category: 'global',
	key: 'k',
	mod: true,
	labelKey: 'shortcuts.global.command_palette',
};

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
	// Android user agents can include model names such as "motorola one macro".
	return /\bMac(?:intosh|OS|Intel|PPC|68K)?\b|iPhone|iPad|iPod/i.test(nav.userAgent ?? '');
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
