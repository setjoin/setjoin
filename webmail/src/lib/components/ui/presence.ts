/**
 * Five-state intra-organization local presence contract and structural
 * federation omission guard (DESIGN_PATTERNS.md §3.4).
 */

export type LocalPresence = 'available' | 'busy' | 'dnd' | 'away' | 'offline';
export type LocalPresenceGlyph = 'check' | 'busy' | 'dnd' | 'away' | 'offline';

export interface LocalPresenceMeta {
	state: LocalPresence;
	i18nKey: `presence.${LocalPresence}`;
	className: `avatar__presence--${LocalPresence}`;
	glyph: LocalPresenceGlyph;
}

export const LOCAL_PRESENCE_META: Record<LocalPresence, LocalPresenceMeta> = {
	available: {
		state: 'available',
		i18nKey: 'presence.available',
		className: 'avatar__presence--available',
		glyph: 'check',
	},
	busy: {
		state: 'busy',
		i18nKey: 'presence.busy',
		className: 'avatar__presence--busy',
		glyph: 'busy',
	},
	dnd: {
		state: 'dnd',
		i18nKey: 'presence.dnd',
		className: 'avatar__presence--dnd',
		glyph: 'dnd',
	},
	away: {
		state: 'away',
		i18nKey: 'presence.away',
		className: 'avatar__presence--away',
		glyph: 'away',
	},
	offline: {
		state: 'offline',
		i18nKey: 'presence.offline',
		className: 'avatar__presence--offline',
		glyph: 'offline',
	},
} as const;

/**
 * Structural fail-closed guard for intra-org local presence.
 * Returns `undefined` whenever the surface or subject is federated or external,
 * or when `presence` is missing or invalid.
 */
export function resolveLocalPresence(input: {
	presence?: LocalPresence | null;
	federated?: boolean;
	external?: boolean;
}): LocalPresence | undefined {
	const { federated = false, external = false } = input;
	if (federated !== false || external !== false) {
		return undefined;
	}
	const candidate = input.presence;
	if (typeof candidate !== 'string' || !Object.hasOwn(LOCAL_PRESENCE_META, candidate)) {
		return undefined;
	}
	return candidate;
}
