import type { Mailbox } from '$lib/types/jmap';

/**
 * Candidate mail location roles. Use isSystemLocation for a Mailbox:
 * Mailbox/get also derives these roles from the names of ordinary labels.
 * Archive = strip location tags; All Mail = exclude Trash/Spam.
 * Single source of truth — do not duplicate this list elsewhere.
 */
export const LOCATION_ROLES = [
	'inbox',
	'sent',
	'drafts',
	'trash',
	'spam',
	'archive',
	'junk',
] as const;

export type LocationRole = (typeof LOCATION_ROLES)[number];

const SYSTEM_TAG_ROLES: readonly string[] = [...LOCATION_ROLES, 'snoozed', 'scheduled', 'templates'];

/** The current Mailbox/get exposes tag_type='user' through management rights.
 * Prefer explicit tag metadata when present. Neither grants permission to write. */
export function isUserTag(mailbox: Mailbox): boolean {
	if (mailbox.tagType != null) return mailbox.tagType === 'user';
	return !mailbox.role || !SYSTEM_TAG_ROLES.includes(mailbox.role) ||
		mailbox.myRights?.mayRename === true || mailbox.myRights?.mayDelete === true;
}

export function isSystemLocation(mailbox: Mailbox | undefined): boolean {
	return !!mailbox && LOCATION_ROLES.some(role => role === mailbox.role) && !isUserTag(mailbox);
}

/**
 * Strip all location-group tag entries from a mailboxIds map.
 * Used by archive: result is the All Mail destination (no location tag).
 * Entries whose id is not found in the mailboxes list are kept (unknown = user tag).
 */
export function stripLocationTags(
	mailboxIds: Record<string, boolean>,
	mailboxes: Mailbox[],
): Record<string, boolean> {
	const mailboxMap = new Map(mailboxes.map((m) => [m.id, m]));
	return Object.fromEntries(
		Object.entries(mailboxIds).filter(([id]) => !isSystemLocation(mailboxMap.get(id))),
	);
}

export function userTags(mailboxes: Mailbox[]): Mailbox[] {
	return mailboxes.filter(isUserTag);
}

/**
 * Build a flat ordered list with depth for tree rendering from parentId references.
 */
export function buildTagTree(mailboxes: Mailbox[]): (Mailbox & { depth: number })[] {
	const map: Record<string, Mailbox & { depth: number }> = {};
	const result: (Mailbox & { depth: number })[] = [];

	for (const mb of mailboxes) {
		map[mb.id] = { ...mb, depth: 0 };
	}

	function walk(id: string, depth: number) {
		for (const mb of Object.values(map)) {
			const match = (!mb.parentId && !id && depth === 0) || mb.parentId === id;
			if (match && !result.some((r) => r.id === mb.id)) {
				mb.depth = depth;
				result.push(mb);
				walk(mb.id, depth + 1);
			}
		}
	}

	walk('', 0);

	// Include orphaned nodes (parent not found) at depth 0
	for (const mb of Object.values(map)) {
		if (!result.some((r) => r.id === mb.id)) {
			mb.depth = 0;
			result.push(mb);
		}
	}

	return result;
}

/**
 * Generate snooze preset labels and timestamps relative to now.
 *
 * Exactly the four kit §7 presets (in order):
 *   Later today, 18:00 · Tomorrow, configured morning · This weekend, Sat 9:00 · Next week, Mon 8:00
 * "Later today, 18:00" is dropped once 18:00 has passed (so the list shows the
 * remaining three after the evening). Labels match the kit fixture exactly.
 */
export function snoozePresets(now: Date = new Date()): { label: string; date: Date }[] {
	const weekday = now.getDay();

	const laterToday = new Date(now); laterToday.setHours(18, 0, 0, 0);

	const tomorrow = tomorrowMorning(now);

	// Next Saturday 09:00 (always strictly in the future).
	const saturday = new Date(now); saturday.setDate(saturday.getDate() + (6 - weekday)); saturday.setHours(9, 0, 0, 0);
	if (saturday <= now) saturday.setDate(saturday.getDate() + 7);

	// Next Monday 08:00.
	const nextMonday = new Date(now);
	const daysUntilMonday = weekday === 1 ? 7 : (8 - weekday) % 7 || 7;
	nextMonday.setDate(nextMonday.getDate() + daysUntilMonday); nextMonday.setHours(8, 0, 0, 0);

	const presets: { label: string; date: Date }[] = [];

	if (laterToday > now) {
		presets.push({ label: 'Later today, 18:00', date: laterToday });
	}
	presets.push({ label: `Tomorrow, ${tomorrow.getHours()}:00`, date: tomorrow });
	presets.push({ label: 'This weekend, Sat 9:00', date: saturday });
	presets.push({ label: 'Next week, Mon 8:00', date: nextMonday });

	return presets;
}

export function tomorrowMorning(now = new Date()): Date {
	const pref = typeof localStorage === 'undefined' ? null : localStorage.getItem('sj-snooze-morning');
	const date = new Date(now);
	date.setDate(date.getDate() + 1);
	date.setHours(pref === '7:00' ? 7 : pref === '9:00' ? 9 : 8, 0, 0, 0);
	return date;
}
