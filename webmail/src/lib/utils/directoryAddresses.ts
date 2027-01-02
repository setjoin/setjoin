// ARCH-004 — render a directory/GAL person's FULL address set on their card.
//
// The directory/GAL reducers (gal_search / directory_members / directory_search)
// now return a person's whole address set under `addresses`: the union of
// `users.email` (primary), `aliases.email` (every alias on their mailboxes), and
// `users.ad_upn` (UPN), deduplicated case-insensitively with the primary first.
//
// These pure helpers shape that array for display so DirectoryMemberList and the
// GAL card render identically. No business logic — the server owns the set; this
// only orders/partitions it for the UI.
import type { ContactCard, ContactEmail, ContactPhone, DirectoryAddress } from '$lib/types/jmap';
import { SvelteSet } from 'svelte/reactivity';

export interface NormalizedAddresses {
	/** The person's primary address (falls back to the first entry, then ''). */
	primary: string;
	/** Every address except the primary, in server order (aliases then UPN). */
	secondary: DirectoryAddress[];
	/** True when the person has more than one address (so the card shows the set). */
	hasMultiple: boolean;
}

/**
 * Normalize a directory/GAL person's address set for the card.
 *
 * Deduplicates case-insensitively (the server already does, but a stray duplicate
 * — e.g. a primary that also appears as an alias — must never render twice),
 * keeps the primary first, and partitions the rest as `secondary`. A bare
 * `primaryFallback` (the legacy single `email` field) is used when `addresses`
 * is absent or empty, so GAL cards from older payloads still render.
 */
export function normalizeAddresses(
	addresses: DirectoryAddress[] | undefined,
	primaryFallback?: string | null
): NormalizedAddresses {
	const seen = new SvelteSet<string>();
	const deduped: DirectoryAddress[] = [];
	let preferred: DirectoryAddress | undefined;
	for (const a of addresses ?? []) {
		const email = (a?.email ?? '').trim();
		if (!email) continue;
		// An alias can precede its duplicate primary or be primary for another mailbox.
		if (a.isPrimary && (!preferred || (a.type === 'primary' && preferred.type !== 'primary'))) {
			preferred = a;
		}
		const key = email.toLowerCase();
		if (seen.has(key)) continue;
		seen.add(key);
		deduped.push({ email, type: a.type, isPrimary: a.isPrimary });
	}

	const primary = preferred?.email.trim() ?? deduped[0]?.email ?? primaryFallback?.trim() ?? '';
	const primaryKey = primary.toLowerCase();
	const secondary = deduped.filter((a) => a.email.toLowerCase() !== primaryKey);

	return { primary, secondary, hasMultiple: secondary.length > 0 };
}

/** i18n label key for a secondary address kind (alias / UPN). */
export function addressKindKey(type: DirectoryAddress['type']): string {
	return type === 'upn' ? 'directory.address.upn' : 'directory.address.alias';
}

/** Only the person's primary address is primary on a personal card. An alias
 * may itself be primary for a different mailbox. Keep that flag on the GAL row. */
export function personalContactChannels(card: ContactCard): { emails: ContactEmail[]; phones: ContactPhone[] } {
	const { primary, secondary } = normalizeAddresses(card.addresses, card.email);
	const emails: ContactEmail[] = [];
	const seen = new SvelteSet<string>();
	if (primary) {
		for (const address of [primary, ...secondary.map((entry) => entry.email)]) {
			emails.push({ type: 'work', address, is_primary: emails.length === 0 });
			seen.add(address.toLowerCase());
		}
	}
	// Older cards can supply personal-style arrays alongside the singular fields.
	for (const entry of card.emails ?? []) {
		const address = entry.address.trim();
		if (!address || seen.has(address.toLowerCase())) continue;
		seen.add(address.toLowerCase());
		emails.push({ ...entry, address, ...(primary && { is_primary: false }) });
	}
	const phones = (card.phones ?? []).map((entry) => ({ ...entry, number: entry.number.trim() }))
		.filter((entry) => entry.number);
	const number = card.phone?.trim();
	if (number && !phones.some((entry) => entry.number === number)) phones.unshift({ type: 'work', number });
	return { emails, phones };
}
