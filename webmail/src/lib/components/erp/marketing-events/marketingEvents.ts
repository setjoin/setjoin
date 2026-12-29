import { SvelteDate, SvelteMap } from 'svelte/reactivity';
import type { CalendarEvent, ContactCard, Email } from '$lib/types/jmap';

// Display fences only. The host supplies one authenticated CompanyTx projection.
// Only the server can authorize a read, dispatch or registration.
export interface Scope {
	tenantId: string;
	companyId: string;
	identityKey: string;
}

export interface PreviewContext extends Scope {
	canPreview: boolean;
}

export type Scoped<T> = { revoked: true } | (T & Scope & { revoked: false });

export type Consent = 'granted' | 'unknown' | 'withdrawn' | 'suppressed';

type Recipient = Required<Pick<ContactCard, 'id' | 'displayName'>> & {
	// Effective email consent for this campaign, independent of event attendance.
	consent: Consent;
	registered: boolean;
};

type Invitation = Required<Pick<Email, 'id' | 'subject'>>;
type EventDetails = Required<Pick<CalendarEvent, 'id' | 'title' | 'start'>> & {
	registrationOpen: boolean;
	seatsRemaining: number;
};

export interface Campaign {
	id: string;
	mail: Scoped<Invitation>;
	event: Scoped<EventDetails>;
	recipients: readonly Scoped<Recipient>[];
}

export type Preview =
	| { kind: 'MailSet'; campaignId: string; contactId: string; emailId: string }
	| { kind: 'Calendar'; campaignId: string; contactId: string; eventId: string };

function matches<T>(scope: Scope, item: Scoped<T>): item is T & Scope & { revoked: false } {
	return item?.revoked === false && item.tenantId === scope.tenantId &&
		item.companyId === scope.companyId && item.identityKey === scope.identityKey;
}

function present(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

// Accept UTC instants only. Date.parse alone normalizes impossible calendar days.
function validStart(start: unknown): boolean {
	if (typeof start !== 'string') return false;
	if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(start)) return false;
	const ms = Date.parse(start);
	return Number.isFinite(ms) && new SvelteDate(ms).toISOString().slice(0, 19) === start.slice(0, 19);
}

// A stale or revoked link invalidates the whole projection. Never retain partial
// labels, counts or references in a tombstone.
export function visibleCampaign(context?: PreviewContext, snapshot?: Scoped<Campaign>) {
	if (context?.canPreview !== true || !present(context.tenantId) ||
		!present(context.companyId) || !present(context.identityKey) ||
		!snapshot || !matches(context, snapshot) || !present(snapshot.id)) return null;

	const { mail, event, recipients } = snapshot;
	if (!matches(context, mail) || !present(mail.id) || !present(mail.subject) ||
		!matches(context, event) || !present(event.id) || !present(event.title) ||
		!validStart(event.start) || !Number.isSafeInteger(event.seatsRemaining) ||
		event.seatsRemaining < 0 || typeof event.registrationOpen !== 'boolean' ||
		!Array.isArray(snapshot.recipients)) return null;

	const contacts = new SvelteMap<string, Recipient>();
	for (const person of recipients) {
		if (!matches(context, person) || !present(person.id) || !present(person.displayName) ||
			contacts.has(person.id) || typeof person.registered !== 'boolean' ||
			!['granted', 'unknown', 'withdrawn', 'suppressed'].includes(person.consent)) return null;
		contacts.set(person.id, person);
	}

	return { id: snapshot.id, mail, event, contacts };
}

type VisibleCampaign = NonNullable<ReturnType<typeof visibleCampaign>>;

export function validateSelection(campaign: VisibleCampaign | null, contactId: string) {
	const person = campaign?.contacts.get(contactId);
	if (!campaign || !person) return null;

	const { event, mail, id: campaignId } = campaign;
	const blocked = person.registered ? 'registered' as const
		: event.registrationOpen !== true ? 'closed' as const
		: event.seatsRemaining === 0 ? 'full' as const
		: null;
	const invitation: Preview | null = !blocked && person.consent === 'granted'
		? { kind: 'MailSet', campaignId, contactId, emailId: mail.id }
		: null;
	const registration: Preview | null = !blocked
		? { kind: 'Calendar', campaignId, contactId, eventId: event.id }
		: null;
	return { consent: person.consent, blocked, invitation, registration };
}
