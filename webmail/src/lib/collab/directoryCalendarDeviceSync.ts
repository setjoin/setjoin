import type { LocalPresence } from '../components/ui/presence';

/** Stage 0 synthetic inputs only. No runtime flag, transport or join authority. */
type Scope = Readonly<{
	orgId: string;
	userId: string;
	mailboxId: string;
	sessionId: string;
}>;

type Observation = Readonly<{
	observedAtMs: number;
	expiresAtMs: number;
}>;

type Device = Readonly<{ scope: Scope; deviceId: string }>;

type Contact = Readonly<{
	scope: Scope;
	contactId: string;
	identity: 'local' | 'external' | 'federated';
	privacy: 'blocked' | 'contact-only' | 'share-presence';
	inGroup: boolean;
	hasRecentConversation: boolean;
	status?: Observation & Readonly<{
		online: boolean;
		calendarBusy: boolean;
		manualDnd: boolean;
	}>;
}>;

type Meeting = Readonly<{
	scope: Scope;
	meetingId: string;
}>;

type Invitation = Meeting & Readonly<{
	linkId: string;
	state: 'direct' | 'forwarded' | 'invalid' | 'revoked';
	expiresAtMs: number;
}>;

type Entry = Meeting & Readonly<{
	route: 'internal' | 'legacy-sip' | 'external';
	linkId?: string;
}> & (
	| Readonly<{ source: 'contact-group' | 'recent'; contactId: string }>
	| Readonly<{ source: 'calendar'; linkId: string }>
	| Readonly<{ source: 'desktop' }>
);

export type DirectoryCalendarDeviceInput = Readonly<{
	scope: Scope;
	nowMs: number;
	contactId: string;
	contact?: Contact;
	entry: Entry;
	invitations: readonly Invitation[];
	approval?: Meeting & Readonly<{
		access: 'participant' | 'invited' | 'denied';
		reviewedForwardedLinkId?: string;
		approvedSwitchDeviceId?: string;
	}>;
	targetDeviceId?: string;
	telemetryOptIn?: Device & Readonly<{ enabled: boolean }>;
	device?: Device & Observation & Readonly<{ status: 'online' | 'offline' }>;
}>;

type ContactView = Readonly<{ presence?: LocalPresence | 'unknown' }>;
type JoinReview =
	| 'out-of-scope'
	| 'original-only'
	| 'contact-unavailable'
	| 'not-approved'
	| 'invalid-link'
	| 'expired-link'
	| 'conflicting-invitations'
	| 'forward-review-required'
	| 'review-join';

export type DirectoryCalendarDeviceView = Readonly<{
	directory: ContactView | null;
	recent: ContactView | null;
	join: JoinReview;
	deviceStatus?: 'online' | 'offline' | 'unknown';
	deviceSwitch: 'unavailable' | 'review-switch';
	keepOriginalEntry: true;
	connected: false;
}>;

function validId(id: string | undefined): id is string {
	return typeof id === 'string' && id.length > 0 && id.trim() === id;
}

function sameScope(current: Scope, candidate: Scope): boolean {
	return validId(current.orgId) && current.orgId === candidate.orgId
		&& validId(current.userId) && current.userId === candidate.userId
		&& validId(current.mailboxId) && current.mailboxId === candidate.mailboxId
		&& validId(current.sessionId) && current.sessionId === candidate.sessionId;
}

function unexpired(nowMs: number, expiresAtMs: number): boolean {
	return Number.isSafeInteger(nowMs) && nowMs >= 0
		&& Number.isSafeInteger(expiresAtMs) && nowMs < expiresAtMs;
}

function fresh(nowMs: number, observation: Observation): boolean {
	return Number.isSafeInteger(observation.observedAtMs) && observation.observedAtMs >= 0
		&& observation.observedAtMs <= nowMs && unexpired(nowMs, observation.expiresAtMs);
}

function contactView(input: DirectoryCalendarDeviceInput): ContactView | null {
	const { scope, contactId, contact, nowMs } = input;
	if (!contact || !sameScope(scope, contact.scope) || !validId(contactId)
		|| contact.contactId !== contactId || contact.identity !== 'local') return null;
	if (contact.privacy === 'contact-only') return Object.freeze({});
	if (contact.privacy !== 'share-presence') return null;

	const { status } = contact;
	if (!status || !fresh(nowMs, status)) return Object.freeze({ presence: 'unknown' });
	if (!status.online) return Object.freeze({ presence: 'offline' });
	if (status.manualDnd) return Object.freeze({ presence: 'dnd' });
	return Object.freeze({ presence: status.calendarBusy ? 'busy' : 'available' });
}

function reviewJoin(input: DirectoryCalendarDeviceInput, contact: ContactView | null): JoinReview {
	const { scope, entry, approval, invitations, nowMs } = input;
	if (!sameScope(scope, entry.scope) || !validId(entry.meetingId)) return 'out-of-scope';
	if (entry.route !== 'internal') return 'original-only';
	if (entry.source === 'contact-group' || entry.source === 'recent') {
		if (!contact || entry.contactId !== input.contactId) return 'contact-unavailable';
	}
	if (!approval || !sameScope(scope, approval.scope) || approval.meetingId !== entry.meetingId
		|| (approval.access !== 'participant' && approval.access !== 'invited')) return 'not-approved';

	if (entry.source !== 'calendar' && entry.linkId === undefined) return 'review-join';
	if (!validId(entry.linkId)) return 'invalid-link';

	// Identical copies describe a single entry. Never let array order settle a conflict.
	const matches = invitations.filter((invite) => sameScope(scope, invite.scope)
		&& invite.meetingId === entry.meetingId && invite.linkId === entry.linkId);
	const [first] = matches;
	if (!first) return 'invalid-link';
	if (matches.some((invite) => invite.state !== first.state || invite.expiresAtMs !== first.expiresAtMs)) {
		return 'conflicting-invitations';
	}
	if (first.state !== 'direct' && first.state !== 'forwarded') return 'invalid-link';
	if (!unexpired(nowMs, first.expiresAtMs)) return 'expired-link';
	if (first.state === 'forwarded' && approval.reviewedForwardedLinkId !== entry.linkId) {
		return 'forward-review-required';
	}
	return 'review-join';
}

function deviceStatus(input: DirectoryCalendarDeviceInput): DirectoryCalendarDeviceView['deviceStatus'] {
	const { scope, telemetryOptIn, targetDeviceId, nowMs } = input;
	if (telemetryOptIn?.enabled !== true || !sameScope(scope, telemetryOptIn.scope)
		|| !validId(targetDeviceId) || targetDeviceId !== telemetryOptIn.deviceId) return undefined;
	const { device } = input;
	if (!device || !sameScope(scope, device.scope) || device.deviceId !== targetDeviceId
		|| !fresh(nowMs, device)) return 'unknown';
	return device.status === 'online' || device.status === 'offline' ? device.status : 'unknown';
}

/** Recompute for the current selection. Even a positive review only describes a possible next step. */
export function projectDirectoryCalendarDeviceSync(
	input: DirectoryCalendarDeviceInput,
): DirectoryCalendarDeviceView {
	const contact = contactView(input);
	const directory = input.contact?.inGroup === true ? contact : null;
	const recent = input.contact?.hasRecentConversation === true ? contact : null;
	const join = reviewJoin(input, input.entry.source === 'recent' ? recent : directory);
	const status = deviceStatus(input);
	const switchReviewed = join === 'review-join' && status === 'online'
		&& input.approval?.approvedSwitchDeviceId === input.targetDeviceId;

	return Object.freeze({
		directory,
		recent,
		join,
		...(status === undefined ? {} : { deviceStatus: status }),
		deviceSwitch: switchReviewed ? 'review-switch' : 'unavailable',
		keepOriginalEntry: true,
		connected: false,
	});
}
