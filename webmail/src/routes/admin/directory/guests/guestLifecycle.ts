export interface GuestScenario {
	inviteExpiresAt: string;
	accountExpiresAt: string;
	requestedRole: string;
	externalBadge: boolean;
	disclosureAccepted: boolean;
}

export type GuestBlocker =
	| 'invalidClock'
	| 'invalidInviteExpiry'
	| 'inviteExpired'
	| 'invalidAccountExpiry'
	| 'accountExpired'
	| 'guestRoleRequired'
	| 'externalBadgeRequired'
	| 'disclosureRequired';

export function exampleGuest(nowMs: number): GuestScenario {
	const dayMs = 86_400_000;
	return {
		inviteExpiresAt: new Date(nowMs + dayMs).toISOString().slice(0, 16),
		accountExpiresAt: new Date(nowMs + 30 * dayMs).toISOString().slice(0, 16),
		requestedRole: 'guest',
		externalBadge: true,
		disclosureAccepted: false
	};
}

// Both datetime-local fields represent UTC minutes. Reject calendar rollovers
// such as February 30, which Date.parse can silently move into March.
function utcMinute(value: string | undefined): number | null {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value) || value.startsWith('0000')) {
		return null;
	}
	const iso = `${value}:00.000Z`;
	const ms = Date.parse(iso);
	return Number.isFinite(ms) && new Date(ms).toISOString() === iso ? ms : null;
}

/** Local simulation only. Neither acceptance nor a successful preview grants access. */
export function reviewGuestAccess(scenario: Readonly<Partial<GuestScenario>>, nowMs: number) {
	const blockers: GuestBlocker[] = [];
	const validClock = new Date(nowMs).getTime() === nowMs;
	const invite = utcMinute(scenario.inviteExpiresAt);
	const account = utcMinute(scenario.accountExpiresAt);

	if (!validClock) blockers.push('invalidClock');
	if (invite === null) blockers.push('invalidInviteExpiry');
	else if (validClock && invite <= nowMs) blockers.push('inviteExpired');
	if (account === null) blockers.push('invalidAccountExpiry');
	else if (validClock && account <= nowMs) blockers.push('accountExpired');
	if (scenario.requestedRole !== 'guest') blockers.push('guestRoleRequired');
	if (scenario.externalBadge !== true) blockers.push('externalBadgeRequired');
	if (scenario.disclosureAccepted !== true) blockers.push('disclosureRequired');

	return { allowed: blockers.length === 0, blockers };
}
