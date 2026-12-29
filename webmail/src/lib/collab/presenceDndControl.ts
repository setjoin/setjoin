import type { LocalPresence } from '../components/ui/presence';

// Stage 0 synthetic inputs. The caller supplies the relationship and current
// device session. This projection cannot establish identity or grant access.
type Member = {
	readonly tenantId: string;
	readonly memberId: string;
};

type Relationship = 'contact' | 'colleague';
type Visibility = 'presence' | 'freeBusy' | 'hidden';
type Observation = Member & { readonly atMs: number };

type Device = Observation & {
	readonly sessionId: string;
	readonly state: 'available' | 'away' | 'offline' | 'disconnected';
};

// Each observation describes aggregate free/busy for [atMs, untilMs).
type Calendar = Observation & {
	readonly state: 'free' | 'busy';
	readonly untilMs: number;
};

type ManualDnd = Observation & {
	/** A null deadline cancels the member's override across devices. */
	readonly untilMs: number | null;
};

export type PresenceDndInput = {
	readonly enabled?: boolean;
	readonly nowMs: number;
	readonly viewerTenantId: string;
	readonly surface: 'local' | 'federated' | 'external';
	readonly relationship: Relationship | 'blocked';
	readonly subject: Member & {
		readonly visibility?: Readonly<Partial<Record<Relationship, Visibility>>>;
		readonly currentSessionId: string | null;
	};
	readonly devices: readonly Device[];
	readonly calendar: readonly Calendar[];
	readonly manual: readonly ManualDnd[];
};

export type ContactPresence = {
	readonly presence?: LocalPresence | 'unknown';
	readonly freeBusy: 'free' | 'busy' | 'unknown';
};

// Synthetic heartbeat budget, independent of the live chat poller.
const DEVICE_STALE_MS = 120_000;

function validId(value: string | null): value is string {
	return typeof value === 'string' && value.length > 0 && value === value.trim();
}

// Select before checking expiry. An expired update still supersedes older
// observations. Conflicting updates at the same instant invalidate that source.
function latest<T extends Observation>(
	input: PresenceDndInput,
	observations: readonly T[],
	equivalent: (a: T, b: T) => boolean,
): T | undefined {
	let newest: T | undefined;
	let conflict = false;
	for (const item of observations) {
		if (!item) return undefined;
		if (
			item.tenantId !== input.subject.tenantId ||
			item.memberId !== input.subject.memberId ||
			!Number.isSafeInteger(item.atMs) ||
			item.atMs < 0 ||
			item.atMs > input.nowMs
		) continue;

		if (!newest || item.atMs > newest.atMs) {
			newest = item;
			conflict = false;
		} else if (item.atMs === newest.atMs && !equivalent(item, newest)) {
			conflict = true;
		}
	}
	return conflict ? undefined : newest;
}

function active(untilMs: number | null, nowMs: number): boolean {
	return untilMs !== null && Number.isSafeInteger(untilMs) && nowMs < untilMs;
}

/** Omit disallowed views entirely. Only authorized local views can be unknown. */
export function resolvePresenceDndControl(input: PresenceDndInput): ContactPresence | undefined {
	const { subject, relationship, nowMs } = input;
	if (
		input.enabled !== true ||
		input.surface !== 'local' ||
		!validId(subject.tenantId) ||
		!validId(subject.memberId) ||
		input.viewerTenantId !== subject.tenantId ||
		(relationship !== 'contact' && relationship !== 'colleague')
	) return undefined;

	if (!subject.visibility || !Object.hasOwn(subject.visibility, relationship)) return undefined;
	const visibility = subject.visibility[relationship];
	if (visibility !== 'presence' && visibility !== 'freeBusy') return undefined;

	// Construct both views from an allowlist. Never forward raw calendar or device fields.
	function view(
		presence: LocalPresence | 'unknown',
		freeBusy: ContactPresence['freeBusy'],
	): ContactPresence {
		return Object.freeze(visibility === 'presence' ? { presence, freeBusy } : { freeBusy });
	}

	if (!Number.isSafeInteger(nowMs) || !validId(subject.currentSessionId)) {
		return view('unknown', 'unknown');
	}
	const device = latest(
		input,
		input.devices.filter((item) => item.sessionId === subject.currentSessionId),
		(a, b) => a.state === b.state,
	);
	if (!device || nowMs - device.atMs >= DEVICE_STALE_MS) return view('unknown', 'unknown');
	if (device.state === 'offline') return view('offline', 'unknown');
	if (device.state !== 'available' && device.state !== 'away') return view('unknown', 'unknown');

	const manual = latest(input, input.manual, (a, b) => a.untilMs === b.untilMs);
	if (manual && active(manual.untilMs, nowMs)) return view('dnd', 'busy');

	const calendar = latest(
		input,
		input.calendar,
		(a, b) => a.state === b.state && a.untilMs === b.untilMs,
	);
	if (calendar && active(calendar.untilMs, nowMs)) {
		if (calendar.state === 'busy') return view('busy', 'busy');
		if (calendar.state === 'free') return view(device.state, 'free');
	}
	return view(device.state, 'unknown');
}
