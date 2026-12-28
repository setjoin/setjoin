const kinds = ['receive', 'submit', 'expand', 'redirect', 'retry', 'deliver', 'fail'] as const;
export type TrackingKind = (typeof kinds)[number];

export interface MessageTrackingEvent {
	readonly tenantId: string;
	readonly messageId: string;
	readonly recipient: string;
	readonly kind: TrackingKind;
	/** ISO date and time with seconds, optional milliseconds and an explicit zone. */
	readonly timestamp: string;
}

interface TimelineEntry {
	kind: TrackingKind;
	time: number;
	timestamp: string;
}

export interface RecipientTimeline {
	recipient: string;
	events: TimelineEntry[];
}

function isIdentifier(value: unknown): value is string {
	return typeof value === 'string' && value.length > 0 && !/[\s\p{Cc}\p{Cf}]/u.test(value);
}

function isRecipient(value: unknown): value is string {
	return isIdentifier(value) && value.length <= 254 && /^[^@<>,;]+@[^@<>,;]+$/u.test(value);
}

function isKind(value: unknown): value is TrackingKind {
	return kinds.some(kind => kind === value);
}

function parseTime(value: unknown): number {
	if (typeof value !== 'string' ||
		!/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(value)) {
		return NaN;
	}

	// Date.parse silently rolls some impossible dates into the following month.
	const day = value.slice(0, 10);
	const midnight = Date.parse(day);
	if (!Number.isFinite(midnight) || !new Date(midnight).toISOString().startsWith(day)) return NaN;
	return Date.parse(value);
}

function field(row: object, key: keyof MessageTrackingEvent): unknown {
	return Object.hasOwn(row, key) ? Reflect.get(row, key) : undefined;
}

/**
 * Callers supply the authenticated tenant and an authorized message snapshot.
 * Only read payload fields after both scope checks. An invalid matching event
 * makes the history unavailable (null), distinct from no matching events ([]).
 */
export function validateMessageTracking(
	tenantId: unknown, messageId: unknown, events: unknown
): RecipientTimeline[] | null {
	if (!isIdentifier(tenantId) || !isIdentifier(messageId)) return null;

	const groups = new Map<string, TimelineEntry[]>();
	try {
		if (!Array.isArray(events)) return null;
		for (const row of events) {
			if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
			if (field(row, 'tenantId') !== tenantId || field(row, 'messageId') !== messageId) continue;

			const recipient = field(row, 'recipient');
			const kind = field(row, 'kind');
			const time = parseTime(field(row, 'timestamp'));
			if (!isRecipient(recipient) || !isKind(kind) || !Number.isFinite(time)) return null;

			const entries = groups.get(recipient) ?? [];
			entries.push({ kind, time, timestamp: new Date(time).toISOString() });
			groups.set(recipient, entries);
		}
	} catch {
		return null;
	}

	// Stable sort preserves source order for simultaneous events and repeated retries.
	return Array.from(groups, ([recipient, entries]) => ({
		recipient,
		events: entries.sort((a, b) => a.time - b.time)
	}));
}
