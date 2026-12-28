export interface CompanyScope {
	tenantId: string;
	companyId: string;
	identityId: string;
}

export interface Asset {
	id: string;
	name: string;
}

export interface Booking {
	assetId: string;
	kind: 'maintenance' | 'rental';
	startUtc: string;
	endUtc: string;
}

export type Capability = 'revoked' | 'read' | 'schedule';

// An immutable, complete view from one authenticated CompanyTx. Revocation
// replaces the entire view, including linked calendar metadata.
export type ScheduleSnapshot =
	| { state: 'revoked' }
	| {
			state: 'available';
			scope: CompanyScope;
			assets: readonly Asset[];
			bookings: readonly Booking[];
	  };

export type BookingError =
	| 'assetRequired'
	| 'invalidKind'
	| 'invalidTime'
	| 'invalidOrder'
	| 'unavailable'
	| 'overlap';

// Require an explicit Z and reject the calendar rollovers Date.parse accepts.
// The preview accepts minute or second precision, never browser-local time.
function utcMillis(value: string): number {
	if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.000)?)?Z$/.test(value)) {
		return NaN;
	}
	const stamp = Date.parse(value);
	if (!Number.isFinite(stamp)) return NaN;
	const canonical = new Date(stamp).toISOString();
	return canonical.startsWith(value.slice(0, -1)) ? stamp : NaN;
}

function windowOf(booking: Booking): { start: number; end: number } | BookingError {
	const start = utcMillis(booking.startUtc);
	const end = utcMillis(booking.endUtc);
	if (!Number.isFinite(start) || !Number.isFinite(end)) return 'invalidTime';
	if (end <= start) return 'invalidOrder';
	if (booking.kind !== 'maintenance' && booking.kind !== 'rental') return 'invalidKind';
	return { start, end };
}

/** Presentation fence only. Only the server can authorize a read or reserve a slot. */
export function visibleSchedule(
	scope: CompanyScope | undefined,
	capability: Capability,
	snapshot: ScheduleSnapshot | undefined
) {
	if (
		(capability !== 'read' && capability !== 'schedule') ||
		!scope?.tenantId.trim() ||
		!scope.companyId.trim() ||
		!scope.identityId.trim() ||
		snapshot?.state !== 'available' ||
		scope.tenantId !== snapshot.scope.tenantId ||
		scope.companyId !== snapshot.scope.companyId ||
		scope.identityId !== snapshot.scope.identityId
	) return null;

	const assets = new Map<string, string>();
	for (const { id, name } of snapshot.assets) {
		if (!id.trim() || !name.trim() || assets.has(id)) return null;
		assets.set(id, name);
	}
	for (const booking of snapshot.bookings) {
		if (!assets.has(booking.assetId) || typeof windowOf(booking) === 'string') return null;
	}
	return { assets, bookings: snapshot.bookings };
}

/** Both kinds occupy the same asset for [startUtc, endUtc). */
export function validateBooking(
	candidate: Booking,
	assets: ReadonlyMap<string, string>,
	existing: readonly Booking[]
): BookingError | null {
	if (!candidate.assetId.trim() || !assets.has(candidate.assetId)) return 'assetRequired';
	const proposed = windowOf(candidate);
	if (typeof proposed === 'string') return proposed;
	for (const booking of existing) {
		if (booking.assetId !== candidate.assetId) continue;
		const occupied = windowOf(booking);
		if (typeof occupied === 'string') return 'unavailable';
		if (proposed.start < occupied.end && occupied.start < proposed.end) return 'overlap';
	}
	return null;
}
