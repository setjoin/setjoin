import { SvelteDate, SvelteMap } from 'svelte/reactivity';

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

function nonblank(value: unknown): value is string {
	return typeof value === 'string' && value.trim().length > 0;
}

// Require an explicit Z and reject the calendar rollovers Date.parse accepts.
// The preview accepts minute or second precision, never browser-local time.
function utcMillis(value: string): number {
	if (typeof value !== 'string') return NaN;
	if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.000)?)?Z$/.test(value)) {
		return NaN;
	}
	const stamp = Date.parse(value);
	if (!Number.isFinite(stamp)) return NaN;
	const canonical = new SvelteDate(stamp).toISOString();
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
): { assets: SvelteMap<string, string>; bookings: readonly Booking[] } | null {
	if (
		(capability !== 'read' && capability !== 'schedule') ||
		!scope ||
		!nonblank(scope.tenantId) ||
		!nonblank(scope.companyId) ||
		!nonblank(scope.identityId) ||
		snapshot?.state !== 'available' ||
		scope.tenantId !== snapshot.scope?.tenantId ||
		scope.companyId !== snapshot.scope.companyId ||
		scope.identityId !== snapshot.scope.identityId ||
		!Array.isArray(snapshot.assets) ||
		!Array.isArray(snapshot.bookings)
	) return null;

	const entries: [string, string][] = [];
	for (const asset of snapshot.assets) {
		if (!nonblank(asset?.id) || !nonblank(asset.name)) return null;
		entries.push([asset.id, asset.name]);
	}
	const assets = new SvelteMap(entries);
	if (assets.size !== entries.length) return null;

	// Check adjacent windows per asset without reordering the snapshot.
	const windows: { assetId: string; start: number; end: number }[] = [];
	for (const booking of snapshot.bookings) {
		if (!assets.has(booking?.assetId)) return null;
		const occupied = windowOf(booking);
		if (typeof occupied === 'string') return null;
		windows.push({ assetId: booking.assetId, ...occupied });
	}
	windows.sort((a, b) => {
		if (a.assetId === b.assetId) return a.start - b.start;
		return a.assetId < b.assetId ? -1 : 1;
	});
	for (let i = 1; i < windows.length; i++) {
		const previous = windows[i - 1];
		const current = windows[i];
		if (previous.assetId === current.assetId && current.start < previous.end) return null;
	}
	return { assets, bookings: snapshot.bookings };
}

/** Both kinds occupy the same asset for [startUtc, endUtc). */
export function validateBooking(
	candidate: Booking,
	assets: ReadonlyMap<string, string>,
	existing: readonly Booking[]
): BookingError | null {
	if (!nonblank(candidate?.assetId) || !assets.has(candidate.assetId)) return 'assetRequired';
	const proposed = windowOf(candidate);
	if (typeof proposed === 'string') return proposed;
	for (const booking of existing) {
		if (!assets.has(booking?.assetId)) return 'unavailable';
		if (booking.assetId !== candidate.assetId) continue;
		const occupied = windowOf(booking);
		if (typeof occupied === 'string') return 'unavailable';
		if (proposed.start < occupied.end && occupied.start < proposed.end) return 'overlap';
	}
	return null;
}
