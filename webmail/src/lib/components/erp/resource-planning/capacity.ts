import { SvelteDate, SvelteSet } from 'svelte/reactivity';

export interface Resource {
	readonly id: string;
	readonly revoked?: false;
	readonly name: string;
	readonly capacity: number;
}

export interface RevokedResource {
	readonly id: string;
	readonly revoked: true;
}

export interface Allocation {
	readonly resourceId: string;
	readonly startUtc: string;
	readonly endUtc: string;
	readonly units: number;
}

/** Immutable snapshot for one active CompanyTx. Only the server can authorize or commit bookings. */
export interface Schedule {
	readonly resources: readonly (Resource | RevokedResource)[];
	readonly allocations: readonly Allocation[];
}

/** A revocation overrides every stale copy of the same resource in the snapshot. */
export function visibleResources(resources: Schedule['resources'], revokedResourceIds: readonly string[] = []) {
	const revoked = new SvelteSet([
		...revokedResourceIds,
		...resources.filter((item) => item.revoked).map((item) => item.id)
	]);
	return resources.filter((item): item is Resource => !item.revoked && !revoked.has(item.id));
}

export type CapacityCheck =
	| { kind: 'invalidSchedule' | 'unknownResource' | 'invalidRange' | 'invalidUnits' }
	| { kind: 'available'; available: number }
	| { kind: 'conflict'; available: number; peakAt: number };

function positiveInteger(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

// Require explicit UTC and reject dates that Date.parse would silently roll forward.
function instant(value: string): number {
	if (!/^(?!0000)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?Z$/.test(value)) return NaN;
	const ms = Date.parse(value);
	return Number.isFinite(ms) && new SvelteDate(ms).toISOString().slice(0, 16) === value.slice(0, 16)
		? ms : NaN;
}

export function validResources(resources: readonly Resource[]): boolean {
	const ids = new SvelteSet(resources.map((resource) => resource.id));
	return ids.size === resources.length && resources.every((resource) =>
		resource.id.trim() !== '' && resource.name.trim() !== '' && positiveInteger(resource.capacity)
	);
}

/** Minimum free units across [start, end). Capacity one makes the resource exclusive. */
export function validateAllocation(schedule: Schedule, request: Allocation): CapacityCheck {
	const resources = visibleResources(schedule.resources);
	if (!validResources(resources)) return { kind: 'invalidSchedule' };
	const resource = resources.find((item) => item.id === request.resourceId);
	if (!resource) return { kind: 'unknownResource' };
	if (!positiveInteger(request.units)) return { kind: 'invalidUnits' };
	const start = instant(request.startUtc);
	const end = instant(request.endUtc);
	if (!(start < end)) return { kind: 'invalidRange' };

	const events: { at: number; delta: number }[] = [];
	for (const booking of schedule.allocations) {
		if (booking.resourceId !== resource.id) continue;
		const from = instant(booking.startUtc);
		const until = instant(booking.endUtc);
		if (!(from < until) || !positiveInteger(booking.units)) return { kind: 'invalidSchedule' };
		if (until <= start || from >= end) continue;
		events.push({ at: Math.max(start, from), delta: booking.units });
		if (until < end) events.push({ at: until, delta: -booking.units });
	}

	// Release units before taking them at the same instant, even with unsorted input.
	events.sort((a, b) => a.at - b.at || a.delta - b.delta);
	// Demand can peak after saturation and exceed the safe integer range.
	let used = 0n;
	let peak = 0n;
	let peakAt = start;
	for (const { at, delta } of events) {
		used += BigInt(delta);
		if (used > peak) {
			peak = used;
			peakAt = at;
		}
	}
	const available = peak >= BigInt(resource.capacity) ? 0 : resource.capacity - Number(peak);
	return request.units > available
		? { kind: 'conflict', available, peakAt }
		: { kind: 'available', available };
}
