// EX13-09. The host supplies one authorized stream and assigns the same opaque
// replica ordinals to both CnsetSeen projections. Never pass raw checkpoints.
export interface ChangeRange {
	readonly replica: number;
	readonly first: number;
	readonly last: number;
}

const conflictKeys = ['concurrentEdit', 'editVsDelete', 'staleChangeKey', 'duplicateMessageId'] as const;
const pushKeys = ['delivered', 'pending', 'failed'] as const;

export interface MapiIcsReport {
	readonly floor: readonly ChangeRange[];
	readonly current: readonly ChangeRange[];
	/** A repeated observation is valid. A new durable commit must add coverage. */
	readonly observation: 'snapshot' | 'commit';
	/** Outstanding items by reason, counted once per item. */
	readonly conflicts: Readonly<Record<(typeof conflictKeys)[number], number>>;
	/** Mutually exclusive notification outcomes in the reporting window. */
	readonly push: Readonly<Record<(typeof pushKeys)[number], number>>;
}

// SyncState's per-set limit and the 48-bit MAPI global counter.
const MAX_RANGES = 512;
const MAX_GLOBCNT = 0xffff_ffff_ffff;

function field(value: unknown, key: string): unknown {
	if (!value || typeof value !== 'object' || Array.isArray(value) || !Object.hasOwn(value, key)) {
		throw new TypeError();
	}
	return (value as Record<string, unknown>)[key];
}

function count(value: unknown, key: string): number {
	const n = field(value, key);
	if (typeof n !== 'number' || !Number.isSafeInteger(n) || n < 0) throw new TypeError();
	return n === 0 ? 0 : n;
}

function ranges(value: unknown): ChangeRange[] {
	if (!Array.isArray(value)) throw new TypeError();
	const length = value.length;
	if (!Number.isSafeInteger(length) || length < 0 || length > MAX_RANGES) throw new RangeError();

	const result: ChangeRange[] = [];
	for (let i = 0; i < length; i++) {
		if (!Object.hasOwn(value, i)) throw new TypeError();
		const item: unknown = value[i];
		const replica = count(item, 'replica');
		const first = count(item, 'first');
		const last = count(item, 'last');
		if (!replica || !first || first > last || last > MAX_GLOBCNT) throw new RangeError();

		const previous = result.at(-1);
		if (previous && replica < previous.replica) throw new RangeError();
		if (previous && replica === previous.replica) {
			if (first <= previous.last) throw new RangeError();
			if (first === previous.last + 1) {
				result[result.length - 1] = { replica, first: previous.first, last };
				continue;
			}
		}
		result.push({ replica, first, last });
	}
	return result;
}

// Scan coalesced intervals, never individual change numbers. A higher maximum
// can hide a lost interval, and filling a hole can advance an unchanged maximum.
function covers(candidate: ChangeRange[], baseline: ChangeRange[]): boolean {
	let i = 0;
	for (const range of baseline) {
		while (i < candidate.length && (candidate[i].replica < range.replica ||
			(candidate[i].replica === range.replica && candidate[i].last < range.first))) {
			i++;
		}
		const match = candidate[i];
		if (!match || match.replica !== range.replica ||
			match.first > range.first || match.last < range.last) return false;
	}
	return true;
}

function watermarkState(floor: ChangeRange[], current: ChangeRange[], commit: boolean) {
	if (!covers(current, floor)) return 'regressed';
	if (!covers(floor, current)) return 'advanced';
	return commit ? 'replay' : 'unchanged';
}

/** Project only validated aggregate fields. Malformed or withdrawn reports clear the card. */
export function validateMapiIcsReport(value: unknown) {
	try {
		const observation = field(value, 'observation');
		if (observation !== 'snapshot' && observation !== 'commit') return null;
		const watermark = watermarkState(
			ranges(field(value, 'floor')), ranges(field(value, 'current')), observation === 'commit'
		);

		const queue = field(value, 'conflicts');
		const conflicts = conflictKeys.map(key => ({ key, count: count(queue, key) }));
		const open = conflicts.reduce((sum, item) => sum + item.count, 0);
		if (!Number.isSafeInteger(open)) return null;

		const notifications = field(value, 'push');
		const delivered = count(notifications, 'delivered');
		const pending = count(notifications, 'pending');
		const failed = count(notifications, 'failed');
		const outcomes = { delivered, pending, failed };
		const push = pushKeys.map(key => ({ key, count: outcomes[key] }));
		const delivery = failed ? 'failures' : pending ? 'waiting' : delivered ? 'successful' : 'inactive';
		const health = watermark === 'regressed' || watermark === 'replay' ? 'critical'
			: open || failed || pending ? 'attention' : delivered ? 'healthy' : 'idle';

		return { watermark, conflicts, open, push, delivery, health } as const;
	} catch {
		return null;
	}
}
