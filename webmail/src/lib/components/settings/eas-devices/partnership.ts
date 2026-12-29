import { untrack } from 'svelte';
import { SvelteMap, SvelteSet } from 'svelte/reactivity';

const partnerships = [
	'unprovisioned', 'provisionPending', 'active', 'quarantined', 'blocked',
	'wipePending', 'wipeAcknowledged', 'wiped'
] as const;

const policies = ['unknown', 'missing', 'temporary', 'stale', 'current'] as const;

/**
 * EX13-11 (#1559). The host supplies an authorized snapshot and the server's
 * PolicyKey verdict, never a wire key. A current key alone grants no access.
 */
export interface EasDevice {
	/** Globally unique per enrollment, including across mailbox and session changes. */
	readonly enrollmentId: string;
	readonly deviceId: string;
	readonly partnership: (typeof partnerships)[number];
	readonly policyKey: (typeof policies)[number];
	readonly previouslyActive: boolean;
	readonly revoked: boolean;
	readonly canWipe: boolean;
}

export type WipeTarget = Pick<EasDevice, 'enrollmentId' | 'deviceId'>;
export type WipeResult = 'accepted' | 'rejected' | 'revoked';
/**
 * The host must recheck the binding, policy and grant at commit and persist
 * revocation across mounts. Only a definitive refusal is rejected. Aborting
 * the signal retires the local result and cannot recall a submitted command.
 */
export type RequestWipe = (target: WipeTarget, signal: AbortSignal) => Promise<WipeResult>;

function own<T extends object, K extends keyof T>(row: T, field: K): T[K] | undefined {
	// A getter can replace an earlier wipe target or revoke a grant mid-read.
	const descriptor = Object.getOwnPropertyDescriptor(row, field);
	return descriptor && Object.hasOwn(descriptor, 'value') ? row[field] : undefined;
}

type Denial = { enrollmentId: string; fence: Fence };

function readDevice(devices: readonly EasDevice[], index: number, evidence: Denial[]): EasDevice | null {
	try {
		const row = own(devices, index);
		if (!row || typeof row !== 'object' || Array.isArray(row)) return null;
		const enrollmentId = own(row, 'enrollmentId');
		if (typeof enrollmentId !== 'string' || !enrollmentId.trim()) return null;
		// An enrollment can be denied even when its display or grant fields are incomplete.
		const revoked = own(row, 'revoked');
		if (revoked === true) evidence.push({ enrollmentId, fence: 'revoked' });
		const partnership = own(row, 'partnership');
		if (revoked !== true
			&& (partnership === 'wipePending' || partnership === 'wipeAcknowledged' || partnership === 'wiped')) {
			evidence.push({ enrollmentId, fence: partnership });
		}
		const deviceId = own(row, 'deviceId');
		const policyKey = own(row, 'policyKey');
		const previouslyActive = own(row, 'previouslyActive');
		const canWipe = own(row, 'canWipe');
		if (typeof deviceId !== 'string' || !/^[A-Za-z0-9._-]{1,128}$/.test(deviceId)
			|| !partnership || !partnerships.includes(partnership) || !policyKey || !policies.includes(policyKey)
			|| typeof previouslyActive !== 'boolean' || typeof revoked !== 'boolean'
			|| typeof canWipe !== 'boolean') return null;
		return { enrollmentId, deviceId, partnership, policyKey, previouslyActive, revoked, canWipe };
	} catch {
		return null;
	}
}

/** Only a complete, unique list can supply targets. */
function readDevices(devices: readonly EasDevice[] | null, evidence: Denial[]): EasDevice[] | null {
	try {
		if (!Array.isArray(devices)) return null;
		const rows: EasDevice[] = [];
		const enrollments = new SvelteSet<string>();
		const ids = new SvelteSet<string>();
		const count = devices.length;
		// Visit present slots even after a bad row, without walking holes in a sparse array.
		for (const key of Object.getOwnPropertyNames(devices)) {
			const i = Number(key);
			if (!Number.isInteger(i) || i < 0 || i >= count || String(i) !== key) continue;
			const row = readDevice(devices, i, evidence);
			if (!row) continue;
			enrollments.add(row.enrollmentId);
			ids.add(row.deviceId);
			rows.push(row);
		}
		return devices.length === count && rows.length === count
			&& untrack(() => enrollments.size === count && ids.size === count) ? rows : null;
	} catch {
		return null;
	}
}

// A later policy or stale snapshot cannot undo revocation or rewind a wipe.
const fences = ['uncertain', 'accepted', 'wipePending', 'wipeAcknowledged', 'wiped', 'revoked'] as const;
type Fence = (typeof fences)[number];

type Flow =
	| { phase: 'idle' }
	| { phase: 'confirming'; device: EasDevice; typed: string }
	| { phase: 'sending' | 'cancelled' | 'rejected'; device: EasDevice };

export interface State {
	readonly rows: readonly EasDevice[] | null;
	readonly fences: ReadonlyMap<string, Fence>;
	readonly flow: Flow;
}

export function reconcile(devices: State['rows'], prior?: State, sameHandler = false): State {
	const evidence: Denial[] = [];
	const rows = readDevices(devices, evidence);
	const locks = new SvelteMap(prior?.fences);
	let flow: Flow = { phase: 'idle' };
	if (sameHandler && rows && (prior?.flow.phase === 'confirming' || prior?.flow.phase === 'sending')) {
		const target = prior.flow.device;
		const index = rows.findIndex(row => row.enrollmentId === target.enrollmentId
			&& row.deviceId === target.deviceId && row.partnership === target.partnership
			&& row.policyKey === target.policyKey && row.previouslyActive === target.previouslyActive
			&& row.revoked === target.revoked && row.canWipe === target.canWipe);
		if (index !== -1) {
			// Confirmation and result checks use the original device and request identities.
			rows[index] = target;
			flow = prior.flow;
		}
	}
	// Losing the request context cannot establish that the command failed.
	if (prior?.flow.phase === 'sending' && flow !== prior.flow) locks.set(prior.flow.device.enrollmentId, 'uncertain');
	for (const { enrollmentId, fence: next } of evidence) {
		const fence = !rows && next !== 'revoked' ? 'uncertain' : next;
		const known = untrack(() => locks.get(enrollmentId));
		if (!known || fences.indexOf(fence) > fences.indexOf(known)) locks.set(enrollmentId, fence);
	}
	return { rows, fences: locks, flow };
}

export function posture(state: State, device: EasDevice) {
	const { flow } = state;
	const local = flow.phase !== 'idle' && flow.device === device ? flow.phase : null;
	const fence = state.fences.get(device.enrollmentId);
	const partnership = fence ?? (local === 'sending' ? 'sending' : device.partnership);
	// A denied device may still hold mail. Renewal requires prior activation.
	const negotiating = partnership === 'unprovisioned' || partnership === 'provisionPending';
	const eligible = device.canWipe && (partnership === 'active' || partnership === 'blocked'
		|| partnership === 'quarantined' || (negotiating && device.previouslyActive));
	const closed = fence === 'revoked' || fence === 'wiped' || fence === 'wipePending' || fence === 'wipeAcknowledged';
	const policy = partnership === 'uncertain' || partnership === 'sending' ? 'unknown'
		: fence ? 'inactive'
		: device.policyKey !== 'current' ? device.policyKey
		: partnership === 'active' ? 'compliant' : 'inactive';
	return { partnership, policy, eligible, local, closed, fenced: !!fence } as const;
}

export function confirmationWord(device: EasDevice): string {
	return `WIPE ${device.deviceId}`;
}

export function canSubmit(state: State): boolean {
	const { flow } = state;
	return flow.phase === 'confirming' && flow.typed === confirmationWord(flow.device)
		&& state.rows?.includes(flow.device) === true && posture(state, flow.device).eligible;
}

type Event =
	| { type: 'review'; device: EasDevice }
	| { type: 'input'; value: string }
	| { type: 'cancel' | 'submit' }
	| { type: 'result'; request: Flow; result: WipeResult | 'uncertain' };

export function transition(state: State, event: Event): State {
	const { flow } = state;
	switch (event.type) {
		case 'review':
			if (flow.phase === 'sending' || flow.phase === 'confirming'
				|| !state.rows?.includes(event.device) || !posture(state, event.device).eligible) return state;
			return { ...state, flow: { phase: 'confirming', device: event.device, typed: '' } };
		case 'input':
			return flow.phase === 'confirming' ? { ...state, flow: { ...flow, typed: event.value } } : state;
		case 'cancel':
			return flow.phase === 'confirming'
				? { ...state, flow: { phase: 'cancelled', device: flow.device } } : state;
		case 'submit':
			if (flow.phase !== 'confirming' || !canSubmit(state)) return state;
			return { ...state, flow: { phase: 'sending', device: flow.device } };
		case 'result': {
			if (flow.phase !== 'sending' || flow !== event.request) return state;
			if (event.result === 'rejected') return { ...state, flow: { phase: 'rejected', device: flow.device } };
			const locks = new SvelteMap(state.fences);
			const result = event.result === 'accepted' || event.result === 'revoked' ? event.result : 'uncertain';
			locks.set(flow.device.enrollmentId, result);
			return { ...state, fences: locks, flow: { phase: 'idle' } };
		}
	}
}
