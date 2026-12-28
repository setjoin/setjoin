import type { AuthUser } from '$lib/stores/auth';
import type { JmapSession } from '$lib/types/jmap';

const states = ['Active', 'PolicyStale', 'WipePending', 'Wiped', 'Revoked'] as const;
const policyStatuses = ['Current', 'Mismatch', 'Missing'] as const;
const acknowledgments = ['None', 'Pending', 'Acknowledged'] as const;

export const actions = ['wipe', 'revoke'] as const;
export type Action = typeof actions[number];
type Command = (deviceId: string, signal: AbortSignal) => Promise<void>;

export interface Partnership {
	mailboxId: string;
	deviceId: string;
	state: typeof states[number];
	policyKeyStatus: typeof policyStatuses[number];
	wipeAck: typeof acknowledgments[number];
	lastSyncUtc: string | null;
}

// Client-side page data. The provider binds commands to this authorized read,
// rejects unconfirmed requests and replaces the snapshot after a new read.
// Registry last_seen and trust tier cannot establish an EAS partnership.
export interface PartnershipSnapshot {
	userId: number;
	email: string;
	mailboxId: string;
	authGeneration: number;
	discoveryRevision: number;
	devices: readonly Partnership[];
	wipe?: Command;
	revoke?: Command;
}

function validSync(value: string | null) {
	if (value === null) return true;
	if (typeof value !== 'string' || value.startsWith('0000')) return false;
	const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,9})?Z$/.exec(value);
	if (!match) return false;
	const time = Date.parse(match[1] + 'Z');
	return Number.isFinite(time) && new Date(time).toISOString().startsWith(match[1]);
}

function effectiveState(device: Partnership): Partnership['state'] {
	if (device.state === 'Revoked') return 'Revoked';
	if (device.wipeAck === 'Pending') return 'WipePending';
	if (device.state === 'Wiped') return 'Wiped';
	if (device.state === 'WipePending' || device.wipeAck === 'Acknowledged') return 'WipePending';
	return device.policyKeyStatus === 'Current' ? device.state : 'PolicyStale';
}

export function readPartnerships(
	source: PartnershipSnapshot | undefined,
	owner: { user: AuthUser | null; auth: number; discovery: number } | null,
	session: JmapSession | null
) {
	const user = owner?.user;
	const mailboxId = session?.primaryAccounts?.['urn:ietf:params:jmap:mail'];
	const account = mailboxId && session?.accounts?.[mailboxId];
	if (!source || !owner || user?.hasMailbox !== true || !user.userId || !Number.isSafeInteger(user.userId)
		|| user.userId < 1 || !user.email || session?.username !== user.email
		|| typeof mailboxId !== 'string' || !mailboxId.trim() || !account || account.isPersonal !== true
		|| (account.isReadOnly !== undefined && account.isReadOnly !== false) || account.name !== user.email
		|| source.userId !== user.userId || source.email !== user.email || source.mailboxId !== mailboxId
		|| source.authGeneration !== owner.auth || source.discoveryRevision !== owner.discovery
		|| !Array.isArray(source.devices) || source.devices.length > 500) return null;

	const devices: readonly Partnership[] = source.devices;
	const ids = new Set<string>();
	const rows = [];
	for (const device of devices) {
		if (!device || device.mailboxId !== mailboxId || typeof device.deviceId !== 'string'
			|| !/^[a-zA-Z0-9._:-]{1,128}$/.test(device.deviceId) || ids.has(device.deviceId)
			|| !states.includes(device.state) || !policyStatuses.includes(device.policyKeyStatus)
			|| !acknowledgments.includes(device.wipeAck) || !validSync(device.lastSyncUtc)) return null;
		const { deviceId, lastSyncUtc, policyKeyStatus, wipeAck } = device;
		ids.add(deviceId);
		const state = effectiveState(device);
		const actionable = state === 'Active' || state === 'PolicyStale';
		rows.push({
			deviceId, lastSyncUtc, state, policyKeyStatus, wipeAck,
			masked: '••••' + (deviceId.length > 4 ? deviceId.slice(-4) : ''),
			wipe: actionable && typeof source.wipe === 'function' ? source.wipe : undefined,
			revoke: actionable && typeof source.revoke === 'function' ? source.revoke : undefined
		});
	}
	return rows;
}

export type PartnershipRow = NonNullable<ReturnType<typeof readPartnerships>>[number];
