import { derived, get } from 'svelte/store';
import {
	adminConsoles, adminPermissions, authenticated, authGeneration, impersonating, user
} from '$lib/stores/auth';
import {
	adminMAMLockDevice, adminMAMSetPerDevicePolicy, adminMAMUnlockDevice
} from '$lib/admin/client';
import { acknowledged, commandFailure } from './deviceReview';

export const deviceAccess = derived(
	[authenticated, user, impersonating, authGeneration, adminConsoles, adminPermissions],
	([signedIn, actor, delegated, generation, consoles, permissions]) => {
		const read = signedIn && !!actor && actor.accountType !== 'guest' &&
			consoles.includes('mail') && permissions.includes('mam.read');
		const write = read && permissions.includes('mam.write');
		const key = JSON.stringify([generation, actor?.userId, actor?.email, delegated, read, write]);
		return { key, read, write };
	}
);

type DeviceAction = 'lock' | 'unlock' | 'policy';
export type DeviceOutcome = 'accepted' | ReturnType<typeof commandFailure>;

// The service echoes the registry number, not a device enforcement result.
// This helper never retries an uncertain request.
export async function requestDeviceAction(
	id: number,
	action: DeviceAction,
	override?: { key: string; value: string }
): Promise<DeviceOutcome> {
	if (!get(deviceAccess).write) return 'denied';
	if (!Number.isSafeInteger(id) || id <= 0) return 'unavailable';
	try {
		let reply: unknown;
		if (action === 'policy') {
			if (!override?.key.trim()) return 'rejected';
			reply = await adminMAMSetPerDevicePolicy(id, { [override.key]: override.value });
		} else {
			reply = await (action === 'lock' ? adminMAMLockDevice(id) : adminMAMUnlockDevice(id));
		}
		return acknowledged(reply, id, action) ? 'accepted' : 'unconfirmed';
	} catch (failure) {
		return commandFailure(failure);
	}
}
