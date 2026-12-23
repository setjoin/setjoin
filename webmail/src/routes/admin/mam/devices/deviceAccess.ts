import { derived, get } from 'svelte/store';
import {
	adminConsoles, adminPermissions, authenticated, authGeneration, authInitializing,
	impersonating, user
} from '$lib/stores/auth';
import { discoveryRevision, isGuestSession, sessionResolved } from '$lib/stores/session';
import {
	adminMAMLockDevice, adminMAMSetPerDevicePolicy, adminMAMUnlockDevice
} from '$lib/admin/client';
import { policyProblem } from '../policyFields';
import { acknowledged, commandFailure } from './deviceReview';

export const deviceAccess = derived(
	[
		authInitializing, sessionResolved, authenticated, user, isGuestSession,
		impersonating, authGeneration, adminConsoles, adminPermissions, discoveryRevision
	],
	([initializing, resolved, signedIn, actor, guestSession, delegated, generation, consoles, permissions, session]) => {
		const member = signedIn && actor !== null && actor.accountType !== 'guest' && !guestSession;
		const loading = initializing || (member && !resolved);
		const read = !loading && member && consoles.includes('mail') && permissions.includes('mam.read');
		const write = read && permissions.includes('mam.write');
		const state = [
			initializing, resolved, signedIn,
			actor ? [actor.userId, actor.email, actor.accountType] : null,
			guestSession, delegated, generation, session, consoles, permissions, read, write
		];
		return { key: JSON.stringify(state), loading, read, write };
	}
);

type DeviceAction = 'lock' | 'unlock' | 'policy';
export type DeviceOutcome = 'accepted' | ReturnType<typeof commandFailure>;

// The service echoes the registry number, not a device enforcement result.
// This helper never retries an uncertain request.
export async function requestDeviceAction(
	id: number,
	action: DeviceAction,
	override?: { key: string; value: string },
	...scope: [stillCurrent?: () => boolean]
): Promise<DeviceOutcome> {
	if (!get(deviceAccess).write) return 'denied';
	if (!Number.isSafeInteger(id) || id <= 0) return 'unavailable';
	try {
		let reply: unknown;
		if (action === 'policy') {
			if (!override || policyProblem(override.key, override.value) !== null) return 'rejected';
			reply = await adminMAMSetPerDevicePolicy(id, { [override.key]: override.value }, ...scope);
		} else {
			reply = await (action === 'lock' ? adminMAMLockDevice(id, ...scope) : adminMAMUnlockDevice(id, ...scope));
		}
		return acknowledged(reply, id, action) ? 'accepted' : 'unconfirmed';
	} catch (failure) {
		return commandFailure(failure);
	}
}
