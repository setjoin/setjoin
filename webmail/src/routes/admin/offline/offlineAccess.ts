import { derived } from 'svelte/store';
import {
	adminConsoles, adminPermissions, authenticated, authGeneration,
	authInitializing, impersonating, user,
} from '$lib/stores/auth';
import { discoveryRevision, isGuestSession, sessionResolved } from '$lib/stores/session';

export const offlineAccess = derived(
	[
		authInitializing, sessionResolved, authenticated, user,
		isGuestSession, impersonating, authGeneration, adminConsoles, adminPermissions, discoveryRevision,
	],
	([initializing, resolved, signedIn, actor, guestSession, delegated, generation, consoles, permissions, session]) => {
		const member = signedIn && actor !== null && actor.accountType !== 'guest' && !guestSession;
		const loading = initializing || (member && !resolved);
		const ready = !loading && member && resolved && consoles.includes('system');
		const policies = ready && permissions.includes('mail.offline_policy');
		const devices = ready && permissions.includes('mam.read');
		const write = devices && permissions.includes('mam.write');
		const search = policies && (
			permissions.includes('users.read') ||
			permissions.includes('identity.write') ||
			permissions.includes('access.policy_read') ||
			permissions.includes('access.policy_write')
		);
		const key = JSON.stringify([
			initializing, resolved, signedIn, actor?.userId, actor?.email, actor?.accountType, guestSession,
			delegated, generation, session, consoles, permissions,
			policies, devices, write, search,
		]);
		return { key, loading, policies, devices, write, search };
	}
);
